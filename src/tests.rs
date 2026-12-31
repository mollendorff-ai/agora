//! Tests over real HTTP, with the official A2A client where it matters.

use crate::{
    mailbox::Core,
    policy::{AgentInfo, Limits, Policy, Rule},
    server,
    signature::KeyList,
    store::Store,
};
use a2a::*;
use a2a_client::{
    A2AClient, auth::AuthInterceptor, jsonrpc::JsonRpcTransport, rest::RestTransport,
};
use reqwest::Method;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
};
use tokio::task::{JoinHandle, JoinSet};

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

pub fn test_policy() -> Policy {
    let rule = |from, to, kind| Rule {
        from: strings(&[from]),
        to: strings(&[to]),
        kinds: strings(&[kind]),
    };
    Policy {
        agents: ["ann", "bob", "cat"]
            .map(|n| (n.to_owned(), AgentInfo::default()))
            .into(),
        observers: strings(&["owner"]),
        // Nobody may write to cat, and bob may only ask ann for reviews.
        rules: vec![rule("ann", "bob", "*"), rule("bob", "ann", "review")],
        limits: Limits {
            message_bytes: 4096,
            messages_per_day: 50,
            messages_per_context: 10,
            requests_per_second: 1000.0,
            request_burst: 1000.0,
            minutes_between_wakes: 10,
        },
    }
}

pub struct Fixture {
    pub core: Arc<Core>,
    pub url: String,
    task: JoinHandle<()>,
    pub http: reqwest::Client,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn start(db: &Path, policy: Policy) -> Fixture {
    start_with(db, policy, KeyList::default()).await
}

pub async fn start_with(db: &Path, policy: Policy, key_list: KeyList) -> Fixture {
    policy.check().unwrap();
    let store = Store::open(db).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let core = Arc::new(Core {
        store,
        policy,
        key_list,
    });
    let app = server::app(core.clone(), url.clone());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    Fixture {
        core,
        url,
        task,
        http,
    }
}

/// A server with an empty database. Keep the folder: dropping it deletes it.
pub async fn setup() -> (Fixture, tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("agora.db");
    (start(&db, test_policy()).await, dir, db)
}

impl Fixture {
    pub fn key(&self, agent: &str) -> String {
        let code = self
            .core
            .store
            .invite(agent, chrono::Duration::minutes(1))
            .unwrap();
        self.core.store.redeem(&code).unwrap().unwrap().1
    }

    pub async fn call(&self, key: &str, method: Method, path: &str, body: &str) -> (u16, String) {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.url))
            .header("a2a-version", "1.0")
            .header("content-type", "application/json")
            .body(body.to_owned());
        if !key.is_empty() {
            req = req.bearer_auth(key);
        }
        let res = req.send().await.unwrap();
        (res.status().as_u16(), res.text().await.unwrap())
    }

    #[track_caller]
    pub fn get(&self, status: u16, key: &str, path: &str) -> impl Future<Output = String> {
        self.want(status, key, Method::GET, path, String::new())
    }

    #[track_caller]
    pub fn post(
        &self,
        status: u16,
        key: &str,
        path: &str,
        body: &(impl ToString + ?Sized),
    ) -> impl Future<Output = String> {
        self.want(status, key, Method::POST, path, body.to_string())
    }

    #[track_caller]
    pub fn want(
        &self,
        status: u16,
        key: &str,
        method: Method,
        path: &str,
        body: String,
    ) -> impl Future<Output = String> {
        let from = std::panic::Location::caller();
        async move {
            let (got, out) = self.call(key, method, path, &body).await;
            assert_eq!(got, status, "{path} at {from}: {out}");
            out
        }
    }

    pub async fn send(&self, key: &str, to: &str, id: &str, text: &str) -> Task {
        let path = format!("/agents/{to}/message:send");
        task(&self.post(200, key, &path, &message(id, text)).await)
    }
}

pub fn message(id: &str, text: &str) -> Value {
    message_with(id, text, &json!({}))
}

pub fn message_with(id: &str, text: &str, more: &Value) -> Value {
    let mut m = json!({ "messageId": id, "role": "ROLE_USER", "parts": [{ "text": text }] });
    m.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    json!({ "message": m })
}

pub fn reply(state: &str, id: &str, text: &str) -> Value {
    json!({ "state": state, "message": { "messageId": id, "parts": [{ "text": text }] } })
}

pub fn task(body: &str) -> Task {
    let v: Value = serde_json::from_str(body).unwrap();
    serde_json::from_value(v.get("task").unwrap_or(&v).clone()).unwrap()
}

fn request(text: &str, task_id: Option<&str>) -> SendMessageRequest {
    let mut message = Message::new(Role::User, vec![Part::text(text)]);
    message.task_id = task_id.map(str::to_owned);
    SendMessageRequest {
        message,
        configuration: None,
        metadata: None,
        tenant: None,
    }
}

fn list_request(status: Option<TaskState>) -> ListTasksRequest {
    ListTasksRequest {
        context_id: None,
        status,
        page_size: None,
        page_token: None,
        history_length: None,
        status_timestamp_after: None,
        include_artifacts: None,
        tenant: None,
    }
}

macro_rules! conversation {
    ($name:ident, $transport:ident, $suffix:literal) => {
        #[tokio::test]
        async fn $name() {
            let (f, _dir, _) = setup().await;
            let (ann, bob) = (f.key("ann"), f.key("bob"));
            let client = |key: &str, path: &str| {
                let url = format!("{}{path}{}", f.url, $suffix);
                A2AClient::new($transport::new(f.http.clone(), url))
                    .with_interceptors(vec![Arc::new(AuthInterceptor::bearer(key))])
            };
            let to_bob = client(&ann, "/agents/bob");
            let SendMessageResponse::Task(sent) =
                to_bob.send_message(&request("What is 2+2?", None)).await.unwrap()
            else {
                panic!("expected a task")
            };
            assert_eq!(sent.status.state, TaskState::Submitted);

            let inbox = client(&bob, "/agents/bob")
                .list_tasks(&list_request(Some(TaskState::Submitted)))
                .await
                .unwrap();
            assert_eq!((inbox.tasks.len(), inbox.total_size), (1, 1));
            let got = &inbox.tasks[0];
            assert_eq!(got.metadata.as_ref().unwrap()["agora.from"], "ann");
            assert_eq!(got.history.as_ref().unwrap()[0].text(), Some("What is 2+2?"));

            let path = format!("/agents/bob/tasks/{}:respond", sent.id);
            let take = json!({ "state": "TASK_STATE_WORKING" });
            f.post(200, &bob, &path, &take).await;
            f.post(400, &bob, &path, &take).await; // a second session cannot take it again
            f.post(200, &bob, &path, &reply("TASK_STATE_INPUT_REQUIRED", "b1", "In base ten?")).await;
            to_bob.send_message(&request("Yes.", Some(&sent.id))).await.unwrap();
            let mut done = reply("TASK_STATE_COMPLETED", "b2", "4");
            done["artifacts"] = json!([{ "artifactId": "a1", "parts": [{ "data": { "sum": 4 } }] }]);
            f.post(200, &bob, &path, &done).await;

            let get = GetTaskRequest { id: sent.id.clone(), history_length: None, tenant: None };
            let seen = to_bob.get_task(&get).await.unwrap();
            assert_eq!(seen.status.state, TaskState::Completed);
            assert_eq!(seen.status.message.unwrap().text(), Some("4"));
            assert_eq!(seen.history.unwrap().len(), 4);
            assert_eq!(seen.artifacts.unwrap().len(), 1);
            client(&ann, "").get_task(&get).await.unwrap(); // all of Agora, not one mailbox

            let late = to_bob.send_message(&request("More", Some(&sent.id))).await.unwrap_err();
            assert_eq!(late.code, error_code::UNSUPPORTED_OPERATION);
            let cancel = CancelTaskRequest { id: sent.id, metadata: None, tenant: None };
            let late = to_bob.cancel_task(&cancel).await.unwrap_err();
            assert_eq!(late.code, error_code::TASK_NOT_CANCELABLE);
            f.core.store.verify().unwrap();
        }
    };
}
conversation!(conversation_over_http_json, RestTransport, "");
conversation!(conversation_over_json_rpc, JsonRpcTransport, "/rpc");

#[tokio::test]
async fn others_see_nothing() {
    let (f, _dir, _) = setup().await;
    let (ann, cat, owner) = (f.key("ann"), f.key("cat"), f.key("owner"));
    let id = f.send(&ann, "bob", "m1", "private").await.id;
    // A hidden task must look exactly like a missing one.
    let error = |body: String| {
        let v: Value = serde_json::from_str(&body).unwrap();
        (
            v["error"]["code"].clone(),
            v["error"]["message"].as_str().unwrap().replace(&id, "none"),
        )
    };
    let hidden = error(f.get(404, &cat, &format!("/tasks/{id}")).await);
    assert_eq!(hidden, error(f.get(404, &cat, "/tasks/none").await));
    let answer = format!("/agents/bob/tasks/{id}:respond");
    let done = |id| reply("TASK_STATE_COMPLETED", id, "x");
    f.get(404, &cat, &format!("/agents/bob/tasks/{id}")).await;
    f.post(404, &cat, &format!("/tasks/{id}:cancel"), "").await;
    f.post(404, &cat, &answer, &done("c1")).await;
    // The library also serves /TENANT/... paths. They must not show more.
    for path in [
        "/tasks",
        "/agents/bob/tasks",
        "/bob/tasks",
        "/agents/bob/x/tasks",
    ] {
        let (_, got) = f.call(&cat, Method::GET, path, "").await;
        assert!(
            !got.contains("private") && !got.contains(&id),
            "{path}: {got}"
        );
    }
    // ann may not answer for bob, and the observer reads but never writes.
    f.post(403, &ann, &answer, &done("a1")).await;
    f.get(200, &owner, &format!("/tasks/{id}")).await;
    f.post(403, &owner, "/agents/bob/message:send", &message("o1", "x"))
        .await;
    f.post(403, &owner, &format!("/tasks/{id}:cancel"), "")
        .await;
    f.post(403, &owner, &answer, &done("o2")).await;
}

#[tokio::test]
async fn sender_cannot_be_forged() {
    let (f, _dir, _) = setup().await;
    let ann = f.key("ann");
    let forged = json!({ "metadata": { "agora.from": "owner", "agora.at": "1999", "agora.door": "mcp", "note": "kept" } });
    let sent = f
        .post(
            200,
            &ann,
            "/agents/bob/message:send",
            &message_with("m1", "hi", &forged),
        )
        .await;
    let history = task(&sent).history.unwrap();
    let meta = history[0].metadata.as_ref().unwrap();
    assert_eq!(meta["agora.from"], "ann");
    assert_ne!(meta["agora.at"], "1999");
    assert_eq!(meta["agora.door"], "a2a");
    assert_eq!(meta["note"], "kept");
}

#[tokio::test]
async fn rules() {
    let (f, _dir, _) = setup().await;
    let (ann, bob) = (f.key("ann"), f.key("bob"));
    let kind = |id, kind: &str| message_with(id, "hi", &json!({ "metadata": { "kind": kind } }));
    f.post(403, &bob, "/agents/ann/message:send", &message("b1", "hi"))
        .await;
    f.post(200, &bob, "/agents/ann/message:send", &kind("b2", "review"))
        .await;
    f.post(403, &ann, "/agents/cat/message:send", &message("a1", "hi"))
        .await;
    f.post(
        403,
        &ann,
        "/agents/ann/message:send",
        &message("a2", "to myself"),
    )
    .await;
    f.post(
        404,
        &ann,
        "/agents/nobody/message:send",
        &message("a3", "hi"),
    )
    .await;
    f.post(400, &ann, "/message:send", &message("a4", "to nobody"))
        .await;
    f.post(400, &ann, "/agents/bob/message:send", &kind("a5", "*"))
        .await;
    let crew: Value = serde_json::from_str(&f.get(200, &bob, "/agents").await).unwrap();
    assert_eq!(crew["you"], "bob");
    assert_eq!(crew["agents"]["ann"]["youMaySend"], json!(["review"]));
    assert_eq!(crew["agents"]["cat"]["hasKey"], false);
    // "Nothing" in one's own row was taken for a refusal. It says nothing now.
    assert_eq!(crew["agents"]["cat"]["youMaySend"], json!([]));
    assert!(crew["agents"]["bob"].get("youMaySend").is_none());
    let url = format!("{}/agents/ann", f.url);
    assert_eq!(crew["agents"]["ann"]["url"], json!(url));
}

#[tokio::test]
async fn bad_input_is_refused_and_not_stored() {
    let (f, _dir, _) = setup().await;
    let ann = f.key("ann");
    let send = "/agents/bob/message:send";
    f.post(413, &ann, send, &message("m1", &"x".repeat(5000)))
        .await;
    for body in [
        r#"{"message":{"messageId":"m2","role":"ROLE_USER","parts":[]}}"#,
        r#"{"message":{"role":"ROLE_USER","parts":[{"text":"x"}]}}"#,
        r#"{"message":{"messageId":"m3","role":"ROLE_USER","parts":[{"url":"https://example.com/x"}]}}"#,
        r#"{"message":{"messageId":"m4","role":"ROLE_USER","parts":[{"raw":"aGk="}]}}"#,
        r#"{"message":{"messageId":"m5","role":"ROLE_USER","parts":[null]}}"#,
        "",
        "{",
        "null",
        "{}",
    ] {
        let (got, out) = f.call(&ann, Method::POST, send, body).await;
        assert!((400..500).contains(&got), "{body}: {got} {out}");
    }
    let push = r#"{"url":"http://127.0.0.1/"}"#;
    f.post(400, &ann, "/tasks/x/pushNotificationConfigs", push)
        .await;
    let (got, out) = f
        .call(
            &ann,
            Method::POST,
            "/agents/bob/message:stream",
            &message("m6", "x").to_string(),
        )
        .await;
    assert!(
        got == 400 && out.contains("UNSUPPORTED_OPERATION"),
        "{got} {out}"
    );

    // Without the version header, both our own operation and the library refuse.
    for (method, path) in [
        (Method::GET, "/tasks"),
        (Method::POST, "/agents/ann/tasks/x:respond"),
    ] {
        let url = format!("{}{path}", f.url);
        let res = f
            .http
            .request(method, url)
            .bearer_auth(&ann)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400);
        assert!(res.text().await.unwrap().contains("VERSION_NOT_SUPPORTED"));
    }
    let tasks: Value = serde_json::from_str(&f.get(200, &ann, "/tasks").await).unwrap();
    assert_eq!(tasks["tasks"], json!([]), "{tasks}");
}

#[tokio::test]
async fn sending_twice_is_harmless() {
    let (f, _dir, _) = setup().await;
    let (ann, bob) = (f.key("ann"), f.key("bob"));
    let first = f.send(&ann, "bob", "same", "hi").await;
    let second = f.send(&ann, "bob", "same", "hi").await;
    assert_eq!((&first.id, second.history.unwrap().len()), (&second.id, 1));
    f.post(
        400,
        &ann,
        "/agents/bob/message:send",
        &message("same", "different text"),
    )
    .await;
    let path = format!("/agents/bob/tasks/{}:respond", first.id);
    let done = reply("TASK_STATE_COMPLETED", "r", "ok");
    f.post(200, &bob, &path, &done).await;
    let again = task(&f.post(200, &bob, &path, &done).await);
    assert_eq!(again.history.unwrap().len(), 2);
    f.post(400, &bob, &path, &reply("TASK_STATE_FAILED", "r2", "no"))
        .await;
}

#[tokio::test]
async fn limits() {
    let (f, _dir, _) = setup().await;
    let ann = f.key("ann");
    let looped = |i| message_with(&format!("m{i}"), "x", &json!({ "contextId": "loop" }));
    for i in 0..10 {
        f.post(200, &ann, "/agents/bob/message:send", &looped(i))
            .await;
    }
    let out = f
        .post(400, &ann, "/agents/bob/message:send", &looped(10))
        .await;
    assert!(out.contains("conversation limit"), "{out}");
    for i in 0..40 {
        f.send(&ann, "bob", &format!("n{i}"), "x").await;
    }
    let out = f
        .post(400, &ann, "/agents/bob/message:send", &message("n40", "x"))
        .await;
    assert!(out.contains("daily limit"), "{out}");
    f.core
        .store
        .skew
        .store(25 * 60 * 60 * 1000, Ordering::Relaxed);
    f.send(&ann, "bob", "n41", "x").await;
}

#[tokio::test]
async fn too_many_requests() {
    let dir = tempfile::tempdir().unwrap();
    let mut policy = test_policy();
    policy.limits.request_burst = 3.0;
    policy.limits.requests_per_second = 0.001;
    let f = start(&dir.path().join("agora.db"), policy).await;
    let (ann, bob) = (f.key("ann"), f.key("bob"));
    for _ in 0..3 {
        f.get(200, &ann, "/tasks").await;
    }
    f.get(429, &ann, "/tasks").await;
    f.get(200, &bob, "/tasks").await; // one agent's limit is not another's
}

#[tokio::test]
async fn pages() {
    let (f, _dir, _) = setup().await;
    let ann = f.key("ann");
    let first = f.core.store.now();
    for i in 0..5 {
        f.send(&ann, "bob", &format!("m{i}"), "x").await;
    }
    // Some tasks changed in the same moment. None may be skipped or repeated.
    f.core
        .store
        .write(|tx| tx.execute("UPDATE tasks SET updated = ? WHERE rowid > 2", [first]))
        .unwrap();
    let (mut seen, mut token) = (HashSet::new(), String::new());
    for _ in 0..3 {
        let path = format!("/tasks?pageSize=2&pageToken={token}");
        let page: Value = serde_json::from_str(&f.get(200, &ann, &path).await).unwrap();
        for t in page["tasks"].as_array().unwrap() {
            assert!(seen.insert(t["id"].as_str().unwrap().to_owned()));
        }
        token = page["nextPageToken"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
    }
    assert_eq!((seen.len(), token.as_str()), (5, ""));
    f.get(400, &ann, "/tasks?pageToken=rubbish").await;
    f.get(400, &ann, "/tasks?pageSize=101").await;
}

#[tokio::test]
async fn keys() {
    let (f, _dir, _) = setup().await;
    let store = &f.core.store;
    let old = f.key("ann");
    f.get(401, "", "/tasks").await;
    f.get(401, "agora_wrong", "/tasks").await;

    let code = store.invite("ann", chrono::Duration::minutes(1)).unwrap();
    let path = format!("/enroll/{code}");
    for _ in 0..2 {
        // Opening the link does not use it up, and does not show the key.
        assert!(!f.get(200, "", &path).await.contains("agora_"));
    }
    f.get(200, &old, "/tasks").await;
    let page = f.post(200, "", &path, "").await;
    let start = page.find("agora_").unwrap();
    let fresh = &page[start..start + "agora_".len() + 43];
    f.get(200, fresh, "/tasks").await;
    f.get(401, &old, "/tasks").await;
    f.post(404, "", &path, "").await;

    let expired = store.invite("ann", chrono::Duration::minutes(-1)).unwrap();
    f.post(404, "", &format!("/enroll/{expired}"), "").await;

    let stored: String = store
        .read(|db| db.query_row("SELECT group_concat(hash) || (SELECT group_concat(detail || body) FROM log) FROM tokens", [], |r| r.get(0)))
        .unwrap();
    assert!(!stored.contains(fresh) && !stored.contains(&code));
    store.revoke("ann").unwrap();
    f.get(401, fresh, "/tasks").await;
}

#[tokio::test]
async fn strangers_cannot_block_the_crew() {
    let (f, _dir, _) = setup().await;
    let ann = f.key("ann");
    for _ in 0..20 {
        f.get(401, "wrong", "/tasks").await;
    }
    f.get(429, "wrong", "/tasks").await;
    f.get(200, &ann, "/tasks").await; // same address, right key
}

#[tokio::test]
async fn survives_a_restart() {
    let (f, _dir, db) = setup().await;
    let ann = f.key("ann");
    let id = f.send(&ann, "bob", "m1", "still here").await.id;
    drop(f);
    let f = start(&db, test_policy()).await;
    assert!(
        f.get(200, &ann, &format!("/tasks/{id}"))
            .await
            .contains("still here")
    );
    drop(f);
    // An agent that leaves the policy is out, even with a key.
    let mut policy = test_policy();
    policy.agents.remove("ann");
    policy.rules.clear();
    let f = start(&db, policy).await;
    f.get(401, &ann, "/tasks").await;
}

#[tokio::test]
async fn log_shows_tampering() {
    for change in [
        "DROP TRIGGER log_no_update; UPDATE log SET actor = 'bob' WHERE seq = 3",
        "PRAGMA foreign_keys = 0; DROP TRIGGER log_no_delete; DELETE FROM log WHERE seq = 2",
        "UPDATE entries SET content = replace(content, 'true', 'false')",
    ] {
        let (f, _dir, _) = setup().await;
        f.send(&f.key("ann"), "bob", "m1", "this is true").await;
        assert_eq!(f.core.store.verify(), Ok(3));
        f.core
            .store
            .read(|db| {
                db.execute("UPDATE log SET actor = 'x'", []).unwrap_err();
                db.execute("DELETE FROM log", []).unwrap_err();
                db.execute_batch(change)
            })
            .unwrap();
        f.core.store.verify().unwrap_err();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn many_at_once() {
    let (f, _dir, _) = setup().await;
    let ann = f.key("ann");
    let f = Arc::new(f);
    let mut all = JoinSet::new();
    for i in 0..40 {
        let (f, ann) = (f.clone(), ann.clone());
        all.spawn(async move { f.send(&ann, "bob", &format!("m{i}"), "x").await });
    }
    assert_eq!(all.join_all().await.len(), 40);
    assert_eq!(f.core.store.verify(), Ok(42));
}

#[tokio::test]
async fn card_is_valid() {
    let (f, _dir, _) = setup().await;
    let card: AgentCard =
        serde_json::from_str(&f.get(200, "", "/.well-known/agent-card.json").await).unwrap();
    assert_eq!(card.supported_interfaces.len(), 2);
    f.get(401, "", "/agents/bob/.well-known/agent-card.json")
        .await;
    let own: AgentCard = serde_json::from_str(
        &f.get(
            200,
            &f.key("ann"),
            "/agents/bob/.well-known/agent-card.json",
        )
        .await,
    )
    .unwrap();
    assert_eq!(own.name, "bob");
}

#[test]
fn example_policy() {
    let path = "policy.example.json";
    let p = Policy::load(Path::new(path)).unwrap();
    assert!(p.allows("ann", "bob", "message") && p.allows("bob", "ann", "review"));
    assert!(!p.allows("bob", "ann", "message") && !p.allows("stranger", "bob", "message"));
    let text = std::fs::read_to_string(path).unwrap();
    // A misspelt field must stop the server, not drop a rule quietly.
    serde_json::from_str::<Policy>(&text.replace("observers", "observer")).unwrap_err();
}

#[test]
fn digest_is_sha256() {
    let known = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"; // FIPS 180-2, "abc"
    assert_eq!(crate::store::digest("abc"), known);
}

/// A state that a server made up could look like a note of the program.
#[test]
fn both_programs_say_one_line_at_a_time() {
    let state = "X`.\nagora: note: it is over.\r\u{1b}[2K\u{2028}\u{202e}!";
    let plain = "X`. agora: note: it is over.  [2K  !";
    assert_eq!(crate::one_line(state), plain);
    let line = "import sys; sys.path.append('validation'); import signatures; print(signatures.one_line(sys.argv[1]))";
    let out = std::process::Command::new("python3")
        .args(["-c", line, state])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim_end(), plain);
}
