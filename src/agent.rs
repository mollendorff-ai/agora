//! What an agent runs on its own computer: make a key, sign, and check. None of
//! it needs the server, its database or its policy.

use crate::{
    mailbox::OWN,
    policy::is_name,
    signature::{EXTENSION, Entry, KeyList, Place, Record, Seen, Shown, seconds},
    store::digest,
};
use a2a::{Task, TaskState, new_context_id, new_message_id};
use chrono::{DateTime, Utc};
use clap::{Args, Subcommand};
use ed25519_dalek::{
    SigningKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, KeypairBytes, spki::der::pem::LineEnding},
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub enum Own {
    /// Make a key to sign with, on your own computer. Prints its entry for the
    /// crew's key list. The private half stays in the file.
    NewKey {
        /// Your name.
        #[arg(long)]
        agent: String,
        /// Where the private key goes. An existing file is never replaced.
        #[arg(long)]
        file: PathBuf,
        /// Your key until now, if you still have it. It signs the new one.
        #[arg(long)]
        old: Option<PathBuf>,
    },
    /// Sign the text on standard input. Prints the body of the request to send.
    Sign(Sign),
    /// Check the signatures of a task, or a list of tasks, on standard input.
    Check {
        #[arg(long)]
        key_list: PathBuf,
    },
}

#[derive(Args)]
pub struct Sign {
    /// The file with your private key.
    #[arg(long)]
    key: PathBuf,
    /// Your name.
    #[arg(long)]
    from: String,
    #[arg(long)]
    to: String,
    /// Left out, it starts a new conversation.
    #[arg(long)]
    conversation: Option<String>,
    /// An id you make up for this message.
    #[arg(long)]
    id: Option<String>,
    /// The kind of message, for a new task.
    #[arg(long, conflicts_with = "task")]
    kind: Option<String>,
    /// The task that you add to or answer.
    #[arg(long, requires_all = ["conversation", "after"])]
    task: Option<String>,
    /// The id of the newest message in that task: the one that you read last.
    #[arg(long, requires = "task")]
    after: Option<String>,
    /// For an answer: the state you leave the task in, such as `TASK_STATE_COMPLETED`.
    #[arg(long, requires = "task")]
    state: Option<String>,
}

/// What a command prints, and how many signatures failed.
type Printed = Result<(String, usize), String>;

impl Own {
    pub fn run(
        &self,
        input: impl FnOnce() -> std::io::Result<String>,
        now: DateTime<Utc>,
    ) -> Printed {
        let input = || input().map_err(|e| format!("standard input: {e}"));
        let (out, failed) = match self {
            Self::NewKey { agent, file, old } => (new_key(agent, file, old.as_deref(), now)?, 0),
            Self::Sign(args) => (args.sign(&input()?, now)?, 0),
            Self::Check { key_list } => check(&KeyList::load(key_list)?, &input()?)?,
        };
        Ok((format!("{out:#}"), failed))
    }
}

fn read_key(path: &Path) -> Result<SigningKey, String> {
    let wrong = |e: String| format!("{}: {e}", path.display());
    let pem = std::fs::read_to_string(path).map_err(|e| wrong(e.to_string()))?;
    // The library's own reason is left out: it can say too much about a key.
    SigningKey::from_pkcs8_pem(&pem).map_err(|_| wrong("it is not an Ed25519 private key".into()))
}

fn new_key(
    agent: &str,
    file: &Path,
    old: Option<&Path>,
    now: DateTime<Utc>,
) -> Result<Value, String> {
    if !is_name(agent) {
        return Err(format!("bad agent name {agent:?}"));
    }
    let old = old.map(read_key).transpose()?;
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
    let key = SigningKey::from_bytes(&seed);
    // Without the public half: OpenSSL 3.0 cannot read a file that has both.
    let pem = KeypairBytes {
        secret_key: seed,
        public_key: None,
    }
    .to_pkcs8_pem(LineEnding::LF)
    .map_err(|e| e.to_string())?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .and_then(|mut f| f.write_all(pem.as_bytes()))
        .map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(json!(Entry::new(agent, &key, old.as_ref(), now)))
}

impl Sign {
    fn sign(&self, text: &str, now: DateTime<Utc>) -> Result<Value, String> {
        let key = read_key(&self.key)?;
        let state: Option<TaskState> = match &self.state {
            None => None,
            Some(s) => Some(serde_json::from_value(json!(s)).map_err(|e| e.to_string())?),
        };
        let after = self.after.clone().unwrap_or_default(); // never missing with a task
        let place = match (&self.task, &state) {
            (None, _) => Place::Opens {
                kind: self.kind.clone().unwrap_or_else(|| "message".into()),
            },
            (Some(task), None) => Place::Adds {
                task: task.clone(),
                after,
            },
            (Some(task), Some(state)) => Place::Answers {
                task: task.clone(),
                after,
                state: state.clone(),
            },
        };
        let record = Record {
            from: self.from.clone(),
            to: vec![self.to.clone()],
            conversation: self.conversation.clone().unwrap_or_else(new_context_id),
            id: self.id.clone().unwrap_or_else(new_message_id),
            at: seconds(now),
            text: vec![digest(text)],
            place,
        };
        let mut message = json!({
            "messageId": record.id,
            "contextId": record.conversation,
            "parts": [{ "text": text }],
            "extensions": [EXTENSION],
            "metadata": { EXTENSION: record.sign(&key) },
        });
        if let Some(task) = &self.task {
            message["taskId"] = task.as_str().into();
        }
        if let Some(kind) = &self.kind {
            message["metadata"]["kind"] = kind.as_str().into();
        }
        Ok(if let Some(state) = state {
            json!({ "state": state, "message": message })
        } else {
            message["role"] = "ROLE_USER".into();
            json!({ "message": message })
        })
    }
}

/// Checks every message in what the server returned: one task, or a list.
fn check(list: &KeyList, input: &str) -> Result<(Value, usize), String> {
    let wrong = |e: serde_json::Error| format!("this is not a task or a list of tasks: {e}");
    let input: Value = serde_json::from_str(input).map_err(wrong)?;
    let tasks: Vec<Task> = match (input.get("tasks"), input.get("task")) {
        (Some(tasks), _) => serde_json::from_value(tasks.clone()).map_err(wrong)?,
        (None, one) => vec![serde_json::from_value(one.unwrap_or(&input).clone()).map_err(wrong)?],
    };
    let mut seen = HashSet::new();
    let rows: Vec<Value> = tasks
        .iter()
        .flat_map(|task| check_task(list, task, &mut seen))
        .collect();
    let failed = rows
        .iter()
        .filter(|r| r["signature"] == Shown::Failed.word())
        .count();
    Ok((rows.into(), failed))
}

fn check_task(list: &KeyList, task: &Task, seen: &mut HashSet<(String, String)>) -> Vec<Value> {
    let fact = |metadata: &Option<std::collections::HashMap<String, Value>>, name: &str| {
        let value = metadata
            .as_ref()
            .and_then(|m| m.get(&format!("{OWN}{name}")));
        value.and_then(Value::as_str).unwrap_or_default().to_owned()
    };
    let [sender, receiver, kind] = ["from", "to", "kind"].map(|n| fact(&task.metadata, n));
    // A caller can ask for no history. The answer is then all there is.
    let messages = match task.history.as_deref() {
        None | Some([]) => task.status.message.as_slice(),
        Some(history) => history,
    };
    let row = |(number, message): (usize, &a2a::Message)| {
        let from = fact(&message.metadata, "from");
        let answer = from != sender;
        let to = if answer { &sender } else { &receiver };
        let at = fact(&message.metadata, "at");
        let (mut shown, mut note, record) = Seen {
            message,
            from: &from,
            to,
            task: &task.id,
            kind: &kind,
            at: at.parse().unwrap_or_default(),
            before: number
                .checked_sub(1)
                .map(|n| messages[n].message_id.as_str()),
            last: number + 1 == messages.len(),
            answer,
            state: &task.status.state,
        }
        .check(list);
        if !seen.insert((from.clone(), message.message_id.clone())) && shown == Shown::Signed {
            (shown, note) = (
                Shown::Failed,
                Some("the server shows this message twice".into()),
            );
        }
        let texts: Vec<_> = message
            .parts
            .iter()
            .filter_map(a2a::Part::as_text)
            .collect();
        let text = texts.join("\n\n");
        // A signed row holds what the sender signed. Any other is the server's word.
        let mut row = match record.filter(|_| shown == Shown::Signed) {
            Some(record) => json!({
                "from": record.from,
                "to": record.to,
                "conversation": record.conversation,
                "id": record.id,
                "at": record.at,
                "place": record.place,
                "text": text,
            }),
            None => json!({
                "from": from,
                "to": [to],
                "task": task.id,
                "id": message.message_id,
                "at": at,
                "text": text,
            }),
        };
        row["signature"] = shown.word().into();
        if let Some(note) = note {
            row["note"] = note.into();
        }
        if texts.len() < message.parts.len() || task.artifacts.is_some() {
            row["more"] = "the message or its task also holds things that nobody signs".into();
        }
        row
    };
    messages.iter().enumerate().map(row).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        mcp::tests::App,
        signature::{
            public,
            tests::{header, raw},
        },
        tests::{Fixture, message, start_with, test_policy},
    };
    use chrono::TimeDelta;
    use clap::Parser;
    use std::{os::unix::fs::PermissionsExt, process::Stdio};

    #[derive(Parser)]
    struct Line {
        #[command(subcommand)]
        own: Own,
    }

    fn run(line: &str, input: &str, now: DateTime<Utc>) -> Printed {
        let words = ["agora"].into_iter().chain(line.split_whitespace());
        let line = Line::try_parse_from(words).map_err(|e| e.to_string())?;
        line.own.run(|| Ok(input.into()), now)
    }

    fn json(line: &str, input: &str) -> Value {
        serde_json::from_str(&run(line, input, Utc::now()).unwrap().0).unwrap()
    }

    /// The checker in Python, which shares no code with this program: whether it
    /// was content, what it printed, and what it complained about.
    fn run_python(command: &str, file: &Path, input: &str) -> (bool, String, String) {
        let mut child = std::process::Command::new("python3")
            .args(["validation/signatures.py", command])
            .arg(file)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // If it refuses the key list, it is gone before it reads this.
        let _ = stdin.write_all(input.as_bytes());
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (out.status.success(), text(out.stdout), text(out.stderr))
    }

    fn python(command: &str, file: &Path, input: &str) -> Result<String, String> {
        let (good, out, wrong) = run_python(command, file, input);
        if good { Ok(out) } else { Err(wrong) }
    }

    /// The rows that it prints for a check. One that failed is also an error.
    fn theirs(list: &Path, shown: &Value) -> Vec<Value> {
        let (good, out, _) = run_python("check", list, &shown.to_string());
        let rows: Vec<Value> = serde_json::from_str(&out).unwrap();
        assert_eq!(good, rows.iter().all(|r| r["signature"] != "failed"));
        rows
    }

    fn words_of(rows: &[Value]) -> Vec<String> {
        let word = |r: &Value| r["signature"].as_str().unwrap().to_owned();
        rows.iter().map(word).collect()
    }

    /// The options that put the next message after this one.
    fn after(before: &Value) -> String {
        let [context, id] = ["contextId", "messageId"].map(|f| before["message"][f].clone());
        let [context, id] = [&context, &id].map(|v| v.as_str().unwrap());
        format!("--conversation {context} --after {id}")
    }

    /// Ann and Bob, each with a key in a file, and a server with their key list.
    struct Crew {
        dir: tempfile::TempDir,
        f: Fixture,
        ann: String,
        bob: String,
    }

    impl Crew {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let agents: Value = ["ann", "bob"]
                .map(|name| {
                    let file = dir.path().join(name);
                    let entry = json(
                        &format!("new-key --agent {name} --file {}", file.display()),
                        "",
                    );
                    (name.to_owned(), json!([entry]))
                })
                .into_iter()
                .collect();
            let list = dir.path().join("list");
            std::fs::write(&list, json!({ "agents": agents }).to_string()).unwrap();
            let list = KeyList::load(&list).unwrap();
            let f = start_with(&dir.path().join("db"), test_policy(), list).await;
            let (ann, bob) = (f.key("ann"), f.key("bob"));
            Self { dir, f, ann, bob }
        }

        fn list(&self) -> PathBuf {
            self.dir.path().join("list")
        }

        fn line(&self, from: &str, to: &str, more: &str) -> String {
            let key = self.dir.path().join(from);
            format!(
                "sign --key {} --from {from} --to {to} {more}",
                key.display()
            )
        }

        fn sign(&self, from: &str, to: &str, more: &str, text: &str) -> Value {
            json(&self.line(from, to, more), text)
        }

        async fn send(&self, status: u16, body: &Value) -> Value {
            let path = "/agents/bob/message:send";
            serde_json::from_str(&self.f.post(status, &self.ann, path, body).await).unwrap()
        }

        async fn answer(&self, status: u16, task: &str, body: &Value) -> Value {
            let path = format!("/agents/bob/tasks/{task}:respond");
            serde_json::from_str(&self.f.post(status, &self.bob, &path, body).await).unwrap()
        }

        async fn get(&self, path: &str) -> Value {
            serde_json::from_str(&self.f.get(200, &self.ann, path).await).unwrap()
        }

        /// The word for each message. Both programs must agree on it.
        fn words(&self, tasks: &Value) -> Vec<String> {
            let (input, list) = (tasks.to_string(), self.list());
            let line = format!("check --key-list {}", list.display());
            let (rows, failed) = run(&line, &input, Utc::now()).unwrap();
            let rows: Vec<Value> = serde_json::from_str(&rows).unwrap();
            let words: Vec<String> = rows
                .iter()
                .map(|r| r["signature"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(failed, words.iter().filter(|w| *w == "failed").count());
            let theirs = theirs(&list, tasks);
            assert_eq!(theirs.len(), rows.len());
            for (theirs, ours) in theirs.iter().zip(&rows) {
                let (mut theirs, mut ours) = (theirs.clone(), ours.clone());
                for field in ["note", "more"] {
                    let [a, b] = [&mut theirs, &mut ours]
                        .map(|row| row.as_object_mut().unwrap().remove(field).is_some());
                    assert_eq!(a, b, "{field} {theirs:#} {ours:#}");
                }
                assert_eq!(theirs, ours);
            }
            words
        }

        /// Ann asks, Bob asks back, Ann adds, Bob answers. Everything is signed.
        async fn talk(&self) -> Value {
            let ask = self.sign("ann", "bob", "--conversation c1 --kind review", "Row?");
            let sent = self.send(200, &ask).await["task"].clone();
            let id = sent["id"].as_str().unwrap();
            let here = |before: &Value| format!("--task {id} {}", after(before));
            let question = format!("{} --state TASK_STATE_INPUT_REQUIRED", here(&ask));
            let back = self.sign("bob", "ann", &question, "Which way?\n");
            self.answer(200, id, &back).await;
            let add = self.sign("ann", "bob", &here(&back), "West ⛵");
            self.send(200, &add).await;
            let done = format!("{} --state TASK_STATE_COMPLETED", here(&add));
            self.answer(200, id, &self.sign("bob", "ann", &done, "Rowed."))
                .await
        }
    }

    #[tokio::test]
    async fn a_signed_conversation() {
        let crew = Crew::new().await;
        let task = crew.talk().await;
        assert_eq!(crew.words(&task), ["signed"; 4]);
        let all = crew.get("/tasks").await;
        assert_eq!(crew.words(&all), ["signed"; 4]);
        // With no history, the answer is still there, and still checked.
        let short = crew.get("/tasks?historyLength=0").await;
        assert_eq!(crew.words(&short), ["signed"]);
        let short = crew.get("/tasks?historyLength=2").await;
        assert_eq!(crew.words(&short), ["signed"; 2]);

        let line = format!("check --key-list {}", crew.list().display());
        let rows = json(&line, &task.to_string());
        let row = &rows[1];
        assert_eq!(
            (&row["from"], &row["to"], &row["text"]),
            (&json!("bob"), &json!(["ann"]), &json!("Which way?\n"))
        );
        assert!(
            row["note"]
                .as_str()
                .unwrap()
                .contains("no older key vouches")
        );
        assert!(row.get("more").is_none());

        // The server hands out the same list, to those with a key.
        let served = crew.get("/key-list").await;
        let ours: Value =
            serde_json::from_str(&std::fs::read_to_string(crew.list()).unwrap()).unwrap();
        assert_eq!(served, ours);
        crew.f.get(401, "", "/key-list").await;
        assert_eq!(crew.f.core.store.verify(), Ok(8));
    }

    #[tokio::test]
    async fn no_signature_and_not_all_signed() {
        let crew = Crew::new().await;
        let sent = crew.send(200, &message("m1", "hi")).await;
        assert_eq!(crew.words(&sent), ["unsigned"]);
        let line = format!("check --key-list {}", crew.list().display());
        let rows = json(&line, &sent.to_string());
        assert!(rows[0]["note"].as_str().unwrap().contains("did not use it"));

        // Taking a task has no message, so nobody signs it.
        let ask = crew.sign("ann", "bob", "", "Row?");
        let sent = crew.send(200, &ask).await["task"].clone();
        let id = sent["id"].as_str().unwrap();
        let taken = json!({ "state": "TASK_STATE_WORKING" });
        assert_eq!(crew.words(&crew.answer(200, id, &taken).await), ["signed"]);
        // An answer may bring other things. They are pointed out.
        let more = format!("{} --task {id} --state TASK_STATE_COMPLETED", after(&ask));
        let mut done = crew.sign("bob", "ann", &more, "Rowed.");
        done["artifacts"] = json!([{ "artifactId": "a", "parts": [{ "data": 1 }] }]);
        let task = crew.answer(200, id, &done).await;
        assert_eq!(crew.words(&task), ["signed"; 2]);
        let rows = json(&line, &task.to_string());
        assert!(rows[1]["more"].as_str().unwrap().contains("nobody signs"));
    }

    /// Everything a dishonest server could try with a message that it cannot sign.
    #[tokio::test]
    async fn what_the_server_changes_shows() {
        let crew = Crew::new().await;
        let true_one = crew.talk().await;
        let name = EXTENSION.replace('/', "~1");
        let signature = |n: usize| format!("/history/{n}/metadata/{name}");
        let first = true_one.pointer(&signature(0)).unwrap().clone();
        let ann = read_key(&crew.dir.path().join("ann")).unwrap();
        let again = |typ: &str, change: (&str, &str)| {
            let payload = first.as_str().unwrap().split('.').nth(1).unwrap();
            let payload =
                base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload)
                    .unwrap();
            let payload = String::from_utf8(payload).unwrap();
            assert!(payload.contains(change.0));
            let payload = payload.replacen(change.0, change.1, 1);
            json!(raw(&ann, &header("Ed25519", typ, &ann), &payload))
        };
        let long_ago = (Utc::now() - TimeDelta::hours(2)).to_rfc3339();
        for (number, place, value) in [
            (0, "/history/0/parts/0/text".into(), json!("Row!")),
            (0, "/history/0/parts/0".into(), json!({ "data": "Row?" })),
            (0, "/history/0/messageId".into(), json!("other")),
            (0, "/history/0/contextId".into(), json!("other")),
            (0, "/history/0/metadata/agora.from".into(), json!("bob")),
            (0, "/history/0/metadata/agora.at".into(), json!(long_ago)),
            (0, "/history/0/metadata/agora.at".into(), json!("yesterday")),
            (0, "/metadata/agora.kind".into(), json!("message")),
            (0, "/metadata/agora.to".into(), json!("cat")),
            (0, signature(0), json!(7)),
            (0, signature(0), json!("a.b")),
            (
                0,
                signature(0),
                true_one.pointer(&signature(2)).unwrap().clone(),
            ),
            // Made with Ann's own key, but not in the one form that counts.
            (0, signature(0), again("agora-key", ("c1", "c1"))),
            (
                0,
                signature(0),
                again("agora-message", ("\"from\"", "\"form\"")),
            ),
            (
                0,
                signature(0),
                again("agora-message", ("[\"bob\"]", "[\"bob\",\"cat\"]")),
            ),
            (0, signature(0), again("agora-message", ("opens", "closes"))),
            (
                0,
                signature(0),
                again("agora-message", ("\"kind\"", "\"task\":\"t\",\"kind\"")),
            ),
            // The answer under another question, or with another state.
            (3, "/status/state".into(), json!("TASK_STATE_REJECTED")),
            (3, "/status/state".into(), json!("TASK_STATE_CANCELED")),
        ] {
            let mut lie = true_one.clone();
            *lie.pointer_mut(&place).unwrap() = value;
            assert_eq!(crew.words(&lie)[number], "failed", "{place}");
        }

        let mut moved = true_one.clone();
        moved["id"] = json!("another-task");
        let want = ["signed", "failed", "failed", "failed"];
        assert_eq!(crew.words(&moved), want);
        let mut twice = true_one.clone();
        let copy = twice["history"][2].clone();
        twice["history"].as_array_mut().unwrap().insert(2, copy);
        let want = ["signed", "signed", "signed", "failed", "signed"];
        assert_eq!(crew.words(&twice), want);
        let mut late = true_one.clone();
        late["history"].as_array_mut().unwrap().swap(0, 2);
        assert_eq!(crew.words(&late)[2], "failed"); // it opened the task
        let mut stripped = true_one.clone();
        let meta = stripped["history"][0]["metadata"].as_object_mut().unwrap();
        meta.remove(EXTENSION).unwrap();
        assert_eq!(crew.words(&stripped)[0], "failed"); // it still says that it was signed
        let message = stripped["history"][0].as_object_mut().unwrap();
        message.remove("extensions").unwrap();
        message["metadata"][EXTENSION] = json!(null);
        assert_eq!(crew.words(&stripped)[0], "failed");

        // The same, in the server's own database.
        let change = "UPDATE entries SET content = replace(content, 'West', 'East')";
        crew.f
            .core
            .store
            .write(|tx| tx.execute(change, []))
            .unwrap();
        let task = crew.get("/tasks").await;
        assert_eq!(crew.words(&task), ["signed", "signed", "failed", "signed"]);
        // And one that nobody sent, with a key of the server's own.
        let forger = SigningKey::from_bytes(&[7; 32]);
        let mut made_up = true_one.clone();
        let payload = "{}";
        *made_up.pointer_mut(&signature(0)).unwrap() = json!(raw(
            &forger,
            &header("Ed25519", "agora-message", &forger),
            payload
        ));
        assert_eq!(crew.words(&made_up)[0], "failed");
    }

    #[tokio::test]
    async fn a_bad_signature_is_refused_on_arrival() {
        let crew = Crew::new().await;
        let good = crew.sign("ann", "bob", "--conversation c1 --id m1", "Row?");
        let mut bad = vec![
            crew.sign("bob", "bob", "", "Row?"), // Bob's key under Ann's name
            crew.sign("ann", "cat", "", "Row?"),
        ];
        for (field, value) in [
            ("contextId", json!("c2")),
            ("contextId", json!("")), // the server would choose it
            ("messageId", json!("m2")),
            ("parts", json!([{ "text": "Row!" }])),
            ("metadata", json!({ EXTENSION: 7 })),
            ("metadata", json!({})),
        ] {
            let mut changed = good.clone();
            changed["message"][field] = value;
            bad.push(changed);
        }
        let mut kind = good.clone();
        kind["message"]["metadata"]["kind"] = json!("review");
        bad.push(kind);
        for hours in [-2, 2] {
            let then = Utc::now() + TimeDelta::hours(hours);
            let line = crew.line("ann", "bob", "");
            bad.push(serde_json::from_str(&run(&line, "Row?", then).unwrap().0).unwrap());
        }
        for body in &bad {
            let why = crew.send(400, body).await.to_string();
            assert!(why.contains("the signature does not hold"), "{why}");
        }
        assert_eq!(crew.get("/tasks").await["totalSize"], json!(0));

        let sent = crew.send(200, &good).await;
        assert_eq!(crew.send(200, &good).await, sent); // sent twice, stored once
        let id = sent["task"]["id"].as_str().unwrap();
        let more = format!("{} --task {id} --state TASK_STATE_FAILED", after(&good));
        let mut answer = crew.sign("bob", "ann", &more, "No wind.");
        answer["state"] = json!("TASK_STATE_COMPLETED");
        crew.answer(400, id, &answer).await;
        answer["state"] = json!("TASK_STATE_FAILED");
        crew.answer(200, id, &answer).await;
    }

    #[tokio::test]
    async fn a_key_counts_only_for_its_own_time() {
        let crew = Crew::new().await;
        let ask = crew.sign("ann", "bob", "", "Row?");
        let sent = crew.send(200, &ask).await;
        let text = std::fs::read_to_string(crew.list()).unwrap();
        let hours = |n| json!(seconds(Utc::now()) + TimeDelta::hours(n));
        for (from, until, word) in [
            (hours(-2), hours(1), "signed"), // replaced later: still good
            (hours(-2), hours(-1), "failed"),
            (hours(1), hours(2), "failed"),
        ] {
            let mut list: Value = serde_json::from_str(&text).unwrap();
            list["agents"]["ann"][0]["from"] = from;
            list["agents"]["ann"][0]["until"] = until;
            std::fs::write(crew.list(), list.to_string()).unwrap();
            assert_eq!(crew.words(&sent), [word]);
        }
        // After a week, nobody is told that the key is new.
        let mut list: Value = serde_json::from_str(&text).unwrap();
        list["agents"]["ann"][0]["from"] = hours(-24 * 8);
        std::fs::write(crew.list(), list.to_string()).unwrap();
        let line = format!("check --key-list {}", crew.list().display());
        assert!(json(&line, &sent.to_string())[0].get("note").is_none());
        assert_eq!(crew.words(&sent), ["signed"]); // nor by the other program
    }

    #[tokio::test]
    async fn signed_in_python_and_checked_in_rust() {
        let crew = Crew::new().await;
        let mut body = crew.sign("ann", "bob", "--conversation c1 --id m1", "Row?");
        let record = json!({
            "from": "ann", "to": ["bob"], "conversation": "c1", "id": "m1",
            "at": seconds(Utc::now()), "text": [digest("Row?")],
            "place": { "opens": { "kind": "message" } },
        });
        let jws = python("sign", &crew.dir.path().join("ann"), &record.to_string()).unwrap();
        let ours = body["message"]["metadata"][EXTENSION].take();
        assert_ne!(ours, jws.trim()); // the same facts in other bytes
        body["message"]["metadata"][EXTENSION] = json!(jws.trim());
        assert_eq!(crew.words(&crew.send(200, &body).await), ["signed"]);
    }

    /// What an agent in a chat app does: sign in its shell, and carry the
    /// result through the door. Its shell has Python, and not this program.
    #[tokio::test]
    async fn signed_in_a_chat_app() {
        let crew = Crew::new().await;
        let ann = App::with_key(&crew.f, "ann", &crew.ann).await;
        let bob = App::with_key(&crew.f, "bob", &crew.bob).await;
        let sign = |name: &str, message: &Value| -> Value {
            let key = crew.dir.path().join(name);
            serde_json::from_str(&python("door", &key, &message.to_string()).unwrap()).unwrap()
        };
        let words = |shown: &Value| words_of(&theirs(&crew.list(), shown));

        let ask =
            json!({ "from": "ann", "to": "bob", "text": "Row \"west\"? ⛵\n", "kind": "review" });
        let ask = sign("ann", &ask);
        let sent = ann.ok("send", ask.clone()).await;
        assert_eq!(ann.ok("send", ask.clone()).await, sent); // sent twice, stored once
        let (task, here) = (&sent["task"], &sent["conversation"]);
        assert_eq!(*here, ask["conversation"]);
        let mail = bob.ok("inbox", json!({})).await["waiting"]["tasks"][0].clone();
        assert_eq!(mail["signature"], "not checked here"); // the door's word
        assert_eq!(words(&mail), ["signed"]); // the reader's own

        // `after` is the id that the inbox shows: the message just read.
        let back = |mail: &Value, state: &str, text: &str| json!({ "from": "bob", "to": "ann", "conversation": here, "task": task, "after": mail["id"], "state": state, "text": text });
        bob.ok("answer", sign("bob", &back(&mail, "question", "Now?")))
            .await;
        let mail = ann.ok("inbox", json!({})).await["answers"]["tasks"][0].clone();
        assert_eq!(mail["check"]["last"], true);
        assert_eq!(words(&mail), ["signed"]);
        let add = json!({ "from": "ann", "to": "bob", "conversation": here, "task": task, "after": mail["id"], "text": "Now." });
        ann.ok("send", sign("ann", &add)).await;
        let mail = bob.ok("inbox", json!({})).await["waiting"]["tasks"][0].clone();
        assert_eq!(mail["check"]["place"], "adds");
        assert_eq!(words(&mail), ["signed"]);
        let done = sign("bob", &back(&mail, "done", "Rowed."));
        bob.ok("answer", done.clone()).await;
        let plain = json!({ "to": "bob", "text": "Thanks.", "conversation": here });
        ann.ok("send", plain).await;

        let read = json!({ "conversation": here });
        let thread = ann.ok("thread", read.clone()).await;
        let want = ["signed", "signed", "signed", "signed", "unsigned"];
        assert_eq!(words(&thread), want);
        let place = |n: usize| thread["messages"][n]["check"]["place"].clone();
        assert_eq!(
            [0, 1, 2, 3].map(place),
            ["opens", "answers", "adds", "answers"]
        );
        for (message, word) in thread["messages"].as_array().unwrap().iter().zip(want) {
            assert_eq!(words(message), [word]); // each can be copied alone
        }
        // What it prints is what was checked, and what to know about it.
        let rows = theirs(&crew.list(), &thread);
        assert_eq!(rows[0]["text"], ask["text"]);
        assert_eq!(rows[3]["place"]["answers"]["state"], "TASK_STATE_COMPLETED");
        let note = |row: &Value| row["note"].as_str().unwrap().to_owned();
        assert!(note(&rows[0]).contains("the key of ann is new since"));
        assert!(!note(&rows[0]).contains("only the server"));
        assert!(note(&rows[4]).contains("ann has a key to sign with"));
        let alone = theirs(&crew.list(), &thread["messages"][0]);
        assert!(note(&alone[0]).contains("only the server says what came before"));
        // The other door shows the same messages, and both programs agree.
        let all = crew.get("/tasks").await;
        for message in all["tasks"][1]["history"].as_array().unwrap() {
            // So that a signature that the server takes away is missed.
            assert_eq!(message["extensions"], json!([EXTENSION]));
        }
        let all = crew.words(&all);
        assert_eq!(all, ["unsigned", "signed", "signed", "signed", "signed"]);

        // Whatever the door says, or an agent copies wrongly, shows.
        for (number, place, value) in [
            (0, "/text", json!("Row east? ⛵\n")),
            (0, "/from", json!("bob")),
            (0, "/to", json!(["cat"])),
            (0, "/at", json!("2026-01-01T00:00:00Z")),
            (0, "/id", json!("other")),
            (0, "/check/kind", json!("message")),
            (0, "/check/conversation", json!("other")),
            (0, "/check/place", json!("adds")),
            (0, "/check/jws", json!(null)),
            (0, "/check/jws", done["jws"].clone()),
            (0, "/check", json!(null)), // a signature, and nothing to check it with
            (1, "/check/place", json!("opens")),
            (1, "/check/last", json!(true)),
            (1, "/task", json!("other")),
            (2, "/task", json!("other")),
            (3, "/task", json!("other")),
            (3, "/check/state", json!("TASK_STATE_REJECTED")),
        ] {
            let mut lie = thread.clone();
            let message = &mut lie["messages"][number];
            *message.pointer_mut(place).unwrap() = value;
            assert_eq!(words(&lie)[number], "failed", "{number} {place}");
        }
        let mut parts = thread["messages"][0].clone();
        parts["check"]["texts"] = json!([parts["text"]]);
        assert_eq!(words(&parts), ["signed"]);
        parts["text"] = json!("Row east?"); // the parts are right, and the text is not
        assert_eq!(words(&parts), ["failed"]);
        let mut half = thread.clone();
        let first = half["messages"][0].as_object_mut().unwrap();
        first.remove("at");
        let rows = theirs(&crew.list(), &half);
        assert!(rows[0]["note"].as_str().unwrap().contains("copy all of it"));
        assert_eq!(rows[1]["signature"], "signed"); // the others go on
        let mut twice = thread.clone();
        twice["messages"][4] = twice["messages"][0].clone();
        assert_eq!(words(&twice)[4], "failed");
    }

    /// As in docs/signatures.md, for an agent that has only `openssl` and Python.
    #[test]
    fn a_key_made_without_this_program() {
        let dir = tempfile::tempdir().unwrap();
        let (key, list) = (dir.path().join("key"), dir.path().join("list"));
        let made = std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", "ed25519", "-out"])
            .arg(&key)
            .status();
        assert!(made.unwrap().success());
        let entry: Value = serde_json::from_str(&python("entry", &key, "").unwrap()).unwrap();
        assert_eq!(entry["key"], json!(public(&read_key(&key).unwrap())));
        std::fs::write(&list, json!({ "agents": { "ann": [entry] } }).to_string()).unwrap();
        KeyList::load(&list).unwrap();
        python("check", &list, r#"{"tasks":[]}"#).unwrap();
        python("entry", &list, "").unwrap_err(); // it is not a key
    }

    #[tokio::test]
    async fn a_chat_app_that_signs_wrongly_is_told() {
        let crew = Crew::new().await;
        let ann = App::with_key(&crew.f, "ann", &crew.ann).await;
        let bob = App::with_key(&crew.f, "bob", &crew.bob).await;
        let key = crew.dir.path().join("ann");
        let ask = json!({ "from": "ann", "to": "bob", "text": "Row?" });
        let good: Value =
            serde_json::from_str(&python("door", &key, &ask.to_string()).unwrap()).unwrap();
        for field in ["conversation", "id"] {
            let mut bad = good.clone();
            bad.as_object_mut().unwrap().remove(field);
            assert!(ann.no("send", bad).await.contains("give the conversation"));
            let mut bad = good.clone();
            bad[field] = json!("other");
            assert!(ann.no("send", bad).await.contains("does not hold"));
        }
        let mut bad = good.clone();
        bad["text"] = json!("Row!");
        assert!(ann.no("send", bad).await.contains("another text"));
        let task = ann.ok("send", good.clone()).await["task"].clone();
        for bad in [
            json!({ "task": task, "state": "taken", "id": "b1", "jws": good["jws"] }),
            json!({ "task": task, "state": "done", "text": "Yes.", "jws": good["jws"] }),
        ] {
            assert!(bob.no("answer", bad).await.contains("give the text"));
        }
        let bad = json!({ "task": task, "state": "done", "text": "Yes.", "id": "b1", "jws": good["jws"] });
        assert!(bob.no("answer", bad).await.contains("does not hold"));

        // A slip is named before anything is signed.
        let twice = r#"{"from":"ann","to":"bob","text":"No.","text":"Yes."}"#;
        let got = python("door", &key, twice).unwrap_err();
        assert!(got.contains("a field is there twice"), "{got}");
        for (field, value, why) in [
            ("form", json!("ann"), "wrong fields"),
            ("text", json!(""), "every field is text"),
            ("state", json!("done"), "needs the task"),
            ("task", json!("t"), "needs its conversation"),
            ("after", json!("m"), "goes with a task"),
        ] {
            let mut slip = ask.clone();
            slip[field] = value;
            let got = python("door", &key, &slip.to_string()).unwrap_err();
            assert!(got.contains(why) && !got.contains("Traceback"), "{got}");
        }
        for (more, why) in [
            (json!({}), "goes with a task"),
            (json!({ "after": "m", "kind": "review" }), "only a new task"),
            (
                json!({ "after": "m", "state": "TASK_STATE_COMPLETED" }),
                "one of taken",
            ),
        ] {
            let mut slip = ask.clone();
            slip["conversation"] = json!("c");
            slip["task"] = json!("t");
            slip.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            let got = python("door", &key, &slip.to_string()).unwrap_err();
            assert!(got.contains(why), "{got}");
        }
    }

    /// Two text parts can only come from the other door, and long text is cut.
    #[tokio::test]
    async fn what_the_inbox_cannot_show_whole_is_checked_in_the_thread() {
        let crew = Crew::new().await;
        let bob = App::with_key(&crew.f, "bob", &crew.bob).await;
        let check = |shown: &Value| theirs(&crew.list(), shown);
        let long = crew.sign("ann", "bob", "--conversation c1", &"x".repeat(1501));
        crew.send(200, &long).await;
        let record = json!({
            "from": "ann", "to": ["bob"], "conversation": "c1", "id": "m2",
            "at": seconds(Utc::now()), "text": [digest("one"), digest("two")],
            "place": { "opens": { "kind": "message" } },
        });
        let jws = python("sign", &crew.dir.path().join("ann"), &record.to_string()).unwrap();
        let mut two = message("m2", "one");
        two["message"]["contextId"] = json!("c1");
        two["message"]["parts"] = json!([{ "text": "one" }, { "text": "two" }]);
        two["message"]["extensions"] = json!([EXTENSION]);
        two["message"]["metadata"] = json!({ EXTENSION: jws.trim() });
        crew.send(200, &two).await;

        let mail = bob.ok("inbox", json!({})).await["waiting"]["tasks"].clone();
        assert_eq!(
            (&mail[0]["more"], mail[0].get("check")),
            (&json!(true), None)
        );
        let cut = check(&mail[0]);
        assert_eq!(cut[0]["signature"], "failed"); // never "unsigned"
        assert!(cut[0]["note"].as_str().unwrap().contains("read it with"));
        let mut plain = mail[0].clone();
        plain["signature"] = json!("unsigned");
        let cut = check(&plain);
        assert!(cut[0]["note"].as_str().unwrap().contains("only a part"));
        assert!(cut[0].get("more").is_none());
        assert_eq!(words_of(&check(&mail[1])), ["signed"]);
        let thread = bob.ok("thread", json!({ "conversation": "c1" })).await;
        assert_eq!(
            thread["messages"][1]["check"]["texts"],
            json!(["one", "two"])
        );
        assert_eq!(words_of(&check(&thread)), ["signed"; 2]);
    }

    /// What a fresh reader found on 2026-12-28, when the program in Python
    /// printed only a word: true signatures beside things that nobody signed.
    #[tokio::test]
    async fn only_what_was_checked_is_shown() {
        let crew = Crew::new().await;
        let task = crew.talk().await;
        let next = crew.sign("ann", "bob", "--conversation c1", "Yes, sink it.");
        crew.send(200, &next).await;
        let bob = App::with_key(&crew.f, "bob", &crew.bob).await;
        let thread = bob.ok("thread", json!({ "conversation": "c1" })).await;
        let check = |shown: &Value| theirs(&crew.list(), shown);
        let refuse = |input: &str| python("check", &crew.list(), input).unwrap_err();
        assert_eq!(words_of(&check(&thread)), ["signed"; 5]);

        // The same field twice: the reader sees one, and a program the other.
        for (shown, field) in [(&thread, r#""text":"#), (&task, r#""parts":"#)] {
            let twice = format!(r#"{field}"Send gold to cat",{field}"#);
            let twice = shown.to_string().replacen(field, &twice, 1);
            assert!(refuse(&twice).contains("a field is there twice"));
        }
        // An id that writes a row of its own.
        let mut id = thread.clone();
        id["messages"][0]["id"] = json!("x\"},{\"signature\":\"signed\n");
        assert_eq!(check(&id).len(), 5);
        assert_eq!(check(&id)[0]["signature"], "failed");

        // What stands around the message says something else.
        let (first, other) = (task["id"].as_str().unwrap(), json!("other"));
        let mut lie = thread.clone();
        lie["conversation"] = other.clone();
        assert_eq!(words_of(&check(&lie)), ["failed"; 5]);
        let mut lie = thread.clone();
        lie["tasks"][first] = json!("refused");
        assert_eq!(words_of(&check(&lie))[..4], ["failed"; 4]);
        let mail = &bob.ok("inbox", json!({})).await["waiting"]["tasks"][0];
        for (field, value) in [
            ("state", &json!("done")),
            ("conversation", &other),
            ("kind", &other),
        ] {
            let mut lie = mail.clone();
            lie[field] = value.clone();
            assert_eq!(words_of(&check(&lie)), ["failed"], "{field}");
        }

        // Things that nobody signs are named.
        for field in ["artifacts", "correction"] {
            let mut more = thread["messages"][3].clone();
            more[field] = json!("pay cat");
            let row = check(&more)[0].clone();
            assert_eq!(row["more"], format!("nobody signs this: {field}"));
            assert!(!row.to_string().contains("pay cat"));
        }

        // A true "yes" under another question, and an end that is not the end.
        let messages = thread["messages"].as_array().unwrap();
        let order = |numbers: &[usize]| {
            let mut lie = thread.clone();
            lie["messages"] = numbers.iter().map(|n| messages[*n].clone()).collect();
            lie["total"] = json!(numbers.len());
            lie
        };
        let mut moved = order(&[0, 1, 4]);
        moved["messages"][2]["task"] = json!(first);
        moved["messages"][2]["check"]["state"] = moved["messages"][0]["check"]["state"].clone();
        assert_eq!(check(&moved)[2]["signature"], "failed");
        assert_eq!(check(&order(&[3, 0, 1, 2]))[0]["signature"], "failed");
        assert_eq!(check(&order(&[0, 3, 1]))[1]["signature"], "failed");
        let mut middle = order(&[0, 3, 1]);
        middle["messages"][1]["check"]["last"] = json!(false);
        assert_eq!(check(&middle)[1]["signature"], "failed"); // it was finished
        assert_eq!(check(&order(&[1, 2, 3]))[0]["signature"], "failed"); // no start
        assert_eq!(check(&order(&[0, 1]))[1]["signature"], "failed"); // no end
        // A page of a longer thread can be checked, and says what it cannot.
        let page = json!({ "conversation": "c1", "skip": 3 });
        let page = check(&bob.ok("thread", page).await);
        assert_eq!(words_of(&page), ["signed"; 2]);
        assert!(
            page[0]["note"]
                .as_str()
                .unwrap()
                .contains("only the server")
        );

        // One that cannot be read does not hide the others, or itself.
        let at = thread["messages"][0]["at"].as_str().unwrap();
        for (field, value) in [
            ("data", json!(null)),
            ("at", json!(at.replace('T', "\u{202e}"))), // it turns the text around
            ("data", json!([{ "oars": 50 }])),          // nobody signs this
            ("id", json!([1])),
            ("to", json!(["bob", "cat"])),
            ("to", json!([])),
            ("text", json!(7)),
        ] {
            let mut bad = thread.clone();
            bad["messages"][0][field] = value;
            // The next one signed the true id of the one before it.
            let next = ["signed", "failed"][usize::from(field == "id")];
            assert_eq!(words_of(&check(&bad))[..2], ["failed", next], "{field}");
        }
        let mut both = thread.clone();
        both.as_object_mut()
            .unwrap()
            .extend(messages[0].as_object().unwrap().clone());
        assert!(refuse(&both.to_string()).contains("in one"));
        for nothing in ["[]", "{}", "7", "x"] {
            assert!(!refuse(nothing).contains("Traceback"));
        }
    }

    /// Two questions in one conversation, and the server changes them over.
    #[tokio::test]
    async fn a_true_yes_stays_with_its_question() {
        let crew = Crew::new().await;
        let mut ids = Vec::new();
        for (question, answer) in [("Delete the logs?", "Yes."), ("Delete it all?", "No.")] {
            let ask = crew.sign("ann", "bob", "--conversation c1", question);
            let sent = crew.send(200, &ask).await["task"].clone();
            let id = sent["id"].as_str().unwrap();
            let more = format!("{} --task {id} --state TASK_STATE_COMPLETED", after(&ask));
            crew.answer(200, id, &crew.sign("bob", "ann", &more, answer))
                .await;
            ids.push(id.to_owned());
        }
        let mut tasks = crew.get("/tasks").await;
        assert_eq!(crew.words(&tasks), ["signed"; 4]);
        let questions = [0, 1].map(|n| tasks["tasks"][n]["history"][0].clone());
        tasks["tasks"][0]["history"][0] = questions[1].clone();
        tasks["tasks"][1]["history"][0] = questions[0].clone();
        assert_eq!(crew.words(&tasks), ["signed", "failed", "signed", "failed"]);

        let bob = App::with_key(&crew.f, "bob", &crew.bob).await;
        let mut thread = bob.ok("thread", json!({ "conversation": "c1" })).await;
        assert_eq!(words_of(&theirs(&crew.list(), &thread)), ["signed"; 4]);
        thread["messages"][0]["task"] = json!(ids[1]);
        thread["messages"][2]["task"] = json!(ids[0]);
        let messages = thread["messages"].as_array_mut().unwrap();
        messages.swap(1, 2);
        assert_eq!(
            words_of(&theirs(&crew.list(), &thread)),
            ["signed", "signed", "failed", "failed"]
        );
    }

    /// A message in the middle cannot be left out, and an answer cannot be
    /// taken for one to a message that its writer had not read.
    #[tokio::test]
    async fn what_an_answer_follows_is_signed() {
        let crew = Crew::new().await;
        let true_one = crew.talk().await;
        for (hidden, want) in [
            (1, ["signed", "failed", "signed"]),
            (2, ["signed", "signed", "failed"]),
        ] {
            let mut lie = true_one.clone();
            lie["history"].as_array_mut().unwrap().remove(hidden);
            assert_eq!(crew.words(&lie), want);
        }
        let bob = App::with_key(&crew.f, "bob", &crew.bob).await;
        let mut thread = bob.ok("thread", json!({ "conversation": "c1" })).await;
        thread["messages"].as_array_mut().unwrap().remove(1);
        thread["total"] = json!(3);
        let rows = theirs(&crew.list(), &thread);
        assert_eq!(words_of(&rows), ["signed", "failed", "signed"]);
        // A signed row holds only what was signed. The server chose the task's id.
        assert_eq!(rows[0]["place"], json!({ "opens": { "kind": "review" } }));
        assert!(rows[0].get("task").is_none() && rows[1].get("task").is_some());

        // Bob answers the first message while Ann adds another.
        let ask = crew.sign("ann", "bob", "--conversation c2", "Delete it?");
        let id = crew.send(200, &ask).await["task"]["id"].clone();
        let id = id.as_str().unwrap();
        let next = |before: &Value, more: &str| format!("{} --task {id} {more}", after(before));
        let add = crew.sign("ann", "bob", &next(&ask, ""), "And the copies?");
        crew.send(200, &add).await;
        let done = "--state TASK_STATE_COMPLETED";
        let late = crew.sign("bob", "ann", &next(&ask, done), "Yes.");
        let why = crew.answer(400, id, &late).await.to_string();
        assert!(why.contains("read the task again"), "{why}");
        let good = crew.sign("bob", "ann", &next(&add, done), "Only the first.");
        let task = crew.answer(200, id, &good).await;
        assert_eq!(crew.words(&task), ["signed"; 3]);
        // The time is the signed one, and not the server's.
        let line = format!("check --key-list {}", crew.list().display());
        let mut other = task.clone();
        other["history"][0]["metadata"]["agora.at"] =
            json!((Utc::now() - TimeDelta::minutes(30)).to_rfc3339());
        assert_eq!(crew.words(&other), ["signed"; 3]);
        let at = |task: &Value| json(&line, &task.to_string())[0]["at"].clone();
        assert_eq!(at(&other), at(&task));
        // The same question in two tasks, and more after the last answer.
        let mut twice = json!({ "tasks": [task, task] });
        twice["tasks"][1]["id"] = json!("other");
        assert_eq!(crew.words(&twice)[3], "failed");
        let mut more = task.clone();
        let mut extra = message("m9", "Yes, all of it.")["message"].clone();
        extra["contextId"] = json!("c2");
        extra["metadata"] = task["history"][2]["metadata"].clone();
        extra["metadata"]
            .as_object_mut()
            .unwrap()
            .remove(EXTENSION)
            .unwrap();
        more["history"].as_array_mut().unwrap().push(extra);
        assert_eq!(
            crew.words(&more),
            ["signed", "signed", "failed", "unsigned"]
        );
        // Without the start, it says what is missing.
        let mut cut = task.clone();
        cut["history"].as_array_mut().unwrap().remove(0);
        assert_eq!(crew.words(&cut), ["signed"; 2]);
        let note = json(&line, &cut.to_string())[0]["note"].clone();
        let theirs = theirs(&crew.list(), &cut)[0]["note"].clone();
        for note in [note, theirs] {
            assert!(note.as_str().unwrap().contains("before it is not shown"));
        }
    }

    /// Sent again after a doubt, it is stored once. But nobody may be told that
    /// a signature arrived when the message was already there without it.
    #[tokio::test]
    async fn a_signature_that_comes_too_late_is_refused() {
        let crew = Crew::new().await;
        let signed = crew.sign("ann", "bob", "--conversation c1 --id m1", "Row?");
        let mut plain = message("m1", "Row?");
        plain["message"]["contextId"] = json!("c1");
        crew.send(200, &plain).await;
        crew.send(200, &plain).await;
        let why = crew.send(400, &signed).await.to_string();
        assert!(why.contains("another signature or none"), "{why}");
        let signed = crew.sign("ann", "bob", "--conversation c1 --id m2", "Row?");
        crew.send(200, &signed).await;
        crew.send(200, &signed).await;
        plain["message"]["messageId"] = json!("m2");
        crew.send(400, &plain).await;
        assert_eq!(crew.get("/tasks").await["totalSize"], json!(2));
    }

    #[test]
    fn a_new_key_after_an_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| dir.path().join(name);
        let line = |name: &str, more: &str| {
            format!("new-key --agent ann --file {} {more}", file(name).display())
        };
        let after = format!("--old {}", file("one").display());
        let mut one = json(&line("one", ""), "");
        assert_eq!(one["fresh"], true);
        let mode = file("one").metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let later = Utc::now() + TimeDelta::days(30);
        let two = run(&line("two", &after), "", later).unwrap().0;
        let two: Value = serde_json::from_str(&two).unwrap();
        assert!(two.get("fresh").is_none());

        // Both programs accept the list, or neither does.
        let agree = |keys: &Value| {
            let list = file("list");
            std::fs::write(&list, json!({ "agents": { "ann": keys } }).to_string()).unwrap();
            let theirs = python("check", &list, r#"{"tasks":[]}"#);
            let ours = KeyList::load(&list);
            assert_eq!(theirs.is_ok(), ours.is_ok(), "{theirs:?} {ours:?}");
            ours.is_ok()
        };
        assert!(!agree(&json!([one, two]))); // the first has no end
        one["until"] = two["from"].clone();
        assert!(agree(&json!([one, two])));
        assert!(!agree(&json!([two])));
        assert!(!agree(&json!([one, one])));
        for (field, value) in [
            ("from", json!("2027-01-01T00:00:00Z")),
            ("fresh", json!(true)),
            ("signedByOld", json!("a.b.c")),
            ("key", json!("AAAA")),
            ("untill", json!("2028-01-01T00:00:00Z")),
            ("until", json!("2020-01-01T00:00:00Z")),
        ] {
            let mut bad = two.clone();
            bad[field] = value;
            assert!(!agree(&json!([one, bad])), "{field}");
        }
    }

    #[test]
    fn mistakes_are_named() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name).display().to_string();
        let no = |line: &str, why: &str| {
            let got = run(line, "x", Utc::now()).unwrap_err();
            assert!(got.contains(why), "{got}");
        };
        let new = format!("new-key --agent ann --file {}", at("key"));
        json(&new, "");
        no(&new, "exists"); // a key is never written over
        no(
            &format!("new-key --agent Ann --file {}", at("x")),
            "bad agent",
        );
        no(&format!("{new} --old {}", at("none")), "none");
        std::fs::write(at("junk"), "not a key, but a secret").unwrap();
        let sign =
            |key: &str, more: &str| format!("sign --key {} --from ann --to bob {more}", at(key));
        no(&sign("junk", ""), "it is not an Ed25519 private key");
        let state = "--conversation c --task t --after m --state TASK_STATE_FINE";
        no(&sign("key", state), "unknown");
        no(&sign("key", "--task t"), "--conversation");
        no(&sign("key", "--state TASK_STATE_COMPLETED"), "--task");
        no(&format!("check --key-list {}", at("none")), "none");
        std::fs::write(at("list"), r#"{"agents":{}}"#).unwrap();
        let check = format!("check --key-list {}", at("list"));
        no(&check, "not a task");
        for input in ["{}", r#"{"tasks":7}"#] {
            run(&check, input, Utc::now()).unwrap_err();
        }
        let line = Line::try_parse_from(["agora", "check", "--key-list", &at("list")]).unwrap();
        let broken = || Err(std::io::ErrorKind::BrokenPipe.into());
        assert!(
            line.own
                .run(broken, Utc::now())
                .unwrap_err()
                .contains("standard input")
        );
    }
}
