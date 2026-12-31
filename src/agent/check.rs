//! Checking: what a reader may rely on, message by message.

use super::{fact, said, so_far};
use crate::signature::{KeyList, Place, Record, Seen, Shown, moment, once};
use a2a::Task;
use serde_json::{Value, json};
use std::collections::HashSet;

/// The tasks in what the server returned: one task, or a list.
pub fn read_tasks(input: &str) -> Result<Vec<Task>, String> {
    let not = "this is not a task or a list of tasks";
    let wrong = |e: serde_json::Error| format!("{not}: {e}");
    once(input.as_bytes()).map_err(|e| format!("{not}: {e}"))?;
    let input: Value = serde_json::from_str(input).map_err(wrong)?;
    // Another program could take another one of these, and show other words.
    let itself = ["history", "status"];
    let kinds = [
        &["tasks"][..],
        &["task"],
        &itself,
        &["messages"],
        &["signature"],
    ];
    let is = |names: &&[&str]| names.iter().any(|name| input.get(name).is_some());
    if kinds.into_iter().filter(is).count() > 1 {
        return Err(format!("{not}: it is more than one of these"));
    }
    match (input.get("tasks"), input.get("task")) {
        (Some(tasks), _) => serde_json::from_value(tasks.clone()).map_err(wrong),
        (None, one) => serde_json::from_value(one.unwrap_or(&input).clone())
            .map(|task| vec![task])
            .map_err(wrong),
    }
}

/// Whether the server says that there are more tasks than these.
pub fn more_pages(input: &str) -> Result<bool, String> {
    let input: Value = serde_json::from_str(input).map_err(|e| e.to_string())?;
    let next = &input["nextPageToken"];
    Ok(!next.is_null() && next != "")
}

/// Checks every message of these tasks, with one row for each.
pub fn check(list: &KeyList, tasks: &[Task]) -> Vec<Value> {
    let mut seen = HashSet::new();
    let mut rows = vec![];
    for task in tasks {
        // Each time, other messages could be missing.
        let twice = tasks.iter().filter(|t| t.id == task.id).count() > 1;
        rows.extend(check_task(list, task, twice, &mut seen));
    }
    rows
}

/// What the sender signed. Instead of digests, it names the earlier messages,
/// and counts those that are not here.
fn signed_row(record: &Record, earlier: &[a2a::Message], text: &str) -> Value {
    let after = match &record.place {
        Place::Opens { .. } => 0,
        Place::Adds { after, .. } | Place::Answers { after, .. } => after.len(),
    };
    let mut place = json!(record.place);
    for place in place
        .as_object_mut()
        .into_iter()
        .flat_map(|p| p.values_mut())
    {
        place.as_object_mut().and_then(|p| p.remove("after"));
    }
    let mut row = json!({
        "from": record.from,
        "to": record.to,
        "conversation": record.conversation,
        "id": record.id,
        "at": record.at,
        "place": place,
        "text": text,
    });
    if !earlier.is_empty() {
        // An id is only the sender's own, so two senders can have the same.
        let name = |m: &a2a::Message| {
            let from = fact(m.metadata.as_ref(), "from");
            json!({ "from": from, "id": m.message_id })
        };
        row["follows"] = earlier.iter().map(name).collect();
    }
    if after > earlier.len() {
        row["missing"] = json!(after - earlier.len());
    }
    row
}

/// The messages of a task that a reader is shown.
pub fn messages(task: &Task) -> &[a2a::Message] {
    // A caller can ask for no history. The answer is then all there is.
    match task.history.as_deref() {
        None | Some([]) => task.status.message.as_slice(),
        Some(history) => history,
    }
}

fn check_task(
    list: &KeyList,
    task: &Task,
    twice: bool,
    seen: &mut HashSet<(String, String)>,
) -> Vec<Value> {
    let [sender, receiver, kind] = ["from", "to", "kind"].map(|n| fact(task.metadata.as_ref(), n));
    let messages = messages(task);
    let before = said(task);
    let mut whole = false;
    let mut failed = false;
    let row = |(number, message): (usize, &a2a::Message)| {
        let from = fact(message.metadata.as_ref(), "from");
        let answer = from != sender;
        let to = if answer { &sender } else { &receiver };
        let at = fact(message.metadata.as_ref(), "at");
        let (mut shown, mut note, record) = Seen {
            message,
            from: &from,
            to,
            task: &task.id,
            conversation: &task.context_id,
            kind: &kind,
            at: moment(&at),
            before: before.get(..number).unwrap_or_default(),
            whole, // whoever asked for it may have left out the start
            last: number + 1 == messages.len(),
            answer,
            state: &task.status.state,
        }
        .check(list);
        // Signed or not: an answer names what it follows by its id.
        let known = !seen.insert((from.clone(), message.message_id.clone()));
        if message.task_id.as_ref().is_some_and(|t| *t != task.id) {
            let why = "the server names two tasks for it".into();
            (shown, note) = (Shown::Failed, Some(why));
        }
        if twice || known {
            let what = if twice { "task" } else { "message" };
            let why = format!("the server shows this {what} twice");
            (shown, note) = (Shown::Failed, Some(why));
        }
        // After a signed start, nothing that came before can be missing.
        let opens = |r: &Record| matches!(r.place, Place::Opens { .. });
        whole |= shown == Shown::Signed && record.as_ref().is_some_and(opens);
        let texts: Vec<_> = message
            .parts
            .iter()
            .filter_map(a2a::Part::as_text)
            .collect();
        let text = texts.join("\n\n");
        // A signed row holds what the sender signed. Any other is the server's word.
        let mut row = match record.filter(|_| shown == Shown::Signed) {
            Some(record) => signed_row(&record, &messages[..number], &text),
            None => json!({
                "from": from,
                "to": [to],
                "conversation": task.context_id,
                "task": task.id,
                "id": message.message_id,
                "at": at,
                "text": text,
            }),
        };
        row["signature"] = shown.word().into();
        failed |= shown == Shown::Failed;
        // Nobody goes on after a message that failed.
        if let Some(read) = before.get(..=number).filter(|_| !failed) {
            row["read"] = json!(so_far(task, read));
        }
        if let Some(note) = note {
            row["note"] = note.into();
        }
        let artifacts = task.artifacts.as_ref().is_some_and(|a| !a.is_empty());
        if texts.len() < message.parts.len() || artifacts {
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
        agent::{
            read_key,
            tests::{Crew, DONE, json, last_of, python, run_python, theirs, words_of},
        },
        mcp::tests::App,
        signature::{
            EXTENSION, seconds,
            tests::{header, raw},
        },
        store::digest,
        tests::message,
    };
    use chrono::{TimeDelta, Utc};
    use ed25519_dalek::SigningKey;
    use std::path::{Path, PathBuf};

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
        let taken = crew.answer(200, id, &taken).await;
        assert_eq!(crew.words(&taken), ["signed"]);
        // An answer may bring other things. They are pointed out.
        let mut done = crew.reply("bob", "ann", &taken, DONE, "Rowed.");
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
            (0, "/contextId".into(), json!("other")),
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
        assert_eq!(crew.words(&moved), ["failed"; 4]); // its messages name the true one
        for message in moved["history"].as_array_mut().unwrap() {
            message["taskId"] = json!("another-task");
        }
        let want = ["signed", "failed", "failed", "failed"];
        assert_eq!(crew.words(&moved), want);
        let mut twice = true_one.clone();
        let copy = twice["history"][2].clone();
        twice["history"].as_array_mut().unwrap().insert(2, copy);
        let want = ["signed", "signed", "signed", "failed", "failed"];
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
        // Bob had read the true one, so his answer after it fails too.
        assert_eq!(crew.words(&task), ["signed", "signed", "failed", "failed"]);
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

    /// Whatever the door says, or an agent copies wrongly.
    #[tokio::test]
    async fn what_the_door_changes_shows() {
        let crew = Crew::new().await;
        crew.talk().await;
        let mut plain = message("m9", "Thanks.");
        plain["message"]["contextId"] = json!("c1");
        crew.send(200, &plain).await;
        let ann = App::with_key(&crew.f, "ann", &crew.ann).await;
        let thread = ann.ok("thread", json!({ "conversation": "c1" })).await;
        let words = |shown: &Value| words_of(&theirs(&crew.list(), shown));
        // `place` only tells who opened the task. What is printed is what was signed.
        for (number, place, value) in [
            (0, "/text", json!("Row east? ⛵\n")),
            (0, "/from", json!("bob")),
            (0, "/to", json!(["cat"])),
            (0, "/at", json!("2026-01-01T00:00:00Z")),
            (0, "/id", json!("other")),
            (0, "/check/kind", json!("message")),
            (0, "/check/conversation", json!("other")),
            (0, "/check/place", json!("answers")),
            (0, "/check/jws", json!(null)),
            (
                0,
                "/check/jws",
                thread["messages"][3]["check"]["jws"].clone(),
            ),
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
        assert_eq!(rows.len(), 5); // the others go on
        assert_eq!(rows[1]["signature"], "signed");
        let mut twice = thread.clone();
        twice["messages"][4] = twice["messages"][0].clone();
        assert_eq!(words(&twice)[4], "failed");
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

        // Both programs take the two parts as one text when they answer.
        let id = mail[1]["task"].as_str().unwrap();
        let task = crew.get(&format!("/tasks/{id}")).await;
        let question = "--state TASK_STATE_INPUT_REQUIRED";
        let back = crew.reply("bob", "ann", &task, question, "Three?");
        let task = crew.answer(200, id, &back).await;
        assert_eq!(crew.words(&task), ["signed"; 2]);
        let read = json!({ "conversation": "c1" });
        let pages = [bob.ok("thread", read.clone()).await];
        // Nobody goes on after a message that they were not shown whole.
        let mut cut = pages[0].clone();
        let number = |cut: &Value, n: usize| cut["messages"][n]["task"] == *id;
        let first = (0..3).find(|n| number(&cut, *n)).unwrap();
        cut["messages"][first]["more"] = json!(true);
        for (n, row) in check(&cut).iter().enumerate() {
            let read = row.get("read").is_some();
            assert_eq!(read, !number(&cut, n), "{n} {row}");
        }
        let done =
            json!({ "from": "bob", "after": last_of(&pages[0]), "state": "done", "text": "Two." });
        let done = crew.door("bob", &done, &[&pages[0]]).unwrap();
        bob.ok("answer", done).await;
        let thread = bob.ok("thread", read).await;
        assert_eq!(words_of(&check(&thread)), ["signed"; 4]);

        // A long thread comes in pages. Together they are checked as a whole.
        let mut files = vec![crew.list()];
        for (number, messages) in [0..2, 2..4].into_iter().enumerate() {
            let mut page = thread.clone();
            page["messages"] = json!(thread["messages"].as_array().unwrap()[messages]);
            files.push(crew.dir.path().join(format!("part{number}")));
            std::fs::write(&files[number + 1], page.to_string()).unwrap();
        }
        let files: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
        let (good, out, wrong) = run_python("check", &files, "");
        assert!(good && !out.contains("not shown") && !out.contains("only the server"));
        assert_eq!(
            out.matches(r#""signature": "signed""#).count(),
            4,
            "{wrong}"
        );
        let (good, _, wrong) = run_python("check", &files[..2], "");
        assert!(!good && wrong.contains("not all of one thread"), "{wrong}");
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
            // The next one signed the true id and text of the one before it.
            let next = ["signed", "failed"][usize::from(["id", "text"].contains(&field))];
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
            // Unsigned messages are normal, and the chain must hold across them.
            let mut wait = message(&format!("w-{id}"), "I am waiting.");
            wait["message"]["taskId"] = json!(id);
            let read = crew.send(200, &wait).await;
            crew.answer(200, id, &crew.reply("bob", "ann", &read, DONE, answer))
                .await;
            ids.push(id.to_owned());
        }
        let mut tasks = crew.get("/tasks").await;
        let good = ["signed", "unsigned", "signed"];
        assert_eq!(crew.words(&tasks), [good, good].concat());
        let questions = [0, 1].map(|n| tasks["tasks"][n]["history"][0].clone());
        tasks["tasks"][0]["history"][0] = questions[1].clone();
        tasks["tasks"][1]["history"][0] = questions[0].clone();
        let careless = ["failed", "unsigned", "failed"];
        assert_eq!(crew.words(&tasks), [careless, careless].concat());
        for number in 0..2 {
            tasks["tasks"][number]["history"][0]["taskId"] = tasks["tasks"][number]["id"].clone();
        }
        let bad = ["signed", "unsigned", "failed"];
        assert_eq!(crew.words(&tasks), [bad, bad].concat());

        let bob = App::with_key(&crew.f, "bob", &crew.bob).await;
        let mut thread = bob.ok("thread", json!({ "conversation": "c1" })).await;
        let words = |thread: &Value| words_of(&theirs(&crew.list(), thread));
        assert_eq!(words(&thread), [good, good].concat());
        thread["messages"][0]["task"] = json!(ids[1]);
        thread["messages"][3]["task"] = json!(ids[0]);
        thread["messages"].as_array_mut().unwrap().swap(0, 3);
        assert_eq!(words(&thread), [bad, bad].concat());
    }

    /// A message in the middle cannot be left out, and an answer cannot be
    /// taken for one to a message that its writer had not read.
    #[tokio::test]
    async fn what_an_answer_follows_is_signed() {
        let crew = Crew::new().await;
        let true_one = crew.talk().await;
        for (hidden, want) in [
            (1, ["signed", "failed", "failed"]),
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
        assert_eq!(words_of(&rows), ["signed", "failed", "failed"]);
        // A signed row holds only what was signed. The server chose the task's id.
        assert_eq!(rows[0]["place"], json!({ "opens": { "kind": "review" } }));
        assert!(rows[0].get("task").is_none() && rows[1].get("task").is_some());

        // Bob answers the first message while Ann adds another.
        let ask = crew.sign("ann", "bob", "--conversation c2", "Delete it?");
        let read = crew.send(200, &ask).await;
        let id = read["task"]["id"].as_str().unwrap();
        let add = crew.reply("ann", "bob", &read, "", "And the copies?");
        let newer = crew.send(200, &add).await;
        let late = crew.reply("bob", "ann", &read, DONE, "Yes.");
        let why = crew.answer(400, id, &late).await.to_string();
        assert!(why.contains("read the task again"), "{why}");
        // Nor one that says it had read more than there is.
        let mut dream = newer["task"].clone();
        let first = dream["history"][0].clone();
        dream["history"].as_array_mut().unwrap().insert(0, first);
        let dream = crew.reply("bob", "ann", &dream, DONE, "Yes.");
        crew.answer(400, id, &dream).await;
        let good = crew.reply("bob", "ann", &newer, DONE, "Only the first.");
        let task = crew.answer(200, id, &good).await;
        assert_eq!(crew.words(&task), ["signed"; 3]);
        // The row names what he had read. Another text there, or another
        // sender with the same id, and it fails, whether that one is signed or not.
        let ids = [0, 1].map(|n| json!({ "from": "ann", "id": task["history"][n]["messageId"] }));
        let line = format!("check --key-list {}", crew.list().display());
        assert_eq!(json(&line, &task.to_string())[2]["follows"], json!(ids));
        for (place, value) in [
            ("parts", json!([{ "text": "And the live database too." }])),
            ("metadata", json!({ "agora.from": "cat" })),
        ] {
            let mut other = task.clone();
            let second = other["history"][1].as_object_mut().unwrap();
            second.remove("extensions").unwrap();
            second["metadata"]
                .as_object_mut()
                .unwrap()
                .remove(EXTENSION);
            second[place] = value;
            assert_eq!(crew.words(&other), ["signed", "unsigned", "failed"]);
        }
        // An answer to nothing, shown alone, would have no gap to tell of.
        let mut alone = task.clone();
        let mut last = task["history"][2].clone();
        let record = json!({
            "from": "bob", "to": ["ann"], "conversation": "c2", "id": last["messageId"],
            "at": seconds(Utc::now()), "text": [digest("Only the first.")],
            "place": { "answers": { "task": id, "after": [], "state": "TASK_STATE_COMPLETED" } },
        });
        let jws = python("sign", &crew.dir.path().join("bob"), &record.to_string()).unwrap();
        last["metadata"][EXTENSION] = json!(jws.trim());
        alone["history"] = json!([last]);
        assert_eq!(crew.words(&alone), ["failed"]);

        // The time is the signed one, and not the server's.
        let mut other = task.clone();
        other["history"][0]["metadata"]["agora.at"] =
            json!(seconds(Utc::now() - TimeDelta::minutes(30)));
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
            assert!(note.as_str().unwrap().contains("not shown here: 1"));
        }
    }

    /// Nothing can be missing before a signed start, whatever Bob signs.
    #[tokio::test]
    async fn a_member_cannot_make_up_a_gap() {
        let crew = Crew::new().await;
        let ask = crew.sign("ann", "bob", "--conversation c1", "Delete it?");
        let mut task = crew.send(200, &ask).await["task"].clone();
        let line = format!("{DONE} --id m9");
        let done = crew.reply("bob", "ann", &task, &line, "Only the logs.");
        task = crew.answer(200, task["id"].as_str().unwrap(), &done).await;
        let first = serde_json::from_value(task["history"][0].clone()).unwrap();
        let said = crate::signature::read("ann", &first);
        for (after, word) in [
            (json!([said]), "signed"),
            (json!([digest("x"), said]), "failed"),
        ] {
            let record = json!({
                "from": "bob", "to": ["ann"], "conversation": "c1", "id": "m9",
                "at": seconds(Utc::now()), "text": [digest("Only the logs.")],
                "place": { "answers": { "task": task["id"], "after": after, "state": "TASK_STATE_COMPLETED" } },
            });
            let jws = python("sign", &crew.dir.path().join("bob"), &record.to_string()).unwrap();
            task["history"][1]["metadata"][EXTENSION] = json!(jws.trim());
            assert_eq!(crew.words(&task), ["signed", word]);
        }
    }

    /// Two questions with one id: the answer would point at both.
    #[tokio::test]
    async fn one_id_stands_for_one_message() {
        let crew = Crew::new().await;
        let task = crew.talk().await;
        for (signed, first) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut shown = json!({ "tasks": [task, task] });
            let mut copy = task["history"][0].clone();
            let plain = |message: &mut Value| {
                let message = message.as_object_mut().unwrap();
                message.remove("extensions").unwrap();
                let metadata = message["metadata"].as_object_mut().unwrap();
                metadata.remove(EXTENSION).unwrap();
            };
            plain(&mut copy);
            copy["parts"][0]["text"] = json!("Delete the live database?");
            let (one, other) = if first { (0, 1) } else { (1, 0) };
            shown["tasks"][one]["history"] = json!([copy]);
            if !signed {
                plain(&mut shown["tasks"][other]["history"][0]);
            }
            // The same task twice, and nobody knows which one is whole.
            let words = crew.words(&shown);
            assert!(words.iter().all(|w| w == "failed"), "{signed} {first}");
            // In two tasks: the first one stands, and the second does not.
            shown["tasks"][1]["id"] = json!("another");
            let one = shown["tasks"][other]["history"][0].clone();
            shown["tasks"][other]["history"] = json!([one]);
            let stands = if signed && !first {
                "signed"
            } else {
                "unsigned"
            };
            assert_eq!(crew.words(&shown), [stands, "failed"]);
            // One task twice, and its message once more in another.
            let mut third = shown["tasks"][0].clone();
            third["id"] = json!("third");
            shown["tasks"][1]["id"] = shown["tasks"][0]["id"].clone();
            shown["tasks"].as_array_mut().unwrap().push(third);
            assert_eq!(crew.words(&shown), ["failed"; 3]);
        }
    }
}
