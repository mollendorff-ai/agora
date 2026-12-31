//! Signing: from a text to the body of the request that carries it.

use super::{read_key, read_task, said};
use crate::{
    signature::{EXTENSION, Place, Record, may_answer, seconds},
    store::digest,
};
use a2a::{Task, TaskState, new_context_id, new_message_id};
use chrono::{DateTime, Utc};
use clap::Args;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::path::PathBuf;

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
    /// Left out, it starts a new conversation. With a task, the task has it.
    #[arg(long, conflicts_with = "task")]
    conversation: Option<String>,
    /// An id you make up for this message.
    #[arg(long)]
    id: Option<String>,
    /// The kind of message, for a new task.
    #[arg(long, conflicts_with = "task")]
    kind: Option<String>,
    /// A file with the task that you add to or answer, whole, as the server
    /// gave it to you. You sign that this is what you had read.
    #[arg(long, requires = "after")]
    task: Option<PathBuf>,
    /// What you have read in that task: `read` in its last row from `check`.
    #[arg(long, requires = "task")]
    after: Option<String>,
    /// For an answer: the state you leave the task in, such as `TASK_STATE_COMPLETED`.
    #[arg(long, requires = "task")]
    state: Option<String>,
}

impl Sign {
    pub fn sign(&self, text: &str, now: DateTime<Utc>) -> Result<Value, String> {
        let read = self.task.as_deref().zip(self.after.as_deref());
        let task = read.map(|(file, after)| read_task(file, after));
        let letter = Letter {
            key: read_key(&self.key)?,
            from: &self.from,
            to: &self.to,
            conversation: self.conversation.clone(),
            id: self.id.clone(),
            kind: self.kind.as_deref(),
            task: task.transpose()?,
            state: self.state.as_deref().map(state).transpose()?,
        };
        Ok(letter.body(text, now))
    }
}

pub fn state(name: &str) -> Result<TaskState, String> {
    let state: TaskState = serde_json::from_value(json!(name)).map_err(|e| e.to_string())?;
    if may_answer(&state) {
        Ok(state)
    } else {
        Err(format!("no answer leaves a task in {name}"))
    }
}

/// What a signed message needs beside its text.
pub struct Letter<'a> {
    pub key: SigningKey,
    pub from: &'a str,
    pub to: &'a str,
    /// Left out, a new one. A task has its own.
    pub conversation: Option<String>,
    pub id: Option<String>,
    pub kind: Option<&'a str>,
    /// The task that it adds to, or with a state, answers.
    pub task: Option<Task>,
    pub state: Option<TaskState>,
}

impl Letter<'_> {
    /// Signs the text, and returns the body of the request.
    pub fn body(self, text: &str, now: DateTime<Utc>) -> Value {
        let after = self.task.iter().flat_map(said).collect();
        let place = match (&self.task, &self.state) {
            (None, _) => Place::Opens {
                kind: self.kind.unwrap_or("message").into(),
            },
            (Some(task), None) => Place::Adds {
                task: task.id.clone(),
                after,
            },
            (Some(task), Some(state)) => Place::Answers {
                task: task.id.clone(),
                after,
                state: state.clone(),
            },
        };
        let record = Record {
            from: self.from.into(),
            to: vec![self.to.into()],
            conversation: match &self.task {
                Some(task) => task.context_id.clone(),
                None => self.conversation.unwrap_or_else(new_context_id),
            },
            id: self.id.unwrap_or_else(new_message_id),
            at: seconds(now),
            text: vec![digest(text)],
            place,
        };
        let mut message = json!({
            "messageId": record.id,
            "contextId": record.conversation,
            "parts": [{ "text": text }],
            "extensions": [EXTENSION],
            "metadata": { EXTENSION: record.sign(&self.key) },
        });
        if let Some(task) = &self.task {
            message["taskId"] = task.id.as_str().into();
        }
        if let Some(kind) = self.kind {
            message["metadata"]["kind"] = kind.into();
        }
        if let Some(state) = self.state {
            json!({ "state": state, "message": message })
        } else {
            message["role"] = "ROLE_USER".into();
            json!({ "message": message })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        agent::tests::{Crew, last_of, python, run, run_python, theirs, words_of},
        mcp::tests::App,
        tests::message,
    };
    use chrono::TimeDelta;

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
        let failed = "--state TASK_STATE_FAILED";
        let mut answer = crew.reply("bob", "ann", &sent, failed, "No wind.");
        answer["state"] = json!("TASK_STATE_COMPLETED");
        crew.answer(400, id, &answer).await;
        answer["state"] = json!("TASK_STATE_FAILED");
        crew.answer(200, id, &answer).await;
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
        let words = |shown: &Value| words_of(&theirs(&crew.list(), shown));

        let ask =
            json!({ "from": "ann", "to": "bob", "text": "Row \"west\"? ⛵\n", "kind": "review" });
        let ask = crew.door("ann", &ask, &[]).unwrap();
        let sent = ann.ok("send", ask.clone()).await;
        assert_eq!(ann.ok("send", ask.clone()).await, sent); // sent twice, stored once
        let here = &sent["conversation"];
        assert_eq!(*here, ask["conversation"]);
        let mail = bob.ok("inbox", json!({})).await["waiting"]["tasks"][0].clone();
        assert_eq!(mail["signature"], "not checked here"); // the door's word
        assert_eq!(words(&mail), ["signed"]); // the reader's own

        // Before an answer, each reads the thread, and the program takes it.
        let read = json!({ "conversation": here });
        let back = |state: &str, text: &str, thread: &Value| {
            let after = last_of(thread);
            json!({ "from": "bob", "after": after, "state": state, "text": text })
        };
        let thread = bob.ok("thread", read.clone()).await;
        let question = crew.door("bob", &back("question", "Now?", &thread), &[&thread]);
        bob.ok("answer", question.unwrap()).await;
        let mail = ann.ok("inbox", json!({})).await["answers"]["tasks"][0].clone();
        assert_eq!(mail["check"]["last"], true);
        assert_eq!(words(&mail), ["signed"]);
        let thread = ann.ok("thread", read.clone()).await;
        let add = json!({ "from": "ann", "after": last_of(&thread), "text": "Now." });
        ann.ok("send", crew.door("ann", &add, &[&thread]).unwrap())
            .await;
        let mail = bob.ok("inbox", json!({})).await["waiting"]["tasks"][0].clone();
        assert_eq!(mail["check"]["place"], "adds");
        assert_eq!(words(&mail), ["signed"]);
        let mut pages = [0, 2].map(|_| thread.clone()); // as for a long thread
        let thread = bob.ok("thread", read.clone()).await;
        for (page, messages) in pages.iter_mut().zip([0..1, 1..3]) {
            page["total"] = json!(3);
            page["messages"] = json!(thread["messages"].as_array().unwrap()[messages]);
        }
        let done = crew.door(
            "bob",
            &back("done", "Rowed.", &thread),
            &[&pages[0], &pages[1]],
        );
        let done = done.unwrap();
        bob.ok("answer", done.clone()).await;
        let plain = json!({ "to": "bob", "text": "Thanks.", "conversation": here });
        ann.ok("send", plain).await;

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
        assert!(note(&alone[0]).contains("only the server says what came after"));
        // The other door shows the same messages, and both programs agree.
        let all = crew.get("/tasks").await;
        for message in all["tasks"][1]["history"].as_array().unwrap() {
            // So that a signature that the server takes away is missed.
            assert_eq!(message["extensions"], json!([EXTENSION]));
        }
        let all = crew.words(&all);
        assert_eq!(all, ["unsigned", "signed", "signed", "signed", "signed"]);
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
            ("state", json!("done"), "wrong fields"),
            ("task", json!("t"), "wrong fields"),
        ] {
            let mut slip = ask.clone();
            slip[field] = value;
            let got = python("door", &key, &slip.to_string()).unwrap_err();
            assert!(got.contains(why) && !got.contains("Traceback"), "{got}");
        }
        let read = json!({ "conversation": good["conversation"] });
        let thread = bob.ok("thread", read).await;
        let answer =
            json!({ "from": "bob", "after": last_of(&thread), "state": "done", "text": "Yes." });
        crew.door("bob", &answer, &[&thread]).unwrap();
        // The server shows the same words again, but between others or elsewhere.
        for (field, value) in [
            ("to", json!(["cat"])),
            ("from", json!("cat")),
            ("task", json!("another")),
        ] {
            let mut moved = thread.clone();
            moved["messages"][0][field] = value;
            let got = crew.door("bob", &answer, &[&moved]).unwrap_err();
            assert!(got.contains("what you had read"), "{field} {got}");
        }
        let mut moved = thread.clone();
        moved["conversation"] = json!("another");
        let got = crew.door("bob", &answer, &[&moved]).unwrap_err();
        assert!(got.contains("what you had read"), "{got}");
        for (field, value, why) in [
            ("state", json!("TASK_STATE_COMPLETED"), "one of taken"),
            ("state", json!(null), "every field is text"),
            ("after", json!("t"), "what you had read"),
            ("from", json!("cat"), "not yours"),
            ("from", json!("ann"), "an addition has none"),
        ] {
            let mut slip = answer.clone();
            slip[field] = value;
            let got = crew.door("bob", &slip, &[&thread]).unwrap_err();
            assert!(got.contains(why), "{got}");
        }
        for (message, pages, why) in [
            (&answer, vec![], "go together"),
            (&ask, vec![&thread], "go together"),
            (&answer, vec![&thread, &thread], "not all of one thread"),
            (&answer, vec![&good], "not a task"),
        ] {
            let got = crew.door("bob", message, &pages).unwrap_err();
            assert!(got.contains(why), "{got}");
        }
        python("check", &crew.list(), "{}").unwrap_err();
        let (good, _, usage) = run_python("entry", &[&crew.list(), &key], "{}");
        assert!(!good && usage.contains("signatures.py check"));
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
}
