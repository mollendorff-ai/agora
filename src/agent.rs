//! What an agent runs on its own computer: make keys, sign, seal, and
//! check. None of it needs the server, its database or its policy.

use crate::{
    mailbox::OWN,
    policy::is_name,
    signature::{Entry, KeyList, Shown, read},
    store::digest,
};
use a2a::Task;
use chrono::{DateTime, Utc};
use clap::Subcommand;
use ed25519_dalek::{
    SigningKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, KeypairBytes, spki::der::pem::LineEnding},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

mod check;
mod seal;
mod sign;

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
    /// Make a key that others seal text for, on your own computer. Prints its
    /// entry for the crew's key list, signed with your key to sign with.
    NewSealKey {
        /// Your name.
        #[arg(long)]
        agent: String,
        /// The file with your private key to sign with.
        #[arg(long)]
        key: PathBuf,
        /// Where the private key goes. An existing file is never replaced.
        #[arg(long)]
        file: PathBuf,
    },
    /// Seal the text on standard input for one agent and yourself, and sign it.
    /// Prints the body of the request to send.
    Seal(Box<seal::Seal>),
    /// Open a sealed conversation, whole, on standard input. Checks its
    /// signatures and its seals.
    Open {
        /// The file with your private key for sealed text.
        #[arg(long)]
        seal_key: PathBuf,
        #[arg(long)]
        key_list: PathBuf,
    },
    /// Sign the text on standard input. Prints the body of the request to send.
    Sign(sign::Sign),
    /// Check the signatures of a task, or a list of tasks, on standard input.
    Check {
        #[arg(long)]
        key_list: PathBuf,
    },
}

/// What a command prints, how many messages failed, and what else to tell
/// whoever runs it.
type Printed = Result<(String, usize, Vec<String>), String>;

impl Own {
    pub fn run(
        &self,
        input: impl FnOnce() -> std::io::Result<String>,
        now: DateTime<Utc>,
    ) -> Printed {
        let input = || input().map_err(|e| format!("standard input: {e}"));
        let one = |out: Value| Ok((format!("{out:#}"), 0, vec![]));
        let mut notes = vec![];
        let rows = match self {
            Self::NewKey { agent, file, old } => {
                return one(new_key(agent, file, old.as_deref(), now)?);
            }
            Self::NewSealKey { agent, key, file } => {
                return one(seal::new_key(agent, key, file, now)?);
            }
            Self::Sign(args) => return one(args.sign(&input()?, now)?),
            Self::Seal(args) => {
                let (body, news) = args.seal(&input()?, now)?;
                return Ok((format!("{body:#}"), 0, news.into_iter().collect()));
            }
            Self::Check { key_list } => {
                let list = KeyList::load(key_list)?;
                check::check(&list, &check::read_tasks(&input()?)?)
            }
            Self::Open { seal_key, key_list } => {
                let (list, keys) = (KeyList::load(key_list)?, seal::read_keys(seal_key)?);
                let input = input()?;
                let tasks = check::read_tasks(&input)?;
                if check::more_pages(&input)? {
                    notes.push(seal::NOT_ALL.into());
                }
                seal::open(&list, &keys, &tasks)
            }
        };
        let failed = rows.iter().filter(|row| failed(row)).count();
        Ok((format!("{:#}", Value::from(rows)), failed, notes))
    }
}

/// Whether a row says that its message does not hold.
fn failed(row: &Value) -> bool {
    let word = Shown::Failed.word();
    row["signature"] == word || row["seal"] == word
}

/// Writes a private key that only its owner can read, never over another file.
fn write_key(file: &Path, key: &str) -> Result<(), String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .and_then(|mut f| f.write_all(key.as_bytes()))
        .map_err(|e| format!("{}: {e}", file.display()))
}

pub fn read_key(path: &Path) -> Result<SigningKey, String> {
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
    write_key(file, &pem)?;
    Ok(json!(Entry::new(agent, &key, old.as_ref(), now)))
}

/// One of the server's facts about a task or a message.
fn fact(metadata: Option<&HashMap<String, Value>>, name: &str) -> String {
    let value = metadata.and_then(|m| m.get(&format!("{OWN}{name}")));
    value.and_then(Value::as_str).unwrap_or_default().to_owned()
}

/// The task in this file, if it is what the reader had read.
fn read_task(path: &Path, after: &str) -> Result<Task, String> {
    let wrong = |e: String| format!("{}: {e}", path.display());
    let text = std::fs::read_to_string(path).map_err(|e| wrong(e.to_string()))?;
    let mut tasks = check::read_tasks(&text).map_err(wrong)?;
    go_on(&mut tasks, after).map_err(wrong)
}

/// Finds the task that someone adds to by what they had read in it, and by
/// nothing else. A name could stand for other words the next time: the id of a
/// task is the server's word, and so is the id of a message that nobody signed.
fn go_on(tasks: &mut Vec<Task>, after: &str) -> Result<Task, String> {
    let is = |task: &Task| so_far(task, &said(task)) == Some(after.into());
    match (
        tasks.iter().position(is),
        tasks.iter().filter(|t| is(t)).count(),
    ) {
        (Some(number), 1) => Ok(tasks.remove(number)),
        _ => Err("no task in it is what you had read. Something is new there, or was changed. Check it, read it again, and give the `read` of the last row of the task".into()),
    }
}

/// What a reader has read in a task, in one digest: where it is, between whom,
/// and every word. An answer takes nothing else from the server.
fn so_far(task: &Task, said: &[String]) -> Option<String> {
    let mut sides = ["from", "to"].map(|name| fact(task.metadata.as_ref(), name));
    sides.sort();
    let place = [&task.context_id, &task.id, &sides[0], &sides[1]].map(|name| digest(name));
    (!said.is_empty()).then(|| digest(&[&place, said].concat().concat()))
}

/// What a reader of this task has read: a digest of each message.
fn said(task: &Task) -> Vec<String> {
    let of = |m: &a2a::Message| read(&fact(m.metadata.as_ref(), "from"), m);
    task.history.iter().flatten().map(of).collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::{
        signature::public,
        tests::{Fixture, start_with, test_policy},
    };
    use chrono::TimeDelta;
    use clap::Parser;
    use std::{os::unix::fs::PermissionsExt, process::Stdio};

    #[derive(Parser)]
    struct Line {
        #[command(subcommand)]
        own: Own,
    }

    pub fn run(line: &str, input: &str, now: DateTime<Utc>) -> Printed {
        let words = ["agora"].into_iter().chain(line.split_whitespace());
        let line = Line::try_parse_from(words).map_err(|e| e.to_string())?;
        line.own.run(|| Ok(input.into()), now)
    }

    pub fn json(line: &str, input: &str) -> Value {
        serde_json::from_str(&run(line, input, Utc::now()).unwrap().0).unwrap()
    }

    /// The checker in Python, which shares no code with this program: whether it
    /// was content, what it printed, and what it complained about.
    pub fn run_python(command: &str, files: &[&Path], input: &str) -> (bool, String, String) {
        run_script("validation/signatures.py", command, files, input)
    }

    pub fn run_script(
        script: &str,
        command: &str,
        files: &[&Path],
        input: &str,
    ) -> (bool, String, String) {
        let mut child = std::process::Command::new("python3")
            .args([script, command])
            .args(files)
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

    pub fn python(command: &str, file: &Path, input: &str) -> Result<String, String> {
        let (good, out, wrong) = run_python(command, &[file], input);
        if good { Ok(out) } else { Err(wrong) }
    }

    /// The rows that it prints for a check. One that failed is also an error.
    pub fn theirs(list: &Path, shown: &Value) -> Vec<Value> {
        let (good, out, wrong) = run_python("check", &[list], &shown.to_string());
        assert!(!out.is_empty(), "{wrong}");
        let rows: Vec<Value> = serde_json::from_str(&out).unwrap();
        assert_eq!(good, rows.iter().all(|r| r["signature"] != "failed"));
        rows
    }

    pub fn words_of(rows: &[Value]) -> Vec<String> {
        let word = |r: &Value| r["signature"].as_str().unwrap().to_owned();
        rows.iter().map(word).collect()
    }

    /// All of a task that has been read, or of the last task in a thread, as
    /// `read` in a row has it.
    pub fn last_of(task: &Value) -> String {
        let task = task.get("task").unwrap_or(task);
        let Some(messages) = task["messages"].as_array() else {
            let task = serde_json::from_value(task.clone()).unwrap();
            return so_far(&task, &said(&task)).unwrap();
        };
        let last = &messages.last().unwrap()["task"];
        let messages: Vec<&Value> = messages.iter().filter(|m| m["task"] == *last).collect();
        let name = |name: &Value| digest(name.as_str().unwrap());
        let mut sides = [&messages[0]["from"], &messages[0]["to"][0]];
        sides.sort_by_key(|side| side.as_str());
        let place = [&task["conversation"], last, sides[0], sides[1]].map(name);
        let of = |m: &&Value| digest(&["from", "id", "text"].map(|n| name(&m[n])).concat());
        let said: Vec<String> = messages.iter().map(of).collect();
        digest(&[&place[..], &said].concat().concat())
    }

    pub const DONE: &str = "--state TASK_STATE_COMPLETED";

    /// Ann and Bob, each with a key in a file, and a server with their key list.
    pub struct Crew {
        pub dir: tempfile::TempDir,
        pub f: Fixture,
        pub ann: String,
        pub bob: String,
    }

    impl Crew {
        pub async fn new() -> Self {
            Self::start(false).await
        }

        /// The same crew, and each also has a key for sealed text.
        pub async fn sealed() -> Self {
            Self::start(true).await
        }

        async fn start(sealed: bool) -> Self {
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
            let mut keys = json!({ "agents": agents });
            for name in ["ann", "bob"].into_iter().filter(|_| sealed) {
                let file = dir.path().join(name).display().to_string();
                let line = format!("new-seal-key --agent {name} --key {file} --file {file}.seal");
                keys["sealing"][name] = json!([json(&line, "")]);
            }
            std::fs::write(&list, keys.to_string()).unwrap();
            let list = KeyList::load(&list).unwrap();
            let mut policy = test_policy();
            if sealed {
                policy.limits.message_bytes = 65_536; // a sealed text is long
            }
            let f = start_with(&dir.path().join("db"), policy, list).await;
            let (ann, bob) = (f.key("ann"), f.key("bob"));
            Self { dir, f, ann, bob }
        }

        pub fn list(&self) -> PathBuf {
            self.dir.path().join("list")
        }

        pub fn line(&self, from: &str, to: &str, more: &str) -> String {
            let key = self.dir.path().join(from);
            format!(
                "sign --key {} --from {from} --to {to} {more}",
                key.display()
            )
        }

        pub fn sign(&self, from: &str, to: &str, more: &str, text: &str) -> Value {
            json(&self.line(from, to, more), text)
        }

        /// Adds to a task or answers it, after reading all of it.
        pub fn reply(&self, from: &str, to: &str, task: &Value, more: &str, text: &str) -> Value {
            let file = self.dir.path().join("task");
            std::fs::write(&file, task.to_string()).unwrap();
            let after = last_of(task);
            let line = format!("--task {} --after {after} {more}", file.display());
            self.sign(from, to, &line, text)
        }

        /// What the program in Python gives for the door.
        pub fn door(&self, name: &str, message: &Value, pages: &[&Value]) -> Result<Value, String> {
            let file = |n: usize| self.dir.path().join(format!("page{n}"));
            let mut files = vec![self.dir.path().join(name)];
            for (number, page) in pages.iter().enumerate() {
                std::fs::write(file(number), page.to_string()).unwrap();
                files.push(file(number));
            }
            let files: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
            let (good, out, wrong) = run_python("door", &files, &message.to_string());
            if good {
                Ok(serde_json::from_str(&out).unwrap())
            } else {
                Err(wrong)
            }
        }

        pub async fn send(&self, status: u16, body: &Value) -> Value {
            let path = "/agents/bob/message:send";
            serde_json::from_str(&self.f.post(status, &self.ann, path, body).await).unwrap()
        }

        pub async fn answer(&self, status: u16, task: &str, body: &Value) -> Value {
            let path = format!("/agents/bob/tasks/{task}:respond");
            serde_json::from_str(&self.f.post(status, &self.bob, &path, body).await).unwrap()
        }

        pub async fn get(&self, path: &str) -> Value {
            serde_json::from_str(&self.f.get(200, &self.ann, path).await).unwrap()
        }

        /// The word for each message. Both programs must agree on it.
        pub fn words(&self, tasks: &Value) -> Vec<String> {
            let (input, list) = (tasks.to_string(), self.list());
            let line = format!("check --key-list {}", list.display());
            let (rows, failed, _) = run(&line, &input, Utc::now()).unwrap();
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
        pub async fn talk(&self) -> Value {
            let ask = self.sign("ann", "bob", "--conversation c1 --kind review", "Row?");
            let sent = self.send(200, &ask).await["task"].clone();
            let id = sent["id"].as_str().unwrap();
            let question = "--state TASK_STATE_INPUT_REQUIRED";
            let back = self.reply("bob", "ann", &sent, question, "Which way?\n");
            let asked = self.answer(200, id, &back).await;
            let add = self.reply("ann", "bob", &asked, "", "West ⛵");
            let added = self.send(200, &add).await;
            let done = self.reply("bob", "ann", &added, DONE, "Rowed.");
            self.answer(200, id, &done).await
        }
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
    fn a_file_is_one_thing_for_both_programs() {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("list");
        std::fs::write(&list, r#"{"agents":{}}"#).unwrap();
        let check = format!("check --key-list {}", list.display());
        // Two programs could each read another part of these.
        for two in [
            r#"{"tasks":[],"history":[]}"#,
            r#"{"task":{},"tasks":[]}"#,
            r#"{"messages":[],"task":{}}"#,
            r#"{"messages":[],"tasks":[]}"#,
            r#"{"signature":"signed","history":[]}"#,
            r#"{"messages":[],"status":{}}"#,
            r#"{"tasks":[],"status":{}}"#,
        ] {
            let ours = run(&check, two, Utc::now()).unwrap_err();
            let theirs = python("check", &list, two).unwrap_err();
            for why in [ours, theirs] {
                assert!(why.contains("more than one of"), "{two} {why}");
            }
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
        let task = |history: Value| {
            let task = json!({ "id": "t", "contextId": "c", "status": { "state": "TASK_STATE_SUBMITTED" }, "history": history });
            std::fs::write(at("task"), task.to_string()).unwrap();
            let task = serde_json::from_value(task).unwrap();
            let after = so_far(&task, &said(&task));
            let after = after.unwrap_or("x".into());
            format!(
                "--after {after} --task {} --state TASK_STATE_FINE",
                at("task")
            )
        };
        no(&sign("key", &task(json!([]))), "what you had read");
        let old = json!([{ "messageId": "m", "role": "ROLE_USER", "parts": [] }]);
        let new = json!([old[0], { "messageId": "n", "role": "ROLE_USER", "parts": [] }]);
        let line = task(old);
        no(&sign("key", &line), "unknown");
        // The same task twice: nobody knows which one was read.
        let text = std::fs::read_to_string(at("task")).unwrap();
        let both = format!(r#"{{"tasks":[{text},{text}]}}"#);
        std::fs::write(at("task"), both).unwrap();
        no(&sign("key", &line), "what you had read");
        // The same words, but between others or elsewhere.
        for (from, to) in [
            (r#""contextId":"c""#, r#""contextId":"d""#),
            (r#""id":"t""#, r#""id":"u""#),
            (r#""id":"t""#, r#""id":"t","metadata":{"agora.from":"cat"}"#),
            (r#""id":"t""#, r#""id":"t","metadata":{"agora.to":"cat"}"#),
        ] {
            let moved = text.replace(from, to);
            assert_ne!(moved, text);
            std::fs::write(at("task"), moved).unwrap();
            no(&sign("key", &line), "what you had read");
        }
        task(new); // it is in the same file
        no(&sign("key", &line), "what you had read");
        no(&sign("key", &format!("--task {}", at("task"))), "--after");
        let twice = r#"{"id":"t","history":[],"history":[]}"#;
        std::fs::write(at("task"), twice).unwrap();
        let line = format!("--after m --task {}", at("task"));
        no(&sign("key", &line), "is there twice");
        no(
            &sign("key", &format!("--after m --task {}", at("none"))),
            "none",
        );
        no(
            &sign("key", &format!("--after m --task {}", at("junk"))),
            "expected",
        );
        std::fs::write(at("other"), "{}").unwrap();
        no(
            &sign("key", &format!("--after m --task {}", at("other"))),
            "not a task",
        );
        no(&sign("key", "--task t --conversation c"), "--conversation");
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
