//! Wakes agents that have mail. This runs apart from the server, as a command
//! that ends, so the program that faces the internet needs no way out and
//! never holds a token. ADR 0004 says why.

use crate::{
    policy::Policy,
    store::{Event, Store, record},
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Deserialize;
use std::{collections::BTreeMap, io::ErrorKind, path::Path, time::Duration};
use ureq::Error as E;

/// The only host that is ever called. It is not a setting, on purpose.
pub const HOST: &str = "https://api.anthropic.com";

const MINUTE: i64 = 60 * 1000;
const DAY: i64 = 24 * 60 * MINUTE;

/// How to wake one agent: a scheduled task, and the token for that task alone.
/// It has no `Debug`, so that a token cannot end up in a log.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alarm {
    task: String,
    token: String,
}

/// Reads the private file that says how to wake whom.
pub fn load(path: &Path, policy: &Policy) -> Result<BTreeMap<String, Alarm>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The parser's own message could quote a token, so only the place is told.
    let alarms: BTreeMap<String, Alarm> = serde_json::from_str(&text).map_err(|e| {
        let (line, column) = (e.line(), e.column());
        format!("{}: not valid at {line}:{column}", path.display())
    })?;
    for (agent, alarm) in &alarms {
        if !policy.is_agent(agent) {
            return Err(format!("wake: unknown agent {agent:?}"));
        }
        let plain = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !alarm.task.starts_with("trig_") || !plain(&alarm.task) {
            return Err(format!("wake: the task of {agent} is not valid"));
        }
        if alarm.token.is_empty() || !alarm.token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("wake: the token of {agent} is not valid"));
        }
    }
    let missing = |(name, _): &(&String, _)| !alarms.contains_key(*name);
    let mut woken = policy.agents.iter().filter(|(_, a)| a.wakes_per_day > 0);
    if let Some((name, _)) = woken.find(missing) {
        return Err(format!("wake: there is no task for {name}"));
    }
    Ok(alarms)
}

/// How an attempt ended.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Outcome {
    /// A session started.
    Woken,
    /// No session started.
    Refused,
    /// The call broke off, so a session may have started.
    Unclear,
}

impl Outcome {
    fn name(self) -> &'static str {
        match self {
            Self::Woken => "woken",
            Self::Refused => "refused",
            Self::Unclear => "unclear",
        }
    }
}

/// Makes the call. It sends no text: the agent reads its mail with its own key.
fn ring(http: &ureq::Agent, host: &str, alarm: &Alarm) -> (Outcome, String) {
    let sent = http
        .post(format!(
            "{host}/v1/claude_code/routines/{}/fire",
            alarm.task
        ))
        .header("authorization", format!("Bearer {}", alarm.token))
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "experimental-cc-routine-2026-04-01")
        .send_empty();
    match sent {
        Ok(answer) => {
            let status = answer.status();
            let outcome = match status.as_u16() {
                200..=299 => Outcome::Woken,
                code @ 500.. if code != 503 => Outcome::Unclear,
                _ => Outcome::Refused,
            };
            (outcome, status.to_string())
        }
        Err(e) => {
            let never_arrived = matches!(e, E::HostNotFound | E::ConnectionFailed)
                || matches!(&e, E::Io(e) if e.kind() == ErrorKind::ConnectionRefused);
            let outcome = if never_arrived {
                Outcome::Refused
            } else {
                Outcome::Unclear
            };
            (outcome, e.to_string())
        }
    }
}

/// The number of the newest message that this agent should be woken for.
fn mail(tx: &Transaction, agent: &str) -> rusqlite::Result<Option<i64>> {
    tx.query_row(
        "SELECT max(e.seq) FROM entries e JOIN tasks t ON t.id = e.task
         WHERE e.author <> ?1
           AND e.seq > (SELECT coalesce(max(upto), 0) FROM wakes WHERE agent = ?1 AND outcome = 'woken')
           AND EXISTS (SELECT 1 FROM tokens WHERE agent = ?1)
           AND ((t.receiver = ?1 AND t.state = 'TASK_STATE_SUBMITTED')
             OR (t.sender = ?1 AND t.state IN ('TASK_STATE_INPUT_REQUIRED',
               'TASK_STATE_COMPLETED', 'TASK_STATE_FAILED', 'TASK_STATE_REJECTED')))",
        [agent],
        |r| r.get(0),
    )
}

/// Stores an attempt before it is made, if one is due. Until its outcome is
/// known it counts as unclear, so a crash cannot get around the daily limit.
fn begin(store: &Store, policy: &Policy, agent: &str) -> rusqlite::Result<Option<i64>> {
    let now = store.now();
    store.write(|tx| {
        let Some(upto) = mail(tx, agent)? else {
            return Ok(None);
        };
        let pause = i64::from(policy.limits.minutes_between_wakes) * MINUTE;
        let (today, resting): (i64, bool) = tx.query_row(
            "SELECT count(*) FILTER (WHERE at > ?2 AND outcome <> 'refused'),
                    coalesce(max(at) > ?3, FALSE) FROM wakes WHERE agent = ?1",
            params![agent, now - DAY, now - pause],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if resting || today >= i64::from(policy.agents[agent].wakes_per_day) {
            return Ok(None);
        }
        let attempt = record(
            tx,
            &Event {
                at: now,
                actor: "admin",
                action: "wake",
                task: "",
                detail: agent,
                content: "",
            },
        )?;
        tx.execute(
            "INSERT INTO wakes VALUES (?,?,?,?,?)",
            params![attempt, agent, now, upto, Outcome::Unclear.name()],
        )?;
        Ok(Some(attempt))
    })
}

fn finish(store: &Store, attempt: i64, outcome: Outcome) -> rusqlite::Result<()> {
    store.write(|tx| {
        tx.execute(
            "UPDATE wakes SET outcome = ? WHERE seq = ?",
            params![outcome.name(), attempt],
        )?;
        Ok(())
    })
}

/// Whether the last attempt to wake this agent failed.
fn is_failing(store: &Store, agent: &str) -> rusqlite::Result<bool> {
    let last: Option<String> = store.read(|db| {
        db.query_row(
            "SELECT outcome FROM wakes WHERE agent = ? ORDER BY seq DESC LIMIT 1",
            [agent],
            |r| r.get(0),
        )
        .optional()
    })?;
    Ok(last.is_some_and(|o| o != Outcome::Woken.name()))
}

/// Wakes every agent that is due, once. Returns what it did, and the agents
/// whose last attempt failed, now or in an earlier run.
pub fn run(
    store: &Store,
    policy: &Policy,
    alarms: &BTreeMap<String, Alarm>,
    host: &str,
) -> rusqlite::Result<(Vec<String>, Vec<String>)> {
    let http: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .http_status_as_error(false)
        .max_redirects(0) // a token goes to the one host only
        .proxy(None)
        .build()
        .into();
    let (mut done, mut failing) = (Vec::new(), Vec::new());
    let due = alarms
        .iter()
        .filter(|(name, _)| policy.agents[*name].wakes_per_day > 0);
    for (agent, alarm) in due {
        if let Some(attempt) = begin(store, policy, agent)? {
            let (outcome, why) = ring(&http, host, alarm);
            finish(store, attempt, outcome)?;
            done.push(format!("{agent} {}: {why}", outcome.name()));
        }
        if is_failing(store, agent)? {
            failing.push(agent.clone());
        }
    }
    Ok((done, failing))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mailbox::{Call, Core, Response};
    use a2a::{Message, Part, Role, SendMessageRequest, Task};
    use serde_json::json;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::{Arc, atomic::Ordering, mpsc},
    };

    const TOKEN: &str = "sk-ant-oat01-made-up";

    /// Ann and bob may write to each other, and only bob is woken, twice a day.
    fn policy() -> Policy {
        let policy: Policy = serde_json::from_value(json!({
            "agents": {
                "ann": { "description": "" },
                "bob": { "description": "", "wakesPerDay": 2 }
            },
            "observers": [],
            "rules": [{ "from": ["*"], "to": ["*"], "kinds": ["*"] }],
            "limits": {
                "messageBytes": 4096, "messagesPerDay": 50, "messagesPerContext": 50,
                "requestsPerSecond": 10, "requestBurst": 10
            }
        }))
        .unwrap();
        policy.check().unwrap();
        policy
    }

    /// Stands in for the service: gives each call the next answer, and passes
    /// on what it was sent. An empty answer breaks the connection off.
    fn service(answers: &[&'static str]) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = format!("http://{}", listener.local_addr().unwrap());
        let (tell, calls) = mpsc::channel();
        let answers = answers.to_vec();
        std::thread::spawn(move || {
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let head: Vec<String> = BufReader::new(&stream)
                    .lines()
                    .map(Result::unwrap)
                    .take_while(|line| !line.is_empty())
                    .collect();
                tell.send(head.join("\n").to_lowercase()).unwrap();
                if !answer.is_empty() {
                    let more = "content-length: 0\r\nconnection: close\r\n\r\n";
                    write!(stream, "HTTP/1.1 {answer}\r\n{more}").unwrap();
                }
            }
        });
        (host, calls)
    }

    struct Fixture {
        core: Core,
        alarms: BTreeMap<String, Alarm>,
        _dir: tempfile::TempDir,
    }

    /// An empty mailbox. Bob has a key and a way to be woken.
    fn setup() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let (store, policy) = (Store::open(&dir.path().join("a.db")).unwrap(), policy());
        let path = dir.path().join("wake.json");
        std::fs::write(&path, alarm("bob", "trig_1", TOKEN)).unwrap();
        let alarms = load(&path, &policy).unwrap();
        let f = Fixture {
            core: Core {
                store,
                policy,
                key_list: crate::signature::KeyList::default(),
            },
            alarms,
            _dir: dir,
        };
        f.give_key("bob");
        f
    }

    fn alarm(agent: &str, task: &str, token: &str) -> String {
        json!({ agent: { "task": task, "token": token } }).to_string()
    }

    fn call(caller: &str, mailbox: &str) -> Call {
        Call {
            caller: caller.into(),
            mailbox: Some(mailbox.into()),
            door: crate::mailbox::A2A,
            denied: Arc::default(),
        }
    }

    impl Fixture {
        fn give_key(&self, agent: &str) {
            let valid = chrono::Duration::hours(1);
            let code = self.core.store.invite(agent, valid).unwrap();
            self.core.store.redeem(&code).unwrap().unwrap();
        }

        fn send(&self, from: &str, to: &str) -> Task {
            let request = SendMessageRequest {
                message: Message::new(Role::User, vec![Part::text("private")]),
                configuration: None,
                metadata: None,
                tenant: None,
            };
            let sent = self.core.send(&call(from, to), request);
            sent.map_err(a2a::A2AError::from).unwrap()
        }

        fn respond(&self, who: &str, task: &Task, state: &str) {
            let answer = json!({ "state": state, "message": {
                "messageId": state, "parts": [{ "text": "private" }] } });
            let answer: Response = serde_json::from_value(answer).unwrap();
            let done = self.core.respond(&call(who, who), &task.id, answer);
            done.map_err(a2a::A2AError::from).unwrap();
        }

        fn wait(&self, minutes: i64) {
            let skew = &self.core.store.skew;
            skew.fetch_add(minutes * MINUTE, Ordering::Relaxed);
        }

        /// One run: what it did, and whether bob's last attempt failed.
        fn run(&self, host: &str) -> (Vec<String>, bool) {
            let Core { store, policy, .. } = &self.core;
            let (done, failing) = run(store, policy, &self.alarms, host).unwrap();
            store.verify().unwrap();
            (done, failing == ["bob"])
        }
    }

    /// Nothing listens here, so a call that should not happen shows up as one
    /// that was refused.
    const NOBODY: &str = "http://127.0.0.1:1";

    #[test]
    fn mail_wakes_its_receiver_once_and_tells_nothing() {
        let f = setup();
        assert_eq!(f.run(NOBODY), (vec![], false)); // no mail yet
        f.send("ann", "bob");
        f.send("ann", "bob"); // together with the first
        let (host, calls) = service(&["200 OK"]);
        assert_eq!(f.run(&host), (vec!["bob woken: 200 OK".into()], false));
        let sent = calls.recv().unwrap();
        assert!(sent.starts_with("post /v1/claude_code/routines/trig_1/fire http/1.1"));
        assert!(sent.contains(&format!("authorization: bearer {TOKEN}")));
        assert!(sent.contains("anthropic-version: "));
        for secret in ["private", "ann", "bob"] {
            assert!(!sent.contains(secret), "{sent}");
        }
        f.wait(60);
        assert_eq!(f.run(NOBODY), (vec![], false)); // the same mail, still waiting
    }

    #[test]
    fn an_answer_or_a_question_back_wakes_the_sender() {
        let f = setup();
        let task = f.send("bob", "ann"); // ann is never woken
        f.respond("ann", &task, "TASK_STATE_WORKING");
        assert_eq!(f.run(NOBODY), (vec![], false));
        let (host, _calls) = service(&["200 OK", "200 OK"]);
        for state in ["TASK_STATE_INPUT_REQUIRED", "TASK_STATE_COMPLETED"] {
            f.respond("ann", &task, state);
            assert_eq!(f.run(&host).0.len(), 1, "{state}");
            f.wait(10);
        }
        assert_eq!(f.run(NOBODY), (vec![], false));
    }

    #[test]
    fn mail_that_was_taken_or_cancelled_wakes_nobody() {
        let f = setup();
        f.respond("bob", &f.send("ann", "bob"), "TASK_STATE_WORKING");
        let cancelled = f.core.cancel(&call("ann", "bob"), &f.send("ann", "bob").id);
        assert!(cancelled.is_ok());
        assert_eq!(f.run(NOBODY), (vec![], false));
    }

    #[test]
    fn an_agent_without_a_key_is_not_woken() {
        let f = setup();
        f.send("ann", "bob");
        f.core.store.revoke("bob").unwrap();
        assert_eq!(f.run(NOBODY), (vec![], false));
    }

    #[test]
    fn wake_ups_keep_a_pause_and_a_daily_limit() {
        let f = setup();
        let (host, calls) = service(&["200 OK"; 3]);
        let woken = |n: usize| {
            f.send("ann", "bob");
            assert_eq!(f.run(&host).0.len(), n);
        };
        woken(1);
        f.wait(9);
        woken(0); // too soon
        f.wait(1);
        woken(1);
        f.wait(60);
        woken(0); // twice today already
        f.wait(24 * 60);
        woken(1);
        assert_eq!(calls.try_iter().count(), 3);
    }

    #[test]
    fn a_refusal_is_tried_again_and_does_not_count() {
        let f = setup();
        f.send("ann", "bob");
        let refusals = [
            "401 No",
            "429 Later",
            "503 Busy",
            "302 Elsewhere\r\nlocation: /x",
        ];
        let (host, calls) = service(&refusals);
        for _ in refusals {
            let (done, failing) = f.run(&host);
            assert!(done[0].starts_with("bob refused: "), "{done:?}");
            assert!(failing);
            assert_eq!(f.run(NOBODY), (vec![], true)); // resting, and still failing
            f.wait(10);
        }
        assert_eq!(calls.try_iter().count(), refusals.len()); // no redirect was followed
        assert!(f.run(NOBODY).0[0].starts_with("bob refused: "));
        f.wait(10);
        let (host, _calls) = service(&["200 OK"]);
        assert_eq!(f.run(&host), (vec!["bob woken: 200 OK".into()], false));
    }

    #[test]
    fn an_unclear_end_counts() {
        let f = setup();
        f.send("ann", "bob");
        let (host, _calls) = service(&["500 Oops", ""]);
        for _ in 0..2 {
            let (done, failing) = f.run(&host);
            assert!(done[0].starts_with("bob unclear: "), "{done:?}");
            assert!(failing);
            f.wait(10);
        }
        assert_eq!(f.run(NOBODY), (vec![], true)); // twice today already
    }

    #[test]
    fn a_crash_during_the_call_counts() {
        let f = setup();
        f.send("ann", "bob");
        for _ in 0..2 {
            let Core { store, policy, .. } = &f.core;
            assert!(begin(store, policy, "bob").unwrap().is_some());
            f.wait(10);
        }
        assert_eq!(f.run(NOBODY), (vec![], true));
    }

    #[test]
    fn nobody_is_called_when_the_attempt_cannot_be_stored() {
        for damage in [
            "ALTER TABLE wakes RENAME COLUMN at TO gone",
            "CREATE TRIGGER full BEFORE INSERT ON log BEGIN SELECT RAISE(ABORT, 'full'); END",
        ] {
            let f = setup();
            f.send("ann", "bob");
            let Core { store, policy, .. } = &f.core;
            store.read(|db| db.execute_batch(damage)).unwrap();
            let (host, calls) = service(&["200 OK"]);
            assert!(run(store, policy, &f.alarms, &host).is_err());
            assert!(calls.try_recv().is_err());
        }
    }

    #[test]
    fn the_private_file_is_checked_and_never_quoted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wake.json");
        let error = || load(&path, &policy()).err().unwrap();
        assert!(error().contains("wake.json"));
        for (text, why) in [
            (alarm("eve", "trig_1", TOKEN), "unknown agent"),
            (alarm("bob", "1", TOKEN), "task of bob"),
            (alarm("bob", "trig_1/../2", TOKEN), "task of bob"),
            (alarm("bob", "trig_1", ""), "token of bob"),
            (alarm("bob", "trig_1", "made\nup"), "token of bob"),
            (alarm("ann", "trig_1", TOKEN), "no task for bob"),
            (json!({ "bob": TOKEN }).to_string(), "not valid at 1:"),
        ] {
            std::fs::write(&path, text).unwrap();
            let e = error();
            assert!(e.contains(why), "{e}");
            assert!(!e.contains("made"), "{e}");
        }
    }
}
