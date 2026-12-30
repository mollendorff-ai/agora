//! Storage: one `SQLite` file.
//!
//! The log is the record of what happened. Each entry holds the hash of the one
//! before it, so a changed or removed entry breaks the chain. It holds a digest
//! of each message and not the message itself. How long message text is kept,
//! and who can read it, can therefore change later without breaking the chain.
//! Today nothing is removed, so `verify` reports a message that is missing.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Row, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS tokens (
  agent TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, created INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS invites (
  hash TEXT PRIMARY KEY, agent TEXT NOT NULL, expires INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY, context TEXT NOT NULL, sender TEXT NOT NULL, receiver TEXT NOT NULL,
  kind TEXT NOT NULL, state TEXT NOT NULL, updated INTEGER NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS tasks_receiver ON tasks (receiver, updated DESC);
CREATE INDEX IF NOT EXISTS tasks_sender ON tasks (sender, updated DESC);
CREATE INDEX IF NOT EXISTS tasks_context ON tasks (context);
CREATE TABLE IF NOT EXISTS log (
  seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  task TEXT NOT NULL, detail TEXT NOT NULL, body TEXT NOT NULL,
  prev TEXT NOT NULL, hash TEXT NOT NULL) STRICT;
CREATE TRIGGER IF NOT EXISTS log_no_update BEFORE UPDATE ON log
  BEGIN SELECT RAISE(ABORT, 'the log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS log_no_delete BEFORE DELETE ON log
  BEGIN SELECT RAISE(ABORT, 'the log is append-only'); END;
CREATE TABLE IF NOT EXISTS entries (
  seq INTEGER PRIMARY KEY REFERENCES log (seq), task TEXT NOT NULL REFERENCES tasks (id),
  author TEXT NOT NULL, message_id TEXT NOT NULL, content TEXT NOT NULL,
  UNIQUE (author, message_id)) STRICT;
CREATE INDEX IF NOT EXISTS entries_task ON entries (task, seq);
CREATE TABLE IF NOT EXISTS wakes (
  seq INTEGER PRIMARY KEY REFERENCES log (seq), agent TEXT NOT NULL, at INTEGER NOT NULL,
  upto INTEGER NOT NULL, outcome TEXT NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS wakes_agent ON wakes (agent, seq);
";

pub type Result<T> = std::result::Result<T, rusqlite::Error>;

pub struct Store {
    db: Mutex<Connection>,
    /// Tests move the clock with this. It is zero otherwise.
    pub skew: AtomicI64,
}

/// One log entry, in the exact form that is hashed. Never reorder the fields.
#[derive(Default, Serialize)]
struct LogEntry {
    seq: i64,
    /// Milliseconds since 1970.
    at: i64,
    actor: String,
    action: String,
    task: String,
    detail: String,
    /// SHA-256 of the message content, or empty.
    body: String,
    prev: String,
}

impl LogEntry {
    /// Reads the first eight columns.
    fn read(r: &Row) -> Result<Self> {
        Ok(Self {
            seq: r.get(0)?,
            at: r.get(1)?,
            actor: r.get(2)?,
            action: r.get(3)?,
            task: r.get(4)?,
            detail: r.get(5)?,
            body: r.get(6)?,
            prev: r.get(7)?,
        })
    }

    fn hash(&self) -> String {
        digest(&serde_json::to_string(self).expect("strings and numbers always encode"))
    }
}

/// What a message says about itself, inside the text that the log has the
/// digest of.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ids {
    message_id: String,
    context_id: String,
}

/// A message as it is stored beside its log entry.
struct StoredMessage {
    task: String,
    author: String,
    message_id: String,
    content: String,
    ids: Ids,
}

impl StoredMessage {
    /// Reads the columns after the log's own, if there is a message.
    fn read(r: &Row) -> Result<Option<Self>> {
        #[derive(Deserialize)]
        struct Content {
            message: Ids,
        }
        let Some(content) = r.get::<_, Option<String>>(12)? else {
            return Ok(None);
        };
        // What cannot be read does not match its log entry either.
        let ids = serde_json::from_str(&content).map_or(
            Ids {
                message_id: String::new(),
                context_id: String::new(),
            },
            |c: Content| c.message,
        );
        Ok(Some(Self {
            task: r.get(9)?,
            author: r.get(10)?,
            message_id: r.get(11)?,
            content,
            ids,
        }))
    }

    fn matches(&self, entry: &LogEntry) -> bool {
        digest(&self.content) == entry.body
            && self.task == entry.task
            && self.author == entry.actor
            && self.message_id == self.ids.message_id
    }
}

/// What the log knows about a task: who opened it, in which conversation, and
/// what its newest entry says.
#[derive(Default, PartialEq)]
struct TaskFacts {
    sender: String,
    context: String,
    /// Receiver, kind and state, as the log writes them.
    detail: String,
    updated: i64,
}

/// What happened, for the log. `content` is only hashed here.
pub struct Event<'a> {
    pub at: i64,
    pub actor: &'a str,
    pub action: &'a str,
    pub task: &'a str,
    pub detail: &'a str,
    pub content: &'a str,
}

pub fn digest(s: &str) -> String {
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(s.as_bytes()) {
        for half in [byte >> 4, byte & 15] {
            hex.push(char::from(b"0123456789abcdef"[usize::from(half)]));
        }
    }
    hex
}

pub fn secret(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the system provides randomness");
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// Appends one entry to the log and returns its number.
pub fn record(tx: &Transaction, event: &Event) -> Result<i64> {
    let (last, prev) = head_of(tx)?;
    let entry = LogEntry {
        seq: last + 1,
        at: event.at,
        actor: event.actor.into(),
        action: event.action.into(),
        task: event.task.into(),
        detail: event.detail.into(),
        body: if event.content.is_empty() {
            String::new()
        } else {
            digest(event.content)
        },
        prev,
    };
    tx.execute(
        "INSERT INTO log VALUES (?,?,?,?,?,?,?,?,?)",
        params![
            entry.seq,
            entry.at,
            entry.actor,
            entry.action,
            entry.task,
            entry.detail,
            entry.body,
            entry.prev,
            entry.hash()
        ],
    )?;
    Ok(entry.seq)
}

fn head_of(db: &Connection) -> Result<(i64, String)> {
    let newest = db
        .query_row(
            "SELECT seq, hash FROM log ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(newest.unwrap_or_default())
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        // Everyone's mail is in it, so a new one is for its owner only. SQLite
        // gives the files beside it the same mode, and names what goes wrong.
        let mut new = std::fs::OpenOptions::new();
        let _ = new.write(true).create_new(true).mode(0o600).open(path);
        let store = Self::with(Connection::open(path)?)?;
        store.read(|db| {
            db.pragma_update(None, "journal_mode", "WAL")?;
            db.execute_batch(SCHEMA)
        })?;
        Ok(store)
    }

    /// Opens a database that must be there. A wrong path is an error, and
    /// makes no new file: an empty mailbox would pass every check.
    pub fn open_existing(path: &Path) -> Result<Self> {
        let flags = OpenFlags::default() - OpenFlags::SQLITE_OPEN_CREATE;
        Self::with(Connection::open_with_flags(path, flags)?)
    }

    fn with(db: Connection) -> Result<Self> {
        db.busy_timeout(Duration::from_secs(10))?;
        db.pragma_update(None, "synchronous", "FULL")?;
        db.pragma_update(None, "foreign_keys", true)?;
        Ok(Self {
            db: Mutex::new(db),
            skew: AtomicI64::new(0),
        })
    }

    /// Milliseconds since 1970.
    pub fn now(&self) -> i64 {
        chrono::Utc::now().timestamp_millis() + self.skew.load(Ordering::Relaxed)
    }

    pub fn read<T, E>(
        &self,
        f: impl FnOnce(&Connection) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        // A panic while the lock was held has already rolled its transaction back.
        f(&self
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// Runs `f` in one write transaction: all of it is stored, or none of it.
    pub fn write<T, E: From<rusqlite::Error>>(
        &self,
        f: impl FnOnce(&Transaction) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        let mut db = self
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// Number and hash of the newest log entry.
    pub fn head(&self) -> Result<(i64, String)> {
        self.read(head_of)
    }

    pub fn log_hash(&self, seq: i64) -> Result<Option<String>> {
        self.read(|db| {
            db.query_row("SELECT hash FROM log WHERE seq = ?", [seq], |r| r.get(0))
                .optional()
        })
    }

    /// Walks the whole log and checks each hash and each link. Then compares
    /// with the log what is stored beside it: who wrote each message, in which
    /// task, its id and its text, and what each task says about itself.
    ///
    /// Whoever rewrites the log from some entry to its end, or cuts its end
    /// off, is found only with a hash that is kept elsewhere. Keys,
    /// invitations and wake-ups are not compared.
    pub fn verify(&self) -> std::result::Result<i64, String> {
        self.read(|db| {
            // One view of everything, while the server goes on writing.
            let tx = db.unchecked_transaction()?;
            let mut query = tx.prepare(
                "SELECT l.seq, l.at, l.actor, l.action, l.task, l.detail, l.body, l.prev, l.hash,
                        e.task, e.author, e.message_id, e.content
                 FROM log l LEFT JOIN entries e USING (seq) ORDER BY l.seq",
            )?;
            let mut rows = query.query([])?;
            let mut tasks: BTreeMap<String, TaskFacts> = BTreeMap::new();
            let (mut last, mut prev) = (0, String::new());
            while let Some(r) = rows.next()? {
                let entry = LogEntry::read(r)?;
                let hash: String = r.get(8)?;
                let seq = entry.seq;
                if seq != last + 1 {
                    return Ok(Err(format!("log entry {} is missing", last + 1)));
                }
                if entry.prev != prev || entry.hash() != hash {
                    return Ok(Err(format!("log entry {seq} was changed")));
                }
                let message = StoredMessage::read(r)?;
                if message.is_none() && !entry.body.is_empty() {
                    return Ok(Err(format!("the message of log entry {seq} is missing")));
                }
                if message.as_ref().is_some_and(|m| !m.matches(&entry)) {
                    return Ok(Err(format!("the message of log entry {seq} was changed")));
                }
                if !entry.task.is_empty() {
                    let facts = tasks.entry(entry.task).or_insert_with(|| TaskFacts {
                        sender: entry.actor,
                        context: message.map(|m| m.ids.context_id).unwrap_or_default(),
                        ..TaskFacts::default()
                    });
                    (facts.detail, facts.updated) = (entry.detail, entry.at);
                }
                (last, prev) = (seq, hash);
            }
            let stray = "SELECT min(seq) FROM entries WHERE seq NOT IN (SELECT seq FROM log)";
            if let Some(seq) = tx.query_row(stray, [], |r| r.get::<_, Option<i64>>(0))? {
                return Ok(Err(format!("message {seq} is not in the log")));
            }
            let mut query = tx.prepare(
                "SELECT id, sender, context, receiver || ' ' || kind || ' ' || state, updated
                 FROM tasks ORDER BY id",
            )?;
            let mut rows = query.query([])?;
            while let Some(r) = rows.next()? {
                let id: String = r.get(0)?;
                let stored = TaskFacts {
                    sender: r.get(1)?,
                    context: r.get(2)?,
                    detail: r.get(3)?,
                    updated: r.get(4)?,
                };
                if tasks.remove(&id) != Some(stored) {
                    return Ok(Err(format!("task {id} was changed")));
                }
            }
            Ok(match tasks.keys().next() {
                Some(id) => Err(format!("task {id} is missing")),
                None => Ok(last),
            })
        })
        .unwrap_or_else(|e: rusqlite::Error| Err(e.to_string()))
    }

    /// Makes a single-use code that an agent's key can be collected with. Only
    /// its hash is stored.
    pub fn invite(&self, agent: &str, valid: chrono::Duration) -> Result<String> {
        let (code, now) = (secret(""), self.now());
        self.write(|tx| {
            tx.execute(
                "DELETE FROM invites WHERE agent = ? OR expires < ?",
                params![agent, now],
            )?;
            tx.execute(
                "INSERT INTO invites VALUES (?,?,?)",
                params![digest(&code), agent, now + valid.num_milliseconds()],
            )?;
            record(tx, &admin(now, "invite", agent))
        })?;
        Ok(code)
    }

    /// The agent that this code is for, if the code still works.
    pub fn invite_for(&self, code: &str) -> Result<Option<String>> {
        self.read(|db| {
            db.query_row(
                "SELECT agent FROM invites WHERE hash = ? AND expires >= ?",
                params![digest(code), self.now()],
                |r| r.get(0),
            )
            .optional()
        })
    }

    /// Swaps a code for a new key. The agent's old key stops working.
    pub fn redeem(&self, code: &str) -> Result<Option<(String, String)>> {
        let now = self.now();
        self.write(|tx| {
            let agent: Option<String> = tx
                .query_row(
                    "DELETE FROM invites WHERE hash = ? AND expires >= ? RETURNING agent",
                    params![digest(code), now],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(agent) = agent else { return Ok(None) };
            let token = secret("agora_");
            tx.execute(
                "INSERT OR REPLACE INTO tokens VALUES (?,?,?)",
                params![agent, digest(&token), now],
            )?;
            record(
                tx,
                &Event {
                    actor: &agent,
                    detail: "",
                    ..admin(now, "key-issued", "")
                },
            )?;
            Ok(Some((agent, token)))
        })
    }

    /// Stops an agent's key and any invitation at once. False if there was
    /// neither, and then nothing is written.
    pub fn revoke(&self, agent: &str) -> Result<bool> {
        let now = self.now();
        self.write(|tx| {
            let stopped = tx.execute("DELETE FROM invites WHERE agent = ?", [agent])?
                + tx.execute("DELETE FROM tokens WHERE agent = ?", [agent])?;
            if stopped > 0 {
                record(tx, &admin(now, "key-revoked", agent))?;
            }
            Ok(stopped > 0)
        })
    }

    /// The agent that holds this key.
    pub fn whose(&self, token: &str) -> Result<Option<String>> {
        self.read(|db| {
            db.query_row(
                "SELECT agent FROM tokens WHERE hash = ?",
                [digest(token)],
                |r| r.get(0),
            )
            .optional()
        })
    }

    /// Who has a key, and since when.
    pub fn keys(&self) -> Result<Vec<(String, i64)>> {
        self.read(|db| {
            db.prepare("SELECT agent, created FROM tokens ORDER BY agent")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect()
        })
    }
}

fn admin<'a>(at: i64, action: &'a str, detail: &'a str) -> Event<'a> {
    Event {
        at,
        actor: "admin",
        action,
        task: "",
        detail,
        content: "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{message_with, setup};
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    /// Each of these was once called "none changed".
    #[tokio::test]
    async fn verify_compares_the_log_with_what_is_stored() {
        let (f, _dir, db) = setup().await;
        let (ann, bob) = (f.key("ann"), f.key("bob"));
        let first = f.send(&ann, "bob", "m1", "Launch?").await;
        let second = message_with("m2", "Land?", &json!({ "contextId": "c2" }));
        f.post(200, &ann, "/agents/bob/message:send", &second).await;
        let taken = json!({ "state": "TASK_STATE_WORKING" });
        let path = format!("/agents/bob/tasks/{}:respond", first.id);
        f.post(200, &bob, &path, &taken).await;
        let cancel = format!("/tasks/{}:cancel", first.id);
        f.post(200, &ann, &cancel, "{}").await;
        assert_eq!(f.core.store.verify(), Ok(8));

        let copy = db.with_file_name("copy.db");
        for (change, told) in [
            (
                "UPDATE entries SET author = 'cat' WHERE seq = 5",
                "the message of log entry 5 was changed",
            ),
            (
                "UPDATE entries SET message_id = 'm3' WHERE seq = 5",
                "the message of log entry 5 was changed",
            ),
            (
                "UPDATE entries SET task = (SELECT task FROM entries WHERE seq = 6) WHERE seq = 5",
                "the message of log entry 5 was changed",
            ),
            (
                "UPDATE entries SET content = replace(content, 'Launch', 'Lunch')",
                "the message of log entry 5 was changed",
            ),
            (
                "DELETE FROM entries WHERE seq = 5",
                "the message of log entry 5 is missing",
            ),
            (
                "INSERT INTO entries SELECT 7, task, 'bob', 'm4', content FROM entries WHERE seq = 5",
                "the message of log entry 7 was changed",
            ),
            (
                "INSERT INTO entries SELECT 99, task, 'bob', 'm4', content FROM entries WHERE seq = 5",
                "message 99 is not in the log",
            ),
            (
                "UPDATE tasks SET sender = 'cat' WHERE context = 'c2'",
                "was changed",
            ),
            (
                "UPDATE tasks SET receiver = 'cat' WHERE context = 'c2'",
                "was changed",
            ),
            (
                "UPDATE tasks SET kind = 'review' WHERE context = 'c2'",
                "was changed",
            ),
            (
                "UPDATE tasks SET state = 'TASK_STATE_COMPLETED' WHERE context = 'c2'",
                "was changed",
            ),
            (
                "UPDATE tasks SET updated = updated + 1 WHERE context = 'c2'",
                "was changed",
            ),
            (
                "UPDATE tasks SET context = 'c3' WHERE context = 'c2'",
                "was changed",
            ),
            (
                "UPDATE tasks SET id = 'other' WHERE context = 'c2'",
                "was changed",
            ),
            ("DELETE FROM tasks WHERE context = 'c2'", "is missing"),
            (
                "INSERT INTO tasks SELECT 'more', context, sender, receiver, kind, state, updated FROM tasks WHERE context = 'c2'",
                "task more was changed",
            ),
        ] {
            let _ = std::fs::remove_file(&copy);
            f.core
                .store
                .read(|db| db.execute("VACUUM INTO ?", [copy.to_str()]))
                .unwrap();
            let store = Store::open_existing(&copy).unwrap();
            assert_eq!(store.verify(), Ok(8));
            store
                .read(|db| db.execute_batch("PRAGMA foreign_keys = off"))
                .unwrap();
            assert_ne!(store.write(|tx| tx.execute(change, [])).unwrap(), 0);
            let why = store.verify().unwrap_err();
            assert!(why.contains(told), "{change}: {why}");
        }
    }

    #[test]
    fn verify_checks_each_hash_and_each_link() {
        let dir = tempfile::tempdir().unwrap();
        for (number, right_hash) in [(2, false), (3, true)] {
            let store = Store::open(&dir.path().join(format!("{number}.db"))).unwrap();
            for name in ["ann", "bob", "cat"] {
                store.invite(name, chrono::Duration::hours(1)).unwrap();
            }
            store
                .write(|tx| {
                    tx.execute("DROP TRIGGER log_no_update", [])?;
                    tx.execute("UPDATE log SET detail = 'dan' WHERE seq = 2", [])?;
                    let columns = "seq, at, actor, action, task, detail, body, prev";
                    let entry = tx.query_row(
                        &format!("SELECT {columns} FROM log WHERE seq = 2"),
                        [],
                        LogEntry::read,
                    )?;
                    // Whoever changes an entry can make its hash right again.
                    // Then the link of the next one gives it away.
                    if right_hash {
                        tx.execute("UPDATE log SET hash = ? WHERE seq = 2", [entry.hash()])?;
                    }
                    Ok::<_, rusqlite::Error>(())
                })
                .unwrap();
            let why = store.verify().unwrap_err();
            assert_eq!(why, format!("log entry {number} was changed"));
        }
    }

    #[test]
    fn verify_misses_no_gap() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("agora.db")).unwrap();
        store.invite("ann", chrono::Duration::hours(1)).unwrap();
        // The first entry says that it is the second, and its hash is right.
        let entry = LogEntry {
            seq: 2,
            ..LogEntry::default()
        };
        store
            .write(|tx| {
                tx.execute_batch("DROP TRIGGER log_no_delete; DELETE FROM log")?;
                tx.execute(
                    "INSERT INTO log VALUES (2, 0, '', '', '', '', '', '', ?)",
                    [entry.hash()],
                )
            })
            .unwrap();
        assert_eq!(store.verify(), Err("log entry 1 is missing".into()));
    }

    /// The command runs beside the server. Mail that arrives while it reads is
    /// not tampering.
    #[tokio::test(flavor = "multi_thread")]
    async fn verify_can_run_while_mail_arrives() {
        let (f, _dir, db) = setup().await;
        let ann = f.key("ann");
        let (done, stop) = std::sync::mpsc::channel::<()>();
        let checks = std::thread::spawn(move || {
            let store = Store::open_existing(&db).unwrap();
            while stop.try_recv().is_err() {
                store.verify().unwrap();
            }
        });
        for i in 0..50 {
            f.send(&ann, "bob", &format!("m{i}"), "x").await;
        }
        done.send(()).unwrap();
        checks.join().unwrap();
    }

    #[test]
    fn only_its_owner_can_read_a_new_database() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agora.db");
        let store = Store::open(&db).unwrap();
        store.invite("ann", chrono::Duration::hours(1)).unwrap();
        for file in ["agora.db", "agora.db-wal", "agora.db-shm"] {
            let mode = dir.path().join(file).metadata().unwrap().permissions();
            assert_eq!(mode.mode() & 0o777, 0o600, "{file}");
        }
        drop(store);
        // One that is there already is opened as it is.
        std::fs::set_permissions(&db, PermissionsExt::from_mode(0o640)).unwrap();
        assert_eq!(Store::open(&db).unwrap().head().unwrap().0, 1);
        assert_eq!(db.metadata().unwrap().permissions().mode() & 0o777, 0o640);
        Store::open(&dir.path().join("nowhere/agora.db"))
            .map(drop)
            .unwrap_err();
    }

    #[test]
    fn a_database_that_is_not_there_is_not_made() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agora.db");
        Store::open_existing(&db).map(drop).unwrap_err();
        assert!(!db.exists());
        // An empty file is not a mailbox either.
        std::fs::write(&db, "").unwrap();
        let why = Store::open_existing(&db).unwrap().verify().unwrap_err();
        assert!(why.contains("no such table"), "{why}");
    }
}
