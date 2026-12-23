//! Storage: one `SQLite` file.
//!
//! The log is the record of what happened. Each entry holds the hash of the one
//! before it, so a changed or removed entry breaks the chain. It holds a digest
//! of each message and not the message itself. How long message text is kept,
//! and who can read it, can therefore change later without breaking the chain.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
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
    fn hash(&self) -> String {
        digest(&serde_json::to_string(self).expect("strings and numbers always encode"))
    }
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
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(10))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "FULL")?;
        db.pragma_update(None, "foreign_keys", true)?;
        db.execute_batch(SCHEMA)?;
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

    /// Walks the whole log and checks each hash, each link, and the digest of
    /// every message that is still stored.
    pub fn verify(&self) -> std::result::Result<i64, String> {
        self.read(|db| {
            let mut query = db.prepare(
                "SELECT l.seq, l.at, l.actor, l.action, l.task, l.detail, l.body, l.prev, l.hash, e.content
                 FROM log l LEFT JOIN entries e USING (seq) ORDER BY l.seq",
            )?;
            let mut rows = query.query([])?;
            let (mut last, mut prev) = (0, String::new());
            while let Some(r) = rows.next()? {
                let entry = LogEntry {
                    seq: r.get(0)?, at: r.get(1)?, actor: r.get(2)?, action: r.get(3)?,
                    task: r.get(4)?, detail: r.get(5)?, body: r.get(6)?, prev: r.get(7)?,
                };
                let hash: String = r.get(8)?;
                let content: Option<String> = r.get(9)?;
                if entry.seq != last + 1 {
                    return Ok(Err(format!("log entry {} is missing", last + 1)));
                }
                if entry.prev != prev || entry.hash() != hash {
                    return Ok(Err(format!("log entry {} was changed", entry.seq)));
                }
                if content.is_some_and(|c| digest(&c) != entry.body) {
                    return Ok(Err(format!("the message of log entry {} was changed", entry.seq)));
                }
                (last, prev) = (entry.seq, hash);
            }
            Ok(Ok(last))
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

    /// Stops an agent's key and any open invitation at once.
    pub fn revoke(&self, agent: &str) -> Result<()> {
        let now = self.now();
        self.write(|tx| {
            tx.execute("DELETE FROM invites WHERE agent = ?", [agent])?;
            tx.execute("DELETE FROM tokens WHERE agent = ?", [agent])?;
            record(tx, &admin(now, "key-revoked", agent))?;
            Ok(())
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
