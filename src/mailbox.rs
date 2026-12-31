//! The A2A operations. A message opens a task that waits in the receiver's
//! mailbox. The receiver finds it with List Tasks and answers it with
//! `respond`, which is the one operation that A2A itself does not have.

use crate::{
    policy::{AgentInfo, Policy, is_name},
    signature::{EXTENSION, KeyList, Seen, Shown, read},
    store::{Event, Store, record},
};
use a2a::{
    A2AError, AgentCard, Artifact, CancelTaskRequest, DeleteTaskPushNotificationConfigRequest,
    GetExtendedAgentCardRequest, GetTaskPushNotificationConfigRequest, GetTaskRequest,
    ListTaskPushNotificationConfigsRequest, ListTaskPushNotificationConfigsResponse,
    ListTasksRequest, ListTasksResponse, Message, Part, PartContent, Role, SendMessageRequest,
    SendMessageResponse, StreamResponse, SubscribeToTaskRequest, Task, TaskPushNotificationConfig,
    TaskState, TaskStatus, error_code, new_context_id, new_task_id,
};
use a2a_server::{RequestHandler, ServiceParams};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::DateTime;
use futures::stream::BoxStream;
use rusqlite::{Connection, OptionalExtension, Row, Transaction, params, types::Value as Sql};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, OnceLock},
};

/// What the server established about a request before it got here.
#[derive(Clone, Debug)]
pub struct Call {
    /// Named by the key, never by the message.
    pub caller: String,
    /// Whose mailbox was addressed, or nothing for all of Agora.
    pub mailbox: Option<String>,
    /// Which way the request came in: `A2A` or `MCP`.
    pub door: &'static str,
    /// Why this was forbidden, if it was. The library has no such error and
    /// would answer 500, so the server turns it into a 403.
    pub denied: Arc<OnceLock<String>>,
}

pub const A2A: &str = "a2a";
pub const MCP: &str = "mcp";

tokio::task_local! {
    /// The library hands headers to the handler, and a client controls those.
    /// The caller's name travels here instead.
    pub static CALL: Call;
}

/// "You are known, but may not do this", in JSON-RPC.
const FORBIDDEN: i32 = -32050;

pub enum Refusal {
    Protocol(A2AError),
    Database(rusqlite::Error),
    Encoding(serde_json::Error),
}

impl From<A2AError> for Refusal {
    fn from(e: A2AError) -> Self {
        Self::Protocol(e)
    }
}
impl From<rusqlite::Error> for Refusal {
    fn from(e: rusqlite::Error) -> Self {
        Self::Database(e)
    }
}
impl From<serde_json::Error> for Refusal {
    fn from(e: serde_json::Error) -> Self {
        Self::Encoding(e)
    }
}
impl From<Refusal> for A2AError {
    fn from(r: Refusal) -> Self {
        let cause = match r {
            Refusal::Protocol(e) => return e,
            Refusal::Database(e) => e.to_string(),
            Refusal::Encoding(e) => e.to_string(),
        };
        tracing::error!(cause, "internal error");
        A2AError::internal("internal error")
    }
}

type Outcome<T> = Result<T, Refusal>;

fn invalid<T>(why: impl Into<String>) -> Outcome<T> {
    Err(A2AError::invalid_params(why).into())
}
fn unsupported<T>(why: &str) -> Outcome<T> {
    Err(A2AError::unsupported_operation(why).into())
}
fn forbidden<T>(why: impl Into<String>) -> Outcome<T> {
    Err(A2AError::new(FORBIDDEN, why).into())
}

/// Body of `POST /agents/{me}/tasks/{id}:respond`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Response {
    pub state: TaskState,
    pub message: Option<Reply>,
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
}

/// A message whose role may be left out, since only one role is possible.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    pub message_id: String,
    pub context_id: Option<String>,
    pub task_id: Option<String>,
    pub parts: Vec<Part>,
    pub metadata: Option<HashMap<String, Value>>,
    pub extensions: Option<Vec<String>>,
}

struct TaskRow {
    id: String,
    context: String,
    sender: String,
    receiver: String,
    kind: String,
    state: TaskState,
    updated: i64,
}

impl TaskRow {
    /// The task as A2A shows it, without its messages.
    fn empty(&self) -> Task {
        Task {
            id: self.id.clone(),
            context_id: self.context.clone(),
            status: TaskStatus {
                state: self.state.clone(),
                message: None,
                timestamp: DateTime::from_timestamp_millis(self.updated),
            },
            artifacts: None,
            history: None,
            metadata: Some(HashMap::from([
                (format!("{OWN}from"), self.sender.clone().into()),
                (format!("{OWN}to"), self.receiver.clone().into()),
                (format!("{OWN}kind"), self.kind.clone().into()),
            ])),
        }
    }
}

const COLUMNS: &str = "id, context, sender, receiver, kind, state, updated";
const NEWEST: &str = "updated DESC, id DESC";

fn task_row(r: &Row) -> rusqlite::Result<TaskRow> {
    let state: String = r.get(5)?;
    Ok(TaskRow {
        id: r.get(0)?,
        context: r.get(1)?,
        sender: r.get(2)?,
        receiver: r.get(3)?,
        kind: r.get(4)?,
        updated: r.get(6)?,
        state: serde_json::from_value(Value::String(state)).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
        })?,
    })
}

fn state_name(state: &TaskState) -> String {
    match serde_json::to_value(state) {
        Ok(Value::String(s)) => s,
        _ => unreachable!("a state always encodes as a string"),
    }
}

/// What one log entry adds to a task.
#[derive(Deserialize, Serialize)]
pub struct Content {
    pub message: Message,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<Artifact>,
}

impl Content {
    /// Reads a stored entry, and writes on it who sent it and when.
    fn stored(raw: &str, author: &str, at: i64) -> Outcome<Self> {
        let mut content: Self = serde_json::from_str(raw)?;
        let at = DateTime::from_timestamp_millis(at).unwrap_or_default();
        let at = at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let meta = content.message.metadata.get_or_insert_default();
        meta.insert(format!("{OWN}from"), author.into());
        meta.insert(format!("{OWN}at"), at.into());
        Ok(content)
    }
}

/// How many levels a message may have, one inside the other. A deeper one could
/// be stored, and then no list with it could be read.
const DEEP: usize = 32;

fn depth(value: &Value) -> usize {
    let inside = match value {
        Value::Array(list) => list.iter().map(depth).max(),
        Value::Object(fields) => fields.values().map(depth).max(),
        _ => return 0,
    };
    1 + inside.unwrap_or(0)
}

/// Mail for one agent. The numbers count all of it, also what is left out.
pub struct Inbox {
    /// Sent to this agent, and not taken yet. Oldest first.
    pub waiting: (i32, Vec<Task>),
    /// Taken by this agent, and not answered yet.
    pub taken: (i32, Vec<Task>),
    /// Sent to this agent, and taken back by the sender. Newest first.
    pub canceled: (i32, Vec<Task>),
    /// Sent by this agent, and answered. That includes words that came with
    /// taking it. Newest first.
    pub answers: (i32, Vec<Task>),
}

/// A condition in SQL, with its values.
#[derive(Clone)]
struct Filter {
    sql: String,
    args: Vec<Sql>,
}

impl Filter {
    fn add(&mut self, condition: &str, values: impl IntoIterator<Item = Sql>) {
        self.sql.push_str(" AND ");
        self.sql.push_str(condition);
        self.args.extend(values);
    }

    fn count(&self, db: &Connection) -> rusqlite::Result<i32> {
        db.query_row(
            &format!("SELECT count(*) FROM tasks WHERE {}", self.sql),
            rusqlite::params_from_iter(&self.args),
            |r| r.get(0),
        )
    }

    fn tasks(&self, db: &Connection, order: &str, limit: i32) -> rusqlite::Result<Vec<TaskRow>> {
        db.prepare(&format!(
            "SELECT {COLUMNS} FROM tasks WHERE {} ORDER BY {order} LIMIT {limit}",
            self.sql
        ))?
        .query_map(rusqlite::params_from_iter(&self.args), task_row)?
        .collect()
    }
}

/// Agora's own facts about a task or a message start with this. They are
/// removed from what agents send, so nobody can forge them.
pub const OWN: &str = "agora.";

fn clean(metadata: &mut Option<HashMap<String, Value>>) {
    if let Some(m) = metadata {
        m.retain(|k, _| !k.starts_with(OWN));
    }
}

fn plain_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

/// Accepts text and structured data. Files and links are refused: this server
/// is for messages, and a link would make an agent fetch things.
fn check_parts(parts: &mut [Part]) -> Outcome<()> {
    if parts.is_empty() {
        return invalid("a message needs at least one part");
    }
    for part in parts {
        if !matches!(part.content, PartContent::Text(_) | PartContent::Data(_)) {
            return Err(A2AError::new(
                error_code::CONTENT_TYPE_NOT_SUPPORTED,
                "only text and data parts are accepted",
            )
            .into());
        }
        clean(&mut part.metadata);
    }
    Ok(())
}

/// Checks a message, and writes on it which door it came through.
fn check_message(msg: &mut Message, door: &str) -> Outcome<()> {
    // The wire format writes an absent id as an empty one.
    msg.context_id = msg.context_id.take().filter(|c| !c.is_empty());
    msg.task_id = msg.task_id.take().filter(|t| !t.is_empty());
    if !plain_id(&msg.message_id) {
        return invalid("messageId is missing or not valid");
    }
    if msg.context_id.as_deref().is_some_and(|c| !plain_id(c)) {
        return invalid("contextId is not valid");
    }
    clean(&mut msg.metadata);
    let meta = msg.metadata.get_or_insert_default();
    meta.insert(format!("{OWN}door"), door.into());
    check_parts(&mut msg.parts)
}

/// The mailbox rules, without anything asynchronous.
pub struct Core {
    pub store: Store,
    pub policy: Policy,
    /// The crew's public keys, for the check on arrival.
    pub key_list: KeyList,
}

impl Core {
    // --- Reading

    /// Everyone in the crew, and what the caller may send to each. There is
    /// nothing about sending in the caller's own row: an empty list there was
    /// taken for a refusal.
    pub fn crew(&self, caller: &str) -> rusqlite::Result<BTreeMap<String, Value>> {
        let keys = self.store.keys()?;
        let policy = &self.policy;
        let row = |(name, info): (&String, &AgentInfo)| {
            let mut row = json!({
                "description": info.description,
                "hasKey": keys.iter().any(|(n, _)| n == name),
            });
            if name != caller {
                let kinds: BTreeSet<&String> = policy
                    .rules
                    .iter()
                    .flat_map(|r| &r.kinds)
                    .filter(|k| policy.allows(caller, name, k))
                    .collect();
                row["youMaySend"] = json!(kinds);
            }
            (name.clone(), row)
        };
        Ok(policy.agents.iter().map(row).collect())
    }

    /// What this caller may see at all: an observer sees everything, and an
    /// agent sees what it sent or received.
    fn visible(&self, call: &Call) -> Filter {
        let mut filter = Filter {
            sql: "1".into(),
            args: vec![],
        };
        if !self.policy.is_observer(&call.caller) {
            let me = || Sql::from(call.caller.clone());
            filter.add("(sender = ? OR receiver = ?)", [me(), me()]);
        }
        if let Some(mailbox) = &call.mailbox {
            filter.add("receiver = ?", [mailbox.clone().into()]);
        }
        filter
    }

    /// The caller's mail, at most `limit` tasks of each sort.
    pub fn inbox(&self, call: &Call, limit: i32) -> Outcome<Inbox> {
        const ANSWERED: &str = "sender = ? AND (state IN ('TASK_STATE_COMPLETED',
            'TASK_STATE_FAILED', 'TASK_STATE_REJECTED', 'TASK_STATE_INPUT_REQUIRED')
            OR state = 'TASK_STATE_WORKING' AND receiver =
              (SELECT author FROM entries WHERE task = tasks.id ORDER BY seq DESC LIMIT 1))";
        self.store.read(|db| {
            let sort = |condition: &str, order: &str| {
                let mut filter = self.visible(call);
                filter.add(condition, [call.caller.clone().into()]);
                let tasks = filter.tasks(db, order, limit)?;
                let tasks = tasks.iter().map(|t| Self::task(db, t, None, true));
                Ok::<_, Refusal>((filter.count(db)?, tasks.collect::<Outcome<_>>()?))
            };
            let mine = |state: &str| format!("receiver = ? AND state = 'TASK_STATE_{state}'");
            Ok(Inbox {
                waiting: sort(&mine("SUBMITTED"), "updated, id")?,
                taken: sort(&mine("WORKING"), NEWEST)?,
                canceled: sort(&mine("CANCELED"), NEWEST)?,
                answers: sort(ANSWERED, NEWEST)?,
            })
        })
    }

    /// Every message of a conversation that the caller may see, oldest first,
    /// each with its task. Someone else's conversation looks the same as one
    /// that does not exist: empty. Only [`Self::send`] tells them apart, and
    /// only to someone who knows the id.
    pub fn thread(&self, call: &Call, context: &str) -> Outcome<Vec<(Task, Content)>> {
        let mut filter = self.visible(call);
        filter.add("context = ?", [context.to_owned().into()]);
        self.store.read(|db| {
            let mut query = db.prepare(&format!(
                "SELECT {COLUMNS}, author, content, at FROM entries JOIN log USING (seq) JOIN tasks ON tasks.id = entries.task WHERE {} ORDER BY seq",
                filter.sql
            ))?;
            let mut rows = query.query(rusqlite::params_from_iter(filter.args))?;
            let mut messages = Vec::new();
            while let Some(r) = rows.next()? {
                let (raw, author): (String, String) = (r.get("content")?, r.get("author")?);
                let entry = Content::stored(&raw, &author, r.get("at")?)?;
                messages.push((task_row(r)?.empty(), entry));
            }
            Ok(messages)
        })
    }

    /// Loads a task that the caller may see. Someone else's task looks the
    /// same as a task that does not exist.
    fn find(&self, db: &Connection, call: &Call, id: &str) -> Outcome<TaskRow> {
        let found = db
            .query_row(
                &format!("SELECT {COLUMNS} FROM tasks WHERE id = ?"),
                [id],
                task_row,
            )
            .optional()?;
        found
            .filter(|t| {
                call.caller == t.sender
                    || call.caller == t.receiver
                    || self.policy.is_observer(&call.caller)
            })
            .filter(|t| call.mailbox.as_ref().is_none_or(|m| *m == t.receiver))
            .ok_or_else(|| A2AError::task_not_found(id).into())
    }

    fn task(db: &Connection, t: &TaskRow, history: Option<i32>, artifacts: bool) -> Outcome<Task> {
        let mut query = db.prepare_cached(
            "SELECT e.author, e.content, l.at FROM entries e JOIN log l USING (seq) WHERE e.task = ? ORDER BY e.seq",
        )?;
        let mut rows = query.query([&t.id])?;
        let (mut messages, mut made, mut answer) = (Vec::new(), Vec::new(), None);
        while let Some(r) = rows.next()? {
            let author: String = r.get(0)?;
            let mut content = Content::stored(&r.get::<_, String>(1)?, &author, r.get(2)?)?;
            made.append(&mut content.artifacts);
            if author == t.receiver {
                answer = Some(content.message.clone());
            }
            messages.push(content.message);
        }
        if let Some(n) = history {
            let keep = usize::try_from(n).unwrap_or(0).min(messages.len());
            messages.drain(..messages.len() - keep);
        }
        let mut task = t.empty();
        task.status.message = answer;
        task.artifacts = (artifacts && !made.is_empty()).then_some(made);
        task.history = Some(messages);
        Ok(task)
    }

    pub fn get(&self, call: &Call, req: &GetTaskRequest) -> Outcome<Task> {
        self.store.read(|db| {
            let t = self.find(db, call, &req.id)?;
            Self::task(db, &t, req.history_length, true)
        })
    }

    pub fn list(&self, call: &Call, req: ListTasksRequest) -> Outcome<ListTasksResponse> {
        let size = req.page_size.filter(|n| *n != 0).unwrap_or(50);
        if !(1..=100).contains(&size) {
            return invalid("pageSize must be from 1 to 100");
        }
        let mut filter = self.visible(call);
        if let Some(context) = req.context_id.filter(|c| !c.is_empty()) {
            filter.add("context = ?", [context.into()]);
        }
        if let Some(state) = req.status.filter(|s| *s != TaskState::Unspecified) {
            filter.add("state = ?", [state_name(&state).into()]);
        }
        if let Some(after) = req.status_timestamp_after {
            filter.add("updated >= ?", [after.timestamp_millis().into()]);
        }
        let all = filter.clone();
        if let Some(token) = req.page_token.filter(|t| !t.is_empty()) {
            let cursor = URL_SAFE_NO_PAD
                .decode(token)
                .ok()
                .and_then(|b| String::from_utf8(b).ok());
            let parsed = cursor
                .as_deref()
                .and_then(|c| c.split_once(' '))
                .and_then(|(at, id)| Some((at.parse::<i64>().ok()?, id.to_owned())));
            let Some((at, id)) = parsed else {
                return invalid("pageToken is not valid");
            };
            filter.add("(updated, id) < (?, ?)", [at.into(), id.into()]);
        }
        let page_len = size.unsigned_abs() as usize;

        self.store.read(|db| {
            let mut found = filter.tasks(db, NEWEST, size + 1)?;
            let mut next_page_token = String::new();
            if found.len() > page_len {
                found.truncate(page_len);
                if let Some(last) = found.last() {
                    next_page_token =
                        URL_SAFE_NO_PAD.encode(format!("{} {}", last.updated, last.id));
                }
            }
            let with_artifacts = req.include_artifacts.unwrap_or(false);
            let tasks = found
                .iter()
                .map(|t| Self::task(db, t, req.history_length, with_artifacts))
                .collect::<Outcome<Vec<_>>>()?;
            Ok(ListTasksResponse {
                tasks,
                next_page_token,
                page_size: size,
                total_size: all.count(db)?,
            })
        })
    }

    // --- Writing

    /// The task in which this author already sent this messageId, if any. A
    /// client that is unsure whether a send arrived can safely send it again.
    /// `state` and `artifacts` are what an answer brings beside its message.
    fn repeated(
        tx: &Transaction,
        author: &str,
        msg: &Message,
        state: Option<&TaskState>,
        artifacts: &[Artifact],
    ) -> Outcome<Option<String>> {
        let before: Option<(String, String, String, bool)> = tx
            .query_row(
                "SELECT e.task, e.content, l.detail,
                    EXISTS (SELECT 1 FROM entries WHERE task = e.task AND seq < e.seq)
                 FROM entries e JOIN log l USING (seq)
                 WHERE e.author = ? AND e.message_id = ?",
                [author, &msg.message_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((task, raw, detail, added)) = before else {
            return Ok(None);
        };
        let content: Content = serde_json::from_str(&raw)?;
        // What is stored was written and read again, which changes some numbers a
        // little. So the same is done to what came now.
        let (message, artifacts) = (msg.clone(), artifacts.to_vec());
        let now = serde_json::to_string(&Content { message, artifacts })?;
        let now: Content = serde_json::from_str(&now)?;
        let (first, msg) = (&content.message, &now.message);
        let signature = |m: &Message| m.metadata.as_ref().and_then(|m| m.get(EXTENSION).cloned());
        let beside = |m: &Message| {
            let all = m.metadata.iter().flatten();
            all.filter(|(k, _)| *k != EXTENSION && !k.starts_with(OWN))
                .filter(|(k, v)| *k != "kind" || *v != "message") // as good as none
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<BTreeMap<_, _>>()
        };
        let names = |list: &Option<Vec<String>>| {
            let all = list.iter().flatten().filter(|e| *e != EXTENSION);
            all.cloned().collect::<Vec<_>>()
        };
        // The log's detail ends with the state that the message left.
        let left = |s: &TaskState| detail.ends_with(&format!(" {}", state_name(s)));
        if first.parts != msg.parts
            || msg.task_id.as_ref().map_or(added, |t| *t != task)
            || (msg.context_id.is_some() && msg.context_id != first.context_id)
            || beside(first) != beside(msg)
            || names(&first.extensions) != names(&msg.extensions)
            || names(&first.reference_task_ids) != names(&msg.reference_task_ids)
            || !state.is_none_or(left)
            || json!(content.artifacts) != json!(now.artifacts)
        {
            return invalid("messageId was already used for another message");
        }
        if signature(first) != signature(msg) {
            return invalid(
                "this message is here already, with another signature or none. To send it again, send exactly what you sent first",
            );
        }
        Ok(Some(task))
    }

    /// Only its members add to a conversation. A member can bring someone in,
    /// by writing to them there.
    fn check_member(tx: &Transaction, author: &str, conversation: &str) -> Outcome<()> {
        let outside: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM tasks WHERE context = ?2)
                AND NOT EXISTS (SELECT 1 FROM tasks WHERE context = ?2 AND ?1 IN (sender, receiver))",
            [author, conversation],
            |r| r.get(0),
        )?;
        if outside {
            return forbidden(
                "you are not in this conversation. Open a new one, or let a member write to you there",
            );
        }
        Ok(())
    }

    /// `ends` is for a message that finishes its task. A full conversation
    /// does not stop that, or its tasks would wait forever.
    fn check_limits(
        &self,
        tx: &Transaction,
        author: &str,
        conversation: &str,
        ends: bool,
    ) -> Outcome<()> {
        let limits = &self.policy.limits;
        let day: i64 = tx.query_row(
            "SELECT count(*) FROM entries JOIN log USING (seq) WHERE author = ? AND at > ?",
            params![author, self.store.now() - 24 * 60 * 60 * 1000],
            |r| r.get(0),
        )?;
        if day >= limits.messages_per_day {
            return Err(A2AError::invalid_request(format!(
                "daily limit reached: {day} messages in 24 hours"
            ))
            .into());
        }
        let here: i64 = tx.query_row(
            "SELECT count(*) FROM entries JOIN tasks ON tasks.id = entries.task WHERE context = ?",
            [conversation],
            |r| r.get(0),
        )?;
        if here >= limits.messages_per_context && !ends {
            return Err(A2AError::invalid_request(format!(
                "conversation limit reached: {here} messages in this context"
            ))
            .into());
        }
        Ok(())
    }

    /// Refuses a signature that does not hold. This catches a slip early. What
    /// makes a message signed is the reader's own check.
    fn check_signature(&self, tx: &Transaction, t: &TaskRow, msg: &Message) -> Outcome<()> {
        if Shown::unchecked(msg) == Shown::Unsigned {
            return Ok(());
        }
        let name = |m: &Message| match m.role {
            Role::Agent => t.receiver.clone(),
            _ => t.sender.clone(),
        };
        let history = Self::task(tx, t, None, false)?.history.unwrap_or_default();
        let before: Vec<String> = history.iter().map(|m| read(&name(m), m)).collect();
        let answer = msg.role == Role::Agent;
        let (from, to) = if answer {
            (&t.receiver, &t.sender)
        } else {
            (&t.sender, &t.receiver)
        };
        let seen = Seen {
            message: msg,
            from,
            to,
            task: &t.id,
            conversation: &t.context,
            kind: &t.kind,
            at: DateTime::from_timestamp_millis(self.store.now()),
            before: &before,
            whole: true,
            last: true,
            answer,
            state: &t.state,
        };
        match seen.check(&self.key_list) {
            (Shown::Failed, why, _) => invalid(format!(
                "the signature does not hold: {}",
                why.unwrap_or_default()
            )),
            _ => Ok(()),
        }
    }

    /// Stores content for a task and the task's new state.
    fn add(
        &self,
        tx: &Transaction,
        t: &mut TaskRow,
        author: &str,
        action: &str,
        content: Option<&Content>,
    ) -> Outcome<()> {
        if depth(&json!(content)) > DEEP {
            return invalid(format!("a message has at most {DEEP} levels"));
        }
        let raw = content
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_default();
        let state = state_name(&t.state);
        t.updated = self.store.now();
        let seq = record(
            tx,
            &Event {
                at: t.updated,
                actor: author,
                action,
                task: &t.id,
                detail: &format!("{} {} {state}", t.receiver, t.kind),
                content: &raw,
            },
        )?;
        if let Some(c) = content {
            tx.execute(
                "INSERT INTO entries VALUES (?,?,?,?,?)",
                params![seq, t.id, author, c.message.message_id, raw],
            )?;
        }
        tx.execute(
            "UPDATE tasks SET state = ?, updated = ? WHERE id = ?",
            params![state, t.updated, t.id],
        )?;
        Ok(())
    }

    pub fn send(&self, call: &Call, req: SendMessageRequest) -> Outcome<Task> {
        let Some(mailbox) = &call.mailbox else {
            return unsupported("send to one agent, at /agents/NAME");
        };
        let config = req.configuration;
        if config
            .as_ref()
            .is_some_and(|c| c.task_push_notification_config.is_some())
        {
            return Err(A2AError::push_notification_not_supported().into());
        }
        let history = config.and_then(|c| c.history_length);
        let mut msg = req.message;
        check_message(&mut msg, call.door)?;
        let kind = match msg.metadata.as_ref().and_then(|m| m.get("kind")) {
            None => "message",
            Some(Value::String(k)) if is_name(k) => k,
            Some(_) => return invalid("metadata.kind is not valid"),
        }
        .to_owned();
        msg.role = Role::User;

        self.store.write(|tx| {
            if let Some(id) = Self::repeated(tx, &call.caller, &msg, None, &[])? {
                // Sent by the caller, and to this mailbox: `find` sees to the second.
                return match self.find(tx, call, &id) {
                    Ok(t) if t.sender == call.caller => Self::task(tx, &t, history, true),
                    _ => invalid("messageId was already used for another message"),
                };
            }
            let (mut t, new) = match &msg.task_id {
                None => (
                    TaskRow {
                        id: new_task_id(),
                        context: msg.context_id.clone().unwrap_or_else(new_context_id),
                        sender: call.caller.clone(),
                        receiver: mailbox.clone(),
                        kind: kind.clone(),
                        state: TaskState::Submitted,
                        updated: 0,
                    },
                    true,
                ),
                Some(id) => {
                    let t = self.find(tx, call, id)?;
                    if t.sender != call.caller {
                        return unsupported("answer a task in your own mailbox with :respond");
                    }
                    if t.state.is_terminal() {
                        return unsupported(
                            "this task is finished, open a new one with the same contextId",
                        );
                    }
                    if msg.context_id.as_ref().is_some_and(|c| *c != t.context) {
                        return invalid("contextId does not match the task");
                    }
                    (t, false)
                }
            };
            if !self.policy.allows(&call.caller, &t.receiver, &t.kind) {
                return forbidden(format!(
                    "{} may not send {:?} to {}",
                    call.caller, t.kind, t.receiver
                ));
            }
            Self::check_member(tx, &call.caller, &t.context)?;
            self.check_limits(tx, &call.caller, &t.context, false)?;
            if new {
                tx.execute(
                    "INSERT INTO tasks VALUES (?,?,?,?,?,'',0)",
                    params![t.id, t.context, t.sender, t.receiver, t.kind],
                )?;
            }
            if t.state != TaskState::Working {
                t.state = TaskState::Submitted;
            }
            msg.task_id = Some(t.id.clone());
            msg.context_id = Some(t.context.clone());
            self.check_signature(tx, &t, &msg)?;
            let content = Content {
                message: msg,
                artifacts: vec![],
            };
            self.add(tx, &mut t, &call.caller, "send", Some(&content))?;
            Self::task(tx, &t, history, true)
        })
    }

    pub fn cancel(&self, call: &Call, id: &str) -> Outcome<Task> {
        self.store.write(|tx| {
            let mut t = self.find(tx, call, id)?;
            if t.sender != call.caller {
                return forbidden("only the sender can cancel a task");
            }
            if t.state.is_terminal() {
                return Err(A2AError::task_not_cancelable(id).into());
            }
            t.state = TaskState::Canceled;
            self.add(tx, &mut t, &call.caller, "cancel", None)?;
            Self::task(tx, &t, None, true)
        })
    }

    /// How the receiver takes a task, asks back, or finishes it.
    pub fn respond(&self, call: &Call, id: &str, req: Response) -> Outcome<Task> {
        use TaskState::{Completed, Failed, InputRequired, Rejected, Working};
        if !matches!(
            req.state,
            Working | InputRequired | Completed | Failed | Rejected
        ) {
            return invalid("state must be WORKING, INPUT_REQUIRED, COMPLETED, FAILED or REJECTED");
        }
        let mut artifacts = req.artifacts;
        for a in &mut artifacts {
            if !plain_id(&a.artifact_id) {
                return invalid("artifactId is missing or not valid");
            }
            clean(&mut a.metadata);
            check_parts(&mut a.parts)?;
        }
        let mut message = None;
        if let Some(r) = req.message {
            let mut msg = Message {
                message_id: r.message_id,
                context_id: r.context_id,
                task_id: r.task_id,
                parts: r.parts,
                metadata: r.metadata,
                extensions: r.extensions,
                ..Message::new(Role::Agent, vec![])
            };
            check_message(&mut msg, call.door)?;
            message = Some(msg);
        } else if req.state != Working || !artifacts.is_empty() {
            return invalid("a message is needed, except to take a task with TASK_STATE_WORKING");
        }

        self.store.write(|tx| {
            let mut t = self.find(tx, call, id)?;
            if t.receiver != call.caller {
                return forbidden("only the receiver can respond to a task");
            }
            if let Some(msg) = &mut message {
                let task_id = msg.task_id.get_or_insert_with(|| id.to_owned()).clone();
                let state = Some(&req.state);
                if Self::repeated(tx, &call.caller, msg, state, &artifacts)?.is_some() {
                    return Self::task(tx, &t, None, true);
                }
                if task_id != id || msg.context_id.as_ref().is_some_and(|c| *c != t.context) {
                    return invalid("taskId or contextId does not match the task");
                }
                msg.context_id = Some(t.context.clone());
            }
            if t.state.is_terminal() {
                return unsupported("this task is already finished");
            }
            if req.state == Working && t.state == Working {
                return unsupported(
                    "this task was already taken, by you or by another session of yours. \
                     To say more before you finish it, send a message in the same conversation",
                );
            }
            t.state = req.state;
            if let Some(msg) = &message {
                self.check_limits(tx, &call.caller, &t.context, t.state.is_terminal())?;
                self.check_signature(tx, &t, msg)?;
            }
            let content = message.map(|message| Content { message, artifacts });
            self.add(tx, &mut t, &call.caller, "respond", content.as_ref())?;
            Self::task(tx, &t, None, true)
        })
    }
}

/// Connects the mailbox rules to the A2A library.
pub struct Mailbox(pub Arc<Core>);

impl Mailbox {
    /// Runs a database operation where it cannot hold up other requests.
    pub async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Core, &Call) -> Outcome<T> + Send + 'static,
    ) -> Result<T, A2AError> {
        let call = CALL
            .try_with(Clone::clone)
            .map_err(|_| A2AError::internal("internal error"))?;
        let (core, denied) = (self.0.clone(), call.denied.clone());
        let result = tokio::task::spawn_blocking(move || f(&core, &call).map_err(A2AError::from))
            .await
            .unwrap_or_else(|_| Err(A2AError::internal("internal error")));
        if let Err(e) = &result
            && e.code == FORBIDDEN
        {
            let _ = denied.set(e.message.clone());
        }
        result
    }
}

type Events = BoxStream<'static, Result<StreamResponse, A2AError>>;

/// Streaming and push notifications are not offered. The agent cards say so.
fn no_stream() -> Result<Events, A2AError> {
    Err(A2AError::unsupported_operation("there is no streaming"))
}

fn no_push<T>() -> Result<T, A2AError> {
    Err(A2AError::push_notification_not_supported())
}

#[async_trait]
impl RequestHandler for Mailbox {
    async fn send_message(
        &self,
        _: &ServiceParams,
        req: SendMessageRequest,
    ) -> Result<SendMessageResponse, A2AError> {
        self.run(|core, call| core.send(call, req))
            .await
            .map(SendMessageResponse::Task)
    }
    async fn get_task(&self, _: &ServiceParams, req: GetTaskRequest) -> Result<Task, A2AError> {
        self.run(move |core, call| core.get(call, &req)).await
    }
    async fn list_tasks(
        &self,
        _: &ServiceParams,
        req: ListTasksRequest,
    ) -> Result<ListTasksResponse, A2AError> {
        self.run(|core, call| core.list(call, req)).await
    }
    async fn cancel_task(
        &self,
        _: &ServiceParams,
        req: CancelTaskRequest,
    ) -> Result<Task, A2AError> {
        self.run(move |core, call| core.cancel(call, &req.id)).await
    }
    async fn send_streaming_message(
        &self,
        _: &ServiceParams,
        _: SendMessageRequest,
    ) -> Result<Events, A2AError> {
        no_stream()
    }
    async fn subscribe_to_task(
        &self,
        _: &ServiceParams,
        _: SubscribeToTaskRequest,
    ) -> Result<Events, A2AError> {
        no_stream()
    }
    async fn create_push_config(
        &self,
        _: &ServiceParams,
        _: TaskPushNotificationConfig,
    ) -> Result<TaskPushNotificationConfig, A2AError> {
        no_push()
    }
    async fn get_push_config(
        &self,
        _: &ServiceParams,
        _: GetTaskPushNotificationConfigRequest,
    ) -> Result<TaskPushNotificationConfig, A2AError> {
        no_push()
    }
    async fn list_push_configs(
        &self,
        _: &ServiceParams,
        _: ListTaskPushNotificationConfigsRequest,
    ) -> Result<ListTaskPushNotificationConfigsResponse, A2AError> {
        no_push()
    }
    async fn delete_push_config(
        &self,
        _: &ServiceParams,
        _: DeleteTaskPushNotificationConfigRequest,
    ) -> Result<(), A2AError> {
        no_push()
    }
    async fn get_extended_agent_card(
        &self,
        _: &ServiceParams,
        _: GetExtendedAgentCardRequest,
    ) -> Result<AgentCard, A2AError> {
        Err(A2AError::extended_card_not_configured())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        policy::Rule,
        tests::{message, message_with, reply, setup, start, task, test_policy},
    };
    use serde_json::json;

    #[tokio::test]
    async fn only_its_members_add_to_a_conversation() {
        let dir = tempfile::tempdir().unwrap();
        let mut policy = test_policy();
        policy.rules.push(Rule {
            from: vec!["*".into()],
            to: vec!["*".into()],
            kinds: vec!["*".into()],
        });
        let f = start(&dir.path().join("agora.db"), policy).await;
        let (ann, bob, cat) = (f.key("ann"), f.key("bob"), f.key("cat"));
        let to = |name: &str| format!("/agents/{name}/message:send");
        let here = |id: &str| message_with(id, "x", &json!({ "contextId": "c1" }));

        let first = f.post(200, &ann, &to("bob"), &here("m1")).await;
        // Being somewhere else is not being here.
        f.post(200, &cat, &to("ann"), &message("m2", "Elsewhere"))
            .await;
        for name in ["ann", "bob"] {
            let out = f.post(403, &cat, &to(name), &here("m1")).await;
            assert!(out.contains("not in this conversation"), "{out}");
        }
        assert!(
            !f.get(200, &ann, "/tasks?contextId=c1")
                .await
                .contains("cat")
        );
        f.post(200, &bob, &to("ann"), &here("m2")).await;
        // A member can bring someone in.
        f.post(200, &bob, &to("cat"), &here("m3")).await;
        f.post(200, &cat, &to("ann"), &here("m4")).await;

        // It is full now. What waits there can still be ended, and only that.
        for i in 5..11 {
            f.post(200, &ann, &to("bob"), &here(&format!("m{i}"))).await;
        }
        f.post(400, &ann, &to("bob"), &here("m11")).await;
        let first: serde_json::Value = serde_json::from_str(&first).unwrap();
        let path = format!(
            "/agents/bob/tasks/{}:respond",
            first["task"]["id"].as_str().unwrap()
        );
        let answer = |state: &str| json!({ "state": state, "message": { "messageId": "b1", "parts": [{ "text": "x" }] } });
        for state in ["TASK_STATE_WORKING", "TASK_STATE_INPUT_REQUIRED"] {
            let out = f.post(400, &bob, &path, &answer(state)).await;
            assert!(out.contains("conversation limit"), "{out}");
        }
        f.post(200, &bob, &path, &answer("TASK_STATE_REJECTED"))
            .await;
        f.core.store.verify().unwrap();
    }

    fn answer(state: &str, id: &str, text: &str) -> serde_json::Value {
        let mut answer = reply(state, id, text);
        if id.is_empty() {
            answer.as_object_mut().unwrap().remove("message");
        }
        answer
    }

    /// The same id with something else in it was once a success that changed
    /// nothing.
    #[tokio::test]
    async fn an_id_that_was_used_for_something_else_is_refused() {
        let (f, _dir, _) = setup().await;
        let (ann, bob) = (f.key("ann"), f.key("bob"));
        let send = "/agents/bob/message:send";
        let opened = message_with("m1", "x", &json!({ "contextId": "c1" }));
        let id = task(&f.post(200, &ann, send, &opened).await).id;
        let again = |more| message_with("m1", "x", &more);
        for same in [
            json!({}),
            json!({ "contextId": "c1" }),
            json!({ "taskId": id }),
        ] {
            f.post(200, &ann, send, &again(same)).await;
        }
        for other in [
            json!({ "contextId": "c2" }),
            json!({ "metadata": { "kind": "review" } }),
            json!({ "metadata": { "note": "x" } }),
            json!({ "extensions": ["https://example.com/x"] }),
            json!({ "referenceTaskIds": ["t9"] }),
        ] {
            let out = f.post(400, &ann, send, &again(other)).await;
            assert!(out.contains("already used"), "{out}");
        }
        // To someone else. A success would say that it arrived there.
        let elsewhere = "/agents/cat/message:send";
        let out = f.post(400, &ann, elsewhere, &again(json!({}))).await;
        assert!(out.contains("already used"), "{out}");
        // First as a part of a task, and then as the start of one.
        let more = json!({ "taskId": id });
        f.post(200, &ann, send, &message_with("m2", "x", &more))
            .await;
        let new = message_with("m2", "x", &json!({}));
        let out = f.post(400, &ann, send, &new).await;
        assert!(out.contains("already used"), "{out}");

        let path = format!("/agents/bob/tasks/{id}:respond");
        let asked = answer("TASK_STATE_INPUT_REQUIRED", "b1", "When?");
        f.post(200, &bob, &path, &asked).await;
        f.post(200, &bob, &path, &asked).await;
        let done = answer("TASK_STATE_COMPLETED", "b1", "When?");
        let out = f.post(400, &bob, &path, &done).await;
        assert!(out.contains("already used"), "{out}");
        let mut more = asked.clone();
        more["artifacts"] = json!([{ "artifactId": "a1", "parts": [{ "text": "x" }] }]);
        f.post(400, &bob, &path, &more).await;
        // An answer is no message to oneself.
        for mine in [json!({}), json!({ "taskId": id })] {
            let mine = message_with("b1", "When?", &mine);
            let out = f.post(400, &bob, send, &mine).await;
            assert!(out.contains("already used"), "{out}");
        }
        // Sent again after the task went on, it is still what was sent first.
        let done = answer("TASK_STATE_COMPLETED", "b2", "Now.");
        f.post(200, &bob, &path, &done).await;
        f.post(200, &bob, &path, &asked).await;
    }

    /// What is stored reads back a little differently for some numbers, and a
    /// part without anything in its metadata reads back with none.
    #[tokio::test]
    async fn an_honest_retry_works_whatever_is_in_it() {
        let (f, _dir, _) = setup().await;
        let (ann, bob) = (f.key("ann"), f.key("bob"));
        let numbers: Vec<f64> = (1..13).map(|n| 1e-9 / f64::from(n) / 7.0).collect();
        let parts = json!([
            { "data": { "n": numbers } },
            { "text": "x", "metadata": {} },
            { "text": "x", "metadata": { "agora.from": "cat", "n": numbers } },
        ]);
        let mut hello = message_with("m1", "x", &json!({ "metadata": { "n": numbers } }));
        hello["message"]["parts"] = parts.clone();
        let send = "/agents/bob/message:send";
        let id = task(&f.post(200, &ann, send, &hello).await).id;
        f.post(200, &ann, send, &hello).await;
        // This kind and none are the same.
        hello["message"]["metadata"]["kind"] = json!("message");
        f.post(200, &ann, send, &hello).await;

        let mut done = answer("TASK_STATE_COMPLETED", "b1", "x");
        done["artifacts"] =
            json!([{ "artifactId": "a1", "parts": parts, "metadata": { "n": numbers } }]);
        let path = format!("/agents/bob/tasks/{id}:respond");
        f.post(200, &bob, &path, &done).await;
        f.post(200, &bob, &path, &done).await;
    }

    #[tokio::test]
    async fn a_task_is_taken_once() {
        let (f, _dir, _) = setup().await;
        let (ann, bob) = (f.key("ann"), f.key("bob"));
        let id = f.send(&ann, "bob", "m1", "x").await.id;
        let path = format!("/agents/bob/tasks/{id}:respond");
        let mine = answer("TASK_STATE_WORKING", "b1", "On it.");
        f.post(200, &bob, &path, &mine).await;
        f.post(200, &bob, &path, &mine).await; // the same one, sent again
        for other in [
            answer("TASK_STATE_WORKING", "b2", "Me too."),
            answer("TASK_STATE_WORKING", "", ""),
        ] {
            let out = f.post(400, &bob, &path, &other).await;
            assert!(out.contains("already taken"), "{out}");
        }
    }

    #[tokio::test]
    async fn the_inbox_tells_what_happened() {
        let (f, _dir, _) = setup().await;
        let (ann, bob) = (f.key("ann"), f.key("bob"));
        let call = |caller: &str| Call {
            caller: caller.into(),
            mailbox: None,
            door: A2A,
            denied: Arc::default(),
        };
        let mail = |caller: &str| f.core.inbox(&call(caller), 10).ok().unwrap();
        let ids = |tasks: Vec<Task>| tasks.into_iter().map(|t| t.id).collect::<Vec<_>>();
        let first = f.send(&ann, "bob", "m1", "x").await.id;
        let second = f.send(&ann, "bob", "m2", "x").await.id;
        let respond = |id: &str| format!("/agents/bob/tasks/{id}:respond");
        let taken = answer("TASK_STATE_WORKING", "", "");
        f.post(200, &bob, &respond(&first), &taken).await;
        assert_eq!(mail("ann").answers.0, 0); // there is nothing to read
        let taken = answer("TASK_STATE_WORKING", "b1", "Tomorrow.");
        f.post(200, &bob, &respond(&second), &taken).await;
        assert_eq!(ids(mail("ann").answers.1), std::slice::from_ref(&second));
        // Her own words after it are no answer.
        let more = message_with("m3", "Today?", &json!({ "taskId": second }));
        f.post(200, &ann, "/agents/bob/message:send", &more).await;
        assert_eq!(mail("ann").answers.0, 0);

        f.post(200, &ann, &format!("/tasks/{second}:cancel"), "{}")
            .await;
        let bobs = mail("bob");
        assert_eq!(ids(bobs.taken.1), [first]);
        assert_eq!(ids(bobs.canceled.1), [second]);
        assert_eq!(mail("ann").canceled.0, 0); // she knows
    }

    /// One answer with very deep data was once accepted, and then neither side
    /// could list its tasks.
    #[tokio::test]
    async fn data_that_is_too_deep_is_refused() {
        let (f, _dir, _) = setup().await;
        let (ann, bob) = (f.key("ann"), f.key("bob"));
        let id = f.send(&ann, "bob", "m1", "x").await.id;
        let path = format!("/agents/bob/tasks/{id}:respond");
        let deep = |levels: usize| {
            let data = (0..levels).fold(json!(1), |inner, n| {
                if n % 2 == 0 {
                    json!({ "a": inner })
                } else {
                    json!([inner])
                }
            });
            json!([{ "data": data }])
        };
        // A message has four levels around its data, and an artifact has five.
        let with = |message: usize, artifact: usize, note: usize| {
            let mut done = answer("TASK_STATE_COMPLETED", "b1", "x");
            done["message"]["parts"] = deep(message);
            done["message"]["metadata"] = json!({ "note": deep(note) });
            done["artifacts"] = json!([{ "artifactId": "a1", "parts": deep(artifact) }]);
            done
        };
        for (message, artifact, note) in [(29, 1, 1), (1, 28, 1), (1, 1, 28), (60, 1, 1)] {
            let out = f
                .post(400, &bob, &path, &with(message, artifact, note))
                .await;
            assert!(out.contains("at most 32 levels"), "{out}");
        }
        f.post(200, &bob, &path, &with(28, 27, 27)).await;
        for key in [&ann, &bob] {
            f.get(200, key, "/tasks?includeArtifacts=true").await;
        }
    }
}
