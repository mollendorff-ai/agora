//! The A2A operations. A message opens a task that waits in the receiver's
//! mailbox. The receiver finds it with List Tasks and answers it with
//! `respond`, which is the one operation that A2A itself does not have.

use crate::{
    policy::{Policy, is_name},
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
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};

/// What the server established about a request before it got here.
#[derive(Clone, Debug)]
pub struct Call {
    /// Named by the key, never by the message.
    pub caller: String,
    /// Whose mailbox was addressed, or nothing for all of Agora.
    pub mailbox: Option<String>,
    /// Why this was forbidden, if it was. The library has no such error and
    /// would answer 500, so the server turns it into a 403.
    pub denied: Arc<OnceLock<String>>,
}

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
    message_id: String,
    context_id: Option<String>,
    task_id: Option<String>,
    parts: Vec<Part>,
    metadata: Option<HashMap<String, Value>>,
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

const COLUMNS: &str = "id, context, sender, receiver, kind, state, updated";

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
struct Content {
    message: Message,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    artifacts: Vec<Artifact>,
}

/// Agora's own facts about a task or a message start with this. They are
/// removed from what agents send, so nobody can forge them.
const OWN: &str = "agora.";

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

fn check_message(msg: &mut Message) -> Outcome<()> {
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
    check_parts(&mut msg.parts)
}

/// The mailbox rules, without anything asynchronous.
pub struct Core {
    pub store: Store,
    pub policy: Policy,
}

impl Core {
    // --- Reading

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
            let mut content: Content = serde_json::from_str(&r.get::<_, String>(1)?)?;
            let at = DateTime::from_timestamp_millis(r.get(2)?).unwrap_or_default();
            let meta = content.message.metadata.get_or_insert_default();
            meta.insert(format!("{OWN}from"), author.clone().into());
            meta.insert(
                format!("{OWN}at"),
                at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true).into(),
            );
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
        Ok(Task {
            id: t.id.clone(),
            context_id: t.context.clone(),
            status: TaskStatus {
                state: t.state.clone(),
                message: answer,
                timestamp: DateTime::from_timestamp_millis(t.updated),
            },
            artifacts: (artifacts && !made.is_empty()).then_some(made),
            history: Some(messages),
            metadata: Some(HashMap::from([
                (format!("{OWN}from"), t.sender.clone().into()),
                (format!("{OWN}to"), t.receiver.clone().into()),
                (format!("{OWN}kind"), t.kind.clone().into()),
            ])),
        })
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
        let mut filter = String::from("1");
        let mut args: Vec<Sql> = Vec::new();
        let mut add = |condition: &str, values: Vec<Sql>| {
            filter.push_str(" AND ");
            filter.push_str(condition);
            args.extend(values);
        };
        if !self.policy.is_observer(&call.caller) {
            let me = || Sql::from(call.caller.clone());
            add("(sender = ? OR receiver = ?)", vec![me(), me()]);
        }
        if let Some(mailbox) = &call.mailbox {
            add("receiver = ?", vec![mailbox.clone().into()]);
        }
        if let Some(context) = req.context_id.filter(|c| !c.is_empty()) {
            add("context = ?", vec![context.into()]);
        }
        if let Some(state) = req.status.filter(|s| *s != TaskState::Unspecified) {
            add("state = ?", vec![state_name(&state).into()]);
        }
        if let Some(after) = req.status_timestamp_after {
            add("updated >= ?", vec![after.timestamp_millis().into()]);
        }
        let counted = (filter.clone(), args.clone());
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
            filter.push_str(" AND (updated, id) < (?, ?)");
            args.extend([at.into(), id.into()]);
        }
        args.push(i64::from(size + 1).into());
        let page_len = size.unsigned_abs() as usize;

        self.store.read(|db| {
            let total_size = db.query_row(
                &format!("SELECT count(*) FROM tasks WHERE {}", counted.0),
                rusqlite::params_from_iter(counted.1),
                |r| r.get(0),
            )?;
            let mut found = db
                .prepare(&format!("SELECT {COLUMNS} FROM tasks WHERE {filter} ORDER BY updated DESC, id DESC LIMIT ?"))?
                .query_map(rusqlite::params_from_iter(args), task_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut next_page_token = String::new();
            if found.len() > page_len {
                found.truncate(page_len);
                if let Some(last) = found.last() {
                    next_page_token = URL_SAFE_NO_PAD.encode(format!("{} {}", last.updated, last.id));
                }
            }
            let with_artifacts = req.include_artifacts.unwrap_or(false);
            let tasks = found
                .iter()
                .map(|t| Self::task(db, t, req.history_length, with_artifacts))
                .collect::<Outcome<Vec<_>>>()?;
            Ok(ListTasksResponse { tasks, next_page_token, page_size: size, total_size })
        })
    }

    // --- Writing

    /// The task in which this author already sent this messageId, if any. A
    /// client that is unsure whether a send arrived can safely send it again.
    fn repeated(tx: &Transaction, author: &str, msg: &Message) -> Outcome<Option<String>> {
        let before: Option<(String, String)> = tx
            .query_row(
                "SELECT task, content FROM entries WHERE author = ? AND message_id = ?",
                [author, &msg.message_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((task, raw)) = before else {
            return Ok(None);
        };
        let content: Content = serde_json::from_str(&raw)?;
        if content.message.parts != msg.parts || msg.task_id.as_ref().is_some_and(|t| *t != task) {
            return invalid("messageId was already used for another message");
        }
        Ok(Some(task))
    }

    fn check_limits(&self, tx: &Transaction, author: &str, conversation: &str) -> Outcome<()> {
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
        if here >= limits.messages_per_context {
            return Err(A2AError::invalid_request(format!(
                "conversation limit reached: {here} messages in this context"
            ))
            .into());
        }
        Ok(())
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
        check_message(&mut msg)?;
        let kind = match msg.metadata.as_ref().and_then(|m| m.get("kind")) {
            None => "message",
            Some(Value::String(k)) if is_name(k) => k,
            Some(_) => return invalid("metadata.kind is not valid"),
        }
        .to_owned();
        msg.role = Role::User;

        self.store.write(|tx| {
            if let Some(id) = Self::repeated(tx, &call.caller, &msg)? {
                let Ok(t) = self.find(tx, call, &id) else {
                    return invalid("messageId was already used for another message");
                };
                return Self::task(tx, &t, history, true);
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
            self.check_limits(tx, &call.caller, &t.context)?;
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
                ..Message::new(Role::Agent, vec![])
            };
            check_message(&mut msg)?;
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
                if Self::repeated(tx, &call.caller, msg)?.is_some() {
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
            if message.is_none() && t.state == Working {
                return unsupported("this task was already taken");
            }
            if message.is_some() {
                self.check_limits(tx, &call.caller, &t.context)?;
            }
            t.state = req.state;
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
