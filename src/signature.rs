//! Signatures that the agents make themselves (ADR 0008). This server never
//! holds a private key. It stores a signature as it came, and checks it once on
//! arrival to catch mistakes. What counts is the reader's own check.
//!
//! The format is on one page: `docs/signatures.md`.

use crate::{policy::is_name, seal::SealingKey, store::digest};
use a2a::{Message, Part, TaskState};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Datelike, TimeDelta, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, Error, MapAccess, SeqAccess, Visitor},
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// Names the addition to A2A. The signature is in the message's metadata,
/// under this name.
pub const EXTENSION: &str = "https://github.com/mollendorff-ai/agora/signatures/v1";

/// The only algorithm, by its full name in RFC 9864.
const ALGORITHM: &str = "Ed25519";
/// What was signed. One kind can never pass for the other.
const MESSAGE: &str = "agora-message";
const HANDOVER: &str = "agora-key";

/// How far the signer's clock and the server's may be apart.
const APART: TimeDelta = TimeDelta::hours(1);
/// How long readers are told that nothing vouches for a new key.
const FRESH: TimeDelta = TimeDelta::days(7);

// --- One signature: a JWS in its compact form (RFC 7515)

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)] // so nothing can ask for special treatment
struct Header {
    alg: String,
    typ: String,
    /// The public key itself. It proves nothing until the key list has it.
    kid: String,
}

pub fn public(key: &SigningKey) -> String {
    URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())
}

pub fn sign(key: &SigningKey, typ: &str, payload: &impl Serialize) -> String {
    let encode = |bytes| URL_SAFE_NO_PAD.encode::<Vec<u8>>(bytes);
    let header = Header {
        alg: ALGORITHM.into(),
        typ: typ.into(),
        kid: public(key),
    };
    let header = serde_json::to_vec(&header).expect("strings always encode");
    let payload = serde_json::to_vec(payload).expect("strings always encode");
    let signed = format!("{}.{}", encode(header), encode(payload));
    let signature = key.sign(signed.as_bytes()).to_bytes().to_vec();
    format!("{signed}.{}", encode(signature))
}

fn decode(text: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| "it is not base64url".into())
}

fn verifying(key: &str) -> Result<VerifyingKey, String> {
    let bytes: [u8; 32] = decode(key)?
        .try_into()
        .map_err(|_| "a public key has 32 bytes")?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| "it is not a public key")?;
    // Many signatures fit a weak key, and a key has only one right form.
    if key.is_weak() || key.to_edwards().compress().to_bytes() != bytes {
        return Err("it is not a good public key".into());
    }
    Ok(key)
}

/// Reads JSON that has the one right form: every object is written as an
/// object, every time as `2027-01-01T12:00:00Z`, and nothing is said twice or
/// left empty. Another program reads the same, so the two cannot disagree.
pub fn exact<T: DeserializeOwned + Serialize>(json: &[u8]) -> Result<T, String> {
    once(json)?;
    let read: T = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    let given: Value = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    if serde_json::to_value(&read).map_err(|e| e.to_string())? == given {
        Ok(read)
    } else {
        Err("it says the right things in another form".into())
    }
}

/// A time in its one form, such as `2027-01-01T12:00:00Z`.
pub fn moment(text: &str) -> Option<DateTime<Utc>> {
    let at: DateTime<Utc> = text.parse().ok()?;
    let same = at.format("%Y-%m-%dT%H:%M:%SZ").to_string() == text;
    // A leap second has no place here, and years outside this have a sign.
    (same && seconds(at) == at && (1..=9999).contains(&at.year())).then_some(at)
}

pub fn time<'de, D: Deserializer<'de>>(from: D) -> Result<DateTime<Utc>, D::Error> {
    let text = String::deserialize(from)?;
    moment(&text).ok_or_else(|| D::Error::custom(format!("{text:?} is not a time in its one form")))
}

/// Like [`time`], for one that may be left out.
pub fn some_time<'de, D: Deserializer<'de>>(from: D) -> Result<Option<DateTime<Utc>>, D::Error> {
    time(from).map(Some)
}

/// Refuses JSON that says the same thing twice. Programs differ on which of the
/// two counts.
pub fn once(json: &[u8]) -> Result<(), String> {
    struct Once;
    impl<'de> Deserialize<'de> for Once {
        fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
            from.deserialize_any(Self)
        }
    }
    impl<'de> Visitor<'de> for Once {
        type Value = Self;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON")
        }
        fn visit_unit<E>(self) -> Result<Self, E> {
            Ok(self)
        }
        fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
            Ok(self)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
            Ok(self)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
            Ok(self)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
            Ok(self)
        }
        fn visit_str<E>(self, _: &str) -> Result<Self, E> {
            Ok(self)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Self, A::Error> {
            while list.next_element::<Self>()?.is_some() {}
            Ok(self)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
            let mut seen = BTreeSet::new();
            while let Some((name, _)) = map.next_entry::<String, Self>()? {
                if let Some(name) = seen.replace(name) {
                    return Err(A::Error::custom(format!("{name:?} is there twice")));
                }
            }
            Ok(self)
        }
    }
    let _: Once = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    Ok(())
}

/// Checks the signature, and returns the key that made it and what it signs.
/// The caller must still find that key in the key list.
pub fn open<T: DeserializeOwned + Serialize>(jws: &str, typ: &str) -> Result<(String, T), String> {
    let (signed, signature) = jws.rsplit_once('.').ok_or("it is not a JWS")?;
    let (header, payload) = signed.split_once('.').ok_or("it is not a JWS")?;
    // No reason of the library's: it repeats the signer's own words, and a reader
    // could take them for ours.
    let header: Header =
        exact(&decode(header)?).map_err(|_| "its header is not in its one form")?;
    if header.alg != ALGORITHM {
        return Err(format!("it must use {ALGORITHM}"));
    }
    if header.typ != typ {
        return Err(format!("it does not sign an {typ}"));
    }
    let signature =
        Signature::from_slice(&decode(signature)?).map_err(|_| "a signature has 64 bytes")?;
    verifying(&header.kid)?
        .verify_strict(signed.as_bytes(), &signature)
        .map_err(|_| "it was not made with the key that it names, or something was changed")?;
    let payload = exact(&decode(payload)?).map_err(|_| "its record is not in its one form")?;
    Ok((header.kid, payload))
}

// --- The crew's key list

/// Each agent's public keys, oldest first. The real one belongs in the crew's
/// private repository, where every change has an author and a history.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyList {
    agents: BTreeMap<String, Vec<Entry>>,
    /// The keys to seal for, oldest first. Nobody needs one.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    sealing: BTreeMap<String, Vec<SealingKey>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    /// 32 bytes, as base64url.
    pub key: String,
    #[serde(deserialize_with = "time")]
    pub from: DateTime<Utc>,
    /// Set when the key is replaced. Older messages can still be checked.
    #[serde(
        default,
        deserialize_with = "some_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub until: Option<DateTime<Utc>>,
    /// No older key vouches for this one. Readers are told so for a week.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fresh: bool,
    /// The key before this one signs that this one follows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_by_old: Option<String>,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Handover {
    agent: String,
    key: String,
    #[serde(deserialize_with = "time")]
    from: DateTime<Utc>,
}

impl Entry {
    /// The entry for a new key. The old key signs it, if there still is one.
    pub fn new(
        agent: &str,
        key: &SigningKey,
        old: Option<&SigningKey>,
        now: DateTime<Utc>,
    ) -> Self {
        let (key, from) = (public(key), seconds(now));
        let handover = Handover {
            agent: agent.into(),
            key: key.clone(),
            from,
        };
        Self {
            key,
            from,
            until: None,
            fresh: old.is_none(),
            signed_by_old: old.map(|old| sign(old, HANDOVER, &handover)),
        }
    }

    pub fn covers(&self, at: DateTime<Utc>) -> bool {
        self.from <= at && self.until.is_none_or(|until| at < until)
    }

    /// For a week, what to know about a key that nothing vouches for.
    fn news(&self, agent: &str, at: DateTime<Utc>) -> Option<String> {
        (self.fresh && at - self.from < FRESH).then(|| {
            format!(
                "the key of {agent} is new since {}, and no older key vouches for it",
                self.from.format("%F")
            )
        })
    }

    fn check(&self, agent: &str, before: Option<&Self>) -> Result<(), String> {
        verifying(&self.key)?;
        if self.until.is_some_and(|until| until <= self.from) {
            return Err("it ends before it starts".into());
        }
        if before.is_some_and(|b| b.until.is_none()) {
            return Err("the key before it needs an end".into());
        }
        match (&self.signed_by_old, before) {
            (None, _) if self.fresh => Ok(()),
            (Some(jws), Some(before)) if !self.fresh => {
                let (kid, said): (_, Handover) = open(jws, HANDOVER)?;
                let want = Handover {
                    agent: agent.into(),
                    key: self.key.clone(),
                    from: self.from,
                };
                if kid == before.key && said == want {
                    Ok(())
                } else {
                    Err("the key before it did not sign this entry".into())
                }
            }
            _ => Err("it needs either signedByOld, from the key before it, or fresh".into()),
        }
    }
}

impl KeyList {
    pub fn load(path: &Path) -> Result<Self, String> {
        let name = path.display();
        let text = std::fs::read_to_string(path).map_err(|e| format!("{name}: {e}"))?;
        let list: Self = exact(text.as_bytes()).map_err(|e| format!("{name}: {e}"))?;
        list.check().map_err(|e| format!("{name}: {e}"))?;
        Ok(list)
    }

    fn check(&self) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        for (agent, entries) in &self.agents {
            if !is_name(agent) {
                return Err(format!("bad agent name {agent:?}"));
            }
            let mut before = None;
            for (number, entry) in (1..).zip(entries) {
                let wrong = |why| format!("key {number} of {agent}: {why}");
                entry.check(agent, before).map_err(wrong)?;
                if !seen.insert(&entry.key) {
                    return Err(wrong("it is in the list twice".into()));
                }
                before = Some(entry);
            }
        }
        let mut seen = BTreeSet::new();
        for (agent, keys) in &self.sealing {
            let mut before = None;
            for (number, key) in (1..).zip(keys) {
                let wrong = |why| format!("sealing key {number} of {agent}: {why}");
                key.check(agent, self.of_agent(agent), before)
                    .map_err(wrong)?;
                if !seen.insert(&key.key) {
                    return Err(wrong("it is in the list twice".into()));
                }
                before = Some(key);
            }
        }
        Ok(())
    }

    /// The key to seal for this agent with, now.
    pub fn sealing_key(&self, agent: &str, now: DateTime<Utc>) -> Result<&SealingKey, String> {
        let keys = self.sealing.get(agent).into_iter().flatten();
        keys.rev()
            .find(|k| k.covers(now))
            .ok_or_else(|| format!("the key list has no key to seal for {agent} with"))
    }

    /// What to know before sealing for this key: it is as good as the one that
    /// signed it.
    pub fn sealing_news(
        &self,
        agent: &str,
        key: &SealingKey,
        now: DateTime<Utc>,
    ) -> Option<String> {
        let signer = key.signer().ok()?;
        let signer = self.of_agent(agent).iter().find(|k| k.key == signer)?;
        let news = signer.news(agent, now)?;
        Some(format!("{news}, and it signed the key that you seal for"))
    }

    #[cfg(test)]
    pub fn of(agents: impl IntoIterator<Item = (&'static str, Vec<Entry>)>) -> Self {
        let agents = agents.into_iter().map(|(name, keys)| (name.into(), keys));
        Self {
            agents: agents.collect(),
            ..Self::default()
        }
    }

    fn of_agent(&self, agent: &str) -> &[Entry] {
        self.agents.get(agent).map_or(&[], Vec::as_slice)
    }
}

// --- What is signed

/// What a sender signs. It is written once, and then carried byte for byte.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub from: String,
    pub to: Vec<String>,
    pub conversation: String,
    /// The message id.
    pub id: String,
    #[serde(deserialize_with = "time")]
    pub at: DateTime<Utc>,
    /// The SHA-256 of each text part, in hex.
    pub text: Vec<String>,
    pub place: Place,
}

/// Where the message goes. `after` is what its sender had read in the task: a
/// digest of each earlier message, from [`read`]. Without this, a true "yes"
/// could be moved under another question. The task's id is not enough: the
/// server makes it up, so it could change two questions over.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Place {
    /// It opens a task of this kind. The server makes up the task's id later.
    Opens { kind: String },
    /// It adds to a task of the sender's own.
    Adds { task: String, after: Vec<String> },
    /// It answers a task, and leaves it in this state.
    Answers {
        task: String,
        after: Vec<String>,
        state: TaskState,
    },
}

/// One earlier message in one digest: who wrote it, its id and its text. Its
/// text parts are joined as the tools show them.
pub fn read(from: &str, message: &Message) -> String {
    let texts: Vec<_> = message.parts.iter().filter_map(Part::as_text).collect();
    let text = texts.join("\n\n");
    digest(&[from, &message.message_id, &text].map(digest).concat())
}

pub fn seconds(at: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp(at.timestamp(), 0).unwrap_or_default()
}

impl Record {
    pub fn sign(&self, key: &SigningKey) -> String {
        sign(key, MESSAGE, self)
    }
}

// --- What a reader is shown

/// The four words for a reader. There are no others.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shown {
    /// The reader's own program checked it, with a key from the key list.
    Signed,
    /// There is a signature, and it does not hold.
    Failed,
    /// There is no signature.
    Unsigned,
    /// There is a signature, and nothing here can check it for the reader.
    NotCheckedHere,
}

impl Shown {
    pub fn word(self) -> &'static str {
        match self {
            Self::Signed => "signed",
            Self::Failed => "failed",
            Self::Unsigned => "unsigned",
            Self::NotCheckedHere => "not checked here",
        }
    }

    /// For a reader that has no program of its own.
    pub fn unchecked(message: &Message) -> Self {
        match carried(message) {
            Ok(None) => Self::Unsigned,
            _ => Self::NotCheckedHere,
        }
    }
}

/// The signature on a message, if it has one.
fn carried(message: &Message) -> Result<Option<&str>, String> {
    let data = message.metadata.as_ref().and_then(|m| m.get(EXTENSION));
    let named = message.extensions.iter().flatten().any(|e| e == EXTENSION);
    match data {
        Some(Value::String(jws)) => Ok(Some(jws)),
        Some(_) => Err("it is not text".into()),
        None if named => {
            Err("the message says that it is signed, and the signature is missing".into())
        }
        None => Ok(None),
    }
}

/// Whether an answer can leave its task in this state. There are no others.
pub fn may_answer(state: &TaskState) -> bool {
    use TaskState::{Completed, Failed, InputRequired, Rejected, Working};
    matches!(
        state,
        Working | InputRequired | Completed | Failed | Rejected
    )
}

/// A message, and what the server says about it.
pub struct Seen<'a> {
    pub message: &'a Message,
    pub from: &'a str,
    pub to: &'a str,
    pub task: &'a str,
    /// The conversation that its task is in.
    pub conversation: &'a str,
    pub kind: &'a str,
    /// When it reached the server, if it says so in the one form.
    pub at: Option<DateTime<Utc>>,
    /// The messages before it in its task, each as [`read`] has it.
    pub before: &'a [String],
    /// Whether that is surely all of them. If not, the start may be missing.
    pub whole: bool,
    /// The newest message of its task.
    pub last: bool,
    /// Whether the receiver of the task wrote it.
    pub answer: bool,
    /// The state that the task is in now.
    pub state: &'a TaskState,
}

impl Seen<'_> {
    /// Compares what was signed with what the server says.
    fn matches(&self, record: &Record) -> Result<(), String> {
        let differs = |what: &str| Err(format!("the server shows another {what} than was signed"));
        if record.from != self.from {
            return differs("sender");
        }
        if record.to != [self.to] {
            return differs("receiver");
        }
        if Some(&record.conversation) != self.message.context_id.as_ref()
            || record.conversation != self.conversation
        {
            return differs("conversation");
        }
        if record.id != self.message.message_id {
            return differs("message id");
        }
        let texts: Option<Vec<_>> = self.message.parts.iter().map(Part::as_text).collect();
        let Some(texts) = texts else {
            return Err("only text can be signed, and the message holds something else".into());
        };
        if !texts
            .into_iter()
            .map(digest)
            .eq(record.text.iter().cloned())
        {
            return differs("text");
        }
        match &record.place {
            Place::Opens { kind } if !self.before.is_empty() || self.answer || kind != self.kind => {
                differs("kind of message or place for it")
            }
            Place::Adds { task, .. } if self.answer || task != self.task => differs("task"),
            Place::Answers { task, .. } if !self.answer || task != self.task => differs("task"),
            Place::Answers { state, .. } if !self.may_follow(state) => differs("state"),
            Place::Adds { after, .. } | Place::Answers { after, .. }
                if !self.follows(after) =>
            {
                Err("its sender had read other messages before it than the ones here. If it is yours, read the task again, and sign again".into())
            }
            _ => Ok(()),
        }
    }

    /// Whether these are the messages that the sender had read. Only the oldest
    /// may be missing.
    fn follows(&self, after: &[String]) -> bool {
        let digest =
            |d: &String| d.len() == 64 && d.bytes().all(|b| b"0123456789abcdef".contains(&b));
        !after.is_empty()
            && after.iter().all(digest)
            && after.ends_with(self.before)
            && (!self.whole || after.len() == self.before.len())
    }

    /// Whether the task can be where it is now, after an answer that left it in
    /// `signed`. Taking and cancelling a task have no message, so nobody signs
    /// them, and they can come after an answer that did not finish it.
    fn may_follow(&self, signed: &TaskState) -> bool {
        use TaskState::{Canceled, InputRequired, Working};
        if !may_answer(signed) {
            return false;
        }
        if !self.last {
            return !signed.is_terminal();
        }
        signed == self.state
            || matches!(
                (signed, self.state),
                (InputRequired, Working | Canceled) | (Working, Canceled)
            )
    }

    /// Checks the signature. Returns the word for the reader, what else to tell
    /// (why it failed, or what to know), and what was signed if it holds.
    pub fn check(&self, list: &KeyList) -> (Shown, Option<String>, Option<Record>) {
        match carried(self.message).and_then(|jws| jws.map(|j| self.verify(j, list)).transpose()) {
            Ok(Some((record, note))) => (Shown::Signed, note, Some(record)),
            Err(why) => (Shown::Failed, Some(why), None),
            Ok(None) => {
                let has_key = list
                    .of_agent(self.from)
                    .iter()
                    .any(|k| self.at.is_some_and(|at| k.covers(at)));
                let note = format!("{} has a key to sign with, and did not use it", self.from);
                (Shown::Unsigned, has_key.then_some(note), None)
            }
        }
    }

    fn verify(&self, jws: &str, list: &KeyList) -> Result<(Record, Option<String>), String> {
        let (kid, record): (_, Record) = open(jws, MESSAGE)?;
        let Some(key) = list.of_agent(self.from).iter().find(|k| k.key == kid) else {
            return Err("the key list has no such key for its sender".into());
        };
        if !key.covers(record.at) {
            return Err("the key was not in use at that time".into());
        }
        let near = |at: DateTime<Utc>| (record.at - at).abs() <= APART;
        if !self.at.is_some_and(near) {
            return Err("it was signed at another time than the server says".into());
        }
        self.matches(&record)?;
        let new = key.news(self.from, record.at);
        let missing = match &record.place {
            Place::Opens { .. } => 0,
            Place::Adds { after, .. } | Place::Answers { after, .. } => {
                after.len() - self.before.len()
            }
        };
        let cut =
            (missing > 0).then(|| format!("earlier messages that are not shown here: {missing}"));
        let notes: Vec<String> = new.into_iter().chain(cut).collect();
        Ok((record, (!notes.is_empty()).then(|| notes.join("; "))))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::agent::tests::{python, run, theirs};
    use serde_json::json;

    pub fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// A JWS with any header and payload, right or wrong.
    pub fn raw(key: &SigningKey, header: &str, payload: &str) -> String {
        let encode = |t: &str| URL_SAFE_NO_PAD.encode(t);
        let signed = format!("{}.{}", encode(header), encode(payload));
        let signature = key.sign(signed.as_bytes()).to_bytes();
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    pub fn header(alg: &str, typ: &str, key: &SigningKey) -> String {
        format!(r#"{{"alg":"{alg}","typ":"{typ}","kid":"{}"}}"#, public(key))
    }

    fn at(day: u32) -> DateTime<Utc> {
        format!("2027-01-{day:02}T00:00:00Z").parse().unwrap()
    }

    /// RFC 8037, appendix A: a key and a signature that others made.
    #[test]
    fn a_known_signature() {
        let secret = decode("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A").unwrap();
        let key = SigningKey::from_bytes(&secret.try_into().unwrap());
        assert_eq!(public(&key), "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
        assert_eq!(
            raw(&key, r#"{"alg":"EdDSA"}"#, "Example of Ed25519 signing"),
            "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
        );
    }

    #[test]
    fn only_one_form_is_accepted() {
        let k = key(1);
        let good = raw(&k, &header(ALGORITHM, MESSAGE, &k), "7");
        assert_eq!(open::<i32>(&good, MESSAGE), Ok((public(&k), 7)));
        let no = |jws: &str| open::<i32>(jws, MESSAGE).unwrap_err();

        for alg in ["none", "EdDSA", "HS256", "ed25519"] {
            assert_eq!(
                no(&raw(&k, &header(alg, MESSAGE, &k), "7")),
                "it must use Ed25519"
            );
        }
        no(&raw(&k, &header(ALGORITHM, HANDOVER, &k), "7"));
        no(&raw(&k, &header(ALGORITHM, MESSAGE, &key(2)), "7")); // another's name on it
        let more = header(ALGORITHM, MESSAGE, &k).replace('}', r#","crit":["x"]}"#);
        assert_eq!(
            no(&raw(&k, &more, "7")),
            "its header is not in its one form"
        );
        no(&raw(&k, &header(ALGORITHM, MESSAGE, &k), "seven"));

        let (signed, _) = good.rsplit_once('.').unwrap();
        for bad in [
            "",
            "x",
            "a.b",
            signed,
            &format!("{signed}."),
            &format!("{signed}.AAAA"),
            &format!("{good}="),
            &format!("{good}.x"),
        ] {
            no(bad);
        }
        let mut small = [0; 32]; // a key for which many signatures fit
        small[0] = 1;
        for kid in ["AAAA", "!", &URL_SAFE_NO_PAD.encode(small)] {
            let named = header(ALGORITHM, MESSAGE, &k).replace(&public(&k), kid);
            no(&raw(&k, &named, "7"));
        }
        verifying(&URL_SAFE_NO_PAD.encode([2; 32])).unwrap_err(); // not on the curve
    }

    fn list(entries: Vec<Entry>) -> Result<(), String> {
        KeyList::of([("ann", entries)]).check()
    }

    #[test]
    fn a_key_list_must_add_up() {
        let first = Entry::new("ann", &key(1), None, at(1));
        let ended = Entry {
            until: Some(at(5)),
            ..first.clone()
        };
        let next = Entry::new("ann", &key(2), Some(&key(1)), at(5));
        list(vec![]).unwrap();
        list(vec![first.clone()]).unwrap();
        list(vec![ended.clone(), next.clone()]).unwrap();
        let lost = Entry::new("ann", &key(3), None, at(5));
        list(vec![ended.clone(), lost.clone()]).unwrap();

        let no = |entries, why: &str| {
            let got = list(entries).unwrap_err();
            assert!(got.contains(why), "{got}");
        };
        no(vec![first.clone(), next.clone()], "needs an end");
        no(vec![next.clone()], "either signedByOld");
        let silent = Entry {
            fresh: false,
            ..first.clone()
        };
        no(vec![silent], "either signedByOld");
        let both = Entry {
            fresh: true,
            ..next.clone()
        };
        no(vec![ended.clone(), both], "either signedByOld");
        let backwards = Entry {
            until: Some(at(1)),
            ..first.clone()
        };
        no(vec![backwards], "ends before it starts");
        no(vec![ended.clone(), ended.clone()], "twice");
        let junk = Entry {
            key: "junk".into(),
            ..first
        };
        no(vec![junk], "a public key has 32 bytes");

        // Signed, but by another key, for another start or for another agent.
        let why = "did not sign this entry";
        let stranger = Entry::new("ann", &key(2), Some(&key(9)), at(5));
        no(vec![ended.clone(), stranger], why);
        let moved = Entry {
            from: at(4),
            ..next
        };
        no(vec![ended.clone(), moved], why);
        let other = Entry::new("bob", &key(2), Some(&key(1)), at(5));
        no(vec![ended.clone(), other], why);
        let message = Entry {
            signed_by_old: Some(sign(&key(1), MESSAGE, &"x")),
            fresh: false,
            ..lost
        };
        no(vec![ended.clone(), message], "does not sign an agora-key");

        let twice = KeyList::of([("ann", vec![ended.clone()]), ("bob", vec![ended.clone()])]);
        assert_eq!(
            twice.check().unwrap_err(),
            "key 1 of bob: it is in the list twice"
        );
        KeyList::of([("Ann", vec![])]).check().unwrap_err();
    }

    #[test]
    fn a_key_counts_only_while_it_is_in_use() {
        let mut entry = Entry::new("ann", &key(1), None, at(2));
        assert!(!entry.covers(at(1)) && entry.covers(at(2)) && entry.covers(at(30)));
        entry.until = Some(at(5));
        assert!(entry.covers(at(4)) && !entry.covers(at(5)));
    }

    #[test]
    fn the_example_list() {
        let path = Path::new("key-list.example.json");
        let list = KeyList::load(path).unwrap();
        assert_eq!(list.of_agent("ann").len(), 2);
        assert!(list.of_agent("cat").is_empty());

        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("list.json");
        assert!(KeyList::load(&bad).unwrap_err().contains("list.json"));
        let text = std::fs::read_to_string(path).unwrap();
        for (from, to) in [
            ("agents", "agent"),
            ("until", "untill"),
            ("\"ann\"", "\"bo\""),
        ] {
            assert!(text.contains(from));
            std::fs::write(&bad, text.replacen(from, to, 1)).unwrap();
            KeyList::load(&bad).unwrap_err();
        }
    }

    /// The word that both programs give for a message from ann, with this
    /// record in this header, in a task that is in `state` now. It is alone there,
    /// or `opener` asked before.
    fn word(opener: Option<&str>, header: &str, record: &str, state: &str) -> String {
        let jws = raw(&key(1), header, record);
        word_of(opener, &jws, state, &|_| {})
    }

    /// The same for any JWS, after a change of the task that shows it.
    fn word_of(
        opener: Option<&str>,
        jws: &str,
        state: &str,
        change: &dyn Fn(&mut Value),
    ) -> String {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("list");
        let entry = Entry::new("ann", &key(1), None, at(1));
        std::fs::write(&file, json!({ "agents": { "ann": [entry] } }).to_string()).unwrap();
        let message = |id: &str, from: &str| {
            json!({
                "messageId": id, "role": "ROLE_USER", "contextId": "c1", "parts": [{ "text": "Row?" }],
                "metadata": { "agora.from": from, "agora.at": "2027-01-10T12:00:00Z" },
            })
        };
        let mut last = message("m2", "ann");
        last["metadata"][EXTENSION] = jws.into();
        let mut history: Vec<Value> = opener.iter().map(|o| message("m1", o)).collect();
        history.push(last);
        let from = opener.unwrap_or("ann");
        let mut task = json!({
            "id": "t1", "contextId": "c1", "history": history,
            "status": { "state": state },
            "metadata": { "agora.from": from, "agora.kind": "message",
                "agora.to": if from == "ann" { "bob" } else { "ann" } },
        });
        change(&mut task);
        let line = format!("check --key-list {}", file.display());
        let ours = run(&line, &task.to_string(), at(10)).unwrap().0;
        let ours: Vec<Value> = serde_json::from_str(&ours).unwrap();
        let theirs = theirs(&file, &task);
        let (ours, theirs) = (ours.last().unwrap(), theirs.last().unwrap());
        let words = (&ours["signature"], &theirs["signature"]);
        assert_eq!(words.0, words.1, "{jws}: {ours} {theirs}");
        words.0.as_str().unwrap().to_owned()
    }

    const WORKING: &str = "TASK_STATE_WORKING";

    fn opens() -> Value {
        json!({
            "from": "ann", "to": ["bob"], "conversation": "c1", "id": "m2",
            "at": "2027-01-10T12:00:00Z", "text": [digest("Row?")],
            "place": { "opens": { "kind": "message" } },
        })
    }

    /// Only the key's owner could sign these. Still, two programs that disagree
    /// about one of them would give two readers two answers.
    #[test]
    fn a_record_has_one_form_for_both_programs() {
        let head = header(ALGORITHM, MESSAGE, &key(1));
        let opens = opens().to_string();
        let word = |header: &str, record: &str| word(None, header, record, WORKING);
        assert_eq!(word(&head, &opens), "signed");
        // Other spaces, another order and other escapes say the same.
        for same in [
            opens.replace(',', " ,\n "),
            opens.replace("ann", "\\u0061nn"),
            r#"{"place":{"opens":{"kind":"message"}},"text":["TEXT"],"at":"2027-01-10T12:00:00Z","id":"m2","conversation":"c1","to":["bob"],"from":"ann"}"#
                .replace("TEXT", &digest("Row?")),
        ] {
            assert_eq!(word(&head, &same), "signed", "{same}");
        }

        let time = |other| opens.replace("2027-01-10T12:00:00Z", other);
        let id = |other| opens.replace(r#""id":"m2""#, other);
        for odd in [
            time("2027-01-10T12:00:00+00:00"),
            time("2027-01-10T13:00:00+01:00"),
            time("2027-01-10T12:00:00.000Z"),
            time("2027-01-10T12:00:00.5Z"),
            time("2027-01-10T11:59:60Z"),
            time("2027-01-10 12:00:00Z"),
            time("2027-01-10t12:00:00z"),
            time("2027-01-10T12:00Z"),
            time("20270110T120000Z"),
            time("2027-01-09T24:00:00Z"),
            time("2027-W01-7T12:00:00Z"),
            time("2027-01-10T12:00:00Z\\n"),
            time("2027-02-30T12:00:00Z"),
            time(""),
            id(r#""id":"m2","id":"m2""#),
            id(r#""id":"m2","note":null"#),
            id(r#""id":["m2"]"#),
            format!("\u{feff}{opens}"),
            format!("{opens} x"),
            format!("[{opens}]"),
            opens.replace(r#"{"kind":"message"}"#, r#"["message"]"#),
            opens.replace(r#"{"opens":{"kind":"message"}}"#, r#""opens""#),
            opens.replace(r#""kind":"message""#, r#""kind":"message","kind":"message""#),
            opens.replace(r#"["bob"]"#, r#""bob""#),
            r#"["ann",["bob"],"c1","m2","2027-01-10T12:00:00Z",["TEXT"],{"opens":{"kind":"message"}}]"#
                .replace("TEXT", &digest("Row?")),
        ] {
            assert_eq!(word(&head, &odd), "failed", "{odd}");
        }
        for odd in [
            format!(r#"["Ed25519","{MESSAGE}","{}"]"#, public(&key(1))),
            head.replace(r#""typ""#, r#""alg":"Ed25519","typ""#),
        ] {
            assert_eq!(word(&odd, &opens), "failed", "{odd}");
        }
    }

    #[test]
    fn a_place_has_one_form_for_both_programs() {
        let word = |opener, place: Value, state: &str| {
            let mut record = opens();
            record["place"] = place;
            let header = header(ALGORITHM, MESSAGE, &key(1));
            word(Some(opener), &header, &record.to_string(), state)
        };
        let row = |from: &str| digest(&[from, "m1", "Row?"].map(digest).concat());
        // The start of the task may be missing, but what is said of it may not
        // be just anything.
        let adds = |first: Value| {
            word(
                "ann",
                json!({ "adds": { "task": "t1", "after": [first, row("ann")] } }),
                WORKING,
            )
        };
        assert_eq!(adds(digest("x").into()), "signed");
        for odd in [
            json!(7),
            json!(null),
            json!(""),
            json!("x"),
            json!(digest("x").to_uppercase()),
            json!(format!("{}\n", digest("x"))),
        ] {
            assert_eq!(adds(odd.clone()), "failed", "{odd}");
        }
        let answers = |state: &str, now: &str| {
            let place =
                json!({ "answers": { "task": "t1", "after": [row("bob")], "state": state } });
            word("bob", place, now)
        };
        assert_eq!(answers(WORKING, WORKING), "signed");
        for odd in ["working", "TASK_STATE_ROWING", ""] {
            assert_eq!(answers(odd, WORKING), "failed", "{odd}");
        }
        // The task can be in these, and no answer leaves it there.
        for odd in ["TASK_STATE_SUBMITTED", "TASK_STATE_CANCELED"] {
            assert_eq!(answers(odd, odd), "failed", "{odd}");
        }
    }

    /// Signs a text with `key(1)`, with the weakest point where a random one belongs.
    const WEAK: &str = r"
import base64, hashlib, sys
secret = bytearray(hashlib.sha512(bytes([1]) * 32).digest()[:32])
secret[0], secret[31] = secret[0] & 248, secret[31] & 127 | 64
point, key = (1).to_bytes(32, 'little'), base64.urlsafe_b64decode(sys.argv[2] + '=')
hashed = hashlib.sha512(point + key + sys.argv[1].encode()).digest()
order = 2**252 + 27742317777372353535851937790883648493
number = int.from_bytes(hashed, 'little') * int.from_bytes(secret, 'little') % order
print(base64.urlsafe_b64encode(point + number.to_bytes(32, 'little')).decode().rstrip('='))";

    /// What the server says about a message has one form too.
    #[test]
    fn what_the_server_says_has_one_form_for_both_programs() {
        let head = header(ALGORITHM, MESSAGE, &key(1));
        let jws = raw(&key(1), &head, &opens().to_string());
        let word = |jws: &str, change: &dyn Fn(&mut Value)| word_of(None, jws, WORKING, change);
        assert_eq!(word(&jws, &|_| {}), "signed");
        let changes: [fn(&mut Value); 6] = [
            |t| t["history"][0]["metadata"]["agora.at"] = "2027-01-10T12:00:00.500Z".into(),
            |t| t["history"][0]["metadata"]["agora.at"] = "2027-01-10T12:00:00+00:00".into(),
            |t| t["history"][0]["metadata"]["agora.at"] = "2027-01-10T11:59:60Z".into(),
            |t| t["history"][0]["metadata"]["agora.at"] = "+2027-01-10T12:00:00Z".into(),
            |t| t["history"][0]["metadata"]["agora.at"] = "".into(),
            |t| t["history"][0]["metadata"]["agora.at"] = Value::Null,
        ];
        for change in changes {
            assert_eq!(word(&jws, &change), "failed");
        }
        // Without a conversation there is nothing that a record can name.
        let nowhere = opens().to_string().replace(r#""c1""#, "null");
        let gone = |t: &mut Value| t["history"][0]["contextId"] = Value::Null;
        assert_eq!(word(&raw(&key(1), &head, &nowhere), &gone), "failed");
        // The signer and the server agree on something that is no text.
        for (field, name) in [("to", "agora.to"), ("kind", "agora.kind")] {
            for odd in [json!(null), json!(5), json!(["bob"])] {
                let mut record = opens();
                match field {
                    "to" => record["to"] = json!([odd]),
                    _ => record["place"]["opens"]["kind"] = odd.clone(),
                }
                let jws = raw(&key(1), &head, &record.to_string());
                let same = |t: &mut Value| t["metadata"][name] = odd.clone();
                assert_eq!(word(&jws, &same), "failed", "{field} {odd}");
            }
        }
        // The same for an id. Our program then reads nothing of what it was given.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("list");
        let entry = Entry::new("ann", &key(1), None, at(1));
        std::fs::write(&file, json!({ "agents": { "ann": [entry] } }).to_string()).unwrap();
        for (message, task) in [
            (json!("m1"), json!("t1")),
            (json!(7), json!("t1")),
            (json!("m1"), json!(7)),
        ] {
            let good = message.is_string() && task.is_string();
            let mut record = opens();
            record["id"] = message.clone();
            let shown = json!({
                "id": task, "contextId": "c1", "status": { "state": WORKING },
                "metadata": { "agora.from": "ann", "agora.to": "bob", "agora.kind": "message" },
                "history": [{
                    "messageId": message, "contextId": "c1", "role": "ROLE_USER",
                    "parts": [{ "text": "Row?" }],
                    "metadata": {
                        "agora.from": "ann", "agora.at": "2027-01-10T12:00:00Z",
                        EXTENSION: raw(&key(1), &head, &record.to_string()),
                    },
                }],
            });
            let line = format!("check --key-list {}", file.display());
            assert_eq!(run(&line, &shown.to_string(), at(10)).is_ok(), good);
            let word = if good { "signed" } else { "failed" };
            assert_eq!(theirs(&file, &shown)[0]["signature"], word, "{shown}");
        }
        // The sums of this one are right, and only its first half is a weak point.
        let (signed, _) = jws.rsplit_once('.').unwrap();
        let weak = std::process::Command::new("python3")
            .args(["-c", WEAK, signed, &public(&key(1))])
            .output()
            .unwrap();
        let weak = String::from_utf8(weak.stdout).unwrap();
        assert_eq!(weak.trim().len(), 86);
        assert_eq!(
            word(&format!("{signed}.{}", weak.trim()), &|_| {}),
            "failed"
        );
        // An earlier part that has data, and beside it a text that is no text.
        let row = digest(&["ann", "m1", "Row?"].map(digest).concat());
        let mut adds = opens();
        adds["place"] = json!({ "adds": { "task": "t1", "after": [row] } });
        let adds = raw(&key(1), &head, &adds.to_string());
        for odd in [json!(null), json!(5)] {
            let data = |t: &mut Value| {
                let parts = t["history"][0]["parts"].as_array_mut().unwrap();
                parts.push(json!({ "text": odd, "data": 2 }));
            };
            assert_eq!(word_of(Some("ann"), &adds, WORKING, &data), "signed");
        }
        // Too deep to read, before any signature is checked.
        let deep = raw(&key(1), &"[".repeat(100_000), "");
        assert_eq!(word(&deep, &|_| {}), "failed");
    }

    /// If the server says a thing twice, one program could take the first and
    /// the other the last.
    #[test]
    fn what_is_said_twice_is_refused_by_both_programs() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("list");
        std::fs::write(&file, r#"{"agents":{}}"#).unwrap();
        let line = format!("check --key-list {}", file.display());
        let good = r#"{"tasks":[{"id":"t1","contextId":"c1","status":{"state":"TASK_STATE_WORKING"},"history":[{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"x"}],"metadata":{"n":[1,-1,0.5,true,null]}}]}]}"#;
        run(&line, good, at(1)).unwrap();
        python("check", &file, good).unwrap();
        for (from, to) in [
            (
                r#""messageId":"m1""#,
                r#""messageId":"m1","messageId":"m2""#,
            ),
            (r#""n":"#, r#""n":1,"n":"#),
            (r#""text":"x""#, r#""text":"y","text":"x""#),
            ("true", "NaN"),
            ("true", "Infinity"),
            ("true", "1e999"),
            ("true", "\"\\ud800\""),
            ("{\"tasks\"", "\u{feff}{\"tasks\""),
        ] {
            let twice = good.replace(from, to);
            let why = run(&line, &twice, at(1)).unwrap_err();
            assert!(why.contains("twice") || !from.contains(':'), "{why}");
            python("check", &file, &twice).unwrap_err();
        }
    }

    #[test]
    fn a_key_list_has_one_form_for_both_programs() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("list");
        let good = |list: &str| {
            std::fs::write(&file, list).unwrap();
            let (ours, theirs) = (
                KeyList::load(&file),
                python("check", &file, r#"{"tasks":[]}"#),
            );
            assert_eq!(ours.is_ok(), theirs.is_ok(), "{list}: {ours:?} {theirs:?}");
            ours.is_ok()
        };
        let (one, two) = (public(&key(1)), public(&key(2)));
        let entry = format!(r#"{{"key":"{one}","from":"2027-01-01T00:00:00Z","fresh":true}}"#);
        let ann = format!(r#"{{"agents":{{"ann":[{entry}]}}}}"#);
        assert!(good(&ann));
        assert!(good(r#"{"agents":{"ann":[]}}"#));
        // The last one used to count, and the first was dropped in silence.
        let other = entry.replace(&one, &two);
        assert!(!good(
            &ann.replace("}]}", &format!(r#"}}],"ann":[{other}]}}"#))
        ));
        for (from, to) in [
            ("ann", "Ann"),
            ("ann", ""),
            ("ann", "an\\n"),
            ("00:00:00Z", "00:00:00+00:00"),
            ("00:00:00Z", "00:00:00.000Z"),
            ("T00:00:00Z", ""),
            ("T00:00:00Z", "T24:00:00Z"),
            ("2027", "0000"),
            ("2027", "-0001"),
            ("2027", "+10000"),
            ("true", "false"),
            ("true", "null"),
            ("true", "1"),
            ("true", "\"yes\""),
            ("true", "true,\"until\":null"),
            ("true", "true,\"until\":\"\""),
            ("true", "true,\"signedByOld\":null"),
            ("true", "true,\"signedByOld\":\"\""),
            ("true", "true,\"fresh\":true"),
            ("[{", "{"),
            (&entry, "null"),
            (&format!("[{entry}]"), "null"),
            (&format!("[{entry}]"), "{}"),
            (&format!("[{entry}]"), "\"\""),
            (&one, &format!("{one}=")),
            (&one, &format!("{}F", &one[..42])),
            (&one, &URL_SAFE_NO_PAD.encode([2; 32])), // not on the curve
            (&one, &URL_SAFE_NO_PAD.encode([0; 32])), // weak
            (&one, "JuiVj8KyJ7BFw_SJ8u-Y8NXfrAXTxjM5sTgCiG1T_AU"), // weak too
            (&one, "8P_______________________________________38"), // y is above p
            ("{\"agents\"", "\u{feff}{\"agents\""),
        ] {
            assert!(ann.contains(from));
            assert!(!good(&ann.replacen(from, to, 1)), "{from} -> {to}");
        }
    }

    #[test]
    fn what_may_come_after_an_answer() {
        use TaskState::{Canceled, Completed, InputRequired, Submitted, Working};
        let message = Message::new(a2a::Role::Agent, vec![]);
        let may = |signed: TaskState, now: &TaskState, last| {
            Seen {
                message: &message,
                from: "bob",
                to: "ann",
                task: "t",
                conversation: "c",
                kind: "message",
                at: Some(at(1)),
                before: &[],
                whole: false,
                last,
                answer: true,
                state: now,
            }
            .may_follow(&signed)
        };
        assert!(may(Completed, &Completed, true));
        assert!(may(InputRequired, &Working, true) && may(InputRequired, &Canceled, true));
        assert!(may(Working, &Canceled, true));
        assert!(may(InputRequired, &Submitted, false));
        // A finished task does not change, and a question is not a yes.
        assert!(!may(Completed, &Canceled, true) && !may(Completed, &Submitted, false));
        assert!(!may(InputRequired, &Completed, true) && !may(Working, &Completed, true));
    }

    #[test]
    fn words_for_a_reader_without_a_program() {
        let mut message = Message::new(a2a::Role::User, vec![]);
        assert_eq!(Shown::unchecked(&message).word(), "unsigned");
        message.metadata = Some([(EXTENSION.to_owned(), "x".into())].into());
        assert_eq!(Shown::unchecked(&message).word(), "not checked here");
        message.metadata = Some([(EXTENSION.to_owned(), 7.into())].into());
        assert_eq!(Shown::unchecked(&message).word(), "not checked here");
    }
}
