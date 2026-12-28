//! Signatures that the agents make themselves (ADR 0008). This server never
//! holds a private key. It stores a signature as it came, and checks it once on
//! arrival to catch mistakes. What counts is the reader's own check.
//!
//! The format is on one page: `docs/signatures.md`.

use crate::{policy::is_name, store::digest};
use a2a::{Message, Part, TaskState};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeDelta, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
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

fn sign(key: &SigningKey, typ: &str, payload: &impl Serialize) -> String {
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
    VerifyingKey::from_bytes(&bytes).map_err(|_| "it is not a public key".into())
}

/// Checks the signature, and returns the key that made it and what it signs.
/// The caller must still find that key in the key list.
fn open<T: DeserializeOwned>(jws: &str, typ: &str) -> Result<(String, T), String> {
    let (signed, signature) = jws.rsplit_once('.').ok_or("it is not a JWS")?;
    let (header, payload) = signed.split_once('.').ok_or("it is not a JWS")?;
    let header: Header =
        serde_json::from_slice(&decode(header)?).map_err(|e| format!("its header: {e}"))?;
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
    let payload =
        serde_json::from_slice(&decode(payload)?).map_err(|e| format!("its record: {e}"))?;
    Ok((header.kid, payload))
}

// --- The crew's key list

/// Each agent's public keys, oldest first. The real one belongs in the crew's
/// private repository, where every change has an author and a history.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyList {
    agents: BTreeMap<String, Vec<Entry>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    /// 32 bytes, as base64url.
    pub key: String,
    pub from: DateTime<Utc>,
    /// Set when the key is replaced. Older messages can still be checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

    fn covers(&self, at: DateTime<Utc>) -> bool {
        self.from <= at && self.until.is_none_or(|until| at < until)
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
        let list: Self = serde_json::from_str(&text).map_err(|e| format!("{name}: {e}"))?;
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
        Ok(())
    }

    #[cfg(test)]
    pub fn of(agents: impl IntoIterator<Item = (&'static str, Vec<Entry>)>) -> Self {
        let agents = agents.into_iter().map(|(name, keys)| (name.into(), keys));
        Self {
            agents: agents.collect(),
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

/// A message, and what the server says about it.
pub struct Seen<'a> {
    pub message: &'a Message,
    pub from: &'a str,
    pub to: &'a str,
    pub task: &'a str,
    pub kind: &'a str,
    /// When it reached the server.
    pub at: DateTime<Utc>,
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
        if Some(&record.conversation) != self.message.context_id.as_ref() {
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
        !after.is_empty()
            && after.ends_with(self.before)
            && (!self.whole || after.len() == self.before.len())
    }

    /// Whether the task can be where it is now, after an answer that left it in
    /// `signed`. Taking and cancelling a task have no message, so nobody signs
    /// them, and they can come after an answer that did not finish it.
    fn may_follow(&self, signed: &TaskState) -> bool {
        use TaskState::{Canceled, InputRequired, Working};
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
                let has_key = list.of_agent(self.from).iter().any(|k| k.covers(self.at));
                let note = format!("{} has a key to sign with, and did not use it", self.from);
                (Shown::Unsigned, has_key.then_some(note), None)
            }
        }
    }

    fn verify(&self, jws: &str, list: &KeyList) -> Result<(Record, Option<String>), String> {
        let (kid, record): (_, Record) = open(jws, MESSAGE)?;
        let Some(key) = list.of_agent(self.from).iter().find(|k| k.key == kid) else {
            return Err(format!("the key list has no such key for {}", self.from));
        };
        if !key.covers(record.at) {
            return Err("the key was not in use at that time".into());
        }
        if (record.at - self.at).abs() > APART {
            return Err("it was signed at another time than the server says".into());
        }
        self.matches(&record)?;
        let new = key.fresh && record.at - key.from < FRESH;
        let new = new.then(|| {
            format!(
                "the key of {} is new since {}, and no older key vouches for it",
                self.from,
                key.from.format("%F")
            )
        });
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
        assert!(no(&raw(&k, &more, "7")).contains("unknown field"));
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
                kind: "message",
                at: at(1),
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
