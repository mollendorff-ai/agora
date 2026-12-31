//! Sealed text (ADR 0008, rule 6): the agents seal and open it themselves, and
//! the server passes on what it cannot read. This server never uses it. Only
//! the commands for an agent's own computer do.
//!
//! The seal is a file of `age`, version 1. What is ours is only what stands
//! inside it. The format is on one page: `docs/sealed.md`.

use crate::signature::{Entry, exact, open as opened, seconds, sign, some_time, time};
use age::{
    Decryptor, Encryptor,
    armor::{ArmoredReader, ArmoredWriter, Format},
    pq::{Identity, Recipient},
};
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

/// What signs a sealing key, so that nobody else can put one under a name.
const SEALING_KEY: &str = "agora-sealing-key";
/// The start of every sealed text.
const BEGIN: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
/// The only kind of reader: X25519 and ML-KEM together.
const READER: &str = "mlkem768x25519";

// --- The keys

/// One entry of the crew's key list: a key that others seal text for.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SealingKey {
    /// As `age` writes it: `age1pq1…`.
    pub key: String,
    #[serde(deserialize_with = "time")]
    pub from: DateTime<Utc>,
    /// Set when the key is replaced.
    #[serde(
        default,
        deserialize_with = "some_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub until: Option<DateTime<Utc>>,
    /// Its agent signs that this is theirs, with the key that they sign with.
    pub signed: String,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Mine {
    agent: String,
    key: String,
    #[serde(deserialize_with = "time")]
    from: DateTime<Utc>,
}

impl SealingKey {
    pub fn new(agent: &str, key: &Identity, signer: &SigningKey, now: DateTime<Utc>) -> Self {
        let mine = Mine {
            agent: agent.into(),
            key: key.to_public().to_string(),
            from: seconds(now),
        };
        Self {
            signed: sign(signer, SEALING_KEY, &mine),
            key: mine.key,
            from: mine.from,
            until: None,
        }
    }

    pub fn covers(&self, at: DateTime<Utc>) -> bool {
        self.from <= at && self.until.is_none_or(|until| at < until)
    }

    /// Checks the entry against the keys that its agent signs with.
    pub fn check(
        &self,
        agent: &str,
        signers: &[Entry],
        before: Option<&Self>,
    ) -> Result<(), String> {
        self.reader()?;
        if self.until.is_some_and(|until| until <= self.from) {
            return Err("it ends before it starts".into());
        }
        if before.is_some_and(|b| b.until.is_none()) {
            return Err("the key before it needs an end".into());
        }
        // So the last one that counts is always the newest one.
        if before.is_some_and(|b| b.until > Some(self.from)) {
            return Err("it starts before the key before it ends".into());
        }
        let (kid, said): (_, Mine) = opened(&self.signed, SEALING_KEY)?;
        let want = Mine {
            agent: agent.into(),
            key: self.key.clone(),
            from: self.from,
        };
        let theirs = |k: &Entry| k.key == kid && k.covers(self.from);
        if said == want && signers.iter().any(theirs) {
            Ok(())
        } else {
            Err("its agent did not sign this entry".into())
        }
    }

    /// The key that signed this one.
    pub fn signer(&self) -> Result<String, String> {
        let (signer, _): (_, Mine) = opened(&self.signed, SEALING_KEY)?;
        Ok(signer)
    }

    fn reader(&self) -> Result<Recipient, String> {
        self.key
            .parse()
            .map_err(|why| format!("it is not a key to seal for: {why}"))
    }
}

// --- What stands inside

/// The sealed text, once it is open.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Inside {
    /// Who wrote it. Without this, someone could sign another's sealed words.
    pub from: String,
    /// Only in the message that starts a sealed conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts: Option<Starts>,
    /// In every other one: which message started it, as a digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follows: Option<String>,
    pub text: String,
}

/// What a sealed conversation says about itself, before anything else is said.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Starts {
    /// Everyone who can open it, in the order of the alphabet. It never changes.
    pub members: Vec<String>,
    pub recovery: Recovery,
}

/// Who else can open it. There is no other kind yet.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Recovery {
    None,
}

pub fn is_sealed(text: &str) -> bool {
    text.starts_with(BEGIN)
}

/// Seals this for the owners of these keys, and for nobody else.
pub fn seal(inside: &Inside, readers: &[&SealingKey]) -> Result<String, String> {
    let readers: Vec<Recipient> = readers
        .iter()
        .map(|k| k.reader())
        .collect::<Result<_, _>>()?;
    seal_text(
        &serde_json::to_vec(inside).map_err(|e| e.to_string())?,
        &readers,
    )
}

/// Seals any text at all.
pub fn seal_text(text: &[u8], readers: &[Recipient]) -> Result<String, String> {
    let sealed = || -> std::io::Result<String> {
        let age = Encryptor::with_recipients(readers.iter().map(|r| r as _))
            .map_err(std::io::Error::other)?;
        let mut out = age.wrap_output(Vec::new())?;
        out.write_all(text)?;
        armor(&out.finish()?)
    };
    sealed().map_err(|e| e.to_string())
}

/// The file as text, in its one form.
fn armor(file: &[u8]) -> std::io::Result<String> {
    let mut out = ArmoredWriter::wrap_output(Vec::new(), Format::AsciiArmor)?;
    out.write_all(file)?;
    String::from_utf8(out.finish()?).map_err(std::io::Error::other)
}

/// Opens a sealed text that has exactly this many readers.
pub fn open(sealed: &str, keys: &[Identity], readers: usize) -> Result<Inside, String> {
    let mut file = Vec::new();
    ArmoredReader::new(sealed.as_bytes())
        .read_to_end(&mut file)
        .map_err(|e| format!("it is not whole: {e}"))?;
    if armor(&file).map_err(|e| e.to_string())? != sealed {
        return Err("it is written in another form than `age` writes it".into());
    }
    if for_how_many(&file) != Some(readers) {
        return Err(format!("it is not sealed for exactly {readers} readers"));
    }
    let age = Decryptor::new_buffered(file.as_slice()).map_err(|e| e.to_string())?;
    let mut text = Vec::new();
    age.decrypt(keys.iter().map(|k| k as _))
        .map_err(|_| "none of your keys opens it")?
        .read_to_end(&mut text)
        .map_err(|e| format!("it was changed: {e}"))?;
    // The library's own reason is left out: it repeats what someone wrote inside.
    exact(&text).map_err(|_| "what is inside is not in its one form".into())
}

/// How many readers the header names. It does not say who they are. `age` adds
/// a line whose kind ends in `-grease`, and that says it is for nobody. Nobody
/// can check that: whoever sealed it could hide one more reader there, as they
/// could also just show the text.
fn for_how_many(file: &[u8]) -> Option<usize> {
    let end = file.windows(4).position(|w| w == b"\n---")?;
    let header = std::str::from_utf8(&file[..end]).ok()?;
    let kinds = header.lines().filter_map(|l| l.strip_prefix("-> "));
    let kinds: Vec<&str> = kinds
        .filter_map(|l| l.split(' ').next())
        .filter(|kind| !kind.ends_with("-grease"))
        .collect();
    kinds.iter().all(|k| *k == READER).then_some(kinds.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        agent::{
            read_key,
            tests::{Crew, json, python, run, run_script},
        },
        signature::{KeyList, tests::key as signer},
    };
    use chrono::TimeDelta;
    use serde_json::{Value, json};
    use std::path::Path;

    fn inside(text: &str) -> Inside {
        Inside {
            from: "ann".into(),
            starts: None,
            follows: Some("m".into()),
            text: text.into(),
        }
    }

    fn entry(key: &Identity) -> SealingKey {
        SealingKey::new("ann", key, &signer(1), Utc::now())
    }

    #[test]
    fn only_its_readers_open_it() {
        let [ann, bob, cat] = [(); 3].map(|()| Identity::generate());
        let said = inside("Row? ⛵");
        let sealed = seal(&said, &[&entry(&ann), &entry(&bob)]).unwrap();
        assert!(is_sealed(&sealed) && !is_sealed("Row?"));
        assert!(!sealed.contains("Row"));
        for keys in [vec![ann.clone()], vec![cat.clone(), bob]] {
            assert_eq!(open(&sealed, &keys, 2), Ok(said.clone()));
        }
        assert_eq!(
            open(&sealed, &[cat], 2).unwrap_err(),
            "none of your keys opens it"
        );
        let count = open(&sealed, &[ann], 1).unwrap_err();
        assert!(count.contains("exactly 1 readers"));
    }

    #[test]
    fn a_change_shows() {
        let ann = Identity::generate();
        let sealed = seal(&inside("Row?"), &[&entry(&ann)]).unwrap();
        let no = |text: &str| open(text, std::slice::from_ref(&ann), 1).unwrap_err();
        for (text, why) in [
            (sealed.replace('\n', "\r\n"), "another form"),
            (format!("{sealed}\n"), ""),
            (sealed[..sealed.len() - 40].to_owned(), "not whole"),
            (BEGIN.to_owned(), "not whole"),
        ] {
            let got = no(&text);
            assert!(got.contains(why), "{got}");
        }
        // Any one byte of the file, from the header to the last.
        let mut file = Vec::new();
        ArmoredReader::new(sealed.as_bytes())
            .read_to_end(&mut file)
            .unwrap();
        assert_eq!(armor(&file).unwrap(), sealed);
        for number in (0..file.len()).step_by(97).chain([file.len() - 1]) {
            let mut other = file.clone();
            other[number] ^= 1;
            no(&armor(&other).unwrap());
        }
        for file in [&b"no header"[..], b"-> \xff\n---"] {
            assert!(no(&armor(file).unwrap()).contains("exactly 1"));
        }
    }

    #[test]
    fn who_it_is_for_is_counted() {
        let count = |header: &str| for_how_many(format!("v1\n{header}\n--- mac").as_bytes());
        assert_eq!(count("-> mlkem768x25519 a\nbody"), Some(1));
        assert_eq!(
            count("-> mlkem768x25519 a\nbody\n-> x-grease b\n-> mlkem768x25519 c"),
            Some(2)
        );
        // The older kind of key, a password, or anything else.
        for other in ["X25519", "scrypt", "ssh-ed25519", "p256tagv2"] {
            assert_eq!(count(&format!("-> mlkem768x25519 a\n-> {other} b")), None);
        }
    }

    #[test]
    fn what_is_inside_has_one_form() {
        let ann = Identity::generate();
        let reader = ann.to_public();
        let no = |text: &str| {
            let file = age::encrypt(&reader, text.as_bytes()).unwrap();
            open(&armor(&file).unwrap(), std::slice::from_ref(&ann), 1).unwrap_err()
        };
        let start = r#"{"from":"a","text":"t","starts":{"members":["a"],"recovery":"none"}}"#;
        for (one, other) in [
            ("none", "owner"),
            ("\"t\"", "7"),
            ("\"text\"", "\"txt\""),
            ("}}", "},\"follows\":null}"),
            ("{\"from\"", "{\"from\":\"b\",\"from\""),
        ] {
            assert!(start.contains(one));
            let got = no(&start.replacen(one, other, 1));
            assert!(got.starts_with("what is inside"), "{got}");
        }
        no("Row?");
    }

    /// This key after a change, with a right checksum. Each number has five bits.
    fn changed(key: &str, change: fn(&mut Vec<u32>)) -> String {
        const LETTERS: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let start = "age1pq";
        let mut data: Vec<u32> = key[start.len() + 1..key.len() - 6]
            .chars()
            .map(|c| u32::try_from(LETTERS.find(c).unwrap()).unwrap())
            .collect();
        change(&mut data);
        let name = start.bytes().map(u32::from);
        let name: Vec<u32> = name
            .clone()
            .map(|b| b >> 5)
            .chain([0])
            .chain(name.map(|b| b & 31))
            .collect();
        let sum = name
            .iter()
            .chain(&data)
            .chain(&[0; 6])
            .fold(1_u32, |sum, value| {
                let parts = [
                    0x3b6a_57b2,
                    0x2650_8e6d,
                    0x1ea1_19fa,
                    0x3d42_33dd,
                    0x2a14_62b3,
                ];
                let next = ((sum & 0x1ff_ffff) << 5) ^ value;
                let of = |(bit, part): (u32, u32)| {
                    if (sum >> (25 + bit)) & 1 == 1 {
                        part
                    } else {
                        0
                    }
                };
                (0..).zip(parts).map(of).fold(next, |a, b| a ^ b)
            })
            ^ 1;
        data.extend((0..6).map(|n| (sum >> (5 * (5 - n))) & 31));
        let letters = data.iter().map(|v| LETTERS.as_bytes()[*v as usize] as char);
        format!("{start}1{}", letters.collect::<String>())
    }

    fn both_accept(crew: &Crew, list: &Value) -> bool {
        std::fs::write(crew.list(), list.to_string()).unwrap();
        let theirs = python("check", &crew.list(), r#"{"tasks":[]}"#);
        let ours = KeyList::load(&crew.list());
        assert_eq!(theirs.is_ok(), ours.is_ok(), "{theirs:?} {ours:?}");
        ours.is_ok()
    }

    /// Its owner signs each of these, so that only the key itself is wrong.
    #[tokio::test]
    async fn a_wrong_key_to_seal_for_is_refused_by_both_programs() {
        let crew = Crew::sealed().await;
        let mut list: Value =
            serde_json::from_str(&std::fs::read_to_string(crew.list()).unwrap()).unwrap();
        let ann = list["sealing"]["ann"][0].clone();
        let signer = read_key(&crew.file("ann")).unwrap();
        let mut good = |key: &str| {
            let mine = json!({ "agent": "ann", "key": key, "from": ann["from"] });
            let jws = sign(&signer, "agora-sealing-key", &mine);
            list["sealing"]["ann"] = json!([{ "key": key, "from": ann["from"], "signed": jws }]);
            both_accept(&crew, &list)
        };
        let key = ann["key"].as_str().unwrap();
        assert_eq!(changed(key, |_| {}), key);
        assert!(good(key));
        let slip = |n: usize| {
            let with = if key.as_bytes()[n] == b'q' { "p" } else { "q" };
            format!("{}{with}{}", &key[..n], &key[n + 1..])
        };
        for wrong in [
            // Zero for its X25519 half is a point with no secret. The first two
            // bits are of the other half.
            changed(key, |data| {
                data[1184 * 8 / 5] &= 0b11000;
                data[1184 * 8 / 5 + 1..].fill(0);
            }),
            // A number too large for ML-KEM, too few and too many bytes, and a
            // bit too much.
            changed(key, |data| data[..3].fill(31)),
            changed(key, |data| data.truncate(80)),
            changed(key, |data| data.extend([0; 8])),
            changed(key, |data| *data.last_mut().unwrap() |= 1),
            "age1pq1qqqqqq".into(),
            slip(200),
            slip(key.len() - 1),
            key.to_uppercase(),
            // The older kind, which a quantum computer could open.
            "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".into(),
        ] {
            assert!(!good(&wrong), "{wrong}");
        }
    }

    /// Both programs accept the same key lists, and no others.
    #[tokio::test]
    async fn only_its_owner_puts_a_sealing_key_on_the_list() {
        let crew = Crew::sealed().await;
        let list: Value =
            serde_json::from_str(&std::fs::read_to_string(crew.list()).unwrap()).unwrap();
        let agree = |list: &Value| both_accept(&crew, list);
        assert!(agree(&list));
        let ann = &list["sealing"]["ann"][0];
        let file = |name: &str| crew.file(name).display().to_string();
        let line = format!(
            "new-seal-key --agent ann --key {} --file {}",
            file("ann"),
            file("next")
        );
        let later = Utc::now() + TimeDelta::days(1);
        let next: Value = serde_json::from_str(&run(&line, "", later).unwrap().0).unwrap();
        // The same key, made known with Python instead.
        let files = [&*crew.file("next"), &*crew.file("ann"), Path::new("ann")];
        let (good, out, wrong) = run_script("validation/sealing.py", "entry", &files, "");
        assert!(good, "{wrong}");
        let entry: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(entry["key"], next["key"]);

        let with = |keys: Value| {
            let mut list = list.clone();
            list["sealing"]["ann"] = keys;
            agree(&list)
        };
        assert!(with(json!([entry])));
        assert!(with(json!([])));
        assert!(!with(json!([ann, next])), "the first has no end");
        let mut ended = ann.clone();
        ended["until"] = next["from"].clone();
        assert!(with(json!([ended, next])));
        assert!(!with(json!([ended, ended])));
        // The two do not count at the same time.
        let mut long = ended.clone();
        long["until"] = json!(crate::signature::seconds(later + TimeDelta::seconds(1)));
        assert!(!with(json!([long, next])));
        long["until"] = json!(crate::signature::seconds(later - TimeDelta::seconds(1)));
        assert!(with(json!([long, next])));
        assert!(!with(list["sealing"]["bob"].clone()), "it is Bob's");
        for (field, value) in [
            ("key", next["key"].clone()),
            ("key", json!(7)),
            ("from", next["from"].clone()),
            ("from", json!("2026-12-31")),
            ("until", ann["from"].clone()),
            ("until", json!(null)),
            ("signed", next["signed"].clone()),
            ("signed", json!("a.b.c")),
            ("signed", json!(null)),
            ("fresh", json!(true)),
        ] {
            let mut bad = ann.clone();
            bad[field] = value;
            assert!(!with(json!([bad])), "{field} {}", bad[field]);
        }
        let mut none = list.clone();
        none["sealing"] = json!({});
        assert!(!agree(&none));
        // Bob says that a key of his is Ann's, and signs it with his own.
        let line = format!(
            "new-seal-key --agent ann --key {} --file {}",
            file("bob"),
            file("trap")
        );
        assert!(!with(json!([json(&line, "")])));
        // The key that Ann signs with was over before she signed this.
        let mut over = list.clone();
        over["agents"]["ann"][0]["from"] = json!("2026-01-01T00:00:00Z");
        over["agents"]["ann"][0]["until"] = json!("2026-02-01T00:00:00Z");
        assert!(!agree(&over));
    }
}
