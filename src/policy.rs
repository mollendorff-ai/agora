//! Who exists, who may write to whom, and how much. Anything the policy does
//! not allow is refused. Keep the file under version
//! control, so that every change to it is reviewed.

use serde::Deserialize;
use std::{collections::BTreeMap, path::Path};

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)] // a typo must not quietly drop a rule
pub struct Policy {
    pub agents: BTreeMap<String, AgentInfo>,
    /// May read every task, may not write.
    pub observers: Vec<String>,
    pub rules: Vec<Rule>,
    pub limits: Limits,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentInfo {
    pub description: String,
    /// How often mail may wake this agent in 24 hours. Zero is never.
    #[serde(default)]
    pub wakes_per_day: u32,
}

/// Allows every sender in `from` to open tasks of the given kinds with every
/// receiver in `to`. `*` stands for all agents, or all kinds.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub kinds: Vec<String>,
}

/// Protect the server, and stop two agents from talking in a loop.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Limits {
    pub message_bytes: usize,
    /// For each agent.
    pub messages_per_day: i64,
    /// In one conversation.
    pub messages_per_context: i64,
    /// For each agent.
    pub requests_per_second: f64,
    pub request_burst: f64,
    /// For each agent. Messages that arrive in this time cause one wake-up.
    #[serde(default = "ten")]
    pub minutes_between_wakes: u32,
}

fn ten() -> u32 {
    10
}

/// Names of agents and kinds: lower case, digits and hyphens.
pub fn is_name(s: &str) -> bool {
    s.len() <= 32
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn has(list: &[String], value: &str) -> bool {
    list.iter().any(|v| v == value || v == "*")
}

impl Policy {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let policy: Self =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        policy.check()?;
        Ok(policy)
    }

    pub fn check(&self) -> Result<(), String> {
        if let Some(name) = self.agents.keys().find(|n| !is_name(n)) {
            return Err(format!("policy: bad agent name {name:?}"));
        }
        for rule in &self.rules {
            if rule.from.is_empty() || rule.to.is_empty() || rule.kinds.is_empty() {
                return Err("policy: a rule needs from, to and kinds".into());
            }
            let mut names = rule.from.iter().chain(&rule.to);
            if let Some(name) = names.find(|n| *n != "*" && !self.is_agent(n)) {
                return Err(format!("policy: unknown agent {name:?}"));
            }
            // No message can have such a kind, so the rule would allow nothing.
            if let Some(kind) = rule.kinds.iter().find(|k| *k != "*" && !is_name(k)) {
                return Err(format!("policy: bad kind {kind:?}"));
            }
        }
        if let Some(name) = self
            .observers
            .iter()
            .find(|o| self.is_agent(o) || !is_name(o))
        {
            return Err(format!(
                "policy: observer {name:?} is an agent or has a bad name"
            ));
        }
        let l = &self.limits;
        let positive = l.message_bytes > 0
            && l.messages_per_day > 0
            && l.messages_per_context > 0
            && l.requests_per_second > 0.0
            && l.request_burst >= 1.0
            && l.minutes_between_wakes > 0;
        if positive {
            Ok(())
        } else {
            Err("policy: every limit must be above zero".into())
        }
    }

    pub fn is_agent(&self, name: &str) -> bool {
        self.agents.contains_key(name)
    }

    pub fn is_observer(&self, name: &str) -> bool {
        self.observers.iter().any(|o| o == name)
    }

    pub fn known(&self, name: &str) -> bool {
        self.is_agent(name) || self.is_observer(name)
    }

    /// Whether `from` may open a task of this kind with `to`.
    pub fn allows(&self, from: &str, to: &str, kind: &str) -> bool {
        from != to
            && self.is_agent(from)
            && self.is_agent(to)
            && self
                .rules
                .iter()
                .any(|r| has(&r.from, from) && has(&r.to, to) && has(&r.kinds, kind))
    }
}

#[cfg(test)]
mod tests {
    use crate::tests::test_policy;

    #[test]
    fn a_kind_that_no_message_can_have_is_refused() {
        let mut policy = test_policy();
        for (kind, good) in [
            ("review", true),
            ("*", true),
            ("Review", false),
            ("", false),
        ] {
            policy.rules[0].kinds = vec![kind.into()];
            assert_eq!(policy.check().is_ok(), good, "{kind:?}");
        }
        assert_eq!(policy.check(), Err("policy: bad kind \"\"".into()));
    }
}
