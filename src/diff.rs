//! Semantic diff between two locks: what was added, removed or changed, item by item.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::lock::Lock;

/// Kind of change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ChangeKind {
    /// Only in the new lock.
    Added,
    /// Only in the old lock.
    Removed,
    /// In both, with different fields.
    Changed,
}

/// One difference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// Section (`component`, `model`, `guardrail`...).
    pub section: String,
    /// Item key within the section.
    pub item: String,
    /// Kind.
    pub kind: ChangeKind,
    /// Explanation (`version: "2" -> "3"`, `prioridad changed from optional to required`).
    pub message: String,
}

/// Result of a comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    /// The detection rules differ (a different ai-lockfile version produced one of the locks).
    pub rules_changed: bool,
    /// Differences.
    pub changes: Vec<Change>,
}

/// Fields that identify an item in each section; the rest are compared.
const SECTIONS: &[(&str, &[&str])] = &[
    ("component", &["ecosystem", "id"]),
    ("model", &["provider", "id", "via"]),
    ("guardrail", &["id", "identifier"]),
    ("setting", &["kind", "name", "files"]),
    ("env", &["name"]),
    ("tool", &["file", "name"]),
    ("mcp", &["file", "name"]),
    ("prompt", &["file", "rule"]),
    ("file", &["path"]),
];

fn items(lock: &Lock, section: &str) -> Vec<Map<String, Value>> {
    let v = serde_json::to_value(lock).expect("lock serializes");
    v.get(section)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|i| i.as_object().cloned())
        .collect()
}

fn label(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(label).collect::<Vec<_>>().join(","),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn key_of(item: &Map<String, Value>, keys: &[&str]) -> String {
    keys.iter()
        .filter_map(|k| item.get(*k).map(label))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Compares `old` (committed) with `new` (current or proposed).
#[must_use]
pub fn compare(old: &Lock, new: &Lock) -> Report {
    let mut report = Report {
        rules_changed: old.rules != new.rules,
        changes: vec![],
    };
    for (section, keys) in SECTIONS {
        // Prompts share a key when a file has several of the same kind: compare as groups.
        let group = |lock: &Lock| {
            let mut m: BTreeMap<String, Vec<Map<String, Value>>> = BTreeMap::new();
            for i in items(lock, section) {
                m.entry(key_of(&i, keys)).or_default().push(i);
            }
            m
        };
        let (a, b) = (group(old), group(new));
        let all: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
        for k in all {
            let push = |report: &mut Report, kind, message: String| {
                report.changes.push(Change {
                    section: (*section).to_owned(),
                    item: k.clone(),
                    kind,
                    message,
                });
            };
            match (a.get(k), b.get(k)) {
                (Some(x), Some(y)) if x == y => {}
                (Some(x), Some(y)) if x.len() == 1 && y.len() == 1 => {
                    for m in fields(&x[0], &y[0], keys) {
                        push(&mut report, ChangeKind::Changed, m);
                    }
                }
                (Some(x), Some(y)) => push(
                    &mut report,
                    ChangeKind::Changed,
                    format!(
                        "{} item(s) -> {} item(s), content changed",
                        x.len(),
                        y.len()
                    ),
                ),
                (None, Some(y)) => push(&mut report, ChangeKind::Added, summary(&y[0], keys)),
                (Some(x), None) => push(&mut report, ChangeKind::Removed, summary(&x[0], keys)),
                (None, None) => {}
            }
        }
    }
    report
}

fn summary(item: &Map<String, Value>, keys: &[&str]) -> String {
    let mut parts = Vec::new();
    for (k, v) in item {
        if keys.contains(&k.as_str()) || k == "sha256" {
            continue;
        }
        parts.push(format!("{k}={}", label(v)));
    }
    parts.join(" ")
}

#[allow(clippy::many_single_char_names)]
fn fields(old: &Map<String, Value>, new: &Map<String, Value>, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for f in names {
        if keys.contains(&f.as_str()) {
            continue;
        }
        let (a, b) = (old.get(f), new.get(f));
        if a == b {
            continue;
        }
        if f == "params" {
            out.extend(params(a, b));
            continue;
        }
        if f == "capabilities" {
            // The lock omits an empty list: absent means none.
            let set = |v: Option<&Value>| -> BTreeSet<String> {
                v.and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(label)
                    .collect()
            };
            let (x, y) = (set(a), set(b));
            let gone = x.difference(&y).map(|c| format!("- {c}"));
            let new = y.difference(&x).map(|c| format!("+ {c}"));
            let list: Vec<String> = gone.chain(new).collect();
            out.push(format!("capabilities: {}", list.join(" ")));
            continue;
        }
        if f == "sha256" {
            continue; // reported below only when nothing else explains the change
        }
        let msg = match (a, b) {
            (Some(Value::Array(x)), Some(Value::Array(y))) => {
                let xs: BTreeSet<String> = x.iter().map(label).collect();
                let ys: BTreeSet<String> = y.iter().map(label).collect();
                let mut s = format!("{f}:");
                for gone in xs.difference(&ys) {
                    let _ = write!(s, " -{gone}");
                }
                for new in ys.difference(&xs) {
                    let _ = write!(s, " +{new}");
                }
                s
            }
            (Some(x), Some(y)) => format!("{f}: {x} -> {y}"),
            (None, Some(y)) => format!("{f} added: {y}"),
            (Some(x), None) => format!("{f} removed (was {x})"),
            (None, None) => continue,
        };
        out.push(msg);
    }
    if out.is_empty() && old.get("sha256") != new.get("sha256") {
        out.push("content changed".to_owned());
    }
    out
}

/// Explains parameter changes: `x?` means optional.
#[allow(clippy::many_single_char_names)]
fn params(a: Option<&Value>, b: Option<&Value>) -> Vec<String> {
    let parse = |v: Option<&Value>| -> BTreeMap<String, bool> {
        v.and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|p| match p.strip_suffix('?') {
                Some(n) => (n.to_owned(), false),
                None => (p.to_owned(), true),
            })
            .collect()
    };
    let (x, y) = (parse(a), parse(b));
    let word = |req: bool| if req { "required" } else { "optional" };
    let mut out = Vec::new();
    let names: BTreeSet<&String> = x.keys().chain(y.keys()).collect();
    for n in names {
        match (x.get(n), y.get(n)) {
            (Some(r1), Some(r2)) if r1 != r2 => {
                out.push(format!("`{n}` changed from {} to {}", word(*r1), word(*r2)));
            }
            (None, Some(r)) => out.push(format!("`{n}` added ({})", word(*r))),
            (Some(r), None) => out.push(format!("`{n}` removed (was {})", word(*r))),
            _ => {}
        }
    }
    if out.is_empty() {
        out.push("parameter order changed".to_owned());
    }
    out
}

/// Renders a report for the terminal.
#[must_use]
pub fn render(r: &Report) -> String {
    let mut s = String::new();
    if r.rules_changed {
        s.push_str(
            "Detection rules changed (different ai-lockfile version): regenerate to adopt them.\n",
        );
    }
    let mut last: Option<(&str, &str)> = None;
    for c in &r.changes {
        let marker = match c.kind {
            ChangeKind::Added => "+",
            ChangeKind::Removed => "-",
            ChangeKind::Changed => "~",
        };
        let head = (c.section.as_str(), c.item.as_str());
        if c.kind == ChangeKind::Changed {
            if last != Some(head) {
                let _ = writeln!(s, "~ {} {}", c.section, c.item);
                last = Some(head);
            }
            let _ = writeln!(s, "    {}", c.message);
        } else {
            let _ = writeln!(s, "{marker} {} {}  {}", c.section, c.item, c.message);
            last = None;
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::{Guardrail, Tool};

    #[test]
    fn tool_param_and_guardrail_version_changes() {
        let tool = |p: &[&str]| Tool {
            file: "a.py".into(),
            name: "crear_ticket".into(),
            rule: "r".into(),
            params: p.iter().map(|s| (*s).to_owned()).collect(),
            capabilities: vec![],
            sha256: "x".into(),
        };
        let gr = |v: &str| Guardrail {
            id: "bedrock-guardrails".into(),
            name: "B".into(),
            identifier: Some("gr-1".into()),
            version: Some(v.into()),
            files: vec!["a.py".into()],
        };
        let old = Lock {
            tools: vec![tool(&["titulo", "prioridad?"])],
            guardrails: vec![gr("2")],
            ..Lock::default()
        };
        let new = Lock {
            tools: vec![tool(&["titulo", "prioridad"])],
            guardrails: vec![gr("3")],
            ..Lock::default()
        };
        let r = compare(&old, &new);
        let msgs: Vec<_> = r.changes.iter().map(|c| c.message.as_str()).collect();
        assert_eq!(
            msgs,
            [
                "version: \"2\" -> \"3\"",
                "`prioridad` changed from optional to required"
            ]
        );
        assert_eq!(compare(&old, &old).changes, []);
    }
}
