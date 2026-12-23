//! Semantic diff between two locks: what was added, removed or changed, item by item.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::audit::is_pinned_version;
use crate::lock::{Lock, ModelStatus};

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

/// How much attention a change deserves. Informative: exit codes do not depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    /// Versions, settings, names.
    Low,
    /// Behaviour changes worth a look.
    Medium,
    /// Widens what the project can do or weakens a protection.
    High,
}

impl std::fmt::Display for Risk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// The classification (documented in `docs/format.md`). An item takes the highest risk of
/// the events [`events`] finds in it.
const RISKS: &[(&str, Risk)] = &[
    ("guardrail-removed", Risk::High),
    ("guardrail-downgraded", Risk::High),
    ("mcp-new-remote", Risk::High),
    ("mcp-new-unpinned", Risk::High),
    ("tool-gains-dangerous", Risk::High),
    ("model-unpinned", Risk::High),
    ("new-provider", Risk::High),
    ("model-added-or-changed", Risk::Medium),
    ("tool-added-removed-or-changed", Risk::Medium),
    ("mcp-added-removed-or-changed", Risk::Medium),
    ("instructions-changed", Risk::Medium),
    ("guardrail-changed", Risk::Medium),
    ("guardrail-added", Risk::Low),
    ("model-removed", Risk::Low),
    ("component", Risk::Low),
    ("setting", Risk::Low),
    ("env", Risk::Low),
    ("other-file", Risk::Low),
];

/// Capabilities that make a tool high risk when it gains them.
const DANGEROUS: &[&str] = &["eval", "exec", "fs-write"];

/// Package launchers: a server started by one without a version is unpinned.
const LAUNCHERS: &[&str] = &["bunx", "docker", "npx", "pipx", "pnpm", "uvx", "yarn"];

/// File kinds whose content is read by a model.
const INSTRUCTIONS: &[&str] = &[
    "agent-instructions",
    "command",
    "prompt",
    "skill",
    "subagent",
];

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
    /// Risk of the whole item.
    pub risk: Risk,
    /// `<section>-<added|removed|changed>`, or `tool-capability-<name>` when a tool gains one.
    #[serde(skip)]
    pub rule: String,
    /// File of the item in the new lock; `None` when it was removed.
    #[serde(skip)]
    pub file: Option<String>,
    /// Texts that find the item's line in `file`.
    #[serde(skip)]
    pub needles: Vec<String>,
    /// Exact line in `file`, when the scan knows it (a gained capability).
    #[serde(skip)]
    pub line: Option<usize>,
}

/// Where an item lives: its file and what to look for in it.
fn whereabouts(section: &str, item: &Map<String, Value>) -> (Option<String>, Vec<String>) {
    let first = |f: &str| item.get(f)?.as_array()?.first().map(label);
    let file = match section {
        "tool" | "mcp" | "prompt" => item.get("file").map(label),
        "file" => item.get("path").map(label),
        "component" => first("used-in").or_else(|| first("manifests")),
        _ => first("files"),
    };
    let name = text(item, "name");
    let needles = match section {
        "tool" => vec![format!("def {name}"), name.to_owned()],
        "model" => vec![text(item, "id").trim_start_matches("env:").to_owned()],
        "guardrail" => vec![text(item, "identifier").to_owned()],
        "mcp" | "setting" | "env" => vec![name.to_owned()],
        _ => vec![],
    };
    (file, needles)
}

/// The rule id of one message of an item; `gained` are the capabilities it did not have.
fn rule_id(section: &str, kind: ChangeKind, message: &str, gained: &BTreeSet<String>) -> String {
    let about_capabilities = kind == ChangeKind::Added || message.starts_with("capabilities:");
    if section == "tool"
        && about_capabilities
        && let Some(c) = DANGEROUS
            .iter()
            .copied()
            .find(|c| gained.contains(*c))
            .or_else(|| gained.first().map(String::as_str))
    {
        return format!("tool-capability-{c}");
    }
    let kind = match kind {
        ChangeKind::Added => "added",
        ChangeKind::Removed => "removed",
        ChangeKind::Changed => "changed",
    };
    format!("{section}-{kind}")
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
pub(crate) const SECTIONS: &[(&str, &[&str])] = &[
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

/// The key `SECTIONS` gives a tool.
fn key_of_tool(t: &crate::lock::Tool) -> String {
    format!("{} {}", t.file, t.name)
}

/// Compares `old` (committed) with `new` (current or proposed).
#[must_use]
pub fn compare(old: &Lock, new: &Lock) -> Report {
    let mut report = Report {
        rules_changed: old.rules != new.rules,
        changes: vec![],
    };
    let context = Context::new(old, new);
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
            let slice = |v: Option<&Vec<Map<String, Value>>>| v.cloned().unwrap_or_default();
            let risk = events(section, &slice(a.get(k)), &slice(b.get(k)), &context)
                .iter()
                .filter_map(|e| RISKS.iter().find(|(n, _)| n == e).map(|(_, r)| *r))
                .max()
                .unwrap_or(Risk::Medium);
            let (file, needles) = b
                .get(k)
                .and_then(|v| v.first())
                .map_or_else(Default::default, |i| whereabouts(section, i));
            let had = set(&slice(a.get(k)), "capabilities");
            let gained: BTreeSet<String> = set(&slice(b.get(k)), "capabilities")
                .difference(&had)
                .cloned()
                .collect();
            let push = |report: &mut Report, kind, message: String| {
                let rule = rule_id(section, kind, &message, &gained);
                let line: Option<usize> = rule.strip_prefix("tool-capability-").and_then(|c| {
                    new.tools
                        .iter()
                        .find(|t| key_of_tool(t) == *k)
                        .and_then(|t| t.capability_lines.get(c))
                        .copied()
                });
                report.changes.push(Change {
                    rule,
                    line,
                    file: file.clone(),
                    needles: needles.clone(),
                    section: (*section).to_owned(),
                    item: k.clone(),
                    kind,
                    message,
                    risk,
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

fn text<'a>(item: &'a Map<String, Value>, field: &str) -> &'a str {
    item.get(field).and_then(Value::as_str).unwrap_or_default()
}

fn set(items: &[Map<String, Value>], field: &str) -> BTreeSet<String> {
    items
        .iter()
        .filter_map(|i| i.get(field)?.as_array())
        .flatten()
        .map(label)
        .collect()
}

/// What the classification needs to know about the two locks as a whole.
struct Context {
    /// Providers the old lock already had.
    providers: BTreeSet<String>,
    /// Files where a pinned model is no longer used.
    unpinned_files: BTreeSet<String>,
}

impl Context {
    fn new(old: &Lock, new: &Lock) -> Self {
        let providers = SECTIONS
            .iter()
            .flat_map(|(section, _)| items(old, section))
            .filter_map(|i| i.get("provider").map(label))
            .collect();
        let mut unpinned_files = BTreeSet::new();
        for m in &old.models {
            if m.status != ModelStatus::Pinned {
                continue;
            }
            let kept: BTreeSet<&String> = new
                .models
                .iter()
                .filter(|n| (&n.provider, &n.id, &n.via) == (&m.provider, &m.id, &m.via))
                .flat_map(|n| &n.files)
                .collect();
            unpinned_files.extend(m.files.iter().filter(|f| !kept.contains(f)).cloned());
        }
        Self {
            providers,
            unpinned_files,
        }
    }
}

fn mcp_remote(m: &Map<String, Value>) -> bool {
    m.contains_key("url") || matches!(text(m, "transport"), "http" | "sse" | "streamable-http")
}

fn mcp_unpinned(m: &Map<String, Value>) -> bool {
    let program = text(m, "command").split_whitespace().next().unwrap_or("");
    let program = program.rsplit(['/', '\\']).next().unwrap_or("");
    let launched = m.contains_key("package") || LAUNCHERS.contains(&program);
    !mcp_remote(m) && launched && !is_pinned_version(text(m, "version"))
}

/// Orders guardrail versions: absent or `DRAFT` below any number; other names do not compare.
fn lowest_version(items: &[Map<String, Value>]) -> Option<u64> {
    items
        .iter()
        .filter_map(|i| match text(i, "version") {
            "" | "DRAFT" => Some(0),
            v => v.parse::<u64>().ok().map(|n| n + 1),
        })
        .min()
}

/// The events of one item; `old` is empty when it was added, `new` when it was removed.
fn events(
    section: &str,
    old: &[Map<String, Value>],
    new: &[Map<String, Value>],
    context: &Context,
) -> Vec<&'static str> {
    if old == new {
        return vec![];
    }
    let (added, removed) = (old.is_empty(), new.is_empty());
    let mut out = Vec::new();
    if new.iter().any(|i| {
        let p = text(i, "provider");
        !p.is_empty() && p != "unknown" && !context.providers.contains(p)
    }) {
        out.push("new-provider");
    }
    let event = match section {
        "guardrail" if removed => "guardrail-removed",
        "guardrail" if added => "guardrail-added",
        "guardrail" if !set(old, "files").is_subset(&set(new, "files")) => "guardrail-removed",
        "guardrail"
            if lowest_version(new)
                .zip(lowest_version(old))
                .is_some_and(|(n, o)| n < o) =>
        {
            "guardrail-downgraded"
        }
        "guardrail" => "guardrail-changed",
        "component" if removed && old.iter().any(|i| text(i, "kind") == "guardrail") => {
            "guardrail-removed"
        }
        "component" => "component",
        "model" if removed => "model-removed",
        "model" => {
            let loose = new.iter().any(|m| text(m, "status") != "pinned");
            let was_pinned = old.iter().any(|m| text(m, "status") == "pinned");
            let took_over = added && !set(new, "files").is_disjoint(&context.unpinned_files);
            if loose && (was_pinned || took_over) {
                "model-unpinned"
            } else {
                "model-added-or-changed"
            }
        }
        "tool" => {
            let had = set(old, "capabilities");
            if set(new, "capabilities")
                .difference(&had)
                .any(|c| DANGEROUS.contains(&c.as_str()))
            {
                out.push("tool-gains-dangerous");
            }
            "tool-added-removed-or-changed"
        }
        "mcp" => {
            for n in new {
                // A server already remote or unpinned is not "new" unless what runs changed.
                let moved = |bad: fn(&Map<String, Value>) -> bool| {
                    bad(n)
                        && !old.iter().any(|o| {
                            bad(o)
                                && ["url", "command", "package"]
                                    .iter()
                                    .all(|f| o.get(*f) == n.get(*f))
                        })
                };
                if moved(mcp_remote) {
                    out.push("mcp-new-remote");
                }
                if moved(mcp_unpinned) {
                    out.push("mcp-new-unpinned");
                }
            }
            "mcp-added-removed-or-changed"
        }
        "prompt" => "instructions-changed",
        "file" => match text(new.first().unwrap_or_else(|| &old[0]), "kind") {
            "guardrail-config" if removed => "guardrail-removed",
            "guardrail-config" if added => "guardrail-added",
            "guardrail-config" => "guardrail-changed",
            k if INSTRUCTIONS.contains(&k) => "instructions-changed",
            _ => "other-file",
        },
        "env" => "env",
        _ => "setting",
    };
    out.push(event);
    out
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

/// Project text made safe for one line of a CI log: control characters are shown as escapes
/// (`\n`, `\u{1b}`) and `##[`, a GitHub workflow command anywhere in a line, is broken.
#[must_use]
pub fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out.replace("##[", "##\\[")
}

/// [`clean`] for text of several lines: no line can start a `::` workflow command.
#[must_use]
pub fn clean_lines(s: &str) -> String {
    s.split('\n')
        .map(|l| {
            let l = clean(l);
            if l.trim_start().starts_with("::") {
                format!("\\{l}")
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Adds the changes of the hand-written `[policy]` table, all high risk: removing or
/// weakening it removes checks.
pub fn compare_policy(report: &mut Report, old: Option<&toml::Table>, new: Option<&toml::Table>) {
    let mut push = |item: &str, kind: ChangeKind, message: String| {
        let kind_name = serde_json::to_value(kind).expect("kind serializes");
        report.changes.push(Change {
            section: "policy".to_owned(),
            item: item.to_owned(),
            kind,
            message,
            risk: Risk::High,
            rule: format!("policy-{}", kind_name.as_str().unwrap_or_default()),
            file: None,
            needles: vec![],
            line: None,
        });
    };
    let show = |v: &toml::Value| serde_json::to_string(v).expect("TOML serializes");
    match (old, new) {
        (Some(_), None) => push("table", ChangeKind::Removed, "[policy] removed".to_owned()),
        (None, Some(_)) => push("table", ChangeKind::Added, "[policy] added".to_owned()),
        (Some(a), Some(b)) => {
            let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
            for k in keys {
                match (a.get(k), b.get(k)) {
                    (Some(x), Some(y)) if x != y => push(
                        k,
                        ChangeKind::Changed,
                        format!("{} -> {}", show(x), show(y)),
                    ),
                    (Some(x), None) => push(k, ChangeKind::Removed, format!("was {}", show(x))),
                    (None, Some(y)) => push(k, ChangeKind::Added, show(y)),
                    _ => {}
                }
            }
        }
        (None, None) => {}
    }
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
    let items: BTreeMap<(&str, &str), Risk> = r
        .changes
        .iter()
        .map(|c| ((c.section.as_str(), c.item.as_str()), c.risk))
        .collect();
    if !items.is_empty() {
        let n = |risk| items.values().filter(|r| **r == risk).count();
        let _ = writeln!(
            s,
            "{} change{}: {} high, {} medium, {} low",
            items.len(),
            if items.len() == 1 { "" } else { "s" },
            n(Risk::High),
            n(Risk::Medium),
            n(Risk::Low)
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
        let (item, message) = (clean(&c.item), clean(&c.message));
        if c.kind == ChangeKind::Changed {
            if last != Some(head) {
                let _ = writeln!(s, "[{}] ~ {} {item}", c.risk, c.section);
                last = Some(head);
            }
            let _ = writeln!(s, "    {message}");
        } else {
            let _ = writeln!(s, "[{}] {marker} {} {item}  {message}", c.risk, c.section);
            last = None;
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::{AiFile, Guardrail, Mcp, Model, Setting, Tool};

    fn model(id: &str, status: ModelStatus, file: &str) -> Model {
        Model {
            provider: "openai".into(),
            id: id.into(),
            status,
            version: None,
            via: None,
            files: vec![file.into()],
        }
    }

    fn mcp(command: Option<&str>, version: Option<&str>, url: Option<&str>) -> Mcp {
        Mcp {
            file: ".mcp.json".into(),
            name: "s".into(),
            transport: None,
            command: command.map(Into::into),
            url: url.map(Into::into),
            package: command.map(|_| "pkg".into()),
            version: version.map(Into::into),
            env: vec![],
        }
    }

    /// Highest risk between two locks built from JSON-like pieces.
    fn worst(old: &Lock, new: &Lock) -> Option<Risk> {
        compare(old, new).changes.iter().map(|c| c.risk).max()
    }

    #[test]
    fn classification_table() {
        use ModelStatus::{Alias, Dynamic, Pinned};
        let tool = |caps: &[&str], params: &[&str]| Lock {
            tools: vec![Tool {
                file: "a.py".into(),
                name: "t".into(),
                rule: "r".into(),
                params: params.iter().map(|s| (*s).to_owned()).collect(),
                capabilities: caps.iter().map(|s| (*s).to_owned()).collect(),
                capability_lines: std::collections::BTreeMap::new(),
                sha256: "x".into(),
            }],
            ..Lock::default()
        };
        let guard = |version: &str| Lock {
            guardrails: vec![Guardrail {
                id: "g".into(),
                name: "G".into(),
                identifier: None,
                version: Some(version.into()),
                files: vec!["a.py".into()],
            }],
            ..Lock::default()
        };
        let models = |m: Vec<Model>| Lock {
            models: m,
            ..Lock::default()
        };
        let servers = |m: Mcp| Lock {
            mcp: vec![m],
            ..Lock::default()
        };
        let file = |kind: &str, sha256: &str| Lock {
            files: vec![AiFile {
                path: "f".into(),
                kind: kind.into(),
                sha256: sha256.into(),
            }],
            ..Lock::default()
        };
        let setting = |value: &str| Lock {
            settings: vec![Setting {
                kind: "parameter".into(),
                name: "temperature".into(),
                value: value.into(),
                provider: None,
                files: vec!["a.py".into()],
            }],
            ..Lock::default()
        };
        let none = Lock::default;
        let base = || model("gpt-4o-2024-08-06", Pinned, "a.py");
        let other = || model("o1-2024-12-17", Pinned, "b.py");
        let remote = || servers(mcp(None, None, Some("https://h/sse")));
        let cases = [
            ("guardrail removed", guard("2"), none(), Risk::High),
            ("guardrail downgraded", guard("2"), guard("1"), Risk::High),
            ("guardrail to draft", guard("2"), guard("DRAFT"), Risk::High),
            ("guardrail upgraded", guard("2"), guard("3"), Risk::Medium),
            ("guardrail added", none(), guard("1"), Risk::Low),
            ("remote mcp", none(), remote(), Risk::High),
            (
                "unpinned mcp",
                none(),
                servers(mcp(Some("npx pkg"), None, None)),
                Risk::High,
            ),
            (
                "pinned mcp",
                none(),
                servers(mcp(Some("npx pkg@1.0.0"), Some("1.0.0"), None)),
                Risk::Medium,
            ),
            (
                "mcp version",
                servers(mcp(Some("npx pkg@1.0.0"), Some("1.0.0"), None)),
                servers(mcp(Some("npx pkg@1.1.0"), Some("1.1.0"), None)),
                Risk::Medium,
            ),
            (
                "mcp unpinned later",
                servers(mcp(Some("npx pkg@1.0.0"), Some("1.0.0"), None)),
                servers(mcp(Some("npx pkg"), None, None)),
                Risk::High,
            ),
            ("mcp removed", remote(), none(), Risk::Medium),
            ("new tool", none(), tool(&[], &[]), Risk::Medium),
            ("new exec tool", none(), tool(&["exec"], &[]), Risk::High),
            (
                "gains eval",
                tool(&[], &[]),
                tool(&["eval"], &[]),
                Risk::High,
            ),
            (
                "gains fs-write",
                tool(&[], &[]),
                tool(&["fs-write"], &[]),
                Risk::High,
            ),
            (
                "gains network sql env",
                tool(&[], &[]),
                tool(&["env", "network", "sql"], &[]),
                Risk::Medium,
            ),
            ("param", tool(&[], &["a"]), tool(&[], &["b"]), Risk::Medium),
            ("tool removed", tool(&["exec"], &[]), none(), Risk::Medium),
            ("new provider", none(), models(vec![base()]), Risk::High),
            (
                "new model",
                models(vec![other()]),
                models(vec![other(), base()]),
                Risk::Medium,
            ),
            (
                "pinned to alias",
                models(vec![base()]),
                models(vec![model("gpt-4o", Alias, "a.py")]),
                Risk::High,
            ),
            (
                "pinned to dynamic",
                models(vec![base()]),
                models(vec![model("env:M", Dynamic, "a.py")]),
                Risk::High,
            ),
            (
                "alias elsewhere",
                models(vec![base()]),
                models(vec![base(), model("gpt-4o", Alias, "b.py")]),
                Risk::Medium,
            ),
            (
                "model removed",
                models(vec![base(), other()]),
                models(vec![base()]),
                Risk::Low,
            ),
            (
                "instructions",
                file("agent-instructions", "1"),
                file("agent-instructions", "2"),
                Risk::Medium,
            ),
            (
                "other file",
                file("agent-config", "1"),
                file("agent-config", "2"),
                Risk::Low,
            ),
            ("setting", setting("0.1"), setting("0.9"), Risk::Low),
        ];
        for (name, old, new, want) in cases {
            assert_eq!(worst(&old, &new), Some(want), "{name}");
        }
    }

    #[test]
    fn tool_param_and_guardrail_version_changes() {
        let tool = |p: &[&str]| Tool {
            file: "a.py".into(),
            name: "crear_ticket".into(),
            rule: "r".into(),
            params: p.iter().map(|s| (*s).to_owned()).collect(),
            capabilities: vec![],
            capability_lines: std::collections::BTreeMap::new(),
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
