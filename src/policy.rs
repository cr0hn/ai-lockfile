//! The hand-written `[policy]` table of `ai.lock`: preserved by `generate`, checked by
//! `verify` and `audit`, never part of the drift comparison.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use globset::Glob;
use serde::Deserialize;

use crate::audit::{self, Requirement};
use crate::diff::{Report, Risk};
use crate::error::{Error, Result};
use crate::lock::Lock;

pub(crate) const CAPABILITIES: &[&str] = &[
    "env", "eval", "exec", "fs-read", "fs-write", "network", "sql",
];

/// What `generate --init-policy` writes: a table with every key commented out.
const EXAMPLE: &str = r#"[policy]
# Hand-written rules checked by `verify` and `audit` (exit 2). `generate` keeps this table.
# require = ["pinned-models", "pinned-mcp", "resolved-versions", "guardrails"]
# allowed-providers = ["openai", "anthropic"]
# allowed-models = ["gpt-4o-2024-08-06", "claude-*"]
# denied-models = ["*-latest"]
# denied-capabilities = ["exec", "eval"]
# allowed-mcp = ["github", "internal-*"]
# max-risk = "medium"
# osv = "fail"  # off (default), warn or fail; warn and fail query api.osv.dev"#;

/// The rules; every key is optional.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Policy {
    /// Same as `--require`, merged with the flags.
    #[serde(default)]
    pub require: Vec<Requirement>,
    /// When present, no other provider may appear.
    pub allowed_providers: Option<Vec<String>>,
    /// When present, every model id must match one of these globs.
    pub allowed_models: Option<Vec<String>>,
    /// No model id may match these globs.
    #[serde(default)]
    pub denied_models: Vec<String>,
    /// No tool may have these capabilities.
    #[serde(default)]
    pub denied_capabilities: Vec<String>,
    /// When present, every MCP server name must match one of these globs.
    pub allowed_mcp: Option<Vec<String>>,
    /// Highest risk a change may have for `verify` to not fail with exit code 2.
    pub max_risk: Option<Risk>,
    /// Known vulnerabilities (OSV, needs network): `off`, `warn` or `fail`.
    #[serde(default)]
    pub osv: crate::osv::Mode,
}

/// A place in the project (path relative to the root) or in the lockfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    /// File.
    pub file: String,
    /// 1-based line, when known.
    pub line: Option<usize>,
}

impl std::fmt::Display for Location {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(l) => write!(f, "{}:{l}", self.file),
            None => f.write_str(&self.file),
        }
    }
}

/// One failed rule. `Display` is the line printed after `policy failed:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// Stable id (`denied-model`, `pinned-mcp`...).
    pub rule: &'static str,
    /// Full explanation, with `file:line` where known.
    pub message: String,
    /// `message` without its `file:line` parts, for reports that carry the location apart.
    pub summary: String,
    /// Where in the project it was found.
    pub source: Option<Location>,
    /// Line of the `[policy]` key, for rules written in the lockfile.
    pub policy_line: Option<usize>,
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// The `[policy]` text of a lockfile, with its comments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    text: String,
    /// It was written before the first generated section.
    top: bool,
    /// 1-based line where `text` starts.
    line: usize,
}

impl Block {
    /// The example table of `generate --init-policy`.
    #[must_use]
    pub fn example() -> Self {
        Self {
            text: EXAMPLE.to_owned(),
            top: true,
            line: 1,
        }
    }

    /// Line of a key, or of the table when the key is not found.
    fn line_of(&self, key: &str) -> usize {
        let n = self
            .text
            .lines()
            .position(|l| l.trim_start().starts_with(key))
            .unwrap_or(0);
        self.line + n
    }
}

/// Top-level key of a `[table]` header line.
fn header_key(line: &str) -> Option<String> {
    if !line.trim_start().starts_with('[') {
        return None;
    }
    toml::from_str::<toml::Table>(line)
        .ok()?
        .keys()
        .next()
        .cloned()
}

fn complete(text: &str) -> bool {
    toml::from_str::<toml::Table>(text).is_ok()
}

/// Separates the `[policy]` table: returns the text with those lines blanked (line numbers
/// are kept) and the block. Text that is not valid TOML is returned as is.
pub(crate) fn split(text: &str, origin: &str) -> Result<(String, Option<Block>)> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let none = || Ok((text.to_owned(), None));
    if !text.contains("policy") {
        return none();
    }
    let Ok(doc) = toml::from_str::<toml::Table>(text) else {
        return none();
    };
    if !doc.contains_key("policy") {
        return none();
    }
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let offsets: Vec<usize> = lines
        .iter()
        .scan(0, |at, l| {
            let here = *at;
            *at += l.len();
            Some(here)
        })
        .collect();
    // A line that looks like a header is one only if the TOML before it is complete:
    // otherwise it is inside a multi-line string or array.
    let Some(header) = (0..lines.len()).find(|&i| {
        header_key(lines[i]).as_deref() == Some("policy") && complete(&text[..offsets[i]])
    }) else {
        return Err(Error::invalid(
            origin,
            "write the policy as a [policy] table, so `generate` can keep it",
        ));
    };
    let end = (header + 1..lines.len())
        .find(|&i| {
            header_key(lines[i]).is_some_and(|k| k != "policy")
                && complete(&text[offsets[header]..offsets[i]])
        })
        .unwrap_or(lines.len());
    let mut start = header;
    while start > 0 {
        let above = lines[start - 1].trim();
        if !(above.is_empty() || above.starts_with('#')) {
            break;
        }
        start -= 1;
    }
    while lines[start].trim().is_empty() {
        start += 1;
    }
    let top = toml::from_str::<toml::Table>(&text[..offsets[header]])
        .is_ok_and(|t| !t.values().any(toml::Value::is_array));
    let block = Block {
        text: lines[start..end]
            .concat()
            .replace("\r\n", "\n")
            .trim_end()
            .to_owned(),
        top,
        line: start + 1,
    };
    let blanked = lines
        .iter()
        .enumerate()
        .map(|(i, l)| if (start..end).contains(&i) { "\n" } else { l })
        .collect();
    Ok((blanked, Some(block)))
}

/// Whether a line of a text that may not be TOML looks like it declares a policy:
/// `[policy]`, `[ "policy" ]`, `[[policy]]`, `[policy.x]`, `policy = ...`.
fn looks_like_policy(text: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim_start_matches(|c: char| c.is_whitespace() || "[\"'\u{feff}".contains(c));
        l.get(..6).is_some_and(|w| w.eq_ignore_ascii_case("policy"))
            && l[6..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric() && c != '_' && c != '-')
    })
}

/// The `[policy]` table of the lockfile at `path` as written, not validated: what `diff`
/// compares.
pub fn table(path: &Path) -> Result<Option<toml::Table>> {
    let bytes = std::fs::read(path).map_err(|e| Error::io(path, e))?;
    let text = String::from_utf8_lossy(&bytes);
    let doc: toml::Table =
        toml::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| Error::Parse {
            origin: path.display().to_string(),
            message: e.to_string(),
        })?;
    Ok(doc.get("policy").and_then(toml::Value::as_table).cloned())
}

/// The policy of the lockfile at `path`, validated. `None` when there is no file or no policy.
/// A file that seems to have a policy but cannot be read as TOML is an error, so that
/// `generate` never drops a policy.
pub fn load(path: &Path) -> Result<Option<(Policy, Block)>> {
    #[derive(Deserialize)]
    struct Doc {
        policy: Option<Policy>,
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::io(path, e)),
    };
    let text = String::from_utf8_lossy(&bytes);
    let text = text.trim_start_matches('\u{feff}');
    let origin = path.display().to_string();
    let seems = looks_like_policy(text);
    if !seems && !complete(text) {
        return Ok(None);
    }
    let doc: Doc = toml::from_str(text).map_err(|e| {
        Error::invalid(
            &origin,
            format!(
                "cannot read this lock and it has a [policy], so it is not overwritten: \
                 fix it by hand\n{e}"
            ),
        )
    })?;
    let (Some(policy), (_, Some(block))) = (doc.policy, split(text, &origin)?) else {
        return Ok(None);
    };
    policy.validate(&origin)?;
    Ok(Some((policy, block)))
}

/// Puts the block back into the canonical bytes of a lock, at the top or at the end.
#[must_use]
pub fn compose(canonical: Vec<u8>, block: Option<&Block>) -> Vec<u8> {
    let Some(block) = block else {
        return canonical;
    };
    let mut s = String::from_utf8(canonical).expect("canonical bytes are UTF-8");
    let section = if block.top { s.find("\n[[") } else { None };
    let at = section.unwrap_or(s.len());
    s.insert_str(at, &format!("\n{}\n", block.text));
    s.into_bytes()
}

fn matches(patterns: &[String], value: &str) -> bool {
    patterns.iter().any(|p| {
        Glob::new(p).is_ok_and(|g| g.compile_matcher().is_match(value)) // validated on load
    })
}

/// The first line of `file` containing one of `needles`; only the file when there is none.
pub(crate) fn locate(root: &Path, file: &str, needles: &[String]) -> Location {
    let text = std::fs::read_to_string(root.join(file)).unwrap_or_default();
    Location {
        file: file.to_owned(),
        line: needles
            .iter()
            .filter(|n| !n.is_empty())
            .find_map(|n| text.lines().position(|l| l.contains(n.as_str())))
            .map(|i| i + 1),
    }
}

impl Policy {
    fn validate(&self, origin: &str) -> Result<()> {
        let globs = self
            .allowed_models
            .iter()
            .chain(&self.allowed_mcp)
            .flatten()
            .chain(&self.denied_models);
        for g in globs {
            Glob::new(g).map_err(|e| Error::invalid(origin, format!("[policy] {e}")))?;
        }
        if let Some(c) = self
            .denied_capabilities
            .iter()
            .find(|c| !CAPABILITIES.contains(&c.as_str()))
        {
            return Err(Error::invalid(
                origin,
                format!(
                    "[policy] unknown capability `{c}` in denied-capabilities (expected one of {})",
                    CAPABILITIES.join(", ")
                ),
            ));
        }
        Ok(())
    }
}

/// Every violation: `lock` is the CURRENT project, `required` the `--require` flags,
/// `changes` the diff (for `max-risk`; `None` in `audit`).
#[must_use]
pub fn evaluate(
    policy: Option<(&Policy, &Block)>,
    required: &[Requirement],
    lock: &Lock,
    changes: Option<&Report>,
    root: &Path,
    origin: &str,
) -> Vec<Violation> {
    let mut all: BTreeSet<Requirement> = required.iter().copied().collect();
    if let Some((p, _)) = policy {
        all.extend(&p.require);
    }
    let mut out: Vec<Violation> = audit::gaps(lock, &all.into_iter().collect::<Vec<_>>())
        .into_iter()
        .map(|g| {
            let source = g.at.map(|(file, needles)| locate(root, &file, &needles));
            Violation {
                rule: g.rule,
                message: source
                    .as_ref()
                    .map_or_else(|| g.message.clone(), |at| format!("{} [{at}]", g.message)),
                summary: g.message,
                source,
                policy_line: None,
            }
        })
        .collect();
    let Some((p, block)) = policy else {
        return out;
    };
    let mut fail = |rule, key: &str, what: String, source: Option<Location>| {
        let line = block.line_of(key);
        let at = source
            .as_ref()
            .map_or_else(String::new, |at| format!(" [{at}]"));
        out.push(Violation {
            rule,
            message: format!("{origin}:{line}: {key}: {what}{at}"),
            // All `max-risk` changes are reported as one result, under one `max-risk:`.
            summary: if rule == "max-risk" {
                what
            } else {
                format!("{key}: {what}")
            },
            source,
            policy_line: Some(line),
        });
    };
    if let Some(allowed) = &p.allowed_providers {
        for (provider, at) in providers(lock, root) {
            if !allowed.contains(&provider) {
                fail(
                    "allowed-provider",
                    "allowed-providers",
                    format!("provider {provider} is not allowed"),
                    Some(at),
                );
            }
        }
    }
    for m in &lock.models {
        let needle = m.id.strip_prefix("env:").unwrap_or(&m.id).to_owned();
        let at = m
            .files
            .first()
            .map(|f| locate(root, f, std::slice::from_ref(&needle)));
        if p.allowed_models
            .as_ref()
            .is_some_and(|a| !matches(a, &m.id))
        {
            fail(
                "allowed-model",
                "allowed-models",
                format!("model {} is not allowed", m.id),
                at.clone(),
            );
        }
        if matches(&p.denied_models, &m.id) {
            fail(
                "denied-model",
                "denied-models",
                format!("model {} is denied", m.id),
                at,
            );
        }
    }
    for t in &lock.tools {
        for c in &t.capabilities {
            if p.denied_capabilities.contains(c) {
                let at = match t.capability_lines.get(c) {
                    Some(&line) => Location {
                        file: t.file.clone(),
                        line: Some(line),
                    },
                    None => locate(root, &t.file, &[format!("def {}", t.name), t.name.clone()]),
                };
                fail(
                    "denied-capability",
                    "denied-capabilities",
                    format!("tool {} has `{c}`", t.name),
                    Some(at),
                );
            }
        }
    }
    if let Some(allowed) = &p.allowed_mcp {
        for m in lock.mcp.iter().filter(|m| !matches(allowed, &m.name)) {
            let at = locate(root, &m.file, std::slice::from_ref(&m.name));
            fail(
                "allowed-mcp",
                "allowed-mcp",
                format!("MCP server {} is not allowed", m.name),
                Some(at),
            );
        }
    }
    if let (Some(max), Some(r)) = (p.max_risk, changes) {
        let above: BTreeSet<(Risk, &str, &str)> = r
            .changes
            .iter()
            .filter(|c| c.risk > max)
            .map(|c| (c.risk, c.section.as_str(), c.item.as_str()))
            .collect();
        for (risk, section, item) in above {
            fail(
                "max-risk",
                "max-risk",
                format!("{risk} risk change above {max}: {section} {item}"),
                None,
            );
        }
    }
    out
}

/// Every provider the project shows, with where it was first seen.
fn providers(lock: &Lock, root: &Path) -> BTreeMap<String, Location> {
    let mut seen = BTreeMap::new();
    let mut add = |provider: Option<&str>, file: Option<&String>, needle: &str| {
        if let (Some(p), Some(f)) = (provider.filter(|p| *p != "unknown"), file) {
            seen.entry(p.to_owned())
                .or_insert_with(|| locate(root, f, &[needle.to_owned()]));
        }
    };
    for m in &lock.models {
        add(Some(&m.provider), m.files.first(), &m.id);
    }
    for s in &lock.settings {
        add(s.provider.as_deref(), s.files.first(), &s.value);
    }
    for e in &lock.env {
        add(Some(&e.provider), e.files.first(), &e.name);
    }
    for c in &lock.components {
        let file = c.used_in.first().or(c.manifests.first());
        add(c.provider.as_deref(), file, "");
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff;
    use crate::lock::{Mcp, Model, ModelStatus, Tool};

    fn project() -> Lock {
        let model = |provider: &str, id: &str| Model {
            provider: provider.into(),
            id: id.into(),
            status: ModelStatus::Alias,
            version: None,
            via: None,
            files: vec!["a.py".into()],
        };
        Lock {
            models: vec![model("openai", "gpt-4o"), model("anthropic", "claude-x")],
            tools: vec![Tool {
                file: "a.py".into(),
                name: "run".into(),
                rule: "r".into(),
                params: vec![],
                capabilities: vec!["exec".into()],
                capability_lines: std::collections::BTreeMap::new(),
                sha256: "x".into(),
            }],
            mcp: vec![Mcp {
                file: ".mcp.json".into(),
                name: "github".into(),
                transport: None,
                command: None,
                url: None,
                package: None,
                version: None,
                env: vec![],
            }],
            ..Lock::default()
        }
    }

    fn check(toml: &str) -> Vec<String> {
        let text = format!("[policy]\n{toml}\n");
        let (_, block) = split(&text, "ai.lock").unwrap();
        let p: Policy = toml::from_str(toml).unwrap();
        let changes = diff::compare(&Lock::default(), &project());
        evaluate(
            Some((&p, &block.unwrap())),
            &[],
            &project(),
            Some(&changes),
            Path::new("/nonexistent"),
            "ai.lock",
        )
        .iter()
        .map(ToString::to_string)
        .collect()
    }

    #[test]
    fn every_key_passes_and_fails() {
        for (ok, bad, message) in [
            (
                "require = []",
                "require = [\"pinned-models\"]",
                "model not pinned: openai gpt-4o",
            ),
            (
                "allowed-providers = [\"openai\", \"anthropic\"]",
                "allowed-providers = [\"openai\"]",
                "ai.lock:2: allowed-providers: provider anthropic is not allowed [a.py]",
            ),
            (
                "allowed-models = [\"gpt-*\", \"claude-x\"]",
                "allowed-models = [\"gpt-*\"]",
                "model claude-x is not allowed",
            ),
            (
                "denied-models = [\"o3*\"]",
                "denied-models = [\"gpt-*\"]",
                "model gpt-4o is denied",
            ),
            (
                "denied-capabilities = [\"eval\"]",
                "denied-capabilities = [\"exec\"]",
                "tool run has `exec`",
            ),
            (
                "allowed-mcp = [\"git*\"]",
                "allowed-mcp = []",
                "MCP server github is not allowed",
            ),
            (
                "max-risk = \"high\"",
                "max-risk = \"medium\"",
                "max-risk: high risk change above medium: tool a.py run",
            ),
        ] {
            assert_eq!(check(ok), Vec::<String>::new(), "{ok}");
            let found = check(bad);
            assert!(
                found.iter().any(|v| v.contains(message)),
                "{bad}: {found:?}"
            );
        }
    }

    #[test]
    fn split_keeps_comments_and_ignores_headers_inside_strings() {
        let text = "version = 1\n\n# why\n[policy] # mine\ndenied-models = [\n  '''\n[[model]]''',\n]\n# tail\n\n[[env]]\nname = \"A\"\n";
        let (rest, block) = split(text, "t").unwrap();
        let block = block.unwrap();
        assert!(block.top);
        assert_eq!(block.line, 3);
        assert!(block.text.starts_with("# why\n[policy] # mine"));
        assert!(block.text.ends_with("]\n# tail"));
        assert_eq!(rest.lines().count(), text.lines().count());
        assert!(!rest.contains("policy"));
    }

    #[test]
    fn policy_headers_are_recognised_in_any_spelling() {
        for yes in [
            "[policy]",
            "  [ policy ] # x",
            "[\"policy\"]",
            "['policy']",
            "\u{feff}[policy]",
            "[[policy]]",
            "[policy.x]",
            "policy.max-risk = 1",
        ] {
            assert!(looks_like_policy(yes), "{yes}");
        }
        for no in [
            "[policies]",
            "name = \"policy\"",
            "# [policy]",
            "[[prompt]]",
        ] {
            assert!(!looks_like_policy(no), "{no}");
        }
    }

    #[test]
    fn a_policy_that_is_not_a_table_header_is_refused() {
        assert!(split("policy.max-risk = \"low\"\n", "t").is_err());
    }

    #[test]
    fn bad_keys_capabilities_and_globs_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ai.lock");
        for (body, message) in [
            ("alowed-mcp = []", "unknown field `alowed-mcp`"),
            (
                "denied-capabilities = [\"shell\"]",
                "unknown capability `shell`",
            ),
            ("allowed-models = [\"a[\"]", "[policy]"),
            ("max-risk = \"severe\"", "severe"),
            ("require = [", "unclosed array"),
        ] {
            std::fs::write(&path, format!("[policy]\n{body}\n")).unwrap();
            let error = load(&path).unwrap_err().to_string();
            assert!(error.contains(message), "{body}: {error}");
        }
    }
}
