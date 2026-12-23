//! `--format markdown` (pull request comments, job summaries) and `--format sarif`
//! (GitHub Code Scanning) for `verify` and `diff`.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use serde_json::{Value, json};

use crate::diff::{Change, ChangeKind, Report, Risk, clean};
use crate::osv::{self, Outcome};
use crate::policy::{Location, Violation, locate};

const SCHEMA: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

/// Everything a report shows.
pub struct Input<'a> {
    /// Differences.
    pub diff: &'a Report,
    /// Failed policy rules (`verify`).
    pub violations: &'a [Violation],
    /// Vulnerability check, when it ran.
    pub osv: Option<&'a Outcome>,
    /// Path of the lockfile.
    pub lock: &'a Path,
    /// Scanned project; `None` when two lockfiles are compared.
    pub root: Option<&'a Path>,
}

impl Input<'_> {
    /// Where a change is: in the project, or in the lockfile when the item is gone.
    fn of_change(&self, c: &Change) -> Location {
        match &c.file {
            Some(f) if self.root.is_some() && c.line.is_some() => self.in_root(Location {
                file: f.clone(),
                line: c.line,
            }),
            Some(f) => match self.root {
                Some(root) => self.in_root(locate(root, f, &c.needles)),
                None => Location {
                    file: f.clone(),
                    line: None,
                },
            },
            None => self.in_lock(None),
        }
    }

    fn in_lock(&self, line: Option<usize>) -> Location {
        Location {
            file: relative(self.lock, self.root),
            line,
        }
    }

    /// Turns a root-relative path into one relative to the working directory.
    fn in_root(&self, at: Location) -> Location {
        match self.root {
            Some(root) => Location {
                file: relative(&root.join(&at.file), Some(root)),
                line: at.line,
            },
            None => at,
        }
    }

    fn of_violation(&self, v: &Violation) -> Location {
        v.source
            .clone()
            .map_or_else(|| self.in_lock(v.policy_line), |at| self.in_root(at))
    }
}

/// `/`-separated, without `./`, relative to the working directory when under it, else to the
/// project root (code scanning maps paths from the repository root, never absolute ones).
fn relative(path: &Path, root: Option<&Path>) -> String {
    let cwd = std::env::current_dir().unwrap_or_default();
    path.strip_prefix(&cwd)
        .ok()
        .or_else(|| root.and_then(|r| path.strip_prefix(r).ok()))
        .unwrap_or(path)
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect::<std::path::PathBuf>()
        .display()
        .to_string()
        .replace('\\', "/")
}

/// A code span: project text can then neither break a table, add HTML nor mention anyone.
fn code(s: &str) -> String {
    // `\|` in the value would turn the escaped pipe back into a cell separator.
    let s = clean(s)
        .replace('`', "'")
        .replace("\\|", "/|")
        .replace('|', "\\|");
    format!("`{s}`")
}

fn head(c: &Change) -> String {
    let marker = match c.kind {
        ChangeKind::Added => "+",
        ChangeKind::Removed => "-",
        ChangeKind::Changed => "~",
    };
    format!("{marker} {} {}", c.section, c.item)
}

/// A compact summary for a pull request comment or `$GITHUB_STEP_SUMMARY`.
#[must_use]
pub fn markdown(input: &Input) -> String {
    let mut s = String::from("## ai-lockfile\n\n");
    let changes = &input.diff.changes;
    if input.diff.rules_changed {
        s.push_str("Detection rules changed (different ai-lockfile version): regenerate to adopt them.\n\n");
    }
    // Counted per item, like the text output.
    let items: BTreeSet<(Risk, &str, &str)> = changes
        .iter()
        .map(|c| (c.risk, c.section.as_str(), c.item.as_str()))
        .collect();
    if items.is_empty() {
        s.push_str("No changes.\n");
    } else {
        let n = |risk| items.iter().filter(|i| i.0 == risk).count();
        let _ = writeln!(
            s,
            "**{} change{}**: {} high, {} medium, {} low\n",
            items.len(),
            if items.len() == 1 { "" } else { "s" },
            n(Risk::High),
            n(Risk::Medium),
            n(Risk::Low)
        );
        s.push_str("| Risk | Change | File |\n|---|---|---|\n");
        let mut sorted: Vec<&Change> = changes.iter().collect();
        sorted.sort_by_key(|c| std::cmp::Reverse(c.risk));
        for c in sorted {
            let _ = writeln!(
                s,
                "| {} | {} {} | {} |",
                c.risk,
                code(&head(c)),
                code(&c.message),
                code(&input.of_change(c).to_string())
            );
        }
    }
    if !input.violations.is_empty() {
        s.push_str("\n### Policy violations\n\n");
        for v in input.violations {
            let _ = writeln!(s, "- {}", code(&v.message));
        }
    }
    if let Some(o) = input.osv {
        let _ = writeln!(
            s,
            "\n### Known vulnerabilities\n\n{} in {} package versions checked with OSV.",
            o.vulnerabilities.len(),
            o.checked
        );
        if !o.vulnerabilities.is_empty() {
            s.push_str("\n| Risk | Vulnerability | File |\n|---|---|---|\n");
            for v in &o.vulnerabilities {
                let _ = writeln!(
                    s,
                    "| high | {} | {} |",
                    code(&osv::summary(v)),
                    code(&v.file)
                );
            }
        }
        if !o.not_checked.is_empty() {
            let _ = writeln!(
                s,
                "\nNot checked (nothing sent about these): {}",
                code(&o.not_checked.join(", "))
            );
        }
    }
    s
}

fn uri(path: &str) -> String {
    let mut s = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            s.push(char::from(b));
        } else {
            let _ = write!(s, "%{b:02X}");
        }
    }
    s
}

fn result(rule: &str, risk: Risk, message: &str, at: &Location) -> Value {
    let level = match risk {
        Risk::High => "error",
        Risk::Medium => "warning",
        Risk::Low => "note",
    };
    let mut physical = json!({"artifactLocation": {"uri": uri(&at.file)}});
    if let Some(line) = at.line {
        physical["region"] = json!({"startLine": line});
    }
    json!({
        "ruleId": format!("ai-lockfile/{rule}"),
        "level": level,
        "message": {"text": message},
        "locations": [{"physicalLocation": physical}],
    })
}

const DRIFT: &str = "If the change is intended, run `ai-lockfile generate`, review the diff of ai.lock and commit it. If not, revert it.";
const ENFORCED: &str = "Change the code or configuration so that it meets the rule, or change `[policy]` in ai.lock through review. `ai-lockfile generate` keeps the policy and does not silence this.";

/// What Code Scanning shows for a rule: id (`*` stands for a suffix), title, why it matters
/// for an AI agent, how to fix or accept it, anchor in `docs/format.md`.
const RULES: &[(&str, &str, &str, &str, &str)] = &[
    (
        "component-*",
        "AI dependency changed",
        "SDKs and frameworks decide how the agent talks to models and runs tools.",
        DRIFT,
        "risk-levels",
    ),
    (
        "model-*",
        "AI model changed",
        "Another model, or an alias the provider can repoint, changes how the agent behaves and where its data goes.",
        DRIFT,
        "risk-levels",
    ),
    (
        "guardrail-*",
        "Guardrail changed",
        "Guardrails limit what goes into and comes out of the model; removing or downgrading one removes a protection.",
        DRIFT,
        "risk-levels",
    ),
    (
        "setting-*",
        "AI setting changed",
        "Endpoints and client settings decide where prompts and data are sent.",
        DRIFT,
        "risk-levels",
    ),
    (
        "env-*",
        "Provider environment variable changed",
        "A new variable can mean a new provider or credential.",
        DRIFT,
        "risk-levels",
    ),
    (
        "tool-*",
        "Agent tool changed",
        "The model decides when to call a tool and with which arguments, so prompt injection reaches whatever the tool does.",
        DRIFT,
        "risk-levels",
    ),
    (
        "mcp-*",
        "MCP server changed",
        "An MCP server gives the agent tools and text from outside the project; an unpinned or remote one can change without a commit.",
        DRIFT,
        "risk-levels",
    ),
    (
        "prompt-*",
        "Prompt changed",
        "Prompts are the instructions the model follows.",
        DRIFT,
        "risk-levels",
    ),
    (
        "file-*",
        "AI file changed",
        "Instructions, skills and agent configuration steer what an agent does.",
        DRIFT,
        "risk-levels",
    ),
    (
        "policy-*",
        "Policy changed",
        "Weakening or removing `[policy]` removes checks.",
        "Review the change of `[policy]` as you would review a security control.",
        "policy",
    ),
    (
        "tool-capability-*",
        "Agent tool gained a capability",
        "Whoever can steer the model, for instance through prompt injection, can use this capability through the tool.",
        DRIFT,
        "tool-capabilities",
    ),
    (
        "policy-pinned-models",
        "Model not pinned",
        "The provider can change what an alias or a runtime value serves.",
        ENFORCED,
        "policy",
    ),
    (
        "policy-pinned-mcp",
        "MCP server version not pinned",
        "Every launch can download different code and run it with the agent's access.",
        ENFORCED,
        "policy",
    ),
    (
        "policy-resolved-versions",
        "Component without a locked version",
        "Without a lockfile version the next install can bring different code.",
        ENFORCED,
        "policy",
    ),
    (
        "policy-guardrails",
        "No guardrail detected",
        "Nothing visible limits what goes into or comes out of the model.",
        ENFORCED,
        "policy",
    ),
    (
        "policy-allowed-provider",
        "Provider not allowed",
        "Prompts and data would reach a provider the project has not approved.",
        ENFORCED,
        "policy",
    ),
    (
        "policy-allowed-model",
        "Model not allowed",
        "The model is outside the approved list.",
        ENFORCED,
        "policy",
    ),
    (
        "policy-denied-model",
        "Model denied",
        "The project forbids this model.",
        ENFORCED,
        "policy",
    ),
    (
        "policy-denied-capability",
        "Tool capability denied",
        "The project forbids tools the model can use this way.",
        ENFORCED,
        "policy",
    ),
    (
        "policy-allowed-mcp",
        "MCP server not allowed",
        "The server is outside the approved list.",
        ENFORCED,
        "policy",
    ),
    (
        "policy-max-risk",
        "Changes above the allowed risk",
        "The project requires changes this risky to be accepted explicitly.",
        DRIFT,
        "policy",
    ),
    (
        "osv-vulnerability",
        "Known vulnerability in an AI package",
        "A published advisory affects a version the agent uses.",
        "Upgrade to a fixed version, then run `ai-lockfile generate` and commit ai.lock.",
        "osv",
    ),
    (
        "rules-changed",
        "Detection rules changed",
        "A different ai-lockfile version wrote the lock, so it may miss or misreport things.",
        "Run `ai-lockfile generate` with the version CI uses and commit ai.lock.",
        "reports",
    ),
];

/// The SARIF rule of `id` (`ai-lockfile/...`); its severity is the worst among `results`.
fn rule(id: &str, results: &[Value]) -> Value {
    let short_id = id.trim_start_matches("ai-lockfile/");
    let exact = RULES.iter().find(|r| r.0 == short_id).map(|r| (r, ""));
    let found = exact.or_else(|| {
        RULES.iter().find_map(|r| {
            let suffix = short_id.strip_prefix(r.0.strip_suffix('*')?)?;
            let kind = ["added", "removed", "changed"].contains(&suffix);
            (kind || r.0 == "tool-capability-*").then_some((r, suffix))
        })
    });
    let Some((&(_, title, why, fix, anchor), suffix)) = found else {
        return json!({"id": id});
    };
    let title = if suffix.is_empty() {
        title.to_owned()
    } else {
        format!("{title}: {suffix}")
    };
    let name: String = short_id
        .split('-')
        .flat_map(|w| {
            let mut c = w.chars();
            c.next()
                .map(|f| f.to_ascii_uppercase())
                .into_iter()
                .chain(c)
        })
        .collect();
    let levels: Vec<&str> = results
        .iter()
        .filter(|r| r["ruleId"] == id)
        .filter_map(|r| r["level"].as_str())
        .collect();
    let severity = if levels.contains(&"error") {
        "8.0"
    } else if levels.contains(&"warning") {
        "5.0"
    } else {
        "2.0"
    };
    let uri = format!(
        "{}/blob/master/docs/format.md#{anchor}",
        env!("CARGO_PKG_REPOSITORY")
    );
    json!({
        "id": id,
        "name": name,
        "shortDescription": {"text": title},
        "fullDescription": {"text": why},
        "help": {
            "text": format!("{title}\n\nWhy it matters: {why}\n\nWhat to do: {fix}\n\n{uri}"),
            "markdown": format!("**{title}**\n\n**Why it matters:** {why}\n\n**What to do:** {fix}\n\n[Documentation]({uri})"),
        },
        "helpUri": uri,
        "properties": {
            "tags": ["security", "ai", "supply-chain"],
            "security-severity": severity,
        },
    })
}

/// SARIF 2.1.0.
#[must_use]
pub fn sarif(input: &Input) -> Value {
    let mut results = Vec::new();
    if input.diff.rules_changed {
        results.push(result(
            "rules-changed",
            Risk::Medium,
            "Detection rules changed: regenerate ai.lock",
            &input.in_lock(None),
        ));
    }
    for c in &input.diff.changes {
        results.push(result(
            &c.rule,
            c.risk,
            &format!("{}: {}", head(c), c.message),
            &input.of_change(c),
        ));
    }
    let (max_risk, others): (Vec<&Violation>, Vec<&Violation>) =
        input.violations.iter().partition(|v| v.rule == "max-risk");
    for v in others {
        results.push(result(
            &format!("policy-{}", v.rule),
            Risk::High,
            &v.summary,
            &input.of_violation(v),
        ));
    }
    if let Some(first) = max_risk.first() {
        let changes: Vec<&str> = max_risk.iter().map(|v| v.summary.as_str()).collect();
        results.push(result(
            "policy-max-risk",
            Risk::High,
            &format!("max-risk: {}", changes.join("; ")),
            &input.of_violation(first),
        ));
    }
    for v in input.osv.iter().flat_map(|o| &o.vulnerabilities) {
        let at = Location {
            file: v.file.clone(),
            line: None,
        };
        let at = match input.root {
            Some(root) => input.in_root(locate(root, &v.file, std::slice::from_ref(&v.package))),
            None => at,
        };
        results.push(result(
            "osv-vulnerability",
            Risk::High,
            &osv::summary(v),
            &at,
        ));
    }
    let ids: BTreeSet<&str> = results
        .iter()
        .filter_map(|r| r["ruleId"].as_str())
        .collect();
    let rules: Vec<Value> = ids.iter().map(|id| rule(id, &results)).collect();
    json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "ai-lockfile",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": env!("CARGO_PKG_REPOSITORY"),
                "rules": rules,
            }},
            "results": results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osv::Vulnerability;

    fn change(risk: Risk, rule: &str, item: &str, message: &str) -> Change {
        Change {
            section: "tool".into(),
            item: item.into(),
            kind: ChangeKind::Changed,
            message: message.into(),
            risk,
            rule: rule.into(),
            file: Some("my dir/a.py".into()),
            needles: vec![],
            line: None,
        }
    }

    fn with<T>(f: impl FnOnce(&Input) -> T) -> T {
        let diff = Report {
            rules_changed: false,
            changes: vec![
                change(Risk::Low, "tool-changed", "a", "x | y `z` @team"),
                change(
                    Risk::High,
                    "tool-capability-exec",
                    "b",
                    "capabilities: + exec",
                ),
                change(Risk::Medium, "tool-changed", "c", "params"),
            ],
        };
        let violations = [Violation {
            rule: "denied-model",
            message: "ai.lock:4: denied-models: model o1 is denied".into(),
            summary: "denied-models: model o1 is denied".into(),
            source: None,
            policy_line: Some(4),
        }];
        let osv = Outcome {
            checked: 1,
            vulnerabilities: vec![Vulnerability {
                id: "GHSA-x".into(),
                severity: None,
                package: "openai".into(),
                version: "1.0.0".into(),
                fixed: vec!["1.0.1".into()],
                file: "uv.lock".into(),
            }],
            not_checked: vec![],
        };
        f(&Input {
            diff: &diff,
            violations: &violations,
            osv: Some(&osv),
            lock: Path::new("./ai.lock"),
            root: None,
        })
    }

    #[test]
    fn markdown_has_counts_a_table_and_sections() {
        let md = with(markdown);
        assert!(
            md.contains("**3 changes**: 1 high, 1 medium, 1 low"),
            "{md}"
        );
        assert!(
            md.contains("| Risk | Change | File |\n|---|---|---|\n| high | `~ tool b`"),
            "{md}"
        );
        assert!(md.contains("`x \\| y 'z' @team`"), "{md}");
        assert!(
            md.contains("### Policy violations\n\n- `ai.lock:4:"),
            "{md}"
        );
        assert!(
            md.contains("| high | `GHSA-x openai@1.0.0 fixed in 1.0.1` | `uv.lock` |"),
            "{md}"
        );
    }

    #[test]
    fn sarif_maps_rules_levels_and_locations() {
        let doc = with(sarif);
        let results = doc["runs"][0]["results"].as_array().unwrap();
        let got: Vec<(&str, &str)> = results
            .iter()
            .map(|r| (r["ruleId"].as_str().unwrap(), r["level"].as_str().unwrap()))
            .collect();
        assert_eq!(
            got,
            [
                ("ai-lockfile/tool-changed", "note"),
                ("ai-lockfile/tool-capability-exec", "error"),
                ("ai-lockfile/tool-changed", "warning"),
                ("ai-lockfile/policy-denied-model", "error"),
                ("ai-lockfile/osv-vulnerability", "error"),
            ]
        );
        let at = |i: usize| &results[i]["locations"][0]["physicalLocation"];
        assert_eq!(at(0)["artifactLocation"]["uri"], "my%20dir/a.py");
        assert_eq!(at(3)["artifactLocation"]["uri"], "ai.lock");
        assert_eq!(at(3)["region"]["startLine"], 4);
        assert_eq!(
            doc["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
    }

    #[test]
    fn every_rule_id_has_metadata() {
        let mut ids = vec!["osv-vulnerability".to_owned(), "rules-changed".to_owned()];
        let sections = crate::diff::SECTIONS.iter().map(|s| s.0).chain(["policy"]);
        for section in sections {
            ids.extend(["added", "removed", "changed"].map(|k| format!("{section}-{k}")));
        }
        ids.extend(
            crate::policy::CAPABILITIES
                .iter()
                .map(|c| format!("tool-capability-{c}")),
        );
        ids.extend(
            [
                "pinned-models",
                "pinned-mcp",
                "resolved-versions",
                "guardrails",
                "allowed-provider",
                "allowed-model",
                "denied-model",
                "denied-capability",
                "allowed-mcp",
                "max-risk",
            ]
            .map(|r| format!("policy-{r}")),
        );
        for id in ids {
            let r = rule(&format!("ai-lockfile/{id}"), &[]);
            for field in ["shortDescription", "fullDescription", "help"] {
                assert!(
                    r[field]["text"].as_str().is_some_and(|t| !t.is_empty()),
                    "{id}: {field}"
                );
            }
        }
        let r = rule("ai-lockfile/tool-capability-fs-write", &[]);
        assert_eq!(r["name"], "ToolCapabilityFsWrite");
    }

    #[test]
    fn a_gained_capability_is_located_where_it_was_detected() {
        let mut c = change(
            Risk::High,
            "tool-capability-exec",
            "b",
            "capabilities: + exec",
        );
        c.line = Some(7);
        let diff = Report::default();
        let input = Input {
            diff: &diff,
            violations: &[],
            osv: None,
            lock: Path::new("ai.lock"),
            root: Some(Path::new(".")),
        };
        assert_eq!(input.of_change(&c).to_string(), "my dir/a.py:7");
    }
}
