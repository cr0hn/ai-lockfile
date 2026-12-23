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
    for v in input.violations {
        results.push(result(
            &format!("policy-{}", v.rule),
            Risk::High,
            &v.message,
            &input.of_violation(v),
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
    let rules: Vec<Value> = ids.iter().map(|id| json!({"id": id})).collect();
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
}
