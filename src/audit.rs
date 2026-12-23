//! Coverage report of a lock and the `--require` policies.

use std::fmt::Write as _;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::lock::{Lock, Mcp, ModelStatus};

/// A policy a build can require.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Requirement {
    /// Every model reference is a pinned snapshot (no aliases, nothing chosen at runtime).
    PinnedModels,
    /// Every MCP server launched from a package fixes its version.
    PinnedMcp,
    /// Every component has a version resolved by a lockfile.
    ResolvedVersions,
    /// At least one guardrail is detected.
    Guardrails,
}

/// Coverage summary.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Audit {
    /// Components by kind and how many have a resolved version.
    pub components: usize,
    /// Components without a version from a lockfile.
    pub unresolved_components: Vec<String>,
    /// Pinned model ids.
    pub pinned_models: Vec<String>,
    /// Alias model ids.
    pub alias_models: Vec<String>,
    /// Models chosen at runtime.
    pub dynamic_models: Vec<String>,
    /// Guardrails (libraries and usages).
    pub guardrails: Vec<String>,
    /// MCP servers whose package version is pinned.
    pub pinned_mcp: Vec<String>,
    /// MCP servers launched from a package without a version.
    pub unpinned_mcp: Vec<String>,
    /// Remote MCP servers (URL): the lock records the URL, not what it serves.
    pub remote_mcp: Vec<String>,
    /// Tools found.
    pub tools: usize,
    /// Inline prompts hashed.
    pub prompts: usize,
    /// AI files hashed.
    pub files: usize,
    /// Settings recorded.
    pub settings: usize,
    /// Provider env var names.
    pub env: usize,
}

/// Whether an MCP launch version fixes what runs: an exact version (`1.2.3`, `2025.4.8`,
/// `0.6.0-beta.1`, `1.0.0rc1`) or a container digest. Tags, ranges and wildcards are not.
#[must_use]
pub fn is_pinned_version(v: &str) -> bool {
    static EXACT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\d+(\.\d+)+(?:[-+._]?[A-Za-z0-9][A-Za-z0-9.+_-]*)?$").expect("valid regex")
    });
    if let Some(hex) = v.strip_prefix("sha256:") {
        return hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    EXACT.is_match(v) && !v.split('.').any(|seg| matches!(seg, "x" | "X" | "*"))
}

enum Pinning {
    Pinned,
    Remote,
    Unpinned,
}

fn pinning(m: &Mcp) -> Pinning {
    match (&m.package, &m.version, &m.url) {
        (Some(_), Some(v), _) if is_pinned_version(v) => Pinning::Pinned,
        (None, _, Some(_)) => Pinning::Remote,
        _ => Pinning::Unpinned,
    }
}

/// Builds the coverage summary.
#[must_use]
pub fn audit(lock: &Lock) -> Audit {
    let mut a = Audit {
        components: lock.components.len(),
        tools: lock.tools.len(),
        prompts: lock.prompts.len(),
        files: lock.files.len(),
        settings: lock.settings.len(),
        env: lock.env.len(),
        ..Audit::default()
    };
    for c in &lock.components {
        if c.resolved.is_empty() {
            a.unresolved_components
                .push(format!("{} ({})", c.name, c.id));
        }
        if c.kind == crate::rules::Kind::Guardrail {
            a.guardrails.push(c.name.clone());
        }
    }
    for m in &lock.models {
        let label = format!("{} {}", m.provider, m.id);
        match m.status {
            ModelStatus::Pinned => a.pinned_models.push(label),
            ModelStatus::Alias => a.alias_models.push(label),
            ModelStatus::Dynamic => a.dynamic_models.push(label),
        }
    }
    for g in &lock.guardrails {
        let mut s = g.name.clone();
        if let Some(i) = &g.identifier {
            let _ = write!(s, " {i}");
        }
        if let Some(v) = &g.version {
            let _ = write!(s, " version {v}");
        }
        a.guardrails.push(s);
    }
    for m in &lock.mcp {
        let label = format!("{} ({})", m.name, m.file);
        match pinning(m) {
            Pinning::Pinned => a.pinned_mcp.push(label),
            Pinning::Remote => a.remote_mcp.push(label),
            Pinning::Unpinned => a.unpinned_mcp.push(label),
        }
    }
    a
}

/// Checks the requirements; one message per failure.
#[must_use]
pub fn check(lock: &Lock, required: &[Requirement]) -> Vec<String> {
    gaps(lock, required)
        .into_iter()
        .map(|g| g.message)
        .collect()
}

/// A failed requirement and, when known, the file and the text to look for in it.
pub(crate) struct Gap {
    pub rule: &'static str,
    pub message: String,
    pub at: Option<(String, Vec<String>)>,
}

pub(crate) fn gaps(lock: &Lock, required: &[Requirement]) -> Vec<Gap> {
    let a = audit(lock);
    let mut out = Vec::new();
    let plain = |rule, message: String| Gap {
        rule,
        message,
        at: None,
    };
    for r in required {
        match r {
            Requirement::PinnedModels => {
                for m in lock
                    .models
                    .iter()
                    .filter(|m| m.status != ModelStatus::Pinned)
                {
                    out.push(Gap {
                        rule: "pinned-models",
                        message: format!("model not pinned: {} {}", m.provider, m.id),
                        at: m.files.first().map(|f| {
                            let needle = m.id.strip_prefix("env:").unwrap_or(&m.id);
                            (f.clone(), vec![needle.to_owned()])
                        }),
                    });
                }
            }
            Requirement::PinnedMcp => {
                for m in &lock.mcp {
                    if matches!(pinning(m), Pinning::Unpinned) {
                        out.push(Gap {
                            rule: "pinned-mcp",
                            message: format!(
                                "MCP server without pinned version: {} ({})",
                                m.name, m.file
                            ),
                            // The quoted name first: a short name also matches other text.
                            at: Some((
                                m.file.clone(),
                                vec![format!("\"{}\"", m.name), m.name.clone()],
                            )),
                        });
                    }
                }
            }
            Requirement::ResolvedVersions => {
                for c in &a.unresolved_components {
                    out.push(plain(
                        "resolved-versions",
                        format!("component without a version in any lockfile: {c}"),
                    ));
                }
            }
            Requirement::Guardrails => {
                if a.guardrails.is_empty() {
                    out.push(plain("guardrails", "no guardrail detected".to_owned()));
                }
            }
        }
    }
    out
}

/// Renders the audit for the terminal.
#[must_use]
pub fn render(a: &Audit) -> String {
    let mut s = String::new();
    let list = |s: &mut String, title: &str, items: &[String]| {
        let _ = writeln!(s, "{title}: {}", items.len());
        for i in items {
            let _ = writeln!(s, "  {i}");
        }
    };
    let _ = writeln!(
        s,
        "Components: {} ({} without a locked version)",
        a.components,
        a.unresolved_components.len()
    );
    for c in &a.unresolved_components {
        let _ = writeln!(s, "  no locked version: {c}");
    }
    list(&mut s, "Pinned models", &a.pinned_models);
    list(
        &mut s,
        "Alias models (the provider can change what they serve)",
        &a.alias_models,
    );
    list(
        &mut s,
        "Models chosen at runtime (not captured)",
        &a.dynamic_models,
    );
    list(&mut s, "Guardrails", &a.guardrails);
    list(&mut s, "MCP servers with pinned version", &a.pinned_mcp);
    list(
        &mut s,
        "MCP servers without pinned version",
        &a.unpinned_mcp,
    );
    list(
        &mut s,
        "Remote MCP servers (URL recorded, served tools not verified)",
        &a.remote_mcp,
    );
    let _ = writeln!(
        s,
        "Tools: {}, inline prompts: {}, AI files: {}, settings: {}, provider env vars: {}",
        a.tools, a.prompts, a.files, a.settings, a.env
    );
    s.push_str(
        "\nThe lock records what the code shows. A model id does not prove which weights serve it, \
a declared guardrail does not prove it runs, and values chosen at runtime are not captured.\n",
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_versions() {
        let digest = format!("sha256:{}", "a".repeat(64));
        for v in [
            "1.2.3",
            "2025.4.8",
            "0.6.0-beta.1",
            "1.0.0rc1",
            "1.0",
            digest.as_str(),
        ] {
            assert!(is_pinned_version(v), "{v} should be pinned");
        }
        for v in [
            "latest",
            "next",
            "^1.0.0",
            "~1",
            ">=1",
            "*",
            "main",
            "1",
            "1.x",
            "1.2.x",
            "sha256:abc",
            "",
            "v1.2.3",
        ] {
            assert!(!is_pinned_version(v), "{v} should not be pinned");
        }
    }

    #[test]
    fn mcp_lists_use_the_same_check() {
        let mcp = |name: &str, version: &str| Mcp {
            file: ".mcp.json".to_owned(),
            name: name.to_owned(),
            transport: None,
            command: None,
            url: None,
            package: Some("pkg".to_owned()),
            version: Some(version.to_owned()),
            env: vec![],
        };
        let lock = Lock {
            mcp: vec![mcp("a", "1.2.3"), mcp("b", "next"), mcp("c", "^1.0.0")],
            ..Lock::default()
        };
        let a = audit(&lock);
        assert_eq!(a.pinned_mcp, ["a (.mcp.json)"]);
        assert_eq!(a.unpinned_mcp.len(), 2);
        assert_eq!(check(&lock, &[Requirement::PinnedMcp]).len(), 2);
    }
}
