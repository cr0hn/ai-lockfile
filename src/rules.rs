//! Detection rules. They live in `rules/*.toml`, are embedded in the binary at build
//! time and compiled once. Every rule carries examples that the test suite checks, so a
//! rule file can be extended without touching Rust code.

use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde::Deserialize;
use std::collections::HashMap;

use crate::error::{Error, Result};
use crate::hash::sha256_hex;

/// Embedded rule files, in a fixed order (it is part of the rules digest).
pub const RULE_FILES: &[(&str, &str)] = &[
    ("python.toml", include_str!("../rules/python.toml")),
    ("typescript.toml", include_str!("../rules/typescript.toml")),
    ("models.toml", include_str!("../rules/models.toml")),
    ("guardrails.toml", include_str!("../rules/guardrails.toml")),
    ("common.toml", include_str!("../rules/common.toml")),
];

/// Package ecosystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    /// Python packages (PyPI).
    Pypi,
    /// JavaScript and TypeScript packages (npm).
    Npm,
}

/// Source language of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    /// Python (`.py`, notebooks).
    Python,
    /// TypeScript and JavaScript.
    Typescript,
    /// Both.
    Any,
}

impl Language {
    /// Whether a rule for `self` applies to a file in `file`.
    #[must_use]
    pub fn applies_to(self, file: Language) -> bool {
        self == Language::Any || self == file
    }
}

/// What a package rule detects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// Agent or LLM orchestration framework.
    Framework,
    /// SDK of a model provider.
    ProviderSdk,
    /// Gateway or router in front of providers (LiteLLM, OpenRouter...).
    Gateway,
    /// Guardrail, moderation or validation library.
    Guardrail,
    /// Model Context Protocol SDK.
    Mcp,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    package: Vec<RawPackage>,
    #[serde(default)]
    model: Vec<RawModel>,
    #[serde(default)]
    dynamic_model: Vec<RawPattern>,
    #[serde(default)]
    guardrail: Vec<RawGuardrail>,
    #[serde(default)]
    env: Vec<RawEnv>,
    #[serde(default)]
    tool: Vec<RawTool>,
    #[serde(default)]
    mcp_code: Vec<RawPattern>,
    #[serde(default)]
    setting: Vec<RawSetting>,
    #[serde(default)]
    prompt: Vec<RawPattern>,
    #[serde(default)]
    file: Vec<RawFileRule>,
    #[serde(default)]
    host: Vec<RawHost>,
    #[serde(default)]
    capability: Vec<RawCapability>,
    #[serde(default)]
    module_aliases: ModuleAliases,
}

/// Modules whose imported names are rewritten before capability matching: module to the name
/// the capability patterns use (`""`: its members are written bare).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleAliases {
    /// Python modules.
    #[serde(default)]
    pub python: HashMap<String, String>,
    /// TypeScript and JavaScript modules, without the `node:` prefix.
    #[serde(default)]
    pub typescript: HashMap<String, String>,
}

/// The closed set of tool capabilities.
pub const CAPABILITIES: &[&str] = &[
    "env", "eval", "exec", "fs-read", "fs-write", "network", "sql",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCapability {
    name: String,
    python: Vec<String>,
    typescript: Vec<String>,
    requires_python: Option<String>,
    requires_typescript: Option<String>,
    examples: Vec<String>,
    #[serde(default)]
    counter_examples: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPackage {
    id: String,
    name: String,
    kind: Kind,
    ecosystem: Ecosystem,
    provider: Option<String>,
    packages: Vec<String>,
    imports: Vec<String>,
    /// Listed only when an import pattern matches, even if the package is installed
    /// (e.g. `boto3` is only Bedrock when the code opens a `bedrock-runtime` client).
    #[serde(default)]
    usage_required: bool,
    examples: Vec<String>,
    #[serde(default)]
    counter_examples: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModel {
    provider: String,
    pattern: String,
    pinned: Option<String>,
    #[serde(default)]
    pinned_examples: Vec<String>,
    #[serde(default)]
    alias_examples: Vec<String>,
    #[serde(default)]
    counter_examples: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPattern {
    id: String,
    language: Language,
    pattern: String,
    examples: Vec<String>,
    #[serde(default)]
    counter_examples: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGuardrail {
    id: String,
    name: String,
    language: Language,
    patterns: Vec<String>,
    examples: Vec<String>,
    #[serde(default)]
    counter_examples: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnv {
    provider: String,
    pattern: String,
    examples: Vec<String>,
    #[serde(default)]
    counter_examples: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTool {
    id: String,
    language: Language,
    pattern: String,
    examples: Vec<String>,
    #[serde(default)]
    counter_examples: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSetting {
    kind: String,
    name: String,
    language: Language,
    pattern: String,
    examples: Vec<String>,
    #[serde(default)]
    counter_examples: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFileRule {
    kind: String,
    globs: Vec<String>,
    /// Hash the parent directory of the match instead of the file (skills).
    #[serde(default)]
    directory: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHost {
    provider: String,
    pattern: String,
    examples: Vec<String>,
}

/// Framework, SDK or library detected by package name and imports.
#[derive(Debug)]
pub struct PackageRule {
    /// Stable id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Category.
    pub kind: Kind,
    /// Ecosystem.
    pub ecosystem: Ecosystem,
    /// Provider, for provider SDKs.
    pub provider: Option<String>,
    /// Package names (normalized).
    pub packages: Vec<String>,
    /// Import (or usage) patterns.
    pub imports: Vec<Regex>,
    /// Only listed when an import pattern matches.
    pub usage_required: bool,
}

/// Model id literal rule.
#[derive(Debug)]
pub struct ModelRule {
    /// Provider.
    pub provider: String,
    /// Whole-literal pattern; named groups `id` (default: whole match), `via` and `version`.
    pub pattern: Regex,
    /// Matches pinned ids; anything else is an alias.
    pub pinned: Option<Regex>,
}

/// Generic id + pattern rule.
#[derive(Debug)]
pub struct PatternRule {
    /// Stable id.
    pub id: String,
    /// Language.
    pub language: Language,
    /// Pattern.
    pub pattern: Regex,
}

/// Guardrail usage rule; named groups `identifier` and `version` are recorded.
#[derive(Debug)]
pub struct GuardrailRule {
    /// Stable id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Language.
    pub language: Language,
    /// Patterns.
    pub patterns: Vec<Regex>,
}

/// Environment variable name -> provider.
#[derive(Debug)]
pub struct EnvRule {
    /// Provider.
    pub provider: String,
    /// Pattern on the variable name.
    pub pattern: Regex,
}

/// Setting rule (parameter, endpoint, api version, header, region); group `value` is recorded.
#[derive(Debug)]
pub struct SettingRule {
    /// Kind.
    pub kind: String,
    /// Name.
    pub name: String,
    /// Language.
    pub language: Language,
    /// Pattern.
    pub pattern: Regex,
}

/// AI file rule (instructions, prompts, skills, MCP configs).
#[derive(Debug)]
pub struct FileRule {
    /// Kind.
    pub kind: String,
    /// Hash the parent directory instead of the file.
    pub directory: bool,
}

/// Endpoint host -> provider.
#[derive(Debug)]
pub struct HostRule {
    /// Provider.
    pub provider: String,
    /// Pattern on the host.
    pub pattern: Regex,
}

/// What a tool body can do, per language.
#[derive(Debug)]
pub struct CapabilityRule {
    /// One of [`CAPABILITIES`].
    pub name: String,
    /// Patterns for Python bodies.
    pub python: Vec<Regex>,
    /// Patterns for TypeScript and JavaScript bodies.
    pub typescript: Vec<Regex>,
    /// The Python patterns count only in a file where this also matches (an import).
    pub requires_python: Option<Regex>,
    /// Same for TypeScript and JavaScript.
    pub requires_typescript: Option<Regex>,
}

/// All compiled rules.
#[derive(Debug)]
pub struct RuleSet {
    /// Package rules.
    pub packages: Vec<PackageRule>,
    /// Model rules.
    pub models: Vec<ModelRule>,
    /// Dynamic model rules (group `source`).
    pub dynamic_models: Vec<PatternRule>,
    /// Guardrail rules.
    pub guardrails: Vec<GuardrailRule>,
    /// Env rules.
    pub env: Vec<EnvRule>,
    /// Tool rules.
    pub tools: Vec<PatternRule>,
    /// MCP-in-code rules (groups `url`, `command`).
    pub mcp_code: Vec<PatternRule>,
    /// Setting rules.
    pub settings: Vec<SettingRule>,
    /// Inline prompt rules: the pattern ends where the literal starts.
    pub prompts: Vec<PatternRule>,
    /// File rules and their glob set (same order).
    pub files: Vec<FileRule>,
    /// Glob set for `files`.
    pub file_globs: GlobSet,
    /// Host rules.
    pub hosts: Vec<HostRule>,
    /// Capability rules.
    pub capabilities: Vec<CapabilityRule>,
    /// Import aliases resolved for the capability rules.
    pub module_aliases: ModuleAliases,
    /// SHA-256 of all rule files; changes when the rules change.
    pub digest: String,
}

fn re(file: &str, what: &str, p: &str) -> Result<Regex> {
    Regex::new(p).map_err(|e| Error::invalid(format!("rules/{file}"), format!("{what}: {e}")))
}

/// Normalizes a package name: lowercase; for PyPI `_` and `.` become `-` (PEP 503).
#[must_use]
pub fn normalize_package(eco: Ecosystem, name: &str) -> String {
    match eco {
        Ecosystem::Pypi => name.to_lowercase().replace(['_', '.'], "-"),
        Ecosystem::Npm => name.to_lowercase(),
    }
}

impl RuleSet {
    /// Compiles the embedded rules.
    pub fn embedded() -> Result<Self> {
        Self::from_files(RULE_FILES)
    }

    /// Compiles rules from `(name, toml)` pairs.
    #[allow(clippy::too_many_lines)] // one flat conversion per rule type
    pub fn from_files(files: &[(&str, &str)]) -> Result<Self> {
        let mut set = RuleSet {
            packages: vec![],
            models: vec![],
            dynamic_models: vec![],
            guardrails: vec![],
            env: vec![],
            tools: vec![],
            mcp_code: vec![],
            settings: vec![],
            prompts: vec![],
            files: vec![],
            file_globs: GlobSet::empty(),
            hosts: vec![],
            capabilities: vec![],
            module_aliases: ModuleAliases::default(),
            digest: String::new(),
        };
        let mut globs = GlobSetBuilder::new();
        let mut all = String::new();
        let pattern = |file: &str, p: RawPattern| -> Result<PatternRule> {
            Ok(PatternRule {
                pattern: re(file, &p.id, &p.pattern)?,
                id: p.id,
                language: p.language,
            })
        };
        for (file, text) in files {
            all.push_str(file);
            all.push('\0');
            all.push_str(text);
            all.push('\0');
            let raw: RawFile = toml::from_str(text)
                .map_err(|e| Error::invalid(format!("rules/{file}"), e.to_string()))?;
            for p in raw.package {
                set.packages.push(PackageRule {
                    imports: p
                        .imports
                        .iter()
                        .map(|i| re(file, &p.id, i))
                        .collect::<Result<_>>()?,
                    packages: p
                        .packages
                        .iter()
                        .map(|n| normalize_package(p.ecosystem, n))
                        .collect(),
                    id: p.id,
                    name: p.name,
                    kind: p.kind,
                    ecosystem: p.ecosystem,
                    provider: p.provider,
                    usage_required: p.usage_required,
                });
            }
            for m in raw.model {
                set.models.push(ModelRule {
                    pattern: re(file, &m.provider, &m.pattern)?,
                    pinned: m
                        .pinned
                        .as_deref()
                        .map(|p| re(file, &m.provider, p))
                        .transpose()?,
                    provider: m.provider,
                });
            }
            for p in raw.dynamic_model {
                set.dynamic_models.push(pattern(file, p)?);
            }
            for g in raw.guardrail {
                set.guardrails.push(GuardrailRule {
                    patterns: g
                        .patterns
                        .iter()
                        .map(|p| re(file, &g.id, p))
                        .collect::<Result<_>>()?,
                    id: g.id,
                    name: g.name,
                    language: g.language,
                });
            }
            for e in raw.env {
                set.env.push(EnvRule {
                    pattern: re(file, &e.provider, &e.pattern)?,
                    provider: e.provider,
                });
            }
            for t in raw.tool {
                set.tools.push(PatternRule {
                    pattern: re(file, &t.id, &t.pattern)?,
                    id: t.id,
                    language: t.language,
                });
            }
            for p in raw.mcp_code {
                set.mcp_code.push(pattern(file, p)?);
            }
            for s in raw.setting {
                set.settings.push(SettingRule {
                    pattern: re(file, &s.name, &s.pattern)?,
                    kind: s.kind,
                    name: s.name,
                    language: s.language,
                });
            }
            for p in raw.prompt {
                set.prompts.push(pattern(file, p)?);
            }
            for f in raw.file {
                for g in &f.globs {
                    let glob = Glob::new(g)
                        .map_err(|e| Error::invalid(format!("rules/{file}"), e.to_string()))?;
                    globs.add(glob);
                    set.files.push(FileRule {
                        kind: f.kind.clone(),
                        directory: f.directory,
                    });
                }
            }
            for h in raw.host {
                set.hosts.push(HostRule {
                    pattern: re(file, &h.provider, &h.pattern)?,
                    provider: h.provider,
                });
            }
            set.module_aliases.python.extend(raw.module_aliases.python);
            set.module_aliases
                .typescript
                .extend(raw.module_aliases.typescript);
            for c in raw.capability {
                if !CAPABILITIES.contains(&c.name.as_str()) {
                    return Err(Error::invalid(
                        format!("rules/{file}"),
                        format!("unknown capability {:?}", c.name),
                    ));
                }
                let all = |ps: &[String]| -> Result<Vec<Regex>> {
                    ps.iter().map(|p| re(file, &c.name, p)).collect()
                };
                let requires = |p: &Option<String>| -> Result<Option<Regex>> {
                    p.as_deref().map(|p| re(file, &c.name, p)).transpose()
                };
                set.capabilities.push(CapabilityRule {
                    requires_python: requires(&c.requires_python)?,
                    requires_typescript: requires(&c.requires_typescript)?,
                    python: all(&c.python)?,
                    typescript: all(&c.typescript)?,
                    name: c.name,
                });
            }
        }
        set.file_globs = globs
            .build()
            .map_err(|e| Error::invalid("rules", e.to_string()))?;
        set.digest = sha256_hex(all.as_bytes());
        Ok(set)
    }

    /// Package rules that list `name` (several rules may share a package, e.g. `boto3`).
    pub fn package_rules(&self, eco: Ecosystem, name: &str) -> impl Iterator<Item = &PackageRule> {
        let n = normalize_package(eco, name);
        self.packages
            .iter()
            .filter(move |r| r.ecosystem == eco && r.packages.contains(&n))
    }

    /// Classifies a string literal as a model id.
    #[must_use]
    pub fn model(&self, literal: &str) -> Option<ModelMatch> {
        for r in &self.models {
            if let Some(c) = r.pattern.captures(literal) {
                let id = c.name("id").map_or(literal, |m| m.as_str()).to_owned();
                let pinned = r.pinned.as_ref().is_some_and(|p| p.is_match(&id));
                return Some(ModelMatch {
                    provider: r.provider.clone(),
                    via: c.name("via").map(|m| m.as_str().to_owned()),
                    version: c.name("version").map(|m| m.as_str().to_owned()),
                    id,
                    pinned,
                });
            }
        }
        None
    }

    /// Provider for an environment variable name.
    #[must_use]
    pub fn env_provider(&self, name: &str) -> Option<&str> {
        self.env
            .iter()
            .find(|e| e.pattern.is_match(name))
            .map(|e| e.provider.as_str())
    }

    /// Provider for an endpoint host.
    #[must_use]
    pub fn host_provider(&self, host: &str) -> Option<&str> {
        self.hosts
            .iter()
            .find(|h| h.pattern.is_match(host))
            .map(|h| h.provider.as_str())
    }
}

/// Result of classifying a literal as a model id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelMatch {
    /// Provider that serves it.
    pub provider: String,
    /// Model id.
    pub id: String,
    /// Prefix that routes it (`openai:`, `bedrock/`...), if any.
    pub via: Option<String>,
    /// Version or snapshot captured by the rule.
    pub version: Option<String>,
    /// Pinned snapshot (`true`) or moving alias (`false`).
    pub pinned: bool,
}

/// Checks every example and counter-example of the rule files. Returns one message per failure.
#[must_use]
pub fn self_check(files: &[(&str, &str)]) -> Vec<String> {
    let mut errors = Vec::new();
    let set = match RuleSet::from_files(files) {
        Ok(s) => s,
        Err(e) => return vec![e.to_string()],
    };
    for (file, text) in files {
        let Ok(raw) = toml::from_str::<RawFile>(text) else {
            continue;
        };
        let mut check = |what: &str, ok: bool, example: &str, expect: &str| {
            if !ok {
                errors.push(format!("rules/{file}: {what}: {example:?} should {expect}"));
            }
        };
        for p in &raw.package {
            let rule = set
                .packages
                .iter()
                .find(|r| r.id == p.id)
                .expect("compiled");
            for e in &p.examples {
                check(
                    &p.id,
                    rule.imports.iter().any(|r| r.is_match(e)),
                    e,
                    "match an import",
                );
            }
            for e in &p.counter_examples {
                check(
                    &p.id,
                    !rule.imports.iter().any(|r| r.is_match(e)),
                    e,
                    "not match",
                );
            }
        }
        for m in &raw.model {
            for (list, pinned) in [(&m.pinned_examples, true), (&m.alias_examples, false)] {
                for e in list {
                    let got = set.model(e);
                    let ok = got
                        .as_ref()
                        .is_some_and(|g| g.provider == m.provider && g.pinned == pinned);
                    let expect = format!(
                        "be a {} {} model (got {got:?})",
                        if pinned { "pinned" } else { "alias" },
                        m.provider
                    );
                    check(&m.provider, ok, e, &expect);
                }
            }
            for e in &m.counter_examples {
                let got = set.model(e);
                check(
                    &m.provider,
                    got.is_none(),
                    e,
                    &format!("not be a model (got {got:?})"),
                );
            }
        }
        let mut pattern_examples =
            |id: &str, regexes: Vec<&Regex>, ex: &[String], counter: &[String]| {
                for e in ex {
                    check(id, regexes.iter().any(|r| r.is_match(e)), e, "match");
                }
                for e in counter {
                    check(id, !regexes.iter().any(|r| r.is_match(e)), e, "not match");
                }
            };
        for p in raw
            .dynamic_model
            .iter()
            .chain(&raw.mcp_code)
            .chain(&raw.prompt)
        {
            let r = re(file, &p.id, &p.pattern).expect("compiled above");
            pattern_examples(&p.id, vec![&r], &p.examples, &p.counter_examples);
        }
        for t in &raw.tool {
            let r = re(file, &t.id, &t.pattern).expect("compiled above");
            pattern_examples(&t.id, vec![&r], &t.examples, &t.counter_examples);
        }
        for g in &raw.guardrail {
            let rs: Vec<Regex> = g
                .patterns
                .iter()
                .map(|p| re(file, &g.id, p).expect("compiled"))
                .collect();
            pattern_examples(&g.id, rs.iter().collect(), &g.examples, &g.counter_examples);
        }
        for s in &raw.setting {
            let r = re(file, &s.name, &s.pattern).expect("compiled above");
            pattern_examples(&s.name, vec![&r], &s.examples, &s.counter_examples);
        }
        for e in &raw.env {
            let r = re(file, &e.provider, &e.pattern).expect("compiled above");
            pattern_examples(&e.provider, vec![&r], &e.examples, &e.counter_examples);
        }
        for c in &raw.capability {
            let rs: Vec<Regex> = c
                .python
                .iter()
                .chain(&c.typescript)
                .map(|p| re(file, &c.name, p).expect("compiled above"))
                .collect();
            pattern_examples(
                &c.name,
                rs.iter().collect(),
                &c.examples,
                &c.counter_examples,
            );
        }
        for h in &raw.host {
            let r = re(file, &h.provider, &h.pattern).expect("compiled above");
            pattern_examples(&h.provider, vec![&r], &h.examples, &[]);
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_counter_example_that_matches_is_reported() {
        let toml = "[[tool]]\nid = \"t\"\nlanguage = \"typescript\"\npattern = '''\\btool\\s*\\('''\nexamples = ['tool(']\ncounter_examples = ['tool(x)']\n";
        let errors = self_check(&[("t.toml", toml)]);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("not match"), "{errors:?}");
    }

    #[test]
    fn embedded_rules_compile_and_pass_their_examples() {
        let errors = self_check(RULE_FILES);
        assert!(
            errors.is_empty(),
            "rule examples failing:\n{}",
            errors.join("\n")
        );
    }

    #[test]
    fn rule_ids_are_unique() {
        let set = RuleSet::embedded().unwrap();
        let mut ids: Vec<&str> = set.packages.iter().map(|p| p.id.as_str()).collect();
        let n = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), n, "duplicate package rule id");
    }
}
