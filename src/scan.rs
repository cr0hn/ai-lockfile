//! Walks a project, applies the rules and builds the [`Lock`]. Reads files only; never
//! runs code, never reads `.env` files with values, never touches the network.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use regex::{Regex, RegexSet, RegexSetBuilder};
use serde_json::Value;

use crate::config;
use crate::error::{Error, Result};
use crate::hash::{fingerprint, sha256_text};
use crate::lexer::{Lexed, Literal, lex};
use crate::lock::{
    AiFile, Component, EnvVar, Guardrail, LOCK_VERSION, Lock, Mcp, Model, ModelStatus, Prompt,
    Setting, Tool,
};
use crate::packages::{self, PackageRef};
use crate::rules::{Ecosystem, Language, RuleSet};

/// Directories never entered, even when not ignored by `.gitignore`: always vendored or caches.
const SKIPPED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    "site-packages",
    ".next",
    ".nuxt",
    ".turbo",
];

/// Whether the walker must not enter the directory `path`.
fn skipped_dir(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    SKIPPED_DIRS.contains(&name)
        // A virtualenv is recognised by `pyvenv.cfg`; build and cache dirs by `CACHEDIR.TAG`.
        || (name == "venv" && path.join("pyvenv.cfg").is_file())
        || (matches!(name, "target" | ".cache") && path.join("CACHEDIR.TAG").is_file())
}

/// Directory names that hold tests, fixtures or examples of usage, not the project's agents.
const TEST_DIRS: &[&str] = &[
    "test",
    "tests",
    "__tests__",
    "testing",
    "fixtures",
    "__fixtures__",
    "e2e",
    "spec",
];

/// Whether `name` (a directory when `dir`, else a file) is test code, skipped by default.
/// Only path components below the scanned root are checked: the root itself is never excluded.
fn is_test_entry(name: &str, dir: bool) -> bool {
    if dir {
        return TEST_DIRS.contains(&name)
            || name.starts_with("test-")
            || name.starts_with("test_")
            || ["-e2e", "_e2e", "-tests"].iter().any(|s| name.ends_with(s));
    }
    (name.starts_with("test_") && name.ends_with(".py"))
        || name.ends_with("_test.py")
        || name == "conftest.py"
        || name.contains(".test.")
        || name.contains(".spec.")
        || name.ends_with(".test-d.ts")
}

/// Whether a root-relative path is a test file or sits under a test directory.
fn in_test_code(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    let (name, dirs) = parts.split_last().expect("split yields one part");
    is_test_entry(name, false) || dirs.iter().any(|d| is_test_entry(d, true))
}

/// Directory names that hold vendored third-party code: never scanned as source.
const VENDOR_DIRS: &[&str] = &[
    "_vendor",
    "vendor",
    "vendored",
    "third_party",
    "third-party",
];

/// Whether a root-relative path sits under a vendored-code directory.
fn in_vendored_code(rel: &str) -> bool {
    let mut parts = rel.split('/');
    parts.next_back();
    parts.any(|d| VENDOR_DIRS.contains(&d))
}

fn compile_set(patterns: &[&str]) -> RegexSet {
    RegexSetBuilder::new(patterns)
        .size_limit(512 << 20)
        .build()
        .expect("patterns compiled individually before")
}

/// All import patterns of one ecosystem as a single set, so a file is scanned once for
/// every package instead of once per package pattern.
struct ImportSet {
    set: RegexSet,
    /// Pattern index -> index in `RuleSet::packages`.
    owner: Vec<usize>,
    /// The patterns themselves, to check where a match starts.
    res: Vec<Regex>,
}

impl ImportSet {
    fn new(rules: &RuleSet, eco: Ecosystem) -> Self {
        let mut patterns = Vec::new();
        let mut owner = Vec::new();
        let mut res = Vec::new();
        for (i, r) in rules.packages.iter().enumerate() {
            if r.ecosystem == eco {
                for re in &r.imports {
                    patterns.push(re.as_str());
                    owner.push(i);
                    res.push(re.clone());
                }
            }
        }
        Self {
            set: compile_set(&patterns),
            owner,
            res,
        }
    }
}

struct Prepared {
    py: ImportSet,
    ts: ImportSet,
}

impl Prepared {
    fn new(rules: &RuleSet) -> Self {
        Self {
            py: ImportSet::new(rules, Ecosystem::Pypi),
            ts: ImportSet::new(rules, Ecosystem::Npm),
        }
    }
}

/// Source files larger than this are skipped (minified bundles, generated code).
const MAX_SOURCE_BYTES: u64 = 2 * 1024 * 1024;
/// Notebooks carry big outputs, but only their code cells are read.
const MAX_NOTEBOOK_BYTES: u64 = 32 * 1024 * 1024;
/// A file with more distinct model ids than this is a catalogue, not usage.
const MAX_MODELS_PER_FILE: usize = 25;
/// Lockfiles can be large.
const MAX_PACKAGE_FILE_BYTES: u64 = 64 * 1024 * 1024;

type Files = BTreeSet<String>;
/// (provider, id, status, version, via)
type ModelKey = (String, String, ModelStatus, Option<String>, Option<String>);

#[derive(Default)]
struct Acc {
    usage: BTreeMap<String, Files>,
    packages: Vec<(String, PackageRef)>,
    models: BTreeMap<ModelKey, Files>,
    guardrails: BTreeMap<(String, String, Option<String>, Option<String>), Files>,
    settings: BTreeMap<(String, String, String, Option<String>), Files>,
    env: BTreeMap<(String, String), Files>,
    tools: Vec<Tool>,
    mcp: Vec<Mcp>,
    prompts: Vec<Prompt>,
    files: BTreeMap<String, AiFile>,
}

/// Scans `root` with `rules`. Test code (see [`is_test_entry`]) is skipped unless `include_tests`.
pub fn scan(root: &Path, rules: &RuleSet, include_tests: bool) -> Result<Lock> {
    if !root.is_dir() {
        return Err(Error::invalid(
            root.display().to_string(),
            "not a directory",
        ));
    }
    let mut paths = Vec::new();
    let walker = ignore::WalkBuilder::new(root)
        .hidden(false)
        .require_git(false)
        // Results must not depend on the machine: no global, parent or per-clone ignore files.
        .git_global(false)
        .git_exclude(false)
        .parents(false)
        .filter_entry(|e| !(e.file_type().is_some_and(|t| t.is_dir()) && skipped_dir(e.path())))
        .build();
    for entry in walker {
        let entry = entry.map_err(|e| Error::invalid(root.display().to_string(), e.to_string()))?;
        if entry.file_type().is_some_and(|t| t.is_file()) {
            paths.push(entry.into_path());
        }
    }
    paths.sort();

    let mut acc = Acc::default();
    let prepared = Prepared::new(rules);
    for path in &paths {
        let Some(rel) = relative(root, path) else {
            eprintln!(
                "warning: skipped {}: path is not valid UTF-8",
                path.display()
            );
            continue;
        };
        file(&mut acc, rules, &prepared, root, path, &rel, include_tests)?;
    }
    Ok(assemble(acc, rules))
}

fn relative(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let parts: Option<Vec<&str>> = rel.components().map(|c| c.as_os_str().to_str()).collect();
    Some(parts?.join("/"))
}

fn read_text(path: &Path, limit: u64) -> Option<String> {
    let skip = |reason: &str| eprintln!("warning: skipped {}: {reason}", path.display());
    let meta = fs::metadata(path).ok()?;
    if meta.len() > limit {
        skip("larger than the size limit");
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let text = String::from_utf8(bytes).ok();
    if text.is_none() {
        skip("not valid UTF-8");
    }
    text
}

/// Some(true): example env file (names only). Some(false): real env file, never read.
fn is_env_file(name: &str) -> Option<bool> {
    let example = ["example", "sample", "template", "dist", "defaults"]
        .iter()
        .any(|k| name.ends_with(&format!(".env.{k}")));
    (example || name == ".env" || name.starts_with(".env.") || name.ends_with(".env"))
        .then_some(example)
}

fn file(
    acc: &mut Acc,
    rules: &RuleSet,
    prepared: &Prepared,
    root: &Path,
    path: &Path,
    rel: &str,
    include_tests: bool,
) -> Result<()> {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    if let Some(example) = is_env_file(name) {
        if example && let Some(text) = read_text(path, MAX_SOURCE_BYTES) {
            env_names_in_env_file(acc, rules, rel, &text);
        }
        return Ok(());
    }
    if packages::is_package_file(name)
        && let Some(text) = read_text(path, MAX_PACKAGE_FILE_BYTES)
    {
        for p in packages::parse(name, &text) {
            acc.packages.push((rel.to_owned(), p));
        }
    }
    let matches = rules.file_globs.matches(rel);
    if let Some(&i) = matches.first() {
        let rule = &rules.files[i];
        let dir_rel = rel.rsplit_once('/').map_or("", |(d, _)| d);
        // A root-level SKILL.md would fingerprint the whole project: hash just the file.
        if rule.directory && !dir_rel.is_empty() {
            if !acc.files.contains_key(dir_rel) {
                let (digest, _) = fingerprint(&root.join(dir_rel))?;
                acc.files.insert(
                    dir_rel.to_owned(),
                    AiFile {
                        path: dir_rel.to_owned(),
                        kind: rule.kind.clone(),
                        sha256: digest,
                    },
                );
            }
        } else if let Ok(bytes) = fs::read(path) {
            acc.files.insert(
                rel.to_owned(),
                AiFile {
                    path: rel.to_owned(),
                    kind: rule.kind.clone(),
                    sha256: sha256_text(&bytes),
                },
            );
            if rule.kind == "mcp-config"
                && let Ok(text) = String::from_utf8(bytes)
            {
                mcp_config(acc, rel, &text);
            }
        }
    }
    let is_config = matches
        .first()
        .is_some_and(|&i| rules.files[i].kind == "agent-config");
    if (is_config || config::litellm_candidate(name))
        && let Some(text) = read_text(path, MAX_SOURCE_BYTES)
        && let Some(facts) = config::parse(rel, &text)
    {
        if !is_config {
            acc.files.insert(
                rel.to_owned(),
                AiFile {
                    path: rel.to_owned(),
                    kind: "agent-config".to_owned(),
                    sha256: sha256_text(text.as_bytes()),
                },
            );
        }
        apply_config(acc, rules, rel, facts);
    }
    let ext = name.rsplit_once('.').map_or("", |(_, e)| e);
    let lang = match ext {
        "py" | "pyi" | "ipynb" => Some(Language::Python),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "mts" | "cts"
            if !name.ends_with(".min.js") && !name.ends_with(".d.ts") =>
        {
            Some(Language::Typescript)
        }
        _ => None,
    };
    // Test exclusion applies to source code only, never to AI files, MCP configs or manifests.
    // Vendored code is skipped the same way, but even with `--include-tests`.
    let test_code = (!include_tests && in_test_code(rel)) || in_vendored_code(rel);
    if let Some(lang) = lang.filter(|_| !test_code) {
        let limit = if ext == "ipynb" {
            MAX_NOTEBOOK_BYTES
        } else {
            MAX_SOURCE_BYTES
        };
        if let Some(text) = read_text(path, limit) {
            let text = if ext == "ipynb" {
                notebook_code(&text)
            } else {
                text
            };
            source(acc, rules, prepared, rel, &text, lang);
        }
    } else if lang.is_none()
        && (name.starts_with("docker-compose")
            || name.starts_with("compose.")
            || name == "Dockerfile")
        && let Some(text) = read_text(path, MAX_SOURCE_BYTES)
    {
        env_names_in_text(acc, rules, rel, &text);
    }
    Ok(())
}

/// Records what a known AI config file says with the same sections the code scan uses.
fn apply_config(acc: &mut Acc, rules: &RuleSet, rel: &str, facts: config::Facts) {
    for m in facts.models {
        let raw = m.raw.trim();
        if raw.is_empty() || raw.len() >= 200 {
            continue;
        }
        let key = if let Some(var) = config::env_ref(raw) {
            (
                "unknown".to_owned(),
                format!("env:{var}"),
                ModelStatus::Dynamic,
                None,
                None,
            )
        } else if let Some(k) = rules.model(raw) {
            let status = if k.pinned {
                ModelStatus::Pinned
            } else {
                ModelStatus::Alias
            };
            (k.provider, k.id, status, k.version, k.via)
        } else {
            // Unknown id under a known `model` key: the format may still name the provider.
            (
                m.provider.unwrap_or_else(|| "unknown".to_owned()),
                m.id,
                ModelStatus::Alias,
                None,
                None,
            )
        };
        insert(&mut acc.models, key, rel);
    }
    for (kind, name, raw) in facts.settings {
        let (value, provider) = if kind == "endpoint" {
            endpoint(rules, &raw)
        } else {
            (raw, None)
        };
        insert(
            &mut acc.settings,
            (kind.to_owned(), name.to_owned(), value, provider),
            rel,
        );
    }
    for name in facts.env {
        let provider = rules.env_provider(&name).unwrap_or("unknown").to_owned();
        insert(&mut acc.env, (name, provider), rel);
    }
    acc.mcp.extend(facts.mcp);
}

fn notebook_code(text: &str) -> String {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return String::new();
    };
    let mut out = String::new();
    for cell in doc
        .get("cells")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if cell.get("cell_type").and_then(Value::as_str) != Some("code") {
            continue;
        }
        match cell.get("source") {
            Some(Value::String(s)) => out.push_str(s),
            Some(Value::Array(lines)) => lines
                .iter()
                .filter_map(Value::as_str)
                .for_each(|l| out.push_str(l)),
            _ => {}
        }
        out.push('\n');
    }
    out
}

fn insert<K: Ord>(map: &mut BTreeMap<K, Files>, key: K, rel: &str) {
    map.entry(key).or_default().insert(rel.to_owned());
}

fn env_names_in_env_file(acc: &mut Acc, rules: &RuleSet, rel: &str, text: &str) {
    for line in text.lines() {
        let line = line.trim_start().trim_start_matches("export ").trim_start();
        let Some((name, _value)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if let Some(provider) = rules.env_provider(name) {
            insert(&mut acc.env, (name.to_owned(), provider.to_owned()), rel);
        }
    }
}

static ENV_WORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Z][A-Z0-9_]{2,}\b").expect("valid regex"));

fn env_names_in_text(acc: &mut Acc, rules: &RuleSet, rel: &str, text: &str) {
    for m in ENV_WORD.find_iter(text) {
        if let Some(provider) = rules.env_provider(m.as_str()) {
            insert(
                &mut acc.env,
                (m.as_str().to_owned(), provider.to_owned()),
                rel,
            );
        }
    }
}

fn eco_of(lang: Language) -> Ecosystem {
    if lang == Language::Python {
        Ecosystem::Pypi
    } else {
        Ecosystem::Npm
    }
}

/// Records the model ids among the literals; a catalogue (too many ids) is recorded as a file.
/// Returns whether models were recorded.
const NUM: &str = r"-?\d[\d_]*(?:\.\d+)?(?:[eE][-+]?\d+)?";
/// What follows a literal used as a key: `: 0.1`, `: (0.1, 0.4)`.
static TABLE_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"^\s*:\s*(?:{NUM}|[(\[]\s*{NUM}(?:\s*,\s*{NUM})*\s*,?\s*[)\]])\s*(?:[,}})\]\n]|$)"
    ))
    .expect("valid regex")
});
/// What follows the literal in a `("model", 200_000)` tuple.
static TABLE_TUPLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"^\s*,\s*{NUM}(?:\s*,\s*{NUM})*\s*[)\]]")).expect("valid regex")
});

/// A model literal that only keys a pricing or context-size table (`"gpt-4.1": (0.1, 0.4)`,
/// `("claude-sonnet-4", 200_000)`) names no model the project calls.
/// shortcut: values must be plain numbers; a table of objects still counts, upgrade if seen.
fn is_table_key(lexed: &Lexed, lit: &Literal) -> bool {
    let rest = &lexed.code[lit.end..];
    if TABLE_VALUE.is_match(rest) {
        return true;
    }
    let before = lexed.code[..lit.start].trim_end();
    if !TABLE_TUPLE.is_match(rest) {
        return false;
    }
    match before.strip_suffix('(') {
        // `f("gpt-4o", 0.2)` is a call, `x = ("gpt-4o", 8192)` a tuple.
        Some(b) => !b
            .trim_end()
            .ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | ')' | ']')),
        None => before.ends_with('['),
    }
}

fn models_in(acc: &mut Acc, rules: &RuleSet, rel: &str, text: &str, lexed: &Lexed) -> bool {
    let mut found: BTreeSet<ModelKey> = BTreeSet::new();
    for lit in lexed
        .literals
        .iter()
        .filter(|l| !l.template && l.text.len() < 200)
        .filter(|l| !is_table_key(lexed, l))
    {
        if let Some(m) = rules.model(&lit.text) {
            let status = if m.pinned {
                ModelStatus::Pinned
            } else {
                ModelStatus::Alias
            };
            found.insert((m.provider, m.id, status, m.version, m.via));
        }
    }
    if found.len() > MAX_MODELS_PER_FILE {
        // A catalogue lists every model of a provider: keep its hash, not its ids.
        acc.files.entry(rel.to_owned()).or_insert_with(|| AiFile {
            path: rel.to_owned(),
            kind: "model-catalog".to_owned(),
            sha256: sha256_text(text.as_bytes()),
        });
        false
    } else {
        let any = !found.is_empty();
        for key in found {
            insert(&mut acc.models, key, rel);
        }
        any
    }
}

fn source(
    acc: &mut Acc,
    rules: &RuleSet,
    prepared: &Prepared,
    rel: &str,
    text: &str,
    lang: Language,
) {
    // Windows line endings would break `$` anchors and change declaration hashes.
    let text = text.replace("\r\n", "\n");
    let lexed = lex(&text, lang);
    let code = &lexed.code;
    let mut ai = false;
    let imports = if eco_of(lang) == Ecosystem::Pypi {
        &prepared.py
    } else {
        &prepared.ts
    };
    for p in &imports.set.matches(code) {
        if imports.res[p]
            .find_iter(code)
            .all(|m| in_literal(&lexed, m.start()))
        {
            continue;
        }
        insert(
            &mut acc.usage,
            rules.packages[imports.owner[p]].id.clone(),
            rel,
        );
        ai = true;
    }
    ai |= models_in(acc, rules, rel, &text, &lexed);
    for r in rules
        .dynamic_models
        .iter()
        .filter(|r| r.language.applies_to(lang))
    {
        for c in r.pattern.captures_iter(code) {
            let source = c.name("source").map_or("runtime", |m| m.as_str());
            let key = (
                "unknown".to_owned(),
                format!("env:{source}"),
                ModelStatus::Dynamic,
                None,
                None,
            );
            insert(&mut acc.models, key, rel);
            ai = true;
        }
    }
    for g in rules
        .guardrails
        .iter()
        .filter(|g| g.language.applies_to(lang))
    {
        for re in &g.patterns {
            for c in re.captures_iter(code) {
                if in_literal(&lexed, c.get(0).expect("group 0").start()) {
                    continue;
                }
                let group = |n: &str| {
                    c.name(n)
                        .map(|m| m.as_str().trim_matches(['"', '\'']).to_owned())
                };
                let key = (
                    g.id.clone(),
                    g.name.clone(),
                    group("identifier"),
                    group("version"),
                );
                insert(&mut acc.guardrails, key, rel);
                ai = true;
            }
        }
    }
    env_in_code(acc, rules, rel, code);
    if ai {
        settings(acc, rules, rel, &lexed, lang);
    }
    let mut helpers = None;
    for t in rules.tools.iter().filter(|t| t.language.applies_to(lang)) {
        for c in t.pattern.captures_iter(code) {
            let whole = c.get(0).expect("group 0");
            if in_literal(&lexed, whole.start()) {
                continue;
            }
            let named = c
                .name("name")
                .map(|m| m.as_str().to_owned())
                .filter(|n| !KEYWORDS.contains(&n.as_str()));
            let helpers = helpers.get_or_insert_with(|| Helpers::new(rules, &lexed, lang));
            let tool = if lang == Language::Python {
                python_match(&lexed, &t.id, whole.start(), whole.end())
            } else {
                ts_tool(helpers, whole.start(), whole.end(), named)
            };
            if let Some((name, params, sha256, bodies)) = tool {
                let bodies = helpers.reachable(bodies);
                let found = capabilities(rules, &lexed, &bodies, &helpers.aliases, lang);
                acc.tools.push(Tool {
                    capabilities: found.keys().cloned().collect(),
                    // A notebook's extracted code does not share line numbers with its file.
                    capability_lines: if rel.ends_with(".ipynb") {
                        BTreeMap::new()
                    } else {
                        found
                    },
                    file: rel.to_owned(),
                    name,
                    rule: t.id.clone(),
                    params,
                    sha256,
                });
            }
        }
    }
    for r in rules
        .mcp_code
        .iter()
        .filter(|r| r.language.applies_to(lang))
    {
        for c in r.pattern.captures_iter(code) {
            let whole = c.get(0).expect("group 0");
            if in_literal(&lexed, whole.start()) {
                continue;
            }
            let url = c.name("url").map(|m| sanitize_url(m.as_str()));
            let command = c
                .name("command")
                .map(|m| with_args(&lexed, m.as_str(), whole.end()));
            let (package, version) = command.as_deref().map(launch_package).unwrap_or_default();
            let mut name = mcp_name(&lexed, whole.start(), whole.end(), &r.id);
            if GENERIC_MCP_NAMES.contains(&name.as_str()) {
                name = url
                    .as_deref()
                    .and_then(url_label)
                    .or_else(|| package.clone())
                    .unwrap_or_else(|| r.id.clone());
            }
            acc.mcp.push(Mcp {
                file: rel.to_owned(),
                name,
                transport: c.name("transport").map(|m| m.as_str().to_lowercase()),
                command: command.map(|cmd| redact_args(&cmd)),
                url,
                package,
                version,
                env: vec![],
            });
        }
    }
    for r in rules.prompts.iter().filter(|r| r.language.applies_to(lang)) {
        for m in r.pattern.find_iter(code) {
            if in_literal(&lexed, m.start()) {
                continue;
            }
            if let Some(lit) = lexed.literal_at(m.end()) {
                acc.prompts.push(Prompt {
                    file: rel.to_owned(),
                    rule: r.id.clone(),
                    sha256: sha256_text(lit.text.as_bytes()),
                    template: lit.template,
                });
            }
        }
    }
}

/// What a tool declaration yields: name, params, declaration hash and the byte ranges of
/// the code that implements it (empty when it cannot be found in this file).
type Found = (String, Vec<String>, String, Vec<Range>);
type Range = (usize, usize);

/// Capabilities whose patterns match inside `bodies`, outside string literals, each with the
/// 1-based line of its first match.
fn capabilities(
    rules: &RuleSet,
    lexed: &Lexed,
    bodies: &[Range],
    aliases: &Aliases,
    lang: Language,
) -> BTreeMap<String, usize> {
    let bodies: Vec<Body> = bodies
        .iter()
        .map(|&range| Body::new(lexed, range, aliases))
        .collect();
    let mut out = BTreeMap::new();
    for c in &rules.capabilities {
        let at = {
            let (patterns, requires) = if lang == Language::Python {
                (&c.python, &c.requires_python)
            } else {
                (&c.typescript, &c.requires_typescript)
            };
            if let Some(re) = requires
                && !re
                    .find_iter(&lexed.code)
                    .any(|m| !in_literal(lexed, m.start()))
            {
                continue;
            }
            bodies.iter().find_map(|body| {
                patterns.iter().find_map(|re| {
                    re.find_iter(&body.text).find_map(|m| {
                        // A pattern may consume the character before the call: judge the call.
                        let word = m
                            .as_str()
                            .find(|ch: char| ch.is_alphanumeric() || matches!(ch, '.' | '_'))
                            .unwrap_or(0);
                        let at = body.original(m.start() + word);
                        (!in_literal(lexed, at)).then_some(at)
                    })
                })
            })
        };
        if let Some(at) = at {
            let line = lexed.code[..at].matches('\n').count() + 1;
            out.entry(c.name.clone()).or_insert(line);
        }
    }
    out
}

/// Local name -> what the capability patterns call it (`sp` -> `subprocess`,
/// `run` -> `subprocess.run`), from the imports of one file.
type Aliases = HashMap<String, String>;

static PY_FROM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)(?:^|[;:])[ \t]*from[ \t]+([\w.]+)[ \t]+import\b[ \t]*(\([^)]*\)|(?:\\\r?\n|[^\n;])+)",
    )
    .expect("valid regex")
});
static PY_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(?:^|[;:])[ \t]*import[ \t]+((?:\\\r?\n|[^\n;])+)").expect("valid regex")
});
static TS_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bimport\s+([\w$\s,*{}]+?)\s*\bfrom\s*["']([^"'\n]+)["']"#).expect("valid regex")
});
/// `const x = require("m")`, `const { a: b } = await import("m")`, `import x = require("m")`.
static TS_REQUIRE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:const|let|var|import)\s+(\{[^{}=]*\}|[A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*(?:await\s+)?(?:require|import)\s*\(\s*["']([^"'\n]+)["']\s*\)"#,
    )
    .expect("valid regex")
});

/// `a`, `a as b`, `a: b` -> (imported, local).
fn imported(item: &str) -> (&str, &str) {
    let item = item.trim_matches(|c: char| c.is_whitespace() || "()\\".contains(c));
    let item = item.strip_prefix("type ").unwrap_or(item);
    let mut words = item
        .split(|c: char| c.is_whitespace() || c == ':')
        .filter(|w| !w.is_empty() && *w != "\\");
    let name = words.next().unwrap_or_default();
    (name, words.find(|w| *w != "as").unwrap_or(name))
}

/// The imported names of the modules the rules list; imports are never followed to a file.
fn aliases(rules: &RuleSet, lexed: &Lexed, lang: Language) -> Aliases {
    let mut out = Aliases::new();
    let mut add = |local: &str, full: String| {
        if !local.is_empty() && local != full {
            out.insert(local.to_owned(), full);
        }
    };
    let member = |canon: &str, name: &str| match canon {
        "" => name.to_owned(),
        _ => format!("{canon}.{name}"),
    };
    let code = lexed.code.as_str();
    let real = |c: &regex::Captures| {
        let m = c.get(0).expect("group 0");
        // The match may start at the `;` or `:` before the keyword.
        let skip = m.len() - m.as_str().trim_start_matches([';', ':', ' ', '\t']).len();
        !in_literal(lexed, m.start() + skip)
    };
    if lang == Language::Python {
        let modules = &rules.module_aliases.python;
        // `urllib.request` -> the canonical name of `urllib`, then `.request`.
        let canonical = |module: &str| {
            let (root, rest) = module.split_at(module.find('.').unwrap_or(module.len()));
            modules.get(root).map(|c| (c.clone(), rest.to_owned()))
        };
        for c in PY_FROM.captures_iter(code).filter(real) {
            if let Some((canon, rest)) = canonical(&c[1]) {
                for (name, local) in c[2].split(',').map(imported) {
                    add(local, member(&format!("{canon}{rest}"), name));
                }
            }
        }
        for c in PY_IMPORT.captures_iter(code).filter(real) {
            for (module, local) in c[1].split(',').map(imported) {
                if module != local
                    && let Some((canon, rest)) = canonical(module)
                    && !canon.is_empty()
                {
                    add(local, format!("{canon}{rest}"));
                } else if module == "builtins" && module != local {
                    add(local, module.to_owned());
                }
            }
        }
    } else {
        let imports = TS_IMPORT
            .captures_iter(code)
            .chain(TS_REQUIRE.captures_iter(code));
        for c in imports.filter(real) {
            let module = c[2].strip_prefix("node:").unwrap_or(&c[2]);
            let Some(canon) = rules.module_aliases.typescript.get(module) else {
                continue;
            };
            let clause = &c[1];
            let (outside, inside) = match clause.split_once('{') {
                Some((before, rest)) => (before, rest.split('}').next().unwrap_or_default()),
                None => (clause, ""),
            };
            for (name, local) in outside.split(',').map(imported) {
                // `x`, `* as x`: the whole module.
                if !name.is_empty() && name != "type" {
                    add(local, canon.clone());
                }
            }
            for (name, local) in inside.split(',').map(imported) {
                if name == "default" {
                    add(local, canon.clone());
                } else {
                    add(local, member(canon, name));
                }
            }
        }
    }
    out
}

static IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9_$]+").expect("valid regex"));

/// One body as the capability patterns read it: aliases replaced by their canonical names.
struct Body<'a> {
    text: Cow<'a, str>,
    start: usize,
    /// Replacements: range in `text`, then the offsets of the replaced name in the file.
    replaced: Vec<(Range, Range)>,
}

impl<'a> Body<'a> {
    fn new(lexed: &'a Lexed, (start, end): Range, aliases: &Aliases) -> Self {
        let code = &lexed.code[start..end];
        let mut text = String::new();
        let mut replaced = Vec::new();
        let mut done = 0;
        if !aliases.is_empty() {
            for m in IDENTIFIER.find_iter(code) {
                let Some(full) = aliases.get(m.as_str()) else {
                    continue;
                };
                // `x.run` is a member of `x`, not the imported `run`.
                if code[..m.start()].trim_end().ends_with('.')
                    || in_literal(lexed, start + m.start())
                {
                    continue;
                }
                text.push_str(&code[done..m.start()]);
                let at = text.len();
                text.push_str(full);
                replaced.push(((at, text.len()), (start + m.start(), start + m.end())));
                done = m.end();
            }
        }
        let text = if replaced.is_empty() {
            Cow::Borrowed(code)
        } else {
            text.push_str(&code[done..]);
            Cow::Owned(text)
        };
        Self {
            text,
            start,
            replaced,
        }
    }

    /// Offset in the file of the offset `pos` of `text`.
    fn original(&self, pos: usize) -> usize {
        let i = self.replaced.partition_point(|r| r.0.0 <= pos);
        match i.checked_sub(1).map(|i| self.replaced[i]) {
            None => self.start + pos,
            Some(((_, end), (from, _))) if pos < end => from,
            Some(((_, end), (_, to))) => to + (pos - end),
        }
    }
}

/// How many calls deep a tool body is followed into functions of its own file.
const HELPER_DEPTH: usize = 3;

static CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([A-Za-z_$][\w$]*)\s*(?:<[^<>()]*>)?\(").expect("valid regex"));
static PY_ANY_DEF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([ \t]*)(?:(?:async\s+)?def\s+([A-Za-z_]\w*)\s*(\()|class\s)")
        .expect("valid regex")
});
/// The start of a `function name` or `const name` declaration.
static TS_DECLARED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(?P<function>function)(?:\s*\*\s*|\s+)|(?:const|let|var)\s+)(?P<name>[A-Za-z_$][\w$]*)",
    )
    .expect("valid regex")
});
/// What follows the name when it declares a function: its parameter list, or a value.
static TS_PARAMS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:<[^()]*>)?(?P<open>\()(?:$|[^>=])").expect("valid regex"));
static TS_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?::(?:[^=;]|=>)*)?=(?P<value>)(?:$|[^>=])").expect("valid regex")
});

/// Where the parameter list or the value of a TypeScript declaration starts.
#[derive(Clone, Copy)]
enum Declaration {
    Function(usize),
    Value(usize),
}
/// A class method (`async name(`) or a property holding an arrow (`name = async (`).
static TS_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*(?:(?:private|public|protected|static|async|override|readonly)\s+)*#?([A-Za-z_$][\w$]*)\s*(?:(?P<open>(?:<[^()]*>)?\()|(?P<value>=)\s*(?:async\s*)?(?:\(|[A-Za-z_$][\w$]*\s*=>))",
    )
    .expect("valid regex")
});

/// A function or method of the file: the offset of its `class` line (Python) and its body.
type Def = (Option<usize>, Range);

/// The functions and methods of one file, to follow the calls of a tool body. Textual: a
/// name defined twice where one is meant is not followed, and neither are imports.
struct Helpers<'a> {
    lexed: &'a Lexed,
    lang: Language,
    /// Python: every `def`. TypeScript: class methods.
    defs: HashMap<&'a str, Vec<Def>>,
    /// Python: offsets of the `def` names and their class, to know where a call sits.
    scopes: Vec<(usize, Option<usize>)>,
    /// TypeScript: functions and variables by name; `None` when declared more than once.
    declared: HashMap<&'a str, Option<Declaration>>,
    /// Their bodies, resolved on first call.
    functions: HashMap<&'a str, Option<Range>>,
    aliases: Aliases,
}

impl<'a> Helpers<'a> {
    fn new(rules: &RuleSet, lexed: &'a Lexed, lang: Language) -> Self {
        let mut out = Self {
            lexed,
            lang,
            defs: HashMap::new(),
            scopes: Vec::new(),
            declared: HashMap::new(),
            functions: HashMap::new(),
            aliases: aliases(rules, lexed, lang),
        };
        let code = lexed.code.as_str();
        if lang == Language::Python {
            // Open classes: (indent, offset).
            let mut classes: Vec<(usize, usize)> = Vec::new();
            for c in PY_ANY_DEF.captures_iter(code) {
                let whole = c.get(0).expect("group 0");
                if in_literal(lexed, whole.end() - 1) {
                    continue;
                }
                let indent = c[1].len();
                classes.retain(|&(i, _)| i < indent);
                let Some(name) = c.get(2) else {
                    classes.push((indent, whole.start()));
                    continue;
                };
                let class = classes.last().map(|&(_, at)| at);
                out.scopes.push((name.start(), class));
                if let Some(body) = py_body(lexed, c.get(3).expect("paren").start()) {
                    out.defs
                        .entry(name.as_str())
                        .or_default()
                        .push((class, body));
                }
            }
        } else {
            for c in TS_DECLARED.captures_iter(code) {
                let whole = c.get(0).expect("group 0");
                if in_literal(lexed, whole.start() + 1) {
                    continue;
                }
                let tail = &code[whole.end()..];
                let declaration = if c.name("function").is_some() {
                    TS_PARAMS.captures(tail).map(|t| {
                        Declaration::Function(whole.end() + t.name("open").expect("open").start())
                    })
                } else {
                    TS_VALUE.captures(tail).map(|t| {
                        Declaration::Value(whole.end() + t.name("value").expect("value").start())
                    })
                };
                if let Some(declaration) = declaration {
                    out.declared
                        .entry(c.name("name").expect("name").as_str())
                        .and_modify(|d| *d = None)
                        .or_insert(Some(declaration));
                }
            }
            for c in TS_METHOD.captures_iter(code) {
                let name = c.get(1).expect("name");
                if in_literal(lexed, name.start()) {
                    continue;
                }
                let body = if let Some(open) = c.name("open") {
                    // `name(x);` at the start of a line is a call, not a method.
                    closing(lexed, open.end() - 1)
                        .filter(|&end| code[end + 1..].trim_start().starts_with(['{', ':']))
                        .and_then(|_| ts_block(lexed, open.end() - 1))
                } else {
                    let from = c.name("value").expect("value").start();
                    Some((from, ts_expression_end(lexed, from)))
                };
                if let Some(body) = body {
                    out.defs
                        .entry(name.as_str())
                        .or_default()
                        .push((None, body));
                }
            }
        }
        out
    }

    /// Body of the TypeScript function called `name` declared once in this file (`function
    /// name(`, or a variable holding an arrow or function expression).
    fn function(&mut self, name: &str) -> Option<Range> {
        let lexed = self.lexed;
        let (&name, &declaration) = self.declared.get_key_value(name)?;
        *self
            .functions
            .entry(name)
            .or_insert_with(|| match declaration? {
                Declaration::Function(open) => ts_block(lexed, open),
                Declaration::Value(from) => {
                    let end = ts_expression_end(lexed, from);
                    let value = &lexed.code[from..end];
                    (value.contains("=>") || value.contains("function")).then_some((from, end))
                }
            })
    }

    /// Body of the function a call means: `own` for `self.name(` / `this.name(`.
    fn resolve(&mut self, name: &str, own: bool, at: usize) -> Option<Range> {
        if self.lang != Language::Python && !own {
            return self.function(name);
        }
        let all = self.defs.get(name)?;
        // A bare call means a function outside any class; `self.` one of the caller's class,
        // or else an inherited one that is the only method of that name.
        let class = if own && self.lang == Language::Python {
            let i = self.scopes.partition_point(|&(pos, _)| pos < at);
            self.scopes[..i].last().and_then(|s| s.1)
        } else {
            None
        };
        let mut found: Vec<&Def> = all.iter().filter(|d| d.0 == class).collect();
        if found.is_empty() && own {
            found = all.iter().filter(|d| d.0.is_some()).collect();
        }
        match found[..] {
            [d] => Some(d.1),
            _ => None,
        }
    }

    /// `bodies` plus the bodies of what they call, [`HELPER_DEPTH`] calls deep.
    fn reachable(&mut self, mut bodies: Vec<Range>) -> Vec<Range> {
        let lexed = self.lexed;
        let mut from = 0;
        let mut seen: HashSet<Range> = bodies.iter().copied().collect();
        for _ in 0..HELPER_DEPTH {
            let to = bodies.len();
            for i in from..to {
                let (a, b) = bodies[i];
                for c in CALL.captures_iter(&lexed.code[a..b]) {
                    let name = c.get(1).expect("name");
                    let at = a + name.start();
                    if in_literal(lexed, at) {
                        continue;
                    }
                    let before = lexed.code[..at].trim_end_matches('#').trim_end();
                    let own = match before.strip_suffix('.') {
                        Some(receiver) => {
                            let receiver = receiver.trim_end();
                            let word = &receiver[rfind_end(receiver, |c| {
                                !(c.is_alphanumeric() || matches!(c, '_' | '$' | '.'))
                            })..];
                            // `x.name(` is someone else's method.
                            if !matches!(word, "self" | "cls" | "this") {
                                continue;
                            }
                            true
                        }
                        None if before.ends_with("def") || before.ends_with("function") => continue,
                        None => false,
                    };
                    if let Some(body) = self.resolve(name.as_str(), own, at)
                        && seen.insert(body)
                    {
                        bodies.push(body);
                    }
                }
            }
            from = to;
        }
        bodies
    }
}

/// Body of the Python `def` whose parameter list opens at `open`: the rest of its line and
/// every following line indented deeper than the `def`.
fn py_body(lexed: &Lexed, open: usize) -> Option<Range> {
    let code = &lexed.code;
    let close = closing(lexed, open)?;
    let colon = close + code[close..].find(':')?;
    let line = code[..open].rfind('\n').map_or(0, |i| i + 1);
    let indent = code[line..].len() - code[line..].trim_start().len();
    let mut end = code[colon..]
        .find('\n')
        .map_or(code.len(), |i| colon + i + 1);
    for l in code[end..].split_inclusive('\n') {
        let t = l.trim_start();
        // Lines inside a string, and closing brackets, do not end the block.
        if !(t.is_empty()
            || l.len() - t.len() > indent
            || in_literal(lexed, end)
            || t.starts_with([')', ']', '}']))
        {
            break;
        }
        end += l.len();
    }
    Some((colon + 1, end))
}

/// Body of the only `def name(` of the file; two definitions would be a guess.
fn py_function_body(lexed: &Lexed, indent: &str, name: &str) -> Option<Range> {
    let re = Regex::new(&format!(
        r"(?m)^{indent}(?:async\s+)?def\s+{}\s*\(",
        regex::escape(name)
    ))
    .ok()?;
    let mut found = re
        .find_iter(&lexed.code)
        .filter(|m| !in_literal(lexed, m.end() - 1));
    let m = found.next()?;
    found
        .next()
        .is_none()
        .then(|| py_body(lexed, m.end() - 1))?
}

/// End of the TypeScript expression that starts at `from`: the first `;`, or line break that
/// does not continue it, outside brackets.
fn ts_expression_end(lexed: &Lexed, from: usize) -> usize {
    let code = &lexed.code;
    let b = code.as_bytes();
    let mut i = from;
    while i < b.len() {
        if let Ok(k) = lexed.literals.binary_search_by_key(&i, |l| l.start) {
            i = lexed.literals[k].end;
            continue;
        }
        match b[i] {
            b'(' | b'[' | b'{' => {
                i = closing(lexed, i).map_or(b.len(), |c| c + 1);
                continue;
            }
            b';' | b')' | b']' | b'}' => break,
            b'\n' => {
                let before = code[from..i].trim_end();
                let after = code[i..].trim_start();
                let continues = before.is_empty()
                    || before.ends_with(['=', '>', ',', '&', '|', '?', ':', '+'])
                    || after.starts_with(['.', '?', ':', '{', '=', '&', '|', '+']);
                if !continues {
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    i
}

/// The `{ ... }` body of the function whose parameter list opens at `open`.
fn ts_block(lexed: &Lexed, open: usize) -> Option<Range> {
    let code = &lexed.code;
    let close = closing(lexed, open)?;
    // The `{` of the body, not one inside a generic return type (`Promise<{ ok }>`).
    let mut angles = 0i32;
    let (at, _) = code[close..].char_indices().find(|&(_, ch)| {
        angles += i32::from(ch == '<') - i32::from(ch == '>');
        ch == '{' && angles <= 0
    })?;
    let mut brace = close + at;
    // `): { a: string } {`: the first braces are the return type.
    let end = closing(lexed, brace)?;
    let next = end + 1 + (code[end + 1..].len() - code[end + 1..].trim_start().len());
    if code[next..].starts_with('{') {
        brace = next;
    }
    Some((brace, closing(lexed, brace)? + 1))
}

static TS_REFERENCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[A-Za-z_$][\w$]*)$").expect("valid regex"));

/// Keys of a tool object that hold its implementation.
const TS_BODY_KEYS: &[&str] = &["execute", "func", "handler", "run"];

/// Code that implements a TS tool: the `execute`/`func`/`handler`/`run` entries of its object
/// and the function arguments of the call, following a name to a function of the same file.
fn ts_bodies(helpers: &mut Helpers, entries: &[Range], args: &[Range]) -> Vec<Range> {
    let code = &helpers.lexed.code;
    let mut out = Vec::new();
    let mut value = |a: usize, b: usize| {
        let text = code[a..b].trim();
        if TS_REFERENCE.is_match(text) {
            out.extend(helpers.function(text));
        } else if text.contains("=>") || text.starts_with("function") || text.starts_with("async ")
        {
            out.push((a, b));
        }
    };
    for &(a, b) in args {
        if !code[a..b].trim_start().starts_with('{') {
            value(a, b);
        }
    }
    let mut methods = Vec::new();
    for &(a, b) in entries {
        let text = code[a..b].trim_start();
        let method = text.strip_prefix("async ").unwrap_or(text).trim_start();
        let method = method.trim_start_matches('*');
        for key in TS_BODY_KEYS {
            let Some(rest) = method.strip_prefix(key).map(str::trim_start) else {
                continue;
            };
            if rest.starts_with(['(', '<']) {
                methods.push((a, b));
            } else if let Some(v) = rest.strip_prefix(':') {
                value(b - v.len(), b);
            } else if rest.trim_end().is_empty() {
                value(a, b);
            }
        }
    }
    out.extend(methods);
    out
}

/// Whether `pos` lies inside a string literal (docstrings, markdown samples), not at its opening quote.
fn in_literal(lexed: &Lexed, pos: usize) -> bool {
    let i = lexed.literals.partition_point(|l| l.start < pos);
    i > 0 && pos < lexed.literals[i - 1].end
}

/// Words a rule may capture as a "name" by accident (`if (x) { return tool({`).
const KEYWORDS: &[&str] = &[
    "if", "else", "for", "while", "return", "switch", "case", "try", "catch", "do", "function",
    "async", "await",
];

/// Parentheses that enclose `from..to`, innermost first (at most 3, 1500 bytes back).
fn enclosing_calls(lexed: &Lexed, from: usize, to: usize) -> Vec<(usize, usize)> {
    let b = lexed.code.as_bytes();
    let mut out = Vec::new();
    for i in (from.saturating_sub(1500)..to.min(b.len())).rev() {
        if b[i] == b'('
            && !in_literal(lexed, i)
            && let Some(c) = closing(lexed, i)
            && c >= to
        {
            out.push((i, c));
            if out.len() == 3 {
                break;
            }
        }
    }
    out
}

static MCP_LABEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["']?\b(?:name|server_label|serverLabel)["']?\s*[:=]\s*"#).expect("valid regex")
});
static ASSIGNED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*(?:export\s+)?(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*(?:await\s+|new\s+)?$",
    )
    .expect("valid regex")
});

/// Byte offset just past the last char matching `pred` (0 if none), always on a char boundary.
fn rfind_end(s: &str, pred: impl Fn(char) -> bool) -> usize {
    s.char_indices()
        .rev()
        .find(|&(_, c)| pred(c))
        .map_or(0, |(i, c)| i + c.len_utf8())
}

/// Name of an MCP server found in code: a `name`/`server_label` literal in the enclosing call,
/// else the variable the outermost call is assigned to, else the rule id.
/// shortcut: the variable may belong to a wrapping call (`agent = Agent(servers=[...])`).
fn mcp_name(lexed: &Lexed, start: usize, end: usize, rule_id: &str) -> String {
    let calls = enclosing_calls(lexed, start, end);
    for &(open, close) in &calls {
        for m in MCP_LABEL.find_iter(&lexed.code[open..close]) {
            if let Some(l) = lexed
                .literal_at(open + m.end())
                .filter(|l| !l.template && !l.text.is_empty())
            {
                return l.text.clone();
            }
        }
    }
    if let Some(&(open, _)) = calls.last().filter(|_| calls.len() < 3) {
        let code = &lexed.code;
        let callee = rfind_end(&code[..open], |c| {
            !(c.is_alphanumeric() || matches!(c, '_' | '$' | '.'))
        });
        let line = code[..callee].rfind('\n').map_or(0, |i| i + 1);
        if let Some(c) = ASSIGNED.captures(&code[line..callee]) {
            return c[1].to_owned();
        }
    }
    rule_id.to_owned()
}

/// Variable names that say nothing about the server: replaced by what the server is.
const GENERIC_MCP_NAMES: &[&str] = &[
    "transport",
    "server",
    "server_params",
    "params",
    "client",
    "session",
];

/// `host/last-path-segment` of a URL (just the host when there is no path).
fn url_label(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let rest = rest.split(['?', '#']).next()?.trim_end_matches('/');
    let (auth, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = auth.rsplit('@').next()?;
    let last = path.rsplit('/').next().unwrap_or("");
    match (host.is_empty(), last.is_empty()) {
        (true, _) => None,
        (false, true) => Some(host.to_owned()),
        (false, false) => Some(format!("{host}/{last}")),
    }
}

static ENV_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:os\.environ(?:\.get)?\s*[\[(]\s*|os\.getenv\(\s*|getenv\(\s*|process\.env\[\s*|Deno\.env\.get\(\s*|import\.meta\.env\[\s*)["']([A-Za-z_][A-Za-z0-9_]*)["']|(?:process\.env|import\.meta\.env)\.([A-Za-z_][A-Za-z0-9_]*)"#,
    )
    .expect("valid regex")
});

fn env_in_code(acc: &mut Acc, rules: &RuleSet, rel: &str, code: &str) {
    for c in ENV_CODE.captures_iter(code) {
        let name = c
            .get(1)
            .or_else(|| c.get(2))
            .expect("one group matches")
            .as_str();
        if let Some(provider) = rules.env_provider(name) {
            insert(&mut acc.env, (name.to_owned(), provider.to_owned()), rel);
        }
    }
}

/// Sanitized URL and the provider its host reveals. The host keeps its port: it tells Ollama
/// (11434) from an OTLP collector.
fn endpoint(rules: &RuleSet, raw: &str) -> (String, Option<String>) {
    let url = sanitize_url(raw);
    let host = url
        .split("://")
        .nth(1)
        .unwrap_or(&url)
        .split('/')
        .next()
        .unwrap_or_default();
    let provider = rules.host_provider(host).map(str::to_owned);
    (url, provider)
}

fn settings(acc: &mut Acc, rules: &RuleSet, rel: &str, lexed: &Lexed, lang: Language) {
    for s in rules
        .settings
        .iter()
        .filter(|s| s.language.applies_to(lang))
    {
        for c in s.pattern.captures_iter(&lexed.code) {
            if in_literal(lexed, c.get(0).expect("group 0").start()) {
                continue;
            }
            let Some(v) = c.name("value") else { continue };
            let raw = v.as_str().trim().trim_matches(['"', '\'', '`']);
            if raw.is_empty() || raw.contains("${") || raw.contains('{') && s.kind == "endpoint" {
                continue;
            }
            let (value, provider) = if s.kind == "endpoint" {
                let (url, provider) = endpoint(rules, raw);
                (url, provider)
            } else {
                (raw.to_owned(), None)
            };
            insert(
                &mut acc.settings,
                (s.kind.clone(), s.name.clone(), value, provider),
                rel,
            );
        }
    }
}

/// Removes user info, query string and fragment from a URL of any scheme.
#[must_use]
pub fn sanitize_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        // No scheme (`user:pw@proxy:8080/v1`): user info still goes, up to the last `@`.
        let (authority, tail) = url.split_at(url.find('/').unwrap_or(url.len()));
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let clean = format!("{host}{tail}");
        return clean
            .split(['?', '#'])
            .next()
            .unwrap_or_default()
            .to_owned();
    };
    // User info goes first: a password may itself contain `#` or `?`.
    let (authority, tail) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host_and_tail = format!(
        "{}{tail}",
        authority.rsplit_once('@').map_or(authority, |(_, h)| h)
    );
    let clean = host_and_tail.split(['?', '#']).next().unwrap_or_default();
    let clean = clean
        .split('/')
        .map(|seg| {
            if secret_segment(seg) {
                "<redacted>"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    format!("{scheme}://{clean}")
}

/// A URL path segment that is a key: known secret prefix, or a long alphanumeric token mixing
/// letters and digits. Placeholders (`[ID]`, `<your-key>`, `YOUR_KEY`) are left alone.
/// shortcut: tokens with `-`/`_` inside are not caught unless prefixed, to keep slugs.
fn secret_segment(seg: &str) -> bool {
    looks_like_secret(seg)
        || seg.len() >= 24
            && seg.bytes().all(|b| b.is_ascii_alphanumeric())
            && seg.bytes().any(|b| b.is_ascii_digit())
            && seg.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Whether a flag or variable name (`--api-key`, `OPENAI_API_KEY`) names a credential.
fn is_secretish_flag(flag: &str) -> bool {
    let f = flag
        .trim_matches(['\'', '"'])
        .trim_start_matches('-')
        .to_lowercase()
        .replace('-', "_");
    [
        "token",
        "secret",
        "passw",
        "apikey",
        "credential",
        "cookie",
        "bearer",
    ]
    .iter()
    .any(|k| f.contains(k))
        || f.split('_').any(|w| {
            matches!(w, "key" | "auth" | "pwd" | "dsn" | "pat")
                || w.starts_with("conn")
                || w.starts_with("auth")
        })
}

/// Whether an argument embeds a credential fragment (`Server=x;Password=y`).
fn has_secret_fragment(arg: &str) -> bool {
    let a = arg.to_lowercase();
    ["password=", "pwd=", "secret=", "token="]
        .iter()
        .any(|k| a.contains(k))
}

pub(crate) fn looks_like_secret(arg: &str) -> bool {
    [
        "sk-",
        "sk_",
        "ghp_",
        "gho_",
        "github_pat_",
        "xox",
        "AKIA",
        "AIza",
        "hf_",
        "glpat-",
    ]
    .iter()
    .any(|p| arg.starts_with(p))
}

/// Applies [`sanitize_url`] to a URL embedded in an argument (`--url=https://u:p@h/x`).
fn sanitize_embedded_url(arg: &str) -> String {
    let Some(i) = arg.find("://") else {
        return arg.to_owned();
    };
    let start = rfind_end(&arg[..i], |c| {
        !(c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'))
    });
    format!("{}{}", &arg[..start], sanitize_url(&arg[start..]))
}

/// What the next argument is, after a flag that takes a value.
#[derive(Clone, Copy, PartialEq)]
enum Next {
    Plain,
    /// Credential flag: the whole value goes.
    Secret,
    /// `-e NAME=value`: the name stays, the value goes.
    Env,
    /// `-H "Name: value"`: the header name stays, the value goes.
    Header,
    /// `-H Name:` split across args: the next arg is the value (and a scheme word has a token).
    HeaderScheme,
    /// The token that follows a scheme word (`Bearer`): swallowed.
    HeaderToken,
    /// Inside a quoted header value: swallowed up to the arg that closes the quote.
    HeaderQuoted(char),
}

const AUTH_SCHEMES: [&str; 3] = ["bearer", "basic", "token"];

/// Redacts one value according to `kind`; returns the text (None: swallowed) and what comes next.
fn redact_value(kind: Next, v: &str) -> (Option<String>, Next) {
    match kind {
        Next::Env => (
            Some(
                v.trim_matches(['\'', '"'])
                    .split_once('=')
                    .map_or_else(|| v.to_owned(), |(k, _)| format!("{k}=<redacted>")),
            ),
            Next::Plain,
        ),
        Next::Header => {
            let q = v.chars().next().filter(|c| matches!(c, '\'' | '"'));
            let body = q.map_or(v, |_| &v[1..]);
            let open = q.filter(|q| !body.ends_with(*q) || body.is_empty());
            let body = body.trim_end_matches(['\'', '"']);
            let after = |scheme_next: Next| open.map_or(scheme_next, Next::HeaderQuoted);
            match body.split_once(':') {
                Some((name, rest)) => {
                    let rest = rest.trim();
                    let next = if rest.is_empty() {
                        after(Next::HeaderScheme)
                    } else if AUTH_SCHEMES.contains(&rest.to_lowercase().as_str()) {
                        after(Next::HeaderToken)
                    } else {
                        after(Next::Plain)
                    };
                    (Some(format!("{name}: <redacted>")), next)
                }
                None => (Some("<redacted>".to_owned()), after(Next::Plain)),
            }
        }
        Next::HeaderScheme => {
            let scheme = AUTH_SCHEMES.contains(&v.to_lowercase().as_str());
            (
                None,
                if scheme {
                    Next::HeaderToken
                } else {
                    Next::Plain
                },
            )
        }
        Next::HeaderToken => (None, Next::Plain),
        Next::HeaderQuoted(q) => (
            None,
            if v.ends_with(q) {
                Next::Plain
            } else {
                Next::HeaderQuoted(q)
            },
        ),
        _ => (Some("<redacted>".to_owned()), Next::Plain),
    }
}

/// Replaces credentials in a command line with `<redacted>`: values of credential-like flags
/// and `NAME=value` pairs, env and header values, secret-looking tokens and URL user info.
#[must_use]
pub fn redact_args(cmd: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut next = Next::Plain;
    for raw in cmd.split_whitespace() {
        if next != Next::Plain {
            let (text, after) = redact_value(next, raw);
            out.extend(text);
            next = after;
            continue;
        }
        // Quotes around a whole argument (`'KEY=abc'`) must not hide its name.
        let arg = raw.trim_matches(['\'', '"']);
        let (flag, value) = arg
            .split_once('=')
            .map_or((arg, None), |(f, v)| (f, Some(v)));
        let kind = match flag {
            "-e" | "--env" => Next::Env,
            "-H" | "--header" => Next::Header,
            f if f.starts_with('-') && is_secretish_flag(f) => Next::Secret,
            _ => Next::Plain,
        };
        if flag.starts_with('-') && kind != Next::Plain {
            if let Some(v) = value {
                let (text, after) = redact_value(kind, v);
                out.extend(text.map(|t| format!("{flag}={t}")));
                next = after;
            } else {
                out.push(arg.to_owned());
                next = kind;
            }
        } else if !flag.starts_with('-') && value.is_some() && is_secretish_flag(flag) {
            out.push(format!("{flag}=<redacted>"));
        } else if !arg.starts_with('-') && looks_like_secret(arg) {
            out.push("<redacted>".to_owned());
        } else if has_secret_fragment(arg) {
            out.push(match value {
                Some(_) if flag.starts_with('-') => format!("{flag}=<redacted>"),
                _ => "<redacted>".to_owned(),
            });
        } else {
            out.push(sanitize_embedded_url(arg));
        }
    }
    out.join(" ")
}

/// Flags whose value is the package to run (`npx -p pkg`, `uvx --from pkg`).
const PACKAGE_FLAGS: &[&str] = &["-p", "--package", "--from"];
/// Other launcher flags that take a separate value, which is never the package.
const VALUE_FLAGS: &[&str] = &[
    "--registry",
    "--python",
    "--with",
    "--index-url",
    "--extra-index-url",
    "-c",
    "--call",
];
/// `docker run` flags that take a separate value; the others are boolean.
const DOCKER_VALUE_FLAGS: &[&str] = &[
    "-e",
    "--env",
    "--env-file",
    "-v",
    "--volume",
    "--mount",
    "--name",
    "--network",
    "--net",
    "-p",
    "--publish",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "--entrypoint",
    "-l",
    "--label",
    "--platform",
    "--add-host",
    "--cap-add",
    "-m",
    "--memory",
    "--restart",
    "-h",
    "--hostname",
];

/// Package and version launched by an MCP command (`npx -y pkg@1.2.3`, `uvx pkg==1.0`, `docker run img:tag`).
#[must_use]
pub fn launch_package(cmd: &str) -> (Option<String>, Option<String>) {
    // Never let a credential become the "package": resolve on the redacted command line.
    let (package, version) = launch_package_of(&redact_args(cmd));
    if package.as_deref().is_some_and(|p| p.contains("<redacted>")) {
        return (None, None);
    }
    (package, version)
}

fn launch_package_of(cmd: &str) -> (Option<String>, Option<String>) {
    let mut words = cmd.split_whitespace();
    let Some(first) = words.next() else {
        return (None, None);
    };
    let launcher = first
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(first)
        .trim_end_matches(".cmd")
        .trim_end_matches(".exe");
    let rest: Vec<&str> = words.collect();
    let is_uv = matches!(launcher, "uvx" | "uv");
    let pick = || {
        let mut i = 0;
        while i < rest.len() {
            let w = rest[i];
            if let Some((f, v)) = w.split_once('=')
                && PACKAGE_FLAGS.contains(&f)
            {
                return Some(v);
            }
            if PACKAGE_FLAGS.contains(&w) && !(is_uv && w == "-p") {
                return rest.get(i + 1).copied();
            }
            if w.starts_with('-') {
                i += 1 + usize::from(VALUE_FLAGS.contains(&w) || is_uv && w == "-p");
            } else if matches!(w, "dlx" | "run" | "exec" | "x" | "tool") {
                i += 1;
            } else {
                return Some(w);
            }
        }
        None
    };
    match launcher {
        "npx" | "bunx" | "pnpm" | "yarn" | "bun" | "pnpx" => {
            let Some(spec) = pick() else {
                return (None, None);
            };
            match spec.get(1..).and_then(|s| s.find('@')).map(|i| i + 1) {
                Some(at) => (Some(spec[..at].to_owned()), Some(spec[at + 1..].to_owned())),
                None => (Some(spec.to_owned()), None),
            }
        }
        "uvx" | "pipx" | "uv" => {
            let Some(spec) = pick() else {
                return (None, None);
            };
            for sep in ["==", "@"] {
                if let Some((n, v)) = spec.split_once(sep) {
                    return (Some(n.to_owned()), Some(v.to_owned()));
                }
            }
            (Some(spec.to_owned()), None)
        }
        "docker" | "podman" => {
            let args = rest
                .iter()
                .position(|w| *w == "run")
                .map_or(&rest[..], |i| &rest[i + 1..]);
            let mut i = 0;
            let mut image = None;
            while i < args.len() {
                let w = args[i];
                if w.starts_with('-') {
                    i += 1 + usize::from(DOCKER_VALUE_FLAGS.contains(&w));
                } else {
                    image = Some(w);
                    break;
                }
            }
            match image {
                Some(img) => match img
                    .split_once('@')
                    .or_else(|| img.rsplit_once(':').filter(|(_, t)| !t.contains('/')))
                {
                    Some((n, v)) => (Some(n.to_owned()), Some(v.to_owned())),
                    None => (Some(img.to_owned()), None),
                },
                None => (None, None),
            }
        }
        _ => (None, None),
    }
}

/// Removes commas that precede `}` or `]` outside strings.
fn strip_trailing_commas(code: &str) -> String {
    let chars: Vec<char> = code.chars().collect();
    let mut out = String::with_capacity(code.len());
    let (mut in_str, mut escaped) = (false, false);
    for (i, &c) in chars.iter().enumerate() {
        if in_str {
            in_str = c != '"' || escaped;
            escaped = c == '\\' && !escaped;
        } else if c == '"' {
            in_str = true;
        } else if c == ','
            && chars[i + 1..]
                .iter()
                .find(|n| !n.is_whitespace())
                .is_some_and(|n| matches!(n, '}' | ']'))
        {
            continue;
        }
        out.push(c);
    }
    out
}

/// JSONC: drops the BOM, blanks comments with the TypeScript lexer, then trailing commas.
pub(crate) fn parse_jsonc(text: &str) -> Option<Value> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let code = strip_trailing_commas(&lex(text, Language::Typescript).code);
    serde_json::from_str(&code).ok()
}

fn mcp_config(acc: &mut Acc, rel: &str, text: &str) {
    let Some(doc) = parse_jsonc(text) else {
        eprintln!("warning: skipped MCP servers in {rel}: not valid JSON");
        return;
    };
    let servers = ["mcpServers", "servers", "context_servers"]
        .iter()
        .find_map(|k| {
            doc.get(*k)
                .or_else(|| doc.get("mcp").and_then(|m| m.get(*k)))
        })
        .and_then(Value::as_object);
    for (name, s) in servers.into_iter().flatten() {
        let str_of = |k: &str| s.get(k).and_then(Value::as_str);
        let command = str_of("command").map(|c| {
            let args: Vec<&str> = s
                .get("args")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            join_command(c, args)
        });
        let url = str_of("url")
            .or_else(|| str_of("serverUrl"))
            .or_else(|| str_of("httpUrl"));
        let transport = str_of("type").or_else(|| str_of("transport"));
        let env = s
            .get("env")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(k, _)| k.clone())
            .collect();
        acc.mcp
            .push(mcp_entry(rel, name, command, url, transport, env));
    }
}

/// Builds an [`Mcp`] from the parts every config format shares. `command` is the joined
/// command line, `url` is sanitized here, `env` holds names only.
pub(crate) fn mcp_entry(
    rel: &str,
    name: &str,
    command: Option<String>,
    url: Option<&str>,
    transport: Option<&str>,
    mut env: Vec<String>,
) -> Mcp {
    let url = url.map(sanitize_url);
    let transport = transport.map(str::to_owned).or_else(|| {
        if command.is_some() {
            Some("stdio".to_owned())
        } else {
            url.as_ref().map(|_| "http".to_owned())
        }
    });
    let (package, version) = command.as_deref().map(launch_package).unwrap_or_default();
    env.retain(|n| crate::config::valid_name(n));
    env.sort();
    env.dedup();
    Mcp {
        file: rel.to_owned(),
        name: name.to_owned(),
        transport,
        command: command.map(|c| redact_args(&c)),
        url,
        package,
        version,
        env,
    }
}

/// Appends the literal items of an `args: [...]` / `args=[...]` list that follows a captured
/// command within the same call, so `command: "npx", args: ["-y", "pkg@1"]` becomes one command.
static ARGS_LIST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bargs["']?\s*[:=]\s*\["#).expect("valid regex"));

fn with_args(lexed: &Lexed, command: &str, from: usize) -> String {
    let window_end = (from + 400).min(lexed.code.len());
    let Some(window) = lexed.code.get(from..window_end) else {
        return command.to_owned();
    };
    let Some(m) = ARGS_LIST.find(window) else {
        return command.to_owned();
    };
    let open = from + m.end() - 1;
    let Some(close) = closing(lexed, open) else {
        return command.to_owned();
    };
    let args: Vec<&str> = lexed
        .literals
        .iter()
        .filter(|l| l.start > open && l.end <= close && !l.template)
        .map(|l| l.text.as_str())
        .collect();
    join_command(command, args)
}

/// Joins a command and its arguments; an argument with spaces is quoted so that
/// [`redact_args`] can tell where a multi-word value ends.
pub(crate) fn join_command<'a>(
    command: &'a str,
    args: impl IntoIterator<Item = &'a str>,
) -> String {
    std::iter::once(command)
        .chain(args)
        .map(|a| {
            if a.contains(char::is_whitespace) {
                format!("\"{a}\"")
            } else {
                a.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Index of the bracket that closes the one at `open`, skipping literals.
fn closing(lexed: &Lexed, open: usize) -> Option<usize> {
    let b = lexed.code.as_bytes();
    let mut depth = 0i32;
    let first = lexed.literals.partition_point(|l| l.end <= open);
    let mut lits = lexed.literals[first..].iter().peekable();
    let mut i = open;
    while i < b.len() {
        if let Some(l) = lits.peek()
            && i >= l.start
        {
            i = l.end.max(i + 1);
            lits.next();
            continue;
        }
        match b[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Splits `s` (the inside of a bracket) at top-level commas.
fn split_top(lexed: &Lexed, from: usize, to: usize) -> Vec<(usize, usize)> {
    let b = lexed.code.as_bytes();
    let mut parts = Vec::new();
    let mut start = from;
    let mut i = from;
    while i < to {
        if let Ok(k) = lexed.literals.binary_search_by_key(&i, |l| l.start) {
            i = lexed.literals[k].end;
            continue;
        }
        match b[i] {
            b'(' | b'[' | b'{' => {
                i = closing(lexed, i).map_or(to, |c| c + 1);
                continue;
            }
            b',' => {
                parts.push((start, i));
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if lexed.code[start..to].trim().is_empty() {
        parts
    } else {
        parts.push((start, to));
        parts
    }
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Offset of the first code after `from` once blank lines and further decorators are skipped.
fn after_decorators(lexed: &Lexed, from: usize) -> usize {
    let code = &lexed.code;
    let mut pos = from;
    loop {
        pos += code[pos..].len() - code[pos..].trim_start().len();
        if !code[pos..].starts_with('@') {
            return pos;
        }
        let line_end = code[pos..].find('\n').map_or(code.len(), |i| pos + i);
        let call = code[pos..line_end].find('(').map(|i| pos + i);
        pos = call
            .and_then(|open| closing(lexed, open))
            .map_or(line_end, |close| close + 1);
    }
}

static PY_DEF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(").expect("valid regex"));

/// Parameter names of the signature whose parentheses are at `open`..`close`; optional ones end in `?`.
fn py_params(lexed: &Lexed, open: usize, close: usize) -> Vec<String> {
    let mut params = Vec::new();
    for (i, (a, b)) in split_top(lexed, open + 1, close).into_iter().enumerate() {
        let p = lexed.code[a..b].trim();
        let name = p.split([':', '=']).next().unwrap_or("").trim();
        let annotation = p.split_once(':').map_or("", |(_, t)| t);
        if name.is_empty()
            || name.starts_with('*')
            || name == "/"
            || name == "self"
            || name == "cls"
            || name == "run_manager"
        {
            continue;
        }
        if i == 0
            && (annotation.contains("Context") || matches!(name, "ctx" | "context" | "run_context"))
        {
            continue;
        }
        params.push(if split_default(p) {
            format!("{name}?")
        } else {
            name.to_owned()
        });
    }
    params
}

fn python_tool(lexed: &Lexed, start: usize, end: usize, named: Option<String>) -> Option<Found> {
    let def_at = after_decorators(lexed, end);
    let c = PY_DEF.captures(&lexed.code[def_at..])?;
    let open = def_at + c.get(0)?.end() - 1;
    let close = closing(lexed, open)?;
    let colon = lexed.code[close..].find(':')? + close;
    let params = py_params(lexed, open, close);
    let doc = lexed
        .literal_at(colon + 1)
        .map(|l: &Literal| l.text.as_str())
        .unwrap_or_default();
    let decl = format!("{}\n{}", normalize_ws(&lexed.code[start..=colon]), doc);
    Some((
        named.unwrap_or_else(|| c[1].to_owned()),
        params,
        sha256_text(decl.as_bytes()),
        py_body(lexed, open).into_iter().collect(),
    ))
}

/// Dispatches a Python tool match: a class, a decorator, or a call (see [`python_call_tool`]).
fn python_match(lexed: &Lexed, id: &str, start: usize, end: usize) -> Option<Found> {
    let code = &lexed.code;
    let head = code[start..].trim_start();
    if head.starts_with("class") {
        return python_class_tool(lexed, start, end);
    }
    if !head.starts_with('@') {
        return python_call_tool(lexed, id, start, end);
    }
    // The pattern stops at the `(` of the decorator (or at the end of a bare one): the engine
    // balances the arguments, which may hold nested calls (`annotations=ToolAnnotations(...)`).
    let (end, name) = if code[..end].ends_with('(') {
        let close = closing(lexed, end - 1)?;
        if !code[close + 1..].split('\n').next()?.trim().is_empty() {
            return None;
        }
        (close + 1, arg_name(lexed, end - 1, close, true))
    } else {
        (end, None)
    };
    python_tool(lexed, start, end, name)
}

/// Value of the `name=` literal among the top-level arguments of `open..close`; with `positional`
/// a first argument that is a string literal counts too (`@tool("search")`).
fn arg_name(lexed: &Lexed, open: usize, close: usize, positional: bool) -> Option<String> {
    let literal = |a: usize| {
        lexed
            .literal_at(a)
            .filter(|l| !l.template && !l.text.is_empty())
            .map(|l| l.text.clone())
    };
    let parts = split_top(lexed, open + 1, close);
    for &(a, b) in &parts {
        if let Some(("name", at)) = kwarg(&lexed.code[a..b]) {
            return literal(a + at);
        }
    }
    let (a, b) = *parts.first()?;
    let text = lexed.code[a..b].trim_start();
    (positional && (text.starts_with('"') || text.starts_with('\'')))
        .then(|| literal(a))
        .flatten()
}

static PY_KWARG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*([A-Za-z_]\w*)\s*=").expect("valid regex"));

/// `(keyword, offset of the value)` of an argument written `keyword=value` (not `==`).
fn kwarg(arg: &str) -> Option<(&str, usize)> {
    let m = PY_KWARG.captures(arg)?;
    let end = m.get(0)?.end();
    (!arg[end..].starts_with('=')).then(|| (m.get(1).expect("group 1").as_str(), end))
}
/// `Tool` is only the LangChain / Pydantic AI / LlamaIndex one when the file imports it from there.
static PY_TOOL_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*from\s+(?:pydantic_ai|langchain\w*|llama_index)[\w.]*\s+import\s+(?:\([^)]*|[^\n(]*)\bTool\b",
    )
    .expect("valid regex")
});

/// A tool made by a call: `StructuredTool.from_function(func=f, name="x")`, `Tool(f, name="x")`,
/// `FunctionTool(f)`, or registered as `server.tool(...)(f)` (rule ids ending `-registration`).
/// The pattern ends at the `(`. Name: the top-level `name=` literal, else the function
/// (`func=`/`fn=`/first positional identifier). Params come from that function's `def` in the file.
fn python_call_tool(lexed: &Lexed, id: &str, start: usize, end: usize) -> Option<Found> {
    let code = &lexed.code;
    let start = start + (code[start..].len() - code[start..].trim_start().len());
    let line = code[..start].rfind('\n').map_or(0, |i| i + 1);
    // `class FunctionTool(` and `def Tool(` define the thing, they do not use it.
    if code[line..start].trim_end().ends_with("class")
        || code[line..start].trim_end().ends_with("def")
    {
        return None;
    }
    if id.ends_with("-imported") && (code[..start].ends_with('.') || !PY_TOOL_IMPORT.is_match(code))
    {
        return None;
    }
    let open = end - 1;
    let close = closing(lexed, open)?;
    let second = code[close + 1..].trim_start().starts_with('(').then(|| {
        let o = close + 1 + (code[close + 1..].len() - code[close + 1..].trim_start().len());
        closing(lexed, o).map(|c| (o, c))
    });
    let registration = id.ends_with("-registration");
    let (call_end, args) = match (registration, second.flatten()) {
        (true, None) => return None,
        (true, Some((o, c))) => (c + 1, split_top(lexed, o + 1, c)),
        (false, _) => (close + 1, split_top(lexed, open + 1, close)),
    };
    let mut func = None;
    let mut positional = None;
    // The function as written, to tell `self.search` from `other_module.search`.
    let mut written = [None, None];
    for &(a, b) in &args {
        let text = lexed.code[a..b].trim();
        let ident = |t: &str| {
            let t = t.trim();
            let ok = t
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.'))
                && t.chars()
                    .next()
                    .is_some_and(|c| c.is_alphabetic() || c == '_');
            ok.then(|| t.rsplit('.').next().unwrap_or(t).to_owned())
        };
        if let Some((key, at)) = kwarg(&lexed.code[a..b]) {
            if matches!(key, "func" | "fn") && func.is_none() {
                func = ident(&lexed.code[a + at..b]);
                written[0] = Some(lexed.code[a + at..b].trim());
            }
        } else if positional.is_none() {
            positional = Some(ident(text));
            written[1] = Some(text);
        }
    }
    let func = func.or(positional.flatten());
    // A `name=` that is not a string literal is dynamic: skip, as for TS tools.
    let has_name_kwarg = split_top(lexed, open + 1, close)
        .iter()
        .any(|&(a, b)| matches!(kwarg(&code[a..b]), Some(("name", _))));
    let literal_name = arg_name(lexed, open, close, false);
    if has_name_kwarg && literal_name.is_none() {
        return None;
    }
    let name = literal_name.or_else(|| func.clone())?;
    let params = func.and_then(|f| {
        // A registered function must be module-level: parameters and inner defs are dynamic.
        let indent = if registration { "" } else { r"[ \t]*" };
        let re = Regex::new(&format!(
            r"(?m)^{indent}(?:async\s+)?def\s+{}\s*\(",
            regex::escape(&f)
        ))
        .ok()?;
        let o = re.find(code)?.end() - 1;
        Some(py_params(lexed, o, closing(lexed, o)?))
    });
    if registration && params.is_none() {
        return None;
    }
    let params = params.unwrap_or_default();
    let body = written[0].or(written[1]).and_then(|w| {
        let local = w
            .strip_prefix("self.")
            .or_else(|| w.strip_prefix("cls."))
            .unwrap_or(w);
        let indent = if registration { "" } else { r"[ \t]*" };
        (!local.contains('.'))
            .then(|| py_function_body(lexed, indent, local))
            .flatten()
    });
    Some((
        name,
        params,
        sha256_text(normalize_ws(&code[start..call_end]).as_bytes()),
        body.into_iter().collect(),
    ))
}

static PY_CLASS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^class\s+([A-Za-z_]\w*)").expect("valid regex"));
static PY_ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(name|description|args_schema|input_model)\s*(?::[^=\n]+)?=\s*")
        .expect("valid regex")
});
static PY_RUN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:async\s+)?def\s+(?:_run|run|_arun)\s*\(").expect("valid regex")
});

/// Methods that implement a class tool; wider than [`PY_RUN`], which also gives the params.
static PY_BODY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:async\s+)?def\s+(?:_run|run|_arun|arun|execute|_execute)\s*\(")
        .expect("valid regex")
});

/// A class-based tool (`class X(BaseTool):`): `start..end` is the class header. The tool is
/// named by its `name` class attribute (else the class); params come from `_run`/`run`/`_arun`.
fn python_class_tool(lexed: &Lexed, start: usize, end: usize) -> Option<Found> {
    let code = &lexed.code;
    let header = &code[start..end];
    let class_indent = header.len() - header.trim_start().len();
    let class_name = PY_CLASS.captures(header.trim_start())?[1].to_owned();
    // Base and adapter classes are not tools: private ones, and abstract ones (`ABC` base).
    if class_name.starts_with('_')
        || header
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|w| w == "ABC")
    {
        return None;
    }
    // `class T(BaseTool[Args, Res])`: the first type argument is the args schema class.
    let mut schema_class = header
        .split_once("BaseTool[")
        .and_then(|(_, r)| r.split([',', ']']).next())
        .map(|t| t.trim().rsplit('.').next().unwrap_or("").to_owned())
        .filter(|t| !t.is_empty());
    let mut body_indent = None;
    let mut attrs: BTreeMap<&str, String> = BTreeMap::new();
    let mut run_sig = None;
    let mut bodies = Vec::new();
    let mut pos = end;
    for line in code[end..].split_inclusive('\n') {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        let here = pos + indent;
        pos += line.len();
        if trimmed.trim().is_empty() {
            continue;
        }
        if indent <= class_indent {
            break;
        }
        if *body_indent.get_or_insert(indent) != indent {
            continue;
        }
        if let Some(m) = PY_ATTR.captures(trimmed) {
            let key = m.get(1).expect("group 1").as_str();
            let value = if key == "args_schema" || key == "input_model" {
                schema_class = PY_SCHEMA_REF
                    .captures(trimmed.trim_end())
                    .map(|c| c[1].rsplit('.').next().unwrap_or(&c[1]).to_owned());
                normalize_ws(trimmed)
            } else {
                lexed
                    .literal_at(here + m.get(0).expect("group 0").end())
                    .map(|l| l.text.clone())
                    .unwrap_or_default()
            };
            let key = if key == "input_model" {
                "args_schema"
            } else {
                key
            };
            attrs.entry(key).or_insert(value);
        } else if let Some(m) = PY_BODY.find(trimmed) {
            let open = here + m.end() - 1;
            bodies.extend(py_body(lexed, open));
            if run_sig.is_none()
                && PY_RUN.is_match(trimmed)
                && let Some(close) = closing(lexed, open)
            {
                let colon = code[close..].find(':').map_or(close, |i| i + close);
                run_sig = Some((open, close, normalize_ws(&code[here..=colon])));
            }
        }
    }
    // A class that names no tool and runs nothing is a base or adapter, not a tool.
    if run_sig.is_none() && attrs.get("name").is_none_or(String::is_empty) {
        return None;
    }
    let (mut params, sig) = run_sig.map_or_else(
        || (Vec::new(), String::new()),
        |(open, close, sig)| (py_params(lexed, open, close), sig),
    );
    if params.is_empty()
        && let Some(c) = schema_class
    {
        params = pydantic_fields(lexed, &c);
    }
    let get = |k: &str| attrs.get(k).map_or("", String::as_str);
    let decl = format!(
        "{}\n{}\n{}\n{}\n{sig}",
        normalize_ws(header),
        get("name"),
        get("description"),
        get("args_schema"),
    );
    let name = attrs
        .get("name")
        .filter(|n| !n.is_empty())
        .cloned()
        .unwrap_or(class_name);
    if name.starts_with('_') {
        return None;
    }
    Some((name, params, sha256_text(decl.as_bytes()), bodies))
}

static PY_SCHEMA_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:args_schema|input_model)\s*(?::[^=\n]+)?=\s*([A-Za-z_][\w.]*)$")
        .expect("valid regex")
});
static PY_FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z_]\w*)\s*:\s*(.+)$").expect("valid regex"));

/// Fields of the pydantic class `class` defined in this file (`name: type`, `name: type = x`
/// at class body depth); optional ones end in `?`.
/// shortcut: `Field(...)` arguments are split at plain commas, enough to tell a default from none.
fn pydantic_fields(lexed: &Lexed, class: &str) -> Vec<String> {
    let code = &lexed.code;
    let Ok(re) = Regex::new(&format!(r"(?m)^([ \t]*)class\s+{}\b", regex::escape(class))) else {
        return vec![];
    };
    let Some(c) = re.captures(code) else {
        return vec![];
    };
    let class_indent = c[1].len();
    let mut pos = c.get(0).expect("group 0").end();
    if code[pos..].starts_with('(')
        && let Some(close) = closing(lexed, pos)
    {
        pos = close + 1;
    }
    let Some(nl) = code[pos..].find('\n') else {
        return vec![];
    };
    let mut body_indent = None;
    let mut fields = Vec::new();
    for line in code[pos + nl..].lines() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if trimmed.is_empty() {
            continue;
        }
        if indent <= class_indent {
            break;
        }
        if *body_indent.get_or_insert(indent) != indent {
            continue;
        }
        let Some(m) = PY_FIELD.captures(trimmed.trim_end()) else {
            continue;
        };
        let (name, rest) = (&m[1], &m[2]);
        if name == "model_config" || rest.starts_with("ClassVar") {
            continue;
        }
        let field_call = rest.split_once("Field(").map(|(_, a)| {
            let first = a
                .split(',')
                .next()
                .unwrap_or("")
                .trim()
                .trim_end_matches(')');
            a.contains("default=")
                || a.contains("default_factory=")
                || !(first.is_empty() || first == "..." || kwarg(first).is_some())
        });
        let optional = field_call.unwrap_or_else(|| {
            rest.contains("Optional[")
                || rest.contains("| None")
                || rest.contains("None |")
                || split_default(rest)
        });
        fields.push(if optional {
            format!("{name}?")
        } else {
            name.to_owned()
        });
    }
    fields
}

/// Whether a Python parameter has a default value (`=` outside brackets).
fn split_default(p: &str) -> bool {
    let mut depth = 0;
    for ch in p.chars() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '=' if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

static ZOD_OBJECT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^z\s*\.\s*object\s*\(").expect("valid regex"));
static LET_DECL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;]*)?=").expect("valid regex")
});

/// Whether the braces and brackets in `s` all close inside it; parentheses may stay open
/// (`wrap(tool(...))`), an open `{` or `[` means the call sits inside another expression.
fn balanced(s: &str) -> bool {
    let mut depth = 0i32;
    for c in s.chars() {
        match c {
            '[' | '{' => depth += 1,
            ']' | '}' => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            return false;
        }
    }
    depth == 0
}

/// Variable a nameless call is assigned to: `const X = (props) => tool({`, on the same statement.
fn enclosing_const(code: &str, start: usize) -> Option<String> {
    let stmt = code[..start].rfind([';', '}']).map_or(0, |i| i + 1);
    let head = &code[stmt..start];
    let m = LET_DECL.captures_iter(head).last()?;
    let rest = &head[m.get(0)?.end()..];
    balanced(rest).then(|| m[1].to_owned())
}

/// Key and start of the value of an object entry `key: value` (key bare or quoted).
fn entry_key(lexed: &Lexed, a: usize, b: usize) -> Option<(String, usize)> {
    let code = &lexed.code;
    let a = a + (code[a..b].len() - code[a..b].trim_start().len());
    let lit = lexed
        .literals
        .binary_search_by_key(&a, |l| l.start)
        .ok()
        .map(|i| &lexed.literals[i])
        .filter(|l| l.end <= b);
    let colon = lit.map_or(a, |l| l.end) + code[lit.map_or(a, |l| l.end)..b].find(':')?;
    let key = lit.map_or_else(|| code[a..colon].trim().to_owned(), |l| l.text.clone());
    Some((key, colon + 1))
}

/// Params of a `z.object({...})` whose `(` is at `zopen`, and its normalized text.
fn zod_params(lexed: &Lexed, zopen: usize) -> Option<(Vec<String>, String)> {
    let zclose = closing(lexed, zopen)?;
    let mut params = Vec::new();
    if let Some(brace) = lexed.code[zopen..zclose].find('{').map(|i| i + zopen)
        && let Some(bclose) = closing(lexed, brace)
    {
        for (a, b) in split_top(lexed, brace + 1, bclose) {
            let entry = &lexed.code[a..b];
            let Some((key, expr)) = entry.split_once(':') else {
                continue;
            };
            let key_lit = lexed.literal_at(a).filter(|l| l.end <= b);
            let key = key_lit.map_or_else(|| key.trim().to_owned(), |l| l.text.clone());
            let optional = [".optional()", ".nullish()", ".default("]
                .iter()
                .any(|o| expr.contains(o));
            params.push(if optional { format!("{key}?") } else { key });
        }
    }
    // `z.object({ _: z.string().optional() })` is how a tool without arguments is declared.
    if params.len() == 1 && params[0].trim_end_matches('?') == "_" {
        params.clear();
    }
    Some((params, normalize_ws(&lexed.code[zopen..=zclose])))
}

/// Params of a JSON-schema literal `{ type: 'object', properties: {...}, required: [...] }`
/// whose `{` is at `brace`; a property is optional unless listed in `required`.
fn json_schema_params(lexed: &Lexed, brace: usize) -> Option<(Vec<String>, String)> {
    let bclose = closing(lexed, brace)?;
    let mut props = None;
    let mut required: Vec<&str> = Vec::new();
    for (a, b) in split_top(lexed, brace + 1, bclose) {
        let Some((key, v)) = entry_key(lexed, a, b) else {
            continue;
        };
        let v = v + (lexed.code[v..b].len() - lexed.code[v..b].trim_start().len());
        match key.as_str() {
            "properties" if lexed.code[v..].starts_with('{') => props = Some(v),
            "required" if lexed.code[v..].starts_with('[') => {
                if let Some(c) = closing(lexed, v) {
                    required = lexed
                        .literals
                        .iter()
                        .filter(|l| l.start > v && l.end <= c && !l.template)
                        .map(|l| l.text.as_str())
                        .collect();
                }
            }
            _ => {}
        }
    }
    let open = props?;
    let close = closing(lexed, open)?;
    let params = split_top(lexed, open + 1, close)
        .into_iter()
        .filter_map(|(a, b)| entry_key(lexed, a, b))
        .map(|(k, _)| {
            if required.contains(&k.as_str()) {
                k
            } else {
                format!("{k}?")
            }
        })
        .collect();
    Some((params, normalize_ws(&lexed.code[brace..=bclose])))
}

fn ts_tool(
    helpers: &mut Helpers,
    start: usize,
    end: usize,
    named: Option<String>,
) -> Option<Found> {
    let lexed = helpers.lexed;
    let open = lexed.code[start..end].rfind('(').map(|i| i + start)?;
    let close = closing(lexed, open)?;
    // `server.tool("name", ...)`: the name is the first argument, not a key.
    let positional = lexed.literal_at(open + 1).is_some();
    // Keys are read at depth 1 of the first object-literal argument, in any position:
    // `execute` bodies are not config and `tool(fn, { name })` keeps it second.
    let args = split_top(lexed, open + 1, close);
    let entries = args
        .iter()
        .copied()
        .find(|&(a, b)| lexed.code[a..b].trim_start().starts_with('{'))
        .and_then(|(a, b)| {
            let brace = a + (lexed.code[a..b].len() - lexed.code[a..b].trim_start().len());
            Some(split_top(lexed, brace + 1, closing(lexed, brace)?))
        })
        .unwrap_or_default();
    // Start of the value of key `key` among the entries, if declared (a shorthand `{ name }`
    // has an empty value).
    let field_pos = |key: &str| -> Option<usize> {
        entries.iter().find_map(|&(a, b)| {
            let text = &lexed.code[a..b];
            let rest = text.trim_start().strip_prefix(key)?.trim_start();
            if rest.trim_end().is_empty() {
                return Some(b);
            }
            let value = rest.strip_prefix(':')?;
            Some(b - value.len())
        })
    };
    let field = |key: &str| -> Option<&Literal> { lexed.literal_at(field_pos(key)?) };
    // A declared `name`/`id` is what the model sees. If one exists but is not a literal the
    // name is dynamic: the tool is skipped, never named after a variable.
    let literal = ["name", "id"]
        .iter()
        .find_map(|k| field(k).filter(|l| !l.template))
        .map(|l| l.text.clone());
    let dynamic = ["name", "id"].iter().any(|k| field_pos(k).is_some());
    let name = if positional {
        named
    } else if literal.is_some() {
        literal
    } else if dynamic {
        None
    } else {
        named.or_else(|| enclosing_const(&lexed.code, start))
    }?;
    let description = field("description")
        .map(|l| l.text.clone())
        .unwrap_or_default();
    let (params, schema_text) = ["inputSchema", "input_schema", "parameters", "schema"]
        .iter()
        .filter_map(|k| field_pos(k))
        .find_map(|p| {
            let at = lexed.code[p..].trim_start();
            let at_pos = lexed.code.len() - at.len();
            if let Some(m) = ZOD_OBJECT.find(at) {
                zod_params(lexed, at_pos + m.end() - 1)
            } else if at.starts_with('{') {
                json_schema_params(lexed, at_pos)
            } else {
                None
            }
        })
        .unwrap_or_default();
    let decl = format!("{description}\n{schema_text}");
    let bodies = ts_bodies(helpers, &entries, &args);
    Some((name, params, sha256_text(decl.as_bytes()), bodies))
}

type GuardrailKey = (String, String, Option<String>, Option<String>);

/// Where a guardrail is recorded with a `version`, the same id and identifier in the same file
/// without one is the same usage seen by a looser pattern: the version-less record goes.
fn drop_versionless(map: &mut BTreeMap<GuardrailKey, Files>) {
    let versioned: Vec<(GuardrailKey, Files)> = map
        .iter()
        .filter(|(k, _)| k.3.is_some())
        .map(|(k, f)| (k.clone(), f.clone()))
        .collect();
    for (key, files) in map.iter_mut().filter(|(k, _)| k.3.is_none()) {
        for (v, vf) in &versioned {
            if v.0 == key.0 && v.2 == key.2 {
                files.retain(|f| !vf.contains(f));
            }
        }
    }
    map.retain(|_, f| !f.is_empty());
}

fn assemble(mut acc: Acc, rules: &RuleSet) -> Lock {
    let mut lock = Lock {
        version: LOCK_VERSION,
        rules: rules.digest.clone(),
        ..Lock::default()
    };
    for r in &rules.packages {
        let used_in: Vec<String> = acc
            .usage
            .get(&r.id)
            .map(|f| f.iter().cloned().collect())
            .unwrap_or_default();
        let mut resolved = BTreeSet::new();
        let mut declared = BTreeSet::new();
        let mut manifests = BTreeSet::new();
        for (file, p) in &acc.packages {
            if p.ecosystem != r.ecosystem
                || !rules
                    .package_rules(p.ecosystem, &p.name)
                    .any(|x| x.id == r.id)
            {
                continue;
            }
            manifests.insert(file.clone());
            let sep = if r.ecosystem == Ecosystem::Pypi {
                "=="
            } else {
                "@"
            };
            if let Some(v) = &p.resolved {
                resolved.insert(format!("{}{sep}{v}", p.name));
            }
            if let Some(d) = &p.declared {
                let joiner = if r.ecosystem == Ecosystem::Npm {
                    "@"
                } else {
                    ""
                };
                declared.insert(format!("{}{joiner}{d}", p.name));
            }
        }
        if used_in.is_empty() && (manifests.is_empty() || r.usage_required) {
            continue;
        }
        lock.components.push(Component {
            id: r.id.clone(),
            name: r.name.clone(),
            kind: r.kind,
            ecosystem: r.ecosystem,
            provider: r.provider.clone(),
            resolved: resolved.into_iter().collect(),
            declared: declared.into_iter().collect(),
            manifests: manifests.into_iter().collect(),
            used_in,
        });
    }
    // `gemini-2.5-pro` and `google/gemini-2.5-pro` in the same files are one model: keep the
    // `via` entry. When the files differ both are real and stay.
    let covered: Vec<ModelKey> = acc
        .models
        .iter()
        .filter(|((p, i, s, v, via), f)| {
            via.is_none()
                && acc.models.iter().any(|((p2, i2, s2, v2, via2), f2)| {
                    via2.is_some() && (p2, i2, s2, v2) == (p, i, s, v) && f2 == *f
                })
        })
        .map(|(k, _)| k.clone())
        .collect();
    for k in covered {
        acc.models.remove(&k);
    }
    let files = |f: Files| f.into_iter().collect::<Vec<_>>();
    lock.models = acc
        .models
        .into_iter()
        .map(|((provider, id, status, version, via), f)| Model {
            provider,
            id,
            status,
            version,
            via,
            files: files(f),
        })
        .collect();
    drop_versionless(&mut acc.guardrails);
    lock.guardrails = acc
        .guardrails
        .into_iter()
        .map(|((id, name, identifier, version), f)| Guardrail {
            id,
            name,
            identifier,
            version,
            files: files(f),
        })
        .collect();
    lock.settings = acc
        .settings
        .into_iter()
        .map(|((kind, name, value, provider), f)| Setting {
            kind,
            name,
            value,
            provider,
            files: files(f),
        })
        .collect();
    lock.env = acc
        .env
        .into_iter()
        .map(|((name, provider), f)| EnvVar {
            name,
            provider,
            files: files(f),
        })
        .collect();
    // One tool per (file, name): a class can match twice (`name: str = "x"` plus another rule).
    // Keep the entry that read more params; on a tie the first match stands.
    let mut at: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut tools: Vec<Tool> = Vec::new();
    for t in acc.tools {
        match at.entry((t.file.clone(), t.name.clone())) {
            std::collections::btree_map::Entry::Occupied(e) => {
                let kept = &mut tools[*e.get()];
                let mut caps = std::mem::take(&mut kept.capabilities);
                caps.extend(t.capabilities.iter().cloned());
                caps.sort();
                caps.dedup();
                let mut lines = std::mem::take(&mut kept.capability_lines);
                for (capability, line) in &t.capability_lines {
                    lines.entry(capability.clone()).or_insert(*line);
                }
                if t.params.len() > kept.params.len() {
                    *kept = t;
                }
                kept.capability_lines = lines;
                kept.capabilities = caps;
            }
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(tools.len());
                tools.push(t);
            }
        }
    }
    // A capability change must change the tool's hash; without any, the hash is the declaration's.
    for t in tools.iter_mut().filter(|t| !t.capabilities.is_empty()) {
        t.sha256 = sha256_text(format!("{}\n{}", t.sha256, t.capabilities.join(",")).as_bytes());
    }
    lock.tools = tools;
    lock.mcp = acc.mcp;
    lock.prompts = acc.prompts;
    lock.files = acc.files.into_values().collect();
    lock.normalize();
    lock
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_lose_credentials_and_query() {
        assert_eq!(
            sanitize_url("https://u:p@api.example.com/v1?key=x#f"),
            "https://api.example.com/v1"
        );
        assert_eq!(
            sanitize_url("http://localhost:11434"),
            "http://localhost:11434"
        );
    }

    #[test]
    fn mcp_launch_commands() {
        assert_eq!(
            launch_package("npx -y @modelcontextprotocol/server-github@2025.4.8"),
            (
                Some("@modelcontextprotocol/server-github".into()),
                Some("2025.4.8".into())
            )
        );
        assert_eq!(
            launch_package("npx -y mcp-server-x"),
            (Some("mcp-server-x".into()), None)
        );
        assert_eq!(
            launch_package("uvx mcp-server-fetch==2025.1.0"),
            (Some("mcp-server-fetch".into()), Some("2025.1.0".into()))
        );
        assert_eq!(
            launch_package("docker run -i --rm ghcr.io/github/github-mcp-server:v1.2"),
            (
                Some("ghcr.io/github/github-mcp-server".into()),
                Some("v1.2".into())
            )
        );
        assert_eq!(
            launch_package("C:\\tools\\npx.cmd -y pkg@1"),
            (Some("pkg".into()), Some("1".into()))
        );
    }

    #[test]
    fn secrets_in_commands_are_redacted() {
        assert_eq!(
            redact_args("srv --token abc --api-key=sk-1 ghp_123 --verbose"),
            "srv --token <redacted> --api-key=<redacted> <redacted> --verbose"
        );
    }

    #[test]
    fn urls_lose_userinfo_before_anything_else() {
        assert_eq!(sanitize_url("https://u:p#ss@host/x?a=b"), "https://host/x");
        assert_eq!(
            sanitize_url("postgresql://user:pw@db:5432/x"),
            "postgresql://db:5432/x"
        );
        assert_eq!(
            sanitize_url("git+https://tok@github.com/o/r#v1"),
            "git+https://github.com/o/r"
        );
        assert_eq!(sanitize_url("https://h/@scope/pkg"), "https://h/@scope/pkg");
        assert_eq!(
            sanitize_url("user:pw@proxy.example.com:8080/v1?k=1"),
            "proxy.example.com:8080/v1"
        );
        assert_eq!(sanitize_url("proxy.io/@scope/p"), "proxy.io/@scope/p");
    }

    #[test]
    fn env_header_and_url_arguments_are_redacted() {
        assert_eq!(
            redact_args("docker run -e OPENAI_API_KEY=sk-proj-X -e PLAIN --env A_TOKEN=zz img"),
            "docker run -e OPENAI_API_KEY=<redacted> -e PLAIN --env A_TOKEN=<redacted> img"
        );
        assert_eq!(
            redact_args("srv --apikey abc --password=p DB_PASSWORD=hunter2 HOME=/x"),
            "srv --apikey <redacted> --password=<redacted> DB_PASSWORD=<redacted> HOME=/x"
        );
        assert_eq!(
            redact_args("mcp-remote https://u:pw@h/sse?k=1 --db postgresql://user:pw@db/x"),
            "mcp-remote https://h/sse --db postgresql://db/x"
        );
        assert_eq!(
            redact_args("x -H Authorization: Bearer sk-live-1 --flag"),
            "x -H Authorization: <redacted> --flag"
        );
        assert_eq!(
            redact_args("x --header=X-Api-Key:abc y"),
            "x --header=X-Api-Key: <redacted> y"
        );
    }

    #[test]
    fn whole_header_values_are_redacted() {
        for (cmd, want) in [
            (
                "x -H Authorization:Bearer abc123 y",
                "x -H Authorization: <redacted> y",
            ),
            (
                "x -H Authorization: Bearer abc123 y",
                "x -H Authorization: <redacted> y",
            ),
            (
                "x -H Authorization: abc123 y",
                "x -H Authorization: <redacted> y",
            ),
            (
                "x --header \"Authorization: Bearer a b\" y",
                "x --header Authorization: <redacted> y",
            ),
            ("x -H 'X-Key: one two three' y", "x -H X-Key: <redacted> y"),
            (
                "x --header=Authorization:Bearer abc y",
                "x --header=Authorization: <redacted> y",
            ),
        ] {
            assert_eq!(redact_args(cmd), want, "{cmd}");
        }
    }

    #[test]
    fn credential_flags_and_fragments_are_redacted() {
        for (cmd, want) in [
            (
                "x --connection-string=Server=x;Password=hunter2",
                "x --connection-string=<redacted>",
            ),
            ("x --dsn https://k@h/1", "x --dsn <redacted>"),
            ("x --pwd hunter2", "x --pwd <redacted>"),
            ("x --pat abc", "x --pat <redacted>"),
            ("x --conn abc", "x --conn <redacted>"),
            ("x 'KEY=abc'", "x KEY=<redacted>"),
            ("x Server=h;PASSWORD=hunter2", "x <redacted>"),
            ("x --foo=pwd=zz", "x --foo=<redacted>"),
            ("x --keyboard us", "x --keyboard us"),
        ] {
            assert_eq!(redact_args(cmd), want, "{cmd}");
        }
    }

    #[test]
    fn multibyte_chars_before_a_boundary_do_not_panic() {
        assert_eq!(sanitize_embedded_url("é://x"), "é://x");
        assert_eq!(
            sanitize_embedded_url("--u=→https://a:b@h/x"),
            "--u=→https://h/x"
        );
        assert_eq!(redact_args("srv é://x"), "srv é://x");
    }

    #[test]
    fn test_exclusion_is_for_source_paths() {
        assert!(in_test_code("tests/a.py"));
        assert!(in_test_code("pkg/ab.test.ts"));
        assert!(in_test_code("pkg/x_test.py"));
        assert!(!in_test_code("src/app.py"));
        assert!(in_test_code(".claude/skills/testing/SKILL.md"));
    }

    #[test]
    fn docker_image_skips_flag_values() {
        assert_eq!(
            launch_package(
                "docker run -i --rm -e K -v a:b --name n --network x ghcr.io/x/srv:1.2 --config /etc/cfg"
            ),
            (Some("ghcr.io/x/srv".into()), Some("1.2".into()))
        );
        assert_eq!(
            launch_package("podman run alpine"),
            (Some("alpine".into()), None)
        );
    }

    #[test]
    fn a_credential_is_never_the_package() {
        assert_eq!(launch_package("docker run --apikey LEAK img"), (None, None));
    }

    #[test]
    fn launcher_flag_values_are_not_the_package() {
        let want = (Some("pkg".into()), Some("1.0.0".into()));
        assert_eq!(
            launch_package("npx -y --registry https://r.example.com pkg@1.0.0"),
            want
        );
        assert_eq!(launch_package("npx -p pkg@1.0.0 other-bin"), want);
        assert_eq!(
            launch_package("uvx --from pkg==1.0.0 tool"),
            (Some("pkg".into()), Some("1.0.0".into()))
        );
        assert_eq!(
            launch_package("uvx --python 3.12 --with x pkg==1.0.0"),
            (Some("pkg".into()), Some("1.0.0".into()))
        );
    }

    #[test]
    fn skipped_dirs_depend_on_markers() {
        let d = tempfile::tempdir().unwrap();
        let mk = |n: &str, marker: Option<&str>| {
            let p = d.path().join(n);
            fs::create_dir_all(&p).unwrap();
            if let Some(m) = marker {
                fs::write(p.join(m), "").unwrap();
            }
            p
        };
        assert!(skipped_dir(&mk("node_modules", None)));
        assert!(skipped_dir(&mk("venv", Some("pyvenv.cfg"))));
        let plain = d.path().join("plain");
        fs::create_dir_all(plain.join("venv")).unwrap();
        assert!(!skipped_dir(&plain.join("venv")));
        assert!(!skipped_dir(&mk("target", None)));
        fs::write(d.path().join("target/CACHEDIR.TAG"), "").unwrap();
        assert!(skipped_dir(&d.path().join("target")));
        assert!(!skipped_dir(&mk(".cache", None)));
    }

    #[test]
    fn walker_ignores_global_and_parent_gitignore() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join(".gitignore"), "*.py\n").unwrap();
        let root = d.path().join("proj");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("a.py"), "import anthropic\n").unwrap();
        let rules = RuleSet::embedded().unwrap();
        let lock = scan(&root, &rules, false).unwrap();
        assert!(
            lock.components
                .iter()
                .any(|c| c.id == "anthropic-sdk-python")
        );
    }

    #[test]
    fn env_files_only_read_exact_example_names() {
        for n in [
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.dist",
            ".env.defaults",
            "api.env.example",
        ] {
            assert_eq!(is_env_file(n), Some(true), "{n}");
        }
        for n in [
            ".env",
            ".env.distribution",
            ".env.sample.local",
            "prod.env",
            ".env.local",
            ".env.examples",
        ] {
            assert_eq!(is_env_file(n), Some(false), "{n}");
        }
        assert_eq!(is_env_file("env.py"), None);
    }

    #[test]
    fn read_text_skips_oversized_and_non_utf8() {
        let d = tempfile::tempdir().unwrap();
        let big = d.path().join("big.py");
        fs::write(&big, "x".repeat(20)).unwrap();
        assert_eq!(read_text(&big, 10), None);
        assert!(read_text(&big, 100).is_some());
        let bad = d.path().join("bad.py");
        fs::write(&bad, [0xff, 0xfe, 0x41]).unwrap();
        assert_eq!(read_text(&bad, 100), None);
    }

    #[test]
    fn mcp_config_accepts_bom_comments_and_trailing_commas() {
        let text = "\u{feff}{\n // c\n \"mcpServers\": {\"a\": {\"command\": \"npx\", \"args\": [\"-y\", \"p@1\",],},},\n \"s\": \"x,}\",\n}";
        let mut acc = Acc::default();
        mcp_config(&mut acc, ".mcp.json", text);
        assert_eq!(acc.mcp.len(), 1);
        assert_eq!(acc.mcp[0].package.as_deref(), Some("p"));
        assert_eq!(
            strip_trailing_commas(r#"{"s": ",}", "t": [1,]}"#),
            r#"{"s": ",}", "t": [1]}"#
        );
    }

    #[test]
    fn python_tool_needs_the_def_right_after_the_decorators() {
        let rules = RuleSet::embedded().unwrap();
        let tools = |src: &str| {
            let mut acc = Acc::default();
            source(
                &mut acc,
                &rules,
                &Prepared::new(&rules),
                "a.py",
                src,
                Language::Python,
            );
            acc.tools.iter().map(|t| t.name.clone()).collect::<Vec<_>>()
        };
        assert_eq!(
            tools("@agent.tool\n@other(\n  x=1,\n)\n\n# c\nasync def real(a):\n    pass\n"),
            ["real"]
        );
        assert_eq!(
            tools("@agent.tool\nclass K:\n    pass\n\ndef later(a):\n    pass\n").len(),
            0
        );
    }

    fn tools_of(src: &str, rel: &str, lang: Language) -> Vec<Tool> {
        let rules = RuleSet::embedded().unwrap();
        let mut acc = Acc::default();
        source(&mut acc, &rules, &Prepared::new(&rules), rel, src, lang);
        acc.tools
    }

    #[test]
    fn test_code_matcher() {
        for d in [
            "test",
            "tests",
            "__tests__",
            "testing",
            "fixtures",
            "__fixtures__",
            "e2e",
            "spec",
        ] {
            assert!(is_test_entry(d, true), "{d}");
            assert!(!is_test_entry(d, false) || d == "spec", "{d}");
        }
        for f in [
            "test_a.py",
            "a_test.py",
            "conftest.py",
            "a.test.ts",
            "a.spec.tsx",
            "a.test-d.ts",
        ] {
            assert!(is_test_entry(f, false), "{f}");
        }
        for n in ["src", "latest.py", "testing.py", "contest.py", "protest.ts"] {
            assert!(!is_test_entry(n, n == "src"), "{n}");
        }
    }

    #[test]
    fn walk_skips_tests_below_the_root_only() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("tests");
        fs::create_dir_all(root.join("tests")).unwrap();
        for rel in ["a.py", "tests/b.py", "test_c.py"] {
            fs::write(root.join(rel), "import anthropic\n").unwrap();
        }
        let rules = RuleSet::embedded().unwrap();
        let used = |include| {
            let lock = scan(&root, &rules, include).unwrap();
            lock.components[0].used_in.clone()
        };
        assert_eq!(used(false), ["a.py"]);
        assert_eq!(used(true), ["a.py", "test_c.py", "tests/b.py"]);
    }

    #[test]
    fn ts_tool_reads_keys_at_depth_one_only() {
        let src = "export const t = tool({\n  description: 'Looks it up',\n  inputSchema: z.object({ q: z.string() }),\n  execute: async ({ q }) => {\n    const u = { name: 'Jane Doe', id: 'x1', description: 'nope' };\n    return u;\n  },\n});\n";
        let tools = tools_of(src, "a.ts", Language::Typescript);
        assert_eq!(tools.len(), 1);
        // No `name`/`id` at depth 1: the variable names it, never the body of `execute`.
        assert_eq!(tools[0].name, "t");
        let declared = src.replace("  description:", "  name: 'real',\n  description:");
        assert_eq!(
            tools_of(&declared, "a.ts", Language::Typescript)[0].name,
            "real"
        );
    }

    #[test]
    fn nameless_ts_tool_takes_the_enclosing_const() {
        let named = |src: &str| {
            tools_of(src, "a.ts", Language::Typescript)
                .into_iter()
                .map(|t| t.name)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            named("export const search = wrap(tool({ description: 'd' }));"),
            ["search"]
        );
        assert_eq!(
            named("const make = ({ s }: P) => tool({ description: 'd' });"),
            ["make"]
        );
        // Another statement, or a surrounding array/object, does not name the tool.
        assert_eq!(
            named("const a = 1;\nregister(tool({ description: 'd' }));"),
            Vec::<String>::new()
        );
        assert_eq!(
            named("const agent = new Agent({ tools: [tool({ description: 'd' })] });"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn python_class_tools_use_name_attribute_and_run_signature() {
        let src = "class LinkedInTool(BaseTool):\n    name: str = \"linkedin_search\"\n    description: str = \"Searches\"\n    args_schema: Type[BaseModel] = Args\n\n    def _run(self, query: str, limit: int = 5, run_manager=None) -> str:\n        name = 'other'\n        return query\n\nclass Helper:\n    def run(self, x): pass\n";
        let tools = tools_of(src, "a.py", Language::Python);
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "linkedin_search");
        assert_eq!(tools[0].params, ["query", "limit?"]);
        let renamed = src.replace("Searches", "Searches more");
        let other = tools_of(&renamed, "a.py", Language::Python);
        assert_ne!(tools[0].sha256, other[0].sha256);
        // Without a `name` attribute the class names the tool.
        let bare = "class Plain(BaseTool):\n    def _run(self, a): ...\n";
        assert_eq!(tools_of(bare, "a.py", Language::Python)[0].name, "Plain");
    }

    #[test]
    fn versionless_guardrail_is_dropped_next_to_a_versioned_one() {
        let key = |id: &str, ident: &str, v: Option<&str>| {
            (
                id.to_owned(),
                "n".to_owned(),
                Some(ident.to_owned()),
                v.map(str::to_owned),
            )
        };
        let files = |f: &[&str]| f.iter().map(|s| (*s).to_owned()).collect::<Files>();
        let mut map = BTreeMap::new();
        map.insert(key("bedrock", "g1", None), files(&["a.py", "b.py"]));
        map.insert(key("bedrock", "g1", Some("2")), files(&["a.py"]));
        map.insert(key("bedrock", "g2", None), files(&["a.py"]));
        map.insert(key("other", "g1", None), files(&["a.py"]));
        drop_versionless(&mut map);
        assert_eq!(map[&key("bedrock", "g1", None)], files(&["b.py"]));
        assert!(map.contains_key(&key("bedrock", "g2", None)));
        assert!(map.contains_key(&key("other", "g1", None)));
        map.remove(&key("bedrock", "g1", Some("2")));
        assert_eq!(map.len(), 3);
    }

    fn acc_of(src: &str, rel: &str, lang: Language) -> Acc {
        let rules = RuleSet::embedded().unwrap();
        let mut acc = Acc::default();
        source(&mut acc, &rules, &Prepared::new(&rules), rel, src, lang);
        acc
    }

    fn ts_tools(src: &str) -> Vec<Tool> {
        tools_of(src, "a.ts", Language::Typescript)
    }

    #[test]
    fn model_catalogs_are_hashed_not_listed() {
        let ids = |n: usize| {
            (1..=n)
                .map(|i| format!("  \"gpt-4o-2024-05-{i:02}\",\n"))
                .collect::<Vec<_>>()
                .concat()
        };
        let big = acc_of(
            &format!("export const m = [\n{}];\n", ids(30)),
            "c.ts",
            Language::Typescript,
        );
        assert!(big.models.is_empty());
        assert_eq!(big.files["c.ts"].kind, "model-catalog");
        let small = acc_of(
            &format!("export const m = [\n{}];\n", ids(3)),
            "c.ts",
            Language::Typescript,
        );
        assert_eq!(small.models.len(), 3);
        assert!(small.files.is_empty());
    }

    #[test]
    fn matches_inside_string_literals_are_ignored() {
        let py = "def f():\n    \"\"\"Example:\n\n    @tool\n    def my_tool(a):\n        pass\n    \"\"\"\n\n@tool\ndef real(a):\n    pass\n";
        let names: Vec<String> = tools_of(py, "a.py", Language::Python)
            .into_iter()
            .map(|t| t.name)
            .collect();
        assert_eq!(names, ["real"]);
        let a = acc_of(
            "const s = `\nconst x = tool({ name: 'ghost' })\n`;\n",
            "a.ts",
            Language::Typescript,
        );
        assert_eq!(a.tools.len(), 0);
        let lexed = lex("a = 'xyz'", Language::Python);
        assert!(!in_literal(&lexed, 4));
        assert!(in_literal(&lexed, 5));
        assert!(!in_literal(&lexed, 9));
    }

    #[test]
    fn dynamic_ts_tool_names_are_skipped() {
        let src = "const tools = specs.map((s) => createTool({ name: s.function.name, description: 'd' }));\nconst short = tool({ name, description: 'd' });\n";
        assert_eq!(ts_tools(src).len(), 0);
        let ok = ts_tools("const t = createTool({ name: 'x', description: 'd' });");
        assert_eq!(ok[0].name, "x");
    }

    #[test]
    fn langchain_tool_reads_the_second_argument() {
        let src = "const calc = tool(async ({ a, b }) => { return a + b; }, {\n  name: \"calculator\",\n  description: \"adds\",\n  schema: z.object({ a: z.number(), b: z.number().optional() }),\n});";
        let t = ts_tools(src);
        assert_eq!(t[0].name, "calculator");
        assert_eq!(t[0].params, ["a", "b?"]);
    }

    #[test]
    fn json_schema_params_and_empty_zod() {
        let src = "const t = betaTool({ name: 'bash', description: 'd', input_schema: { type: 'object', properties: { command: { type: 'string' }, \"path\": { type: 'string' } }, required: ['command'] }, run: () => 1 });";
        let t = ts_tools(src);
        assert_eq!(t[0].name, "bash");
        assert_eq!(t[0].params, ["command", "path?"]);
        let empty = ts_tools(
            "const e = tool({ description: 'd', inputSchema: z.object({}), execute: async () => 1 });",
        );
        assert!(empty[0].params.is_empty(), "{:?}", empty[0].params);
        let strands = ts_tools(
            "const e = tool({ name: 'e', description: 'd', inputSchema: z.object({ _: z.string().optional() }) });",
        );
        assert!(strands[0].params.is_empty(), "{:?}", strands[0].params);
    }

    #[test]
    fn keyword_names_are_not_tool_names() {
        let src =
            "function f(x) {\n  if (x) { return tool({ name: 'real', description: 'd' }); }\n}\n";
        let t = ts_tools(src);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].name, "real");
    }

    #[test]
    fn mcp_names_come_from_labels_then_variables_then_the_rule() {
        let py = "github = StdioServerParameters(command=\"npx\", args=[\"-y\", \"p@1\"])\nHostedMCPTool(tool_config={\"type\": \"mcp\", \"server_label\": \"docs\", \"server_url\": \"https://x.io/mcp\"})\nStdioServerParameters(command=\"uvx\")\n";
        let names: Vec<String> = acc_of(py, "a.py", Language::Python)
            .mcp
            .into_iter()
            .map(|m| m.name)
            .collect();
        assert!(names.contains(&"github".to_owned()), "{names:?}");
        assert!(names.contains(&"docs".to_owned()), "{names:?}");
        assert!(
            names.contains(&"mcp-stdio-server-parameters".to_owned()),
            "{names:?}"
        );
    }

    #[test]
    fn url_path_keys_are_redacted_placeholders_stay() {
        assert_eq!(
            sanitize_url("https://mcp.x.io/s/AbC123dEf456GhI789jKl012mN/mcp"),
            "https://mcp.x.io/s/<redacted>/mcp"
        );
        assert_eq!(
            sanitize_url("https://x.io/sk-abc123/mcp"),
            "https://x.io/<redacted>/mcp"
        );
        for u in [
            "https://x.io/[YOUR_SERVER_ID]/mcp",
            "https://x.io/YOUR_MCP_KEY",
            "https://x.io/<your-server-id>/mcp",
            "https://x.io/api/v1/some-long-descriptive-server-name",
        ] {
            assert_eq!(sanitize_url(u), u);
        }
    }

    #[test]
    fn host_port_tells_ollama_from_other_local_services() {
        let rules = RuleSet::embedded().unwrap();
        assert_eq!(rules.host_provider("localhost:11434"), Some("ollama"));
        assert_eq!(rules.host_provider("ollama"), Some("ollama"));
        assert_eq!(rules.host_provider("localhost:4317"), None);
        assert_eq!(rules.host_provider("api.openai.com:443"), Some("openai"));
    }

    #[test]
    fn notebooks_may_be_bigger_than_sources() {
        let d = tempfile::tempdir().unwrap();
        let nb = d.path().join("n.ipynb");
        let out = "x".repeat(3 * 1024 * 1024);
        let doc = format!(
            "{{\"cells\":[{{\"cell_type\":\"code\",\"source\":[\"import anthropic\\n\"],\"outputs\":[\"{out}\"]}}]}}"
        );
        fs::write(&nb, doc).unwrap();
        let rules = RuleSet::embedded().unwrap();
        let lock = scan(d.path(), &rules, false).unwrap();
        assert!(
            lock.components
                .iter()
                .any(|c| c.id == "anthropic-sdk-python")
        );
    }

    fn py_tools(src: &str) -> Vec<(String, Vec<String>)> {
        tools_of(src, "a.py", Language::Python)
            .into_iter()
            .map(|t| (t.name, t.params))
            .collect()
    }

    fn names_of(src: &str) -> Vec<String> {
        py_tools(src).into_iter().map(|t| t.0).collect()
    }

    #[test]
    fn indented_decorators_with_nested_calls_are_tools() {
        let src = "def register(mcp):\n    @mcp.tool(\n        annotations=ToolAnnotations(title=\"Store Memory\"),\n    )\n    async def store(key, value=1):\n        pass\n\n    @mcp.tool(name=\"two\", title=f(g(1)))\n    def second(a):\n        pass\n";
        assert_eq!(
            py_tools(src),
            [
                (
                    "store".to_owned(),
                    vec!["key".to_owned(), "value?".to_owned()]
                ),
                ("two".to_owned(), vec!["a".to_owned()])
            ]
        );
        // Something after the closing parenthesis is not a decorator line.
        assert_eq!(names_of("@tool(x)(y)\ndef f(a):\n    pass\n").len(), 0);
    }

    #[test]
    fn vendored_and_test_like_dirs() {
        for r in [
            "a/_vendor/x.py",
            "vendor/x.py",
            "a/vendored/b/x.py",
            "third_party/x.py",
            "third-party/x.py",
        ] {
            assert!(in_vendored_code(r), "{r}");
        }
        assert!(!in_vendored_code("vendor.py") && !in_vendored_code("src/vendors/x.py"));
        for d in ["test-e2e", "test_utils", "app-e2e", "app_e2e", "unit-tests"] {
            assert!(is_test_entry(d, true), "{d}");
        }
        for d in ["latest", "contest", "attest-lib"] {
            assert!(!is_test_entry(d, true), "{d}");
        }
    }

    #[test]
    fn call_style_tools_read_name_and_params() {
        let src = "from langchain.tools import Tool\n\ndef search(query, limit=3):\n    pass\n\na = StructuredTool.from_function(func=search, name=\"web\", description=\"d\")\nb = Tool(search, name=\"x\")\nc = Tool(name=\"y\", func=search)\nd = FunctionTool.from_defaults(fn=search)\ne = Tool(lambda q: q, name=\"lam\")\n";
        let q = || vec!["query".to_owned(), "limit?".to_owned()];
        assert_eq!(
            py_tools(src),
            [
                ("web".to_owned(), q()),
                ("search".to_owned(), q()),
                ("x".to_owned(), q()),
                ("y".to_owned(), q()),
                ("lam".to_owned(), vec![]),
            ]
        );
    }

    #[test]
    fn bare_tool_needs_its_import_and_is_not_a_definition() {
        assert_eq!(
            names_of("from mcp.types import Tool\nt = Tool(name=\"x\")\n").len(),
            0
        );
        assert_eq!(names_of("class FunctionTool(Base):\n    pass\n").len(), 0);
        assert_eq!(names_of("t = pydantic_ai.Tool(f, name=\"x\")\n"), ["x"]);
    }

    #[test]
    fn registration_form_names_the_function() {
        let src = "def run_report(a, b=1):\n    pass\n\nself.server.tool(annotations=A(title=\"t\"))(run_report)\nserver.tool(name=\"other\")(run_report)\nserver.tool(x)\nFunctionTool(run_report)\nFunctionTool(func=run_report)\n";
        let got = py_tools(src);
        assert_eq!(
            got.iter().map(|t| t.0.as_str()).collect::<Vec<_>>(),
            ["run_report", "run_report", "run_report", "other"]
        );
        assert_eq!(got[0].1, ["a", "b?"]);
    }

    #[test]
    fn base_and_adapter_classes_are_not_tools() {
        for src in [
            "class GlobalBaseTool(BaseTool, ABC):\n    name = \"x\"\n    def _run(self, a):\n        pass\n",
            "class _WorkspaceTool(BaseTool):\n    name = \"x\"\n",
            "class SandboxToolsBase(BaseTool):\n    def helper(self):\n        pass\n",
        ] {
            assert!(names_of(src).is_empty(), "{src}");
        }
        assert_eq!(names_of("class A(BaseTool):\n    name = \"a\"\n"), ["a"]);
        assert_eq!(
            names_of("class Plain(BaseTool):\n    def _run(self, q):\n        pass\n"),
            ["Plain"]
        );
    }

    #[test]
    fn class_tool_params_come_from_the_schema_class() {
        let src = "class SearchInput(BaseModel):\n    query: str\n    n: int = 3\n    tag: Optional[str]\n    other: str | None\n    d: str = Field(description=\"x\")\n    e: int = Field(default=1)\n    model_config = x\n\nclass Search(BaseTool):\n    name = \"search\"\n    args_schema: Type[BaseModel] = SearchInput\n\nclass Bash(BaseTool):\n    name = \"bash\"\n    input_model = BashIn\n\nclass BashIn(BaseModel):\n    command: str\n";
        let got = py_tools(src);
        assert_eq!(
            got[0],
            (
                "search".to_owned(),
                ["query", "n?", "tag?", "other?", "d", "e?"]
                    .map(String::from)
                    .to_vec()
            )
        );
        assert_eq!(got[1], ("bash".to_owned(), vec!["command".to_owned()]));
    }

    #[test]
    fn dynamic_python_names_and_non_module_functions_are_skipped() {
        let dynamic = "def f():\n    pass\n\nStructuredTool.from_function(func=f, name=CALL, description=\"d\")\n";
        assert_eq!(names_of(dynamic).len(), 0);
        let nested = "def top(a):\n    pass\n\ndef wrap(server, invoke):\n    def inner(x):\n        pass\n    server.tool(name=\"a\")(invoke)\n    server.tool(name=\"b\")(inner)\n    server.tool(name=\"c\")(top)\n";
        assert_eq!(names_of(nested), ["c"]);
    }

    #[test]
    fn generic_base_class_uses_the_first_type_argument_as_schema() {
        let src = "class Args(BaseModel):\n    q: str\n    n: int = 1\n\nclass T(BaseTool[Args, Res]):\n    name = \"t\"\n";
        assert_eq!(
            py_tools(src),
            [("t".to_owned(), vec!["q".to_owned(), "n?".to_owned()])]
        );
        let missing = "class T(BaseTool[Other, Res]):\n    name = \"t\"\n";
        assert_eq!(py_tools(missing), [("t".to_owned(), Vec::<String>::new())]);
    }

    #[test]
    fn adk_function_tool_params_come_from_a_def_in_the_file() {
        let src =
            "def lookup(city, units=1):\n    pass\n\nFunctionTool(lookup)\nFunctionTool(other)\n";
        let got = py_tools(src);
        assert!(got.contains(&(
            "lookup".to_owned(),
            vec!["city".to_owned(), "units?".to_owned()]
        )));
        assert!(got.contains(&("other".to_owned(), vec![])));
    }

    #[test]
    fn tools_are_deduplicated_by_file_and_name() {
        let src = "class G(BaseTool):\n    name: str = \"google_search\"\n    def _run(self, q):\n        pass\n\nStructuredTool.from_function(name=\"google_search\")\n";
        assert_eq!(py_tools(src).len(), 2);
        let rules = RuleSet::embedded().unwrap();
        let mut acc = acc_of(src, "a.py", Language::Python);
        let lock = assemble(std::mem::take(&mut acc), &rules);
        assert_eq!(lock.tools.len(), 1);
        assert_eq!(lock.tools[0].params, ["q"]);
    }

    #[test]
    fn model_with_and_without_via_is_one_entry_unless_files_differ() {
        let rules = RuleSet::embedded().unwrap();
        let models = |files: &[(&str, &str)]| {
            let mut acc = Acc::default();
            for (rel, src) in files {
                source(
                    &mut acc,
                    &rules,
                    &Prepared::new(&rules),
                    rel,
                    src,
                    Language::Python,
                );
            }
            assemble(acc, &rules)
                .models
                .into_iter()
                .map(|m| (m.id, m.via))
                .collect::<Vec<_>>()
        };
        let same = models(&[(
            "a.py",
            "a = 'gemini-2.5-pro'\nb = 'google/gemini-2.5-pro'\n",
        )]);
        assert_eq!(same.len(), 1, "{same:?}");
        assert!(same[0].1.is_some(), "{same:?}");
        let apart = models(&[
            ("a.py", "a = 'gemini-2.5-pro'\n"),
            ("b.py", "b = 'google/gemini-2.5-pro'\n"),
        ]);
        assert_eq!(apart.len(), 2, "{apart:?}");
    }

    fn caps(src: &str, lang: Language) -> Vec<String> {
        let rel = if lang == Language::Python {
            "a.py"
        } else {
            "a.ts"
        };
        let tools = tools_of(src, rel, lang);
        assert_eq!(tools.len(), 1, "{src}");
        tools[0].capabilities.clone()
    }

    fn py_caps(body: &str) -> Vec<String> {
        caps(
            &format!("@tool\ndef t(a):\n    {body}\n\nother = 1\n"),
            Language::Python,
        )
    }

    fn ts_caps(body: &str) -> Vec<String> {
        caps(
            &format!(
                "const t = tool({{ description: 'd', execute: async (a) => {{ {body}\n }} }});\n"
            ),
            Language::Typescript,
        )
    }

    #[test]
    fn python_capabilities_positive_and_negative() {
        for (cap, yes, no) in [
            ("exec", "subprocess.run(a)", "x = subprocess.PIPE"),
            ("exec", "os.system(a)", "os.path.join(a)"),
            ("exec", "os.popen(a)", "# subprocess.run(a)"),
            ("exec", "launch(a, shell=True)", "s = \"subprocess.run(a)\""),
            ("eval", "eval(a)", "evaluate(a)"),
            ("eval", "exec(a)", "s = \"eval(a)\""),
            ("eval", "compile(a, 'f', 'exec')", "re.compile(a)"),
            ("fs-write", "open(a, \"w\")", "items.remove(a)"),
            (
                "fs-write",
                "open(os.path.join(a, 'x'), mode='a')",
                "s = 'open(a, \"w\")'",
            ),
            ("fs-write", "Path(a).write_text('x')", "# os.remove(a)"),
            ("fs-write", "shutil.rmtree(a)", "a.replace('b', 'c')"),
            ("fs-read", "return open(a).read()", "webbrowser.open(a)"),
            ("fs-read", "open(a, encoding='utf-8')", "s = 'open(a)'"),
            ("fs-read", "Path(a).read_text()", "urlopen_count = 1"),
            ("fs-read", "glob.glob(a)", "# glob.glob(a)"),
            ("network", "requests.get(a)", "requests.exceptions.Timeout"),
            ("network", "httpx.AsyncClient()", "s = 'requests.get(a)'"),
            ("sql", "cursor.execute(a)", "agent.execute(a)"),
            (
                "sql",
                "engine.run(text(\"SELECT 1\"))",
                "label = text('Selected')",
            ),
            ("env", "os.environ['K']", "# os.getenv('K')"),
            ("env", "os.getenv('K')", "s = 'os.environ'"),
        ] {
            assert_eq!(py_caps(yes), [cap], "{yes}");
            assert!(!py_caps(no).iter().any(|c| c == cap), "{no}");
        }
    }

    #[test]
    fn typescript_capabilities_positive_and_negative() {
        for (cap, yes, no) in [
            ("exec", "execSync(a)", "/x/.exec(a)"),
            ("exec", "child_process.spawn(a)", "// execSync(a)"),
            ("exec", "new Deno.Command(a); Deno.run(a)", "re.exec(a)"),
            ("exec", "Bun.spawn([a])", "const s = 'Bun.spawn(a)'"),
            ("eval", "eval(a)", "evaluate(a)"),
            ("eval", "new Function(a)", "const s = `eval(${a})`"),
            ("eval", "vm.runInContext(a, c)", "/* eval(a) */"),
            (
                "fs-write",
                "await fs.promises.writeFile(a, 'x')",
                "map.rm(a)",
            ),
            ("fs-write", "unlinkSync(a)", "const s = 'fs.rm(a)'"),
            ("fs-read", "await readFile(a)", "// fs.readFile(a)"),
            ("network", "await fetch(a)", "await repo.fetch(a)"),
            ("network", "axios.get(a)", "prefetch(a)"),
            ("sql", "prisma.$queryRaw`SELECT 1`", "api.query(a)"),
            ("sql", "knex.raw(a)", "const s = 'knex.raw(a)'"),
            ("env", "return process.env.KEY", "return process.envelope"),
        ] {
            assert_eq!(ts_caps(yes), [cap], "{yes}");
            assert!(!ts_caps(no).iter().any(|c| c == cap), "{no}");
        }
    }

    #[test]
    fn python_import_aliases_are_resolved() {
        let py = |imports: &str, body: &str| {
            caps(
                &format!("{imports}\n\n@tool\ndef t(a):\n    {body}\n"),
                Language::Python,
            )
        };
        for (imports, body, cap) in [
            ("from subprocess import run", "run(a)", "exec"),
            ("from subprocess import run as r", "r(a)", "exec"),
            (
                "from subprocess import (\n    PIPE,\n    Popen as P,  # c\n)",
                "P(a)",
                "exec",
            ),
            ("from subprocess import PIPE, \\\n    run", "run(a)", "exec"),
            ("import subprocess as sp", "sp.run(a)", "exec"),
            ("import json, subprocess as sp", "sp.run(a)", "exec"),
            ("from os import system", "system(a)", "exec"),
            (
                "try: from os import system\nexcept ImportError: pass",
                "system(a)",
                "exec",
            ),
            ("import os as o", "o.system(a)", "exec"),
            ("from builtins import eval as e", "e(a)", "eval"),
            ("import builtins as b", "b.eval(a)", "eval"),
            ("import builtins", "builtins.exec(a)", "eval"),
            ("from shutil import rmtree", "rmtree(a)", "fs-write"),
            ("from os import remove as rm", "rm(a)", "fs-write"),
            ("from os import listdir", "listdir(a)", "fs-read"),
            ("import requests as r", "r.get(a)", "network"),
            ("from requests import get", "get(a)", "network"),
            ("import httpx as h", "h.post(a)", "network"),
            (
                "from socket import create_connection as cc",
                "cc(a)",
                "network",
            ),
            ("from os import environ as E", "return E['K']", "env"),
        ] {
            assert_eq!(py(imports, body), [cap], "{imports}; {body}");
        }
        for (imports, body) in [
            ("def run(c):\n    return c", "run(a)"),
            ("from helpers import run", "run(a)"),
            ("from .subprocess import run", "run(a)"),
            ("# from subprocess import run", "run(a)"),
            ("s = \"from subprocess import run\"", "run(a)"),
            ("from subprocess import run", "a.run(a)"),
            ("from subprocess import run", "a = \"run(x)\""),
            ("from subprocess import run", "runner(a)"),
        ] {
            assert_eq!(py(imports, body), Vec::<String>::new(), "{imports}; {body}");
        }
    }

    #[test]
    fn typescript_import_aliases_are_resolved() {
        let ts = |imports: &str, body: &str| {
            caps(
                &format!(
                    "{imports}\nconst t = tool({{ description: 'd', execute: async (a) => {{ {body}\n }} }});\n"
                ),
                Language::Typescript,
            )
        };
        for (imports, body, cap) in [
            ("import * as sh from 'child_process';", "sh.exec(a)", "exec"),
            (
                "import sh from \"node:child_process\";",
                "sh.spawn(a)",
                "exec",
            ),
            (
                "const { exec: go } = require(\"child_process\");",
                "go(a)",
                "exec",
            ),
            (
                "const sh = require('node:child_process');",
                "sh.fork(a)",
                "exec",
            ),
            (
                "const sh = await import('child_process');",
                "sh.exec(a)",
                "exec",
            ),
            (
                "import { execSync as x } from \"child_process\";",
                "x(a)",
                "exec",
            ),
            (
                "import {\n  type ChildProcess,\n  spawn as s,\n} from 'child_process';",
                "s(a)",
                "exec",
            ),
            ("", "require('child_process').exec(a)", "exec"),
            (
                "import * as v from 'node:vm';",
                "v.runInNewContext(a)",
                "eval",
            ),
            (
                "import { runInThisContext } from 'vm';",
                "runInThisContext(a)",
                "eval",
            ),
            ("import f from 'fs';", "f.rmSync(a)", "fs-write"),
            (
                "import { rm } from 'node:fs/promises';",
                "await rm(a)",
                "fs-write",
            ),
            (
                "import { promises as p } from 'fs';",
                "await p.readFile(a)",
                "fs-read",
            ),
            ("import ax from 'axios';", "ax.post(a)", "network"),
            ("import h from 'node:https';", "h.request(a)", "network"),
            ("import f2 from 'node-fetch';", "await f2(a)", "network"),
        ] {
            assert_eq!(ts(imports, body), [cap], "{imports} {body}");
        }
        for (imports, body) in [
            ("function exec2(c) { return c }", "exec2(a)"),
            ("import { exec as go } from './shell';", "go(a)"),
            ("// import * as sh from 'child_process';", "sh.exec(a)"),
            ("import * as sh from 'child_process';", "a.sh.exec(a)"),
            ("import { rm } from 'fs';", "map.rm(a)"),
        ] {
            assert_eq!(ts(imports, body), Vec::<String>::new(), "{imports} {body}");
        }
    }

    #[test]
    fn typescript_declarations_are_followed_when_unique() {
        let ts = |decls: &str| {
            caps(
                &format!("{decls}\nconst t = tool({{ description: 'd', execute: go }});\n"),
                Language::Typescript,
            )
        };
        for decls in [
            "function go<T>(a: T) { eval(a) }",
            "function *go(a) { eval(a) }",
            "const go: (a: string) => void = (a) => eval(a);",
            "let x: string\nconst go = async (a) => { eval(a) };",
        ] {
            assert_eq!(ts(decls), ["eval"], "{decls}");
        }
        for decls in [
            "function go(a) { eval(a) }\nconst go = (a) => a;",
            "const s = 'function go(a) { eval(a) }';",
        ] {
            assert_eq!(ts(decls), Vec::<String>::new(), "{decls}");
        }
    }

    #[test]
    fn python_bodies_of_each_tool_shape() {
        let py = |src: &str| caps(src, Language::Python);
        // Only the tool's own block, not what follows or a string that looks like a dedent.
        assert_eq!(
            py("@tool\ndef t(a):\n    return a\n\ndef u():\n    os.system('x')\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            py("@tool\ndef t(a):\n    q = \"\"\"\nx\n\"\"\"\n    os.system(q)\n"),
            ["exec"]
        );
        assert_eq!(
            py(
                "class T(BaseTool):\n    name = 't'\n    def _run(self, a):\n        os.system(a)\n    async def _arun(self, a):\n        requests.get(a)\n    def helper(self):\n        eval(a)\n"
            ),
            ["exec", "network"]
        );
        assert_eq!(
            py("def f(a):\n    eval(a)\n\nx = StructuredTool.from_function(func=f, name='x')\n"),
            ["eval"]
        );
        assert_eq!(
            py(
                "class T(BaseTool):\n    name = 't'\n    async def execute(self, a):\n        os.system(a)\n"
            ),
            ["exec"]
        );
        // Not found, ambiguous or in another module: nothing.
        assert_eq!(
            py("x = StructuredTool.from_function(func=f, name='x')\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            py("def f():\n    eval(1)\n\nx = StructuredTool.from_function(func=mod.f, name='x')\n"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn typescript_bodies_of_each_tool_shape() {
        let ts = |src: &str| caps(src, Language::Typescript);
        for src in [
            "const t = tool({ description: 'd', async execute(a) { execSync(a) } });",
            "async function go(a): Promise<{ ok: boolean }> { execSync(a) }\nconst t = tool({ description: 'd', execute: go });",
            "const execute = async (a) => {\n  execSync(a)\n}\nconst t = tool({ description: 'd', execute });",
            "const t = tool(async (a) => execSync(a), { name: 't' });",
            "server.tool('t', { a: z.string() }, async (a) => { execSync(a) });",
            "const h = async (a) => execSync(a);\nserver.registerTool('t', {}, h);",
        ] {
            assert_eq!(ts(src), ["exec"], "{src}");
        }
        assert_eq!(
            ts(
                "const t = tool({ description: 'd', execute: imported });\nfunction other() { execSync(1) }\n"
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            ts("const t = tool({ description: 'run execSync(x)' });"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn python_helpers_of_the_same_file_are_followed() {
        let py = |src: &str| caps(src, Language::Python);
        let tool = "@tool\ndef t(a):\n    h1(a)\n\n";
        // Direct, and three calls deep.
        assert_eq!(
            py(&format!("{tool}def h1(a):\n    os.system(a)\n")),
            ["exec"]
        );
        let chain =
            "def h1(a):\n    h2(a)\ndef h2(a):\n    h3(a)\ndef h3(a):\n    eval(a)\n    h4(a)\n";
        assert_eq!(
            py(&format!("{tool}{chain}def h4(a):\n    os.system(a)\n")),
            ["eval"]
        );
        // Recursion, direct and mutual, terminates.
        assert_eq!(
            py(&format!(
                "{tool}def h1(a):\n    h2(a)\n    h1(a)\ndef h2(a):\n    h1(a)\n    t(a)\n    eval(a)\n"
            )),
            ["eval"]
        );
        // Imported, someone else's method, ambiguous, only named in a string: not followed.
        for src in [
            format!("from other import h1\n{tool}"),
            "@tool\ndef t(a):\n    a.h1()\n\ndef h1(a):\n    eval(a)\n".to_owned(),
            format!("{tool}def h1(a):\n    eval(a)\ndef h1(a):\n    eval(a)\n"),
            "@tool\ndef t(a):\n    s = 'h1(a)'\n\ndef h1(a):\n    eval(a)\n".to_owned(),
        ] {
            assert_eq!(py(&src), Vec::<String>::new(), "{src}");
        }
        // `self.` means the method of the caller's class.
        assert_eq!(
            py(
                "class A:\n    def _go(self):\n        eval(1)\n\nclass T(BaseTool):\n    name = 't'\n    def _run(self, a):\n        self._go(a)\n    def _go(self, a):\n        os.system(a)\n"
            ),
            ["exec"]
        );
    }

    #[test]
    fn typescript_helpers_of_the_same_file_are_followed() {
        let ts = |src: &str| caps(src, Language::Typescript);
        let tool = "const t = tool({ description: 'd', execute: async (a) => { h1(a) } });\n";
        for helper in [
            "function h1(a) { h2(a) }\nconst h2 = (a) => execSync(a);\n",
            "const h1 = async (a) => {\n  execSync(a)\n}\n",
            "function h1(a) { new R().go(a) }\nclass R {\n  go(a) { this.run(a) }\n  private async run(a): Promise<void> {\n    execSync(a)\n  }\n}\nconst x = this.go;\nfunction h9() {}\n",
        ] {
            let want: &[&str] = if helper.contains("new R()") {
                &[] // `x.go(` is someone else's method.
            } else {
                &["exec"]
            };
            assert_eq!(ts(&format!("{tool}{helper}")), want, "{helper}");
        }
        assert_eq!(
            ts(
                "class R {\n  t = tool({ description: 'd', execute: async (a) => this.run(a) });\n  run = async (a) => {\n    execSync(a)\n  }\n}\n"
            ),
            ["exec"]
        );
        assert_eq!(
            ts(&format!("import {{ h1 }} from './o';\n{tool}")),
            Vec::<String>::new()
        );
    }

    #[test]
    fn client_objects_are_network_only_next_to_an_http_import() {
        let py = |head: &str, body: &str| {
            caps(
                &format!("{head}\n@tool\ndef t(self, a):\n    {body}\n"),
                Language::Python,
            )
        };
        for body in [
            "self.client.get(a)",
            "client.get('/metrics')",
            "s.get(f\"{a}/x\")",
            "session.post(a)",
        ] {
            assert_eq!(py("import os, httpx", body), ["network"], "{body}");
            assert_eq!(py("from aiohttp import ClientSession", body), ["network"]);
            assert_eq!(py("import os", body), Vec::<String>::new(), "{body}");
        }
        assert_eq!(
            py("s = 'import requests'", "d.get(a)"),
            Vec::<String>::new()
        );
        assert_eq!(py("import httpx", "a.get('name')"), Vec::<String>::new());
        assert_eq!(py("import httpx", "registry.get(a)"), Vec::<String>::new());
        let ts = |head: &str| {
            caps(
                &format!(
                    "{head}\nconst t = tool({{ description: 'd', execute: async (a) => api.post(a) }});\n"
                ),
                Language::Typescript,
            )
        };
        assert_eq!(ts("import got from 'got';"), ["network"]);
        assert_eq!(ts("const x = require(\"axios\");"), ["network"]);
        assert_eq!(ts("import x from 'gotham';"), Vec::<String>::new());
    }

    #[test]
    fn capabilities_change_the_tool_hash() {
        let rules = RuleSet::embedded().unwrap();
        let sha = |body: &str| {
            let src = format!("@tool\ndef t(a):\n    {body}\n");
            assemble(acc_of(&src, "a.py", Language::Python), &rules).tools[0]
                .sha256
                .clone()
        };
        assert_eq!(sha("return a"), sha("return a + 1"));
        assert_ne!(sha("return a"), sha("os.system(a)"));
    }

    #[test]
    fn model_table_keys_are_not_models() {
        let src = "PRICES = {\"gpt-4.1-nano\": (0.1, 0.4), 'gpt-4o': 1_000,}\nCTX = [(\"claude-sonnet-4-20250514\", 200_000)]\nm = call(\"gpt-4o-mini\", 0.2)\nuse = \"gpt-4.1-mini\"\n";
        let acc = acc_of(src, "a.py", Language::Python);
        let ids: Vec<_> = acc.models.keys().map(|k| k.1.as_str()).collect();
        assert_eq!(ids, ["gpt-4.1-mini", "gpt-4o-mini"], "{ids:?}");
    }

    #[test]
    fn generic_mcp_names_fall_back_to_url_or_package() {
        assert_eq!(
            url_label("https://api.example.com/v1/mcp?x=1"),
            Some("api.example.com/mcp".to_owned())
        );
        assert_eq!(url_label("https://h.io/"), Some("h.io".to_owned()));
        assert_eq!(url_label("nope"), None);
        let acc = acc_of(
            "from mcp import StdioServerParameters\nserver_params = StdioServerParameters(command=\"npx\", args=[\"-y\", \"pkg-x@1\"])\n",
            "a.py",
            Language::Python,
        );
        assert_eq!(acc.mcp[0].name, "pkg-x");
    }
}
