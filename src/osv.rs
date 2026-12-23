//! Known vulnerabilities from <https://api.osv.dev>: the only network access of ai-lockfile,
//! made only with `--online` or a `[policy] osv` of `warn` or `fail`.
//!
//! Sent: ecosystem, package name and version of packages that come from a public registry,
//! then the advisory ids OSV answered with. Nothing else.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::audit::is_pinned_version;
use crate::error::{Error, Result};
use crate::lock::{Lock, Mcp};
use crate::rules::Ecosystem;

const API: &str = "https://api.osv.dev";
/// Replaces the API address. For tests only.
pub const URL_ENV: &str = "AI_LOCKFILE_OSV_URL";
const TIMEOUT: Duration = Duration::from_secs(10);
/// Largest `querybatch` OSV accepts.
const BATCH: usize = 1000;

const PUBLIC_NPM: &[&str] = &["https://registry.npmjs.org", "https://registry.yarnpkg.com"];
/// Env names that point uv or pip somewhere else.
const PYPI_ENV: &[&str] = &[
    "PIP_CONFIG_FILE",
    "PIP_EXTRA_INDEX_URL",
    "PIP_FIND_LINKS",
    "PIP_INDEX_URL",
    "PIP_NO_INDEX",
    "UV_CONFIG_FILE",
    "UV_DEFAULT_INDEX",
    "UV_EXTRA_INDEX_URL",
    "UV_FIND_LINKS",
    "UV_INDEX",
    "UV_INDEX_URL",
    "UV_NO_INDEX",
];
const PYPI_FLAGS: &[&str] = &[
    "--config-file",
    "--default-index",
    "--directory",
    "--extra-index-url",
    "--find-links",
    "--index",
    "--index-url",
    "--no-index",
    "--pip-args",
    "--project",
];
/// uv settings that change where packages come from.
const UV_KEYS: &[&str] = &[
    "default-index",
    "extra-index-url",
    "find-links",
    "index",
    "index-url",
    "no-index",
];

/// The `[policy] osv` key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Only `--online` queries.
    #[default]
    Off,
    /// Query and print; do not fail.
    Warn,
    /// Query and fail with exit code 2.
    Fail,
}

/// A package version that may be sent to OSV.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Target {
    /// Registry.
    pub ecosystem: Ecosystem,
    /// Package name.
    pub name: String,
    /// Exact version.
    pub version: String,
    /// File that brings it in (never sent).
    pub file: String,
}

/// One known vulnerability of one package version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Vulnerability {
    /// OSV id.
    pub id: String,
    /// Database severity (`HIGH`) or CVSS vector, when published.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Package name.
    pub package: String,
    /// Affected version in use.
    pub version: String,
    /// Versions that fix it, when published (one per release branch).
    pub fixed: Vec<String>,
    /// File that brings the package in.
    pub file: String,
}

/// Result of a check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Outcome {
    /// Package versions sent to OSV.
    pub checked: usize,
    /// What was found.
    pub vulnerabilities: Vec<Vulnerability>,
    /// Components and MCP packages that were not sent, with the reason when known.
    pub not_checked: Vec<String>,
}

/// The HTTP client. Proxies come from the environment (`HTTPS_PROXY`, `NO_PROXY`...).
pub struct Http {
    agent: ureq::Agent,
    base: String,
}

impl Http {
    /// A client for `base`.
    #[must_use]
    pub fn new(base: &str) -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .user_agent(concat!("ai-lockfile/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Self {
            agent,
            base: base.trim_end_matches('/').to_owned(),
        }
    }

    /// The real API, or [`URL_ENV`].
    #[must_use]
    pub fn from_env() -> Self {
        Self::new(&std::env::var(URL_ENV).unwrap_or_else(|_| API.to_owned()))
    }

    /// POST when there is a body, else GET.
    fn call(&self, path: &str, body: Option<&Value>) -> Result<Value> {
        let url = format!("{}{path}", self.base);
        let fail = |e: String| Error::invalid(&url, format!("OSV check failed: {e}"));
        let response = match body {
            Some(b) => self
                .agent
                .post(&url)
                .content_type("application/json")
                .send(b.to_string()),
            None => self.agent.get(&url).call(),
        };
        let text = response
            .and_then(|mut r| r.body_mut().read_to_string())
            .map_err(|e| fail(e.to_string()))?;
        serde_json::from_str(&text).map_err(|e| fail(format!("invalid response: {e}")))
    }
}

/// Checks `lock` when `online` or `mode` ask for it. `connect` is not called otherwise,
/// nor when there is nothing to send.
pub fn run(
    online: bool,
    mode: Mode,
    lock: &Lock,
    root: &Path,
    connect: impl FnOnce() -> Http,
) -> Result<Option<Outcome>> {
    if !online && mode == Mode::Off {
        return Ok(None);
    }
    let (targets, not_checked) = targets(lock, root);
    let mut out = Outcome {
        not_checked,
        ..Outcome::default()
    };
    // The same version brought in by two files is one query.
    let mut unique = targets;
    unique
        .dedup_by(|a, b| (a.ecosystem, &a.name, &a.version) == (b.ecosystem, &b.name, &b.version));
    out.checked = unique.len();
    if unique.is_empty() {
        return Ok(Some(out));
    }
    let http = connect();
    let mut advisories: BTreeMap<String, Value> = BTreeMap::new();
    for batch in unique.chunks(BATCH) {
        for (target, ids) in batch.iter().zip(query(&http, batch)?) {
            for id in ids {
                if !advisories.contains_key(&id) {
                    let detail = http.call(&format!("/v1/vulns/{id}"), None)?;
                    advisories.insert(id.clone(), detail);
                }
                out.vulnerabilities
                    .extend(vulnerability(&id, &advisories[&id], target));
            }
        }
    }
    Ok(Some(out))
}

fn ecosystem_name(e: Ecosystem) -> &'static str {
    if e == Ecosystem::Pypi { "PyPI" } else { "npm" }
}

/// The body of `/v1/querybatch`: (target, page token) pairs.
fn request(queries: &[(&Target, Option<String>)]) -> Value {
    let queries: Vec<Value> = queries
        .iter()
        .map(|(t, page)| {
            let mut q = json!({
                "package": {"ecosystem": ecosystem_name(t.ecosystem), "name": t.name},
                "version": t.version,
            });
            if let Some(p) = page {
                q["page_token"] = json!(p);
            }
            q
        })
        .collect();
    json!({ "queries": queries })
}

/// Advisory ids per target of one `querybatch` answer, and the next page tokens.
fn parse_batch(response: &Value, expected: usize) -> Result<Vec<(Vec<String>, Option<String>)>> {
    let bad = || Error::invalid("OSV", "unexpected querybatch response");
    let results = response["results"].as_array().ok_or_else(bad)?;
    if results.len() != expected {
        return Err(bad());
    }
    results
        .iter()
        .map(|r| {
            let ids = r["vulns"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|v| {
                    v["id"]
                        .as_str()
                        // The id goes into a URL path.
                        .filter(|id| {
                            id.chars()
                                .all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c))
                        })
                        .map(str::to_owned)
                        .ok_or_else(bad)
                })
                .collect::<Result<Vec<_>>>()?;
            Ok((ids, r["next_page_token"].as_str().map(str::to_owned)))
        })
        .collect()
}

fn query(http: &Http, targets: &[Target]) -> Result<Vec<BTreeSet<String>>> {
    let mut found = vec![BTreeSet::new(); targets.len()];
    let mut pending: Vec<(usize, Option<String>)> = (0..targets.len()).map(|i| (i, None)).collect();
    while !pending.is_empty() {
        let body: Vec<_> = pending
            .iter()
            .map(|(i, page)| (&targets[*i], page.clone()))
            .collect();
        let response = http.call("/v1/querybatch", Some(&request(&body)))?;
        let pages = parse_batch(&response, pending.len())?;
        let mut next = Vec::new();
        for ((i, _), (ids, page)) in pending.iter().zip(pages) {
            found[*i].extend(ids);
            if let Some(p) = page {
                next.push((*i, Some(p)));
            }
        }
        pending = next;
    }
    Ok(found)
}

/// PyPI names compare without case and with `-`, `_` and `.` equal.
fn same_name(ecosystem: Ecosystem, a: &str, b: &str) -> bool {
    let norm = |s: &str| s.to_ascii_lowercase().replace(['_', '.'], "-");
    a == b || ecosystem == Ecosystem::Pypi && norm(a) == norm(b)
}

/// Reads an advisory (`/v1/vulns/{id}`); `None` when it was withdrawn.
fn vulnerability(id: &str, advisory: &Value, t: &Target) -> Option<Vulnerability> {
    if advisory.get("withdrawn").is_some() {
        return None;
    }
    let affected: Vec<&Value> = advisory["affected"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| {
            a["package"]["ecosystem"] == ecosystem_name(t.ecosystem)
                && a["package"]["name"]
                    .as_str()
                    .is_some_and(|n| same_name(t.ecosystem, n, &t.name))
        })
        .collect();
    let severity = advisory["database_specific"]["severity"]
        .as_str()
        .or_else(|| advisory["severity"][0]["score"].as_str())
        .or_else(|| {
            affected
                .iter()
                .find_map(|a| a["severity"][0]["score"].as_str())
        })
        .map(str::to_owned);
    let fixed: BTreeSet<String> = affected
        .iter()
        .flat_map(|a| a["ranges"].as_array().into_iter().flatten())
        .filter(|r| r["type"] != "GIT")
        .flat_map(|r| r["events"].as_array().into_iter().flatten())
        .filter_map(|e| e["fixed"].as_str().map(str::to_owned))
        .collect();
    Some(Vulnerability {
        id: id.to_owned(),
        severity,
        package: t.name.clone(),
        version: t.version.clone(),
        fixed: fixed.into_iter().collect(),
        file: t.file.clone(),
    })
}

fn valid_name(ecosystem: Ecosystem, name: &str) -> bool {
    let part = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.~".contains(c))
    };
    match name.strip_prefix('@') {
        Some(scoped) => {
            ecosystem == Ecosystem::Npm
                && scoped
                    .split_once('/')
                    .is_some_and(|(s, n)| part(s) && part(n))
        }
        None => part(name),
    }
}

/// `(name, version)` pairs a lockfile says come from a public registry. Formats that do not
/// record the registry (pnpm, bun, Yarn Berry, pdm) and requirements files yield nothing.
fn public_packages(file_name: &str, text: &str) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    let public_npm = |url: &str| PUBLIC_NPM.iter().any(|r| url.starts_with(&format!("{r}/")));
    let public_pypi = |url: &str| url.trim_end_matches('/') == "https://pypi.org/simple";
    match file_name {
        "uv.lock" | "poetry.lock" => {
            let Ok(doc) = toml::from_str::<toml::Value>(text) else {
                return out;
            };
            for p in doc
                .get("package")
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
            {
                let str_of = |k| p.get(k).and_then(toml::Value::as_str);
                let source = p.get("source");
                let public = if file_name == "uv.lock" {
                    source
                        .and_then(|s| s.get("registry"))
                        .and_then(toml::Value::as_str)
                        .is_some_and(public_pypi)
                } else {
                    // Poetry writes a source only for what does not come from PyPI.
                    source.is_none()
                };
                if let (true, Some(n), Some(v)) = (public, str_of("name"), str_of("version")) {
                    out.insert((n.to_owned(), v.to_owned()));
                }
            }
        }
        "Pipfile.lock" => {
            let Ok(doc) = serde_json::from_str::<Value>(text) else {
                return out;
            };
            let sources = doc["_meta"]["sources"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let public = |s: &Value| s["url"].as_str().is_some_and(public_pypi);
            for group in ["default", "develop"] {
                for (name, p) in doc[group].as_object().into_iter().flatten() {
                    let from_pypi = match p["index"].as_str() {
                        Some(i) => sources.iter().any(|s| s["name"] == i && public(s)),
                        None => !sources.is_empty() && sources.iter().all(public),
                    };
                    if let (true, Some(v)) = (from_pypi, p["version"].as_str()) {
                        out.insert((name.clone(), v.trim_start_matches("==").to_owned()));
                    }
                }
            }
        }
        "package-lock.json" | "npm-shrinkwrap.json" => {
            let Ok(doc) = serde_json::from_str::<Value>(text) else {
                return out;
            };
            // lockfileVersion 2 and 3 key by path, version 1 by name.
            for (table, by_path) in [("packages", true), ("dependencies", false)] {
                for (key, p) in doc[table].as_object().into_iter().flatten() {
                    let name = match key.rsplit_once("node_modules/") {
                        Some((_, n)) if by_path => n,
                        None if !by_path => key,
                        _ => continue,
                    };
                    // An alias (`"name"` differs) installs another package under this name.
                    let alias = p["name"].as_str().is_some_and(|n| n != name);
                    if let (false, Some(v), Some(url)) =
                        (alias, p["version"].as_str(), p["resolved"].as_str())
                        && public_npm(url)
                    {
                        out.insert((name.to_owned(), v.to_owned()));
                    }
                }
            }
        }
        "yarn.lock" => {
            let (mut names, mut version) = (Vec::new(), "");
            for line in text.lines() {
                if !line.starts_with(' ') {
                    names = line
                        .trim_end_matches(':')
                        .split(", ")
                        .filter_map(|spec| {
                            let spec = spec.trim_matches('"');
                            let at = spec.get(1..)?.find('@')? + 1;
                            (!spec[at..].starts_with("@npm:")).then(|| spec[..at].to_owned())
                        })
                        .collect();
                    version = "";
                } else if let Some(v) = line.trim().strip_prefix("version ") {
                    version = v.trim_matches('"');
                } else if let Some(url) = line.trim().strip_prefix("resolved ")
                    && public_npm(url.trim_matches('"'))
                {
                    out.extend(names.iter().map(|n| (n.clone(), version.to_owned())));
                }
            }
        }
        _ => {}
    }
    out
}

/// Whether a command line flag points the launcher somewhere else.
fn override_flag(ecosystem: Ecosystem, word: &str) -> bool {
    let word = word.trim_matches(['"', '\'']);
    let flag = word.split('=').next().unwrap_or(word).to_ascii_lowercase();
    if !flag.starts_with('-') {
        return false;
    }
    if ecosystem == Ecosystem::Npm {
        flag.contains("registry")
            || ["--config", "--globalconfig", "--userconfig"].contains(&flag.as_str())
    } else {
        // `-iURL` and `-fURL` may come attached.
        PYPI_FLAGS.contains(&flag.as_str()) || word.starts_with("-i") || word.starts_with("-f")
    }
}

/// Looks for override env names (and `cwd`, `envFile`, which move or hide the settings) anywhere
/// in the file that declares the server. The lock drops names such as `npm_config_@a:registry`,
/// and this works for every config format without reading any value.
fn override_name(ecosystem: Ecosystem, text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || "\"'`=,;{}[]()".contains(c))
        .map(|t| t.trim_matches(':').to_ascii_uppercase())
        .any(|t| {
            t == "CWD"
                || t == "ENVFILE"
                || if ecosystem == Ecosystem::Npm {
                    ["NPM_CONFIG_", "YARN_", "BUN_CONFIG_"]
                        .iter()
                        .any(|p| t.starts_with(p))
                        && ["REGISTRY", "SCOPES", "USERCONFIG", "GLOBALCONFIG"]
                            .iter()
                            .any(|k| t.contains(k))
                } else {
                    PYPI_ENV.contains(&t.as_str())
                }
        })
}

fn public_npm_url(url: &str) -> bool {
    PUBLIC_NPM.contains(&url.trim().trim_matches(['"', '\'']).trim_end_matches('/'))
}

/// Whether a project config file sends the ecosystem's packages somewhere else.
/// A file that cannot be parsed counts as doing so.
fn override_config(file: &str, text: &str) -> bool {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with(['#', ';']));
    match file {
        ".npmrc" | ".yarnrc" => lines.any(|l| {
            let Some((key, url)) = l.split_once(|c: char| c == '=' || c.is_whitespace()) else {
                return false;
            };
            let key = key.trim_matches(['"', '\'']);
            (key == "registry" || key.ends_with(":registry"))
                && !public_npm_url(url.trim_start_matches([' ', '=']))
        }),
        ".yarnrc.yml" | "pnpm-workspace.yaml" => lines.any(|l| {
            l.contains("npmScopes")
                || l.contains("registries")
                || l.split_once("npmRegistryServer:")
                    .or_else(|| l.strip_prefix("registry:").map(|v| ("", v)))
                    .is_some_and(|(_, url)| !public_npm_url(url))
        }),
        "pip.conf" | "pip.ini" => lines.any(|l| {
            ["index-url", "extra-index-url", "find-links", "no-index"]
                .iter()
                .any(|k| l.trim_start_matches('-').starts_with(k))
        }),
        _ => {
            let Ok(doc) = toml::from_str::<toml::Value>(text) else {
                return true;
            };
            let get = |table: &'static str| doc.get(table);
            let uv_override = |uv: &toml::Value| {
                UV_KEYS
                    .iter()
                    .any(|k| uv.get(k).is_some() || uv.get("pip").and_then(|p| p.get(k)).is_some())
            };
            match file {
                "uv.toml" => uv_override(&doc),
                "pyproject.toml" => get("tool").is_some_and(|tool| {
                    tool.get("uv").is_some_and(uv_override)
                        || ["poetry", "pdm"]
                            .iter()
                            .any(|t| tool.get(t).and_then(|t| t.get("source")).is_some())
                }),
                // bunfig.toml
                _ => get("install").is_some_and(|install| {
                    install.get("scopes").is_some()
                        || install.get("registry").is_some_and(|r| {
                            !r.as_str()
                                .or_else(|| r.get("url").and_then(toml::Value::as_str))
                                .is_some_and(public_npm_url)
                        })
                }),
            }
        }
    }
}

/// Why the registry a server's package comes from is in doubt, if it is.
fn registry_override(root: &Path, m: &Mcp, ecosystem: Ecosystem) -> Option<String> {
    let command = m.command.as_deref().unwrap_or_default();
    if command
        .split_whitespace()
        .any(|w| override_flag(ecosystem, w))
    {
        return Some("registry option in its arguments".to_owned());
    }
    let Ok(declared) = std::fs::read_to_string(root.join(&m.file)) else {
        return Some(format!("cannot read {}", m.file));
    };
    if override_name(ecosystem, &declared) || m.env.iter().any(|e| override_name(ecosystem, e)) {
        return Some(format!("registry or directory setting in {}", m.file));
    }
    let files: &[&str] = if ecosystem == Ecosystem::Npm {
        &[
            ".npmrc",
            ".yarnrc",
            ".yarnrc.yml",
            "pnpm-workspace.yaml",
            "bunfig.toml",
            ".bunfig.toml",
        ]
    } else {
        &["uv.toml", "pyproject.toml", "pip.conf", "pip.ini"]
    };
    // The directory of the declaring file and every one above it, up to the project root.
    for dir in Path::new(&m.file).ancestors().skip(1) {
        for file in files {
            let path = dir.join(file);
            match std::fs::read_to_string(root.join(&path)) {
                Ok(text) if override_config(file, &text) => {
                    return Some(format!("registry set in {}", path.display()));
                }
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Some(format!("cannot read {}", path.display()));
                }
                _ => {}
            }
        }
    }
    None
}

/// The registry package an MCP server is launched from, or why it is not sent.
fn mcp_target(root: &Path, m: &Mcp) -> std::result::Result<Target, String> {
    let unknown = || "no exact version from a public registry".to_owned();
    let program = m
        .command
        .as_deref()
        .and_then(|c| c.split_whitespace().next())
        .and_then(|p| p.rsplit(['/', '\\']).next())
        .ok_or_else(unknown)?;
    let ecosystem = match program.trim_end_matches(".cmd").trim_end_matches(".exe") {
        "npx" | "bunx" | "pnpm" | "pnpx" | "yarn" | "bun" => Ecosystem::Npm,
        "uvx" | "uv" | "pipx" => Ecosystem::Pypi,
        _ => return Err(unknown()),
    };
    if let Some(reason) = registry_override(root, m, ecosystem) {
        return Err(reason);
    }
    let name = m.package.as_deref().and_then(|p| p.split('[').next());
    match (name, m.version.as_deref()) {
        (Some(name), Some(version))
            if valid_name(ecosystem, name)
                && is_pinned_version(version)
                && !version.starts_with("sha256:") =>
        {
            Ok(Target {
                ecosystem,
                name: name.to_owned(),
                version: version.to_owned(),
                file: m.file.clone(),
            })
        }
        _ => Err(unknown()),
    }
}

/// What may be sent, sorted, and what is left out (for the user, never sent).
#[must_use]
pub fn targets(lock: &Lock, root: &Path) -> (Vec<Target>, Vec<String>) {
    let mut out = BTreeSet::new();
    let mut skipped = BTreeSet::new();
    let mut read: BTreeMap<&str, BTreeSet<(String, String)>> = BTreeMap::new();
    for c in &lock.components {
        if c.resolved.is_empty() {
            skipped.insert(format!("{} (no locked version)", c.id));
        }
        let sep = if c.ecosystem == Ecosystem::Pypi {
            "=="
        } else {
            "@"
        };
        for resolved in &c.resolved {
            let found = resolved.rsplit_once(sep).and_then(|(name, version)| {
                let pair = (name.to_owned(), version.to_owned());
                let file = c.manifests.iter().find(|file| {
                    read.entry(file)
                        .or_insert_with(|| {
                            let base = file.rsplit('/').next().unwrap_or(file);
                            let text = std::fs::read_to_string(root.join(file)).unwrap_or_default();
                            public_packages(base, &text)
                        })
                        .contains(&pair)
                })?;
                (valid_name(c.ecosystem, name) && is_pinned_version(version)).then(|| Target {
                    ecosystem: c.ecosystem,
                    name: name.to_owned(),
                    version: version.to_owned(),
                    file: file.clone(),
                })
            });
            match found {
                Some(t) => {
                    out.insert(t);
                }
                None => {
                    skipped.insert(resolved.clone());
                }
            }
        }
    }
    // A name held back for one server is not sent for another one either.
    let mut held = BTreeSet::new();
    let mut servers = Vec::new();
    // Redaction can swallow the package (`-iURL pkg`): the server is still reported.
    let listed = |m: &&Mcp| {
        m.package.is_some() || m.command.as_ref().is_some_and(|c| c.contains("<redacted>"))
    };
    for m in lock.mcp.iter().filter(listed) {
        match mcp_target(root, m) {
            Ok(t) => servers.push((t, m)),
            Err(reason) => {
                held.extend(m.package.as_deref().and_then(|p| p.split('[').next()));
                skipped.insert(format!("MCP server {} ({reason})", m.name));
            }
        }
    }
    for (t, m) in servers {
        if held.contains(t.name.as_str()) {
            skipped.insert(format!(
                "MCP server {} (held back for another server)",
                m.name
            ));
        } else {
            out.insert(t);
        }
    }
    (out.into_iter().collect(), skipped.into_iter().collect())
}

/// Renders a check for the terminal.
#[must_use]
pub fn render(o: &Outcome) -> String {
    let mut s = format!(
        "Known vulnerabilities (OSV): {} in {} package version{} checked\n",
        o.vulnerabilities.len(),
        o.checked,
        if o.checked == 1 { "" } else { "s" }
    );
    for v in &o.vulnerabilities {
        let _ = writeln!(s, "[high] {}", summary(v));
    }
    if !o.not_checked.is_empty() {
        let _ = writeln!(
            s,
            "Not checked (nothing sent about these): {}",
            o.not_checked.join(", ")
        );
    }
    s
}

/// One vulnerability in a line.
#[must_use]
pub fn summary(v: &Vulnerability) -> String {
    let mut s = format!("{} {}@{}", v.id, v.package, v.version);
    if let Some(severity) = &v.severity {
        let _ = write!(s, " severity {severity}");
    }
    if !v.fixed.is_empty() {
        let _ = write!(s, " fixed in {}", v.fixed.join(", "));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::Component;
    use crate::rules::Kind;

    fn component(id: &str, ecosystem: Ecosystem, resolved: &[&str], file: &str) -> Component {
        Component {
            id: id.into(),
            name: id.into(),
            kind: Kind::Framework,
            ecosystem,
            provider: None,
            resolved: resolved.iter().map(|s| (*s).to_owned()).collect(),
            declared: vec![],
            manifests: vec![file.into()],
            used_in: vec![],
        }
    }

    fn server(name: &str, command: &str, env: &[&str]) -> Mcp {
        crate::scan::mcp_entry(
            ".mcp.json",
            name,
            Some(command.into()),
            None,
            None,
            env.iter().map(|s| (*s).to_owned()).collect(),
        )
    }

    fn write(dir: &Path, file: &str, text: &str) {
        std::fs::write(dir.join(file), text).unwrap();
    }

    fn names(targets: &[Target]) -> Vec<String> {
        targets
            .iter()
            .map(|t| format!("{}@{}", t.name, t.version))
            .collect()
    }

    #[test]
    fn only_public_registry_packages_are_sent() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let uv = |name: &str, source: &str| {
            format!("[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\n{source}\n")
        };
        write(
            d,
            "uv.lock",
            &[
                uv("pub", "source = { registry = \"https://pypi.org/simple\" }"),
                uv(
                    "priv",
                    "source = { registry = \"https://pypi.corp.example/simple\" }",
                ),
                uv("gitdep", "source = { git = \"https://github.com/o/r\" }"),
                uv("nosource", ""),
            ]
            .concat(),
        );
        write(
            d,
            "poetry.lock",
            "[[package]]\nname = \"po\"\nversion = \"1.0\"\n[[package]]\nname = \"popriv\"\nversion = \"1.0\"\n[package.source]\ntype = \"legacy\"\nurl = \"https://corp/simple\"\n",
        );
        write(d, "requirements.txt", "reqonly==1.0.0\n");
        write(
            d,
            "package-lock.json",
            r#"{"packages": {
                "node_modules/npmpub": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/npmpub/-/n.tgz"},
                "node_modules/@corp/x": {"version": "1.0.0", "resolved": "https://npm.corp.example/x.tgz"},
                "node_modules/aliased": {"name": "@corp/real", "version": "1.0.0", "resolved": "https://registry.npmjs.org/a.tgz"},
                "node_modules/gitx": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/o/r.git"}}}"#,
        );
        write(
            d,
            "yarn.lock",
            "\"yn@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/yn/-/yn.tgz\"\n\n\"yc@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://npm.corp.example/yc.tgz\"\n",
        );
        write(
            d,
            "pnpm-lock.yaml",
            "packages:\n  pn@1.0.0:\n    resolution: {}\n",
        );
        let py = |id: &str, file: &str, v: &str| {
            component(id, Ecosystem::Pypi, &[&format!("{id}=={v}")], file)
        };
        let js =
            |id: &str, file: &str| component(id, Ecosystem::Npm, &[&format!("{id}@1.0.0")], file);
        let lock = Lock {
            components: vec![
                py("pub", "uv.lock", "1.0.0"),
                py("priv", "uv.lock", "1.0.0"),
                py("gitdep", "uv.lock", "1.0.0"),
                py("nosource", "uv.lock", "1.0.0"),
                py("po", "poetry.lock", "1.0"),
                py("popriv", "poetry.lock", "1.0"),
                py("reqonly", "requirements.txt", "1.0.0"),
                js("npmpub", "package-lock.json"),
                js("@corp/x", "package-lock.json"),
                js("aliased", "package-lock.json"),
                js("gitx", "package-lock.json"),
                js("yn", "yarn.lock"),
                js("yc", "yarn.lock"),
                js("pn", "pnpm-lock.yaml"),
                component("unresolved", Ecosystem::Npm, &[], "package.json"),
            ],
            ..Lock::default()
        };
        let (sent, skipped) = targets(&lock, d);
        assert_eq!(
            names(&sent),
            ["po@1.0", "pub@1.0.0", "npmpub@1.0.0", "yn@1.0.0"]
        );
        assert_eq!(skipped.len(), 11, "{skipped:?}");
    }

    #[test]
    fn mcp_servers_are_sent_only_when_pinned_and_public() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), ".mcp.json", "{}");
        let lock = Lock {
            mcp: vec![
                server(
                    "a",
                    "npx -y @modelcontextprotocol/server-github@2025.4.8",
                    &["GITHUB_TOKEN"],
                ),
                server("b", "uvx mcp-server-git==2025.1.14", &[]),
                server("unpinned", "uvx mcp-server-fetch", &[]),
                server("tag", "npx pkg@latest", &[]),
                server("scoped", "npx -y @corp/server@1.0.0", &[]),
                server("flag", "npx --registry=https://x.example pkg@1.0.0", &[]),
                server("env", "uvx internal==1.0.0", &["UV_INDEX_URL"]),
                server("docker", "docker run corp/image:1.0.0", &[]),
                server(
                    "git",
                    "uvx --from git+https://github.com/o/r@v1.0.0 tool",
                    &[],
                ),
                server("path", "npx ./local@1.0.0", &[]),
            ],
            ..Lock::default()
        };
        let (sent, _) = targets(&lock, dir.path());
        assert_eq!(
            names(&sent),
            [
                "mcp-server-git@2025.1.14",
                "@corp/server@1.0.0",
                "@modelcontextprotocol/server-github@2025.4.8"
            ]
        );
        // One private scope in the project is enough to hold back every npm server.
        write(
            dir.path(),
            ".npmrc",
            "@corp:registry=https://npm.corp.example/\n",
        );
        let (sent, skipped) = targets(&lock, dir.path());
        assert_eq!(names(&sent), ["mcp-server-git@2025.1.14"]);
        for reason in [
            "MCP server scoped (registry set in .npmrc)",
            "MCP server flag (registry option in its arguments)",
        ] {
            assert!(skipped.contains(&reason.to_owned()), "{skipped:?}");
        }
    }

    #[test]
    fn registry_settings_are_recognized() {
        let npm = Ecosystem::Npm;
        let py = Ecosystem::Pypi;
        for name in [
            "npm_config_registry",
            "NPM_CONFIG_@acme-co:registry",
            "npm_config_userconfig",
        ] {
            assert!(
                override_name(npm, &format!("{{\"{name}\": \"x\"}}")),
                "{name}"
            );
        }
        for name in PYPI_ENV {
            assert!(override_name(py, &format!("{name}: x")), "{name}");
        }
        assert!(!override_name(npm, "UV_INDEX_URL GITHUB_TOKEN"));
        assert!(!override_name(py, "npm_config_registry UV_CACHE_DIR"));
        for flag in ["-i", "-ihttps://x", "-f", "--find-links=x", "--no-index"] {
            assert!(override_flag(py, flag), "{flag}");
        }
        assert!(override_flag(npm, "--@a:registry=https://x"));
        assert!(!override_flag(npm, "-y"));
        let public = "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=x\n";
        assert!(!override_config(".npmrc", public));
        assert!(!override_config(
            "bunfig.toml",
            "[install]\nregistry = \"https://registry.npmjs.org\"\n"
        ));
        assert!(!override_config(
            "pyproject.toml",
            "[project]\nname = \"index-url\"\n"
        ));
        assert!(override_config("uv.toml", "not toml ["));
    }

    #[test]
    fn the_request_holds_only_ecosystem_name_and_version() {
        let t = Target {
            ecosystem: Ecosystem::Pypi,
            name: "openai".into(),
            version: "1.0.0".into(),
            file: "secret/path/uv.lock".into(),
        };
        assert_eq!(
            request(&[(&t, None), (&t, Some("next".into()))]),
            json!({"queries": [
                {"package": {"ecosystem": "PyPI", "name": "openai"}, "version": "1.0.0"},
                {"package": {"ecosystem": "PyPI", "name": "openai"}, "version": "1.0.0", "page_token": "next"},
            ]})
        );
    }

    #[test]
    fn recorded_responses_are_read() {
        let fixture = |name: &str| -> Value {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/osv")
                .join(name);
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
        };
        let batch = parse_batch(&fixture("querybatch.json"), 2).unwrap();
        assert_eq!(batch[0].0, Vec::<String>::new());
        assert_eq!(batch[1].0.len(), 4);
        assert!(parse_batch(&fixture("querybatch.json"), 3).is_err());
        assert!(parse_batch(&json!({}), 0).is_err());
        assert!(parse_batch(&json!({"results": [{"vulns": [{"id": "../x?"}]}]}), 1).is_err());
        let t = Target {
            ecosystem: Ecosystem::Pypi,
            name: "Requests".into(),
            version: "2.32.3".into(),
            file: "uv.lock".into(),
        };
        let v = vulnerability(
            "GHSA-9hjg-9r4m-mvj7",
            &fixture("GHSA-9hjg-9r4m-mvj7.json"),
            &t,
        )
        .unwrap();
        assert_eq!(v.severity.as_deref(), Some("MODERATE"));
        assert_eq!(v.fixed, ["2.32.4"]);
        let v = vulnerability("PYSEC-2026-1872", &fixture("PYSEC-2026-1872.json"), &t).unwrap();
        assert_eq!(v.fixed, ["2.32.4"]);
        assert!(vulnerability("x", &json!({"withdrawn": "2025-01-01T00:00:00Z"}), &t).is_none());
    }

    #[test]
    fn no_client_is_built_unless_asked() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), ".mcp.json", "{}");
        let lock = Lock {
            mcp: vec![server("b", "uvx mcp-server-git==2025.1.14", &[])],
            ..Lock::default()
        };
        let built = std::cell::Cell::new(0);
        let connect = || {
            built.set(built.get() + 1);
            Http::new("http://127.0.0.1:1")
        };
        let off = run(false, Mode::Off, &lock, dir.path(), connect).unwrap();
        assert_eq!((off, built.get()), (None, 0));
        // Nothing to send: no client either.
        run(true, Mode::Fail, &Lock::default(), dir.path(), connect).unwrap();
        assert_eq!(built.get(), 0);
        for (online, mode) in [(true, Mode::Off), (false, Mode::Warn), (false, Mode::Fail)] {
            assert!(run(online, mode, &lock, dir.path(), connect).is_err());
        }
        assert_eq!(built.get(), 3);
    }
}
