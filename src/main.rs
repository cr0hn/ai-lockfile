//! `ai-lockfile` command line.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ai_lockfile::audit::{self, Requirement};
use ai_lockfile::diff;
use ai_lockfile::lock::{DEFAULT_LOCK_PATH, write_atomic};
use ai_lockfile::rules::Ecosystem;
use ai_lockfile::{Lock, Result, RuleSet, cyclonedx, osv, policy, report, scan};
use clap::{Args, Parser, Subcommand, ValueEnum};

/// Lockfile for the AI and agent side of a project: frameworks, provider SDKs, models,
/// guardrails, settings, tools, MCP servers, prompts and skills, found by scanning
/// Python and TypeScript code without running it.
///
/// Exit codes: 0 = success / matches, 1 = the project differs from ai.lock (verify),
/// 2 = error, invalid lock, a --require / [policy] rule failed, or --online found a
/// vulnerability (verify) or could not reach OSV.
#[derive(Parser)]
#[command(version, about, long_about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan the project and write ai.lock.
    Generate {
        #[command(flatten)]
        target: Target,
        #[command(flatten)]
        tests: Tests,
        /// Add a commented example `[policy]` table to ai.lock if it has none.
        #[arg(long)]
        init_policy: bool,
    },
    /// Scan the project and check it matches ai.lock. Never writes.
    Verify {
        #[command(flatten)]
        target: Target,
        #[command(flatten)]
        require: Require,
        #[command(flatten)]
        report: Output,
        #[command(flatten)]
        online: Online,
    },
    /// Show differences: ai.lock vs the project, or between two lockfiles.
    #[command(override_usage = "ai-lockfile diff [OPTIONS] [OLD NEW]")]
    Diff {
        /// Two lockfiles, OLD then NEW (e.g. base branch vs pull request). With them, the project
        /// is not scanned and `--root` and `--lock` are ignored. The exit code is 0 even when there are differences.
        #[arg(num_args = 2, value_names = ["OLD", "NEW"])]
        locks: Vec<PathBuf>,
        #[command(flatten)]
        target: Target,
        #[command(flatten)]
        report: Output,
    },
    /// Summarize what ai.lock pins and what it cannot.
    Audit {
        #[command(flatten)]
        target: Target,
        #[command(flatten)]
        require: Require,
        #[command(flatten)]
        format: AuditFormat,
        #[command(flatten)]
        online: Online,
    },
    /// Export ai.lock as a CycloneDX 1.6 BOM (JSON).
    Export {
        #[command(flatten)]
        target: Target,
        /// Output file; standard output when absent.
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// List what the embedded rules detect.
    Rules,
}

#[derive(Args)]
struct Target {
    /// Project root to scan.
    #[arg(long, value_name = "DIR", default_value = ".")]
    root: PathBuf,
    /// Lockfile path (default: ai.lock in the project root).
    #[arg(short = 'l', long = "lock", value_name = "FILE")]
    lock: Option<PathBuf>,
}

impl Target {
    fn lock_path(&self) -> PathBuf {
        self.lock
            .clone()
            .unwrap_or_else(|| self.root.join(DEFAULT_LOCK_PATH))
    }
}

#[derive(Args)]
struct Tests {
    /// Also scan test code: directories such as `test`, `tests`, `__tests__`, `fixtures`, `e2e`
    /// and `spec`, and files such as `test_*.py`, `*_test.py`, `conftest.py`, `*.test.*` and
    /// `*.spec.*` (full list: docs/format.md). Recorded in ai.lock and kept by later runs;
    /// `verify` and `diff` read it from there.
    #[arg(long, conflicts_with = "exclude_tests")]
    include_tests: bool,
    /// Stop scanning test code (undoes a recorded `--include-tests`).
    #[arg(long)]
    exclude_tests: bool,
}

#[derive(Args)]
struct Require {
    /// Fail with exit code 2 unless these policies hold (comma separated).
    #[arg(long, value_enum, value_delimiter = ',', value_name = "POLICY")]
    require: Vec<Policy>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Policy {
    /// Every model is a pinned snapshot.
    PinnedModels,
    /// Every MCP server launched from a package fixes its version.
    PinnedMcp,
    /// Every component has a version resolved by a lockfile.
    ResolvedVersions,
    /// At least one guardrail is present.
    Guardrails,
}

impl Require {
    fn requirements(&self) -> Vec<Requirement> {
        self.require
            .iter()
            .map(|p| match p {
                Policy::PinnedModels => Requirement::PinnedModels,
                Policy::PinnedMcp => Requirement::PinnedMcp,
                Policy::ResolvedVersions => Requirement::ResolvedVersions,
                Policy::Guardrails => Requirement::Guardrails,
            })
            .collect()
    }
}

#[derive(Args)]
struct Output {
    /// Report format.
    #[arg(long, value_enum, default_value_t = ReportFormat::Text)]
    format: ReportFormat,
    /// Write the report to FILE instead of standard output; the exit code is the same.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ReportFormat {
    Text,
    Json,
    /// Summary for a pull request comment or $GITHUB_STEP_SUMMARY.
    Markdown,
    /// SARIF 2.1.0, for GitHub Code Scanning.
    Sarif,
}

#[derive(Args)]
struct AuditFormat {
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Args)]
struct Online {
    /// Check known vulnerabilities at api.osv.dev (network). Sends only the ecosystem, name and
    /// version of packages from public registries.
    #[arg(long)]
    online: bool,
}

/// Writes to stdout. A closed pipe (`ai-lockfile audit | head`) is not an error:
/// the exit code already decided is kept. Other write errors are reported on stderr.
fn out(s: &str) {
    if let Err(e) = std::io::stdout().lock().write_all(s.as_bytes())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        eprintln!("error: cannot write output: {e}");
    }
}

fn json(v: &impl serde::Serialize) -> String {
    let mut s = serde_json::to_string_pretty(v).expect("output serializes");
    s.push('\n');
    s
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {}", diff::clean_lines(&e.to_string()));
            ExitCode::from(2)
        }
    }
}

/// Scans the project the way the committed lock says (`include-tests`).
fn current(root: &Path, rules: &RuleSet, committed: &Lock) -> Result<Lock> {
    let mut lock = scan::scan(root, rules, committed.include_tests)?;
    lock.include_tests = committed.include_tests;
    Ok(lock)
}

/// Prints failed rules (`--require` and `[policy]`) on stderr.
fn print_violations(violations: &[policy::Violation]) {
    for v in violations {
        eprintln!("policy failed: {}", diff::clean(&v.to_string()));
    }
}

/// The report in the requested format. `text_end` closes the text one (matches or not).
fn render(input: &report::Input, format: ReportFormat, text_end: &str) -> String {
    match format {
        ReportFormat::Text => {
            let mut s = diff::render(input.diff);
            s.push_str(&diff::clean_lines(text_end));
            if let Some(o) = input.osv {
                s.push_str(&diff::clean_lines(&osv::render(o)));
            }
            s
        }
        ReportFormat::Json => {
            let mut v = serde_json::to_value(input.diff).expect("output serializes");
            if let Some(o) = input.osv {
                v["osv"] = serde_json::to_value(o).expect("output serializes");
            }
            json(&v)
        }
        ReportFormat::Markdown => report::markdown(input),
        ReportFormat::Sarif => json(&report::sarif(input)),
    }
}

fn emit(s: &str, output: Option<&Path>) -> Result<()> {
    match output {
        Some(path) => {
            write_atomic(path, s.as_bytes())?;
        }
        None => out(s),
    }
    Ok(())
}

fn verify(
    rules: &RuleSet,
    target: &Target,
    require: &Require,
    output: &Output,
    online: bool,
) -> Result<ExitCode> {
    let path = target.lock_path();
    let committed = Lock::read(&path)?;
    let now = current(&target.root, rules, &committed)?;
    // Fail on an invalid policy before printing anything.
    let loaded = policy::load(&path)?;
    let mode = loaded.as_ref().map(|(p, _)| p.osv).unwrap_or_default();
    let r = diff::compare(&committed, &now);
    let found = osv::run(online, mode, &now, &target.root, osv::Http::from_env)?;
    let violations = policy::evaluate(
        loaded.as_ref().map(|(p, b)| (p, b)),
        &require.requirements(),
        &now,
        Some(&r),
        &target.root,
        &path.display().to_string(),
    );
    let matches = r.changes.is_empty() && !r.rules_changed;
    let end = if matches {
        format!("{} matches the project\n", path.display())
    } else {
        format!(
            "\n{} does not match the project. Review the changes, run `ai-lockfile generate` and commit ai.lock.\n",
            path.display()
        )
    };
    let input = report::Input {
        diff: &r,
        violations: &violations,
        osv: found.as_ref(),
        lock: &path,
        root: Some(&target.root),
    };
    emit(
        &render(&input, output.format, &end),
        output.output.as_deref(),
    )?;
    print_violations(&violations);
    let vulnerable =
        (online || mode == osv::Mode::Fail) && found.is_some_and(|o| !o.vulnerabilities.is_empty());
    Ok(if vulnerable || !violations.is_empty() {
        ExitCode::from(2)
    } else if matches {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn audit_lock(
    rules: &RuleSet,
    target: &Target,
    require: &Require,
    format: OutputFormat,
    online: bool,
) -> Result<ExitCode> {
    let path = target.lock_path();
    let lock = Lock::read(&path)?;
    // A [policy] is about the project as it is now; without one, only the lock is read.
    let loaded = policy::load(&path)?;
    let now = match loaded {
        Some(_) => current(&target.root, rules, &lock)?,
        None => lock.clone(),
    };
    let mode = loaded.as_ref().map(|(p, _)| p.osv).unwrap_or_default();
    let found = osv::run(online, mode, &now, &target.root, osv::Http::from_env)?;
    let a = audit::audit(&lock);
    match format {
        OutputFormat::Text => {
            out(&diff::clean_lines(&audit::render(&a)));
            if let Some(o) = &found {
                out(&diff::clean_lines(&osv::render(o)));
            }
        }
        OutputFormat::Json => {
            let mut v = serde_json::to_value(&a).expect("output serializes");
            if let Some(o) = &found {
                v["osv"] = serde_json::to_value(o).expect("output serializes");
            }
            out(&json(&v));
        }
    }
    let violations = policy::evaluate(
        loaded.as_ref().map(|(p, b)| (p, b)),
        &require.requirements(),
        &now,
        None,
        &target.root,
        &path.display().to_string(),
    );
    print_violations(&violations);
    let vulnerable =
        mode == osv::Mode::Fail && found.is_some_and(|o| !o.vulnerabilities.is_empty());
    Ok(if vulnerable || !violations.is_empty() {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

fn run(command: Command) -> Result<ExitCode> {
    let rules = RuleSet::embedded()?;
    match command {
        Command::Generate {
            target,
            tests,
            init_policy,
        } => {
            let path = target.lock_path();
            // Read first: an invalid policy stops here, before anything is overwritten.
            let kept = policy::load(&path)?.map(|(_, block)| block);
            let block = kept.or_else(|| init_policy.then(policy::Block::example));
            // Sticky: without a flag, keep what the existing lock recorded.
            let include_tests = if tests.include_tests || tests.exclude_tests {
                tests.include_tests
            } else {
                Lock::read(&path).is_ok_and(|l| l.include_tests)
            };
            let lock = current(
                &target.root,
                &rules,
                &Lock {
                    include_tests,
                    ..Lock::default()
                },
            )?;
            let bytes = policy::compose(lock.to_canonical_bytes(), block.as_ref());
            let state = if write_atomic(&path, &bytes)? {
                "wrote"
            } else {
                "unchanged"
            };
            out(&format!(
                "{state} {}: {} components, {} models, {} guardrails, {} MCP servers, {} tools\n",
                diff::clean(&path.display().to_string()),
                lock.components.len(),
                lock.models.len(),
                lock.guardrails.len(),
                lock.mcp.len(),
                lock.tools.len()
            ));
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify {
            target,
            require,
            report,
            online,
        } => verify(&rules, &target, &require, &report, online.online),
        Command::Diff {
            locks,
            target,
            report: output,
        } => {
            let (path, root, r) = if let [old, new] = locks.as_slice() {
                let mut r = diff::compare(&Lock::read(old)?, &Lock::read(new)?);
                let (a, b) = (policy::table(old)?, policy::table(new)?);
                diff::compare_policy(&mut r, a.as_ref(), b.as_ref());
                (new.clone(), None, r)
            } else {
                let path = target.lock_path();
                let committed = Lock::read(&path)?;
                let r = diff::compare(&committed, &current(&target.root, &rules, &committed)?);
                (path, Some(target.root.as_path()), r)
            };
            let end = if r.changes.is_empty() && !r.rules_changed {
                "no differences\n"
            } else {
                ""
            };
            let input = report::Input {
                diff: &r,
                violations: &[],
                osv: None,
                lock: &path,
                root,
            };
            emit(
                &render(&input, output.format, end),
                output.output.as_deref(),
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Audit {
            target,
            require,
            format,
            online,
        } => audit_lock(&rules, &target, &require, format.format, online.online),
        Command::Export { target, output } => {
            let lock = Lock::read(&target.lock_path())?;
            let bom = json(&cyclonedx::export(&lock));
            match output {
                Some(path) => {
                    write_atomic(&path, bom.as_bytes())?;
                }
                None => out(&bom),
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Rules => {
            out(&rules_listing(&rules));
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn rules_listing(rules: &RuleSet) -> String {
    let mut s = String::new();
    for p in &rules.packages {
        let kind = serde_json::to_value(p.kind).expect("kind serializes");
        let eco = if p.ecosystem == Ecosystem::Pypi {
            "python"
        } else {
            "ts/js"
        };
        let _ = writeln!(
            s,
            "{eco:<7} {:<13} {:<34} {}",
            kind.as_str().unwrap_or_default(),
            p.id,
            p.name
        );
    }
    let mut providers: Vec<&str> = rules.models.iter().map(|m| m.provider.as_str()).collect();
    providers.dedup();
    let _ = writeln!(s, "\nModel id families: {}", providers.join(", "));
    let guardrails: Vec<&str> = rules.guardrails.iter().map(|g| g.name.as_str()).collect();
    let _ = writeln!(s, "Guardrail usages: {}", guardrails.join(", "));
    s
}
