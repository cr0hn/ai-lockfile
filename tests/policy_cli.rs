//! End-to-end: the hand-written `[policy]` table of `ai.lock`.

use std::fs;

use assert_cmd::Command;
use predicates::prelude::PredicateBooleanExt as _;
use predicates::str::contains;
use tempfile::TempDir;

const APP: &str =
    "from openai import OpenAI\n\nclient = OpenAI()\nclient.responses.create(model=\"gpt-4o\")\n";
const TOOLS: &str = "from langchain_core.tools import tool\n\n\n@tool\ndef shell(cmd: str):\n    return subprocess.run(cmd)\n";
const MCP: &str =
    r#"{"mcpServers": {"github": {"command": "npx", "args": ["-y", "server-github"]}}}"#;

const POLICY: &str = "# Agreed in review.
[policy]
# Only what legal cleared.
denied-models = [
  \"o1*\",  # too expensive
]
max-risk = \"high\"";

fn project() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.py"), APP).unwrap();
    run(&dir, &["generate"]).success();
    dir
}

fn run(dir: &TempDir, args: &[&str]) -> assert_cmd::assert::Assert {
    Command::cargo_bin("ai-lockfile")
        .unwrap()
        .current_dir(dir.path())
        .args(args)
        .assert()
}

fn lock(dir: &TempDir) -> String {
    fs::read_to_string(dir.path().join("ai.lock")).unwrap()
}

fn append(dir: &TempDir, policy: &str) {
    let text = format!("{}\n{policy}\n", lock(dir));
    fs::write(dir.path().join("ai.lock"), text).unwrap();
}

#[test]
fn regenerate_keeps_the_policy_where_it_was_with_its_comments() {
    for top in [false, true] {
        let dir = project();
        if top {
            let text = lock(&dir).replacen("\n[[", &format!("\n{POLICY}\n\n[["), 1);
            fs::write(dir.path().join("ai.lock"), text).unwrap();
        } else {
            append(&dir, POLICY);
        }
        run(&dir, &["generate"]).success();
        let first = lock(&dir);
        assert!(first.contains(POLICY), "{first}");
        let policy_first = first.find("[policy]").unwrap() < first.find("[[").unwrap();
        assert_eq!(policy_first, top, "{first}");
        run(&dir, &["generate"])
            .success()
            .stdout(contains("unchanged"));

        fs::write(dir.path().join("tools.py"), TOOLS).unwrap();
        run(&dir, &["generate"]).success().stdout(contains("wrote"));
        let changed = lock(&dir);
        assert!(changed.contains(POLICY), "{changed}");
        assert!(changed.contains("name = \"shell\""), "{changed}");
        run(&dir, &["verify"]).success();
    }
}

#[test]
fn editing_only_the_policy_is_not_drift() {
    let dir = project();
    append(&dir, "[policy]\nmax-risk = \"low\"");
    run(&dir, &["verify"])
        .code(0)
        .stdout(contains("matches the project"));
    let edited = lock(&dir).replace("\"low\"", "\"medium\"");
    fs::write(dir.path().join("ai.lock"), edited).unwrap();
    run(&dir, &["verify"])
        .code(0)
        .stdout(contains("matches the project"));
    run(&dir, &["diff"])
        .code(0)
        .stdout(contains("no differences"));
}

#[test]
fn violations_exit_2_with_file_and_line_in_verify_and_audit() {
    let dir = project();
    fs::write(dir.path().join(".mcp.json"), MCP).unwrap();
    fs::write(dir.path().join("tools.py"), TOOLS).unwrap();
    run(&dir, &["generate"]).success();
    append(
        &dir,
        "[policy]\nrequire = [\"pinned-models\", \"pinned-mcp\"]\nallowed-providers = [\"anthropic\"]\n\
         allowed-models = [\"claude-*\"]\ndenied-models = [\"gpt-*\"]\ndenied-capabilities = [\"exec\"]\n\
         allowed-mcp = [\"internal-*\"]",
    );
    for command in ["verify", "audit"] {
        run(&dir, &[command])
            .code(2)
            .stderr(contains("model not pinned: openai gpt-4o [app.py:4]"))
            .stderr(contains("MCP server without pinned version: github"))
            .stderr(contains(
                "allowed-providers: provider openai is not allowed [app.py:4]",
            ))
            .stderr(contains(
                "allowed-models: model gpt-4o is not allowed [app.py:4]",
            ))
            .stderr(contains("denied-models: model gpt-4o is denied"))
            .stderr(contains(
                "denied-capabilities: tool shell has `exec` [tools.py:6]",
            ))
            .stderr(contains(
                "allowed-mcp: MCP server github is not allowed [.mcp.json:1]",
            ))
            .stderr(contains("ai.lock:"));
    }
}

#[test]
fn the_current_project_is_checked_and_require_flags_are_merged() {
    let dir = project();
    append(&dir, "[policy]\ndenied-capabilities = [\"exec\"]");
    run(&dir, &["audit"]).success();
    // Not regenerated: the tool is only in the project, not in ai.lock.
    fs::write(dir.path().join("tools.py"), TOOLS).unwrap();
    for command in ["verify", "audit"] {
        run(&dir, &[command, "--require", "guardrails"])
            .code(2)
            .stderr(contains("tool shell has `exec`"))
            .stderr(contains("no guardrail detected"));
    }
}

#[test]
fn max_risk_fails_only_above_the_level() {
    let dir = project();
    append(&dir, "[policy]\nmax-risk = \"medium\"");
    let app = APP.replace("\"gpt-4o\"", "\"gpt-4o\", temperature=0.5");
    fs::write(dir.path().join("app.py"), app).unwrap();
    run(&dir, &["verify"]).code(1);
    fs::write(dir.path().join("tools.py"), TOOLS).unwrap();
    run(&dir, &["verify"])
        .code(2)
        .stdout(contains("[high] + tool tools.py shell"))
        .stderr(contains(
            "max-risk: high risk change above medium: tool tools.py shell",
        ));
}

#[test]
fn unknown_keys_exit_2_and_generate_does_not_drop_them() {
    let dir = project();
    append(&dir, "[policy]\nalowed-models = [\"x\"]");
    let before = lock(&dir);
    for command in ["verify", "audit", "generate"] {
        run(&dir, &[command])
            .code(2)
            .stderr(contains("unknown field `alowed-models`"));
    }
    assert_eq!(lock(&dir), before);
}

#[test]
fn generate_never_overwrites_a_policy_it_cannot_read() {
    let dir = project();
    append(&dir, "[policy]\nmax-risk = \"low\"\n<<<<<<< HEAD");
    let before = lock(&dir);
    run(&dir, &["generate"]).code(2);
    assert_eq!(lock(&dir), before);
}

#[test]
fn every_header_spelling_survives_or_stops_generate() {
    for header in [
        "[policy]",
        "[ policy ]",
        "[\"policy\"]",
        "['policy']",
        "\u{feff}[policy]",
    ] {
        let block = format!("{header}\nmax-risk = \"low\"");
        let bom = header.starts_with('\u{feff}');
        let dir = project();
        // A BOM only exists at the start of a file: a policy written before the first generate.
        let text = if bom {
            format!("{block}\n")
        } else {
            format!("{}\n{block}\n", lock(&dir))
        };
        fs::write(dir.path().join("ai.lock"), &text).unwrap();
        run(&dir, &["generate"]).success();
        let kept = lock(&dir);
        assert!(kept.contains("max-risk = \"low\""), "{header}: {kept}");

        let broken = format!("{text}<<<<<<< HEAD\n");
        fs::write(dir.path().join("ai.lock"), &broken).unwrap();
        run(&dir, &["generate"])
            .code(2)
            .stderr(contains("it is not overwritten"));
        assert_eq!(lock(&dir), broken, "{header}");
    }
}

#[test]
fn diff_reports_policy_removal_and_changes_as_high() {
    let dir = project();
    let bare = lock(&dir);
    let old = format!("{bare}\n[policy]\nmax-risk = \"low\"\ndenied-models = [\"o1*\"]\n");
    let weak = format!("{bare}\n[policy]\nmax-risk = \"high\"\n");
    fs::write(dir.path().join("old.lock"), &old).unwrap();
    fs::write(dir.path().join("weak.lock"), weak).unwrap();
    run(&dir, &["diff", "old.lock", "ai.lock"])
        .success()
        .stdout(contains("[high] - policy table  [policy] removed"));
    run(&dir, &["diff", "ai.lock", "old.lock"])
        .success()
        .stdout(contains("[high] + policy table"));
    run(&dir, &["diff", "old.lock", "weak.lock"])
        .success()
        .stdout(contains(
            "[high] ~ policy max-risk\n    \"low\" -> \"high\"",
        ))
        .stdout(contains("[high] - policy denied-models"));
    run(&dir, &["diff", "old.lock", "old.lock"])
        .success()
        .stdout(contains("no differences"));
}

#[test]
fn init_policy_writes_an_example_once() {
    let dir = project();
    assert!(!lock(&dir).contains("[policy]"));
    run(&dir, &["generate", "--init-policy"]).success();
    let first = lock(&dir);
    assert!(
        first.contains("[policy]\n") && first.contains("# max-risk"),
        "{first}"
    );
    run(&dir, &["generate", "--init-policy"])
        .success()
        .stdout(contains("unchanged"));
    run(&dir, &["verify"])
        .success()
        .stderr(contains("policy failed").not());
}
