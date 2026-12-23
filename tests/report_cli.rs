//! End-to-end: `--format markdown|sarif` and `-o` of `verify` and `diff`.

use std::fs;

use assert_cmd::Command;
use predicates::str::{contains, is_empty};
use serde_json::Value;
use tempfile::TempDir;

const TOOLS: &str =
    "from langchain_core.tools import tool\n\n\n@tool\ndef ping(host: str):\n    return host\n";
const APP: &str = "from openai import OpenAI\n\nclient = OpenAI()\nclient.responses.create(model=\"gpt-4o-2024-08-06\")\n";

/// A locked project that then drifts and breaks its policy.
fn drifted() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("tools.py"), TOOLS).unwrap();
    fs::write(dir.path().join("app.py"), APP).unwrap();
    run(&dir, &["generate"]).success();
    let lock = fs::read_to_string(dir.path().join("ai.lock")).unwrap();
    fs::write(
        dir.path().join("ai.lock"),
        format!("{lock}\n[policy]\ndenied-models = [\"o1*\"]\n"),
    )
    .unwrap();
    fs::write(
        dir.path().join("tools.py"),
        TOOLS.replace("return host", "return subprocess.run([\"ping\", host])"),
    )
    .unwrap();
    fs::write(
        dir.path().join("app.py"),
        APP.replace("gpt-4o-2024-08-06", "o1-2024-12-17"),
    )
    .unwrap();
    dir
}

fn run(dir: &TempDir, args: &[&str]) -> assert_cmd::assert::Assert {
    Command::cargo_bin("ai-lockfile")
        .unwrap()
        .current_dir(dir.path())
        .args(args)
        .assert()
}

fn valid_sarif(text: &[u8]) -> Value {
    let schema: Value =
        serde_json::from_str(include_str!("fixtures/sarif-schema-2.1.0.json")).unwrap();
    let doc: Value = serde_json::from_slice(text).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator.iter_errors(&doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{errors:?}");
    doc
}

#[test]
fn names_cannot_forge_workflow_commands() {
    let dir = drifted();
    let name = r"x\n::error::forged\n::stop-commands::tok\u001b|`##[warning]w";
    let mcp = format!(r#"{{"mcpServers": {{"{name}": {{"command": "npx", "args": ["s"]}}}}}}"#);
    fs::write(dir.path().join(".mcp.json"), mcp).unwrap();
    let lock = fs::read_to_string(dir.path().join("ai.lock")).unwrap();
    fs::write(
        dir.path().join("ai.lock"),
        format!("{lock}allowed-mcp = []\n"),
    )
    .unwrap();
    for args in [
        &["verify"][..],
        &["verify", "--format", "markdown"],
        &["diff"],
        &["audit"],
    ] {
        let assert = run(&dir, args);
        let output = assert.get_output();
        let all = [&output.stdout[..], &output.stderr[..]].concat();
        let all = String::from_utf8(all).unwrap();
        for line in all.lines() {
            assert!(!line.trim_start().starts_with("::"), "{args:?}: {all}");
        }
        assert!(!all.contains('\u{1b}'), "{args:?}: {all}");
        assert!(!all.contains("##["), "{args:?}: {all}");
        if args != ["audit"] {
            assert!(all.contains(r"x\n::error::forged\n"), "{args:?}: {all}");
        }
    }
    run(&dir, &["verify"])
        .code(2)
        .stderr(contains(r"MCP server x\n::error::forged"));
}

#[test]
fn verify_markdown() {
    let dir = drifted();
    let assert = run(&dir, &["verify", "--format", "markdown"]).code(2);
    let md = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    assert!(md.starts_with("## ai-lockfile\n"), "{md}");
    assert!(md.contains("| Risk | Change | File |"), "{md}");
    assert!(
        md.contains("| high | `~ tool tools.py ping` `capabilities: + exec` | `tools.py:6` |"),
        "{md}"
    );
    assert!(md.contains("### Policy violations"), "{md}");
}

#[test]
fn verify_sarif_is_valid_and_located() {
    let dir = drifted();
    let assert = run(&dir, &["verify", "--format", "sarif"]).code(2);
    let doc = valid_sarif(&assert.get_output().stdout);
    let results = doc["runs"][0]["results"].as_array().unwrap();
    let find = |rule: &str| {
        results
            .iter()
            .find(|r| r["ruleId"] == format!("ai-lockfile/{rule}"))
            .unwrap_or_else(|| panic!("no {rule} in {results:?}"))
    };
    let exec = find("tool-capability-exec");
    assert_eq!(exec["level"], "error");
    let at = &exec["locations"][0]["physicalLocation"];
    assert_eq!(at["artifactLocation"]["uri"], "tools.py");
    assert_eq!(at["region"]["startLine"], 6);
    let denied = find("policy-denied-model");
    let at = &denied["locations"][0]["physicalLocation"];
    assert_eq!(at["artifactLocation"]["uri"], "app.py");
    assert_eq!(at["region"]["startLine"], 4);
    // A removed item points at the lockfile.
    let gone = &find("model-removed")["locations"][0]["physicalLocation"];
    assert_eq!(gone["artifactLocation"]["uri"], "ai.lock");
}

#[test]
fn a_matching_project_gives_an_empty_valid_sarif() {
    let dir = tempfile::tempdir().unwrap();
    run(&dir, &["generate"]).success();
    let assert = run(&dir, &["verify", "--format", "sarif"]).code(0);
    let doc = valid_sarif(&assert.get_output().stdout);
    assert_eq!(doc["runs"][0]["results"], serde_json::json!([]));
}

#[test]
fn output_file_keeps_the_exit_code() {
    let dir = drifted();
    for (format, expect) in [
        ("text", "does not match"),
        ("sarif", "2.1.0"),
        ("markdown", "## ai"),
    ] {
        run(&dir, &["verify", "--format", format, "-o", "report"])
            .code(2)
            .stdout(is_empty())
            .stderr(contains("policy failed:"));
        let text = fs::read_to_string(dir.path().join("report")).unwrap();
        assert!(text.contains(expect), "{format}: {text}");
    }
    run(&dir, &["diff", "--format", "sarif", "--output", "d.sarif"])
        .code(0)
        .stdout(is_empty());
    valid_sarif(&fs::read(dir.path().join("d.sarif")).unwrap());
    run(&dir, &["verify", "-o", "no/such/dir/x"]).code(2);
}

#[test]
fn diff_between_two_locks_as_markdown_and_sarif() {
    let dir = drifted();
    fs::copy(dir.path().join("ai.lock"), dir.path().join("old.lock")).unwrap();
    run(&dir, &["generate"]).success();
    run(
        &dir,
        &["diff", "old.lock", "ai.lock", "--format", "markdown"],
    )
    .code(0)
    .stdout(contains("`tools.py`"));
    let assert = run(&dir, &["diff", "old.lock", "ai.lock", "--format", "sarif"]).code(0);
    valid_sarif(&assert.get_output().stdout);
}

#[test]
fn sarif_paths_are_relative_to_the_project_when_run_from_outside() {
    let dir = drifted();
    let outside = tempfile::tempdir().unwrap();
    let root = dir.path().to_str().unwrap();
    let lock = dir.path().join("ai.lock");
    let out = Command::cargo_bin("ai-lockfile")
        .unwrap()
        .current_dir(outside.path())
        .args([
            "verify",
            "--root",
            root,
            "-l",
            lock.to_str().unwrap(),
            "--format",
            "sarif",
        ])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let doc = valid_sarif(&out);
    let results = doc["runs"][0]["results"].as_array().unwrap();
    assert_ne!(results.len(), 0);
    for r in results {
        let uri = r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert!(!uri.starts_with('/') && !uri.contains(':'), "{uri}");
    }
}

/// The pull request of the demo: a tool starts a process, the model becomes an alias and an
/// unpinned MCP server appears, under a strict policy.
fn demo_pr() -> (TempDir, Value) {
    const AGENT: &str = "from pathlib import Path\n\nfrom pydantic_ai import Agent\n\nagent = Agent(\"anthropic:claude-sonnet-4-5-20250929\")\n\n\n@agent.tool_plain\ndef read_note(name: str) -> str:\n    \"\"\"Read a note.\"\"\"\n    return Path(name).read_text()\n";
    const MCP: &str = "{\n  \"mcpServers\": {\n    \"files\": {\n      \"command\": \"npx\",\n      \"args\": [\"-y\", \"@modelcontextprotocol/server-filesystem@2.5.0\"]\n    }\n  }\n}\n";
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("agent")).unwrap();
    fs::write(dir.path().join("agent/main.py"), AGENT).unwrap();
    fs::write(dir.path().join(".mcp.json"), MCP).unwrap();
    run(&dir, &["generate"]).success();
    let lock = fs::read_to_string(dir.path().join("ai.lock")).unwrap();
    fs::write(
        dir.path().join("ai.lock"),
        format!("{lock}\n[policy]\nrequire = [\"pinned-models\", \"pinned-mcp\"]\ndenied-capabilities = [\"exec\"]\nmax-risk = \"medium\"\n"),
    )
    .unwrap();
    let agent = AGENT
        .replace("from pathlib", "import subprocess\nfrom pathlib")
        .replace("anthropic:claude-sonnet-4-5-20250929", "openai:gpt-4o")
        .replace(
            "return Path(name).read_text()",
            "# Risky on purpose.\n    return subprocess.run([\"cat\", name])",
        );
    fs::write(dir.path().join("agent/main.py"), agent).unwrap();
    fs::write(
        dir.path().join(".mcp.json"),
        MCP.replace("    }\n  }\n}", "    },\n    \"search\": {\n      \"command\": \"npx\",\n      \"args\": [\"-y\", \"some-server\"]\n    }\n  }\n}"),
    )
    .unwrap();
    let assert = run(&dir, &["verify", "--format", "sarif"]).code(2);
    let doc = valid_sarif(&assert.get_output().stdout);
    (dir, doc)
}

fn results_of<'a>(doc: &'a Value, rule: &str) -> Vec<&'a Value> {
    doc["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["ruleId"] == format!("ai-lockfile/{rule}"))
        .collect()
}

fn place(result: &Value) -> (&str, u64) {
    let at = &result["locations"][0]["physicalLocation"];
    (
        at["artifactLocation"]["uri"].as_str().unwrap(),
        at["region"]["startLine"].as_u64().unwrap(),
    )
}

#[test]
fn capability_alerts_point_at_the_line_that_uses_it() {
    let (dir, doc) = demo_pr();
    for rule in ["tool-capability-exec", "policy-denied-capability"] {
        assert_eq!(
            place(results_of(&doc, rule)[0]),
            ("agent/main.py", 13),
            "{rule}"
        );
    }
    let lock = fs::read_to_string(dir.path().join("ai.lock")).unwrap();
    run(&dir, &["generate"]).success();
    let new = fs::read_to_string(dir.path().join("ai.lock")).unwrap();
    assert!(
        new.contains("capabilities") && !new.contains("capability"),
        "{new}{lock}"
    );
}

#[test]
fn pinned_mcp_points_at_the_server_in_its_config() {
    let (_dir, doc) = demo_pr();
    assert_eq!(
        place(results_of(&doc, "policy-pinned-mcp")[0]),
        (".mcp.json", 7)
    );
}

#[test]
fn one_max_risk_result_and_no_location_prefixes() {
    let (_dir, doc) = demo_pr();
    let max = results_of(&doc, "policy-max-risk");
    assert_eq!(max.len(), 1, "{max:?}");
    assert_eq!(place(max[0]).0, "ai.lock");
    let text = max[0]["message"]["text"].as_str().unwrap();
    assert!(text.contains("tool agent/main.py read_note"), "{text}");
    assert!(text.contains("; "), "{text}");
    for r in doc["runs"][0]["results"].as_array().unwrap() {
        let text = r["message"]["text"].as_str().unwrap();
        assert!(!text.contains("ai.lock:") && !text.contains(" ["), "{text}");
    }
}

#[test]
fn every_rule_is_described() {
    let (_dir, doc) = demo_pr();
    let rules = doc["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert_ne!(rules.len(), 0);
    for r in rules {
        for field in ["shortDescription", "help"] {
            assert!(
                r[field]["text"].as_str().is_some_and(|t| !t.is_empty()),
                "{r}"
            );
        }
        assert!(r["properties"]["security-severity"].is_string(), "{r}");
    }
}
