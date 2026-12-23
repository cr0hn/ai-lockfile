//! End-to-end: risk tags and the summary line in `verify` and `diff`.

use std::fs;

use assert_cmd::Command;
use predicates::str::contains;
use tempfile::TempDir;

const TOOLS: &str =
    "from langchain_core.tools import tool\n\n\n@tool\ndef ping(host: str):\n    return host\n";
const APP: &str = "from openai import OpenAI\n\nclient = OpenAI()\nclient.responses.create(model=\"gpt-4o-2024-08-06\", temperature=0.1)\n";

fn project() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("tools.py"), TOOLS).unwrap();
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

/// One high (exec), one medium (new model), one low (temperature) change.
fn change(dir: &TempDir) {
    let tools = TOOLS.replace("return host", "return subprocess.run([\"ping\", host])");
    fs::write(dir.path().join("tools.py"), tools).unwrap();
    let app = APP
        .replace("temperature=0.1", "temperature=0.9")
        .replace("gpt-4o-2024-08-06", "gpt-4o-2024-11-20");
    fs::write(dir.path().join("app.py"), app).unwrap();
}

#[test]
fn verify_tags_every_change_and_summarizes() {
    let dir = project();
    change(&dir);
    // Model removed (low) and added (medium), setting removed or changed (low), tool (high).
    let assert = run(&dir, &["verify"]).code(1);
    let out = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    assert!(out.contains("[high] ~ tool tools.py ping"), "{out}");
    assert!(
        out.contains("[medium] + model openai gpt-4o-2024-11-20"),
        "{out}"
    );
    assert!(
        out.contains("[low] - model openai gpt-4o-2024-08-06"),
        "{out}"
    );
    assert!(
        out.contains("[low] ~ setting parameter temperature app.py"),
        "{out}"
    );
    assert!(
        out.starts_with("4 changes: 1 high, 1 medium, 2 low\n"),
        "{out}"
    );
    for line in out.lines().skip(1).take_while(|l| !l.is_empty()) {
        assert!(line.starts_with('[') || line.starts_with("    "), "{line}");
    }
}

#[test]
fn diff_shows_the_same_tags_and_json_carries_them() {
    let dir = project();
    change(&dir);
    run(&dir, &["diff"])
        .code(0)
        .stdout(contains("4 changes: 1 high, 1 medium, 2 low"))
        .stdout(contains("[high] ~ tool tools.py ping"));
    run(&dir, &["diff", "--format", "json"])
        .code(0)
        .stdout(contains("\"risk\": \"high\""));
}
