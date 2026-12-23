//! End-to-end: tool capabilities in `ai.lock` and in `verify` / `diff` output.

use std::fs;

use assert_cmd::Command;
use predicates::str::contains;
use tempfile::TempDir;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/capabilities-project"
);

fn project() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    for f in ["tools.py", "tools.ts"] {
        fs::copy(format!("{FIXTURE}/{f}"), dir.path().join(f)).unwrap();
    }
    dir
}

fn run(dir: &TempDir, command: &str) -> assert_cmd::assert::Assert {
    Command::cargo_bin("ai-lockfile")
        .unwrap()
        .current_dir(dir.path())
        .arg(command)
        .assert()
}

/// `name -> capabilities` of every `[[tool]]` in the lock.
fn capabilities(dir: &TempDir) -> Vec<(String, Vec<String>)> {
    let lock: toml::Table =
        toml::from_str(&fs::read_to_string(dir.path().join("ai.lock")).unwrap()).unwrap();
    let mut out: Vec<_> = lock["tool"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            let caps = t
                .get("capabilities")
                .and_then(|c| c.as_array())
                .into_iter()
                .flatten()
                .map(|c| c.as_str().unwrap().to_owned())
                .collect();
            (t["name"].as_str().unwrap().to_owned(), caps)
        })
        .collect();
    out.sort();
    out
}

#[test]
fn every_capability_reaches_the_lock() {
    let dir = project();
    run(&dir, "generate").success();
    let want: &[(&str, &[&str])] = &[
        ("calculate", &["eval"]),
        ("delete_dir", &["fs-write"]),
        ("download", &["network"]),
        ("git_log", &["exec"]),
        ("greet", &[]),
        ("list_files", &["fs-read"]),
        ("note", &["env", "fs-write", "network"]),
        ("read_secret", &["env"]),
        ("run_command", &["exec"]),
        ("run_query", &["sql"]),
        ("server_status", &["network"]),
        ("shell", &["exec"]),
    ];
    let want: Vec<_> = want
        .iter()
        .map(|(n, c)| {
            (
                (*n).to_owned(),
                c.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(capabilities(&dir), want);
    run(&dir, "verify").success();
}

#[test]
fn a_new_capability_fails_verify_and_is_printed() {
    let dir = project();
    run(&dir, "generate").success();
    let path = dir.path().join("tools.py");
    let source = fs::read_to_string(&path).unwrap();
    // Same declaration (signature and docstring): only the body changes.
    let changed = source.replace(
        "return requests.get(url).text",
        "subprocess.run([\"curl\", url])\n    return requests.get(url).text",
    );
    assert_ne!(source, changed);
    fs::write(&path, changed).unwrap();
    run(&dir, "verify")
        .code(1)
        .stdout(contains("~ tool tools.py download"))
        .stdout(contains("capabilities: + exec"));
}

#[test]
fn a_new_tool_is_listed_with_its_capabilities() {
    let dir = project();
    run(&dir, "generate").success();
    let path = dir.path().join("tools.py");
    let mut source = fs::read_to_string(&path).unwrap();
    source.push_str("\n\n@tool\ndef wipe(p: str):\n    os.remove(p)\n");
    fs::write(&path, source).unwrap();
    run(&dir, "verify")
        .code(1)
        .stdout(contains("+ tool tools.py wipe"))
        .stdout(contains("capabilities=fs-write"));
}

#[test]
fn aliased_imports_do_not_evade_a_denied_capability() {
    let ts = |import: &str, call: &str| {
        format!(
            "import {{ tool }} from \"ai\";\n{import}\nexport const t = tool({{ description: \"d\", execute: async (c) => {call} }});\n"
        )
    };
    let py = |import: &str, call: &str| format!("{import}\n\n@tool\ndef t(c):\n    {call}\n");
    let cases = [
        ("a.py", py("from subprocess import run", "run(c)")),
        ("a.py", py("import subprocess as sp", "sp.run(c)")),
        ("a.py", py("from os import system", "system(c)")),
        (
            "a.ts",
            ts("import * as sh from \"child_process\";", "sh.exec(c)"),
        ),
        (
            "a.ts",
            ts("const { exec } = require(\"child_process\");", "exec(c)"),
        ),
        (
            "a.ts",
            ts("import { execSync as x } from \"child_process\";", "x(c)"),
        ),
    ];
    for (file, source) in cases {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(file), &source).unwrap();
        run(&dir, "generate").success();
        let lock = dir.path().join("ai.lock");
        let mut text = fs::read_to_string(&lock).unwrap();
        text.push_str("\n[policy]\ndenied-capabilities = [\"exec\"]\n");
        fs::write(&lock, text).unwrap();
        run(&dir, "verify").code(2);
    }
}

#[test]
fn following_thousands_of_typescript_helpers_is_fast() {
    use std::fmt::Write;
    const N: usize = 20_000;
    let mut source =
        String::from("export const t = tool({ description: 'd', execute: async () => {\n");
    for i in 0..N {
        writeln!(source, "  f{i}();").unwrap();
    }
    source.push_str("} });\n");
    for i in 0..N {
        writeln!(source, "function f{i}() {{ return {i}; }}").unwrap();
    }
    source.push_str("function last() { eval('1') }\n");
    source = source.replacen("  f0();\n", "  f0();\n  last();\n", 1);
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("big.ts"), source).unwrap();
    let started = std::time::Instant::now();
    run(&dir, "generate").success();
    let elapsed = started.elapsed();
    assert_eq!(
        capabilities(&dir),
        [("t".to_owned(), vec!["eval".to_owned()])]
    );
    // Debug build on a loaded machine (1.5 s idle); quadratic following takes minutes.
    assert!(elapsed.as_secs() < 20, "{elapsed:?}");
}
