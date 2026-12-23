//! End-to-end: the OSV check against a local mock server.

use std::fs;

use assert_cmd::Command;
use mockito::{Matcher, Server, ServerGuard};
use predicates::prelude::PredicateBooleanExt as _;
use predicates::str::contains;
use serde_json::json;
use tempfile::TempDir;

const UV: &str = "[[package]]\nname = \"openai\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
const PROXIES: &[&str] = &[
    "ALL_PROXY",
    "all_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
];

fn project(policy: &str) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.py"), "from openai import OpenAI\n").unwrap();
    fs::write(dir.path().join("uv.lock"), UV).unwrap();
    run(&dir, "http://127.0.0.1:1", &["generate"]).success();
    if !policy.is_empty() {
        let lock = fs::read_to_string(dir.path().join("ai.lock")).unwrap();
        fs::write(
            dir.path().join("ai.lock"),
            format!("{lock}\n[policy]\n{policy}\n"),
        )
        .unwrap();
    }
    dir
}

fn command(dir: &TempDir, url: &str, args: &[&str]) -> Command {
    let mut c = Command::cargo_bin("ai-lockfile").unwrap();
    c.current_dir(dir.path())
        .args(args)
        .env("AI_LOCKFILE_OSV_URL", url);
    for p in PROXIES {
        c.env_remove(p);
    }
    c
}

fn run(dir: &TempDir, url: &str, args: &[&str]) -> assert_cmd::assert::Assert {
    command(dir, url, args).assert()
}

/// A mock OSV that answers one vulnerability for openai 1.0.0.
fn vulnerable() -> (ServerGuard, Vec<mockito::Mock>) {
    let mut server = Server::new();
    let batch = server
        .mock("POST", "/v1/querybatch")
        .match_body(Matcher::Json(json!({"queries": [
            {"package": {"ecosystem": "PyPI", "name": "openai"}, "version": "1.0.0"}
        ]})))
        .with_body(r#"{"results": [{"vulns": [{"id": "GHSA-test"}]}]}"#)
        .create();
    let detail = server
        .mock("GET", "/v1/vulns/GHSA-test")
        .with_body(
            json!({
                "id": "GHSA-test",
                "database_specific": {"severity": "HIGH"},
                "affected": [{
                    "package": {"ecosystem": "PyPI", "name": "openai"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]
                }]
            })
            .to_string(),
        )
        .create();
    (server, vec![batch, detail])
}

const LINE: &str = "[high] GHSA-test openai@1.0.0 severity HIGH fixed in 1.0.1";

#[test]
fn a_vulnerable_package_fails_verify_online() {
    let (server, mocks) = vulnerable();
    let dir = project("");
    run(&dir, &server.url(), &["verify", "--online"])
        .code(2)
        .stdout(contains(LINE));
    run(
        &dir,
        &server.url(),
        &["verify", "--online", "--format", "sarif"],
    )
    .code(2)
    .stdout(contains("ai-lockfile/osv-vulnerability"));
    run(
        &dir,
        &server.url(),
        &["verify", "--online", "--format", "markdown"],
    )
    .code(2)
    .stdout(contains("### Known vulnerabilities"));
    run(&dir, &server.url(), &["audit", "--online"])
        .code(0)
        .stdout(contains(LINE));
    for m in mocks {
        m.expect(4).assert();
    }
}

#[test]
fn the_policy_decides_without_the_flag() {
    let (server, _mocks) = vulnerable();
    let warn = project("osv = \"warn\"");
    run(&warn, &server.url(), &["verify"])
        .code(0)
        .stdout(contains(LINE));
    let fail = project("osv = \"fail\"");
    for command in ["verify", "audit"] {
        run(&fail, &server.url(), &[command])
            .code(2)
            .stdout(contains(LINE));
    }
    let bad = project("osv = \"maybe\"");
    run(&bad, &server.url(), &["verify"]).code(2);
}

#[test]
fn no_network_without_the_flag_or_the_policy() {
    let mut server = Server::new();
    let mocks: Vec<_> = ["GET", "POST", "CONNECT"]
        .map(|method| server.mock(method, Matcher::Any).expect(0).create())
        .into();
    for policy in ["", "osv = \"off\""] {
        let dir = project(policy);
        for args in [["verify"], ["audit"], ["diff"], ["generate"]] {
            let mut c = command(&dir, &server.url(), &args);
            // A request that ignored the override would go through this proxy.
            c.env("HTTPS_PROXY", server.url())
                .env("HTTP_PROXY", server.url());
            c.assert().success();
        }
    }
    for m in mocks {
        m.assert();
    }
}

#[test]
fn network_failures_exit_2_and_say_so() {
    let mut server = Server::new();
    let _m = server
        .mock("POST", "/v1/querybatch")
        .with_status(503)
        .create();
    let dir = project("");
    for url in [server.url(), "http://127.0.0.1:1".to_owned()] {
        for command in ["verify", "audit"] {
            run(&dir, &url, &[command, "--online"])
                .code(2)
                .stderr(contains("OSV check failed").and(contains(&url)));
        }
    }
    let warn = project("osv = \"warn\"");
    run(&warn, "http://127.0.0.1:1", &["verify"]).code(2);
}

#[test]
fn https_proxy_is_respected() {
    let (server, _mocks) = vulnerable();
    let dir = project("");
    command(&dir, &server.url(), &["verify", "--online"])
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .assert()
        .code(2)
        .stderr(contains("OSV check failed"));
}
