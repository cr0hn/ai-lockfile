<div align="center">
  <img src="https://raw.githubusercontent.com/cr0hn/ai-lockfile/master/assets/ai-lockfile-logo.svg" width="120" height="120" alt="ai-lockfile logo">

# ai-lockfile

**Know exactly which models, tools, MCP servers and prompts your AI project uses, and stop any change to them from reaching production unnoticed.**

`ai.lock`: a lockfile for the AI side of Python and TypeScript projects, checked in the build.

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-4db5ff.svg)](#license)

[Install](#install) · [First lock](#first-lock) · [Security checks](#security-checks) · [Every build](#run-it-in-every-build) · [Code Scanning](#github-code-scanning) · [Policy](#policy) · [How good is it](#how-good-is-it) · [Support](#support)
</div>

---

<p align="center">
  <img src="https://raw.githubusercontent.com/cr0hn/ai-lockfile/master/assets/demo.gif" alt="ai-lockfile generating ai.lock and failing the build when the code changes" width="760">
</p>

### What a lockfile gives you

A lockfile is a file, committed next to the code, that records exactly what a
project depends on. `uv.lock`, `poetry.lock`, `package-lock.json` and `Cargo.lock`
are the usual examples. Teams use them because they give four things:

- **The same project everywhere.** Your laptop, CI and production run the same
  versions, so "it works on my machine" stops being a mystery.
- **No change by accident.** If something no longer matches the lockfile, the
  build fails. Nothing moves until someone updates the lockfile on purpose.
- **Changes you can review.** An upgrade shows up as a diff of the lockfile in the
  commit or pull request, so a reviewer sees it and decides.
- **History.** `git log` on the lockfile tells you when each dependency changed,
  in which commit and why, and lets you go back.

### What `ai.lock` adds

A package lockfile only knows about packages. What decides how an AI application
behaves is somewhere else: the model it calls, whether that model is a fixed
snapshot or an alias the provider can repoint, the guardrails, the temperature,
the tools an agent can call, the MCP servers it starts and the prompts it reads.
Today any of these can change in a commit that looks unrelated, and nothing stops
the build.

`ai.lock` brings the four benefits above to that part of the project:

- **One inventory.** A single readable file lists every framework and SDK with
  its version, every model, guardrail, inference setting, tool with its
  parameters, MCP server, prompt and instruction file. When someone asks "which
  models do we use, and where?", the answer is in the repo.
- **Silent changes become failed builds.** A model swapped, a guardrail removed, a
  new tool that can read customer data, a new MCP server: `ai-lockfile verify`
  fails and prints what changed.
- **Reviewable AI changes.** Accepting the change means regenerating `ai.lock` and
  committing it, so the pull request shows "model gpt-4o-2024-08-06 -> gpt-4o",
  not just a code diff someone has to read closely.
- **An audit trail.** The git history of `ai.lock` is the history of how the AI
  side of the project changed. It also exports to a CycloneDX AI bill of
  materials, and policies such as "only pinned models" can be enforced in CI.

### How it works

ai-lockfile reads the source code, the package lockfiles and known AI config
files (LiteLLM, CrewAI, promptfoo, Continue and others), and writes `ai.lock`, a
deterministic TOML file. You commit it. In every build, `ai-lockfile verify`
checks the project against it.

It is a single Rust binary. It needs no account and no LLM, it never runs the code
it scans, and it never stores secret values. It uses no network unless you ask for
the [vulnerability check](#known-vulnerabilities-osv).

## Security checks

For teams that have to answer what an agent can do, and who changed it. All of it
is static: your code is never run.

- **[Tool capabilities](#tool-capabilities).** Each agent tool is labelled with what
  it can do: `exec`, `eval`, `fs-read`, `fs-write`, `network`, `sql`, `env`. A tool
  that starts running processes shows up in the diff.
- **[Risk per change](#risk-levels).** Every change is `[high]`, `[medium]` or
  `[low]`, with a count at the top.
- **[A policy in the lockfile](#policy).** Allowed providers and models, denied
  capabilities, allowed MCP servers, maximum risk. A violation fails the build.
- **[GitHub Code Scanning](#github-code-scanning).** Findings appear as alerts on
  the line of the pull request, and as a table in the job summary.
- **[Known vulnerabilities](#known-vulnerabilities-osv).** Opt-in OSV check of the
  locked SDKs and MCP server packages.

See it working in the [live demo](https://github.com/cr0hn/ai-lockfile-demo): a
[pull request](https://github.com/cr0hn/ai-lockfile-demo/pull/1) that gives a tool
`exec`, swaps a pinned model for an alias and adds an unpinned MCP server, with its
[Code Scanning alerts](https://github.com/cr0hn/ai-lockfile-demo/security/code-scanning?query=pr%3A1)
and the [run with the job summary](https://github.com/cr0hn/ai-lockfile-demo/actions/runs/51438515596).

## The workflow

The same as with any package lockfile, whatever the language:

- `ai-lockfile generate` writes it; you commit it.
- `ai-lockfile verify` runs in every build. If the code or the dependencies no
  longer match `ai.lock`, it fails and prints what changed.
- To accept a change, run `ai-lockfile generate` again and commit the new `ai.lock`
  with the change. The change is explicit and versioned in git, like a dependency
  upgrade.

It does not replace `uv.lock` or `package-lock.json`: it sits next to them. Your
package manager still installs and pins the packages. `ai.lock` reads their
resolved versions and adds what a package lockfile cannot see.

<p align="center"><img src="https://raw.githubusercontent.com/cr0hn/ai-lockfile/master/assets/diagram-where-it-sits.png" alt="Diagram: source code, package lockfiles and AI files feed ai-lockfile generate, which writes ai.lock, committed next to uv.lock" width="760"></p>

The build loop:

<p align="center"><img src="https://raw.githubusercontent.com/cr0hn/ai-lockfile/master/assets/diagram-build-loop.png" alt="Diagram: commit, then ai-lockfile verify; exit 0 continues the build, exit 1 leads to review, generate and commit ai.lock, then back to commit" width="760"></p>

## What it records, and what it does not

It reads the repository and records:

| Section | What | Example | From where |
|---|---|---|---|
| `component` | Frameworks and provider SDKs, with the exact resolved version | `anthropic==0.42.0` | `uv.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, manifests, imports |
| `model` | Model ids per provider, as `pinned` (dated snapshot), `alias` (the provider can repoint it) or `dynamic` (chosen at runtime) | `claude-3-5-haiku-latest`, alias | String literals in code, AI config files |
| `guardrail` | Guardrail used, with id and version when written in code | Bedrock `gr-support`, version `2` | Code |
| `setting` | Parameters, endpoints, regions, API versions, beta headers | `temperature = 0`, `eu-west-1` | Literals in code, AI config files |
| `env` | Names (never values) of provider environment variables | `ANTHROPIC_API_KEY` | `os.environ`, `process.env`, `.env.example`, Compose files, Dockerfiles, AI config files (names only) |
| `tool` | Tools with their parameters, required or optional, and their [capabilities](#tool-capabilities) | `crear_ticket(titulo, descripcion, prioridad?)` | Tool decorators and calls |
| `mcp` | MCP servers, with the package and version they launch | `@modelcontextprotocol/server-github@2025.4.8` | `.mcp.json` and similar, AI config files, code |
| `prompt` | Inline prompts (hash only) | system prompt in `src/agents.py` | Code |
| `file` | Instruction files, prompt files, skills, AI config files (hash only) | `AGENTS.md`, `skills/triage/SKILL.md`, `litellm_config.yaml` | Repository files |

Besides code, it reads these AI config files: LiteLLM proxy, CrewAI `agents.yaml`,
LangGraph `langgraph.json`, promptfoo, Continue, Aider, AutoGen `OAI_CONFIG_LIST`, Claude Code
`.claude/settings.json`, Codex `.codex/config.toml` and Goose. Only documented keys are read, never
keys that hold secrets. Which keys: [docs/format.md](docs/format.md#ai-config-files).

Every field: [docs/format.md](docs/format.md).

It does not record, and does not prove:

- **Runtime values.** `model=os.environ["MODEL"]` is recorded as `dynamic`, not
  resolved. Values computed at runtime are not captured.
- **Remote MCP tools.** The version of a package an MCP server launches is pinned.
  The URL of a remote server is recorded, but the tools it serves are not.
- **Model weights.** A model id does not prove which weights the provider serves.
  An alias can change with no change in your code; that is why `audit` and
  `--require pinned-models` exist.
- **That a guardrail runs.** A guardrail found in code does not prove it runs on
  every path, or what the remote policy contains. Its id and version are what can
  be pinned.
- **Everything the code does.** Detection is by regular expressions over the source
  with comments removed. It can miss unusual code and does not follow values
  across files.
- **That a tool is harmless.** Capabilities are read from the tool and the functions
  it calls in the same file. No capability listed is not proof that there is none.

Versions come from the project's own lockfiles. Without one, `ai.lock` records the
declared range only, and an upgrade inside that range is not seen. Use
`--require resolved-versions` to fail in that case.

## Tool capabilities

A tool's `capabilities` say what its code can do. The model decides when to call it,
so this is the part a reviewer needs to see.

| Capability | The tool |
|---|---|
| `exec` | starts processes (`subprocess`, `os.system`, `child_process`) |
| `eval` | evaluates code (`eval`, `exec`, `compile`, `new Function`, `vm`) |
| `fs-read` | reads or lists files |
| `fs-write` | writes, moves or deletes files |
| `network` | opens connections (`requests`, `httpx`, `fetch`, `axios`, sockets) |
| `sql` | runs SQL through a database client |
| `env` | reads environment variables, where secrets live |

It follows helpers defined in the same file (three calls deep) and import aliases
(`import subprocess as sp`, `from os import system`). In
`tests/fixtures/capabilities-project`, `git_log` only calls a `_git` helper, and
`note` hands its work to a `saveNote` function (real output, two of its tools):

```python
def _git(args: list) -> str:
    return subprocess.check_output(["git", *args])

@tool
def git_log(limit: int) -> str:
    """Shows the history."""
    return _git(["log", f"-{limit}"])
```

```toml
[[tool]]
file = "tools.py"
name = "git_log"
rule = "python-tool-decorator"
params = ["limit"]
capabilities = ["exec"]
sha256 = "f0e6a2f9ae2d3fcbd843e4ca48eccb93fd7ddf9ee51ce8b645bc9b47068d0241"

[[tool]]
file = "tools.ts"
name = "note"
rule = "ai-sdk-tool"
params = ["text"]
capabilities = ["env", "fs-write", "network"]
sha256 = "b974ca0b7a31ec35a9062bf42b2d06c901cbaea0354cf1e9dd47f04262d7313d"
```

Helpers imported from another file are not followed. Details:
[docs/format.md](docs/format.md#tool-capabilities).

## Install

Prebuilt binaries, no Rust needed (macOS arm64 and x86_64, Linux x86_64 and arm64 with
glibc or musl, Windows x86_64):

```console
$ uvx ai-lockfile --version          # run without installing
$ pipx install ai-lockfile           # or: uv tool install ai-lockfile / pip install ai-lockfile
$ npx ai-lockfile --version          # npm; or: npm install --save-dev ai-lockfile
```

From source, with Rust 1.88 or newer:

```console
$ cargo install --locked --git https://github.com/cr0hn/ai-lockfile ai-lockfile
$ cargo install --locked --path .       # or, from a checkout
```

Windows: `cargo install` works the same. To cross-compile a Windows executable from
macOS or Linux, use [`cargo-xwin`](https://github.com/rust-cross/cargo-xwin):

```console
$ cargo xwin build --release --target x86_64-pc-windows-msvc
```

The result is `target/x86_64-pc-windows-msvc/release/ai-lockfile.exe`.

## First lock

The fixture in `tests/fixtures/py-project` is a small support app: an Anthropic, an
OpenAI and a Bedrock call, a Pydantic AI agent with one tool, and three MCP servers.

```console
$ ai-lockfile generate
wrote ./ai.lock: 4 components, 6 models, 1 guardrails, 3 MCP servers, 1 tools
$ ai-lockfile verify
./ai.lock matches the project
```

A trimmed excerpt of the `ai.lock` it wrote (real output):

```toml
version = 1
rules = "da6a6e7ecb940203211e409911bcd793f450ed8d2a65aa363ae4ce60d572b4c1"

[[component]]
id = "anthropic-sdk-python"
kind = "provider-sdk"
ecosystem = "pypi"
provider = "anthropic"
resolved = ["anthropic==0.42.0"]
declared = ["anthropic>=0.40"]
manifests = ["pyproject.toml", "uv.lock"]
used-in = ["src/agents.py"]

[[model]]
provider = "anthropic"
id = "claude-3-5-haiku-latest"
status = "alias"
files = ["src/agents.py"]

[[guardrail]]
id = "bedrock-guardrails"
identifier = "gr-support"
version = "2"
files = ["src/agents.py"]

[[tool]]
file = "src/agents.py"
name = "crear_ticket"
rule = "python-tool-decorator"
params = ["titulo", "descripcion", "prioridad?"]
sha256 = "5aab706d3f5a4599a3714b14c9f7691d1c26f01140fd03e18411904dd910be82"
```

Now someone changes the project without touching `ai.lock`: the alias becomes a
dated snapshot, the Anthropic SDK goes from 0.42.0 to 0.43.0 in `uv.lock`, the
guardrail moves to version 3, and `prioridad` becomes required. `verify` exits with
1 and prints (real output):

```console
$ ai-lockfile verify
5 changes: 0 high, 3 medium, 2 low
[low] ~ component pypi anthropic-sdk-python
    resolved: -anthropic==0.42.0 +anthropic==0.43.0
[medium] + model anthropic claude-3-5-haiku-20241022  files=src/agents.py status=pinned version=20241022
[low] - model anthropic claude-3-5-haiku-latest  files=src/agents.py status=alias
[medium] ~ guardrail bedrock-guardrails gr-support
    version: "2" -> "3"
[medium] ~ tool src/agents.py crear_ticket
    `prioridad` changed from optional to required

./ai.lock does not match the project. Review the changes, run `ai-lockfile generate` and commit ai.lock.
```

Each change carries a [risk tag](#risk-levels).

If the change is intended, run `ai-lockfile generate` and commit the new `ai.lock`
with it. `ai-lockfile diff old.lock ai.lock` prints the difference between any two
versions of the file, so git history shows when the model and the SDK changed.

`audit` shows what is pinned and what is not (trimmed):

```console
$ ai-lockfile audit
Components: 4 (0 without a locked version)
Pinned models: 3
  anthropic claude-sonnet-4-5-20250929
  bedrock anthropic.claude-3-5-sonnet-20240620-v1:0
  openai gpt-4o-2024-08-06
Alias models (the provider can change what they serve): 2
  anthropic claude-3-5-haiku-latest
  openai gpt-4o-mini
Models chosen at runtime (not captured): 1
  unknown env:OPENAI_FALLBACK_MODEL
Guardrails: 1
  Amazon Bedrock Guardrails gr-support version 2
MCP servers with pinned version: 1
  github (.mcp.json)
MCP servers without pinned version: 1
  fetch (.mcp.json)
Remote MCP servers (URL recorded, served tools not verified): 1
  tickets (.mcp.json)
```

| Command | What it does |
|---|---|
| `ai-lockfile generate` | Scan the project and write `ai.lock`. |
| `ai-lockfile verify` | Compare the project with `ai.lock`. Exit 0 match, 1 changed, 2 error. Never writes. |
| `ai-lockfile diff` | `ai.lock` against the project. Exit 0 even when they differ. |
| `ai-lockfile diff OLD NEW` | Two versions of the lock; does not scan the project (`--root` and `-l` are ignored). |
| `ai-lockfile audit` | What is pinned, what is an alias, what is not captured. |
| `ai-lockfile export -o bom.json` | CycloneDX 1.6 BOM. |
| `ai-lockfile rules` | What this build detects. |

Common options: `--root DIR` (project to scan, default `.`), `-l FILE` (lockfile,
default `ai.lock` in the root), `--format text|json` (`verify`, `diff`, `audit`; `verify`
and `diff` also take `markdown|sarif` and `-o FILE`), `--online` (`verify`, `audit`),
`--include-tests` / `--exclude-tests` (`generate` only). Test code is skipped by
default; the choice is recorded in `ai.lock` as `include-tests = true`, kept by
later `generate` runs, and read by `verify` and `diff`.

## Run it in every build

Run `ai-lockfile verify` anywhere you run your tests, like `uv lock --check` or
`npm ci`. Exit 0 means the lock matches. Exit 1 means it changed and the
differences are printed. Exit 2 is an error, a failed policy or, with `--online`, a
known vulnerability.

### GitHub Actions

The full workflow of the [demo](https://github.com/cr0hn/ai-lockfile-demo/blob/main/.github/workflows/ai-lockfile.yml):

```yaml
name: ai-lockfile

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: cr0hn/ai-lockfile@v0
        with:
          sarif: true
          summary: true
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: ai-lockfile.sarif
```

| Input | Default | What it is |
|---|---|---|
| `command` | `verify` | ai-lockfile command to run |
| `args` | empty | Extra flags, split on spaces (quotes are not interpreted) |
| `version` | the one released with the action tag | A version on PyPI, or `latest` |
| `root` | empty (`.`) | Project directory (`--root`) |
| `lockfile` | empty (`ai.lock` in the root) | Lockfile path (`-l`) |
| `sarif` | `false` | `true` also writes `ai-lockfile.sarif` (`verify`, `diff`) |
| `summary` | `false` | `true` appends the markdown report to the job summary (`verify`, `diff`) |

The step fails with the exit code of the command. `@v0` follows the latest 0.x
release; use `@v0.1.2` to stay on one version. Do not pass `--format` or `-o` in
`args` together with `sarif` or `summary`.

### pre-commit and other CI

With [pre-commit](https://pre-commit.com/):

```yaml
repos:
  - repo: https://github.com/cr0hn/ai-lockfile
    rev: v0.1.2
    hooks:
      - id: ai-lockfile-verify
        # args: [--require, resolved-versions]
```

In any other CI, run it from PyPI or npm with the version pinned:

```yaml
- run: uvx ai-lockfile@0.1.2 verify --require resolved-versions
```

Pin the version and upgrade it on purpose. A release with new detection rules makes
`verify` report "Detection rules changed" until you regenerate and commit `ai.lock`.

`--require` on `verify` and `audit` fails the build (exit 2) without writing a
policy:

| `--require` | Fails when |
|---|---|
| `pinned-models` | a model is an alias or chosen at runtime |
| `pinned-mcp` | an MCP server is launched from a package without a fixed version |
| `resolved-versions` | a framework or SDK has no exact version in any lockfile |
| `guardrails` | no guardrail is detected |

## Risk levels

`verify` and `diff` start with a count per level and tag every change:

| Level | Examples |
|---|---|
| `high` | guardrail removed or downgraded; tool gains `exec`, `eval` or `fs-write`; model goes from pinned to alias or runtime; new provider; new remote or unpinned MCP server |
| `medium` | new or changed model, tool, MCP server, prompt, instruction file or guardrail |
| `low` | settings, env names, SDK versions, removed model, added guardrail |

The level does not change the exit code unless the policy sets `max-risk`. Full
table: [docs/format.md](docs/format.md#risk-levels).

## Policy

Write the rules by hand in a `[policy]` table inside `ai.lock`, so they are
versioned with what they govern. `generate` keeps the table and its comments, and
`ai-lockfile generate --init-policy` adds a commented example. For the project in
[First lock](#first-lock):

```toml
[policy]
require = ["guardrails"]
allowed-providers = ["anthropic", "openai", "bedrock", "deepseek"]
denied-models = ["*-preview*"]
denied-capabilities = ["exec", "eval"]
allowed-mcp = ["github", "fetch", "tickets"]
max-risk = "medium"
```

| Key | A violation is |
|---|---|
| `require` | a failed `--require` check |
| `allowed-providers` | a provider not in the list |
| `allowed-models` | a model id matching none of the globs |
| `denied-models` | a model id matching one of the globs |
| `denied-capabilities` | a tool with one of these capabilities |
| `allowed-mcp` | an MCP server name matching none of the globs |
| `max-risk` | a change above this level (`verify` only) |
| `osv` | `off` (default), `warn` or `fail`: see [OSV](#known-vulnerabilities-osv) |

Now the same project changes: `crear_ticket` starts a process with `subprocess`,
and the agent model goes from `openai:gpt-4o-2024-08-06` to the alias
`openai:gpt-4o`. `verify` exits with 2 (real output):

```console
$ ai-lockfile verify
3 changes: 2 high, 0 medium, 1 low
[high] + model openai gpt-4o openai  files=src/agents.py status=alias
[low] - model openai gpt-4o-2024-08-06 openai  files=src/agents.py status=pinned version=2024-08-06
[high] ~ tool src/agents.py crear_ticket
    capabilities: + exec

./ai.lock does not match the project. Review the changes, run `ai-lockfile generate` and commit ai.lock.
policy failed: ./ai.lock:11: denied-capabilities: tool crear_ticket has `exec` [src/agents.py:25]
policy failed: ./ai.lock:13: max-risk: high risk change above medium: model openai gpt-4o openai
policy failed: ./ai.lock:13: max-risk: high risk change above medium: tool src/agents.py crear_ticket
```

Regenerating does not silence `denied-capabilities`: the policy is checked against
the code as it is now.

**Weakening the policy passes `verify`**, which only sees the committed file.
`diff` between the base and head lockfiles reports it as `high`. Here someone
dropped `exec` from the denied list:

```console
$ ai-lockfile diff base.lock ai.lock
1 change: 1 high, 0 medium, 0 low
[high] ~ policy denied-capabilities
    ["exec","eval"] -> ["eval"]
```

`diff` exits with 0 even with changes, so also put `ai.lock` under `CODEOWNERS`.
All keys and rules: [docs/format.md](docs/format.md#policy).

## GitHub Code Scanning

With the [workflow above](#github-actions), changes and policy violations become
alerts with a severity, on the file and line. These screenshots are from the
[demo pull request](https://github.com/cr0hn/ai-lockfile-demo/pull/1)
([alerts](https://github.com/cr0hn/ai-lockfile-demo/security/code-scanning?query=pr%3A1)).

<p align="center"><img src="https://raw.githubusercontent.com/cr0hn/ai-lockfile/master/assets/screenshots/code-scanning-list.png" alt="GitHub Code Scanning with 9 open ai-lockfile alerts, High and Low: denied tool capability, unpinned MCP server, tool gained exec, model not pinned" width="760"></p>

Each alert says what was found, why it matters and what to do:

<p align="center"><img src="https://raw.githubusercontent.com/cr0hn/ai-lockfile/master/assets/screenshots/alert-detail.png" alt="Alert Tool capability denied, High, on agent/main.py line 32, where a tool calls subprocess.run" width="760"></p>

The job summary of [the same run](https://github.com/cr0hn/ai-lockfile-demo/actions/runs/51438515596)
shows the reviewer the whole change:

<p align="center"><img src="https://raw.githubusercontent.com/cr0hn/ai-lockfile/master/assets/screenshots/job-summary.png" alt="Job summary: 5 changes, 3 high and 2 low, a table of changes with file and line, and the list of policy violations" width="760"></p>

Code Scanning is available on public repositories; private ones need GitHub's paid
code security product.

### Reports outside the Action

`verify` and `diff` take `--format markdown` (for a pull request comment or
`$GITHUB_STEP_SUMMARY`) and `--format sarif` (SARIF 2.1.0). `-o FILE` writes the
report to a file. The exit code does not change. For the
[policy example](#policy), `ai-lockfile verify --format markdown -o report.md`
writes (real output):

```markdown
## ai-lockfile

**3 changes**: 2 high, 0 medium, 1 low

| Risk | Change | File |
|---|---|---|
| high | `+ model openai gpt-4o openai` `files=src/agents.py status=alias` | `src/agents.py:19` |
| high | `~ tool src/agents.py crear_ticket` `capabilities: + exec` | `src/agents.py:25` |
| low | `- model openai gpt-4o-2024-08-06 openai` `files=src/agents.py status=pinned version=2024-08-06` | `ai.lock` |

### Policy violations

- `./ai.lock:11: denied-capabilities: tool crear_ticket has 'exec' [src/agents.py:25]`
- `./ai.lock:13: max-risk: high risk change above medium: model openai gpt-4o openai`
- `./ai.lock:13: max-risk: high risk change above medium: tool src/agents.py crear_ticket`
```

SARIF rule ids look like `ai-lockfile/tool-capability-exec` and
`ai-lockfile/policy-denied-capability`; see [docs/format.md](docs/format.md#reports).

## Known vulnerabilities (OSV)

`ai-lockfile verify --online` and `audit --online` ask [OSV](https://osv.dev) about
the locked frameworks and SDKs and the MCP servers launched from a pinned npm or
PyPI package. With `--online`, `verify` exits with 2 on any known vulnerability;
`audit` only reports it. To run it on every build, set `osv = "warn"` (print) or
`osv = "fail"` (exit 2) in the [policy](#policy). A network error or a 10 second
timeout exits with 2. `HTTPS_PROXY` and `NO_PROXY` are respected.

The test fixture, with `mcp-server-git==2025.1.14` as its second MCP server and the
PyPI registry recorded in `uv.lock` as uv writes it (real output, 2026-12):

```console
$ ai-lockfile verify --online
./ai.lock matches the project
Known vulnerabilities (OSV): 8 in 6 package versions checked
[high] GHSA-5cgr-j3jf-jw3v mcp-server-git@2025.1.14 severity MODERATE fixed in 2025.9.25
[high] GHSA-9xwc-hfwc-8w59 mcp-server-git@2025.1.14 severity MODERATE fixed in 2025.12.18
...
```

**What is sent**, for public packages only: ecosystem (PyPI or npm), package name and version, and then the
advisory ids OSV answered with, to fetch their details. Never paths, code, environment
variable names or values, URLs, or packages that are not from a public registry. A package is
sent only when its lockfile says so (`uv.lock`, `poetry.lock`, `Pipfile.lock`,
`package-lock.json`, Yarn 1 `yarn.lock`). `pnpm-lock.yaml`, `bun.lock`, Yarn Berry,
`pdm.lock` and `requirements.txt` do not prove the registry, so their packages are
listed as "Not checked".

MCP packages have no lockfile, so one is sent only when nothing points its package
manager elsewhere. It is listed as "Not checked", with the reason, when:

- its arguments have a registry, index or config option (`--registry`,
  `--@scope:registry`, `-i`, `--index-url`, `--find-links`, `--no-index`...);
- the file that declares it mentions a registry env name (`npm_config_*registry*`,
  `UV_INDEX_URL`, `PIP_INDEX_URL`, `UV_CONFIG_FILE`...), `cwd` or `envFile`, even if
  it belongs to another server in that file;
- `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `pnpm-workspace.yaml`, `bunfig.toml` (npm) or
  `uv.toml`, `pyproject.toml`, `pip.conf`, `pip.ini` (PyPI), in its directory or above
  it inside the project, set another registry or index.

A registry set only in your user configuration or shell environment cannot be seen.

## How good is it

Regression run with version 0.1.1 on 117 real open-source agent projects, Python
and TypeScript (the same corpus used to evaluate canarylint):

| Check | Result |
|---|---|
| Exit with 0 | 117 of 117 |
| Two `generate` runs give byte-identical files | 117 of 117 |
| Median run time | 0.45 s |
| Slowest project | 12.6 s |
| Secrets found in any `ai.lock` | None |
| Sampled `exec` and `eval` capabilities that were correct | 15 of 15 |

Quality was judged by sampling: reading locks against the code of a subset of the
projects. There is no labelled ground truth, so there is no precision or recall
number, and a quiet lock does not mean nothing was missed. The capability sample
checks that what was reported is true, not that nothing was left out.

Known misses:

- Capabilities behind a helper imported from another file, or behind indirections
  such as `getattr(os, "system")`.
- Tools or models whose names are only known at runtime.
- Subclasses of project-specific base classes.
- `FunctionTool(fn)` with `fn` defined in another file: the tool is recorded with
  empty parameters.

## Supported frameworks and SDKs

From `ai-lockfile rules`.

| Kind | Python | TypeScript and JavaScript |
|---|---|---|
| Framework | Pydantic AI, LangChain, LangGraph, LlamaIndex, CrewAI, AutoGen, AG2, Semantic Kernel, Microsoft Agent Framework, OpenAI Agents SDK, Google ADK, Agno, smolagents, Haystack, DSPy, Strands Agents, Atomic Agents, Letta, Claude Agent SDK | Vercel AI SDK, LangChain.js, LangGraph.js, LlamaIndex.TS, Mastra, OpenAI Agents SDK, Google ADK, Genkit, VoltAgent, Inngest AgentKit, Claude Agent SDK, KaibanJS, BeeAI Framework, Strands Agents, CopilotKit |
| Provider SDK | OpenAI, Anthropic, Azure OpenAI, Google Gen AI, Vertex AI, Mistral, Cohere, Groq, Ollama, Hugging Face Hub and Transformers, Together, Fireworks, xAI, Voyage AI, Amazon Bedrock (boto3) | OpenAI, Anthropic (and its Bedrock and Vertex clients), Azure OpenAI, Google Gen AI and Vertex AI, Bedrock Runtime, Mistral, Cohere, Groq, Ollama, Together, Hugging Face Inference, Cloudflare Workers AI; AI SDK, LangChain.js and LlamaIndex.TS provider packages |
| Gateway | LiteLLM, OpenRouter, Portkey | OpenRouter, Portkey, Vercel AI Gateway, Cloudflare AI Gateway, LiteLLM |
| Guardrail | Guardrails AI, NeMo Guardrails, LLM Guard, Presidio, Azure AI Content Safety | Google Model Armor, Azure AI Content Safety, Arcjet Guards |
| MCP | MCP Python SDK, FastMCP | MCP TypeScript SDK, AI SDK MCP client, LangChain MCP adapters, Mastra MCP |

Model id families: Bedrock, Azure, Anthropic, OpenAI, Google, Groq, Mistral, Cohere,
Voyage, Meta, DeepSeek, xAI, Qwen, Moonshot, Ollama, Hugging Face and gateways.
Guardrail usage in code: Bedrock Guardrails, OpenAI Moderation, OpenAI Agents SDK
guardrails, VoltAgent guardrails, Google safety settings, Azure AI Content Safety,
Guardrails AI, NeMo Guardrails, LLM Guard, Llama Guard and Prompt Guard, CrewAI task
guardrails, Presidio.

Rules are TOML files embedded in the binary, each with examples that `cargo test`
checks. To add one, see [docs/rules.md](docs/rules.md).

## Privacy and secrets

- No network, except the opt-in [OSV check](#known-vulnerabilities-osv).
- Files named `.env` or `.env.<name>` are never opened. Only example env files
  (`.env.example`...) are read, and only variable names are kept.
- Prompt and instruction text is hashed, never stored.
- URLs lose credentials and query strings. MCP headers are ignored.
  Credential-like command arguments are replaced by `<redacted>`.
- The lock has no absolute paths, timestamps or machine data.

## Formats

- [docs/format.md](docs/format.md): every field of `ai.lock`, determinism, what is scanned.
- [docs/rules.md](docs/rules.md): rule files and how to add one.
- `ai-lockfile export`: [CycloneDX](https://cyclonedx.org/) 1.6 JSON.

## Ideas taken from other projects

- **uv.lock, package-lock.json, Cargo.lock**: a committed lockfile plus a check in
  the build that fails when they differ; changes are accepted by regenerating.
- **surface.lock** (Python, regex): locks models, prompts, tools and MCP. It does
  not cover SDK and framework versions, model parameters, endpoints or guardrails.
- **CycloneDX**: the format used by `export`.
- **Cisco AI BOM, Snyk AI-BOM, Trusera ai-bom**: inventories or risk reports, not a
  lockfile checked in the build.
- **mcp-pin and skill lockfiles**: each pins one piece. ai-lockfile puts them in
  one deterministic file with a build check.

## Roadmap

Planned, in order: **enforce the lock at runtime** with a small library the application calls before using a
model, guardrail or MCP server, so `ai.lock` is not only checked in the build but respected in
production; update one item at a time; monorepos and more languages. [`ROADMAP.md`](ROADMAP.md)
also lists the known limitations found while testing (names known only at runtime, values
across files, LiteLLM global settings, untested platforms) so they can be removed one by one.

## If you are an LLM, start here

Read [`llms.txt`](llms.txt): commands, exit codes, the lock format and how to add
rules, in one page.

## Development

```console
$ cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

Layout: `rules` (rule loading and self-check), `lexer` (comments and literals),
`packages` (manifests and lockfiles), `config` (known AI config files), `scan` (walks and applies rules), `lock`
(format, atomic write), `diff`, `audit`, `report` (markdown, SARIF), `osv` (the only network code), `cyclonedx`,
`main` (CLI).

## Support

Need help keeping control of the models, tools and agents your company ships, or bringing
ai-lockfile into your build process? I offer consulting and professional support:
[me@danielalfocea.com](mailto:me@danielalfocea.com?subject=ai-lockfile%20support) ·
[LinkedIn](https://www.linkedin.com/in/garciagarciadaniel/)

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise,
any contribution intentionally submitted for inclusion in this project shall be
dual licensed as above, without any additional terms or conditions.
