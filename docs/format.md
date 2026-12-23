# ai.lock format (version 1)

`ai.lock` is TOML. It is written by `ai-lockfile generate` and compared by `ai-lockfile verify`
and `ai-lockfile diff`. Do not edit it by hand, except the [`[policy]`](#policy) table.

## Top level

| Key | Meaning |
|---|---|
| `version` | Format version, `1`. A different value fails with exit code 2. |
| `rules` | SHA-256 of the embedded detection rules. A new ai-lockfile with different rules makes `verify` report "Detection rules changed" (exit 1): regenerate to adopt them. |
| `include-tests` | Optional, `true` only (omitted otherwise). Test code was scanned. Written by `generate --include-tests`, kept by later `generate` runs, removed by `generate --exclude-tests`; `verify` and `diff` read it from the lock. |
| `[[component]]` | Frameworks, provider SDKs, gateways, guardrail libraries and MCP SDKs. |
| `[[model]]` | Model references. |
| `[[guardrail]]` | Guardrails configured in code. |
| `[[setting]]` | Inference parameters, endpoints, regions, API versions and headers written as literals. |
| `[[env]]` | Environment variable **names** that reveal a provider. |
| `[[tool]]` | Tools declared in code. |
| `[[mcp]]` | MCP servers from config files and code. |
| `[[prompt]]` | Prompts written inline in code (hash only). |
| `[[file]]` | Instruction files, prompt files, skills, subagents, commands, MCP and agent configs (hash only). |
| `[policy]` | Optional, hand-written. See [Policy](#policy). |

Empty sections are omitted.

## Sections

**component**: `id` (rule id), `name`, `kind` (`framework`, `provider-sdk`, `gateway`,
`guardrail`, `mcp`), `ecosystem` (`pypi`, `npm`), `provider` (provider SDKs),
`resolved` (exact versions from lockfiles: `name==1.2.3` for PyPI, `name@1.2.3` for npm),
`declared` (requirements from manifests), `manifests` (files that mention it),
`used-in` (source files that import it). A component appears when its package is in a
manifest or lockfile, or when the code imports it. Rules with `usage_required` (e.g. Bedrock
through `boto3`) appear only when the code uses them.

Manifests and lockfiles read: `pyproject.toml` (PEP 621, dependency groups, Poetry),
`requirements*.txt`, `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `package.json`,
`package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` (v1 and Berry),
`bun.lock`. `resolved` empty means no lockfile pins the package.

**model**: `provider`, `id`, `status`, `version` (snapshot captured from the id),
`via` (routing prefix such as `openai:` or `bedrock/`), `files`.
`status` is `pinned` (dated snapshot or explicit version), `alias` (a name the provider can
point to a different model) or `dynamic` (chosen at runtime, e.g. `model=os.environ["X"]`;
then `provider` is `unknown` and `id` is `env:X`). Model ids are read only from string
literals, never from comments. A file with more than 25 distinct model ids is a catalogue
(generated model lists), not usage: its ids are not recorded as models; the file is a
`[[file]]` with `kind = "model-catalog"` and its sha256, so changes are still caught.

**guardrail**: `id`, `name`, `identifier` and `version` when the code shows them (e.g. a
Bedrock guardrail id and version), `files`. An entry without `version` is dropped, per file,
when the same id and identifier appear with a `version` in that file.

**setting**: `kind` (`parameter`, `endpoint`, `region`, `api-version`, `header`), `name`,
`value`, `provider` (deduced from an endpoint host), `files`. Only literals are recorded, and
only in files that import an AI library or contain a model id. URLs lose user info, query
string and fragment; path segments that look like keys (`sk-`/`ghp_` prefixes, or 24+ letters and digits) become `<redacted>`, placeholders such as `[YOUR_ID]` stay. Hosts are matched with their port (`localhost:11434` is Ollama, `localhost:4317` is not).

**env**: `name`, `provider`, `files`. Names come from code (`os.environ`, `os.getenv`,
`process.env`, `import.meta.env`, `Deno.env.get`), example env files (`.env.example`,
`.env.sample`, `.env.template`, `.env.dist`), Docker Compose files and Dockerfiles.
**Files named `.env` or `.env.<name>` that are not examples are never opened.**

**tool**: `file`, `name`, `rule`, `params` (declaration order; `?` marks optional),
`capabilities` (see [Tool capabilities](#tool-capabilities)), `sha256` of the declaration (and of
the capabilities, if any). Python: decorator, signature and docstring (body excluded, so
implementation changes do not churn the lock unless they change the capabilities). Class-based Python tools (`class X(BaseTool):`):
the `name` class attribute (else the class name) is the tool name, `params` come from `_run`/
`run`/`_arun`, and the hash covers the class header, `name`, `description`, `args_schema` and
the `_run` signature. TypeScript: `name`/`id`/`description`/schema are read only at the top
level of the first object argument (never from `execute` bodies); a call without `name` or `id`
takes the variable it is assigned to (`const x = tool({...})`) and is skipped if there is none.
The object is the first object-literal argument in any position (`tool(fn, { name, schema })`).
A `name`/`id` that is not a literal (`name: spec.function.name`) makes the name dynamic: the
tool is skipped, never named after a variable. Params come from `z.object({...})` or a
JSON-schema literal (`input_schema`/`inputSchema`/`parameters` with `properties`; `?` unless
listed in `required`); `z.object({})` gives none. Matches that start inside a string literal
(docstrings, code samples) are ignored by every code rule.

**mcp**: `file`, `name` (a `name`/`server_label` literal in the call, else the variable it is assigned to, else the rule id), `transport`, `command` (stdio; credential-like flag values and
token-looking arguments replaced by `<redacted>`), `url` (sanitized), `package` and
`version` when the command launches a package (`npx pkg@1.2.3`, `uvx pkg==1.0`,
`docker run image:tag`), `env` (variable names only). Headers are never read.

**prompt**: `file`, `rule`, `sha256` of the literal, `template = true` when it interpolates
values (the hash covers the template, never runtime text). The text is never stored.

**file**: `path`, `kind` (`mcp-config`, `skill`, `agent-instructions`, `subagent`,
`command`, `prompt`, `agent-config` (also every AI config file above), `guardrail-config`), `sha256`. A skill is the directory
that contains `SKILL.md`, fingerprinted as a whole.

## Tool capabilities

`capabilities` is what a tool's implementation can do, sorted, from this closed set. It is
omitted when nothing is found or the implementation is not in the same file.

| Capability | Meaning |
|---|---|
| `env` | reads environment variables (where secrets live) |
| `eval` | evaluates code (`eval`, `exec`, `compile`, `new Function`, `vm`) |
| `exec` | starts processes (`subprocess`, `os.system`, `child_process`, `shell=True`) |
| `fs-read` | reads or lists files |
| `fs-write` | writes, moves or deletes files |
| `network` | opens connections (`requests`, `httpx`, `fetch`, `axios`, sockets) |
| `sql` | runs SQL through a database client |

The code read is, for Python, the decorated or registered `def` (class tools: `_run`, `run`,
`_arun`, `arun`, `execute`, `_execute`); for TypeScript, the `execute`, `func`, `handler` or `run` entry or the function
argument of the tool call, or the function it names, plus the functions and methods of the same
file it calls (`helper(`, `self.helper(`, `this.helper(`), three calls deep. A name defined more
than once is not followed. In a file that imports an HTTP library (`requests`, `httpx`,
`aiohttp`, `urllib3`, `axios`, `node-fetch`, `undici`, `got`), `.post(`, `.put(`, `.patch(`,
`.delete(`, `.request(`, `.stream(` on any object also count as `network`; `.get(` only when its
argument looks like a URL (a literal with `/`, a name ending in `url`, `uri` or `endpoint`) or the
object's name ends in `client`, `session`, `http` or `api`, since `.get(` is mostly a dictionary. Names
imported from the modules listed in `[module_aliases]` (`rules/common.toml`) are read under their
canonical form (`import subprocess as sp; sp.run(`, `from os import system; system(`,
`const { exec: go } = require("node:child_process"); go(`). Detection is static and textual: imports
are never followed to another file, comments and strings are
ignored. So an absent capability is not a proof that the tool lacks it. A capability change also
changes the tool's `sha256`, and `verify` / `diff` print it (`capabilities: + exec`).

## Policy

A `[policy]` table written by hand. `generate` keeps its text and comments (at the top if it
was before the first `[[...]]` section, else at the end) and never adds one by itself;
`generate --init-policy` adds a commented example when there is none. It is not part of the
drift comparison or of `rules`: editing it is not a change for `verify`, nor for `diff`
against the project. Comments anywhere else in the file are lost on `generate`.

**Removing or weakening the policy passes `verify`**, which only sees the committed lock.
`diff BASE_LOCK HEAD_LOCK` catches it: the table added or removed, and each key added, removed
or changed, is a `high` change (section `policy`). For a pull request, for example:

```sh
git show origin/main:ai.lock > /tmp/base.lock
ai-lockfile diff /tmp/base.lock ai.lock
```

`diff` exits with 0 even with changes, so also protect the file with a `CODEOWNERS` entry
(`/ai.lock @your-org/your-reviewers`) and require code owner review on the main branch.

| Key | A violation is |
|---|---|
| `require` | a failed `--require` policy (`pinned-models`, `pinned-mcp`, `resolved-versions`, `guardrails`); merged with the flags |
| `allowed-providers` | a provider not in the list, seen in a model, SDK, endpoint or env name (`unknown` is ignored) |
| `allowed-models` | a model id matching none of the globs; runtime models are `env:NAME` |
| `denied-models` | a model id matching one of the globs |
| `denied-capabilities` | a tool with one of these [capabilities](#tool-capabilities) |
| `allowed-mcp` | an MCP server name matching none of the globs |
| `max-risk` | `verify` only: a change above `low`, `medium` or `high` (see [Risk levels](#risk-levels)) |
| `osv` | `off` (default), `warn` or `fail`: query OSV in `verify` and `audit`; `fail` exits with 2 on a known vulnerability (see [OSV](#osv)) |

All keys are optional; an empty `allowed-*` list allows nothing. `verify` and `audit` check
the rules against the project as scanned now (without a policy, `audit` reads only the lock),
print one `policy failed:` line per violation with `file:line` where known, and exit with 2.
An unknown key or capability, a bad glob, or a policy written other than as a `[policy]` table
is an error (exit 2), and `generate` leaves the file untouched. The same when the lock cannot
be parsed (merge conflict markers) and has something that looks like a policy.

## Risk levels

Every change printed by `verify` and `diff` (also `risk` in JSON) has a level, and the output
starts with a count per level. The level is per item and takes its highest rule. It is
informative: exit codes only depend on it through `max-risk`.

| Level | Change |
|---|---|
| high | guardrail removed (also from one file, or a guardrail library or config) or downgraded (lower number, `DRAFT`, or version gone) |
| high | MCP server that is new, or now runs something else, and is remote, or launched by `npx`, `uvx`, `docker`... without a version or digest |
| high | tool gaining `exec`, `eval` or `fs-write` (new tools included) |
| high | model going from pinned to alias or dynamic |
| high | a provider the lock did not have |
| medium | new or changed model |
| medium | new, removed or changed tool (params, `network`, `sql`, `env`...) |
| medium | new, removed or changed MCP server (version included) |
| medium | prompt, instruction, skill, subagent or command file change |
| medium | other guardrail or guardrail config change |
| low | settings, env names, framework and SDK versions, other file hashes, removed model, added guardrail |

## Reports

`verify` and `diff` take `--format text|json|markdown|sarif` and `-o FILE`; the exit code is the
same for all. Markdown and SARIF files are relative to the working directory.

SARIF 2.1.0, one result per message:

| `ruleId` | Level |
|---|---|
| `ai-lockfile/<section>-<added\|removed\|changed>` | by risk: high `error`, medium `warning`, low `note` |
| `ai-lockfile/tool-capability-<name>` (a tool gains a capability) | by risk |
| `ai-lockfile/policy-<rule>`: `pinned-models`, `pinned-mcp`, `resolved-versions`, `guardrails`, `allowed-provider`, `allowed-model`, `denied-model`, `denied-capability`, `allowed-mcp`, `max-risk` | `error` |
| `ai-lockfile/osv-vulnerability` | `error` |
| `ai-lockfile/rules-changed` | `warning` |

A removed item, `max-risk` and `rules-changed` point at the lockfile. There is one `max-risk`
result, at its `[policy]` line, listing every change above the limit. A gained or denied capability
points at the line where it was detected (in a notebook, at the tool), `pinned-mcp` at the server in
its config file. A line is given when it is known or the item's text is found in its file;
`diff OLD NEW` gives no source lines. Messages do not repeat the location.

Each rule has `name`, `shortDescription`, `fullDescription`, `help` (text and markdown), `helpUri`
and the tags `security`, `ai`, `supply-chain`. `security-severity` follows the highest level among
the rule's results in that run: `8.0` for `error`, `5.0` for `warning`, `2.0` for `note`. The line
where a capability was detected is never written to `ai.lock`.

## OSV

Runs with `--online` or `osv = "warn"|"fail"`, never otherwise (`diff` and `generate` never).
`POST https://api.osv.dev/v1/querybatch` with ecosystem, name and version, then
`GET /v1/vulns/{id}` for each advisory returned. 10 second timeout per request; any error exits
with 2. `verify --online` exits with 2 on any vulnerability, also with `osv = "warn"`;
`audit --online` only reports unless `osv = "fail"`. Which packages are sent: see the README.
An MCP package is held back when its arguments, the file that declares it or the project
configuration may point to another registry.
JSON output gets an `osv` object (`checked`, `vulnerabilities`, `not_checked`).
`AI_LOCKFILE_OSV_URL` replaces the API address and exists for tests only.

## AI config files

Known formats only (no "any YAML with a model key"). Each file is a `[[file]]` with
`kind = "agent-config"` and its sha256, and only the documented keys below are read; every other
key, including every key that looks secret (`api_key`, `apiKey`, tokens, `Authorization` and other
headers, `master_key`, env values), is never read, so no secret value can reach `ai.lock`.
Model ids go through the same rules as code (provider, `pinned`/`alias`); an id the rules do not
know keeps the provider the format states, else `unknown`, with status `alias`. A model value that
is a reference (`os.environ/X`, `${X}`) is `dynamic` with id `env:X`. In every file, each
`os.environ/X` and `${X}` reference in a value under a credential, endpoint or model key (a key
containing `key`, `token`, `secret`, `password`, `url`, `base`, `endpoint` or `model`) becomes an
`[[env]]` entry (name only; a `${X:-default}` default is dropped); references elsewhere (hook
commands, prompts) are ignored. A name no rule ties to a provider gets provider `unknown`.
Endpoints are sanitized like code endpoints, with or without a scheme (`user:pw@host/v1` becomes
`host/v1`).

Never stored: a model id with whitespace or a key-like prefix (`Bearer X`, `sk-...`, `ghp_...`) or a template placeholder (`__X__`, `{{ x }}`, `<x>`, `%(x)s`; a whole-value `$NAME` is recorded as `env:NAME`); an
environment variable name that is not a plain identifier or looks like a key (`sk_...`, a long
mixed-case token), including `bearer_token_env_var`, `env_keys` and `env` names of MCP servers.
Continue `mcpServers` entries with `url` and no `command` are recorded as remote MCP servers
(`type` as transport, url sanitized).

Limits: a YAML config over 256 KB, or nested deeper than 64 levels (brackets, indentation or
`- - -` chains), is skipped with a warning, because the YAML parser is quadratic on deep nesting.
A generic `config.yaml` is only parsed when its text contains `model_list`.

| File | Keys read | Doc |
|---|---|---|
| LiteLLM proxy (`litellm*.yaml`, or any `config.yaml` with a `model_list`) | `model_list[].litellm_params`: `model`, `api_base`, `api_version`, `temperature`, `max_tokens`. `model_name` is the client alias and is not recorded. | docs.litellm.ai/docs/proxy/configs |
| CrewAI `config/agents.yaml` | `llm` per agent. `tasks.yaml` is hashed only (no model or tool keys documented). | docs.crewai.com/en/concepts/llms |
| LangGraph `langgraph.json` | Names of the `env` object. Graphs, dependencies and an `env` file name are covered by the hash. | docs.langchain.com/langsmith/application-structure |
| promptfoo `promptfooconfig.yaml` / `.yml` | `providers` (string ids like `openai:gpt-4o`, or objects with `id` and `config.temperature`). `file://`, `exec:`, `python:`, `golang:`, `http(s):`, `ws(s):`, `webhook:` and `echo` ids are not models. | promptfoo.dev/docs/configuration/guide |
| Continue `.continue/config.yaml` / `config.json` | `models[]`: `provider`, `model`, `apiBase`, `defaultCompletionOptions` / `completionOptions` (`temperature`, `maxTokens`); `mcpServers[]` (`name`, `command`, `args`, `env` names); legacy `experimental.modelContextProtocolServers[].transport`. | docs.continue.dev/reference, docs.continue.dev/reference/json-reference |
| Aider `.aider.conf.yml` | `model`, `weak-model`, `editor-model`, `openai-api-base`, names in `set-env` (`NAME=value`). | aider.chat/docs/config/aider_conf.html |
| AutoGen `OAI_CONFIG_LIST` (also `.json`) | `model`, `api_type` (provider), `base_url`, `api_version`. | microsoft.github.io/autogen/0.2/docs/topics/llm_configuration |
| Claude Code `.claude/settings.json` | `model`, names of `env`. | code.claude.com/docs/en/settings |
| Codex `.codex/config.toml` | `model`, `model_provider` (default `openai`), `model_reasoning_effort`, `model_providers.*` (`base_url`, `env_key` name), `mcp_servers.*` (`command`, `args`, `url`, `env` names, `bearer_token_env_var` name). | developers.openai.com/codex/config-file/config-reference |
| Goose `goose/config.yaml` | `GOOSE_PROVIDER`, `GOOSE_MODEL`, `GOOSE_TEMPERATURE`, `active_provider`, `providers.*.model`, `extensions` of type `stdio` (`cmd`, `args`, `envs` and `env_keys` names) and `streamable_http` (`uri`) as `[[mcp]]`. | goose-docs.ai/docs/guides/config-files |

Dropped because they could not be verified against an official page: CrewAI `tasks.yaml` keys and
Aider `*-api-base` keys other than `openai-api-base`.

## Determinism

- Every list is sorted and deduplicated; keys are written in a fixed order.
- Paths are relative to the scanned root and `/`-separated on every platform.
- Text is hashed with line endings normalized (`\r\n` to `\n`), so Windows and Unix
  checkouts produce the same lock.
- No timestamps, absolute paths, user names or machine data.
- Line numbers are not recorded: moving code does not change the lock.

## Skill fingerprint

All regular files under the skill directory, recursively, except entries whose name starts
with `.`, `__pycache__` and `node_modules`. Symbolic links are not followed: a link is recorded
as `symlink:<sha256 of its target text>`. Special files (FIFOs, sockets) are an error. Each
file is hashed with normalized line endings; the fingerprint is the SHA-256 of
`<relative path> 0x00 <file hash> 0x0A` for every entry in byte order of the paths.

## What is scanned

The root is walked respecting `.gitignore` and `.ignore`. Git excludes (`.git/info/exclude`)
and global ignore files are ignored on purpose, so the result does not depend on the machine.
Always skipped: `.git`, `node_modules`, `.venv`, `__pycache__`, tool caches, `site-packages`,
`.next`, `.nuxt`, `.turbo`; `venv` only when it contains `pyvenv.cfg`; `target` and `.cache`
only when they contain `CACHEDIR.TAG`. The fingerprint of a skill directory skips hidden
entries (names starting with `.`), `site-packages`, `__pycache__`, `node_modules`, files named
`ai.lock`, and `venv` / `target` with the same markers.

Test code is skipped unless `generate --include-tests` recorded `include-tests = true` in the
lock (`verify` and `diff` follow the lock). The exclusion applies to source code only: AI files
(`file_globs`), MCP configs, package manifests and lockfiles, and env example files are always
read, wherever they are. Test paths are directories named `test`, `tests`, `__tests__`,
`testing`, `fixtures`, `__fixtures__`, `e2e` and `spec`, directories starting with `test-` or
`test_` or ending with `-e2e`, `_e2e` or `-tests`, and files `test_*.py`, `*_test.py`,
`conftest.py`, `*.test.*`, `*.spec.*` and `*.test-d.ts`. The check applies to paths below the
scanned root; the root itself is never skipped. Vendored code is skipped the same way (source
only, AI files and manifests are still read), but always, also with `--include-tests`:
directories named `_vendor`, `vendor`, `vendored`, `third_party` and `third-party`. Source files: `.py`, `.pyi`, `.ipynb` (code
cells), `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.mts`, `.cts` (not `.min.js` or
`.d.ts`), up to 2 MiB each (notebooks up to 32 MiB: only code cells are read). Lockfiles up to 64 MiB.

## Tools, MCP servers and models: how they are read

- Python tool decorators match at any indentation; their arguments are balanced, so nested
  calls and several lines are fine (`@mcp.tool(annotations=ToolAnnotations(title="x"))`).
- Python call-style tools (`StructuredTool.from_function(func=f, name="x")`, `Tool(f, name="x")`,
  `FunctionTool(f)`, `FunctionTool.from_defaults(fn=f)`, `server.tool(...)(f)`): the name is the
  top-level `name=` literal, else the function (`func=`, `fn=` or the first positional
  identifier); params come from that function's `def` in the same file, else none; `sha256` covers
  the call text. A bare `Tool(` counts only when the file imports `Tool` from LangChain, Pydantic AI
  or LlamaIndex. Rule ids ending in `-registration` need the trailing `(fn)`.
- Class tools are recorded only when the class has a literal `name` attribute or defines
  `_run`/`run`/`_arun`, its name does not start with `_` and it has no `ABC` base. With no
  `_run` params, the fields of the pydantic class named by `args_schema` / `input_model`
  (same file) are the params; defaulted or optional fields end in `?`.
- Tools are deduplicated by (file, name): the entry with more params wins, then the first match.
- A model literal that is only a table key (`"gpt-4.1": (0.1, 0.4)`, `("claude-sonnet-4", 200_000)`)
  is not recorded.
- The same model with and without `via` in the same files is one entry (the one with `via`);
  with different files both stay.
- An MCP server named like a variable (`transport`, `server`, `server_params`, `params`,
  `client`, `session`) is named after its URL (`host/last-segment`), else its launched package,
  else the rule id.
