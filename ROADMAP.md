# Roadmap

Where `ai-lockfile` is going. Items are removed from here when they ship.

## Next

- **Enforce the lock at runtime.** Today `ai.lock` is checked in the build; nothing reads it
  while the application runs. A small runtime library for Python and TypeScript would let the
  application check, when it starts or before a model call, that the model, guardrail or MCP
  server it is about to use is the one recorded in `ai.lock`, and fail or warn otherwise. This
  moves the project from detecting a change to guaranteeing it, the way a package installer
  only installs what the lockfile says.
- **Accept one change at a time.** `generate --only model` (or a section or item) to update
  part of the lock, like `uv lock --upgrade-package`.

## Known limitations to remove

Found while testing on 117 real agent projects and in code reviews.

Detection:
- **Names known only at runtime.** Tools registered with a computed name
  (`StructuredTool.from_function(name=alias)`, `server.tool(...)(fn)` with `fn.__name__` set at
  runtime) and project-specific tool decorators (for example `@tool_parameters(...)`) are not
  recorded.
- **Project base classes.** Subclasses of a project's own tool base class
  (`class RagTool(GlobalBaseTool)`) are missed; only `BaseTool`/`StructuredTool` subclasses are
  recognised.
- **Values across files.** `FunctionTool(fn)` with `fn` defined in another module gets empty
  params; a schema held in a variable defined elsewhere is not resolved. Detection does not
  follow imports.
- **Model ids that are only string checks.** A model id used in a comparison
  (`if "claude-3-7-sonnet" in name`) or as a prefix test is recorded as if it were used.
- **Newer OpenAI ids.** From `gpt-5` on, any suffix is accepted, so a few non-model strings with
  that prefix can be recorded.
- **Generic MCP names.** Some MCP servers declared in code still get a generic name (`server`)
  when there is no literal name, URL or package to use.

Tool capabilities:
- **Only the same file.** Capabilities are found in the tool body and in functions defined in
  the same file. A tool that runs code through a helper imported from another module (for
  example `ResourceLimiter.execute` from `.security`) gets no `exec`, so `denied-capabilities`
  does not catch it. Indirections such as `promisify(exec)` or `getattr(os, "system")` are not
  followed either.

Config files:
- **Global settings of LiteLLM.** `litellm_settings` and `router_settings` (`drop_params`,
  `request_timeout`, retries) are not recorded.
- **Formats without real samples.** Continue, Aider, AutoGen `OAI_CONFIG_LIST`, Goose and CrewAI
  `agents.yaml` are covered by tests built from their official docs, but no project in the test
  corpus uses them yet.
- **Nested depth check.** The YAML depth prescan also counts brackets inside quoted strings; a
  value with many `[` can make a valid file be skipped with a warning.

Quality and platforms:
- **Measured precision and recall.** Quality has been judged by sampling. A labelled corpus with
  the expected models, tools and MCP servers per project would give real numbers, the way the
  canarylint evaluation does.
- **Windows and Intel macOS.** The Windows executable, wheel and npm package, and the
  macOS x86_64 builds, are built but have not been run on those systems.
- **Minimum Rust version.** Rust 1.88 is declared but not tested in a build.
- **Unsigned macOS binaries.** The binaries in the packages are not signed or notarized.

## Later

- **Monorepos.** One view of several `ai.lock` files in a workspace.
- **More languages.** Go and Java agent frameworks and SDKs.
