# Detection rules

Rules live in `rules/*.toml`, are embedded in the binary at build time, and every rule
carries examples that `cargo test` checks (`examples` must match, `counter_examples` must
not). `ai-lockfile rules` lists what the current build detects. The SHA-256 of all rule files
is written to `ai.lock` as `rules`.

| File | Contents |
|---|---|
| `python.toml` | Python packages (frameworks, provider SDKs, gateways, guardrail and MCP libraries), tool decorators, MCP servers in code, inline prompts |
| `typescript.toml` | The same for TypeScript and JavaScript |
| `models.toml` | Model id families per provider: which literal is a model id, and whether it is pinned |
| `guardrails.toml` | Guardrail usage in code |
| `common.toml` | Runtime model references, tool capabilities, settings, provider env var names, endpoint hosts, AI file globs |

## Rule types

```toml
[[package]]                    # a framework, SDK or library
id = "pydantic-ai"             # unique, stable: it is written to ai.lock
name = "Pydantic AI"
kind = "framework"             # framework | provider-sdk | gateway | guardrail | mcp
ecosystem = "pypi"             # pypi | npm
provider = "openai"            # optional, for provider SDKs
packages = ["pydantic-ai", "pydantic-ai-slim"]
imports = ['(?m)^\s*(?:from|import)\s+pydantic_ai\b']
usage_required = false         # true: list only when an import pattern matches
examples = ["from pydantic_ai import Agent"]
counter_examples = ["from pydantic import BaseModel"]

[[model]]                      # first matching rule wins; tested on every string literal
provider = "anthropic"
pattern = '^(?:(?P<via>anthropic)[:/])?(?P<id>claude-...)$'   # whole literal
pinned = '-\d{8}$'             # on the id: match = pinned, else alias
pinned_examples = ["claude-3-5-sonnet-20241022"]
alias_examples = ["claude-3-5-sonnet-latest"]
counter_examples = ["claude"]

[[guardrail]]                  # groups `identifier` and `version` are recorded
[[tool]]                       # Python: matches the decorator; TS: ends at the `(` of the call
[[mcp_code]]                   # groups `url`, `command`, `transport`
[[prompt]]                     # ends where the prompt string literal starts
[[dynamic_model]]              # group `source`: variable that chooses the model
[[setting]]                    # group `value`; kind parameter | endpoint | region | api-version | header
[[env]]                        # pattern on the variable name -> provider
[[host]]                       # pattern on an endpoint host -> provider
[[capability]]                 # name (closed set), python and typescript pattern lists; see below
[[file]]                       # globs of AI files; `directory = true` hashes the parent directory
```

Patterns use Rust `regex` syntax (no look-around). Package, tool, guardrail, MCP, prompt and
setting patterns run on the source with comments blanked out and string literals intact.

`[[capability]]` patterns run only inside the body of a tool's function, and a match that
starts inside a string literal is ignored. `name` must be one of `env`, `eval`, `exec`,
`fs-read`, `fs-write`, `network`, `sql`; `examples` and `counter_examples` are checked against
the Python and TypeScript patterns together.

## Adding a rule

1. Add it to the right file with examples and, where a false positive is plausible,
   counter-examples.
2. `cargo test rules` must pass.
3. Check it on a real project: `cargo run -- generate --root <project> -l /tmp/x.lock`.
