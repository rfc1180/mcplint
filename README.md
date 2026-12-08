# mcplint

[![CI](https://github.com/rfc1180/mcplint/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/mcplint/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency Python CLI linter and token-budget auditor for [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server configurations and `tools/list` schemas.

```text
$ mcplint .mcp.json .cursor/mcp.json
  ERROR   E012  .mcp.json > github > env.GITHUB_TOKEN
          Hardcoded GitHub personal access token in env.GITHUB_TOKEN.
          hint: Replace with '${GITHUB_TOKEN}' and inject via your shell or secret manager.
  WARNING W004  .mcp.json > filesystem > args[2]
          Overly broad filesystem path '/' passed in args[2].
          hint: Restrict the server to a specific project directory.
  WARNING W006  .mcp.json > filesystem > args
          Unpinned npx package '@modelcontextprotocol/server-filesystem' resolves latest on every run.
          hint: Pin an explicit version, e.g. '@modelcontextprotocol/server-filesystem@1.0.0'.
  WARNING W009  .cursor/mcp.json > github
          Duplicate server name 'github' (previously defined in '.mcp.json').
          hint: Rename one of the servers to avoid host override ambiguity.

FAIL  Checked 2 file(s), 3 server(s) — 1 error(s), 3 warning(s).
```

```text
$ mcplint budget tools.json --max-tokens 2000
Token Budget Breakdown (estimated)
  TOOL           SERVER  DESC  SCHEMA  TOTAL
  ------------------------------------------
  search_code    github   342     118    463
  create_issue   github    28      64     95
  list_repos     github    19      41     63

  WARNING B001  tools.json > github > search_code
          Tool 'search_code' description is bloated (342 tokens > 300 limit).
          hint: Trim verbose examples or move reference docs out of the tool schema.

WARN  3 tool(s), 621 / 2000 tokens — 0 error(s), 1 warning(s).
```

## Install & Quick Start

Requires Python 3.10+ (standard library only, zero runtime dependencies):

```bash
# Try instantly without installing (requires uv)
uvx --from git+https://github.com/rfc1180/mcplint.git mcplint --help

# Or install permanently
pip install git+https://github.com/rfc1180/mcplint.git
```

Run against your project (`check` is the default command):

```bash
# Auto-discover .mcp.json / mcp.json / .cursor/mcp.json / .vscode/mcp.json / .windsurf/mcp.json
mcplint

# Try right away with the included sample fixtures
mcplint examples/mcp.json --no-path-check
mcplint budget examples/tools.json --max-tokens 2000

# Lint specific configs in strict CI mode with JSON or SARIF 2.1.0 output
mcplint .mcp.json claude_desktop_config.json --strict --format json
mcplint .mcp.json --format sarif > mcplint.sarif

# Audit token footprint of an MCP tools/list dump (or pipe via stdin)
mcplint budget tools.json --max-tokens 4000
cat tools.json | mcplint budget - --max-tokens 4000 --strict
```

Or run as a module without installing a console script: `python -m mcplint`.

## CLI Reference

### `mcplint [check] [paths...]`

Validates MCP config files (`mcpServers` or VS Code `servers`). When `paths` are omitted, auto-discovers `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.windsurf/mcp.json`, `.codeium/windsurf/mcp_config.json`, and `claude_desktop_config.json` in the current directory. Respects the standard `NO_COLOR` environment variable for plain text output.

| Flag | Description |
| --- | --- |
| `--format {text,json,sarif}` | Output format: human-readable `text`, `json`, or SARIF 2.1.0 (`sarif`) for GitHub Code Scanning (default: `text`). |
| `--strict` | Fail with exit code `2` when warnings are present. |
| `--no-path-check` | Skip checking whether bare stdio commands exist on `PATH`. |

- **Structure (`E001`–`E007`, `E010`–`E011`, `E013`)**: valid JSON, `mcpServers`/`servers` object, `command` vs `url`, `args`/`headers`/`env` types, HTTP/HTTPS URL syntax.
- **Executables & paths (`E008`, `E009`, `W002`, `W003`)**: missing executable paths, non-executable binaries, missing commands on `PATH`, broken local script paths in `args`.
- **Secrets & env (`E012`, `W008`)**: detects hardcoded credentials (`sk-...`, `ghp_...`, `github_pat_...`, `xoxb-...`, `AKIA...`, `AIza...`, `glpat-...`, `npm_...`, `hf_...`, private keys, and plaintext values in sensitive keys) across `env`, `headers`, and `args` while allowing `${VAR}` references; flags unbraced `$VAR` and empty secrets.
- **Security & hygiene (`W001`, `W004`–`W007`, `W009`, `W010`)**: ambiguous `command` + `url`, broad root/home paths (`/` or `~`), permissive flags (`--no-sandbox`, `--allow-all`, etc.), unpinned `npx` packages, plaintext remote `http://` URLs, duplicate server names across files, and mismatched `transport`/`type`.

### `mcplint budget <tools.json | ->`

Audits an MCP `tools/list` JSON dump (raw array, `{"tools": [...]}`, JSON-RPC `{"result": {"tools": [...]}}`, or multi-server mappings) with a deterministic zero-dependency token estimator.

| Flag | Description |
| --- | --- |
| `--max-tokens N` | Fail (`B005`, exit code `1`) if total estimated tokens exceed `N`. |
| `--max-desc-tokens N` | Warn (`B001`) if any single tool description exceeds `N` tokens (default: `300`). |
| `--format {text,json}` | Output format (default: `text`). |
| `--strict` | Fail with exit code `2` when warnings are present. |

- `B000` (error): unreadable file, invalid JSON, or unrecognized tool list format.
- `B001` (warning): bloated tool description exceeding `--max-desc-tokens`.
- `B002` (warning): missing or empty tool description.
- `B003` (error): exact duplicate tool name.
- `B004` (warning): ambiguous tool name collision after normalization (e.g. `get_user` vs `getUser`).
- `B005` (error): total estimated token count exceeds `--max-tokens`.

### `mcplint serve` (MCP Server Mode)

Runs a built-in zero-dependency MCP stdio server exposing `mcplint_check` and `mcplint_budget` directly to AI coding agents (Cursor, Claude, Codex):

```json
{
  "mcpServers": {
    "mcplint": {
      "command": "mcplint",
      "args": ["serve"]
    }
  }
}
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Pass (no errors; warnings allowed unless `--strict` is set) |
| `1` | One or more errors found (or `--max-tokens` budget exceeded) |
| `2` | Warnings found while running with `--strict` |

## Related

- [tokencut](https://github.com/rfc1180/tokencut) — codebase LLM token-weight & context budget profiler
- [patchlens](https://github.com/rfc1180/patchlens) — local & Grok-powered git diff reviewer

## License

MIT — see [LICENSE](LICENSE).
