# Changelog

All notable changes to `mcplint` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- SARIF 2.1.0 output format (`--format sarif`) for GitHub Code Scanning integration.
- Auto-discovery for Windsurf (`.windsurf/mcp.json`, `.codeium/windsurf/mcp_config.json`) alongside `.vscode/mcp.json`, `.cursor/mcp.json`, `.mcp.json`, `mcp.json`, and `claude_desktop_config.json`.
- VS Code `${input:...}` and `${env:...}` placeholder support in config `env` values.
- Realistic sample fixtures in `examples/mcp.json` and `examples/tools.json`.
- GitHub release workflow and instant `uvx` install instructions.

### Changed
- Consolidated internal modules into `core.py`, `cli.py`, and `server.py`, and made `check` the default shorthand command.
- Aligned ANSI color detection with the [NO_COLOR](https://no-color.org/) standard and `TERM=dumb`.

## [0.2.0] - 2026-12-08

### Added
- Built-in zero-dependency MCP stdio server mode (`mcplint serve`) exposing `mcplint_check` and `mcplint_budget` tools.

## [0.1.0] - 2026-12-08

### Added
- Static linter (`mcplint check`) for MCP server configs (`E001`–`E013`, `W001`–`W010`) covering structure, executables, hardcoded secrets, broad paths, permissive flags, unpinned `npx` packages, and duplicate servers.
- Token-budget and naming hygiene auditor (`mcplint budget`) for `tools/list` JSON payloads (`B000`–`B005`).
- Text and JSON output formatters with CI-friendly exit codes (`0`, `1`, `2`).
