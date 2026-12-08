# Contributing to mcplint

Thanks for your interest in improving `mcplint`!

## Guiding Principles

- **Zero runtime dependencies**: `mcplint` uses the Python 3.10+ standard library only. Do not add third-party packages to `dependencies` in `pyproject.toml`.
- **Deterministic & fast**: Linting and token estimation should run offline in milliseconds with predictable exit codes (`0` pass, `1` error, `2` warning under `--strict`).
- **Clear diagnostics**: Every new rule must have a unique code (`E###`, `W###`, or `B###`), a concise message, and an actionable hint when applicable.

## Local Setup

```bash
git clone https://github.com/rfc1180/mcplint.git
cd mcplint
python3 -m unittest discover -s tests -v
```

You can run the CLI directly from the repository without installing:

```bash
PYTHONPATH=src python3 -m mcplint examples/mcp.json --no-path-check
PYTHONPATH=src python3 -m mcplint budget examples/tools.json --max-tokens 2000
```

## Making Changes

1. Fork the repository and create a focused feature or bugfix branch.
2. Keep changes minimal and cohesive.
3. Add or update unit tests in `tests/` covering both passing and failing cases.
4. Ensure the full `unittest` suite passes on Python 3.10+.
5. Open a pull request describing the motivation, behavior change, and test coverage.

## Reporting Issues

- For bugs, include the `mcplint --version` output, a minimal sanitized config or `tools/list` snippet (never paste real secrets), and the actual vs. expected output.
- For new rules or output formats, describe the real-world MCP failure mode or CI workflow it addresses.
