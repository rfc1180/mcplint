"""Command-line interface for mcplint."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from mcplint import __version__
from mcplint.budget import analyze_budget_data, analyze_budget_file
from mcplint.checker import check_configs
from mcplint.discovery import discover_configs
from mcplint.formatter import format_budget_report, format_check_result
from mcplint.mcp_server import serve_stdio
from mcplint.models import BudgetReport, CheckResult, Finding, Severity


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcplint",
        description="Zero-dependency CLI linter & token-budget auditor for MCP server configs.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"mcplint {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser(
        "check",
        help="Validate MCP configuration files for schema, path, transport, and secret issues.",
    )
    check_parser.add_argument(
        "paths",
        nargs="*",
        help="Config file paths to lint (auto-discovers local .mcp.json / .cursor/mcp.json if omitted).",
    )
    check_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    check_parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as failures (exit code 2).",
    )
    check_parser.add_argument(
        "--no-path-check",
        action="store_true",
        help="Skip checking whether bare stdio commands exist on PATH.",
    )

    budget_parser = subparsers.add_parser(
        "budget",
        help="Audit estimated token cost and naming hygiene of an MCP tools/list JSON dump.",
    )
    budget_parser.add_argument(
        "tools_file",
        help="Path to tools/list JSON file, or '-' to read from stdin.",
    )
    budget_parser.add_argument(
        "--max-tokens",
        type=int,
        default=None,
        help="Fail with exit code 1 if total estimated tokens exceed this budget.",
    )
    budget_parser.add_argument(
        "--max-desc-tokens",
        type=int,
        default=300,
        help="Warn when a single tool description exceeds this many tokens (default: 300).",
    )
    budget_parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    budget_parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as failures (exit code 2).",
    )

    subparsers.add_parser(
        "serve",
        help="Run mcplint as a zero-dependency MCP stdio server (exposes mcplint_check and mcplint_budget).",
    )

    return parser


def _run_check(args: argparse.Namespace) -> int:
    if args.paths:
        target_paths = [Path(p) for p in args.paths]
    else:
        target_paths = discover_configs()
        if not target_paths:
            result = CheckResult()
            result.findings.append(
                Finding(
                    code="E001",
                    severity=Severity.ERROR,
                    message="No MCP config files found in the current directory.",
                    file=".",
                    hint="Pass explicit config paths or create .mcp.json / .cursor/mcp.json.",
                )
            )
            print(format_check_result(result, fmt=args.format))
            return result.exit_code(strict=args.strict)

    result = check_configs(target_paths, check_path=not args.no_path_check)
    print(format_check_result(result, fmt=args.format))
    return result.exit_code(strict=args.strict)


def _run_budget(args: argparse.Namespace) -> int:
    if args.tools_file == "-":
        raw = sys.stdin.read()
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            report = BudgetReport(
                source="<stdin>",
                max_tokens=args.max_tokens,
                max_desc_tokens=args.max_desc_tokens,
            )
            report.findings.append(
                Finding(
                    code="B000",
                    severity=Severity.ERROR,
                    message=f"Invalid JSON on stdin at line {exc.lineno}, column {exc.colno}: {exc.msg}.",
                    file="<stdin>",
                )
            )
            print(format_budget_report(report, fmt=args.format))
            return report.exit_code(strict=args.strict)
        report = analyze_budget_data(
            data,
            source="<stdin>",
            max_tokens=args.max_tokens,
            max_desc_tokens=args.max_desc_tokens,
        )
    else:
        report = analyze_budget_file(
            Path(args.tools_file),
            max_tokens=args.max_tokens,
            max_desc_tokens=args.max_desc_tokens,
        )

    print(format_budget_report(report, fmt=args.format))
    return report.exit_code(strict=args.strict)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        return _run_check(args)
    if args.command == "budget":
        return _run_budget(args)
    if args.command == "serve":
        return serve_stdio()
    parser.error(f"Unknown command: {args.command}")
    return 2
