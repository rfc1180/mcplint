"""Command-line interface and output formatters for mcplint."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from mcplint import __version__
from mcplint.core import (
    BudgetReport,
    CheckResult,
    Finding,
    Severity,
    analyze_budget_data,
    analyze_budget_file,
    run_check,
)
from mcplint.server import serve_stdio

_SUBCOMMANDS = frozenset({"check", "budget", "serve"})
_TOP_FLAGS = frozenset({"-h", "--help", "--version"})


# ---------------------------------------------------------------------------
# Terminal & JSON formatting
# ---------------------------------------------------------------------------


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if enabled else text


def _status_badge(errors: int, warnings: int, color: bool) -> str:
    if errors:
        return _paint("FAIL", "31;1", color)
    if warnings:
        return _paint("WARN", "33;1", color)
    return _paint("PASS", "32;1", color)


def _format_finding(finding: Finding, color: bool) -> list[str]:
    sev = _paint(f"{finding.severity.value.upper():<7}", "31;1" if finding.severity == Severity.ERROR else "33;1", color)
    location = " > ".join(p for p in (finding.file, finding.server, finding.field) if p)
    lines = [f"  {sev} {_paint(finding.code, '1', color)}  {location}", f"          {finding.message}"]
    if finding.hint:
        lines.append(f"          {_paint('hint:', '2', color)} {finding.hint}")
    return lines


def format_check_result(result: CheckResult, *, fmt: str = "text", color: bool | None = None) -> str:
    if fmt == "json":
        return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
    if fmt == "sarif":
        return json.dumps(result.to_sarif(tool_version=__version__), indent=2, ensure_ascii=False)

    use_color = _supports_color() if color is None else color
    lines: list[str] = []
    if result.findings:
        for finding in result.findings:
            lines.extend(_format_finding(finding, use_color))
        lines.append("")

    badge = _status_badge(result.error_count, result.warning_count, use_color)
    lines.append(
        f"{badge}  Checked {len(result.files_checked)} file(s), {result.servers_checked} server(s) — "
        f"{result.error_count} error(s), {result.warning_count} warning(s)."
    )
    return "\n".join(lines)


def format_budget_report(report: BudgetReport, *, fmt: str = "text", color: bool | None = None) -> str:
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)

    use_color = _supports_color() if color is None else color
    lines: list[str] = []

    if report.tools:
        lines.append(_paint("Token Budget Breakdown (estimated)", "1", use_color))
        sorted_tools = sorted(report.tools, key=lambda t: t.total_tokens, reverse=True)
        name_w = max(len("TOOL"), *(len(t.name) for t in sorted_tools))
        srv_w = max(len("SERVER"), *(len(t.server) for t in sorted_tools))
        header = f"  {'TOOL':<{name_w}}  {'SERVER':<{srv_w}}  {'DESC':>6}  {'SCHEMA':>6}  {'TOTAL':>6}"
        lines.append(_paint(header, "2", use_color))
        lines.append("  " + "-" * (len(header) - 2))
        for t in sorted_tools:
            lines.append(
                f"  {t.name:<{name_w}}  {t.server:<{srv_w}}  "
                f"{t.description_tokens:>6}  {t.schema_tokens:>6}  {t.total_tokens:>6}"
            )
        lines.append("")

        if len(report.server_totals) > 1:
            lines.append(_paint("Per-Server Totals", "1", use_color))
            for srv, tok in sorted(report.server_totals.items(), key=lambda kv: kv[1], reverse=True):
                lines.append(f"  {srv:<{srv_w}}  {tok:>6} tokens")
            lines.append("")

    if report.findings:
        for finding in report.findings:
            lines.extend(_format_finding(finding, use_color))
        lines.append("")

    budget = f"{report.total_tokens} / {report.max_tokens} tokens" if report.max_tokens is not None else f"{report.total_tokens} tokens"
    badge = _status_badge(report.error_count, report.warning_count, use_color)
    lines.append(
        f"{badge}  {len(report.tools)} tool(s), {budget} — "
        f"{report.error_count} error(s), {report.warning_count} warning(s)."
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI argument parsing & dispatch
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcplint",
        description="Zero-dependency CLI linter & token-budget auditor for MCP server configs.",
        epilog=(
            "examples:\n"
            "  mcplint                                     auto-discover and lint local configs\n"
            "  mcplint .mcp.json --strict                  lint a config in strict CI mode\n"
            "  mcplint budget tools.json --max-tokens 4000 audit tools/list token footprint\n"
            "  mcplint serve                               run as an MCP stdio server"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"mcplint {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Validate MCP config files (default command).")
    p_check.add_argument("paths", nargs="*", help="Config file paths (auto-discovers local configs if omitted).")
    p_check.add_argument("--format", choices=("text", "json", "sarif"), default="text", help="Output format (default: text).")
    p_check.add_argument("--strict", action="store_true", help="Fail with exit code 2 when warnings are present.")
    p_check.add_argument("--no-path-check", action="store_true", help="Skip PATH lookup for bare stdio commands.")

    p_budget = sub.add_parser("budget", help="Audit token cost and naming hygiene of an MCP tools/list dump.")
    p_budget.add_argument("tools_file", help="Path to tools/list JSON file, or '-' for stdin.")
    p_budget.add_argument("--max-tokens", type=int, default=None, help="Fail (exit 1) if total tokens exceed N.")
    p_budget.add_argument("--max-desc-tokens", type=int, default=300, help="Warn if a tool description exceeds N tokens (default: 300).")
    p_budget.add_argument("--format", choices=("text", "json"), default="text", help="Output format (default: text).")
    p_budget.add_argument("--strict", action="store_true", help="Fail with exit code 2 when warnings are present.")

    sub.add_parser("serve", help="Run mcplint as a zero-dependency MCP stdio server.")
    return parser


def _run_budget_cli(args: argparse.Namespace) -> int:
    if args.tools_file == "-":
        try:
            data = json.loads(sys.stdin.read())
        except json.JSONDecodeError as exc:
            report = BudgetReport(source="<stdin>", max_tokens=args.max_tokens, max_desc_tokens=args.max_desc_tokens)
            report.add("B000", Severity.ERROR, f"Invalid JSON on stdin at line {exc.lineno}, column {exc.colno}: {exc.msg}.", "<stdin>")
        else:
            report = analyze_budget_data(data, source="<stdin>", max_tokens=args.max_tokens, max_desc_tokens=args.max_desc_tokens)
    else:
        report = analyze_budget_file(Path(args.tools_file), max_tokens=args.max_tokens, max_desc_tokens=args.max_desc_tokens)

    print(format_budget_report(report, fmt=args.format))
    return report.exit_code(strict=args.strict)


def main(argv: Sequence[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw:
        raw = ["check"]
    elif raw[0] not in _SUBCOMMANDS and raw[0] not in _TOP_FLAGS:
        raw = ["check", *raw]

    args = _build_parser().parse_args(raw)
    if args.command == "check":
        targets = [Path(p) for p in args.paths] if args.paths else None
        result = run_check(targets, check_path=not args.no_path_check)
        print(format_check_result(result, fmt=args.format))
        return result.exit_code(strict=args.strict)
    if args.command == "budget":
        return _run_budget_cli(args)
    if args.command == "serve":
        return serve_stdio()
    return 2
