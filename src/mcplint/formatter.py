"""Human-readable and JSON formatters for mcplint results."""

from __future__ import annotations

import json
import os
import sys

from mcplint.models import BudgetReport, CheckResult, Finding, Severity


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _paint(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


def _format_finding(finding: Finding, color: bool) -> list[str]:
    sev_label = finding.severity.value.upper()
    if finding.severity == Severity.ERROR:
        sev_styled = _paint(f"{sev_label:<7}", "31;1", color)
    else:
        sev_styled = _paint(f"{sev_label:<7}", "33;1", color)

    loc_parts = [finding.file]
    if finding.server:
        loc_parts.append(finding.server)
    if finding.field:
        loc_parts.append(finding.field)
    location = " > ".join(loc_parts)

    code_styled = _paint(finding.code, "1", color)
    lines = [f"  {sev_styled} {code_styled}  {location}", f"          {finding.message}"]
    if finding.hint:
        lines.append(f"          {_paint('hint:', '2', color)} {finding.hint}")
    return lines


def format_check_result(result: CheckResult, *, fmt: str = "text", color: bool | None = None) -> str:
    if fmt == "json":
        return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)

    use_color = _supports_color() if color is None else color
    lines: list[str] = []

    if result.findings:
        for finding in result.findings:
            lines.extend(_format_finding(finding, use_color))
        lines.append("")

    status = "FAIL" if result.error_count else ("WARN" if result.warning_count else "PASS")
    status_color = "31;1" if status == "FAIL" else ("33;1" if status == "WARN" else "32;1")
    summary = (
        f"{_paint(status, status_color, use_color)}  "
        f"Checked {len(result.files_checked)} file(s), {result.servers_checked} server(s) — "
        f"{result.error_count} error(s), {result.warning_count} warning(s)."
    )
    lines.append(summary)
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
        for tool in sorted_tools:
            lines.append(
                f"  {tool.name:<{name_w}}  {tool.server:<{srv_w}}  "
                f"{tool.description_tokens:>6}  {tool.schema_tokens:>6}  {tool.total_tokens:>6}"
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

    budget_part = (
        f"{report.total_tokens} / {report.max_tokens} tokens"
        if report.max_tokens is not None
        else f"{report.total_tokens} tokens"
    )
    status = "FAIL" if report.error_count else ("WARN" if report.warning_count else "PASS")
    status_color = "31;1" if status == "FAIL" else ("33;1" if status == "WARN" else "32;1")
    lines.append(
        f"{_paint(status, status_color, use_color)}  "
        f"{len(report.tools)} tool(s), {budget_part} — "
        f"{report.error_count} error(s), {report.warning_count} warning(s)."
    )
    return "\n".join(lines)
