"""Token-budget and schema-quality auditor for MCP tools/list payloads."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

from mcplint.models import BudgetReport, Finding, Severity, ToolCost

_TOKEN_CHUNK_RE = re.compile(r"[A-Za-z0-9]+|[^\sA-Za-z0-9]")
_NORM_NAME_RE = re.compile(r"[^a-z0-9]+")


def estimate_tokens(text: str) -> int:
    """Estimate BPE token count using a deterministic zero-dependency heuristic."""
    if not text:
        return 0
    count = 0
    for chunk in _TOKEN_CHUNK_RE.findall(text):
        if len(chunk) <= 4:
            count += 1
        else:
            count += math.ceil(len(chunk) / 4)
    return count


def _normalize_tool_name(name: str) -> str:
    return _NORM_NAME_RE.sub("", name.lower())


def _extract_tools(data: Any) -> list[tuple[str, dict[str, Any]]] | None:
    """Extract (server_name, tool_dict) pairs from common MCP tools/list shapes."""
    if isinstance(data, list):
        if not all(isinstance(item, dict) for item in data):
            return None
        return [(str(item.get("server") or "default"), item) for item in data]

    if not isinstance(data, dict):
        return None

    # JSON-RPC 2.0 envelope: {"jsonrpc": "2.0", "result": {"tools": [...]}}
    if isinstance(data.get("result"), dict) and isinstance(data["result"].get("tools"), list):
        default_server = str(data.get("server") or "default")
        tools = data["result"]["tools"]
        if not all(isinstance(item, dict) for item in tools):
            return None
        return [(str(item.get("server") or default_server), item) for item in tools]

    # Standard MCP tools/list payload: {"tools": [...]}
    if isinstance(data.get("tools"), list):
        default_server = str(data.get("server") or "default")
        tools = data["tools"]
        if not all(isinstance(item, dict) for item in tools):
            return None
        return [(str(item.get("server") or default_server), item) for item in tools]

    # Multi-server envelope: {"servers": {"github": [...] | {"tools": [...]}}}
    if isinstance(data.get("servers"), dict):
        pairs: list[tuple[str, dict[str, Any]]] = []
        for srv_name, srv_val in data["servers"].items():
            if isinstance(srv_val, list) and all(isinstance(x, dict) for x in srv_val):
                pairs.extend((str(srv_name), x) for x in srv_val)
            elif isinstance(srv_val, dict) and isinstance(srv_val.get("tools"), list):
                if not all(isinstance(x, dict) for x in srv_val["tools"]):
                    return None
                pairs.extend((str(srv_name), x) for x in srv_val["tools"])
            else:
                return None
        return pairs

    # Mapping of server -> {"tools": [...]}
    if data and all(
        isinstance(v, dict) and isinstance(v.get("tools"), list) for v in data.values()
    ):
        pairs = []
        for srv_name, srv_val in data.items():
            tools = srv_val["tools"]
            if not all(isinstance(x, dict) for x in tools):
                return None
            pairs.extend((str(srv_name), x) for x in tools)
        return pairs

    return None


def analyze_budget_data(
    data: Any,
    *,
    source: str,
    max_tokens: int | None = None,
    max_desc_tokens: int = 300,
) -> BudgetReport:
    """Analyze parsed MCP tool definitions and return a BudgetReport."""
    report = BudgetReport(
        source=source,
        max_tokens=max_tokens,
        max_desc_tokens=max_desc_tokens,
    )

    extracted = _extract_tools(data)
    if extracted is None:
        report.findings.append(
            Finding(
                code="B000",
                severity=Severity.ERROR,
                message=(
                    "Unrecognized tool list format. Expected a JSON array of tools, "
                    "{'tools': [...]}, {'result': {'tools': [...]}}, or a server-keyed mapping."
                ),
                file=source,
            )
        )
        return report

    seen_exact: dict[str, str] = {}
    seen_normalized: dict[str, tuple[str, str]] = {}

    for idx, (server_name, tool) in enumerate(extracted):
        raw_name = tool.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            report.findings.append(
                Finding(
                    code="B000",
                    severity=Severity.ERROR,
                    message=f"Tool at index {idx} is missing a valid string 'name'.",
                    file=source,
                    server=server_name,
                )
            )
            continue

        name = raw_name.strip()
        desc = tool.get("description")
        desc_str = desc if isinstance(desc, str) else ""
        if not desc_str.strip():
            report.findings.append(
                Finding(
                    code="B002",
                    severity=Severity.WARNING,
                    message=f"Tool '{name}' has an empty or missing description.",
                    file=source,
                    server=server_name,
                    field=name,
                    hint="Add a concise description so models know when to invoke the tool.",
                )
            )

        schema = tool.get("inputSchema", tool.get("input_schema"))
        schema_json = json.dumps(schema, ensure_ascii=False, separators=(",", ":")) if schema is not None else ""

        name_tokens = estimate_tokens(name)
        desc_tokens = estimate_tokens(desc_str)
        schema_tokens = estimate_tokens(schema_json)
        total_tool_tokens = name_tokens + desc_tokens + schema_tokens

        cost = ToolCost(
            name=name,
            server=server_name,
            description_tokens=desc_tokens,
            schema_tokens=schema_tokens,
            total_tokens=total_tool_tokens,
        )
        report.tools.append(cost)
        report.server_totals[server_name] = report.server_totals.get(server_name, 0) + total_tool_tokens
        report.total_tokens += total_tool_tokens

        if desc_tokens > max_desc_tokens:
            report.findings.append(
                Finding(
                    code="B001",
                    severity=Severity.WARNING,
                    message=(
                        f"Tool '{name}' description is bloated "
                        f"({desc_tokens} tokens > {max_desc_tokens} limit)."
                    ),
                    file=source,
                    server=server_name,
                    field=name,
                    hint="Trim verbose examples or move reference docs out of the tool schema.",
                )
            )

        if name in seen_exact:
            report.findings.append(
                Finding(
                    code="B003",
                    severity=Severity.ERROR,
                    message=(
                        f"Duplicate tool name '{name}' "
                        f"(already registered under server '{seen_exact[name]}')."
                    ),
                    file=source,
                    server=server_name,
                    field=name,
                    hint="Namespace tool names per server to prevent collisions.",
                )
            )
        else:
            seen_exact[name] = server_name
            norm = _normalize_tool_name(name)
            if norm in seen_normalized:
                prev_name, prev_srv = seen_normalized[norm]
                report.findings.append(
                    Finding(
                        code="B004",
                        severity=Severity.WARNING,
                        message=(
                            f"Ambiguous tool name '{name}' collides with '{prev_name}' "
                            f"(server '{prev_srv}') after normalization."
                        ),
                        file=source,
                        server=server_name,
                        field=name,
                        hint="Use distinct, unambiguous names so models do not confuse tools.",
                    )
                )
            else:
                seen_normalized[norm] = (name, server_name)

    if max_tokens is not None and report.total_tokens > max_tokens:
        report.findings.append(
            Finding(
                code="B005",
                severity=Severity.ERROR,
                message=(
                    f"Total estimated token cost ({report.total_tokens}) "
                    f"exceeds --max-tokens budget ({max_tokens})."
                ),
                file=source,
                hint="Disable unused MCP servers or trim bloated tool descriptions/schemas.",
            )
        )

    return report


def analyze_budget_file(
    path: Path,
    *,
    max_tokens: int | None = None,
    max_desc_tokens: int = 300,
) -> BudgetReport:
    """Load a tools JSON file from disk and run budget analysis."""
    source = str(path)
    if not path.exists():
        report = BudgetReport(
            source=source,
            max_tokens=max_tokens,
            max_desc_tokens=max_desc_tokens,
        )
        report.findings.append(
            Finding(
                code="B000",
                severity=Severity.ERROR,
                message=f"Tools file not found: '{source}'.",
                file=source,
            )
        )
        return report

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        report = BudgetReport(source=source, max_tokens=max_tokens, max_desc_tokens=max_desc_tokens)
        report.findings.append(
            Finding(
                code="B000",
                severity=Severity.ERROR,
                message=f"Unable to read file: {exc}.",
                file=source,
            )
        )
        return report
    except json.JSONDecodeError as exc:
        report = BudgetReport(source=source, max_tokens=max_tokens, max_desc_tokens=max_desc_tokens)
        report.findings.append(
            Finding(
                code="B000",
                severity=Severity.ERROR,
                message=f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}.",
                file=source,
            )
        )
        return report

    return analyze_budget_data(
        data,
        source=source,
        max_tokens=max_tokens,
        max_desc_tokens=max_desc_tokens,
    )
