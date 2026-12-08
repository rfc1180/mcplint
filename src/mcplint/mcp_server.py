"""Zero-dependency Model Context Protocol (MCP) stdio server for mcplint."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from mcplint import __version__
from mcplint.budget import analyze_budget_data, analyze_budget_file
from mcplint.checker import check_configs
from mcplint.discovery import discover_configs
from mcplint.formatter import format_budget_report, format_check_result
from mcplint.models import CheckResult, Finding, Severity

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "mcplint_check",
        "description": (
            "Lint MCP server configuration files (.mcp.json, .cursor/mcp.json, "
            "claude_desktop_config.json) for schema errors, hardcoded secrets, "
            "unpinned npx packages, and broken paths."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Config file paths to lint. If omitted, auto-discovers configs in cwd.",
                },
                "no_path_check": {
                    "type": "boolean",
                    "default": False,
                    "description": "Skip checking whether bare stdio commands exist on PATH.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "mcplint_budget",
        "description": (
            "Audit estimated LLM token cost and naming hygiene of an MCP tools/list "
            "JSON file or inline JSON payload."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tools_file": {
                    "type": "string",
                    "description": "Path to a tools/list JSON dump file.",
                },
                "tools_json": {
                    "description": "Inline JSON object or array representing an MCP tools/list payload.",
                },
                "max_tokens": {
                    "type": "integer",
                    "description": "Optional token budget cap; flags an error if exceeded.",
                },
                "max_desc_tokens": {
                    "type": "integer",
                    "default": 300,
                    "description": "Warn when a single tool description exceeds this token count.",
                },
            },
            "additionalProperties": False,
        },
    },
]


def _tool_check(arguments: dict[str, Any]) -> tuple[str, bool]:
    raw_paths = arguments.get("paths") or []
    no_path_check = bool(arguments.get("no_path_check", False))

    if raw_paths:
        target_paths = [Path(str(p)) for p in raw_paths]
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
            return format_check_result(result, fmt="json"), False

    result = check_configs(target_paths, check_path=not no_path_check)
    return format_check_result(result, fmt="json"), False


def _tool_budget(arguments: dict[str, Any]) -> tuple[str, bool]:
    tools_file = arguments.get("tools_file")
    tools_json = arguments.get("tools_json")
    max_tokens = arguments.get("max_tokens")
    max_desc_tokens = int(arguments.get("max_desc_tokens", 300))

    if tools_file:
        report = analyze_budget_file(
            Path(str(tools_file)),
            max_tokens=max_tokens,
            max_desc_tokens=max_desc_tokens,
        )
    elif tools_json is not None:
        data = json.loads(tools_json) if isinstance(tools_json, str) else tools_json
        report = analyze_budget_data(
            data,
            source="<inline>",
            max_tokens=max_tokens,
            max_desc_tokens=max_desc_tokens,
        )
    else:
        return json.dumps({"error": "Provide either 'tools_file' or 'tools_json'."}), True

    return format_budget_report(report, fmt="json"), False


def handle_request(request: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP request and return a response dict (or None for notifications)."""
    req_id = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}

    if not isinstance(method, str):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: missing method"},
        }

    # Notifications (no id) do not receive a response
    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        client_version = params.get("protocolVersion") or PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": client_version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mcplint", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: arguments must be an object"},
            }
        try:
            if name == "mcplint_check":
                text, is_error = _tool_check(arguments)
            elif name == "mcplint_budget":
                text, is_error = _tool_budget(arguments)
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Unknown tool: {name}"},
                }
        except Exception as exc:
            text, is_error = json.dumps({"error": str(exc)}), True

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": text}],
                "isError": is_error,
            },
        }

    if req_id is None:
        return None

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(in_stream: TextIO | None = None, out_stream: TextIO | None = None) -> int:
    """Run newline-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    inp = in_stream or sys.stdin
    out = out_stream or sys.stdout

    for raw_line in inp:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc.msg}"},
            }
        else:
            if not isinstance(req, dict):
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request"},
                }
            else:
                resp = handle_request(req)

        if resp is not None:
            out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()

    return 0
