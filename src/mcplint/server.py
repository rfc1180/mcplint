"""Zero-dependency Model Context Protocol (MCP) stdio server for mcplint."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from mcplint import __version__
from mcplint.core import analyze_budget_data, analyze_budget_file, run_check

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
                "tools_file": {"type": "string", "description": "Path to a tools/list JSON dump file."},
                "tools_json": {"description": "Inline JSON object or array representing an MCP tools/list payload."},
                "max_tokens": {"type": "integer", "description": "Optional token budget cap; flags an error if exceeded."},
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


def _rpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _call_tool(name: Any, args: dict[str, Any]) -> tuple[str, bool]:
    if name == "mcplint_check":
        raw_paths = args.get("paths") or []
        targets = [Path(str(p)) for p in raw_paths] if raw_paths else None
        result = run_check(targets, check_path=not bool(args.get("no_path_check", False)))
        return json.dumps(result.to_dict(), indent=2, ensure_ascii=False), False

    if name == "mcplint_budget":
        tools_file = args.get("tools_file")
        tools_json = args.get("tools_json")
        max_tokens = args.get("max_tokens")
        max_desc = int(args.get("max_desc_tokens", 300))
        if tools_file:
            report = analyze_budget_file(Path(str(tools_file)), max_tokens=max_tokens, max_desc_tokens=max_desc)
        elif tools_json is not None:
            data = json.loads(tools_json) if isinstance(tools_json, str) else tools_json
            report = analyze_budget_data(data, source="<inline>", max_tokens=max_tokens, max_desc_tokens=max_desc)
        else:
            return json.dumps({"error": "Provide either 'tools_file' or 'tools_json'."}), True
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False), False

    raise KeyError(name)


def handle_request(request: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP request and return a response dict (or None for notifications)."""
    req_id = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}

    if not isinstance(method, str):
        return _rpc_error(req_id, -32600, "Invalid Request: missing method")
    if req_id is None and method.startswith("notifications/"):
        return None
    if method == "initialize":
        return _rpc_result(req_id, {
            "protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "mcplint", "version": __version__},
        })
    if method == "ping":
        return _rpc_result(req_id, {})
    if method == "tools/list":
        return _rpc_result(req_id, {"tools": TOOLS})
    if method == "tools/call":
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _rpc_error(req_id, -32602, "Invalid params: arguments must be an object")
        try:
            text, is_error = _call_tool(params.get("name"), arguments)
        except KeyError:
            return _rpc_error(req_id, -32602, f"Unknown tool: {params.get('name')}")
        except Exception as exc:
            text, is_error = json.dumps({"error": str(exc)}), True
        return _rpc_result(req_id, {"content": [{"type": "text", "text": text}], "isError": is_error})

    return None if req_id is None else _rpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(in_stream: TextIO | None = None, out_stream: TextIO | None = None) -> int:
    """Run newline-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    inp, out = in_stream or sys.stdin, out_stream or sys.stdout
    for raw_line in inp:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = _rpc_error(None, -32700, f"Parse error: {exc.msg}")
        else:
            resp = handle_request(req) if isinstance(req, dict) else _rpc_error(None, -32600, "Invalid Request")
        if resp is not None:
            out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()
    return 0
