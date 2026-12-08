from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from mcplint.server import handle_request, serve_stdio


class McpServerTests(unittest.TestCase):
    def test_initialize_and_tools_list(self) -> None:
        init_resp = handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}
        )
        self.assertIsNotNone(init_resp)
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "mcplint")

        list_resp = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertEqual(names, {"mcplint_check", "mcplint_budget"})

    def test_call_mcplint_budget_inline(self) -> None:
        resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "mcplint_budget",
                    "arguments": {
                        "tools_json": {
                            "tools": [
                                {
                                    "name": "list_items",
                                    "description": "List items in a workspace.",
                                    "inputSchema": {"type": "object", "properties": {}},
                                }
                            ]
                        },
                        "max_tokens": 500,
                    },
                },
            }
        )
        self.assertFalse(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(payload["tool_count"], 1)

    def test_serve_stdio_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / ".mcp.json"
            cfg.write_text(
                json.dumps({"mcpServers": {"demo": {"url": "https://example.com/mcp"}}}),
                encoding="utf-8",
            )
            lines = [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "mcplint_check", "arguments": {"paths": [str(cfg)]}},
                    }
                ),
            ]
            out = io.StringIO()
            self.assertEqual(serve_stdio(io.StringIO("\n".join(lines) + "\n"), out), 0)
            responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
            self.assertEqual([r["id"] for r in responses], [1, 2])
            self.assertFalse(responses[1]["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
