from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from mcplint.cli import _supports_color, format_budget_report, format_check_result, main
from mcplint.core import BudgetReport, CheckResult, Severity


class CliTests(unittest.TestCase):
    def test_check_json_output_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / ".mcp.json"
            cfg.write_text(
                json.dumps({"mcpServers": {"local": {"url": "http://remote.example.com/mcp"}}}),
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["check", str(cfg), "--format", "json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["summary"], {"errors": 0, "warnings": 1})

            buf_strict = io.StringIO()
            with redirect_stdout(buf_strict):
                rc_strict = main(["check", str(cfg), "--strict", "--format", "json"])
            self.assertEqual(rc_strict, 2)

    def test_check_auto_discovery_in_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"docs": {"url": "https://mcp.example.com/sse"}}}),
                encoding="utf-8",
            )
            old_cwd = Path.cwd()
            try:
                os.chdir(root)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["check"])
            finally:
                os.chdir(old_cwd)
            self.assertEqual(rc, 0)
            self.assertIn("PASS", buf.getvalue())

    def test_bare_and_path_shorthand_default_to_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / ".mcp.json"
            cfg.write_text(
                json.dumps({"mcpServers": {"docs": {"url": "https://mcp.example.com/sse"}}}),
                encoding="utf-8",
            )

            # Direct path shorthand: `mcplint path/to/mcp.json --format json`
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main([str(cfg), "--format", "json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["servers_checked"], 1)

            # Bare shorthand: `mcplint` (empty argv) auto-discovers in cwd
            old_cwd = Path.cwd()
            try:
                os.chdir(root)
                buf_bare = io.StringIO()
                with redirect_stdout(buf_bare):
                    rc_bare = main([])
            finally:
                os.chdir(old_cwd)
            self.assertEqual(rc_bare, 0)
            self.assertIn("PASS", buf_bare.getvalue())

    def test_budget_stdin_and_max_tokens(self) -> None:
        tools_json = json.dumps(
            {
                "tools": [
                    {
                        "name": "search_docs",
                        "description": "Search API reference documentation.",
                        "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
                    }
                ]
            }
        )
        buf = io.StringIO()
        with patch.object(sys, "stdin", io.StringIO(tools_json)), redirect_stdout(buf):
            rc = main(["budget", "-", "--max-tokens", "5", "--format", "json"])
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["summary"]["errors"], 1)
        self.assertEqual(data["findings"][0]["code"], "B005")

    def test_budget_text_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tools.json"
            p.write_text(
                json.dumps([{"name": "ping", "description": "Health check endpoint.", "inputSchema": {"type": "object"}}]),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["budget", str(p)])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("Token Budget Breakdown", out)
            self.assertIn("ping", out)
            self.assertIn("PASS", out)

    def test_check_sarif_output_and_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / ".mcp.json"
            cfg.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "leaky": {
                                "url": "http://remote.example.com/mcp",
                                "env": {"OPENAI_API_KEY": "sk-proj-1234567890abcdefghijklmnop"},
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["check", str(cfg), "--format", "sarif"])
            self.assertEqual(rc, 1)
            sarif = json.loads(buf.getvalue())
            self.assertEqual(sarif["version"], "2.1.0")
            results = sarif["runs"][0]["results"]
            self.assertEqual({r["ruleId"] for r in results}, {"W007", "E012"})

    def test_no_color_env_disables_ansi_even_on_tty(self) -> None:
        res = CheckResult(files_checked=[".mcp.json"], servers_checked=1)
        res.add("W007", Severity.WARNING, "Plaintext HTTP URL.", ".mcp.json", server="remote", field="url")
        budget = BudgetReport(source="tools.json", total_tokens=10)

        with patch.object(sys.stdout, "isatty", return_value=True):
            with patch.dict(os.environ, {"NO_COLOR": "1", "TERM": "xterm-256color"}, clear=False):
                self.assertFalse(_supports_color())
                self.assertNotIn("\033[", format_check_result(res))
                self.assertNotIn("\033[", format_budget_report(budget))

            with patch.dict(os.environ, {"NO_COLOR": "", "TERM": "xterm-256color"}, clear=False):
                self.assertTrue(_supports_color())
                self.assertIn("\033[", format_check_result(res))

            with patch.dict(os.environ, {"NO_COLOR": "", "TERM": "dumb"}, clear=False):
                self.assertFalse(_supports_color())
                self.assertNotIn("\033[", format_check_result(res))

    def test_auto_discovery_vscode_and_windsurf_via_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".vscode").mkdir()
            (root / ".vscode" / "mcp.json").write_text(
                json.dumps({"servers": {"docs": {"url": "https://mcp.example.com/docs"}}}),
                encoding="utf-8",
            )
            (root / ".windsurf").mkdir()
            (root / ".windsurf" / "mcp.json").write_text(
                json.dumps({"mcpServers": {"search": {"url": "https://mcp.example.com/search"}}}),
                encoding="utf-8",
            )
            old_cwd = Path.cwd()
            try:
                os.chdir(root)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = main(["--format", "json"])
            finally:
                os.chdir(old_cwd)
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["servers_checked"], 2)
            self.assertEqual(len(payload["files_checked"]), 2)


if __name__ == "__main__":
    unittest.main()
