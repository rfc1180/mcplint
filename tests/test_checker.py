from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

from mcplint.checker import check_configs
from mcplint.models import Severity


class CheckerTests(unittest.TestCase):
    def _write_json(self, path: Path, payload: object) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_valid_stdio_and_http_config_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "server.py"
            script.write_text("print('ok')\n", encoding="utf-8")
            cfg = self._write_json(
                root / ".mcp.json",
                {
                    "mcpServers": {
                        "local-py": {
                            "command": sys.executable,
                            "args": ["./server.py"],
                            "env": {
                                "OPENAI_API_KEY": "${OPENAI_API_KEY}",
                                "LOG_LEVEL": "info",
                            },
                        },
                        "remote-docs": {
                            "url": "https://mcp.example.com/sse",
                            "headers": {
                                "Authorization": "Bearer ${DOCS_TOKEN}",
                            },
                        },
                    }
                },
            )
            res = check_configs([cfg])
            self.assertEqual(res.servers_checked, 2)
            self.assertEqual(res.error_count, 0)
            self.assertEqual(res.warning_count, 0)
            self.assertEqual(res.exit_code(strict=True), 0)

    def test_invalid_json_and_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            broken = root / "broken.json"
            broken.write_text("{not valid json", encoding="utf-8")
            missing = root / "does_not_exist.json"

            res = check_configs([broken, missing])
            codes = [f.code for f in res.findings]
            self.assertEqual(codes, ["E001", "E001"])
            self.assertEqual(res.exit_code(), 1)

    def test_missing_mcp_servers_and_bad_server_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            c1 = self._write_json(root / "a.json", {"other": {}})
            c2 = self._write_json(root / "b.json", {"mcpServers": {"bad": "not-an-object"}})
            c3 = self._write_json(root / "c.json", ["not", "an", "object"])

            res = check_configs([c1, c2, c3])
            codes = [f.code for f in res.findings]
            self.assertIn("E003", codes)
            self.assertIn("E004", codes)
            self.assertIn("E002", codes)

    def test_missing_transport_and_ambiguous_transport(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = self._write_json(
                root / "mcp.json",
                {
                    "mcpServers": {
                        "empty": {},
                        "both": {
                            "command": sys.executable,
                            "url": "https://mcp.example.com/sse",
                        },
                        "mismatch": {
                            "type": "stdio",
                            "url": "https://mcp.example.com/sse",
                        },
                    }
                },
            )
            res = check_configs([cfg])
            codes = {(f.server, f.code) for f in res.findings}
            self.assertIn(("empty", "E005"), codes)
            self.assertIn(("both", "W001"), codes)
            self.assertIn(("mismatch", "W010"), codes)

    def test_nonexistent_command_and_broken_script_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            non_exec = root / "non_exec.sh"
            non_exec.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
            if os.name != "nt":
                non_exec.chmod(stat.S_IRUSR | stat.S_IWUSR)

            cfg = self._write_json(
                root / "mcp.json",
                {
                    "mcpServers": {
                        "missing-bin": {"command": "./no_such_binary"},
                        "missing-on-path": {"command": "definitely_not_a_real_binary_xyz_123"},
                        "broken-arg": {
                            "command": sys.executable,
                            "args": ["./missing_server.py"],
                        },
                        "not-exec": {"command": "./non_exec.sh"},
                    }
                },
            )
            res = check_configs([cfg])
            codes = {(f.server, f.code) for f in res.findings}
            self.assertIn(("missing-bin", "E008"), codes)
            self.assertIn(("missing-on-path", "W003"), codes)
            self.assertIn(("broken-arg", "E009"), codes)
            if os.name != "nt":
                self.assertIn(("not-exec", "W002"), codes)

            res_no_path = check_configs([cfg], check_path=False)
            codes_no_path = {(f.server, f.code) for f in res_no_path.findings}
            self.assertNotIn(("missing-on-path", "W003"), codes_no_path)

    def test_hardcoded_secrets_vs_env_references(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = self._write_json(
                root / "mcp.json",
                {
                    "mcpServers": {
                        "leaky": {
                            "command": sys.executable,
                            "args": ["--token", "xoxb-1234567890-abcdefghijkl"],
                            "env": {
                                "OPENAI_API_KEY": "sk-proj-1234567890abcdefghijklmnop",
                                "GITHUB_TOKEN": "ghp_1234567890abcdefghijklmnopqrst",
                                "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
                                "CUSTOM_API_KEY": "supersecretplaintextvalue999",
                                "GOOD_KEY": "${GOOD_KEY}",
                                "UNBRACED_KEY": "$UNBRACED_KEY",
                                "EMPTY_TOKEN": "",
                                "PLACEHOLDER_SECRET": "your-api-key",
                            },
                        },
                        "http-leaky": {
                            "url": "http://api.example.com/mcp",
                            "headers": {
                                "Authorization": "Bearer sk-1234567890abcdefghijklmnop",
                            },
                        },
                    }
                },
            )
            res = check_configs([cfg])
            by_field = {(f.server, f.field, f.code) for f in res.findings}
            self.assertIn(("leaky", "args[1]", "E012"), by_field)
            self.assertIn(("leaky", "env.OPENAI_API_KEY", "E012"), by_field)
            self.assertIn(("leaky", "env.GITHUB_TOKEN", "E012"), by_field)
            self.assertIn(("leaky", "env.AWS_ACCESS_KEY_ID", "E012"), by_field)
            self.assertIn(("leaky", "env.CUSTOM_API_KEY", "E012"), by_field)
            self.assertIn(("leaky", "env.UNBRACED_KEY", "W008"), by_field)
            self.assertIn(("leaky", "env.EMPTY_TOKEN", "W008"), by_field)
            self.assertIn(("http-leaky", "url", "W007"), by_field)
            self.assertIn(("http-leaky", "headers.Authorization", "E012"), by_field)

            # GOOD_KEY and PLACEHOLDER_SECRET must not trigger E012
            flagged_fields = {f.field for f in res.findings if f.code == "E012"}
            self.assertNotIn("env.GOOD_KEY", flagged_fields)
            self.assertNotIn("env.PLACEHOLDER_SECRET", flagged_fields)

    def test_overly_broad_args_risky_flags_and_unpinned_npx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = self._write_json(
                root / "mcp.json",
                {
                    "mcpServers": {
                        "fs": {
                            "command": "npx",
                            "args": ["-y", "@modelcontextprotocol/server-filesystem", "/", "--no-sandbox"],
                        },
                        "fs-pinned": {
                            "command": "npx",
                            "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "./workspace"],
                        },
                    }
                },
            )
            (root / "workspace").mkdir()
            res = check_configs([cfg], check_path=False)
            codes = {(f.server, f.code) for f in res.findings}
            self.assertIn(("fs", "W004"), codes)
            self.assertIn(("fs", "W005"), codes)
            self.assertIn(("fs", "W006"), codes)
            self.assertNotIn(("fs-pinned", "W006"), codes)

    def test_duplicate_servers_across_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f1 = self._write_json(
                root / ".mcp.json",
                {"mcpServers": {"github": {"url": "https://mcp.example.com/gh"}}},
            )
            f2 = self._write_json(
                root / ".cursor" / "mcp.json",
                {"mcpServers": {"github": {"url": "https://mcp.example.com/gh2"}}},
            )
            res = check_configs([f1, f2])
            self.assertEqual(res.error_count, 0)
            self.assertEqual(res.warning_count, 1)
            self.assertEqual(res.findings[0].code, "W009")
            self.assertEqual(res.findings[0].severity, Severity.WARNING)
            self.assertEqual(res.exit_code(strict=False), 0)
            self.assertEqual(res.exit_code(strict=True), 2)

    def test_invalid_url_and_bad_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = self._write_json(
                root / "mcp.json",
                {
                    "mcpServers": {
                        "bad-http": {
                            "url": "ftp://example.com/mcp",
                            "headers": ["not-a-dict"],
                            "env": "not-a-dict",
                        },
                        "bad-stdio": {
                            "command": "",
                            "args": "not-a-list",
                        },
                        "bad-args": {
                            "command": sys.executable,
                            "args": [123],
                        },
                    }
                },
            )
            res = check_configs([cfg])
            codes = {(f.server, f.code) for f in res.findings}
            self.assertIn(("bad-http", "E010"), codes)
            self.assertIn(("bad-http", "E011"), codes)
            self.assertIn(("bad-http", "E013"), codes)
            self.assertIn(("bad-stdio", "E006"), codes)
            self.assertIn(("bad-args", "E007"), codes)


if __name__ == "__main__":
    unittest.main()
