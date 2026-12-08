from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

from mcplint.core import (
    Severity,
    analyze_budget_data,
    analyze_budget_file,
    check_configs,
    discover_configs,
    estimate_tokens,
)


def _write_json(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


class DiscoveryTests(unittest.TestCase):
    def test_discovers_project_configs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_json(root / ".mcp.json", {"mcpServers": {}})
            _write_json(root / ".cursor" / "mcp.json", {"mcpServers": {}})
            found = discover_configs(root)
            names = [p.relative_to(root.resolve()).as_posix() for p in found]
            self.assertEqual(names, [".mcp.json", ".cursor/mcp.json"])

    def test_empty_directory_returns_empty_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(discover_configs(Path(tmp)), [])

    def test_discovers_vscode_and_windsurf_configs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_json(root / ".vscode" / "mcp.json", {"servers": {}})
            _write_json(root / ".windsurf" / "mcp.json", {"mcpServers": {}})
            _write_json(root / ".codeium" / "windsurf" / "mcp_config.json", {"mcpServers": {}})
            found = discover_configs(root)
            names = [p.relative_to(root.resolve()).as_posix() for p in found]
            self.assertEqual(
                names,
                [".vscode/mcp.json", ".windsurf/mcp.json", ".codeium/windsurf/mcp_config.json"],
            )


class CheckerTests(unittest.TestCase):
    def test_valid_stdio_and_http_config_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "server.py").write_text("print('ok')\n", encoding="utf-8")
            cfg = _write_json(
                root / ".mcp.json",
                {
                    "mcpServers": {
                        "local-py": {
                            "command": sys.executable,
                            "args": ["./server.py"],
                            "env": {"OPENAI_API_KEY": "${OPENAI_API_KEY}", "LOG_LEVEL": "info"},
                        },
                        "remote-docs": {
                            "url": "https://mcp.example.com/sse",
                            "headers": {"Authorization": "Bearer ${DOCS_TOKEN}"},
                        },
                    }
                },
            )
            res = check_configs([cfg])
            self.assertEqual((res.servers_checked, res.error_count, res.warning_count), (2, 0, 0))
            self.assertEqual(res.exit_code(strict=True), 0)

    def test_invalid_json_and_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            broken = root / "broken.json"
            broken.write_text("{not valid json", encoding="utf-8")
            res = check_configs([broken, root / "does_not_exist.json"])
            self.assertEqual([f.code for f in res.findings], ["E001", "E001"])
            self.assertEqual(res.exit_code(), 1)

    def test_missing_mcp_servers_and_bad_server_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            c1 = _write_json(root / "a.json", {"other": {}})
            c2 = _write_json(root / "b.json", {"mcpServers": {"bad": "not-an-object"}})
            c3 = _write_json(root / "c.json", ["not", "an", "object"])
            codes = [f.code for f in check_configs([c1, c2, c3]).findings]
            self.assertTrue({"E002", "E003", "E004"} <= set(codes))

    def test_missing_transport_and_ambiguous_transport(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _write_json(
                Path(tmp) / "mcp.json",
                {
                    "mcpServers": {
                        "empty": {},
                        "both": {"command": sys.executable, "url": "https://mcp.example.com/sse"},
                        "mismatch": {"type": "stdio", "url": "https://mcp.example.com/sse"},
                    }
                },
            )
            codes = {(f.server, f.code) for f in check_configs([cfg]).findings}
            self.assertTrue({("empty", "E005"), ("both", "W001"), ("mismatch", "W010")} <= codes)

    def test_nonexistent_command_and_broken_script_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            non_exec = root / "non_exec.sh"
            non_exec.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
            if os.name != "nt":
                non_exec.chmod(stat.S_IRUSR | stat.S_IWUSR)

            cfg = _write_json(
                root / "mcp.json",
                {
                    "mcpServers": {
                        "missing-bin": {"command": "./no_such_binary"},
                        "missing-on-path": {"command": "definitely_not_a_real_binary_xyz_123"},
                        "broken-arg": {"command": sys.executable, "args": ["./missing_server.py"]},
                        "not-exec": {"command": "./non_exec.sh"},
                    }
                },
            )
            codes = {(f.server, f.code) for f in check_configs([cfg]).findings}
            self.assertTrue({("missing-bin", "E008"), ("missing-on-path", "W003"), ("broken-arg", "E009")} <= codes)
            if os.name != "nt":
                self.assertIn(("not-exec", "W002"), codes)

            codes_no_path = {(f.server, f.code) for f in check_configs([cfg], check_path=False).findings}
            self.assertNotIn(("missing-on-path", "W003"), codes_no_path)

    def test_hardcoded_secrets_vs_env_references(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _write_json(
                Path(tmp) / "mcp.json",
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
                            "headers": {"Authorization": "Bearer sk-1234567890abcdefghijklmnop"},
                        },
                    }
                },
            )
            res = check_configs([cfg])
            by_field = {(f.server, f.field, f.code) for f in res.findings}
            expected = {
                ("leaky", "args[1]", "E012"),
                ("leaky", "env.OPENAI_API_KEY", "E012"),
                ("leaky", "env.GITHUB_TOKEN", "E012"),
                ("leaky", "env.AWS_ACCESS_KEY_ID", "E012"),
                ("leaky", "env.CUSTOM_API_KEY", "E012"),
                ("leaky", "env.UNBRACED_KEY", "W008"),
                ("leaky", "env.EMPTY_TOKEN", "W008"),
                ("http-leaky", "url", "W007"),
                ("http-leaky", "headers.Authorization", "E012"),
            }
            self.assertTrue(expected <= by_field)
            flagged = {f.field for f in res.findings if f.code == "E012"}
            self.assertNotIn("env.GOOD_KEY", flagged)
            self.assertNotIn("env.PLACEHOLDER_SECRET", flagged)

    def test_overly_broad_args_risky_flags_and_unpinned_npx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "workspace").mkdir()
            cfg = _write_json(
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
            codes = {(f.server, f.code) for f in check_configs([cfg], check_path=False).findings}
            self.assertTrue({("fs", "W004"), ("fs", "W005"), ("fs", "W006")} <= codes)
            self.assertNotIn(("fs-pinned", "W006"), codes)

    def test_duplicate_servers_across_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f1 = _write_json(root / ".mcp.json", {"mcpServers": {"github": {"url": "https://mcp.example.com/gh"}}})
            f2 = _write_json(root / ".cursor" / "mcp.json", {"mcpServers": {"github": {"url": "https://mcp.example.com/gh2"}}})
            res = check_configs([f1, f2])
            self.assertEqual((res.error_count, res.warning_count), (0, 1))
            self.assertEqual(res.findings[0].code, "W009")
            self.assertEqual(res.findings[0].severity, Severity.WARNING)
            self.assertEqual(res.exit_code(strict=False), 0)
            self.assertEqual(res.exit_code(strict=True), 2)

    def test_invalid_url_and_bad_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _write_json(
                Path(tmp) / "mcp.json",
                {
                    "mcpServers": {
                        "bad-http": {"url": "ftp://example.com/mcp", "headers": ["not-a-dict"], "env": "not-a-dict"},
                        "bad-stdio": {"command": "", "args": "not-a-list"},
                        "bad-args": {"command": sys.executable, "args": [123]},
                    }
                },
            )
            codes = {(f.server, f.code) for f in check_configs([cfg]).findings}
            expected = {
                ("bad-http", "E010"), ("bad-http", "E011"), ("bad-http", "E013"),
                ("bad-stdio", "E006"), ("bad-args", "E007"),
            }
            self.assertTrue(expected <= codes)

    def test_vscode_servers_and_input_env_placeholders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _write_json(
                Path(tmp) / ".vscode" / "mcp.json",
                {
                    "servers": {
                        "github": {
                            "command": sys.executable,
                            "env": {
                                "GITHUB_TOKEN": "${input:github_token}",
                                "API_KEY": "${env:MY_API_KEY}",
                            },
                        }
                    }
                },
            )
            res = check_configs([cfg])
            self.assertEqual((res.servers_checked, res.error_count, res.warning_count), (1, 0, 0))

    def test_to_sarif_schema_rules_and_results(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _write_json(
                Path(tmp) / ".mcp.json",
                {
                    "mcpServers": {
                        "remote-a": {"url": "http://api.example.com/mcp"},
                        "remote-b": {
                            "url": "http://api2.example.com/mcp",
                            "headers": {"Authorization": "Bearer ghp_1234567890abcdefghijklmnopqrst"},
                        },
                    }
                },
            )
            res = check_configs([cfg])
            sarif = res.to_sarif(tool_version="0.2.0")
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
            self.assertEqual(len(sarif["runs"]), 1)
            run = sarif["runs"][0]
            driver = run["tool"]["driver"]
            self.assertEqual(driver["name"], "mcplint")
            self.assertEqual(driver["version"], "0.2.0")
            # Two W007 findings should produce a single deduplicated W007 rule entry
            rule_ids = [r["id"] for r in driver["rules"]]
            self.assertEqual(rule_ids, ["W007", "E012"])
            self.assertEqual(len(run["results"]), 3)
            levels = {(r["ruleId"], r["level"]) for r in run["results"]}
            self.assertEqual(levels, {("W007", "warning"), ("E012", "error")})
            first_loc = run["results"][0]["locations"][0]
            self.assertTrue(first_loc["physicalLocation"]["artifactLocation"]["uri"].endswith(".mcp.json"))
            self.assertEqual(first_loc["logicalLocations"][0]["fullyQualifiedName"], "remote-a.url")

    def test_to_sarif_empty_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _write_json(Path(tmp) / ".mcp.json", {"mcpServers": {"ok": {"url": "https://mcp.example.com/sse"}}})
            sarif = check_configs([cfg]).to_sarif()
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["rules"], [])
            self.assertEqual(run["results"], [])


class BudgetTests(unittest.TestCase):
    def test_estimate_tokens_basic(self) -> None:
        self.assertEqual(estimate_tokens(""), 0)
        self.assertGreater(estimate_tokens("Search repository issues by keyword."), 4)
        self.assertGreater(estimate_tokens("word " * 400), 300)

    def test_clean_tools_list_passes(self) -> None:
        payload = {
            "tools": [
                {
                    "name": "list_issues",
                    "description": "List open issues in a repository.",
                    "inputSchema": {"type": "object", "properties": {"repo": {"type": "string"}}, "required": ["repo"]},
                },
                {
                    "name": "create_issue",
                    "description": "Create a new issue in a repository.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"repo": {"type": "string"}, "title": {"type": "string"}},
                        "required": ["repo", "title"],
                    },
                },
            ]
        }
        report = analyze_budget_data(payload, source="tools.json", max_tokens=500)
        self.assertEqual((len(report.tools), report.error_count, report.warning_count), (2, 0, 0))
        self.assertEqual(report.exit_code(strict=True), 0)

    def test_bloated_description_and_max_tokens_exceeded(self) -> None:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [{
                    "name": "mega_query",
                    "description": "Detailed parameter documentation and usage notes. " * 90,
                    "inputSchema": {"type": "object", "properties": {}},
                }]
            },
        }
        report = analyze_budget_data(payload, source="rpc.json", max_tokens=100, max_desc_tokens=300)
        codes = {f.code for f in report.findings}
        self.assertTrue({"B001", "B005"} <= codes)
        self.assertEqual(report.exit_code(), 1)

    def test_duplicate_and_ambiguous_tool_names_across_servers(self) -> None:
        payload = {
            "servers": {
                "github": [
                    {"name": "get_user", "description": "Fetch GitHub user."},
                    {"name": "list_repos", "description": "List repositories."},
                ],
                "gitlab": [
                    {"name": "get_user", "description": "Fetch GitLab user."},
                    {"name": "listRepos", "description": "List GitLab projects."},
                    {"name": "no_desc", "description": ""},
                ],
            }
        }
        report = analyze_budget_data(payload, source="multi.json")
        codes = {(f.field, f.code) for f in report.findings}
        self.assertTrue({("get_user", "B003"), ("listRepos", "B004"), ("no_desc", "B002")} <= codes)
        self.assertEqual(set(report.server_totals.keys()), {"github", "gitlab"})
        self.assertEqual(report.exit_code(), 1)

    def test_analyze_budget_file_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(analyze_budget_file(root / "missing.json").findings[0].code, "B000")

            bad = root / "bad.json"
            bad.write_text("{bad", encoding="utf-8")
            self.assertEqual(analyze_budget_file(bad).findings[0].code, "B000")

            wrong = _write_json(root / "shape.json", {"hello": "world"})
            self.assertEqual(analyze_budget_file(wrong).findings[0].code, "B000")


if __name__ == "__main__":
    unittest.main()
