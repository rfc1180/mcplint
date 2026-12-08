from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from mcplint.budget import analyze_budget_data, analyze_budget_file, estimate_tokens


class BudgetTests(unittest.TestCase):
    def test_estimate_tokens_basic(self) -> None:
        self.assertEqual(estimate_tokens(""), 0)
        self.assertGreater(estimate_tokens("Search repository issues by keyword."), 4)
        self.assertGreater(
            estimate_tokens("word " * 400),
            300,
        )

    def test_clean_tools_list_passes(self) -> None:
        payload = {
            "tools": [
                {
                    "name": "list_issues",
                    "description": "List open issues in a repository.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"repo": {"type": "string"}},
                        "required": ["repo"],
                    },
                },
                {
                    "name": "create_issue",
                    "description": "Create a new issue in a repository.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "repo": {"type": "string"},
                            "title": {"type": "string"},
                        },
                        "required": ["repo", "title"],
                    },
                },
            ]
        }
        report = analyze_budget_data(payload, source="tools.json", max_tokens=500)
        self.assertEqual(len(report.tools), 2)
        self.assertEqual(report.error_count, 0)
        self.assertEqual(report.warning_count, 0)
        self.assertEqual(report.exit_code(strict=True), 0)

    def test_bloated_description_and_max_tokens_exceeded(self) -> None:
        long_desc = "Detailed parameter documentation and usage notes. " * 90
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    {
                        "name": "mega_query",
                        "description": long_desc,
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ]
            },
        }
        report = analyze_budget_data(payload, source="rpc.json", max_tokens=100, max_desc_tokens=300)
        codes = [f.code for f in report.findings]
        self.assertIn("B001", codes)
        self.assertIn("B005", codes)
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
        self.assertIn(("get_user", "B003"), codes)
        self.assertIn(("listRepos", "B004"), codes)
        self.assertIn(("no_desc", "B002"), codes)
        self.assertEqual(set(report.server_totals.keys()), {"github", "gitlab"})
        self.assertEqual(report.exit_code(), 1)

    def test_analyze_budget_file_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = analyze_budget_file(root / "missing.json")
            self.assertEqual(missing.findings[0].code, "B000")

            bad = root / "bad.json"
            bad.write_text("{bad", encoding="utf-8")
            bad_report = analyze_budget_file(bad)
            self.assertEqual(bad_report.findings[0].code, "B000")

            wrong_shape = root / "shape.json"
            wrong_shape.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
            shape_report = analyze_budget_file(wrong_shape)
            self.assertEqual(shape_report.findings[0].code, "B000")


if __name__ == "__main__":
    unittest.main()
