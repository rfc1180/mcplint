from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from mcplint.discovery import discover_configs


class DiscoveryTests(unittest.TestCase):
    def test_discovers_project_configs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".mcp.json").write_text('{"mcpServers": {}}', encoding="utf-8")
            cursor_dir = root / ".cursor"
            cursor_dir.mkdir()
            (cursor_dir / "mcp.json").write_text('{"mcpServers": {}}', encoding="utf-8")

            found = discover_configs(root)
            names = [p.relative_to(root.resolve()).as_posix() for p in found]
            self.assertEqual(names, [".mcp.json", ".cursor/mcp.json"])

    def test_empty_directory_returns_empty_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(discover_configs(Path(tmp)), [])


if __name__ == "__main__":
    unittest.main()
