"""Auto-discovery of local MCP configuration files."""

from __future__ import annotations

from pathlib import Path

DEFAULT_CONFIG_CANDIDATES: tuple[str, ...] = (
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    "claude_desktop_config.json",
)


def discover_configs(base_dir: Path | None = None) -> list[Path]:
    """Find standard MCP config files in a project directory."""
    root = (base_dir or Path.cwd()).resolve()
    found: list[Path] = []
    seen: set[Path] = set()
    for rel in DEFAULT_CONFIG_CANDIDATES:
        candidate = (root / rel).resolve()
        if candidate.is_file() and candidate not in seen:
            found.append(candidate)
            seen.add(candidate)
    return found
