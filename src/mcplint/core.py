"""Core models, config discovery, static linter, and token-budget auditor for mcplint."""

from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"


@dataclass(frozen=True)
class Finding:
    code: str
    severity: Severity
    message: str
    file: str
    server: str | None = None
    field: str | None = None
    hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity.value,
            "message": self.message,
            "file": self.file,
        }
        if self.server is not None:
            out["server"] = self.server
        if self.field is not None:
            out["field"] = self.field
        if self.hint is not None:
            out["hint"] = self.hint
        return out


@dataclass
class _ReportMixin:
    findings: list[Finding] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING)

    def exit_code(self, strict: bool = False) -> int:
        if self.error_count:
            return 1
        return 2 if strict and self.warning_count else 0

    def add(
        self,
        code: str,
        severity: Severity,
        message: str,
        file: str,
        *,
        server: str | None = None,
        field: str | None = None,
        hint: str | None = None,
    ) -> None:
        self.findings.append(Finding(code, severity, message, file, server, field, hint))


_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_TOOL_INFO_URI = "https://github.com/rfc1180/mcplint"

_RULE_DESCRIPTIONS: dict[str, str] = {
    "E001": "Config file missing, unreadable, or invalid JSON",
    "E002": "Top-level JSON value must be an object",
    "E003": "Missing or invalid top-level mcpServers/servers object",
    "E004": "Server entry must be a JSON object",
    "E005": "Server must define either command or url",
    "E006": "Invalid or empty stdio command",
    "E007": "Invalid stdio args array",
    "E008": "Executable path does not exist",
    "E009": "Local file path in args does not exist",
    "E010": "Invalid or missing HTTP/HTTPS server URL",
    "E011": "Invalid HTTP headers mapping",
    "E012": "Hardcoded secret or credential detected",
    "E013": "Invalid env mapping",
    "W001": "Ambiguous transport defining both command and url",
    "W002": "Command path is not executable",
    "W003": "Command not found on PATH",
    "W004": "Overly broad filesystem path passed in args",
    "W005": "Permissive security bypass flag in args",
    "W006": "Unpinned npx package resolves latest on every run",
    "W007": "Plaintext HTTP URL to non-local host",
    "W008": "Unbraced or empty environment variable reference",
    "W009": "Duplicate server name across config files",
    "W010": "Mismatched or invalid transport/type field",
}


def _to_sarif_uri(file_str: str) -> str:
    """Normalize a file path into a POSIX-style SARIF artifact URI."""
    path = Path(file_str)
    if path.is_absolute():
        try:
            return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
        except ValueError:
            return path.as_posix()
    return path.as_posix()


@dataclass
class CheckResult(_ReportMixin):
    files_checked: list[str] = field(default_factory=list)
    servers_checked: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_checked": self.files_checked,
            "servers_checked": self.servers_checked,
            "summary": {"errors": self.error_count, "warnings": self.warning_count},
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_sarif(self, *, tool_version: str = "0.2.0") -> dict[str, Any]:
        """Serialize check findings to SARIF 2.1.0 for GitHub Code Scanning."""
        rules: list[dict[str, Any]] = []
        seen_rules: set[str] = set()
        results: list[dict[str, Any]] = []

        for finding in self.findings:
            level = "error" if finding.severity == Severity.ERROR else "warning"
            if finding.code not in seen_rules:
                seen_rules.add(finding.code)
                rules.append({
                    "id": finding.code,
                    "shortDescription": {
                        "text": _RULE_DESCRIPTIONS.get(finding.code, f"mcplint rule {finding.code}"),
                    },
                    "defaultConfiguration": {"level": level},
                })

            msg_text = f"{finding.message} Hint: {finding.hint}" if finding.hint else finding.message
            entry: dict[str, Any] = {
                "ruleId": finding.code,
                "level": level,
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _to_sarif_uri(finding.file)},
                        }
                    }
                ],
            }
            if finding.server is not None or finding.field is not None:
                fqn = ".".join(p for p in (finding.server, finding.field) if p)
                entry["locations"][0]["logicalLocations"] = [
                    {"name": finding.field or finding.server, "fullyQualifiedName": fqn, "kind": "member"}
                ]
            props: dict[str, str] = {}
            if finding.server is not None:
                props["server"] = finding.server
            if finding.field is not None:
                props["field"] = finding.field
            if finding.hint is not None:
                props["hint"] = finding.hint
            if props:
                entry["properties"] = props
            results.append(entry)

        return {
            "$schema": _SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "mcplint",
                            "version": tool_version,
                            "informationUri": _TOOL_INFO_URI,
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }


@dataclass(frozen=True)
class ToolCost:
    name: str
    server: str
    description_tokens: int
    schema_tokens: int
    total_tokens: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BudgetReport(_ReportMixin):
    source: str = ""
    tools: list[ToolCost] = field(default_factory=list)
    server_totals: dict[str, int] = field(default_factory=dict)
    total_tokens: int = 0
    max_tokens: int | None = None
    max_desc_tokens: int = 300

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "tool_count": len(self.tools),
            "total_tokens": self.total_tokens,
            "max_tokens": self.max_tokens,
            "max_desc_tokens": self.max_desc_tokens,
            "server_totals": self.server_totals,
            "tools": [t.to_dict() for t in self.tools],
            "summary": {"errors": self.error_count, "warnings": self.warning_count},
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# Config auto-discovery
# ---------------------------------------------------------------------------

DEFAULT_CONFIG_CANDIDATES: tuple[str, ...] = (
    ".mcp.json",
    "mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".windsurf/mcp.json",
    ".codeium/windsurf/mcp_config.json",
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


# ---------------------------------------------------------------------------
# Static config linter
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/Anthropic API key", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b")),
    ("GitHub personal access token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GitLab personal access token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("npm access token", re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("Private key block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|_)(?:api_?key|secret|token|password|passwd|private_?key|access_?key|client_?secret|auth_?token)(?:$|_)",
    re.IGNORECASE,
)
_ENV_BRACED_FULL = re.compile(r"^\$\{(?:(?:env|input):)?[A-Za-z_][A-Za-z0-9_.-]*(?::-[^}]*)?\}$")
_ENV_BRACED_ANY = re.compile(r"\$\{(?:(?:env|input):)?[A-Za-z_][A-Za-z0-9_.-]*(?::-[^}]*)?\}")
_ENV_UNBRACED = re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$")

_PLACEHOLDERS = frozenset({
    "changeme", "change-me", "change_me", "replace_me", "replace-me",
    "your-api-key", "your_api_key", "your-token", "your_token",
    "placeholder", "example", "dummy", "test",
})
_BROAD_PATHS = frozenset({"/", "~", "~/", "$HOME", "${HOME}", "C:\\", "C:/"})
_RISKY_FLAGS = frozenset({
    "--no-sandbox", "--disable-security", "--allow-all",
    "--dangerously-skip-permissions", "--insecure", "--skip-tls-verify",
})
_SCRIPT_EXTS = frozenset({".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".sh", ".rb", ".go"})
_LOCALHOST = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
_HTTP_TRANSPORTS = frozenset({"http", "sse", "streamable-http", "streamablehttp"})
_NPX_VALUE_FLAGS = frozenset({"-p", "--package", "-c", "--call", "--cache", "--registry"})


def _detect_secret(value: str) -> str | None:
    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(value):
            return label
    return None


def _is_placeholder(value: str) -> bool:
    s = value.strip().lower()
    return (
        s in _PLACEHOLDERS
        or (s.startswith("<") and s.endswith(">"))
        or s.startswith(("your_", "your-"))
        or (len(s) >= 3 and set(s) <= {"x", "*"})
    )


def _looks_like_local_file(arg: str) -> bool:
    if not arg or arg.startswith("-") or arg in _BROAD_PATHS or "://" in arg:
        return False
    if _ENV_BRACED_ANY.search(arg) or arg.startswith("$"):
        return False
    if arg.startswith(("./", "../", "~/", "/")):
        return True
    return Path(arg).suffix.lower() in _SCRIPT_EXTS and (
        "/" in arg or "\\" in arg or not arg.startswith("@")
    )


def _extract_npx_package(args: list[str]) -> str | None:
    skip = False
    for arg in args:
        if skip:
            skip = False
        elif arg in _NPX_VALUE_FLAGS:
            skip = True
        elif not arg.startswith("-"):
            return arg
    return None


def _is_npx_pinned(pkg: str) -> bool:
    if pkg.startswith("@"):
        slash = pkg.find("/")
        return slash != -1 and "@" in pkg[slash + 1 :]
    return "@" in pkg


def _is_str_dict(val: Any) -> bool:
    return isinstance(val, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in val.items())


def _check_stdio(
    res: CheckResult, file_str: str, config_dir: Path, srv: str, cfg: dict[str, Any], *, check_path: bool
) -> None:
    command = cfg.get("command")
    if not isinstance(command, str) or not command.strip():
        res.add("E006", Severity.ERROR, "'command' must be a non-empty string.", file_str, server=srv, field="command")
        return

    cmd = command.strip()
    if "/" in cmd or "\\" in cmd or cmd.startswith("~"):
        if not _ENV_BRACED_ANY.search(cmd):
            expanded = Path(cmd).expanduser()
            resolved = expanded if expanded.is_absolute() else config_dir / expanded
            if not resolved.exists():
                res.add(
                    "E008", Severity.ERROR, f"Executable path does not exist: '{cmd}'.", file_str,
                    server=srv, field="command", hint="Verify the path or use a command available on PATH.",
                )
            elif resolved.is_file() and os.name != "nt" and not os.access(resolved, os.X_OK):
                res.add(
                    "W002", Severity.WARNING, f"Command path is not executable: '{cmd}'.", file_str,
                    server=srv, field="command", hint="Run chmod +x on the executable or invoke it via an interpreter.",
                )
    elif check_path and shutil.which(cmd) is None:
        res.add(
            "W003", Severity.WARNING, f"Executable '{cmd}' was not found on PATH.", file_str,
            server=srv, field="command", hint="Install the runtime or pass --no-path-check in CI environments.",
        )

    args = cfg.get("args")
    if args is None:
        return
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        res.add("E007", Severity.ERROR, "'args' must be an array of strings.", file_str, server=srv, field="args")
        return

    for idx, arg in enumerate(args):
        fld = f"args[{idx}]"
        if arg in _BROAD_PATHS:
            res.add(
                "W004", Severity.WARNING, f"Overly broad filesystem path '{arg}' passed in {fld}.",
                file_str, server=srv, field=fld, hint="Restrict the server to a specific project directory.",
            )
        if arg in _RISKY_FLAGS:
            res.add(
                "W005", Severity.WARNING, f"Permissive security flag '{arg}' passed in {fld}.",
                file_str, server=srv, field=fld, hint="Remove bypass flags unless strictly required in an isolated sandbox.",
            )
        if secret := _detect_secret(arg):
            res.add(
                "E012", Severity.ERROR, f"Hardcoded {secret} detected in {fld}.",
                file_str, server=srv, field=fld, hint="Move secrets to 'env' using an unexpanded ${VAR_NAME} reference.",
            )
        if _looks_like_local_file(arg):
            p = Path(arg).expanduser()
            if not (p if p.is_absolute() else config_dir / p).exists():
                res.add("E009", Severity.ERROR, f"Local file path in {fld} does not exist: '{arg}'.", file_str, server=srv, field=fld)

    if Path(cmd).name == "npx":
        pkg = _extract_npx_package(args)
        if pkg and not _is_npx_pinned(pkg):
            res.add(
                "W006", Severity.WARNING, f"Unpinned npx package '{pkg}' resolves latest on every run.",
                file_str, server=srv, field="args", hint=f"Pin an explicit version, e.g. '{pkg}@1.0.0'.",
            )


def _check_http(res: CheckResult, file_str: str, srv: str, cfg: dict[str, Any]) -> None:
    url = cfg.get("url")
    if not isinstance(url, str) or not url.strip():
        res.add("E010", Severity.ERROR, "'url' must be a non-empty HTTP/HTTPS URL string.", file_str, server=srv, field="url")
    else:
        parsed = urlparse(url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            res.add("E010", Severity.ERROR, f"Invalid MCP server URL: '{url}'. Expected http:// or https://.", file_str, server=srv, field="url")
        elif parsed.scheme == "http" and (parsed.hostname or "").lower() not in _LOCALHOST:
            res.add(
                "W007", Severity.WARNING, f"Plaintext HTTP URL to non-local host '{parsed.hostname}'.",
                file_str, server=srv, field="url", hint="Use https:// for remote MCP servers.",
            )

    headers = cfg.get("headers")
    if headers is None:
        return
    if not _is_str_dict(headers):
        res.add("E011", Severity.ERROR, "'headers' must be an object mapping string keys to string values.", file_str, server=srv, field="headers")
        return
    for hk, hv in headers.items():
        if secret := _detect_secret(hv):
            res.add(
                "E012", Severity.ERROR, f"Hardcoded {secret} in header '{hk}'.",
                file_str, server=srv, field=f"headers.{hk}", hint="Reference an environment variable like '${API_TOKEN}' instead.",
            )


def _check_env(res: CheckResult, file_str: str, srv: str, cfg: dict[str, Any]) -> None:
    env = cfg.get("env")
    if env is None:
        return
    if not _is_str_dict(env):
        res.add("E013", Severity.ERROR, "'env' must be an object mapping string keys to string values.", file_str, server=srv, field="env")
        return

    for key, raw_val in env.items():
        val = raw_val.strip()
        fld = f"env.{key}"
        if _ENV_BRACED_FULL.match(val):
            continue
        if _ENV_UNBRACED.match(val):
            res.add(
                "W008", Severity.WARNING,
                f"Unbraced env reference '{val}' in {fld}; many MCP hosts require '${{{val[1:]}}}'.",
                file_str, server=srv, field=fld, hint=f"Use '${{{val[1:]}}}' for consistent expansion.",
            )
            continue
        if secret := _detect_secret(val):
            res.add(
                "E012", Severity.ERROR, f"Hardcoded {secret} in {fld}.",
                file_str, server=srv, field=fld, hint=f"Replace with '${{{key}}}' and inject via your shell or secret manager.",
            )
            continue
        if _SENSITIVE_KEY_RE.search(key):
            if not val:
                res.add(
                    "W008", Severity.WARNING, f"Empty value for sensitive env var '{key}'.",
                    file_str, server=srv, field=fld, hint=f"Reference '${{{key}}}' or remove the unused entry.",
                )
            elif len(val) >= 12 and not _is_placeholder(val) and not _ENV_BRACED_ANY.search(val):
                res.add(
                    "E012", Severity.ERROR, f"Likely hardcoded plaintext secret in {fld}.",
                    file_str, server=srv, field=fld, hint=f"Use '${{{key}}}' instead of committing plaintext credentials.",
                )


def _check_transport(res: CheckResult, file_str: str, srv: str, cfg: dict[str, Any], has_cmd: bool, has_url: bool) -> None:
    transport = cfg.get("transport", cfg.get("type"))
    if transport is None:
        return
    fld = "transport" if "transport" in cfg else "type"
    if not isinstance(transport, str):
        res.add("W010", Severity.WARNING, "Transport/type field should be a string ('stdio', 'sse', or 'http').", file_str, server=srv, field=fld)
        return
    norm = transport.strip().lower()
    if norm == "stdio" and has_url and not has_cmd:
        res.add("W010", Severity.WARNING, "Transport is 'stdio' but server defines 'url' instead of 'command'.", file_str, server=srv, field=fld)
    elif norm in _HTTP_TRANSPORTS and has_cmd and not has_url:
        res.add("W010", Severity.WARNING, f"Transport is '{transport}' but server defines 'command' instead of 'url'.", file_str, server=srv, field=fld)


def check_configs(paths: list[Path], *, check_path: bool = True) -> CheckResult:
    """Lint one or more MCP config files and return aggregated findings."""
    res = CheckResult()
    seen_servers: dict[str, str] = {}

    for path in paths:
        file_str = str(path)
        res.files_checked.append(file_str)

        if not path.exists():
            res.add("E001", Severity.ERROR, f"Config file not found: '{file_str}'.", file_str)
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except OSError as exc:
            res.add("E001", Severity.ERROR, f"Unable to read file: {exc}.", file_str)
            continue
        except json.JSONDecodeError as exc:
            res.add("E001", Severity.ERROR, f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}.", file_str)
            continue

        if not isinstance(data, dict):
            res.add("E002", Severity.ERROR, "Top-level JSON value must be an object.", file_str)
            continue

        servers_key = "mcpServers" if "mcpServers" in data else ("servers" if "servers" in data else None)
        if servers_key is None:
            res.add("E003", Severity.ERROR, "Missing top-level 'mcpServers' object.", file_str, hint="Define servers under a top-level 'mcpServers' mapping.")
            continue

        servers = data[servers_key]
        if not isinstance(servers, dict):
            res.add("E003", Severity.ERROR, f"'{servers_key}' must be a JSON object mapping server names to configs.", file_str, field=servers_key)
            continue

        config_dir = path.resolve().parent
        for srv, cfg in servers.items():
            res.servers_checked += 1
            if srv in seen_servers:
                res.add(
                    "W009", Severity.WARNING,
                    f"Duplicate server name '{srv}' (previously defined in '{seen_servers[srv]}').",
                    file_str, server=srv, hint="Rename one of the servers to avoid host override ambiguity.",
                )
            else:
                seen_servers[srv] = file_str

            if not isinstance(cfg, dict):
                res.add("E004", Severity.ERROR, "Server configuration must be a JSON object.", file_str, server=srv)
                continue

            has_cmd, has_url = "command" in cfg, "url" in cfg
            if not has_cmd and not has_url:
                res.add("E005", Severity.ERROR, "Server must define either 'command' (stdio) or 'url' (http/sse).", file_str, server=srv)
            elif has_cmd and has_url:
                res.add(
                    "W001", Severity.WARNING, "Server defines both 'command' and 'url'; transport is ambiguous.",
                    file_str, server=srv, hint="Keep only 'command' for stdio or only 'url' for HTTP/SSE.",
                )

            _check_transport(res, file_str, srv, cfg, has_cmd, has_url)
            if has_cmd:
                _check_stdio(res, file_str, config_dir, srv, cfg, check_path=check_path)
            if has_url:
                _check_http(res, file_str, srv, cfg)
            _check_env(res, file_str, srv, cfg)

    return res


def run_check(paths: list[Path] | None = None, *, check_path: bool = True) -> CheckResult:
    """Check explicit paths, or auto-discover configs in the current directory."""
    targets = paths if paths else discover_configs()
    if not targets:
        res = CheckResult()
        res.add(
            "E001", Severity.ERROR, "No MCP config files found in the current directory.", ".",
            hint="Pass explicit config paths or create .mcp.json, .cursor/mcp.json, .vscode/mcp.json, or .windsurf/mcp.json.",
        )
        return res
    return check_configs(targets, check_path=check_path)


# ---------------------------------------------------------------------------
# Token-budget auditor
# ---------------------------------------------------------------------------

_TOKEN_CHUNK_RE = re.compile(r"[A-Za-z0-9]+|[^\sA-Za-z0-9]")
_NORM_NAME_RE = re.compile(r"[^a-z0-9]+")


def estimate_tokens(text: str) -> int:
    """Estimate BPE token count using a deterministic zero-dependency heuristic."""
    if not text:
        return 0
    return sum((len(chunk) + 3) // 4 for chunk in _TOKEN_CHUNK_RE.findall(text))


def _extract_tools(data: Any) -> list[tuple[str, dict[str, Any]]] | None:
    """Extract (server_name, tool_dict) pairs from common MCP tools/list shapes."""
    if isinstance(data, list):
        return [(str(x.get("server") or "default"), x) for x in data] if all(isinstance(x, dict) for x in data) else None
    if not isinstance(data, dict):
        return None

    # JSON-RPC 2.0 {"result": {"tools": [...]}} or standard {"tools": [...]}
    for container in (data.get("result"), data):
        if isinstance(container, dict) and isinstance(container.get("tools"), list):
            tools = container["tools"]
            if not all(isinstance(x, dict) for x in tools):
                return None
            default_srv = str(data.get("server") or "default")
            return [(str(x.get("server") or default_srv), x) for x in tools]

    # Multi-server {"servers": {name: [...] | {"tools": [...]}}}
    if isinstance(data.get("servers"), dict):
        pairs: list[tuple[str, dict[str, Any]]] = []
        for srv, val in data["servers"].items():
            items = val if isinstance(val, list) else (val.get("tools") if isinstance(val, dict) else None)
            if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
                return None
            pairs.extend((str(srv), x) for x in items)
        return pairs

    # Direct mapping {server_name: {"tools": [...]}}
    if data and all(isinstance(v, dict) and isinstance(v.get("tools"), list) for v in data.values()):
        pairs = []
        for srv, val in data.items():
            if not all(isinstance(x, dict) for x in val["tools"]):
                return None
            pairs.extend((str(srv), x) for x in val["tools"])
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
    report = BudgetReport(source=source, max_tokens=max_tokens, max_desc_tokens=max_desc_tokens)
    extracted = _extract_tools(data)
    if extracted is None:
        report.add(
            "B000", Severity.ERROR,
            "Unrecognized tool list format. Expected a JSON array of tools, "
            "{'tools': [...]}, {'result': {'tools': [...]}}, or a server-keyed mapping.",
            source,
        )
        return report

    seen_exact: dict[str, str] = {}
    seen_norm: dict[str, tuple[str, str]] = {}

    for idx, (srv, tool) in enumerate(extracted):
        raw_name = tool.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            report.add("B000", Severity.ERROR, f"Tool at index {idx} is missing a valid string 'name'.", source, server=srv)
            continue

        name = raw_name.strip()
        desc = tool.get("description")
        desc_str = desc if isinstance(desc, str) else ""
        if not desc_str.strip():
            report.add(
                "B002", Severity.WARNING, f"Tool '{name}' has an empty or missing description.",
                source, server=srv, field=name, hint="Add a concise description so models know when to invoke the tool.",
            )

        schema = tool.get("inputSchema", tool.get("input_schema"))
        schema_json = json.dumps(schema, ensure_ascii=False, separators=(",", ":")) if schema is not None else ""
        desc_tok = estimate_tokens(desc_str)
        schema_tok = estimate_tokens(schema_json)
        total_tok = estimate_tokens(name) + desc_tok + schema_tok

        report.tools.append(ToolCost(name, srv, desc_tok, schema_tok, total_tok))
        report.server_totals[srv] = report.server_totals.get(srv, 0) + total_tok
        report.total_tokens += total_tok

        if desc_tok > max_desc_tokens:
            report.add(
                "B001", Severity.WARNING,
                f"Tool '{name}' description is bloated ({desc_tok} tokens > {max_desc_tokens} limit).",
                source, server=srv, field=name, hint="Trim verbose examples or move reference docs out of the tool schema.",
            )

        if name in seen_exact:
            report.add(
                "B003", Severity.ERROR,
                f"Duplicate tool name '{name}' (already registered under server '{seen_exact[name]}').",
                source, server=srv, field=name, hint="Namespace tool names per server to prevent collisions.",
            )
        else:
            seen_exact[name] = srv
            norm = _NORM_NAME_RE.sub("", name.lower())
            if norm in seen_norm:
                prev_name, prev_srv = seen_norm[norm]
                report.add(
                    "B004", Severity.WARNING,
                    f"Ambiguous tool name '{name}' collides with '{prev_name}' (server '{prev_srv}') after normalization.",
                    source, server=srv, field=name, hint="Use distinct, unambiguous names so models do not confuse tools.",
                )
            else:
                seen_norm[norm] = (name, srv)

    if max_tokens is not None and report.total_tokens > max_tokens:
        report.add(
            "B005", Severity.ERROR,
            f"Total estimated token cost ({report.total_tokens}) exceeds --max-tokens budget ({max_tokens}).",
            source, hint="Disable unused MCP servers or trim bloated tool descriptions/schemas.",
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
        msg = f"Tools file not found: '{source}'."
    else:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except OSError as exc:
            msg = f"Unable to read file: {exc}."
        except json.JSONDecodeError as exc:
            msg = f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}."
        else:
            return analyze_budget_data(data, source=source, max_tokens=max_tokens, max_desc_tokens=max_desc_tokens)

    report = BudgetReport(source=source, max_tokens=max_tokens, max_desc_tokens=max_desc_tokens)
    report.add("B000", Severity.ERROR, msg, source)
    return report
