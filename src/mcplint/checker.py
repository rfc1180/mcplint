"""Static linter and security auditor for MCP configuration files."""

from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcplint.models import CheckResult, Finding, Severity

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

_ENV_VAR_BRACED_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?::-[^}]*)?\}$")
_ENV_VAR_ANY_BRACED_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::-[^}]*)?\}")
_ENV_VAR_UNBRACED_RE = re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$")

_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "changeme",
        "change-me",
        "change_me",
        "replace_me",
        "replace-me",
        "your-api-key",
        "your_api_key",
        "your-token",
        "your_token",
        "placeholder",
        "example",
        "dummy",
        "test",
    }
)

_BROAD_PATHS: frozenset[str] = frozenset({"/", "~", "~/", "$HOME", "${HOME}", "C:\\", "C:/"})

_RISKY_FLAGS: frozenset[str] = frozenset(
    {
        "--no-sandbox",
        "--disable-security",
        "--allow-all",
        "--dangerously-skip-permissions",
        "--insecure",
        "--skip-tls-verify",
    }
)

_SCRIPT_EXTENSIONS: frozenset[str] = frozenset(
    {".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".sh", ".rb", ".go"}
)

_LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})

_HTTP_TRANSPORTS: frozenset[str] = frozenset({"http", "sse", "streamable-http", "streamablehttp"})


def _detect_secret_pattern(value: str) -> str | None:
    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(value):
            return label
    return None


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if lowered in _PLACEHOLDER_VALUES:
        return True
    if lowered.startswith("<") and lowered.endswith(">"):
        return True
    if lowered.startswith("your_") or lowered.startswith("your-"):
        return True
    if set(lowered) <= {"x", "*"} and len(lowered) >= 3:
        return True
    return False


def _looks_like_local_file_arg(arg: str) -> bool:
    if not arg or arg.startswith("-") or arg in _BROAD_PATHS:
        return False
    if _ENV_VAR_ANY_BRACED_RE.search(arg) or arg.startswith("$"):
        return False
    if "://" in arg:
        return False
    if arg.startswith(("./", "../", "~/", "/")):
        return True
    suffix = Path(arg).suffix.lower()
    if suffix in _SCRIPT_EXTENSIONS and ("/" in arg or "\\" in arg or not arg.startswith("@")):
        return True
    return False


def _is_npx_package_pinned(pkg: str) -> bool:
    if pkg.startswith("@"):
        slash = pkg.find("/")
        if slash == -1:
            return False
        return "@" in pkg[slash + 1 :]
    return "@" in pkg


def _extract_npx_package(args: list[str]) -> str | None:
    skip_next = False
    flags_with_value = {"-p", "--package", "-c", "--call", "--cache", "--registry"}
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in flags_with_value:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def _check_stdio_server(
    file_str: str,
    config_dir: Path,
    server_name: str,
    cfg: dict[str, Any],
    *,
    check_path: bool,
    findings: list[Finding],
) -> None:
    command = cfg.get("command")
    if not isinstance(command, str) or not command.strip():
        findings.append(
            Finding(
                code="E006",
                severity=Severity.ERROR,
                message="'command' must be a non-empty string.",
                file=file_str,
                server=server_name,
                field="command",
            )
        )
        return

    cmd_str = command.strip()
    has_sep = "/" in cmd_str or "\\" in cmd_str or cmd_str.startswith("~")
    if has_sep:
        if not _ENV_VAR_ANY_BRACED_RE.search(cmd_str):
            expanded = Path(cmd_str).expanduser()
            resolved = expanded if expanded.is_absolute() else (config_dir / expanded)
            if not resolved.exists():
                findings.append(
                    Finding(
                        code="E008",
                        severity=Severity.ERROR,
                        message=f"Executable path does not exist: '{cmd_str}'.",
                        file=file_str,
                        server=server_name,
                        field="command",
                        hint="Verify the path or use a command available on PATH.",
                    )
                )
            elif resolved.is_file() and os.name != "nt" and not os.access(resolved, os.X_OK):
                findings.append(
                    Finding(
                        code="W002",
                        severity=Severity.WARNING,
                        message=f"Command path is not executable: '{cmd_str}'.",
                        file=file_str,
                        server=server_name,
                        field="command",
                        hint="Run chmod +x on the executable or invoke it via an interpreter.",
                    )
                )
    elif check_path and shutil.which(cmd_str) is None:
        findings.append(
            Finding(
                code="W003",
                severity=Severity.WARNING,
                message=f"Executable '{cmd_str}' was not found on PATH.",
                file=file_str,
                server=server_name,
                field="command",
                hint="Install the runtime or pass --no-path-check in CI environments.",
            )
        )

    args = cfg.get("args")
    if args is not None:
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            findings.append(
                Finding(
                    code="E007",
                    severity=Severity.ERROR,
                    message="'args' must be an array of strings.",
                    file=file_str,
                    server=server_name,
                    field="args",
                )
            )
            return

        for idx, arg in enumerate(args):
            if arg in _BROAD_PATHS:
                findings.append(
                    Finding(
                        code="W004",
                        severity=Severity.WARNING,
                        message=f"Overly broad filesystem path '{arg}' passed in args[{idx}].",
                        file=file_str,
                        server=server_name,
                        field=f"args[{idx}]",
                        hint="Restrict the server to a specific project directory.",
                    )
                )

            if arg in _RISKY_FLAGS:
                findings.append(
                    Finding(
                        code="W005",
                        severity=Severity.WARNING,
                        message=f"Permissive security flag '{arg}' passed in args[{idx}].",
                        file=file_str,
                        server=server_name,
                        field=f"args[{idx}]",
                        hint="Remove bypass flags unless strictly required in an isolated sandbox.",
                    )
                )

            secret_label = _detect_secret_pattern(arg)
            if secret_label:
                findings.append(
                    Finding(
                        code="E012",
                        severity=Severity.ERROR,
                        message=f"Hardcoded {secret_label} detected in args[{idx}].",
                        file=file_str,
                        server=server_name,
                        field=f"args[{idx}]",
                        hint="Move secrets to 'env' using an unexpanded ${VAR_NAME} reference.",
                    )
                )

            if _looks_like_local_file_arg(arg):
                arg_path = Path(arg).expanduser()
                resolved_arg = arg_path if arg_path.is_absolute() else (config_dir / arg_path)
                if not resolved_arg.exists():
                    findings.append(
                        Finding(
                            code="E009",
                            severity=Severity.ERROR,
                            message=f"Local file path in args[{idx}] does not exist: '{arg}'.",
                            file=file_str,
                            server=server_name,
                            field=f"args[{idx}]",
                        )
                    )

        cmd_base = Path(cmd_str).name
        if cmd_base == "npx":
            pkg = _extract_npx_package(args)
            if pkg and not _is_npx_package_pinned(pkg):
                findings.append(
                    Finding(
                        code="W006",
                        severity=Severity.WARNING,
                        message=f"Unpinned npx package '{pkg}' resolves latest on every run.",
                        file=file_str,
                        server=server_name,
                        field="args",
                        hint=f"Pin an explicit version, e.g. '{pkg}@1.0.0'.",
                    )
                )


def _check_http_server(
    file_str: str,
    server_name: str,
    cfg: dict[str, Any],
    findings: list[Finding],
) -> None:
    url = cfg.get("url")
    if not isinstance(url, str) or not url.strip():
        findings.append(
            Finding(
                code="E010",
                severity=Severity.ERROR,
                message="'url' must be a non-empty HTTP/HTTPS URL string.",
                file=file_str,
                server=server_name,
                field="url",
            )
        )
    else:
        parsed = urlparse(url.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            findings.append(
                Finding(
                    code="E010",
                    severity=Severity.ERROR,
                    message=f"Invalid MCP server URL: '{url}'. Expected http:// or https://.",
                    file=file_str,
                    server=server_name,
                    field="url",
                )
            )
        elif parsed.scheme == "http" and (parsed.hostname or "").lower() not in _LOCALHOST_HOSTS:
            findings.append(
                Finding(
                    code="W007",
                    severity=Severity.WARNING,
                    message=f"Plaintext HTTP URL to non-local host '{parsed.hostname}'.",
                    file=file_str,
                    server=server_name,
                    field="url",
                    hint="Use https:// for remote MCP servers.",
                )
            )

    headers = cfg.get("headers")
    if headers is not None:
        if not isinstance(headers, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in headers.items()
        ):
            findings.append(
                Finding(
                    code="E011",
                    severity=Severity.ERROR,
                    message="'headers' must be an object mapping string keys to string values.",
                    file=file_str,
                    server=server_name,
                    field="headers",
                )
            )
        else:
            for hk, hv in headers.items():
                secret_label = _detect_secret_pattern(hv)
                if secret_label:
                    findings.append(
                        Finding(
                            code="E012",
                            severity=Severity.ERROR,
                            message=f"Hardcoded {secret_label} in header '{hk}'.",
                            file=file_str,
                            server=server_name,
                            field=f"headers.{hk}",
                            hint="Reference an environment variable like '${API_TOKEN}' instead.",
                        )
                    )


def _check_env(
    file_str: str,
    server_name: str,
    cfg: dict[str, Any],
    findings: list[Finding],
) -> None:
    env = cfg.get("env")
    if env is None:
        return
    if not isinstance(env, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in env.items()
    ):
        findings.append(
            Finding(
                code="E013",
                severity=Severity.ERROR,
                message="'env' must be an object mapping string keys to string values.",
                file=file_str,
                server=server_name,
                field="env",
            )
        )
        return

    for key, raw_val in env.items():
        val = raw_val.strip()

        if _ENV_VAR_BRACED_RE.match(val):
            continue

        if _ENV_VAR_UNBRACED_RE.match(val):
            findings.append(
                Finding(
                    code="W008",
                    severity=Severity.WARNING,
                    message=f"Unbraced env reference '{val}' in env.{key}; many MCP hosts require '${{{val[1:]}}}'.",
                    file=file_str,
                    server=server_name,
                    field=f"env.{key}",
                    hint=f"Use '${{{val[1:]}}}' for consistent expansion.",
                )
            )
            continue

        secret_label = _detect_secret_pattern(val)
        if secret_label:
            findings.append(
                Finding(
                    code="E012",
                    severity=Severity.ERROR,
                    message=f"Hardcoded {secret_label} in env.{key}.",
                    file=file_str,
                    server=server_name,
                    field=f"env.{key}",
                    hint=f"Replace with '${{{key}}}' and inject via your shell or secret manager.",
                )
            )
            continue

        if _SENSITIVE_KEY_RE.search(key):
            if not val:
                findings.append(
                    Finding(
                        code="W008",
                        severity=Severity.WARNING,
                        message=f"Empty value for sensitive env var '{key}'.",
                        file=file_str,
                        server=server_name,
                        field=f"env.{key}",
                        hint=f"Reference '${{{key}}}' or remove the unused entry.",
                    )
                )
            elif (
                len(val) >= 12
                and not _is_placeholder(val)
                and not _ENV_VAR_ANY_BRACED_RE.search(val)
            ):
                findings.append(
                    Finding(
                        code="E012",
                        severity=Severity.ERROR,
                        message=f"Likely hardcoded plaintext secret in env.{key}.",
                        file=file_str,
                        server=server_name,
                        field=f"env.{key}",
                        hint=f"Use '${{{key}}}' instead of committing plaintext credentials.",
                    )
                )


def _check_transport_consistency(
    file_str: str,
    server_name: str,
    cfg: dict[str, Any],
    has_command: bool,
    has_url: bool,
    findings: list[Finding],
) -> None:
    transport = cfg.get("transport", cfg.get("type"))
    if transport is None:
        return
    if not isinstance(transport, str):
        findings.append(
            Finding(
                code="W010",
                severity=Severity.WARNING,
                message="Transport/type field should be a string ('stdio', 'sse', or 'http').",
                file=file_str,
                server=server_name,
                field="transport" if "transport" in cfg else "type",
            )
        )
        return

    norm = transport.strip().lower()
    if norm == "stdio" and has_url and not has_command:
        findings.append(
            Finding(
                code="W010",
                severity=Severity.WARNING,
                message="Transport is 'stdio' but server defines 'url' instead of 'command'.",
                file=file_str,
                server=server_name,
                field="transport" if "transport" in cfg else "type",
            )
        )
    elif norm in _HTTP_TRANSPORTS and has_command and not has_url:
        findings.append(
            Finding(
                code="W010",
                severity=Severity.WARNING,
                message=f"Transport is '{transport}' but server defines 'command' instead of 'url'.",
                file=file_str,
                server=server_name,
                field="transport" if "transport" in cfg else "type",
            )
        )


def check_configs(paths: list[Path], *, check_path: bool = True) -> CheckResult:
    """Lint one or more MCP config files and return aggregated findings."""
    result = CheckResult()
    seen_servers: dict[str, str] = {}

    for path in paths:
        file_str = str(path)
        result.files_checked.append(file_str)

        if not path.exists():
            result.findings.append(
                Finding(
                    code="E001",
                    severity=Severity.ERROR,
                    message=f"Config file not found: '{file_str}'.",
                    file=file_str,
                )
            )
            continue

        try:
            raw_text = path.read_text(encoding="utf-8")
            data = json.loads(raw_text)
        except OSError as exc:
            result.findings.append(
                Finding(
                    code="E001",
                    severity=Severity.ERROR,
                    message=f"Unable to read file: {exc}.",
                    file=file_str,
                )
            )
            continue
        except json.JSONDecodeError as exc:
            result.findings.append(
                Finding(
                    code="E001",
                    severity=Severity.ERROR,
                    message=f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}.",
                    file=file_str,
                )
            )
            continue

        if not isinstance(data, dict):
            result.findings.append(
                Finding(
                    code="E002",
                    severity=Severity.ERROR,
                    message="Top-level JSON value must be an object.",
                    file=file_str,
                )
            )
            continue

        servers_key = "mcpServers" if "mcpServers" in data else ("servers" if "servers" in data else None)
        if servers_key is None:
            result.findings.append(
                Finding(
                    code="E003",
                    severity=Severity.ERROR,
                    message="Missing top-level 'mcpServers' object.",
                    file=file_str,
                    hint="Define servers under a top-level 'mcpServers' mapping.",
                )
            )
            continue

        servers = data[servers_key]
        if not isinstance(servers, dict):
            result.findings.append(
                Finding(
                    code="E003",
                    severity=Severity.ERROR,
                    message=f"'{servers_key}' must be a JSON object mapping server names to configs.",
                    file=file_str,
                    field=servers_key,
                )
            )
            continue

        config_dir = path.resolve().parent

        for server_name, cfg in servers.items():
            result.servers_checked += 1

            if server_name in seen_servers:
                result.findings.append(
                    Finding(
                        code="W009",
                        severity=Severity.WARNING,
                        message=(
                            f"Duplicate server name '{server_name}' "
                            f"(previously defined in '{seen_servers[server_name]}')."
                        ),
                        file=file_str,
                        server=server_name,
                        hint="Rename one of the servers to avoid host override ambiguity.",
                    )
                )
            else:
                seen_servers[server_name] = file_str

            if not isinstance(cfg, dict):
                result.findings.append(
                    Finding(
                        code="E004",
                        severity=Severity.ERROR,
                        message="Server configuration must be a JSON object.",
                        file=file_str,
                        server=server_name,
                    )
                )
                continue

            has_command = "command" in cfg
            has_url = "url" in cfg

            if not has_command and not has_url:
                result.findings.append(
                    Finding(
                        code="E005",
                        severity=Severity.ERROR,
                        message="Server must define either 'command' (stdio) or 'url' (http/sse).",
                        file=file_str,
                        server=server_name,
                    )
                )
            elif has_command and has_url:
                result.findings.append(
                    Finding(
                        code="W001",
                        severity=Severity.WARNING,
                        message="Server defines both 'command' and 'url'; transport is ambiguous.",
                        file=file_str,
                        server=server_name,
                        hint="Keep only 'command' for stdio or only 'url' for HTTP/SSE.",
                    )
                )

            _check_transport_consistency(
                file_str, server_name, cfg, has_command, has_url, result.findings
            )

            if has_command:
                _check_stdio_server(
                    file_str,
                    config_dir,
                    server_name,
                    cfg,
                    check_path=check_path,
                    findings=result.findings,
                )

            if has_url:
                _check_http_server(file_str, server_name, cfg, result.findings)

            _check_env(file_str, server_name, cfg, result.findings)

    return result
