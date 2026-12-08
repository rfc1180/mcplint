"""Core data models for mcplint findings and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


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
        data: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity.value,
            "message": self.message,
            "file": self.file,
        }
        if self.server is not None:
            data["server"] = self.server
        if self.field is not None:
            data["field"] = self.field
        if self.hint is not None:
            data["hint"] = self.hint
        return data


@dataclass
class CheckResult:
    files_checked: list[str] = field(default_factory=list)
    servers_checked: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING)

    def exit_code(self, strict: bool = False) -> int:
        if self.error_count > 0:
            return 1
        if strict and self.warning_count > 0:
            return 2
        return 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_checked": self.files_checked,
            "servers_checked": self.servers_checked,
            "summary": {
                "errors": self.error_count,
                "warnings": self.warning_count,
            },
            "findings": [f.to_dict() for f in self.findings],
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
class BudgetReport:
    source: str
    tools: list[ToolCost] = field(default_factory=list)
    server_totals: dict[str, int] = field(default_factory=dict)
    total_tokens: int = 0
    max_tokens: int | None = None
    max_desc_tokens: int = 300
    findings: list[Finding] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING)

    def exit_code(self, strict: bool = False) -> int:
        if self.error_count > 0:
            return 1
        if strict and self.warning_count > 0:
            return 2
        return 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "tool_count": len(self.tools),
            "total_tokens": self.total_tokens,
            "max_tokens": self.max_tokens,
            "max_desc_tokens": self.max_desc_tokens,
            "server_totals": self.server_totals,
            "tools": [t.to_dict() for t in self.tools],
            "summary": {
                "errors": self.error_count,
                "warnings": self.warning_count,
            },
            "findings": [f.to_dict() for f in self.findings],
        }
