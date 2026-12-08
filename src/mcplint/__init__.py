"""Zero-dependency CLI linter and token-budget auditor for MCP server configs."""

from __future__ import annotations

from mcplint.core import (
    BudgetReport,
    CheckResult,
    Finding,
    Severity,
    ToolCost,
    analyze_budget_data,
    analyze_budget_file,
    check_configs,
    discover_configs,
    estimate_tokens,
)

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "BudgetReport",
    "CheckResult",
    "Finding",
    "Severity",
    "ToolCost",
    "analyze_budget_data",
    "analyze_budget_file",
    "check_configs",
    "discover_configs",
    "estimate_tokens",
]
