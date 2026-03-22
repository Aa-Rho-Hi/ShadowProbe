"""Bandit scanner integration for ShadowProbe."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any


SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
CONFIDENCE_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


@dataclass(slots=True)
class StaticFinding:
    """Normalized representation of a static analysis finding."""

    tool: str
    rule_id: str
    title: str
    severity: str
    confidence: str
    file_path: str
    line_start: int
    line_end: int
    code: str
    message: str
    metadata: dict[str, Any]


def _passes_threshold(value: str, threshold: str, order: dict[str, int]) -> bool:
    return order.get(value.upper(), 0) >= order.get(threshold.upper(), 0)


def _resolve_bandit_command() -> list[str] | None:
    """Find a usable Bandit command without relying on ambient shell PATH."""

    direct_binary = shutil.which("bandit")
    if direct_binary:
        return [direct_binary]

    venv_binary = Path(__file__).resolve().parent.parent / "venv" / "bin" / "bandit"
    if venv_binary.exists():
        return [str(venv_binary)]

    python_module = [sys.executable, "-m", "bandit"]
    completed = subprocess.run(python_module + ["--version"], capture_output=True, text=True, check=False)
    if completed.returncode == 0:
        return python_module

    return None


def run_bandit_scan(
    repository_path: Path,
    severity_threshold: str = "medium",
    confidence_threshold: str = "medium",
) -> list[StaticFinding]:
    """Run Bandit recursively and normalize its findings.

    Bandit is used for Python-specific issue discovery. Its output is converted
    into a shared finding shape so later pipeline stages can reason over Bandit
    and Semgrep results uniformly.
    """

    bandit_command = _resolve_bandit_command()
    if bandit_command is None:
        return []

    command = bandit_command + ["-r", str(repository_path), "-f", "json", "-q"]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    payload = completed.stdout.strip()
    if not payload:
        return []

    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError:
        return []

    findings: list[StaticFinding] = []
    for issue in parsed.get("results", []):
        severity = str(issue.get("issue_severity", "LOW")).upper()
        confidence = str(issue.get("issue_confidence", "LOW")).upper()
        if not _passes_threshold(severity, severity_threshold, SEVERITY_ORDER):
            continue
        if not _passes_threshold(confidence, confidence_threshold, CONFIDENCE_ORDER):
            continue

        findings.append(
            StaticFinding(
                tool="bandit",
                rule_id=str(issue.get("test_id", "BANDIT")),
                title=str(issue.get("test_name", "Bandit finding")),
                severity=severity,
                confidence=confidence,
                file_path=str(issue.get("filename", "")),
                line_start=int(issue.get("line_number", 1)),
                line_end=int(issue.get("line_range", [issue.get("line_number", 1)])[-1]),
                code=str(issue.get("code", "")).strip(),
                message=str(issue.get("issue_text", "")),
                metadata={"more_info": issue.get("more_info", "")},
            )
        )

    return findings
