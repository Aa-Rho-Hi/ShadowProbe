"""Semgrep scanner integration for ShadowProbe."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys

from static_analysis.bandit_scanner import StaticFinding


def _resolve_semgrep_command() -> list[str] | None:
    """Find a usable Semgrep command without depending on shell PATH."""

    direct_binary = shutil.which("semgrep")
    if direct_binary:
        return [direct_binary]

    venv_binary = Path(__file__).resolve().parent.parent / "venv" / "bin" / "semgrep"
    if venv_binary.exists():
        return [str(venv_binary)]

    python_module = [sys.executable, "-m", "semgrep"]
    completed = subprocess.run(python_module + ["--version"], capture_output=True, text=True, check=False)
    if completed.returncode == 0:
        return python_module

    return None


def run_semgrep_scan(repository_path: Path, config: str = "auto") -> list[StaticFinding]:
    """Run Semgrep and normalize multi-language findings.

    Semgrep expands ShadowProbe beyond Python-specific analysis by detecting
    insecure patterns across many languages and frameworks.
    """

    semgrep_command = _resolve_semgrep_command()
    if semgrep_command is None:
        return []

    command = semgrep_command + [
        "scan",
        "--config",
        config,
        "--json",
        "--metrics",
        "off",
        str(repository_path),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    payload = completed.stdout.strip()
    if not payload:
        return []

    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError:
        return []

    findings: list[StaticFinding] = []
    for result in parsed.get("results", []):
        extra = result.get("extra", {})
        metadata = extra.get("metadata", {})
        severity = str(extra.get("severity", metadata.get("severity", "MEDIUM"))).upper()
        findings.append(
            StaticFinding(
                tool="semgrep",
                rule_id=str(result.get("check_id", "SEMGREP")),
                title=str(metadata.get("shortDescription", result.get("check_id", "Semgrep finding"))),
                severity=severity,
                confidence="MEDIUM",
                file_path=str(result.get("path", "")),
                line_start=int(result.get("start", {}).get("line", 1)),
                line_end=int(result.get("end", {}).get("line", result.get("start", {}).get("line", 1))),
                code=str(extra.get("lines", "")).strip(),
                message=str(extra.get("message", "")),
                metadata={"metadata": metadata},
            )
        )

    return findings
