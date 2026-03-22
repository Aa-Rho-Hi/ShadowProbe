"""Structured report generation for ShadowProbe."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict
import json
from pathlib import Path
from typing import Any

from core.repository_profile import RepositoryProfile, serialize_repository_profile
from reporting.markdown_formatter import format_markdown_report
from risk_engine.risk_prioritization import PrioritizedFinding


def build_report_payload(
    repository_url: str,
    local_path: Path,
    repository_profile: RepositoryProfile,
    findings: list[PrioritizedFinding],
) -> dict[str, Any]:
    """Build the report payload before serialization."""

    level_counts = Counter(item.risk_level for item in findings)
    return {
        "repository": {
            "url": repository_url,
            "local_path": str(local_path),
        },
        "repository_profile": serialize_repository_profile(repository_profile),
        "summary": {
            "total_findings": len(findings),
            "by_level": dict(level_counts),
        },
        "findings": [asdict(item) for item in findings],
    }


def generate_report_files(
    repository_url: str,
    local_path: Path,
    repository_profile: RepositoryProfile,
    findings: list[PrioritizedFinding],
    output_directory: Path,
) -> dict[str, Any]:
    """Write JSON and Markdown report artifacts to disk."""

    output_directory.mkdir(parents=True, exist_ok=True)
    repo_slug = Path(str(local_path)).name
    payload = build_report_payload(repository_url, local_path, repository_profile, findings)

    json_path = output_directory / f"{repo_slug}_report.json"
    markdown_path = output_directory / f"{repo_slug}_report.md"

    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    markdown_path.write_text(format_markdown_report(payload), encoding="utf-8")

    return {
        "report": payload,
        "json_report_path": str(json_path),
        "markdown_report_path": str(markdown_path),
    }
