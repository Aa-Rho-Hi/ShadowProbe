"""Markdown formatting helpers for ShadowProbe reports."""

from __future__ import annotations


def format_markdown_report(report: dict) -> str:
    """Render a compact Markdown report for analysts and developers."""

    lines = [
        f"# ShadowProbe Report: {report['repository']['url']}",
        "",
        "## Summary",
        "",
        f"- Local path: `{report['repository']['local_path']}`",
        f"- Source files detected: {report['repository_profile']['source_files']}",
        f"- Total files inspected: {report['repository_profile']['total_files']}",
        f"- Total findings: {report['summary']['total_findings']}",
        f"- Critical: {report['summary']['by_level'].get('critical', 0)}",
        f"- High: {report['summary']['by_level'].get('high', 0)}",
        f"- Medium: {report['summary']['by_level'].get('medium', 0)}",
        f"- Low: {report['summary']['by_level'].get('low', 0)}",
        "",
    ]

    if report["repository_profile"]["languages"]:
        lines.extend(["## Repository Profile", ""])
        for language, count in sorted(report["repository_profile"]["languages"].items()):
            lines.append(f"- {language}: {count}")
        lines.append("")

    for note in report["repository_profile"]["notes"]:
        lines.append(f"> Note: {note}")
        lines.append("")

    lines.extend(["## Findings", ""])

    for finding in report["findings"]:
        lines.extend(
            [
                f"### {finding['title']} ({finding['tool']}:{finding['rule_id']})",
                "",
                f"- Severity: {finding['severity']}",
                f"- Risk level: {finding['risk_level']}",
                f"- Risk score: {finding['risk_score']}",
                f"- File: `{finding['file_path']}:{finding['line_start']}`",
                f"- Message: {finding['message']}",
                f"- AI confidence: {finding['ai_confidence']}",
                f"- LLM used: {finding['llm_used']}",
                f"- Vulnerability type: {finding['vulnerability_type']}",
                "",
                "Reasoning:",
                finding["ai_reasoning"] or "No AI reasoning available.",
                "",
                "Impact:",
                finding["impact"] or "No impact assessment available.",
                "",
                "Remediation:",
                finding["remediation"] or "No remediation guidance available.",
                "",
                "Attack scenario:",
                finding["attack_scenario"] or "No attack scenario available.",
                "",
                "```text",
                finding["vulnerable_snippet"],
                "```",
                "",
            ]
        )

    return "\n".join(lines)
