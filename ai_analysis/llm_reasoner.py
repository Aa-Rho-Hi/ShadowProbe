"""LLM-assisted semantic reasoning for ShadowProbe."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Any

from openai import OpenAI

from static_analysis.bandit_scanner import StaticFinding


@dataclass(slots=True)
class AIAnalysisResult:
    """Semantic assessment of a static analysis finding."""

    rule_id: str
    file_path: str
    likely_vulnerable: bool
    ai_confidence: float
    reasoning: str
    exploitability: str
    vulnerability_type: str
    impact: str
    remediation: str
    attack_scenario: str
    llm_used: bool
    vulnerable_snippet: str


def _extract_code_snippet(repository_path: Path, finding: StaticFinding, context_lines: int = 8) -> str:
    target_file = Path(finding.file_path)
    if not target_file.is_absolute():
        target_file = repository_path / target_file

    try:
        lines = target_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return finding.code

    start = max(0, finding.line_start - context_lines - 1)
    end = min(len(lines), finding.line_end + context_lines)
    snippet = []
    for line_number in range(start, end):
        snippet.append(f"{line_number + 1}: {lines[line_number]}")
    return "\n".join(snippet).strip()


def _heuristic_reasoning(repository_path: Path, finding: StaticFinding) -> AIAnalysisResult:
    snippet = _extract_code_snippet(repository_path, finding)
    severe = finding.severity.upper() in {"HIGH", "ERROR"}
    exploitable = "high" if severe else "medium"
    return AIAnalysisResult(
        rule_id=finding.rule_id,
        file_path=finding.file_path,
        likely_vulnerable=True,
        ai_confidence=0.65 if severe else 0.5,
        reasoning=(
            "LLM fallback mode used because no OpenAI API key is configured. "
            "The issue remains suspicious based on static analysis severity, "
            "message content, and surrounding code context."
        ),
        exploitability=exploitable,
        vulnerability_type=finding.title,
        impact="Potential compromise of confidentiality, integrity, or availability depending on reachability.",
        remediation="Review the sink, validate untrusted input, and replace unsafe primitives with safer alternatives.",
        attack_scenario="An attacker supplies crafted input that reaches the flagged code path and triggers the unsafe behavior.",
        llm_used=False,
        vulnerable_snippet=snippet,
    )


def _llm_reasoning(
    repository_path: Path,
    finding: StaticFinding,
    api_key: str,
    model: str,
) -> AIAnalysisResult:
    snippet = _extract_code_snippet(repository_path, finding)
    client = OpenAI(api_key=api_key)
    prompt = {
        "tool": finding.tool,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "message": finding.message,
        "file_path": finding.file_path,
        "line_start": finding.line_start,
        "line_end": finding.line_end,
        "code": snippet,
    }
    response = client.responses.create(
        model=model,
        input=[
            {
                "role": "system",
                "content": (
                    "You are a senior application security engineer. "
                    "Assess whether the flagged code is likely exploitable in real application context. "
                    "Be conservative with false positives. Return strict JSON with keys: "
                    "likely_vulnerable, ai_confidence, exploitability, vulnerability_type, "
                    "reasoning, impact, remediation, attack_scenario."
                ),
            },
            {"role": "user", "content": json.dumps(prompt)},
        ],
    )

    raw_text = getattr(response, "output_text", "").strip()
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError:
        return _heuristic_reasoning(repository_path, finding)

    return AIAnalysisResult(
        rule_id=finding.rule_id,
        file_path=finding.file_path,
        likely_vulnerable=bool(parsed.get("likely_vulnerable", True)),
        ai_confidence=float(parsed.get("ai_confidence", 0.5)),
        reasoning=str(parsed.get("reasoning", "")),
        exploitability=str(parsed.get("exploitability", "medium")).lower(),
        vulnerability_type=str(parsed.get("vulnerability_type", finding.title)),
        impact=str(parsed.get("impact", "")),
        remediation=str(parsed.get("remediation", "")),
        attack_scenario=str(parsed.get("attack_scenario", "")),
        llm_used=True,
        vulnerable_snippet=snippet,
    )


def _finding_rank(finding: StaticFinding) -> tuple[int, int]:
    severity_rank = {"ERROR": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(finding.severity.upper(), 1)
    tool_rank = {"semgrep": 3, "bandit": 2, "heuristic": 1}.get(finding.tool, 1)
    return (severity_rank, tool_rank)


def analyze_findings_with_llm(
    repository_path: Path,
    findings: list[StaticFinding],
    api_key: str,
    model: str,
    max_findings: int = 40,
    progress_callback: Any | None = None,
) -> list[AIAnalysisResult]:
    """Semantically analyze suspicious findings with an LLM.

    The controller calls this after static analysis so AI reasoning remains a
    second-stage validator and explainer rather than a blind whole-repo model
    scan.
    """

    analyses: list[AIAnalysisResult] = []
    ranked_findings = sorted(findings, key=_finding_rank, reverse=True)
    llm_candidates = {
        (finding.rule_id, finding.file_path, finding.line_start, finding.line_end)
        for finding in ranked_findings[:max_findings]
    }

    total = len(findings) or 1
    for index, finding in enumerate(findings, start=1):
        if progress_callback is not None:
            progress_callback(
                "ai_analysis",
                f"Assessing finding {index} of {len(findings)} with semantic reasoning.",
                55 + int((index / total) * 20),
            )

        finding_key = (finding.rule_id, finding.file_path, finding.line_start, finding.line_end)
        should_use_llm = bool(api_key) and finding_key in llm_candidates
        if api_key:
            try:
                if should_use_llm:
                    analyses.append(_llm_reasoning(repository_path, finding, api_key, model))
                    continue
            except Exception:
                pass
        if api_key and not should_use_llm:
            fallback = _heuristic_reasoning(repository_path, finding)
            fallback.reasoning = (
                "Finding was scored below the current LLM candidate threshold, so heuristic "
                "triage was used to preserve responsiveness."
            )
            analyses.append(fallback)
            continue
        if api_key:
            try:
                analyses.append(_llm_reasoning(repository_path, finding, api_key, model))
                continue
            except Exception:
                pass
        analyses.append(_heuristic_reasoning(repository_path, finding))
    return analyses


def serialize_ai_result(result: AIAnalysisResult) -> dict[str, Any]:
    """Convert AI results into report-friendly dictionaries."""

    return asdict(result)
