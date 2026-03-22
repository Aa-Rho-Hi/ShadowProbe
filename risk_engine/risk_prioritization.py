"""Risk prioritization for ShadowProbe."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from ai_analysis.llm_reasoner import AIAnalysisResult
from static_analysis.bandit_scanner import StaticFinding


SEVERITY_BASE_SCORE = {"LOW": 25, "MEDIUM": 50, "HIGH": 75, "CRITICAL": 90, "ERROR": 75}
EXPLOITABILITY_BONUS = {"low": 5, "medium": 15, "high": 25}


@dataclass(slots=True)
class PrioritizedFinding:
    """Final enriched vulnerability record."""

    tool: str
    rule_id: str
    title: str
    file_path: str
    severity: str
    confidence: str
    message: str
    line_start: int
    line_end: int
    ai_reasoning: str
    ai_confidence: float
    likely_vulnerable: bool
    exploitability: str
    vulnerability_type: str
    impact: str
    remediation: str
    attack_scenario: str
    llm_used: bool
    risk_score: int
    risk_level: str
    vulnerable_snippet: str


def _score_to_level(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 45:
        return "medium"
    return "low"


def prioritize_findings(
    findings: list[StaticFinding],
    analyses: list[AIAnalysisResult],
) -> list[PrioritizedFinding]:
    """Assign contextual risk to each finding.

    The score intentionally blends deterministic severity with LLM-informed
    exploitability so obviously dangerous findings surface first.
    """

    analysis_map = {(item.rule_id, item.file_path): item for item in analyses}
    prioritized: list[PrioritizedFinding] = []

    for finding in findings:
        analysis = analysis_map.get((finding.rule_id, finding.file_path))
        ai_confidence = analysis.ai_confidence if analysis else 0.5
        exploitability = analysis.exploitability if analysis else "medium"
        likely_vulnerable = analysis.likely_vulnerable if analysis else True

        score = SEVERITY_BASE_SCORE.get(finding.severity.upper(), 40)
        score += EXPLOITABILITY_BONUS.get(exploitability, 10)
        score += int(ai_confidence * 10)
        if likely_vulnerable:
            score += 5
        score = max(0, min(score, 100))

        prioritized.append(
            PrioritizedFinding(
                tool=finding.tool,
                rule_id=finding.rule_id,
                title=finding.title,
                file_path=finding.file_path,
                severity=finding.severity,
                confidence=finding.confidence,
                message=finding.message,
                line_start=finding.line_start,
                line_end=finding.line_end,
                ai_reasoning=analysis.reasoning if analysis else "",
                ai_confidence=ai_confidence,
                likely_vulnerable=likely_vulnerable,
                exploitability=exploitability,
                vulnerability_type=analysis.vulnerability_type if analysis else finding.title,
                impact=analysis.impact if analysis else "",
                remediation=analysis.remediation if analysis else "",
                attack_scenario=analysis.attack_scenario if analysis else "",
                llm_used=analysis.llm_used if analysis else False,
                risk_score=score,
                risk_level=_score_to_level(score),
                vulnerable_snippet=analysis.vulnerable_snippet if analysis else finding.code,
            )
        )

    return sorted(prioritized, key=lambda item: item.risk_score, reverse=True)


def serialize_prioritized_finding(finding: PrioritizedFinding) -> dict[str, Any]:
    """Convert prioritized findings into report-ready dictionaries."""

    return asdict(finding)
