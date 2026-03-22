"""Pipeline orchestration for ShadowProbe."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ai_analysis.vulnerability_classifier import extract_suspicious_code_patterns
from ai_analysis.llm_reasoner import analyze_findings_with_llm
from core.config import ShadowProbeConfig
from core.repository_profile import profile_repository, serialize_repository_profile
from repo_acquisition.clone_repository import clone_repository
from reporting.report_generator import generate_report_files
from risk_engine.risk_prioritization import prioritize_findings
from static_analysis.bandit_scanner import run_bandit_scan
from static_analysis.semgrep_scanner import run_semgrep_scan


@dataclass(slots=True)
class PipelineController:
    """Coordinates repository analysis across all modules."""

    config: ShadowProbeConfig

    @staticmethod
    def _deduplicate_findings(findings: list) -> list:
        """Collapse exact duplicates emitted by different matching paths."""

        deduped: list = []
        seen: set[tuple[str, str, str, int, int]] = set()
        for finding in findings:
            key = (
                finding.rule_id,
                finding.file_path,
                finding.message,
                finding.line_start,
                finding.line_end,
            )
            if key in seen:
                continue
            seen.add(key)
            deduped.append(finding)
        return deduped

    def run(
        self,
        repository_url: str,
        progress_callback: Callable[[str, str, int], None] | None = None,
    ) -> dict:
        """Execute the end-to-end vulnerability discovery workflow."""

        self.config.ensure_directories()
        if progress_callback:
            progress_callback("cloning", "Cloning or reusing repository checkout.", 5)

        clone_result = clone_repository(repository_url, self.config.repository_workspace)
        if progress_callback:
            progress_callback("profiling", "Profiling repository contents and language mix.", 15)
        repository_profile = profile_repository(clone_result.local_path)

        if progress_callback:
            progress_callback("bandit", "Running Bandit on Python code.", 25)
        bandit_findings = run_bandit_scan(
            clone_result.local_path,
            severity_threshold=self.config.bandit_severity_threshold,
            confidence_threshold=self.config.bandit_confidence_threshold,
        )
        if progress_callback:
            progress_callback("semgrep", "Running Semgrep with local multi-language rules.", 35)
        semgrep_findings = run_semgrep_scan(
            clone_result.local_path,
            config=self.config.semgrep_config,
        )
        if progress_callback:
            progress_callback("heuristics", "Extracting suspicious code patterns heuristically.", 48)
        heuristic_findings = extract_suspicious_code_patterns(clone_result.local_path)
        static_findings = self._deduplicate_findings(
            bandit_findings + semgrep_findings + heuristic_findings
        )

        if progress_callback:
            progress_callback(
                "ai_analysis",
                f"Analyzing {len(static_findings)} findings with semantic reasoning.",
                55,
            )
        ai_analyses = analyze_findings_with_llm(
            clone_result.local_path,
            static_findings,
            api_key=self.config.openai_api_key,
            model=self.config.openai_model,
            max_findings=self.config.llm_max_findings,
            progress_callback=progress_callback,
        )
        if progress_callback:
            progress_callback("risk_scoring", "Scoring exploitability and contextual risk.", 82)
        prioritized_findings = prioritize_findings(static_findings, ai_analyses)

        if progress_callback:
            progress_callback("reporting", "Writing JSON and Markdown reports.", 92)
        report_bundle = generate_report_files(
            repository_url=repository_url,
            local_path=clone_result.local_path,
            repository_profile=repository_profile,
            findings=prioritized_findings,
            output_directory=self.config.report_output_dir,
        )

        return {
            "repository": {
                "url": repository_url,
                "local_path": str(clone_result.local_path),
                "reused_existing_checkout": clone_result.reused_existing_checkout,
            },
            "ai": {
                "model": self.config.openai_model,
                "llm_enabled": bool(self.config.openai_api_key),
                "llm_max_findings": self.config.llm_max_findings,
            },
            "repository_profile": serialize_repository_profile(repository_profile),
            "counts": {
                "bandit_findings": len(bandit_findings),
                "semgrep_findings": len(semgrep_findings),
                "heuristic_findings": len(heuristic_findings),
                "total_findings": len(prioritized_findings),
            },
            "report": report_bundle["report"],
            "json_report_path": report_bundle["json_report_path"],
            "markdown_report_path": report_bundle["markdown_report_path"],
        }
