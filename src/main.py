"""CLI entrypoint for the ShadowProbe pipeline."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys


PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.config import DEFAULT_CONFIG, ShadowProbeConfig
from core.pipeline_controller import PipelineController


def build_argument_parser() -> argparse.ArgumentParser:
    """Create the CLI interface for pipeline execution."""

    parser = argparse.ArgumentParser(
        description=(
            "ShadowProbe analyzes a source repository with Bandit, Semgrep, "
            "LLM-assisted reasoning, and contextual risk scoring."
        )
    )
    parser.add_argument("repository_url", help="GitHub repository URL to analyze.")
    parser.add_argument(
        "--openai-model",
        default=DEFAULT_CONFIG.openai_model,
        help="OpenAI model used for semantic security analysis.",
    )
    parser.add_argument(
        "--report-dir",
        default=str(DEFAULT_CONFIG.report_output_dir),
        help="Directory where JSON and Markdown reports will be written.",
    )
    return parser


def build_runtime_config(args: argparse.Namespace) -> ShadowProbeConfig:
    """Map CLI arguments onto the central configuration object."""

    return ShadowProbeConfig(
        openai_api_key=DEFAULT_CONFIG.openai_api_key,
        repository_workspace=DEFAULT_CONFIG.repository_workspace,
        report_output_dir=Path(args.report_dir),
        openai_model=args.openai_model,
        semgrep_config=DEFAULT_CONFIG.semgrep_config,
        bandit_confidence_threshold=DEFAULT_CONFIG.bandit_confidence_threshold,
        bandit_severity_threshold=DEFAULT_CONFIG.bandit_severity_threshold,
        llm_max_findings=DEFAULT_CONFIG.llm_max_findings,
    )


def main() -> int:
    """Parse CLI input and execute the pipeline controller."""

    parser = build_argument_parser()
    args = parser.parse_args()
    controller = PipelineController(config=build_runtime_config(args))

    try:
        result = controller.run(args.repository_url)
    except Exception as exc:
        print(f"[ShadowProbe] Pipeline failed: {exc}", file=sys.stderr)
        return 1

    print("[ShadowProbe] Analysis complete")
    print(f"Repository: {result['repository']['url']}")
    print(f"Local path: {result['repository']['local_path']}")
    print(f"Source files detected: {result['repository_profile']['source_files']}")
    print(f"Bandit findings: {result['counts']['bandit_findings']}")
    print(f"Semgrep findings: {result['counts']['semgrep_findings']}")
    print(f"Heuristic findings: {result['counts']['heuristic_findings']}")
    print(f"Total prioritized findings: {result['counts']['total_findings']}")
    for note in result["repository_profile"]["notes"]:
        print(f"Note: {note}")
    print(f"JSON report: {result['json_report_path']}")
    print(f"Markdown report: {result['markdown_report_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
