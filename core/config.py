"""Base configuration objects for ShadowProbe.

Step 1 defines the configuration surface used by the later pipeline
components. Concrete runtime behavior is implemented in later steps.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import os


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
REPORTS_DIR = PROJECT_ROOT / "reports"
RULES_DIR = PROJECT_ROOT / "rules"


@dataclass(slots=True)
class ShadowProbeConfig:
    """Central application configuration.

    Keeping configuration in one place prevents security-sensitive values such
    as API keys and repository storage paths from being hardcoded throughout
    the pipeline.
    """

    openai_api_key: str = field(default_factory=lambda: os.getenv("OPENAI_API_KEY", ""))
    repository_workspace: Path = field(default_factory=lambda: DATA_DIR / "repositories")
    report_output_dir: Path = field(default_factory=lambda: REPORTS_DIR)
    openai_model: str = field(default_factory=lambda: os.getenv("SHADOWPROBE_OPENAI_MODEL", "gpt-4.1-mini"))
    semgrep_config: str = field(
        default_factory=lambda: os.getenv("SHADOWPROBE_SEMGREP_CONFIG", str(RULES_DIR / "semgrep_rules.yml"))
    )
    bandit_confidence_threshold: str = field(
        default_factory=lambda: os.getenv("SHADOWPROBE_BANDIT_CONFIDENCE", "medium")
    )
    bandit_severity_threshold: str = field(
        default_factory=lambda: os.getenv("SHADOWPROBE_BANDIT_SEVERITY", "medium")
    )
    llm_max_findings: int = field(default_factory=lambda: int(os.getenv("SHADOWPROBE_LLM_MAX_FINDINGS", "40")))

    def ensure_directories(self) -> None:
        """Create runtime directories before analysis starts."""

        self.repository_workspace.mkdir(parents=True, exist_ok=True)
        self.report_output_dir.mkdir(parents=True, exist_ok=True)


DEFAULT_CONFIG = ShadowProbeConfig()
