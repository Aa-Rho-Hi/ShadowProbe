# ShadowProbe

ShadowProbe is a research-grade autonomous vulnerability discovery system for analyzing software repositories with a hybrid security pipeline. The platform combines repository acquisition, static analysis, LLM-based semantic reasoning, attack simulation, contextual risk scoring, and report generation.

## Step 1 Status

Step 1 establishes the package boundaries and base configuration files required for the later implementation steps.

Created in this step:

- top-level module layout for each pipeline stage,
- base configuration object in `core/config.py`,
- pipeline controller boundary in `core/pipeline_controller.py`,
- runtime data and report directories,
- dependency manifest for the planned stack.

## Planned Workflow

1. Accept a repository URL
2. Clone the repository into a managed workspace
3. Run Bandit and Semgrep
4. Extract suspicious code segments
5. Analyze findings with an LLM
6. Simulate exploitation paths
7. Compute contextual risk scores
8. Generate JSON and Markdown reports

## Project Structure

```text
ShadowProbe/
├── src/
├── core/
│   ├── config.py
│   └── pipeline_controller.py
├── repo_acquisition/
│   └── clone_repository.py
├── static_analysis/
│   ├── bandit_scanner.py
│   └── semgrep_scanner.py
├── ai_analysis/
│   ├── llm_reasoner.py
│   └── vulnerability_classifier.py
├── attack_simulation/
│   └── exploit_simulator.py
├── risk_engine/
│   └── risk_prioritization.py
├── reporting/
│   ├── report_generator.py
│   └── markdown_formatter.py
├── api/
│   └── server.py
├── data/
├── reports/
├── requirements.txt
└── README.md
```
