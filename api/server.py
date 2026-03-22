"""Flask UI and API server for ShadowProbe."""

from __future__ import annotations

from html import escape
import json
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from flask import Flask, Response, jsonify, redirect, render_template, request, url_for

from api.job_manager import JobManager
from core.config import DEFAULT_CONFIG, ShadowProbeConfig
from core.pipeline_controller import PipelineController


def create_app(config: ShadowProbeConfig | None = None) -> Flask:
    """Build the Flask app for interactive ShadowProbe scans."""

    app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
    )
    runtime_config = config or DEFAULT_CONFIG
    job_manager = JobManager()

    @app.get("/")
    def index() -> str:
        """Render the scan submission form."""

        recent_reports: list[dict[str, str]] = []
        for report_path in sorted(runtime_config.report_output_dir.glob("*_report.json"), reverse=True)[:8]:
            try:
                payload = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            recent_reports.append(
                {
                    "name": report_path.stem,
                    "repository_url": str(payload.get("repository", {}).get("url", "Unknown repository")),
                    "json_path": str(report_path),
                    "markdown_name": report_path.with_suffix(".md").name,
                }
            )

        return render_template(
            "index.html",
            default_model=runtime_config.openai_model,
            recent_reports=recent_reports,
        )

    @app.post("/scan")
    def scan_repository() -> str | Response:
        """Run the pipeline for a submitted repository and render results."""

        repository_url = request.form.get("repository_url", "").strip()
        openai_model = request.form.get("openai_model", runtime_config.openai_model).strip()
        if not repository_url:
            return render_template(
                "index.html",
                default_model=openai_model,
                error_message="Repository URL is required.",
            )

        controller = PipelineController(
            config=ShadowProbeConfig(
                openai_api_key=runtime_config.openai_api_key,
                repository_workspace=runtime_config.repository_workspace,
                report_output_dir=runtime_config.report_output_dir,
                openai_model=openai_model or runtime_config.openai_model,
                semgrep_config=runtime_config.semgrep_config,
                bandit_confidence_threshold=runtime_config.bandit_confidence_threshold,
                bandit_severity_threshold=runtime_config.bandit_severity_threshold,
                llm_max_findings=runtime_config.llm_max_findings,
            )
        )

        try:
            result = controller.run(repository_url)
        except Exception as exc:
            return render_template(
                "index.html",
                default_model=openai_model,
                repository_url=repository_url,
                error_message=f"Pipeline failed: {escape(str(exc))}",
            )

        return render_template("report.html", result=result)

    @app.post("/api/scan")
    def api_scan_repository() -> Response:
        """Run the pipeline and return a JSON response for programmatic clients."""

        payload = request.get_json(silent=True) or {}
        repository_url = str(payload.get("repository_url", "")).strip()
        if not repository_url:
            return jsonify({"error": "repository_url is required"}), 400

        controller = PipelineController(
            config=ShadowProbeConfig(
                openai_api_key=runtime_config.openai_api_key,
                repository_workspace=runtime_config.repository_workspace,
                report_output_dir=runtime_config.report_output_dir,
                openai_model=str(payload.get("openai_model", runtime_config.openai_model)).strip() or runtime_config.openai_model,
                semgrep_config=runtime_config.semgrep_config,
                bandit_confidence_threshold=runtime_config.bandit_confidence_threshold,
                bandit_severity_threshold=runtime_config.bandit_severity_threshold,
                llm_max_findings=runtime_config.llm_max_findings,
            )
        )
        try:
            result = controller.run(repository_url)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 500
        return jsonify(result)

    @app.post("/api/jobs")
    def create_scan_job() -> Response:
        """Create an asynchronous scan job."""

        payload = request.get_json(silent=True) or {}
        repository_url = str(payload.get("repository_url", "")).strip()
        openai_model = str(payload.get("openai_model", runtime_config.openai_model)).strip()
        if not repository_url:
            return jsonify({"error": "repository_url is required"}), 400

        controller = PipelineController(
            config=ShadowProbeConfig(
                openai_api_key=runtime_config.openai_api_key,
                repository_workspace=runtime_config.repository_workspace,
                report_output_dir=runtime_config.report_output_dir,
                openai_model=openai_model or runtime_config.openai_model,
                semgrep_config=runtime_config.semgrep_config,
                bandit_confidence_threshold=runtime_config.bandit_confidence_threshold,
                bandit_severity_threshold=runtime_config.bandit_severity_threshold,
                llm_max_findings=runtime_config.llm_max_findings,
            )
        )
        job = job_manager.create_job(repository_url)

        def task(progress_callback):
            return controller.run(repository_url, progress_callback=progress_callback)

        job_manager.submit(job, task)
        return jsonify({"job_id": job.job_id, "status": job.status}), 202

    @app.get("/api/jobs/<job_id>")
    def get_scan_job(job_id: str) -> Response:
        """Return current job status and final result when available."""

        job = job_manager.get_job(job_id)
        if job is None:
            return jsonify({"error": "job not found"}), 404
        return jsonify(
            {
                "job_id": job.job_id,
                "status": job.status,
                "repository_url": job.repository_url,
                "created_at": job.created_at,
                "updated_at": job.updated_at,
                "progress": job.progress,
                "stage": job.stage,
                "message": job.message,
                "events": job.events[-10:],
                "result": job.result,
                "error": job.error,
            }
        )

    @app.get("/api/reports/recent")
    def recent_reports() -> Response:
        """Return the newest generated reports for the dashboard."""

        reports: list[dict[str, str]] = []
        for report_path in sorted(runtime_config.report_output_dir.glob("*_report.json"), reverse=True)[:8]:
            try:
                payload = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            reports.append(
                {
                    "name": report_path.stem,
                    "repository_url": str(payload.get("repository", {}).get("url", "Unknown repository")),
                    "json_path": str(report_path),
                    "markdown_name": report_path.with_suffix(".md").name,
                }
            )
        return jsonify({"reports": reports})

    @app.get("/reports/latest")
    def latest_report_redirect() -> Response:
        """Redirect to the newest generated Markdown report if available."""

        report_files = sorted(runtime_config.report_output_dir.glob("*_report.md"))
        if not report_files:
            return redirect(url_for("index"))
        latest = report_files[-1]
        return redirect(url_for("view_report_file", report_name=latest.name))

    @app.get("/reports/<path:report_name>")
    def view_report_file(report_name: str) -> Response:
        """Serve generated Markdown reports as plain text."""

        report_path = runtime_config.report_output_dir / report_name
        if not report_path.exists() or not report_path.is_file():
            return Response("Report not found.", status=404, mimetype="text/plain")
        return Response(report_path.read_text(encoding="utf-8"), mimetype="text/markdown")

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
