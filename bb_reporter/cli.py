from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path
from shutil import copy2

import typer

from bb_core import get_logger, settings

from .models import ReportInput, VULN_DEFAULTS
from .renderer import ReportRenderer
from .webhook import notify_sync

logger = get_logger(__name__)

app = typer.Typer(help="Generate vulnerability reports")


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower())
    return slug.strip("-") or "report"


def _read_text(value: str | None, file: Path | None, default: str = "") -> str:
    if file:
        return file.read_text(encoding="utf-8")
    if value:
        return value
    return default


def _collect_defaults(template: str) -> dict[str, str]:
    return VULN_DEFAULTS.get(template.lower(), {})


def _copy_attachments(sources: list[Path], report_dir: Path) -> list[str]:
    copied: list[str] = []
    if not sources:
        return copied
    attachments_dir = report_dir / "attachments"
    attachments_dir.mkdir(parents=True, exist_ok=True)
    for src in sources:
        if not src.exists():
            logger.warning("Attachment not found: %s", src)
            continue
        dest = attachments_dir / src.name
        copy2(src, dest)
        copied.append(str(dest.relative_to(report_dir)))
    return copied


@app.command()
def create(
    template: str = typer.Option("generic", "--template", "-t"),
    target: str = typer.Option(..., "--target", help="Target URL or scope"),
    title: str = typer.Option(..., "--title"),
    impact: str | None = typer.Option(None, "--impact"),
    summary: str | None = typer.Option(None, "--summary"),
    severity: str | None = typer.Option(None, "--severity"),
    steps: str | None = typer.Option(None, "--steps"),
    steps_file: Path | None = typer.Option(None, "--steps-file"),
    poc: str | None = typer.Option(None, "--poc"),
    poc_file: Path | None = typer.Option(None, "--poc-file"),
    remediation: str | None = typer.Option(None, "--remediation"),
    remediation_file: Path | None = typer.Option(None, "--remediation-file"),
    request_file: Path | None = typer.Option(None, "--request-file"),
    response_file: Path | None = typer.Option(None, "--response-file"),
    references: str | None = typer.Option(None, "--references"),
    program: str | None = typer.Option(None, "--program"),
    attachments: list[Path] | None = typer.Option(None, "--attachments", "-a", help="Files to bundle with the report"),
    metadata: str = typer.Option("{}", "--metadata", help="JSON metadata"),
    output_dir: Path = typer.Option(Path("reports"), "--out"),
    notify: bool = typer.Option(False, "--notify/--no-notify", help="Send Discord webhook"),
) -> None:
    """Generate Markdown/JSON/PDF reports from structured input."""

    defaults = _collect_defaults(template)
    try:
        metadata_dict = json.loads(metadata)
    except json.JSONDecodeError as exc:
        raise typer.BadParameter(f"Invalid metadata JSON: {exc}") from exc
    if not isinstance(metadata_dict, dict):
        raise typer.BadParameter("metadata must be a JSON object")
    payload = ReportInput(
        title=title,
        target=target,
        vulnerability_type=template.upper(),
        summary=_read_text(summary, None, defaults.get("summary", "")),
        impact=impact or defaults.get("impact", "Impact TBD."),
        severity=(severity or defaults.get("severity", "medium")).lower(),
        steps_to_reproduce=_read_text(steps, steps_file, "1. Describe reproduction steps."),
        poc=_read_text(poc, poc_file, "<payload>").strip() or "<payload>",
        remediation=_read_text(remediation, remediation_file, defaults.get("remediation", "Fix TBD")),
        request=request_file.read_text(encoding="utf-8") if request_file else None,
        response=response_file.read_text(encoding="utf-8") if response_file else None,
        references=references,
        program=program,
        metadata=metadata_dict,
    )

    timestamp = dt.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    slug = _slugify(title)
    report_dir = (output_dir / f"{timestamp}-{slug}").resolve()
    report_dir.mkdir(parents=True, exist_ok=True)

    copied_attachments = _copy_attachments(attachments or [], report_dir)
    if copied_attachments:
        payload.metadata["attachments"] = copied_attachments
    else:
        payload.metadata.setdefault("attachments", [])

    renderer = ReportRenderer()
    payload_dict = payload.model_dump(by_alias=True)
    markdown = renderer.render_markdown(payload_dict, template_slug=template)
    md_path = report_dir / "report.md"
    renderer.write_markdown(markdown, md_path)

    json_path = report_dir / "report.json"
    renderer.write_json(payload_dict, json_path)

    pdf_path = None
    try:
        pdf_candidate = report_dir / "report.pdf"
        pdf_path = renderer.write_pdf(markdown, pdf_candidate)
    except Exception as exc:  # pragma: no cover - optional dependency
        logger.warning("PDF export failed: %s", exc)

    typer.echo(f"Report saved to {report_dir}")
    if notify:
        embed = {
            "title": payload.title,
            "description": (payload.summary or "(no summary)")[:1000],
            "fields": [
                {"name": "Target", "value": payload.target, "inline": True},
                {"name": "Severity", "value": payload.severity, "inline": True},
                {"name": "Program", "value": payload.program or "n/a", "inline": True},
            ],
            "url": None,
        }
        notify_sync(
            {
                "username": "Bug Bounty Reporter",
                "embeds": [embed],
                "content": f"New {payload.vulnerability_type} report generated",
            }
        )

    typer.echo(f"Markdown: {md_path}")
    typer.echo(f"JSON: {json_path}")
    if pdf_path:
        typer.echo(f"PDF: {pdf_path}")
    if copied_attachments:
        typer.echo(f"Attachments: {', '.join(copied_attachments)}")


@app.command("notify-program")
def notify_program(
    name: str = typer.Argument(..., help="Program name"),
    url: str = typer.Option(None, "--url"),
    bounty: str = typer.Option(None, "--bounty"),
    message: str = typer.Option("New program available", "--message"),
) -> None:
    """Send a Discord webhook alert for new bounty programs."""

    payload = {
        "username": "Bug Bounty Reporter",
        "content": message,
        "embeds": [
            {
                "title": name,
                "url": url,
                "fields": [{"name": "Reward", "value": bounty or "Not disclosed"}],
            }
        ],
    }
    notify_sync(payload, settings.programs_webhook_url or settings.reports_webhook_url)
    typer.echo("Notification dispatched")


@app.command()
def list_reports(path: Path = typer.Option(Path("reports"), "--path")) -> None:
    """List generated reports."""

    if not path.exists():
        typer.echo("No reports yet.")
        return
    for directory in sorted(path.iterdir()):
        if directory.is_dir():
            typer.echo(directory)


def main() -> None:
    app()


def cli() -> None:
    main()


def run() -> None:
    main()
