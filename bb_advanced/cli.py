from __future__ import annotations

from pathlib import Path

import typer

from bb_core.runtime import run as run_async

from .scanner import AdvancedScanner

app = typer.Typer(help="Advanced recon + vulnerability scanner")


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target domain or URL (e.g., https://example.com)"),
    output: Path = typer.Option(Path("results"), "--output", "-o", help="Base output directory"),
    max_pages: int = typer.Option(30, "--max-pages", help="Max pages to crawl"),
) -> None:
    """Execute the advanced recon workflow."""

    async def _runner() -> None:
        scanner = AdvancedScanner(target=target, output_root=output, max_pages=max_pages)
        summary = await scanner.run()
        typer.echo(f"Scan complete. Summary: {summary['summary_path']}")
        typer.echo(f"Artifacts stored in: {summary['output_dir']}")

    run_async(_runner())


def run() -> None:
    app()
