import typer

cli_app = typer.Typer(help="Run the standalone recon + vuln scanner")


@cli_app.command()
def scan(url: str = typer.Option(..., "--url", help="Target URL")) -> None:
    """Placeholder scan command."""

    typer.echo(f"[scaffold] Would scan {url}; implementation follows in later steps.")


def main() -> None:
    cli_app()


def app() -> None:
    main()
