import typer

from .service import DiscordReconBot

app = typer.Typer(help="Run the Discord recon bot")


@app.command()
def start() -> None:
    """Start the Discord recon bot."""

    bot = DiscordReconBot()
    bot.run()


def run() -> None:
    app()
