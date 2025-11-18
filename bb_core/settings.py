from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Central configuration loaded from environment variables + .env files."""

    model_config = SettingsConfigDict(env_file=(".env",), env_nested_delimiter="__", extra="ignore")

    env: str = Field(default="development", alias="BB_ENV")
    data_dir: Path = Field(default=Path("data"), alias="BB_DATA_DIR")

    # Discord
    discord_token: str | None = Field(default=None, alias="DISCORD_TOKEN")
    discord_guild_id: int | None = Field(default=None, alias="DISCORD_GUILD_ID")
    discord_app_id: int | None = Field(default=None, alias="DISCORD_APP_ID")

    # Webhooks
    reports_webhook_url: str | None = Field(default=None, alias="REPORTS_WEBHOOK_URL")
    programs_webhook_url: str | None = Field(default=None, alias="PROGRAMS_WEBHOOK_URL")

    # Scanner defaults
    collaborator_base_url: str | None = Field(default=None, alias="COLLABORATOR_BASE_URL")
    burp_api_url: str | None = Field(default=None, alias="BURP_API_URL")
    burp_api_key: str | None = Field(default=None, alias="BURP_API_KEY")

    # External tool paths
    subfinder_path: str = Field(default="subfinder")
    amass_path: str = Field(default="amass")
    findomain_path: str = Field(default="findomain")
    nmap_path: str = Field(default="nmap")
    ffuf_path: str = Field(default="ffuf")
    feroxbuster_path: str = Field(default="feroxbuster")
    httpx_path: str = Field(default="httpx")
    gowitness_path: str = Field(default="gowitness")

    extra_tool_paths: List[str] = Field(default_factory=list)


@lru_cache(maxsize=1)
def _build_settings() -> Settings:
    settings = Settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    return settings


settings = _build_settings()
