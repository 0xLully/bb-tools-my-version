# Bug Bounty Toolkit — Architecture Plan

## Overview
The toolkit delivers three cooperating components:

1. **Discord Recon Bot (`bb_discord_bot`)** — A Discord slash-command bot that orchestrates well-known recon binaries (Subfinder, Amass, Findomain, Nmap, ffuf, httpx, gowitness) via async subprocesses, collates their outputs, and uploads a zipped report back to the originating Discord channel.
2. **Automated Report Generator (`bb_reporter`)** — A CLI-first workflow (with an optional lightweight FastAPI dashboard) that turns structured finding data into polished reports using Jinja2 templates. Outputs include Markdown, JSON, and PDF (via WeasyPrint). Discord webhooks announce new reports/programs.
3. **Standalone Auto-Scanner (`bb_scanner`)** — A local command-line tool that performs recon plus baseline vulnerability probes (reflected XSS, error-based SQLi, SSRF, LFI, parameter discovery) and writes organized artifacts per target.

A shared Python package (`bb_core`) centralizes configuration, logging, target representations, Discord utilities, filesystem helpers, and async subprocess orchestration so every tool behaves consistently.

## Project Layout
```
├─ bb_core/              # Shared helpers, config loading, logging, tool runners
├─ bb_discord_bot/       # Discord bot entrypoint and recon pipeline
├─ bb_reporter/          # CLI + optional API for report generation
├─ bb_scanner/           # Standalone recon/vuln scanner
├─ templates/            # Jinja2 templates for report generator
├─ reports/              # Generated report artifacts
├─ results/              # Scanner output (per-target subfolders)
├─ docs/                 # Architecture, usage guides
├─ scripts/              # Convenience wrappers (e.g., install tools)
└─ pyproject.toml        # Poetry/uv project definition
```

## Cross-Cutting Concerns
- **Async Task Graphs** — `bb_core.tasks` will expose helper coroutines for running recon stages concurrently with cancellation/timeout safeguards.
- **External Tool Adapters** — Each recon binary receives a thin wrapper that normalizes command-line flags, expected output paths, and error interpretation. This allows graceful degradation when a tool is missing.
- **Progress + Telemetry** — Structured events (start/stop/status/error) bubble up through a shared event bus. The Discord bot streams updates as ephemeral messages; CLI tools print to stdout/log file; the report generator can push webhook updates.
- **Configuration** — Global `.env` + `settings.toml` parsed via `pydantic-settings`. Supports per-tool overrides and environment variable injection for API keys (e.g., Shodan, Discord token).
- **Packaging** — Single `pyproject.toml` with optional extras (`discord`, `reports`, `scanner`). Entrypoints registered as console scripts: `bb-discord-bot`, `bb-report`, `bb-scan`.

## High-Level Flows
### Discord Recon Bot
1. User issues `/scan https://target.tld`.
2. Bot validates target, creates a per-scan workspace, and schedules recon stages:
   - Subdomain enumeration (Subfinder, Amass, Findomain)
   - Live host probing (httpx)
   - Port scanning (Nmap)
   - Content discovery (ffuf/feroxbuster)
   - Endpoint extraction (JS/robots/sitemap parsing)
   - Screenshots (gowitness)
3. Each stage persists raw outputs under `runs/<scan_id>/tool-name/`.
4. When finished (or on timeout), artifacts are summarized into `report.json` + `summary.md`, zipped, and uploaded to Discord. Failures are surfaced with actionable text.

### Automated Report Generator
1. User runs `bb-report create --template xss --target https://foo --impact high ...` or interacts with a FastAPI UI.
2. CLI stores structured metadata (YAML/JSON) and renders templates via Jinja2, producing Markdown + PDF + JSON exports.
3. Discord webhook is invoked with report metadata and optional attachment links.
4. Reports are cataloged under `reports/<timestamp>-<slug>/` with consistent naming for assets (screenshots, HTTP transcripts, PoCs).

### Standalone Auto-Scanner
1. User runs `bb-scan --url https://target.tld --deep`.
2. Scanner builds a task queue:
   - Recon: subdomains, DNS records, directories, parameters, JS scraping
   - Active probes: HTTP diffing for XSS reflections, SQL error signatures, SSRF fetch to collaborator URL, LFI path traversal wordlist, open redirect patterns
3. Findings are stored in structured JSON (`potential_vulns.json`) plus human-readable Markdown report.
4. Optional integrations: Gowitness screenshots, Burp Suite API handoff.

## External Dependencies (Initial)
- `discord.py` (interaction commands)
- `httpx`, `aiohttp` for async HTTP
- `pydantic`, `pydantic-settings`
- `jinja2`, `weasyprint`, `markdown-it-py`
- `typer` or `click` for CLIs
- `rich` for nicer terminal output

System-level tools must be pre-installed or fetched via helper scripts: Subfinder, Amass, Findomain, Nmap, ffuf, feroxbuster, httpx/httprobe, gowitness. A `scripts/bootstrap_tools.ps1` script will verify availability.

## Next Steps
1. Scaffold the repo with `pyproject.toml`, shared package, and placeholder modules.
2. Implement the Discord bot pipeline with mock adapters so it runs even when external binaries are absent.
3. Build the report generator CLI + templates.
4. Finish the standalone scanner and ensure artifact layout matches spec.
