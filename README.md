# Bug Bounty Toolkit

Two primary tools ship with this repo:

1. **Advanced Attack Tool (`bb-advanced`)** – Performs full-scope recon and baseline vulnerability checks. It wraps Subfinder-like enumeration, httpx probing, Nmap port scans, internal directory fuzzing, JS endpoint extraction, crawling, heuristic checks (XSS, Open Redirect, SSRF, LFI, SQLi, IDOR), and gowitness screenshots. Results are written to `results/<target>/` with `summary.json` plus the supporting artifacts requested in the spec.
2. **Report Generator (`bb-report`)** – Turns structured finding details into Markdown, JSON, and PDF bundles using the templates in `templates/`. Attachments (screenshots, raw requests, etc.) can be copied into the generated folder automatically.

## Repository Layout
```
bb_core/        # Shared helpers (config, logging, subprocess runners)
bb_advanced/    # Advanced recon + vuln scanner
bb_reporter/    # Report generator CLI + renderer
templates/      # Jinja2 templates for report styles
wordlists/      # Built-in wordlists for fuzzing
results/        # Scanner output folders (per target)
reports/        # Generated report bundles
scripts/        # Helper scripts (e.g., tool bootstrap)
docs/           # Architecture notes
```
## Getting Started
1. Install Python 3.11+.
2. (Optional) create and activate a virtual environment.
3. Install project dependencies:
   ```bash
   pip install -e .[all]
   ```
4. Install external binaries referenced by the scanner (subfinder/amass/findomain, httpx, nmap, ffuf/feroxbuster, gowitness). `scripts/bootstrap_tools.ps1` can help verify availability on Windows.

## Entrypoints
- `bb-advanced scan https://target.tld` – Run the advanced recon/vuln workflow and persist artifacts under `results/`.
- `bb-report create --template xss --title "Finding" ...` – Generate Markdown/JSON/PDF deliverables stored in `reports/<timestamp>-<slug>/`.

See `docs/architecture.md` for additional background.
