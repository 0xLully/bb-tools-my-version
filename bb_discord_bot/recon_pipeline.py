from __future__ import annotations

import asyncio
import json
import shutil
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Awaitable, Callable, Dict, List
from urllib.parse import urlparse

import httpx

from bb_core import ToolResult, get_logger, run_tool, settings

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_WORDLIST = PROJECT_ROOT / "wordlists" / "common.txt"

logger = get_logger(__name__)

ProgressCallback = Callable[[str, str, str | None], Awaitable[None]]


@dataclass(slots=True)
class StageResult:
    name: str
    success: bool
    details: str
    output_path: Path | None = None
    extra: Dict[str, str] = field(default_factory=dict)


class ReconPipeline:
    def __init__(self, target_url: str, progress_cb: ProgressCallback | None = None) -> None:
        self.target_url = target_url.strip()
        parsed = urlparse(self.target_url)
        if not parsed.scheme:
            parsed = urlparse(f"https://{self.target_url}")
        self.parsed_url = parsed
        slug = parsed.netloc.replace(":", "-").replace("/", "-") or parsed.path.replace("/", "-")
        safe_slug = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "-" for ch in slug) or "target"
        timestamp = int(time.time())
        self.workspace = settings.data_dir / "runs" / f"{timestamp}-{safe_slug}"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.progress_cb = progress_cb
        self.stage_results: List[StageResult] = []

    async def _emit(self, stage: str, status: str, details: str | None = None) -> None:
        if self.progress_cb:
            try:
                await self.progress_cb(stage, status, details)
            except Exception:  # pragma: no cover - best effort
                logger.exception("Progress callback failed")

    async def run(self) -> tuple[Path, Path, StageResult]:
        await self._emit("init", "started", f"Workspace: {self.workspace}")

        stages = [
            self._run_subdomains,
            self._run_live_hosts,
            self._run_port_scan,
            self._run_content_discovery,
            self._run_endpoint_scrape,
            self._run_screenshots,
        ]

        for stage in stages:
            await stage()

        summary_path = await self._write_summary()
        archive_path = await self._zip_workspace()
        final_stage = StageResult(
            name="completed",
            success=True,
            details="Recon finished",
            output_path=archive_path,
        )
        self.stage_results.append(final_stage)
        await self._emit("completed", "success", f"Archive ready: {archive_path.name}")
        return summary_path, archive_path, final_stage

    # Stage runners -----------------------------------------------------
    async def _run_subdomains(self) -> None:
        await self._emit("subdomains", "running", None)
        tasks = [
            self._run_tool_wrapper("subfinder", settings.subfinder_path, ["-d", self.parsed_url.netloc], "subfinder.txt"),
            self._run_tool_wrapper("amass", settings.amass_path, ["enum", "-d", self.parsed_url.netloc], "amass.txt"),
            self._run_tool_wrapper("findomain", settings.findomain_path, ["--target", self.parsed_url.netloc], "findomain.txt"),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        merged = self.workspace / "subdomains.txt"
        unique = set()
        for result in results:
            if isinstance(result, StageResult) and result.output_path and result.output_path.exists():
                for line in result.output_path.read_text().splitlines():
                    if line.strip():
                        unique.add(line.strip())
        merged.write_text("\n".join(sorted(unique)))
        stage_result = StageResult(
            name="subdomains",
            success=True,
            details=f"Collected {len(unique)} unique subdomains",
            output_path=merged,
        )
        self.stage_results.append(stage_result)
        await self._emit("subdomains", "success", stage_result.details)

    async def _run_live_hosts(self) -> None:
        await self._emit("live_hosts", "running", None)
        input_file = self.workspace / "subdomains.txt"
        hosts = [line.strip() for line in input_file.read_text().splitlines() if line.strip()]
        results: List[str] = []
        async with httpx.AsyncClient(timeout=5) as client:
            for host in hosts[:100]:  # avoid unbounded work
                url = f"https://{host}"
                try:
                    resp = await client.get(url)
                    if resp.status_code < 500:
                        results.append(url)
                except Exception as exc:  # pragma: no cover - network dependent
                    logger.debug("Live host probe failed for %s: %s", url, exc)
        output = self.workspace / "live-hosts.txt"
        output.write_text("\n".join(results))
        stage_result = StageResult(
            name="live_hosts",
            success=True,
            details=f"Detected {len(results)} live hosts",
            output_path=output,
        )
        self.stage_results.append(stage_result)
        await self._emit("live_hosts", "success", stage_result.details)

    async def _run_port_scan(self) -> None:
        await self._emit("port_scan", "running", None)
        result = await self._run_tool_wrapper(
            "nmap",
            settings.nmap_path,
            ["-Pn", "-T4", "-p", "1-1000", self.parsed_url.netloc],
            "nmap.txt",
        )
        stage_result = StageResult(
            name="port_scan",
            success=result.success,
            details=result.details,
            output_path=result.output_path,
        )
        self.stage_results.append(stage_result)
        await self._emit("port_scan", "success" if result.success else "failed", result.details)

    async def _run_content_discovery(self) -> None:
        await self._emit("content_discovery", "running", None)
        ffuf_result = await self._run_tool_wrapper(
            "ffuf",
            settings.ffuf_path,
            ["-u", f"{self.target_url.rstrip('/')}/FUZZ", "-w", str(DEFAULT_WORDLIST)],
            "ffuf.json",
        )
        stage_result = StageResult(
            name="content_discovery",
            success=ffuf_result.success,
            details=ffuf_result.details,
            output_path=ffuf_result.output_path,
        )
        self.stage_results.append(stage_result)
        await self._emit(
            "content_discovery", "success" if ffuf_result.success else "failed", ffuf_result.details
        )

    async def _run_endpoint_scrape(self) -> None:
        await self._emit("endpoint_scrape", "running", None)
        endpoints = []
        for path in ("robots.txt", "sitemap.xml"):
            url = f"{self.target_url.rstrip('/')}/{path}"
            try:
                async with httpx.AsyncClient(timeout=5) as client:
                    resp = await client.get(url)
                    if resp.status_code < 400:
                        out_file = self.workspace / path
                        out_file.write_text(resp.text)
                        endpoints.append(f"Fetched {path}")
            except Exception as exc:  # pragma: no cover
                endpoints.append(f"Failed {path}: {exc}")
        js_list = self.workspace / "javascript-endpoints.txt"
        js_list.write_text("\n".join(endpoints) or "No endpoints discovered.")
        stage_result = StageResult(
            name="endpoint_scrape",
            success=True,
            details=f"Processed {len(endpoints)} endpoint sources",
            output_path=js_list,
        )
        self.stage_results.append(stage_result)
        await self._emit("endpoint_scrape", "success", stage_result.details)

    async def _run_screenshots(self) -> None:
        await self._emit("screenshots", "running", None)
        result = await self._run_tool_wrapper(
            "gowitness",
            settings.gowitness_path,
            ["file", "-f", str(self.workspace / "live-hosts.txt"), "-P", str(self.workspace / "screenshots")],
            "gowitness.log",
        )
        stage_result = StageResult(
            name="screenshots",
            success=result.success,
            details=result.details,
            output_path=result.output_path,
        )
        self.stage_results.append(stage_result)
        await self._emit("screenshots", "success" if result.success else "failed", result.details)

    # Helpers -----------------------------------------------------------
    async def _run_tool_wrapper(
        self,
        display_name: str,
        executable: str,
        args: List[str],
        output_filename: str,
    ) -> StageResult:
        output_path = self.workspace / output_filename
        if shutil.which(executable) is None:
            output_path.write_text(f"{display_name} not found on PATH; run scripts/bootstrap_tools.ps1")
            details = f"{display_name} missing"
            return StageResult(display_name, False, details, output_path)
        try:
            result: ToolResult = await run_tool([executable, *args], cwd=self.workspace)
            output_path.write_text(result.stdout)
            status = result.ok
            details = f"{display_name} completed" if status else f"{display_name} exited {result.exit_code}"
            return StageResult(display_name, status, details, output_path)
        except FileNotFoundError:
            output_path.write_text(f"{display_name} executable not found")
            return StageResult(display_name, False, f"{display_name} missing", output_path)
        except asyncio.TimeoutError:
            return StageResult(display_name, False, f"{display_name} timed out", output_path)

    async def _write_summary(self) -> Path:
        summary = {
            "target": self.target_url,
            "workspace": str(self.workspace),
            "stages": [
                {
                    "name": stage.name,
                    "success": stage.success,
                    "details": stage.details,
                    "output": str(stage.output_path) if stage.output_path else None,
                }
                for stage in self.stage_results
            ],
        }
        summary_path = self.workspace / "summary.json"
        summary_path.write_text(json.dumps(summary, indent=2))
        return summary_path

    async def _zip_workspace(self) -> Path:
        archive_path = shutil.make_archive(str(self.workspace), "zip", root_dir=self.workspace)
        return Path(archive_path)
