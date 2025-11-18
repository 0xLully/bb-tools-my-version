from __future__ import annotations

import asyncio
import csv
import json
import re
import shutil
import time
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

import httpx

from bb_core import get_logger, run_tool, settings

from .vuln_checks import run_vulnerability_checks

logger = get_logger(__name__)

RESULTS_ROOT = Path("results")
WORDLIST_PATH = Path("wordlists") / "common.txt"
DEFAULT_WORDS = ["admin", "login", "dashboard", "api", "backup"]


@dataclass
class StageRecord:
    name: str
    status: str
    details: str
    artifact: str | None = None


class AdvancedScanner:
    def __init__(self, target: str, output_root: Path | None = None, max_pages: int = 30) -> None:
        parsed = urlparse(target)
        if not parsed.scheme:
            parsed = urlparse(f"https://{target}")
        host = (parsed.netloc or parsed.path).split("/")[0]
        self.domain = host.split(":")[0]
        path = parsed.path if parsed.path not in {"", "/"} else ""
        scheme = parsed.scheme or "https"
        self.base_url = f"{scheme}://{host}{path}".rstrip("/")
        slug = re.sub(r"[^a-z0-9.-]", "-", self.domain.lower()).strip("-") or "target"
        self.output_root = (output_root or RESULTS_ROOT)
        self.output_root.mkdir(parents=True, exist_ok=True)
        self.output_dir = (self.output_root / slug).resolve()
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.max_pages = max_pages

        self.paths: Dict[str, Path] = {
            "subdomains": self.output_dir / "subdomains.txt",
            "alive": self.output_dir / "alive.txt",
            "ports": self.output_dir / "ports.csv",
            "fuzz": self.output_dir / "fuzzing.txt",
            "js": self.output_dir / "js_endpoints.json",
            "crawl": self.output_dir / "crawl.txt",
            "vulns": self.output_dir / "vulns.json",
            "summary": self.output_dir / "summary.json",
            "screenshots": self.output_dir / "screenshots",
        }
        self.paths["screenshots"].mkdir(parents=True, exist_ok=True)
        self.stages: List[StageRecord] = []

    async def run(self) -> Dict[str, Any]:
        sub_stage, subdomains = await self._enumerate_subdomains()
        self._record(sub_stage)

        alive_stage, alive_urls = await self._probe_alive(subdomains)
        self._record(alive_stage)

        port_stage, ports = await self._run_port_scan()
        self._record(port_stage)

        fuzz_stage, fuzz_hits = await self._directory_bruteforce(alive_urls or [self.base_url])
        self._record(fuzz_stage)

        js_task = asyncio.create_task(self._discover_js())
        crawl_task = asyncio.create_task(self._crawl_site())
        vuln_task = asyncio.create_task(self._run_vulnerability_checks())

        js_stage, js_data = await js_task
        crawl_stage, crawled = await crawl_task
        vuln_stage, findings = await vuln_task

        self._record(js_stage)
        self._record(crawl_stage)
        self._record(vuln_stage)

        screen_stage = await self._capture_screenshots(alive_urls)
        self._record(screen_stage)

        summary_path = self._write_summary(
            subdomains=subdomains,
            alive=alive_urls,
            ports=ports,
            fuzz=fuzz_hits,
            js=js_data,
            crawl=crawled,
            findings=findings,
        )

        return {
            "summary_path": str(summary_path),
            "output_dir": str(self.output_dir),
            "findings": findings,
        }

    def _record(self, stage: StageRecord) -> None:
        self.stages.append(stage)
        logger.info("[%s] %s", stage.status.upper(), stage.details)

    # Stage implementations -------------------------------------------------
    async def _enumerate_subdomains(self) -> tuple[StageRecord, List[str]]:
        commands: List[List[str]] = []
        if shutil.which(settings.subfinder_path):
            commands.append([settings.subfinder_path, "-d", self.domain, "-silent"])
        if shutil.which(settings.findomain_path):
            commands.append([settings.findomain_path, "--target", self.domain])
        subdomains: set[str] = set()
        for cmd in commands:
            try:
                result = await run_tool(cmd)
                for line in result.stdout.splitlines():
                    host = line.strip()
                    if host:
                        subdomains.add(host)
            except FileNotFoundError:
                continue
            except Exception as exc:
                logger.debug("Subdomain tool failure: %s", exc)
        if not subdomains:
            subdomains.update({self.domain, f"www.{self.domain}"})
        sub_list = sorted(subdomains)
        self.paths["subdomains"].write_text("\n".join(sub_list), encoding="utf-8")
        details = f"Enumerated {len(sub_list)} subdomains"
        return StageRecord("subdomains", "ok", details, str(self.paths["subdomains"])), sub_list

    async def _probe_alive(self, hosts: List[str]) -> tuple[StageRecord, List[str]]:
        urls = []
        for host in hosts[:200]:
            urls.append(f"https://{host}")
            urls.append(f"http://{host}")
        urls.append(self.base_url)
        unique_urls = list(dict.fromkeys(urls))
        alive: List[str] = []
        sem = asyncio.Semaphore(12)

        async with httpx.AsyncClient(timeout=5, follow_redirects=True, verify=False) as client:
            async def probe(url: str) -> None:
                async with sem:
                    try:
                        resp = await client.get(url)
                        if resp.status_code < 500:
                            alive.append(url)
                    except httpx.RequestError:
                        return

            await asyncio.gather(*(probe(url) for url in unique_urls))

        self.paths["alive"].write_text("\n".join(alive), encoding="utf-8")
        details = f"Detected {len(alive)} alive hosts"
        status = "ok" if alive else "warn"
        return StageRecord("alive", status, details, str(self.paths["alive"])), alive

    async def _run_port_scan(self) -> tuple[StageRecord, List[Dict[str, str]]]:
        rows: List[Dict[str, str]] = []
        if shutil.which(settings.nmap_path):
            cmd = [
                settings.nmap_path,
                "-Pn",
                "-T4",
                "-p",
                "1-1000",
                "-oG",
                "-",
                self.domain,
            ]
            try:
                result = await run_tool(cmd)
                for line in result.stdout.splitlines():
                    if "Ports:" not in line:
                        continue
                    host = line.split()[1]
                    ports_field = line.split("Ports:")[-1].strip()
                    for entry in ports_field.split(","):
                        parts = entry.strip().split("/")
                        if len(parts) >= 3:
                            rows.append(
                                {
                                    "host": host,
                                    "port": parts[0],
                                    "state": parts[1],
                                    "service": parts[2],
                                }
                            )
            except Exception as exc:
                logger.warning("Nmap scan failed: %s", exc)
        if not rows:
            rows = await self._manual_port_scan()
        with self.paths["ports"].open("w", newline="", encoding="utf-8") as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=["host", "port", "state", "service"])
            writer.writeheader()
            for row in rows:
                writer.writerow(row)
        details = f"Recorded {len(rows)} port entries"
        status = "ok" if rows else "warn"
        return StageRecord("ports", status, details, str(self.paths["ports"])), rows

    async def _manual_port_scan(self) -> List[Dict[str, str]]:
        ports_to_check = [80, 443, 8080, 8443, 8000, 9000]
        found: List[Dict[str, str]] = []
        sem = asyncio.Semaphore(20)

        async def probe(port: int) -> None:
            async with sem:
                try:
                    fut = asyncio.open_connection(self.domain, port)
                    reader, writer = await asyncio.wait_for(fut, timeout=1.5)
                    writer.close()
                    await writer.wait_closed()
                    found.append({
                        "host": self.domain,
                        "port": str(port),
                        "state": "open",
                        "service": "tcp",
                    })
                except Exception:
                    return

        await asyncio.gather(*(probe(port) for port in ports_to_check))
        return found

    async def _directory_bruteforce(self, base_urls: List[str]) -> tuple[StageRecord, List[Dict[str, Any]]]:
        wordlist = WORDLIST_PATH
        if not wordlist.exists():
            words = DEFAULT_WORDS
        else:
            words = [line.strip() for line in wordlist.read_text(encoding="utf-8").splitlines() if line.strip()]
        target = base_urls[0] if base_urls else self.base_url
        hits: List[Dict[str, Any]] = []
        sem = asyncio.Semaphore(10)

        async with httpx.AsyncClient(timeout=5, follow_redirects=False, verify=False) as client:
            async def brute(word: str) -> None:
                async with sem:
                    url = urljoin(f"{target}/", word)
                    try:
                        resp = await client.get(url)
                        if resp.status_code not in {404, 405}:
                            hits.append({
                                "url": url,
                                "status": resp.status_code,
                                "length": len(resp.content),
                            })
                    except httpx.RequestError:
                        return

            await asyncio.gather(*(brute(word) for word in words[:300]))

        lines = [f"{hit['status']} {hit['length']}B {hit['url']}" for hit in hits]
        self.paths["fuzz"].write_text("\n".join(lines), encoding="utf-8")
        details = f"Directory brute-force found {len(hits)} candidates"
        status = "ok" if hits else "warn"
        return StageRecord("fuzz", status, details, str(self.paths["fuzz"])), hits

    async def _discover_js(self) -> tuple[StageRecord, Dict[str, Any]]:
        data: Dict[str, Any] = {"scripts": []}
        script_urls: List[str] = []
        async with httpx.AsyncClient(timeout=8, follow_redirects=True, verify=False) as client:
            try:
                resp = await client.get(self.base_url)
                html = resp.text
                matches = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, flags=re.I)
                for match in matches:
                    script_urls.append(urljoin(self.base_url + "/", match))
            except httpx.RequestError as exc:
                logger.warning("Failed to fetch base page for JS discovery: %s", exc)
                script_urls = []

            for script_url in script_urls[:20]:
                try:
                    js_resp = await client.get(script_url)
                    endpoints = sorted(
                        set(
                            re.findall(
                                r"https?://[a-z0-9./_-]+|/[a-z0-9./_-]+",
                                js_resp.text,
                                flags=re.I,
                            )
                        )
                    )
                    data["scripts"].append({"url": script_url, "endpoints": endpoints[:50]})
                except httpx.RequestError:
                    continue

        self.paths["js"].write_text(json.dumps(data, indent=2), encoding="utf-8")
        details = f"Processed {len(data['scripts'])} script files"
        status = "ok" if data["scripts"] else "warn"
        return StageRecord("js", status, details, str(self.paths["js"])), data

    async def _crawl_site(self) -> tuple[StageRecord, List[str]]:
        visited: List[str] = []
        queue: deque[str] = deque([self.base_url])
        seen = {self.base_url}
        async with httpx.AsyncClient(timeout=6, follow_redirects=True, verify=False) as client:
            while queue and len(visited) < self.max_pages:
                url = queue.popleft()
                try:
                    resp = await client.get(url)
                except httpx.RequestError:
                    continue
                visited.append(url)
                links = re.findall(r'<a[^>]+href=["\']([^"\']+)["\']', resp.text, flags=re.I)
                for link in links:
                    absolute = urljoin(self.base_url + "/", link)
                    if absolute.startswith(self.base_url) and absolute not in seen:
                        seen.add(absolute)
                        queue.append(absolute)
        self.paths["crawl"].write_text("\n".join(visited), encoding="utf-8")
        details = f"Crawled {len(visited)} pages"
        status = "ok" if visited else "warn"
        return StageRecord("crawl", status, details, str(self.paths["crawl"])), visited

    async def _run_vulnerability_checks(self) -> tuple[StageRecord, List[Dict[str, Any]]]:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True, verify=False) as client:
            findings = await run_vulnerability_checks(client, self.base_url)
        self.paths["vulns"].write_text(json.dumps(findings, indent=2), encoding="utf-8")
        details = f"Identified {len(findings)} potential issues"
        status = "ok" if findings else "info"
        return StageRecord("vulns", status, details, str(self.paths["vulns"])), findings

    async def _capture_screenshots(self, alive_urls: List[str]) -> StageRecord:
        if not alive_urls:
            return StageRecord("screenshots", "warn", "No alive hosts available", str(self.paths["screenshots"]))
        if not shutil.which(settings.gowitness_path):
            return StageRecord("screenshots", "warn", "gowitness missing from PATH", str(self.paths["screenshots"]))
        try:
            result = await run_tool(
                [
                    settings.gowitness_path,
                    "file",
                    "-f",
                    str(self.paths["alive"]),
                    "-P",
                    str(self.paths["screenshots"]),
                ]
            )
            status = "ok" if result.ok else "warn"
            details = "Captured screenshots" if result.ok else "gowitness exited with errors"
            return StageRecord("screenshots", status, details, str(self.paths["screenshots"]))
        except Exception as exc:
            logger.warning("Failed to run gowitness: %s", exc)
            return StageRecord("screenshots", "warn", "gowitness run failed", str(self.paths["screenshots"]))

    def _write_summary(
        self,
        *,
        subdomains: List[str],
        alive: List[str],
        ports: List[Dict[str, str]],
        fuzz: List[Dict[str, Any]],
        js: Dict[str, Any],
        crawl: List[str],
        findings: List[Dict[str, Any]],
    ) -> Path:
        summary = {
            "target": self.base_url,
            "output_dir": str(self.output_dir),
            "generated_at": int(time.time()),
            "stages": [asdict(stage) for stage in self.stages],
            "counts": {
                "subdomains": len(subdomains),
                "alive": len(alive),
                "ports": len(ports),
                "fuzz_hits": len(fuzz),
                "scripts": len(js.get("scripts", [])),
                "crawled_pages": len(crawl),
                "findings": len(findings),
            },
            "findings": findings,
        }
        self.paths["summary"].write_text(json.dumps(summary, indent=2), encoding="utf-8")
        return self.paths["summary"]
