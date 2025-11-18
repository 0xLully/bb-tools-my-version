from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markdown_it import MarkdownIt

from .models import DEFAULT_TEMPLATE

try:  # Optional dependency for PDF export
    from weasyprint import HTML
except Exception:  # pragma: no cover - optional
    HTML = None  # type: ignore


class ReportRenderer:
    def __init__(self, template_dir: Path | None = None) -> None:
        self.template_dir = template_dir or Path("templates")
        loader = FileSystemLoader(self.template_dir)
        self.env = Environment(loader=loader, autoescape=select_autoescape(disabled_extensions=(".md",)))
        self.md = MarkdownIt()

    def render_markdown(self, payload: Dict[str, Any], template_slug: str | None = None) -> str:
        template_name = self._resolve_template(template_slug)
        template = self.env.get_template(template_name)
        return template.render(**payload)

    def write_markdown(self, text: str, path: Path) -> None:
        path.write_text(text, encoding="utf-8")

    def write_json(self, payload: Dict[str, Any], path: Path) -> None:
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def write_pdf(self, markdown_text: str, path: Path) -> Path | None:
        if HTML is None:
            return None
        html = self.md.render(markdown_text)
        HTML(string=html).write_pdf(path)
        return path

    def _resolve_template(self, template_slug: str | None) -> str:
        slug = (template_slug or DEFAULT_TEMPLATE).lower()
        candidate = f"{slug}.md.j2"
        if (self.template_dir / candidate).exists():
            return candidate
        return "base_report.md.j2"
