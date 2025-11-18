from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any, Dict

from pydantic import BaseModel, Field

DEFAULT_TEMPLATE = "generic"


class ReportInput(BaseModel):
    title: str
    target: str
    vulnerability_type: str
    summary: str
    impact: str
    severity: str = "medium"
    steps_to_reproduce: str
    proof_of_concept: str = Field(alias="poc")
    remediation: str
    request: str | None = None
    response: str | None = None
    references: str | None = None
    program: str | None = None
    metadata: Dict[str, Any] = Field(default_factory=dict)

    class Config:
        populate_by_name = True


class ReportArtifact(BaseModel):
    slug: str
    created_at: dt.datetime
    output_dir: Path
    markdown_path: Path
    json_path: Path
    pdf_path: Path | None
    data: Dict[str, Any]


VULN_DEFAULTS: Dict[str, Dict[str, str]] = {
    "xss": {
        "severity": "high",
        "summary": "A reflected XSS vector executes attacker-controlled JavaScript in the victim browser.",
        "impact": "Attacker can execute arbitrary JavaScript in victim browsers.",
        "remediation": "Implement output encoding and Content Security Policy.",
    },
    "sqli": {
        "severity": "critical",
        "summary": "User input is concatenated into SQL queries without sanitization.",
        "impact": "Database queries are injectable allowing data exfiltration.",
        "remediation": "Use parameterized statements and ORM query builders.",
    },
    "ssrf": {
        "severity": "high",
        "summary": "Server performs arbitrary outbound HTTP requests controlled by the attacker.",
        "impact": "Attacker can force server-side HTTP requests to arbitrary hosts.",
        "remediation": "Implement URL allow-lists and metadata service protections.",
    },
    "idor": {
        "severity": "high",
        "summary": "Attacker can tamper identifiers to access other users' resources.",
        "impact": "Attackers can access other user resources by tampering identifiers.",
        "remediation": "Enforce ownership checks on every request.",
    },
    "lfi": {
        "severity": "high",
        "summary": "Local file paths can be injected into include statements.",
        "impact": "Local files can be read via path traversal.",
        "remediation": "Normalize paths and restrict file inclusion to safe directories.",
    },
}
