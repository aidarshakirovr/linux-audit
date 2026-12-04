from __future__ import annotations

import json
from pathlib import Path

from linux_audit.safeio import write_private

from linux_audit.models import CheckResult, Report


def write_json(report: Report, path: str | None = None) -> str:
    text = json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n"
    if path:
        write_private(path, text)
    return text


def report_from_dict(data: dict) -> Report:
    results = [CheckResult(**item) for item in data.get("results", [])]
    return Report(
        tool=data.get("tool", "linux-audit"),
        version=data.get("version", ""),
        hostname=data.get("hostname", ""),
        generated_at=data.get("generated_at", ""),
        root=data.get("root", "/"),
        score=int(data.get("score", 0)),
        counts=data.get("counts", {}),
        weights=data.get("weights", {}),
        results=results,
        notes=data.get("notes", []),
        privileged=bool(data.get("privileged", False)),
    )
