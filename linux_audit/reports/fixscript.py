from __future__ import annotations

from pathlib import Path

from linux_audit.safeio import write_private

from linux_audit.models import Report, Status


HEADER = """#!/bin/bash
# Скрипт ИСПРАВЛЕНИЙ, сгенерированный linux-audit.
# Он ничего не применяет сам по себе: откройте, проверьте каждую команду
# и выполняйте только то, что подходит этому хосту.
# Дата отчёта: {generated_at}
# Хост: {hostname}
# Оценка: {score}/100
set -euo pipefail

echo "Это черновик исправлений. Команды ниже нужно просмотреть вручную."
echo "Снимите комментарии только с проверенных блоков."
echo

"""


def render_fix_script(report: Report, path: str | None = None) -> str:
    lines = [
        HEADER.format(
            generated_at=report.generated_at,
            hostname=report.hostname,
            score=report.score,
        )
    ]
    items = [i for i in report.results if i.status in {Status.FAIL.value, Status.WARN.value} and i.remediation]
    if not items:
        lines.append("echo 'Замечаний с рекомендациями нет.'\n")
    for item in items:
        lines.append(f"# --- {item.id} [{item.status}/{item.severity}] {item.title}")
        lines.append(f"# CIS {item.cis}: {item.cis_title}")
        if item.mitre:
            lines.append(f"# MITRE ATT&CK: {', '.join(item.mitre)}")
        lines.append(f"# Найдено: {item.found}")
        for raw in _split_commands(item.remediation):
            lines.append(f"# {raw}")
        lines.append("")
    text = "\n".join(lines)
    if path:
        write_private(path, text)
    return text


def _split_commands(remediation: str) -> list[str]:
    parts = [p.strip() for p in remediation.replace(" && ", "\n").split("\n") if p.strip()]
    return parts or [remediation]
