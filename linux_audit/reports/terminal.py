from __future__ import annotations

import shutil
import sys

from linux_audit.models import Report, Status

COLORS = {
    "PASS": "\033[32m",
    "FAIL": "\033[31m",
    "WARN": "\033[33m",
    "SKIP": "\033[90m",
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
    "RESET": "\033[0m",
    "CYAN": "\033[36m",
    "TITLE": "\033[1;37m",
}


def _c(name: str, text: str, color: bool) -> str:
    if not color:
        return text
    return f"{COLORS.get(name, '')}{text}{COLORS['RESET']}"


def render_terminal(report: Report, color: bool | None = None) -> str:
    if color is None:
        color = sys.stdout.isatty()
    width = min(shutil.get_terminal_size((100, 20)).columns, 120)
    lines: list[str] = []
    score = report.score
    if score >= 85:
        grade = "хорошо"
        scol = "PASS"
    elif score >= 60:
        grade = "средне"
        scol = "WARN"
    else:
        grade = "слабо"
        scol = "FAIL"
    lines.append(_c("BOLD", "Linux Audit", color) + f"  v{report.version}")
    lines.append(f"хост: {report.hostname}   время: {report.generated_at}   корень: {report.root}")
    counts = report.counts
    summary = (
        f"оценка {score}/100 ({grade})   "
        f"PASS {counts.get('PASS', 0)}  "
        f"FAIL {counts.get('FAIL', 0)}  "
        f"WARN {counts.get('WARN', 0)}  "
        f"SKIP {counts.get('SKIP', 0)}  "
        f"всего {counts.get('total', 0)}"
    )
    lines.append(_c(scol, summary, color))
    for note in report.notes:
        lines.append(_c("DIM", "примечание: " + note, color))
    lines.append("-" * width)

    by_cat: dict[str, list] = {}
    for item in report.results:
        by_cat.setdefault(item.category, []).append(item)

    for cat, items in by_cat.items():
        fails = sum(1 for i in items if i.status == Status.FAIL.value)
        lines.append(_c("CYAN", f"[{cat}]  {len(items)} проверок, FAIL {fails}", color))
        for item in items:
            mark = item.status
            head = f"  {item.id:<8} {_c(mark, f'{mark:<4}', color)}  {item.title}"
            lines.append(head)
            cis = f"CIS {item.cis}" if item.cis else "CIS —"
            mitre = ", ".join(item.mitre) if item.mitre else "—"
            lines.append(_c("DIM", f"           {cis}  ATT&CK {mitre}", color))
            lines.append(f"           найдено: {item.found}")
            if item.status in {Status.FAIL.value, Status.WARN.value} and item.remediation:
                lines.append(f"           исправить: {item.remediation}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
