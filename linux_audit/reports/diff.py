from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from linux_audit.safeio import read_nofollow

from linux_audit.models import CheckResult, Report
from linux_audit.reports.html import render_html
from linux_audit.reports.json_report import report_from_dict


@dataclass
class DiffItem:
    id: str
    title: str
    old_status: str | None
    new_status: str | None
    old_found: str
    new_found: str
    change: str  # improved, regressed, unchanged, added, removed, not_applicable


def load_report(path: str) -> Report:
    data = json.loads(read_nofollow(path).decode("utf-8"))
    return report_from_dict(data)


def _rank(status: str | None) -> int:
    return {"PASS": 3, "WARN": 2, "SKIP": 1, "FAIL": 0, None: -1}[status]


def diff_reports(old: Report, new: Report) -> list[DiffItem]:
    old_map = {r.id: r for r in old.results}
    new_map = {r.id: r for r in new.results}
    ids = list(dict.fromkeys([*old_map, *new_map]))
    out: list[DiffItem] = []
    for cid in ids:
        a, b = old_map.get(cid), new_map.get(cid)
        if a and not b:
            change = "removed"
        elif b and not a:
            change = "added"
        elif a.status == b.status:
            change = "unchanged"
        elif a.status == "SKIP" or b.status == "SKIP":
            # Переход в SKIP или из SKIP — это не регресс и не улучшение:
            # проверка стала (или перестала быть) применимой.
            change = "not_applicable"
        elif _rank(b.status) > _rank(a.status):
            change = "improved"
        else:
            change = "regressed"
        title = (b or a).title
        out.append(
            DiffItem(
                id=cid,
                title=title,
                old_status=a.status if a else None,
                new_status=b.status if b else None,
                old_found=a.found if a else "",
                new_found=b.found if b else "",
                change=change,
            )
        )
    return out


def render_diff_text(old: Report, new: Report, items: list[DiffItem]) -> str:
    counts = {k: 0 for k in ("improved", "regressed", "unchanged", "added", "removed", "not_applicable")}
    for i in items:
        counts[i.change] += 1
    lines = [
        f"Сравнение отчётов: {old.hostname} {old.generated_at} ({old.score}/100)",
        f"                 → {new.hostname} {new.generated_at} ({new.score}/100)",
        f"оценка: {old.score} → {new.score}  (Δ {new.score - old.score:+d})",
        (
            f"улучшились {counts['improved']}, ухудшились {counts['regressed']}, "
            f"без изменений {counts['unchanged']}, новые {counts['added']}, исчезли {counts['removed']}, "
            f"не применимо {counts['not_applicable']}"
        ),
        "",
    ]
    labels = {
        "regressed": "регресс",
        "improved": "улучшилось",
        "added": "новое",
        "removed": "исчезло",
        "not_applicable": "не применимо",
        "unchanged": "без изменений",
    }
    order = {"regressed": 0, "improved": 1, "added": 2, "removed": 3, "not_applicable": 4, "unchanged": 5}
    for item in sorted(items, key=lambda x: (order[x.change], x.id)):
        if item.change == "unchanged":
            continue
        label = labels.get(item.change, item.change)
        lines.append(
            f"  {label:<13} {item.id:<8} {item.old_status or '—'} → {item.new_status or '—'}  {item.title}"
        )
        if item.old_found != item.new_found:
            if item.old_found:
                lines.append(f"             было: {item.old_found}")
            if item.new_found:
                lines.append(f"             стало: {item.new_found}")
    if all(i.change == "unchanged" for i in items):
        lines.append("Изменений статуса нет.")
    return "\n".join(lines).rstrip() + "\n"


def render_diff_html(old: Report, new: Report, items: list[DiffItem], path: str | None = None) -> str:
    # Reuse the HTML report renderer by mapping diff into synthetic results
    synthetic = Report(
        tool=new.tool,
        version=new.version,
        hostname=f"{old.hostname} → {new.hostname}",
        generated_at=f"{old.generated_at} → {new.generated_at}",
        root=f"{old.root} → {new.root}",
        score=new.score,
        counts={
            "PASS": sum(1 for i in items if i.change == "improved"),
            "FAIL": sum(1 for i in items if i.change == "regressed"),
            "WARN": sum(1 for i in items if i.change in {"added", "removed"}),
            "SKIP": sum(1 for i in items if i.change in {"unchanged", "not_applicable"}),
            "total": len(items),
        },
        weights={"earned": old.score, "total": new.score},
        results=[
            CheckResult(
                id=i.id,
                title=i.title,
                category="не применимо" if i.change == "not_applicable" else i.change,
                cis="",
                cis_title=f"{i.old_status or '—'} → {i.new_status or '—'}",
                severity="high" if i.change == "regressed" else "medium" if i.change == "improved" else "low",
                status={
                    "improved": "PASS",
                    "regressed": "FAIL",
                    "unchanged": "SKIP",
                    "added": "WARN",
                    "removed": "WARN",
                    "not_applicable": "SKIP",
                }[i.change],
                found=f"было: {i.old_found or '—'} | стало: {i.new_found or '—'}",
                remediation="",
                mitre=[],
                mitre_names=[],
                rationale="изменение: не применимо (переход в SKIP или из SKIP)" if i.change == "not_applicable" else f"изменение: {i.change}",
            )
            for i in items
        ],
        notes=[
            f"Сравнение JSON-отчётов. Оценка {old.score}/100 → {new.score}/100 (Δ {new.score - old.score:+d}).",
            "В этой таблице PASS означает улучшение, FAIL — регресс, WARN — добавлена или удалена проверка, SKIP — без изменений либо «не применимо» (переход в SKIP или из SKIP).",
        ],
        privileged=new.privileged,
    )
    return render_html(synthetic, path=path)
