"""Запуск набора проверок и сбор отчёта."""

from __future__ import annotations

from datetime import datetime, timezone, timedelta
from typing import Iterable

from linux_audit import __version__
from linux_audit.checks.registry import CheckSpec, load_checks
from linux_audit.host import Host
from linux_audit.models import (
    CheckResult,
    Report,
    SEVERITY_ORDER,
    Status,
    compute_score,
    count_statuses,
)

MSK = timezone(timedelta(hours=3))


def select_checks(
    specs: Iterable[CheckSpec],
    only: list[str] | None = None,
    skip: list[str] | None = None,
    min_severity: str | None = None,
) -> list[CheckSpec]:
    only = [x.lower() for x in (only or [])]
    skip = [x.lower() for x in (skip or [])]
    min_rank = SEVERITY_ORDER.get((min_severity or "low").lower(), 1)
    selected = []
    for spec in specs:
        token_id = spec.id.lower()
        cat = spec.category.lower()
        if only:
            if not any(token_id == t or token_id.startswith(t + "-") or cat == t or t in token_id for t in only):
                continue
        if skip and any(token_id == t or token_id.startswith(t + "-") or cat == t for t in skip):
            continue
        if SEVERITY_ORDER.get(spec.severity, 0) < min_rank:
            continue
        selected.append(spec)
    return selected


def run_scan(
    host: Host,
    only: list[str] | None = None,
    skip: list[str] | None = None,
    min_severity: str | None = None,
) -> Report:
    load_checks()
    specs = select_checks(load_checks(), only=only, skip=skip, min_severity=min_severity)
    results: list[CheckResult] = [spec.run(host) for spec in specs]
    score, weights = compute_score(results)
    notes = []
    if not host.is_virtual and not host.is_root_user:
        notes.append("Запуск без root: часть проверок получила SKIP (shadow, auditd, файрвол, часть sysctl).")
    if host.is_virtual:
        notes.append(f"Аудит выполнен относительно корня {host.root} (фикстура или chroot-дерево).")
    now = datetime.now(MSK).strftime("%Y-%m-%d %H:%M:%S MSK")
    return Report(
        tool="linux-audit",
        version=__version__,
        hostname=host.hostname(),
        generated_at=now,
        root=host.root,
        score=score,
        counts=count_statuses(results),
        weights=weights,
        results=results,
        notes=notes,
        privileged=host.is_root_user,
    )


def should_fail_exit(report: Report, fail_on: str = "low") -> bool:
    """Ненулевой код, если есть FAIL с серьёзностью не ниже порога."""
    rank = SEVERITY_ORDER.get(fail_on.lower(), 1)
    for item in report.results:
        if item.status == Status.FAIL.value and SEVERITY_ORDER.get(item.severity, 0) >= rank:
            return True
    return False
