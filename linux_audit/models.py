"""Модели результатов проверки и отчёта."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Iterable


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    SKIP = "SKIP"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def weight(self) -> int:
        return {
            Severity.CRITICAL: 10,
            Severity.HIGH: 6,
            Severity.MEDIUM: 3,
            Severity.LOW: 1,
        }[self]

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
        }[self]


SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}


@dataclass
class CheckResult:
    id: str
    title: str
    category: str
    cis: str
    cis_title: str
    severity: str
    status: str
    found: str
    remediation: str
    mitre: list[str] = field(default_factory=list)
    mitre_names: list[str] = field(default_factory=list)
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Report:
    tool: str
    version: str
    hostname: str
    generated_at: str
    root: str
    score: int
    counts: dict[str, int]
    weights: dict[str, int]
    results: list[CheckResult]
    notes: list[str] = field(default_factory=list)
    privileged: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "hostname": self.hostname,
            "generated_at": self.generated_at,
            "root": self.root,
            "score": self.score,
            "counts": self.counts,
            "weights": self.weights,
            "privileged": self.privileged,
            "notes": self.notes,
            "results": [r.to_dict() for r in self.results],
        }

    def scored(self) -> Iterable[CheckResult]:
        for item in self.results:
            if item.status in (Status.PASS.value, Status.FAIL.value, Status.WARN.value):
                yield item


def compute_score(results: list[CheckResult]) -> tuple[int, dict[str, int]]:
    """Оценка 0–100: PASS даёт полный вес, WARN половину, FAIL ноль. SKIP не входит."""
    earned = 0.0
    total = 0
    for item in results:
        if item.status == Status.SKIP.value:
            continue
        weight = Severity(item.severity).weight
        total += weight
        if item.status == Status.PASS.value:
            earned += weight
        elif item.status == Status.WARN.value:
            earned += weight * 0.5
    if total == 0:
        return 0, {"earned": 0, "total": 0}
    score = int(round(100.0 * earned / total))
    return max(0, min(100, score)), {"earned": int(round(earned)), "total": total}


def count_statuses(results: list[CheckResult]) -> dict[str, int]:
    counts = {s.value: 0 for s in Status}
    for item in results:
        counts[item.status] = counts.get(item.status, 0) + 1
    counts["total"] = len(results)
    return counts
