from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from linux_audit.host import Host
from linux_audit.models import CheckResult, Status


@dataclass
class Outcome:
    status: str
    found: str
    remediation: str = ""

    @staticmethod
    def passed(found: str, remediation: str = "") -> "Outcome":
        return Outcome(Status.PASS.value, found, remediation)

    @staticmethod
    def failed(found: str, remediation: str) -> "Outcome":
        return Outcome(Status.FAIL.value, found, remediation)

    @staticmethod
    def warned(found: str, remediation: str) -> "Outcome":
        return Outcome(Status.WARN.value, found, remediation)

    @staticmethod
    def skipped(found: str, remediation: str = "Проверка пропущена: недостаточно прав или данных.") -> "Outcome":
        return Outcome(Status.SKIP.value, found, remediation)


Pass = Outcome.passed
Fail = Outcome.failed
Warn = Outcome.warned
Skip = Outcome.skipped


@dataclass
class CheckSpec:
    id: str
    title: str
    category: str
    cis: str
    cis_title: str
    severity: str
    mitre: list[str]
    mitre_names: list[str]
    rationale: str
    func: Callable[[Host], Outcome] = field(repr=False)

    def run(self, host: Host) -> CheckResult:
        try:
            out = self.func(host)
        except PermissionError:
            out = Skip("нет прав", "Запустите с правами, достаточными для чтения этого объекта.")
        except Exception as exc:  # защищаем весь прогон от одной сломанной проверки
            out = Warn(f"ошибка проверки: {exc}", "Сообщите об ошибке и повторите проверку.")
        return CheckResult(
            id=self.id,
            title=self.title,
            category=self.category,
            cis=self.cis,
            cis_title=self.cis_title,
            severity=self.severity,
            status=out.status,
            found=out.found,
            remediation=out.remediation,
            mitre=list(self.mitre),
            mitre_names=list(self.mitre_names),
            rationale=self.rationale,
        )


_CHECKS: list[CheckSpec] = []
_INDEX: dict[str, CheckSpec] = {}


def check(
    *,
    id: str,
    title: str,
    category: str,
    cis: str,
    cis_title: str,
    severity: str,
    mitre: list[str],
    mitre_names: list[str] | None = None,
    rationale: str = "",
):
    def decorator(func: Callable[[Host], Outcome]) -> Callable[[Host], Outcome]:
        names = mitre_names or [m.split(":", 1)[-1] if ":" in m else m for m in mitre]
        spec = CheckSpec(
            id=id,
            title=title,
            category=category,
            cis=cis,
            cis_title=cis_title,
            severity=severity,
            mitre=mitre,
            mitre_names=names,
            rationale=rationale,
            func=func,
        )
        if id in _INDEX:
            raise ValueError(f"дублирующийся id проверки: {id}")
        _CHECKS.append(spec)
        _INDEX[id] = spec
        return func

    return decorator


def all_checks() -> list[CheckSpec]:
    return list(_CHECKS)


def get_check(check_id: str) -> CheckSpec:
    return _INDEX[check_id]


def load_checks() -> list[CheckSpec]:
    # импорт пакета регистрирует проверки
    import linux_audit.checks  # noqa: F401

    return all_checks()
