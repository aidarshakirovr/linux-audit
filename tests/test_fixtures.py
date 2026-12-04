import pytest

from linux_audit.checks.registry import load_checks


def test_hardened_is_excellent(hardened_report):
    assert hardened_report.score >= 95
    fails = [r.id for r in hardened_report.results if r.status == "FAIL"]
    assert fails == []
    assert hardened_report.counts["PASS"] >= 120


def test_vulnerable_is_poor(vulnerable_report):
    assert vulnerable_report.score <= 25
    assert vulnerable_report.counts["FAIL"] >= 100


def test_every_check_ran_on_both(hardened_report, vulnerable_report):
    hard = {r.id: r for r in hardened_report.results}
    vuln = {r.id: r for r in vulnerable_report.results}
    expected = {s.id for s in load_checks()}
    assert set(hard) == expected
    assert set(vuln) == expected
    for cid, item in hard.items():
        assert item.status in {"PASS", "FAIL", "WARN", "SKIP"}
        assert item.found
        assert item.mitre
        assert vuln[cid].status in {"PASS", "FAIL", "WARN", "SKIP"}


@pytest.mark.parametrize("spec", load_checks(), ids=lambda s: s.id)
def test_each_check_has_expected_fixture_signal(spec, hardened_report, vulnerable_report):
    hard = next(r for r in hardened_report.results if r.id == spec.id)
    vuln = next(r for r in vulnerable_report.results if r.id == spec.id)
    # На hardened проверка не должна падать.
    assert hard.status != "FAIL", f"{spec.id} unexpectedly FAIL on hardened: {hard.found}"
    # На vulnerable большинство проверок падает. Исключения — права на
    # стандартные файлы и установленный sudo, их отдельно роняем в test_overrides.
    always_ok = {
        "SUDO-01",
        "FILE-01",
        "FILE-02",
        "FILE-03",
        "FILE-04",
        "FILE-05",
        "FILE-10",
        "MNT-05",
        "BAN-04",
    }
    if spec.id in always_ok:
        assert vuln.status in {"PASS", "FAIL", "WARN", "SKIP"}
    else:
        assert vuln.status in {"FAIL", "WARN", "SKIP"}, f"{spec.id} should not PASS on vulnerable: {vuln.found}"
