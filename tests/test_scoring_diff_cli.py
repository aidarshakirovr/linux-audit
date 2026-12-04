import json
from pathlib import Path

from linux_audit.engine import should_fail_exit
from linux_audit.host import Host
from linux_audit.models import CheckResult, Report, compute_score
from linux_audit.cli import main
from linux_audit.reports.diff import diff_reports, render_diff_text
from linux_audit.reports.fixscript import render_fix_script
from linux_audit.reports.html import render_html
from linux_audit.reports.json_report import report_from_dict, write_json


def _res(cid, status, severity="high"):
    return CheckResult(
        id=cid,
        title=cid,
        category="t",
        cis="1",
        cis_title="t",
        severity=severity,
        status=status,
        found="x",
        remediation="fix it",
        mitre=["T1078"],
        mitre_names=["Valid Accounts"],
    )


def test_score_weights():
    results = [
        _res("A", "PASS", "critical"),  # 10
        _res("B", "FAIL", "critical"),  # 0
        _res("C", "WARN", "high"),  # 3
        _res("D", "SKIP", "critical"),  # ignore
    ]
    score, weights = compute_score(results)
    # total = 10+10+6 = 26, earned = 10+3 = 13 -> 50
    assert weights["total"] == 26
    assert score == 50


def test_fail_exit_threshold():
    report = Report(
        tool="t",
        version="1",
        hostname="h",
        generated_at="now",
        root="/",
        score=10,
        counts={},
        weights={},
        results=[_res("A", "FAIL", "low"), _res("B", "PASS", "critical")],
    )
    assert should_fail_exit(report, "low")
    assert not should_fail_exit(report, "high")


def test_diff_and_json(tmp_path, hardened_report, vulnerable_report):
    old_p = tmp_path / "old.json"
    new_p = tmp_path / "new.json"
    write_json(vulnerable_report, str(old_p))
    write_json(hardened_report, str(new_p))
    loaded = report_from_dict(json.loads(old_p.read_text()))
    assert loaded.score == vulnerable_report.score
    items = diff_reports(vulnerable_report, hardened_report)
    improved = [i for i in items if i.change == "improved"]
    assert improved
    text = render_diff_text(vulnerable_report, hardened_report, items)
    assert "улучшились" in text
    assert hardened_report.score > vulnerable_report.score


def test_fix_script_and_html(tmp_path, vulnerable_report):
    script = render_fix_script(vulnerable_report, str(tmp_path / "fix.sh"))
    assert script.startswith("#!/bin/bash")
    assert "ничего не применяет" in script or "не применяется" in script or "просмотреть вручную" in script
    assert "SSH-18" in script
    html = render_html(vulnerable_report, str(tmp_path / "r.html"))
    assert "function draw" in html
    assert "DATA =" in html
    assert "SSH-18" in html
    assert "http://" not in html.split("DATA =", 1)[0]  # no CDN in head


def test_cli_list_and_scan(tmp_path, capsys):
    fixtures = Path(__file__).resolve().parent / "fixtures" / "hardened"
    assert main(["list"]) == 0
    out = capsys.readouterr().out
    assert "SSH-18" in out
    html = tmp_path / "h.html"
    js = tmp_path / "h.json"
    fix = tmp_path / "fix.sh"
    code = main(
        [
            "scan",
            "--root",
            str(fixtures),
            "--html",
            str(html),
            "--json",
            str(js),
            "--fix-script",
            str(fix),
            "--fail-on",
            "never",
            "--quiet",
        ]
    )
    assert code == 0
    assert html.exists() and js.exists() and fix.exists()
    code = main(["diff", str(js), str(js)])
    assert code == 0


def test_overrides_for_always_ok_checks(tmp_path):
    """Проверки, которые на обеих фикстурах могут быть PASS, роняем отдельно."""
    from linux_audit.checks.files import file_01, file_02
    from linux_audit.checks.sudo import sudo_01
    from linux_audit.checks.mounts import mnt_05
    from linux_audit.checks.banners import ban_04

    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\n")
    (tmp_path / "etc/passwd").chmod(0o666)
    (tmp_path / ".linux-audit").mkdir()
    (tmp_path / ".linux-audit/stat.json").write_text(
        '{"/etc/passwd": {"owner": "root", "group": "root", "uid": 0, "gid": 0}}'
    )
    host = Host(root=str(tmp_path))
    assert file_01(host).status == "FAIL"

    (tmp_path / "etc/shadow").write_text("root:*:1:0:99999:7:::\n")
    (tmp_path / "etc/shadow").chmod(0o666)
    (tmp_path / ".linux-audit/stat.json").write_text(
        '{"/etc/shadow": {"owner": "root", "group": "shadow", "uid": 0, "gid": 42},'
        ' "/etc/passwd": {"owner": "root", "group": "root", "uid": 0, "gid": 0}}'
    )
    host = Host(root=str(tmp_path))
    assert file_02(host).status == "FAIL"

    # sudo missing
    (tmp_path / ".linux-audit/packages.txt").write_text("bash\n")
    host = Host(root=str(tmp_path))
    assert sudo_01(host).status == "FAIL"

    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/mounts").write_text("/dev/sda1 / ext4 rw 0 0\n")
    host = Host(root=str(tmp_path))
    assert mnt_05(host).status == "FAIL"

    (tmp_path / "etc/issue").write_text("ok\n")
    (tmp_path / "etc/issue").chmod(0o666)
    (tmp_path / ".linux-audit/stat.json").write_text(
        '{"/etc/issue": {"owner": "root", "group": "root", "uid": 0, "gid": 0}}'
    )
    host = Host(root=str(tmp_path))
    assert ban_04(host).status == "FAIL"


def _mini_report(results):
    return Report(
        tool="t",
        version="1",
        hostname="h",
        generated_at="now",
        root="/",
        score=0,
        counts={},
        weights={},
        results=results,
    )


def test_skip_transitions_are_not_applicable():
    """Переход в SKIP или из SKIP — отдельная категория, не регресс."""
    cases = [
        ("FAIL", "SKIP"),
        ("WARN", "SKIP"),
        ("PASS", "SKIP"),
        ("SKIP", "FAIL"),
        ("SKIP", "WARN"),
        ("SKIP", "PASS"),
    ]
    for old_status, new_status in cases:
        old = _mini_report([_res("DOCK-03", old_status)])
        new = _mini_report([_res("DOCK-03", new_status)])
        items = diff_reports(old, new)
        assert len(items) == 1
        assert items[0].change == "not_applicable", (old_status, new_status, items[0].change)
        text = render_diff_text(old, new, items)
        assert "не применимо" in text
        assert "ухудшились 0" in text

    # Одинаковый SKIP остаётся «без изменений».
    same = diff_reports(_mini_report([_res("X", "SKIP")]), _mini_report([_res("X", "SKIP")]))
    assert same[0].change == "unchanged"

    # Обычный регресс и улучшение без SKIP по-прежнему работают.
    reg = diff_reports(_mini_report([_res("Y", "PASS")]), _mini_report([_res("Y", "FAIL")]))
    assert reg[0].change == "regressed"
    imp = diff_reports(_mini_report([_res("Y", "FAIL")]), _mini_report([_res("Y", "PASS")]))
    assert imp[0].change == "improved"


def test_fixture_diff_does_not_treat_skip_as_regression(hardened_report, vulnerable_report):
    items = diff_reports(vulnerable_report, hardened_report)
    skipped = [i for i in items if i.change == "not_applicable"]
    assert any(i.id == "DOCK-03" for i in skipped)
    assert all(i.change != "regressed" or "SKIP" not in {i.old_status, i.new_status} for i in items)
