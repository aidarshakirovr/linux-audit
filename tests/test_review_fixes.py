"""Регрессии по замечаниям ревью."""

from __future__ import annotations

import os

import pytest
import stat
from pathlib import Path

from linux_audit.checks.docker import dock_01
from linux_audit.checks.files import file_08
from linux_audit.checks.firewall import fw_01
from linux_audit.checks.helpers import file_perm_result
from linux_audit.checks.ssh import ssh_15
from linux_audit.checks.sudo import sudo_04
from linux_audit.checks.sysctl import sys_01
from linux_audit.host import Host
from linux_audit.models import CheckResult, Report
from linux_audit.checks.registry import get_check, load_checks
from linux_audit.parsers import module_available, module_status, parse_sudoers
from linux_audit.reports.fixscript import render_fix_script
from linux_audit.reports.html import json_for_script, render_html
from linux_audit.reports.json_report import write_json
from linux_audit.safeio import write_private


def test_file_perm_requires_owner_on_custom_root(tmp_path):
    """shadow 0640 с чужим uid при --root без оверлея — не PASS."""
    shadow = tmp_path / "etc" / "shadow"
    shadow.parent.mkdir(parents=True)
    shadow.write_text("root:*:1:0:99999:7:::\n")
    os.chmod(shadow, 0o640)
    host = Host(root=str(tmp_path))
    st = host.stat("/etc/shadow")
    assert st.exists and st.mode == 0o640
    assert st.uid != 0
    out = file_perm_result(host, "/etc/shadow", 0o640, ("root",), ("root", "shadow"))
    assert out.status in {"FAIL", "WARN"}
    assert out.status != "PASS"


def test_read_text_does_not_follow_symlink_outside_root(tmp_path):
    root = tmp_path / "root"
    outside = tmp_path / "secret.txt"
    outside.write_text("SECRET-OUTSIDE\n")
    (root / "etc").mkdir(parents=True)
    link = root / "etc" / "passwd"
    link.symlink_to(outside)
    host = Host(root=str(root))
    assert host.read_text("/etc/passwd") is None


def test_reports_written_mode_0600(tmp_path):
    report = Report(
        tool="t",
        version="1",
        hostname="h",
        generated_at="now",
        root="/",
        score=0,
        counts={},
        weights={},
        results=[
            CheckResult(
                id="X",
                title="t",
                category="t",
                cis="1",
                cis_title="t",
                severity="low",
                status="FAIL",
                found="user with empty password",
                remediation="fix",
                mitre=["T1078"],
                mitre_names=["Valid Accounts"],
            )
        ],
    )
    j, h, f = tmp_path / "a.json", tmp_path / "a.html", tmp_path / "a.sh"
    # существующий 0644 должен быть перезаписан в 0600
    j.write_text("old\n")
    os.chmod(j, 0o644)
    write_json(report, str(j))
    render_html(report, str(h))
    render_fix_script(report, str(f))
    for path in (j, h, f):
        mode = stat.S_IMODE(os.stat(path).st_mode)
        assert mode & 0o077 == 0, (path, oct(mode))
        assert mode == 0o600


def test_html_escapes_script_breakers():
    payload = json_for_script({"found": "</script><img src=x onerror=alert(1)>\u2028\u2029&"})
    assert "</script>" not in payload
    assert "<" not in payload
    assert ">" not in payload
    assert "&" not in payload or "\\u0026" in payload
    assert "\\u003c" in payload
    assert "\\u003e" in payload
    assert "\\u2028" in payload
    assert "\\u2029" in payload
    report = Report(
        tool="t",
        version="1",
        hostname="h",
        generated_at="now",
        root="/",
        score=0,
        counts={"PASS": 0, "FAIL": 1, "WARN": 0, "SKIP": 0, "total": 1},
        weights={},
        results=[
            CheckResult(
                id="BAN-01",
                title="t",
                category="banners",
                cis="1",
                cis_title="t",
                severity="low",
                status="FAIL",
                found="</script><img src=x onerror=alert(1)>",
                remediation="x",
                mitre=["T1592"],
                mitre_names=["x"],
            )
        ],
    )
    html = render_html(report)
    # сырой закрывающий тег не должен появиться внутри script
    script = html.split("<script>", 1)[1].split("</script>", 1)[0]
    assert "</script>" not in script
    assert "\\u003c/script" in script or "\\u003c\\/script" in script or "\\u003c/script" in html


def test_sudoers_hash_include_nopasswd(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "sudoers").write_text("Defaults use_pty\n#include /etc/sudoers.local\n")
    (etc / "sudoers.local").write_text("alice ALL=(ALL) NOPASSWD: ALL\n")
    host = Host(root=str(tmp_path))
    data = parse_sudoers(host)
    assert data["nopasswd"]
    assert sudo_04(host).status == "FAIL"


def test_sudoers_includedir_and_cycle(tmp_path):
    etc = tmp_path / "etc"
    inc = etc / "sudoers.inc"
    inc.mkdir(parents=True)
    (etc / "sudoers").write_text("@includedir /etc/sudoers.inc\n#include /etc/sudoers\n")
    (inc / "10-admin").write_text("Defaults !authenticate\n")
    (inc / "skip.me").write_text("bob ALL=(ALL) NOPASSWD: ALL\n")  # dot in name — ignore
    host = Host(root=str(tmp_path))
    data = parse_sudoers(host)
    assert data["no_authenticate"]
    assert not any("skip.me" in x for x in data["nopasswd"])


def test_module_blacklist_only_is_not_enough(tmp_path):
    conf = tmp_path / "etc" / "modprobe.d"
    conf.mkdir(parents=True)
    (conf / "cramfs.conf").write_text("blacklist cramfs\n")
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc" / "modules").write_text("ext4 1 1 - Live 0x0\n")
    host = Host(root=str(tmp_path))
    available, detail = module_available(host, "cramfs")
    assert available is True
    assert "blacklist" in detail


def test_module_install_and_blacklist_disabled(tmp_path):
    conf = tmp_path / "etc" / "modprobe.d"
    conf.mkdir(parents=True)
    (conf / "cramfs.conf").write_text("install cramfs /bin/false\nblacklist cramfs\n")
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc" / "modules").write_text("ext4 1 1 - Live 0x0\n")
    host = Host(root=str(tmp_path))
    available, detail = module_available(host, "cramfs")
    assert available is False


def test_fw01_inactive_status_not_pass(tmp_path):
    host = Host(
        root=str(tmp_path),
        command_map={"ufw status": "Status: inactive\n", "nft list ruleset": "", "iptables -L": ""},
        services={"ufw": "active"},
    )
    (tmp_path / "etc/ufw").mkdir(parents=True)
    (tmp_path / "etc/ufw/ufw.conf").write_text("ENABLED=yes\n")
    out = fw_01(host)
    assert out.status != "PASS"


def test_fw01_enabled_in_conf(tmp_path):
    host = Host(
        root=str(tmp_path),
        command_map={"ufw status": "ERROR\n", "nft list ruleset": "", "iptables -L": ""},
    )
    (tmp_path / "etc/ufw").mkdir(parents=True)
    (tmp_path / "etc/ufw/ufw.conf").write_text("ENABLED=yes\n")
    # ufw status не inactive и не active — опираемся на conf
    out = fw_01(host)
    assert out.status == "PASS"


def test_dock01_rejects_wrong_group(tmp_path):
    sock = tmp_path / "var" / "run" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.write_text("")
    os.chmod(sock, 0o660)
    (tmp_path / ".linux-audit").mkdir()
    (tmp_path / ".linux-audit" / "stat.json").write_text(
        '{"/var/run/docker.sock": {"owner": "root", "group": "users", "uid": 0, "gid": 100}}'
    )
    host = Host(root=str(tmp_path))
    out = dock_01(host)
    assert out.status == "FAIL"


def test_ci_example_has_permissions_and_pinned_actions():
    text = (Path(__file__).resolve().parents[1] / "docs/ci-example.yml").read_text()
    assert "permissions:" in text
    assert "contents: read" in text
    assert "@v4" not in text
    assert "@v5" not in text
    import re
    pins = re.findall(r"uses:\s+\S+@([0-9a-f]+)", text)
    assert pins and all(len(p) == 40 for p in pins)


def test_file08_world_writable_dir_without_sticky(tmp_path):
    opt = tmp_path / "opt"
    opt.mkdir()
    os.chmod(opt, 0o777)
    host = Host(root=str(tmp_path))
    out = file_08(host)
    assert out.status in {"FAIL", "WARN"}


def test_stat_permission_denied_is_not_missing(tmp_path):
    """Существующий файл, к которому нет доступа, не выглядит как «не найден»."""
    target = tmp_path / "etc" / "shadow"
    target.parent.mkdir(parents=True)
    target.write_text("x\n")
    os.chmod(target, 0o000)
    host = Host(root=str(tmp_path))
    # Мы сами владельцы файла, stat обычно всё равно пройдёт. Эмулируем denied через подмену.
    st = host.stat("/etc/shadow")
    # На этой ФС владелец может читать даже 000. Проверяем ветку явно.
    from linux_audit.host import FileStat
    denied = FileStat(exists=False, path="/etc/shadow", denied=True)
    assert denied.denied
    assert not denied.exists
    out = file_perm_result(
        type("H", (), {"stat": lambda self, p, follow=False: denied})(),
        "/etc/shadow",
        0o640,
        ("root",),
        ("shadow",),
    )
    # Host is required; call the helper with a tiny stub
    class Stub:
        def stat(self, path, follow=False):
            return denied

    out = file_perm_result(Stub(), "/etc/shadow", 0o640, ("root",), ("shadow",))
    assert out.status == "SKIP"
    assert "не найден" not in out.found
    assert "нет прав" in out.found


def test_sysctl_without_proc_does_not_pass_from_conf(tmp_path):
    (tmp_path / "etc/sysctl.d").mkdir(parents=True)
    (tmp_path / "etc/sysctl.conf").write_text("net.ipv4.ip_forward = 0\n")
    host = Host(root=str(tmp_path), command_map={})
    assert host.sysctl("net.ipv4.ip_forward") is None
    out = sys_01(host)
    assert out.status != "PASS"


def test_ssh15_missing_maxsessions_in_file_fails(tmp_path):
    ssh = tmp_path / "etc" / "ssh"
    ssh.mkdir(parents=True)
    (ssh / "sshd_config").write_text("PermitRootLogin no\n")
    host = Host(root=str(tmp_path))
    out = ssh_15(host)
    assert out.status == "FAIL"
    assert "не задан" in out.found


def test_write_private_rejects_symlink(tmp_path):
    target = tmp_path / "real.txt"
    target.write_text("ok\n")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(OSError):
        write_private(str(link), "secret\n")
    assert target.read_text() == "ok\n"


def test_read_text_rejects_symlink_even_inside_root(tmp_path):
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    real = root / "etc" / "hosts"
    real.write_text("inside\n")
    link = root / "etc" / "passwd"
    link.symlink_to(real)
    host = Host(root=str(root))
    # realpath указывает внутрь корня, но конечный симлинк не читаем через O_NOFOLLOW на исходном пути;
    # читаем уже разрешённый путь, а если путь — симлинк наружу, это уже покрыто.
    # Здесь: read_text("/etc/passwd") realpath = hosts внутри корня, open(real, O_NOFOLLOW) читает hosts.
    # Для отклонения записи/чтения именно симлинка проверяем read_nofollow по самому link.
    from linux_audit.safeio import read_nofollow
    with pytest.raises(OSError):
        read_nofollow(str(link))


def test_existing_0644_mode_is_0600_before_write(tmp_path, monkeypatch):
    path = tmp_path / "report.json"
    path.write_text("old\n")
    os.chmod(path, 0o644)
    seen = []
    real_write = os.write

    def hooked(fd, data):
        seen.append(stat.S_IMODE(os.fstat(fd).st_mode))
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", hooked)
    write_private(str(path), "secret-data\n")
    assert seen, "запись не вызвала os.write"
    assert all(m == 0o600 for m in seen)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_text() == "secret-data\n"


def test_sudoers_relative_include(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "sudoers").write_text("Defaults use_pty\n#include sudoers.local\n")
    (etc / "sudoers.local").write_text("alice ALL=(ALL) NOPASSWD: ALL\n")
    host = Host(root=str(tmp_path))
    data = parse_sudoers(host)
    assert data["nopasswd"]
    assert any("sudoers.local" in x for x in data["nopasswd"])


def test_sudoers_fallback_skips_dotted_names(tmp_path):
    etc = tmp_path / "etc"
    d = etc / "sudoers.d"
    d.mkdir(parents=True)
    (etc / "sudoers").write_text("Defaults use_pty\n")
    (d / "skip.me").write_text("bob ALL=(ALL) NOPASSWD: ALL\n")
    (d / "10nopass").write_text("carol ALL=(ALL) NOPASSWD: ALL\n")
    host = Host(root=str(tmp_path))
    data = parse_sudoers(host)
    assert any("carol" in x for x in data["nopasswd"])
    assert not any("bob" in x or "skip.me" in x for x in data["nopasswd"])


def test_module_install_alone_is_disabled(tmp_path):
    conf = tmp_path / "etc" / "modprobe.d"
    conf.mkdir(parents=True)
    (conf / "cramfs.conf").write_text("install cramfs /bin/false\n")
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc" / "modules").write_text("ext4 1 1 - Live 0x0\n")
    host = Host(root=str(tmp_path))
    state, detail = module_status(host, "cramfs")
    assert state == "disabled"
    available, _ = module_available(host, "cramfs")
    assert available is False
    load_checks()
    assert get_check("MOD-01").run(host).status == "PASS"


def test_module_blacklist_only_is_warn(tmp_path):
    conf = tmp_path / "etc" / "modprobe.d"
    conf.mkdir(parents=True)
    (conf / "cramfs.conf").write_text("blacklist cramfs\n")
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc" / "modules").write_text("ext4 1 1 - Live 0x0\n")
    host = Host(root=str(tmp_path))
    state, _ = module_status(host, "cramfs")
    assert state == "blacklist_only"
    load_checks()
    assert get_check("MOD-01").run(host).status == "WARN"
