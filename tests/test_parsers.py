from linux_audit.host import Host
from linux_audit.parsers import (
    collect_listeners,
    parse_proc_net,
    parse_sshd_config,
    parse_sudoers,
    sshd_effective,
)


def test_sshd_first_occurrence_and_include(tmp_path):
    ssh = tmp_path / "etc" / "ssh"
    (ssh / "sshd_config.d").mkdir(parents=True)
    (ssh / "sshd_config").write_text(
        "PermitRootLogin no\nInclude /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"
        "Match User alice\nPermitRootLogin yes\n"
    )
    (ssh / "sshd_config.d" / "extra.conf").write_text("MaxAuthTries 3\n")
    host = Host(root=str(tmp_path))
    cfg = parse_sshd_config(host)
    assert cfg["permitrootlogin"] == "no"  # first wins, Match ignored
    assert cfg["maxauthtries"] == "3"


def test_sshd_t_preferred(tmp_path):
    (tmp_path / "etc/ssh").mkdir(parents=True)
    (tmp_path / "etc/ssh/sshd_config").write_text("PermitRootLogin yes\n")
    (tmp_path / ".linux-audit").mkdir()
    (tmp_path / ".linux-audit/commands.json").write_text('{"sshd -T": "permitrootlogin no\\n"}')
    host = Host(root=str(tmp_path))
    cfg, src = sshd_effective(host)
    assert src == "sshd -T"
    assert cfg["permitrootlogin"] == "no"


def test_sudoers_nopasswd_and_defaults(tmp_path):
    (tmp_path / "etc/sudoers.d").mkdir(parents=True)
    (tmp_path / "etc/sudoers").write_text('Defaults use_pty, logfile="/var/log/sudo.log"\n')
    (tmp_path / "etc/sudoers.d/x").write_text("alice ALL=(ALL) NOPASSWD: ALL\nDefaults !authenticate\n")
    data = parse_sudoers(Host(root=str(tmp_path)))
    assert data["defaults"]["use_pty"] == "true"
    assert data["defaults"]["logfile"] == "/var/log/sudo.log"
    assert data["nopasswd"]
    assert data["no_authenticate"]


def test_proc_net_listen_ports():
    text = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 00000000 100 0 0 10 0\n"
        "   1: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 00000000 100 0 0 10 0\n"
        "   2: 00000000:0015 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 3 1 00000000 100 0 0 10 0\n"
    )
    items = parse_proc_net(text)
    ports = {(i["ip"], i["port"]) for i in items}
    assert ("0.0.0.0", 22) in ports
    assert ("127.0.0.1", 80) in ports
    assert all(p != 21 for _, p in ports)  # 01 is not LISTEN


def test_collect_listeners_from_ss(tmp_path):
    (tmp_path / ".linux-audit").mkdir()
    (tmp_path / ".linux-audit/commands.json").write_text(
        '{"ss -tulpn": "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\\ntcp LISTEN 0 128 0.0.0.0:23 0.0.0.0:* users:((\\"telnetd\\",pid=1,fd=3))\\n"}'
    )
    items = collect_listeners(Host(root=str(tmp_path)))
    assert any(i["port"] == 23 and i["process"] == "telnetd" for i in items)


def test_abspath_live_root():
    """Корень / не должен отсекать системные пути вроде /.linux-audit и /etc/passwd."""
    host = Host(root="/")
    assert host.abspath("/etc/passwd") == "/etc/passwd"
    assert host.abspath("/.linux-audit") == "/.linux-audit"
    assert host.exists("/etc/passwd")
    # выход за корень в виртуальном дереве по-прежнему запрещён
    import pytest
    from linux_audit.host import PathEscapeError
    virt = Host(root="/tmp")
    with pytest.raises(PathEscapeError):
        virt.abspath("/../../etc/passwd")
