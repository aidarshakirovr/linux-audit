from linux_audit.checks.registry import Fail, Pass, Skip, Warn, check
from linux_audit.host import Host


def _journald_conf(host: Host) -> dict[str, str]:
    values: dict[str, str] = {}
    files = ["/etc/systemd/journald.conf"] + host.glob("/etc/systemd/journald.conf.d/*.conf")
    for path in files:
        for raw in host.read_lines(path):
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("[") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip()
    return values


@check(id="LOG-01", title="Служба журналирования активна", category="logging", cis="6.2.1.1.1",
       cis_title="Ensure journald service is enabled and active", severity="high",
       mitre=["T1562.001", "T1070.002"], mitre_names=["Disable or Modify Tools", "Log Deletion"])
def log_01(host: Host):
    j = host.service_state("systemd-journald")
    r = host.service_state("rsyslog")
    if j == "active" or r == "active":
        return Pass(f"systemd-journald={j}, rsyslog={r}")
    if host.exists("/usr/lib/systemd/systemd-journald") or host.exists("/lib/systemd/systemd-journald"):
        return Warn(f"journald установлен, состояние={j}", "systemctl enable --now systemd-journald")
    inst, _ = host.package_installed("rsyslog")
    if inst:
        return Fail(f"rsyslog установлен, но не активен ({r})", "systemctl enable --now rsyslog")
    return Fail(
        f"активного журналирования не видно (journald={j}, rsyslog={r})",
        "Включите systemd-journald или rsyslog.",
    )


@check(id="LOG-02", title="journald хранит логи на диске", category="logging", cis="6.2.1.1.5",
       cis_title="Ensure journald Storage is configured", severity="medium",
       mitre=["T1070.002", "T1562.006"], mitre_names=["Log Deletion", "Indicator Blocking"])
def log_02(host: Host):
    conf = _journald_conf(host)
    val = (conf.get("Storage") or "auto").lower()
    if val in {"persistent", "auto"}:
        return Pass(f"Storage={val}")
    if val == "volatile":
        return Fail("Storage=volatile", "Задайте Storage=persistent в /etc/systemd/journald.conf.")
    if val == "none":
        return Fail("Storage=none", "Задайте Storage=persistent в journald.conf.")
    return Warn(f"Storage={val}", "Рекомендуется Storage=persistent.")


@check(id="LOG-03", title="journald сжимает логи", category="logging", cis="6.2.1.1.6",
       cis_title="Ensure journald Compress is configured", severity="low",
       mitre=["T1562.006"], mitre_names=["Indicator Blocking"])
def log_03(host: Host):
    conf = _journald_conf(host)
    val = (conf.get("Compress") or "yes").lower()
    if val in {"yes", "1", "true"}:
        return Pass(f"Compress={val}")
    return Fail(f"Compress={val}", "Задайте Compress=yes в /etc/systemd/journald.conf.")


@check(id="LOG-04", title="rsyslog установлен или journald используется", category="logging", cis="6.2.1 / 6.2.2",
       cis_title="Ensure a logging service is installed", severity="medium",
       mitre=["T1562.001"], mitre_names=["Disable or Modify Tools"])
def log_04(host: Host):
    rsys, _ = host.package_installed("rsyslog")
    if rsys or host.exists("/usr/sbin/rsyslogd"):
        return Pass("rsyslog установлен")
    if host.exists("/usr/lib/systemd/systemd-journald") or host.exists("/lib/systemd/systemd-journald") or host.service_state("systemd-journald") == "active":
        return Pass("используется systemd-journald (rsyslog не обязателен)")
    return Fail("не найден ни rsyslog, ни journald", "Установите rsyslog или используйте systemd-journald.")


@check(id="LOG-05", title="Каталог /var/log не world-writable", category="logging", cis="6.2.2.1",
       cis_title="Ensure access to all logfiles has been configured", severity="medium",
       mitre=["T1070.002", "T1222.002"], mitre_names=["Log Deletion", "Linux and Mac File Permissions"])
def log_05(host: Host):
    if not host.exists("/var/log"):
        return Skip("/var/log не найден")
    st = host.stat("/var/log")
    if st.world_writable and not st.sticky:
        return Fail(f"/var/log режим {st.mode_oct()}", "chmod 0755 /var/log  # без записи для other")
    # check a few common files
    bad = []
    for name in host.listdir("/var/log")[:40]:
        path = f"/var/log/{name}"
        fs = host.stat(path)
        if fs.exists and fs.is_file and fs.world_writable:
            bad.append(f"{path} {fs.mode_oct()}")
    if bad:
        return Fail("; ".join(bad[:10]), "Уберите запись для other у файлов логов.")
    return Pass(f"/var/log {st.mode_oct()}, мировых на запись файлов логов не найдено")
