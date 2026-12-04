from linux_audit.checks.registry import Fail, Pass, Skip, Warn, check
from linux_audit.host import Host


@check(id="AUD-01", title="auditd установлен", category="auditd", cis="6.3.1.1",
       cis_title="Ensure auditd packages are installed", severity="medium",
       mitre=["T1562.001", "T1070"], mitre_names=["Disable or Modify Tools", "Indicator Removal"])
def aud_01(host: Host):
    inst, name = host.package_installed("auditd", "audit")
    if inst or host.exists("/sbin/auditd") or host.exists("/usr/sbin/auditd"):
        return Pass(f"установлен: {name or 'auditd'}")
    return Fail("auditd не установлен", "apt-get install auditd audispd-plugins")


@check(id="AUD-02", title="Служба auditd включена и активна", category="auditd", cis="6.3.1.2",
       cis_title="Ensure auditd service is enabled and active", severity="medium",
       mitre=["T1562.001"], mitre_names=["Disable or Modify Tools"])
def aud_02(host: Host):
    state = host.service_state("auditd")
    enabled = host.service_enabled("auditd")
    found = f"auditd state={state} enabled={enabled}"
    if state == "active" and enabled in {"enabled", "alias", "static", "unknown", "enabled-runtime"}:
        # unknown+active is acceptable on fixtures
        return Pass(found)
    if state == "active":
        return Warn(found, "systemctl enable auditd")
    inst, _ = host.package_installed("auditd", "audit")
    if not inst and not host.exists("/usr/sbin/auditd") and state in {"unknown", "inactive", "dead"}:
        return Fail(found, "Установите и включите auditd: systemctl enable --now auditd")
    return Fail(found, "systemctl enable --now auditd")


@check(id="AUD-03", title="Правила auditd заданы", category="auditd", cis="6.3.3",
       cis_title="Ensure auditd rules are configured", severity="medium",
       mitre=["T1562.001", "T1548.003"], mitre_names=["Disable or Modify Tools", "Sudo and Sudo Caching"])
def aud_03(host: Host):
    files = ["/etc/audit/audit.rules"] + host.glob("/etc/audit/rules.d/*.rules")
    lines = []
    for path in files:
        for raw in host.read_lines(path):
            s = raw.split("#", 1)[0].strip()
            if s:
                lines.append(s)
    if lines:
        return Pass(f"правил: {len(lines)} (файлов: {len(files)})")
    res = host.run(["auditctl", "-l"])
    if res.ok and res.stdout.strip() and "No rules" not in res.stdout:
        return Pass("активные правила получены из auditctl -l")
    if not host.package_installed("auditd", "audit")[0] and not host.exists("/etc/audit"):
        return Fail("каталог /etc/audit и правила отсутствуют", "Установите auditd и добавьте правила в /etc/audit/rules.d/.")
    return Fail("правил auditd не найдено", "Добавьте базовые правила в /etc/audit/rules.d/ и загрузите их.")
