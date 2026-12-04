from linux_audit.checks.registry import Fail, Pass, Skip, Warn, check
from linux_audit.host import Host

_DAEMONS = ("systemd-timesyncd", "chrony", "chronyd", "ntp", "ntpd", "openntpd")


@check(id="NTP-01", title="Синхронизация времени используется", category="ntp", cis="2.3.1.1",
       cis_title="Ensure a single time synchronization daemon is in use", severity="medium",
       mitre=["T1070.006", "T1497"], mitre_names=["Indicator Removal: Timestomp", "Virtualization/Sandbox Evasion"])
def ntp_01(host: Host):
    active = [n for n in _DAEMONS if host.service_state(n) == "active"]
    # unique families
    families = set()
    for n in active:
        if n in {"chrony", "chronyd"}:
            families.add("chrony")
        elif n in {"ntp", "ntpd", "openntpd"}:
            families.add("ntp")
        else:
            families.add(n)
    if len(families) == 1:
        return Pass("активен один демон: " + ", ".join(sorted(families)))
    if len(families) > 1:
        return Fail("одновременно активны: " + ", ".join(sorted(families)), "Оставьте один демон времени (chrony или systemd-timesyncd).")
    # package installed?
    if host.package_installed("chrony")[0] or host.package_installed("ntp")[0] or host.package_installed("systemd-timesyncd")[0]:
        return Fail("демон времени установлен, но не активен", "systemctl enable --now systemd-timesyncd  # либо chrony")
    # timedatectl
    res = host.run(["timedatectl"])
    if res.ok and "System clock synchronized: yes" in res.stdout:
        return Pass("timedatectl: часы синхронизированы")
    if res.ok and "NTP service: active" in res.stdout:
        return Pass("timedatectl: NTP service active")
    return Fail("синхронизация времени не обнаружена", "Установите и включите chrony или systemd-timesyncd.")


@check(id="NTP-02", title="Демон времени включён в автозагрузку", category="ntp", cis="2.3.3.3 / 2.3.2.2",
       cis_title="Ensure chrony/systemd-timesyncd is enabled and running", severity="low",
       mitre=["T1070.006"], mitre_names=["Indicator Removal: Timestomp"])
def ntp_02(host: Host):
    details = []
    for n in ("chrony", "chronyd", "systemd-timesyncd", "ntp"):
        st = host.service_state(n)
        en = host.service_enabled(n)
        if st != "unknown" or en not in {"unknown", ""}:
            details.append(f"{n} state={st} enabled={en}")
            if st == "active" and en in {"enabled", "static", "alias", "enabled-runtime", "unknown"}:
                return Pass(f"{n} активен, enabled={en}")
            if st == "active":
                return Warn(f"{n} активен, но enabled={en}", f"systemctl enable {n}")
    if details:
        return Fail("; ".join(details), "systemctl enable --now chrony  # либо systemd-timesyncd")
    return Skip("нет данных о службе времени")
