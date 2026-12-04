from linux_audit.checks.registry import Fail, Pass, check
from linux_audit.host import Host

# id, cis, packages, title, severity, mitre
_PACKAGES = [
    ("PKG-01", "2.2.4", ("telnet", "telnet-client"), "Клиент telnet не установлен", "high", "T1021", "Remote Services"),
    ("PKG-02", "2.2.2", ("rsh-client", "rsh-redone-client"), "Клиент rsh не установлен", "high", "T1021", "Remote Services"),
    ("PKG-03", "2.2.3", ("talk",), "Клиент talk не установлен", "low", "T1021", "Remote Services"),
    ("PKG-04", "2.2.1", ("nis", "yp-tools", "ypbind"), "Клиент NIS не установлен", "medium", "T1557", "Adversary-in-the-Middle"),
    ("PKG-05", "2.2.6", ("ftp",), "Клиент ftp не установлен", "medium", "T1021", "Remote Services"),
    ("PKG-06", "2.1.6", ("vsftpd", "proftpd-basic", "tftpd-hpa"), "FTP/TFTP-сервер не установлен", "high", "T1021", "Remote Services"),
    ("PKG-07", "2.1.19", ("xinetd",), "xinetd не установлен", "medium", "T1543.002", "Create or Modify System Process: systemd"),
    ("PKG-08", "2.1.16", ("tftpd", "tftpd-hpa"), "TFTP-сервер не установлен", "high", "T1021", "Remote Services"),
]


def _factory(pid, cis, names, title, severity, mitre, mname):
    def _fn(host: Host, _names=names):
        inst, found = host.package_installed(*_names)
        if inst:
            return Fail(f"установлен: {found}", f"apt-get purge {' '.join(_names)}")
        return Pass("не установлен: " + ", ".join(_names))

    _fn.__name__ = pid.lower().replace("-", "_")
    check(
        id=pid,
        title=title,
        category="packages",
        cis=cis,
        cis_title=f"Ensure {' / '.join(names)} is not installed / not in use",
        severity=severity,
        mitre=[mitre],
        mitre_names=[mname],
    )(_fn)


for row in _PACKAGES:
    _factory(*row)


@check(id="PKG-09", title="Automatic Error Reporting (Apport) выключен", category="packages", cis="1.5.5",
       cis_title="Ensure Automatic Error Reporting is not enabled", severity="low",
       mitre=["T1562.001"], mitre_names=["Impair Defenses: Disable or Modify Tools"])
def pkg_09(host: Host):
    text = host.read_text("/etc/default/apport") or ""
    enabled = None
    for line in text.splitlines():
        s = line.split("#", 1)[0].strip()
        if s.startswith("enabled"):
            enabled = s.split("=", 1)[-1].strip().strip('"')
    state = host.service_state("apport")
    if enabled in {"0", "false", "no"} or (not text and state in {"inactive", "dead", "unknown"} and not host.package_installed("apport")[0]):
        return Pass(f"apport enabled={enabled} service={state}")
    if enabled == "1" or state == "active":
        return Fail(f"apport enabled={enabled} service={state}", "Установите enabled=0 в /etc/default/apport и остановите службу.")
    if not text and not host.exists("/etc/default/apport"):
        return Pass("Apport не установлен")
    return Pass(f"apport не активен (enabled={enabled}, service={state})")
