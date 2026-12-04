from linux_audit.checks.registry import Fail, Pass, Warn, check
from linux_audit.host import Host
from linux_audit.parsers import module_available, parse_modprobe_blacklist

# (id, cis, module, title-ru, severity, mitre, mitre_name)
_FS_MODULES = [
    ("MOD-01", "1.1.1.1", "cramfs", "Модуль cramfs отключён", "medium", ["T1611", "T1059"], "Escape to Host"),
    ("MOD-02", "1.1.1.2", "freevxfs", "Модуль freevxfs отключён", "low", ["T1611"], "Escape to Host"),
    ("MOD-03", "1.1.1.3", "hfs", "Модуль hfs отключён", "low", ["T1091"], "Replication Through Removable Media"),
    ("MOD-04", "1.1.1.4", "hfsplus", "Модуль hfsplus отключён", "low", ["T1091"], "Replication Through Removable Media"),
    ("MOD-05", "1.1.1.5", "jffs2", "Модуль jffs2 отключён", "low", ["T1611"], "Escape to Host"),
    ("MOD-06", "1.1.1.7", "udf", "Модуль udf отключён", "low", ["T1091"], "Replication Through Removable Media"),
    ("MOD-07", "1.1.1.8", "usb-storage", "Модуль usb-storage отключён", "medium", ["T1091"], "Replication Through Removable Media"),
    ("MOD-08", "3.2.1", "dccp", "Модуль dccp отключён", "medium", ["T1090"], "Proxy"),
    ("MOD-09", "3.2.2", "tipc", "Модуль tipc отключён", "medium", ["T1090"], "Proxy"),
    ("MOD-10", "3.2.3", "rds", "Модуль rds отключён", "medium", ["T1090"], "Proxy"),
    ("MOD-11", "3.2.4", "sctp", "Модуль sctp отключён", "medium", ["T1090"], "Proxy"),
]


def _make(mid, cis, mod, title, severity, mitre, mname):
    def _fn(host: Host, _mod=mod):
        bl = parse_modprobe_blacklist(host)
        available, detail = module_available(host, _mod, bl)
        if not available:
            return Pass(f"{_mod}: {detail}")
        return Fail(
            f"{_mod}: {detail}",
            f"echo 'install {_mod} /bin/false' > /etc/modprobe.d/{_mod}.conf && echo 'blacklist {_mod}' >> /etc/modprobe.d/{_mod}.conf",
        )

    _fn.__name__ = mid.lower().replace("-", "_")
    check(
        id=mid,
        title=title,
        category="modules",
        cis=cis,
        cis_title=f"Ensure {mod} kernel module is not available",
        severity=severity,
        mitre=mitre,
        mitre_names=[mname],
    )(_fn)


for row in _FS_MODULES:
    _make(*row)


@check(id="MOD-12", title="Модуль squashfs (предупреждение)", category="modules", cis="1.1.1.6",
       cis_title="Ensure squashfs kernel module is not available", severity="low",
       mitre=["T1611"], mitre_names=["Escape to Host"],
       rationale="На Ubuntu squashfs часто нужен для snap. Проверка носит рекомендательный характер.")
def mod_12(host: Host):
    bl = parse_modprobe_blacklist(host)
    available, detail = module_available(host, "squashfs", bl)
    if not available:
        return Pass(f"squashfs: {detail}")
    return Warn(f"squashfs доступен: {detail}", "Отключайте squashfs только если snap и подобные ФС не используются.")
