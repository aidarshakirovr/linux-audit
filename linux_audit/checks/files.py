from linux_audit.checks.helpers import file_perm_result, walk_limited
from linux_audit.checks.registry import Fail, Pass, Skip, Warn, check
from linux_audit.host import Host, resolve_owner


@check(id="FILE-01", title="Права на /etc/passwd", category="files", cis="7.1.1",
       cis_title="Ensure permissions on /etc/passwd are configured", severity="high",
       mitre=["T1222.002", "T1003.008"], mitre_names=["Linux and Mac File Permissions", "/etc/passwd and /etc/shadow"])
def file_01(host: Host):
    return file_perm_result(host, "/etc/passwd", 0o644, ("root",), ("root",))


@check(id="FILE-02", title="Права на /etc/shadow", category="files", cis="7.1.5",
       cis_title="Ensure permissions on /etc/shadow are configured", severity="critical",
       mitre=["T1003.008", "T1222.002"], mitre_names=["/etc/passwd and /etc/shadow", "Linux and Mac File Permissions"])
def file_02(host: Host):
    if not host.exists("/etc/shadow"):
        return Skip("/etc/shadow не найден")
    return file_perm_result(host, "/etc/shadow", 0o640, ("root",), ("root", "shadow"))


@check(id="FILE-03", title="Права на /etc/gshadow", category="files", cis="7.1.7",
       cis_title="Ensure permissions on /etc/gshadow are configured", severity="high",
       mitre=["T1003.008", "T1222.002"], mitre_names=["/etc/passwd and /etc/shadow", "Linux and Mac File Permissions"])
def file_03(host: Host):
    if not host.exists("/etc/gshadow"):
        return Skip("/etc/gshadow не найден")
    return file_perm_result(host, "/etc/gshadow", 0o640, ("root",), ("root", "shadow"))


@check(id="FILE-04", title="Права на /etc/group", category="files", cis="7.1.3",
       cis_title="Ensure permissions on /etc/group are configured", severity="medium",
       mitre=["T1222.002"], mitre_names=["Linux and Mac File Permissions"])
def file_04(host: Host):
    return file_perm_result(host, "/etc/group", 0o644, ("root",), ("root",))


@check(id="FILE-05", title="Права на /etc/passwd-", category="files", cis="7.1.2",
       cis_title="Ensure permissions on /etc/passwd- are configured", severity="medium",
       mitre=["T1222.002", "T1003.008"], mitre_names=["Linux and Mac File Permissions", "/etc/passwd and /etc/shadow"])
def file_05(host: Host):
    if not host.exists("/etc/passwd-"):
        return Pass("/etc/passwd- отсутствует")
    return file_perm_result(host, "/etc/passwd-", 0o644, ("root",), ("root",))


@check(id="FILE-06", title="Права на /etc/crontab", category="files", cis="2.4.1.2",
       cis_title="Ensure permissions on /etc/crontab are configured", severity="medium",
       mitre=["T1053.003", "T1222.002"], mitre_names=["Scheduled Task/Job: Cron", "Linux and Mac File Permissions"])
def file_06(host: Host):
    if not host.exists("/etc/crontab"):
        return Skip("/etc/crontab не найден")
    return file_perm_result(host, "/etc/crontab", 0o600, ("root",), ("root",))


@check(id="FILE-07", title="Права на каталоги cron", category="files", cis="2.4.1.7",
       cis_title="Ensure permissions on /etc/cron.d are configured", severity="medium",
       mitre=["T1053.003", "T1222.002"], mitre_names=["Scheduled Task/Job: Cron", "Linux and Mac File Permissions"])
def file_07(host: Host):
    dirs = ["/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.d"]
    present = [d for d in dirs if host.exists(d)]
    if not present:
        return Skip("каталоги cron не найдены")
    bad = []
    ok = []
    for path in present:
        st = host.stat(path)
        owner, group = st.owner, st.group
        if owner.isdigit():
            owner, group = resolve_owner(host, st)
        from linux_audit.checks.helpers import mode_not_wider
        if st.exists and mode_not_wider(st.mode, 0o700) and owner == "root":
            ok.append(f"{path} {st.mode_oct()}")
        else:
            bad.append(f"{path} {st.mode_oct()} {owner}:{group}")
    if bad:
        return Fail("; ".join(bad), "chown root:root и chmod 0700 для /etc/cron.*")
    return Pass("; ".join(ok))


@check(id="FILE-08", title="Нет посторонних world-writable файлов", category="files", cis="7.1.11",
       cis_title="Ensure world writable files and directories are secured", severity="high",
       mitre=["T1222.002", "T1574"], mitre_names=["Linux and Mac File Permissions", "Hijack Execution Flow"])
def file_08(host: Host):
    roots = ["/tmp", "/var/tmp", "/home", "/opt", "/root", "/etc", "/usr/local"]
    found = []
    timed = False
    for st, timeout in walk_limited(host, roots, timeout=3.0, max_nodes=3000):
        if timeout:
            timed = True
            continue
        if not st.exists:
            continue
        if st.world_writable and not st.sticky and (st.is_file or st.is_dir):
            kind = "каталог" if st.is_dir else "файл"
            found.append(f"{st.path} {st.mode_oct()} ({kind})")
            if len(found) >= 15:
                break
    if found:
        extra = " (обход ограничен по времени, список неполный)" if timed else ""
        return Fail("; ".join(found) + extra, "Уберите право на запись для other (chmod o-w) или поставьте sticky bit на каталог (chmod +t).")
    if timed:
        return Warn("за отведённое время world-writable файлов и каталогов не найдено, обход неполный", "Повторите поиск от root без ограничения, если требуется полный аудит.")
    return Pass("в ограниченных путях нет world-writable файлов и каталогов без sticky")


@check(id="FILE-09", title="SUID/SGID в подозрительных путях", category="files", cis="7.1.13",
       cis_title="Ensure SUID and SGID files are reviewed", severity="medium",
       mitre=["T1548.001"], mitre_names=["Abuse Elevation Control Mechanism: Setuid and Setgid"])
def file_09(host: Host):
    roots = ["/tmp", "/var/tmp", "/home", "/opt", "/root"]
    found = []
    timed = False
    for st, timeout in walk_limited(host, roots, timeout=3.0, max_nodes=3000):
        if timeout:
            timed = True
            continue
        if not st.exists or not st.is_file:
            continue
        if st.suid or st.sgid:
            flag = "SUID" if st.suid else ""
            flag += " SGID" if st.sgid else ""
            found.append(f"{st.path} {flag.strip()} {st.mode_oct()}")
    if found:
        return Fail("; ".join(found), "Проверьте и уберите лишние SUID/SGID биты (chmod u-s,g-s).")
    msg = "в /tmp, /home, /opt, /root подозрительных SUID/SGID нет"
    if timed:
        return Warn(msg + " (обход неполный)", "При необходимости повторите полный поиск.")
    return Pass(msg)


@check(id="FILE-10", title="Права на /etc/shells", category="files", cis="7.1.9",
       cis_title="Ensure permissions on /etc/shells are configured", severity="low",
       mitre=["T1222.002"], mitre_names=["Linux and Mac File Permissions"])
def file_10(host: Host):
    if not host.exists("/etc/shells"):
        return Skip("/etc/shells не найден")
    return file_perm_result(host, "/etc/shells", 0o644, ("root",), ("root",))


@check(id="FILE-11", title="Права на /etc/group-", category="files", cis="7.1.4",
       cis_title="Ensure permissions on /etc/group- are configured", severity="medium",
       mitre=["T1222.002"], mitre_names=["Linux and Mac File Permissions"])
def file_11(host: Host):
    if not host.exists("/etc/group-"):
        return Pass("/etc/group- отсутствует")
    return file_perm_result(host, "/etc/group-", 0o644, ("root",), ("root",))


@check(id="FILE-12", title="Права на /etc/shadow-", category="files", cis="7.1.6",
       cis_title="Ensure permissions on /etc/shadow- are configured", severity="critical",
       mitre=["T1003.008", "T1222.002"], mitre_names=["/etc/passwd and /etc/shadow", "Linux and Mac File Permissions"])
def file_12(host: Host):
    if not host.exists("/etc/shadow-"):
        return Pass("/etc/shadow- отсутствует")
    return file_perm_result(host, "/etc/shadow-", 0o640, ("root",), ("root", "shadow"))

