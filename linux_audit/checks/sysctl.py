from linux_audit.checks.helpers import parse_int
from linux_audit.checks.registry import Fail, Pass, Skip, check
from linux_audit.host import Host


def _eq(host: Host, key: str, expected: str | set[str], how: str):
    val = host.sysctl(key)
    if val is None:
        # try sibling all/default already handled by caller
        return Skip(f"{key} недоступен", "Нет прав на /proc/sys или sysctl.")
    allowed = expected if isinstance(expected, set) else {expected}
    found = f"{key}={val}"
    if val in allowed:
        return Pass(found)
    want = "|".join(sorted(allowed))
    return Fail(found, f"sysctl -w {key}={next(iter(allowed))} && echo '{key} = {next(iter(allowed))}' >> /etc/sysctl.d/99-hardening.conf  # допустимо: {want}")


def _all_default(host: Host, suffix: str, expected: str, ipv: str = "ipv4"):
    keys = [f"net.{ipv}.conf.all.{suffix}", f"net.{ipv}.conf.default.{suffix}"]
    values = []
    missing = []
    for key in keys:
        val = host.sysctl(key)
        if val is None:
            missing.append(key)
        else:
            values.append((key, val))
    if not values and missing:
        return Skip(f"{suffix} недоступен")
    bad = [f"{k}={v}" for k, v in values if v != expected]
    if bad:
        return Fail(
            ", ".join(f"{k}={v}" for k, v in values),
            " && ".join(f"sysctl -w {k}={expected}" for k, _ in values if _ != expected)
            + f"  # закрепите в /etc/sysctl.d (ожидается {expected})",
        )
    return Pass(", ".join(f"{k}={v}" for k, v in values))


@check(id="SYS-01", title="IP forwarding выключен", category="sysctl", cis="3.3.1",
       cis_title="Ensure ip forwarding is disabled", severity="high",
       mitre=["T1557", "T1599"], mitre_names=["Adversary-in-the-Middle", "Network Boundary Bridging"])
def sys_01(host: Host):
    return _eq(host, "net.ipv4.ip_forward", "0", "")


@check(id="SYS-02", title="Отправка ICMP redirect выключена", category="sysctl", cis="3.3.2",
       cis_title="Ensure packet redirect sending is disabled", severity="medium",
       mitre=["T1557"], mitre_names=["Adversary-in-the-Middle"])
def sys_02(host: Host):
    return _all_default(host, "send_redirects", "0")


@check(id="SYS-03", title="Игнорируются поддельные ICMP-ответы", category="sysctl", cis="3.3.3",
       cis_title="Ensure bogus icmp responses are ignored", severity="low",
       mitre=["T1498"], mitre_names=["Network Denial of Service"])
def sys_03(host: Host):
    return _eq(host, "net.ipv4.icmp_ignore_bogus_error_responses", "1", "")


@check(id="SYS-04", title="Игнорируются широковещательные ICMP", category="sysctl", cis="3.3.4",
       cis_title="Ensure broadcast icmp requests are ignored", severity="medium",
       mitre=["T1498"], mitre_names=["Network Denial of Service"])
def sys_04(host: Host):
    return _eq(host, "net.ipv4.icmp_echo_ignore_broadcasts", "1", "")


@check(id="SYS-05", title="Приём ICMP redirect выключен", category="sysctl", cis="3.3.5",
       cis_title="Ensure icmp redirects are not accepted", severity="medium",
       mitre=["T1557"], mitre_names=["Adversary-in-the-Middle"])
def sys_05(host: Host):
    return _all_default(host, "accept_redirects", "0")


@check(id="SYS-06", title="Приём secure ICMP redirect выключен", category="sysctl", cis="3.3.6",
       cis_title="Ensure secure icmp redirects are not accepted", severity="medium",
       mitre=["T1557"], mitre_names=["Adversary-in-the-Middle"])
def sys_06(host: Host):
    return _all_default(host, "secure_redirects", "0")


@check(id="SYS-07", title="Включён reverse path filtering", category="sysctl", cis="3.3.7",
       cis_title="Ensure reverse path filtering is enabled", severity="medium",
       mitre=["T1557", "T1599"], mitre_names=["Adversary-in-the-Middle", "Network Boundary Bridging"])
def sys_07(host: Host):
    keys = ["net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter"]
    values = [(k, host.sysctl(k)) for k in keys]
    if all(v is None for _, v in values):
        return Skip("rp_filter недоступен")
    bad = [f"{k}={v}" for k, v in values if v not in {"1", "2"}]
    found = ", ".join(f"{k}={v}" for k, v in values)
    if bad:
        return Fail(found, "Задайте net.ipv4.conf.all.rp_filter=1 (или 2) и то же для default.")
    return Pass(found)


@check(id="SYS-08", title="Source routed пакеты отклоняются", category="sysctl", cis="3.3.8",
       cis_title="Ensure source routed packets are not accepted", severity="medium",
       mitre=["T1557", "T1599"], mitre_names=["Adversary-in-the-Middle", "Network Boundary Bridging"])
def sys_08(host: Host):
    return _all_default(host, "accept_source_route", "0")


@check(id="SYS-09", title="Подозрительные пакеты логируются (log_martians)", category="sysctl", cis="3.3.9",
       cis_title="Ensure suspicious packets are logged", severity="low",
       mitre=["T1562.006"], mitre_names=["Impair Defenses: Indicator Blocking"])
def sys_09(host: Host):
    return _all_default(host, "log_martians", "1")


@check(id="SYS-10", title="Включены TCP SYN cookies", category="sysctl", cis="3.3.10",
       cis_title="Ensure tcp syn cookies is enabled", severity="medium",
       mitre=["T1499", "T1498"], mitre_names=["Endpoint Denial of Service", "Network Denial of Service"])
def sys_10(host: Host):
    return _eq(host, "net.ipv4.tcp_syncookies", "1", "")


@check(id="SYS-11", title="IPv6 router advertisements не принимаются", category="sysctl", cis="3.3.11",
       cis_title="Ensure ipv6 router advertisements are not accepted", severity="medium",
       mitre=["T1557"], mitre_names=["Adversary-in-the-Middle"])
def sys_11(host: Host):
    return _all_default(host, "accept_ra", "0", ipv="ipv6")


@check(id="SYS-12", title="ASLR включён (randomize_va_space=2)", category="sysctl", cis="1.5.1",
       cis_title="Ensure address space layout randomization is enabled", severity="high",
       mitre=["T1055"], mitre_names=["Process Injection"])
def sys_12(host: Host):
    return _eq(host, "kernel.randomize_va_space", "2", "")


@check(id="SYS-13", title="ptrace_scope ограничен", category="sysctl", cis="1.5.2",
       cis_title="Ensure ptrace_scope is restricted", severity="medium",
       mitre=["T1055", "T1622"], mitre_names=["Process Injection", "Debugger Evasion"])
def sys_13(host: Host):
    val = host.sysctl("kernel.yama.ptrace_scope")
    if val is None:
        return Skip("kernel.yama.ptrace_scope недоступен")
    n = parse_int(val)
    if n is not None and n >= 1:
        return Pass(f"kernel.yama.ptrace_scope={val}")
    return Fail(f"kernel.yama.ptrace_scope={val}", "Задайте kernel.yama.ptrace_scope=1 (или выше).")


@check(id="SYS-14", title="Дампы памяти SUID-процессов запрещены", category="sysctl", cis="1.5.3",
       cis_title="Ensure core dumps are restricted", severity="medium",
       mitre=["T1003"], mitre_names=["OS Credential Dumping"])
def sys_14(host: Host):
    return _eq(host, "fs.suid_dumpable", "0", "")
