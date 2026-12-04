from linux_audit.checks.registry import Fail, Pass, Skip, Warn, check
from linux_audit.host import Host
from linux_audit.parsers import DANGEROUS_PORTS, collect_listeners


def _wildcard(ip: str) -> bool:
    return ip in {"0.0.0.0", "*", "::", "::0", "0000:0000:0000:0000:0000:0000:0000:0000"}


@check(id="PORT-01", title="Слушающие порты на 0.0.0.0 / ::", category="ports", cis="2.1.22",
       cis_title="Ensure only approved services are listening on a network interface", severity="medium",
       mitre=["T1046", "T1190"], mitre_names=["Network Service Discovery", "Exploit Public-Facing Application"])
def port_01(host: Host):
    listeners = collect_listeners(host)
    if not listeners:
        # maybe no ss and no /proc
        if not host.exists("/proc/net/tcp") and not host.is_virtual:
            return Skip("не удалось получить список слушающих портов")
        return Pass("слушающих сокетов не обнаружено")
    public = []
    for item in listeners:
        ip = str(item.get("ip") or "")
        port = item.get("port")
        proc = item.get("process") or ""
        if _wildcard(ip):
            public.append(f"{ip}:{port}" + (f" ({proc})" if proc else ""))
    if not public:
        return Pass("все слушающие сокеты привязаны к конкретным адресам")
    # SSH on 0.0.0.0:22 is common; WARN not FAIL
    only_ssh = all(str(x).split()[0].endswith(":22") or ":22 " in str(x) or str(x).endswith(":22") for x in public)
    found = ", ".join(public[:20])
    if only_ssh and len(public) <= 2:
        return Warn(f"на всех интерфейсах слушает SSH: {found}", "Если SSH не должен быть доступен извне, привяжите его к нужному адресу.")
    return Warn(found, "Оставьте на 0.0.0.0 только необходимые службы, остальное привяжите к localhost или уберите.")


@check(id="PORT-02", title="Нет опасных сетевых служб", category="ports", cis="2.1.6 / 2.1.16 / 2.1.22",
       cis_title="Ensure insecure network services are not listening", severity="high",
       mitre=["T1046", "T1021", "T1190"], mitre_names=["Network Service Discovery", "Remote Services", "Exploit Public-Facing Application"])
def port_02(host: Host):
    listeners = collect_listeners(host)
    if not listeners and not host.exists("/proc/net/tcp") and not host.is_virtual:
        return Skip("не удалось получить список слушающих портов")
    bad = []
    for item in listeners:
        port = int(item.get("port") or 0)
        ip = str(item.get("ip") or "")
        if port in DANGEROUS_PORTS:
            # mysql/postgres/redis/vnc only if bound publicly
            if port in {3306, 5432, 5900, 6379, 27017} and not _wildcard(ip) and ip not in {"*", "::"}:
                if ip in {"127.0.0.1", "::1"}:
                    continue
            name = DANGEROUS_PORTS[port]
            proc = item.get("process") or ""
            bad.append(f"{name} {ip}:{port}" + (f" ({proc})" if proc else ""))
    if bad:
        return Fail("; ".join(bad), "Остановите и удалите небезопасные службы (telnet, ftp, rsh, tftp, открытый docker API и т.д.).")
    return Pass("опасных служб на известных портах не найдено")
