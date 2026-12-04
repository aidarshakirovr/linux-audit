from linux_audit.checks.registry import Fail, Pass, Skip, check
from linux_audit.host import Host


@check(id="CORE-01", title="Лимит core dump равен 0", category="core", cis="1.5.3",
       cis_title="Ensure core dumps are restricted", severity="medium",
       mitre=["T1003"], mitre_names=["OS Credential Dumping"])
def core_01(host: Host):
    files = ["/etc/security/limits.conf"] + host.glob("/etc/security/limits.d/*.conf")
    hits = []
    for path in files:
        for raw in host.read_lines(path):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 4 and parts[2] == "core":
                hits.append((path, parts))
    if not hits:
        return Fail("жёсткий лимит core не задан", "Добавьте '* hard core 0' в /etc/security/limits.conf.")
    bad = [f"{p}: {' '.join(parts)}" for p, parts in hits if parts[3] != "0"]
    hard = [h for h in hits if h[1][1] == "high" or h[1][1] == "hard"]
    if bad:
        return Fail("; ".join(bad), "Задайте '* hard core 0'.")
    if not hard:
        return Fail("есть soft core, нет hard core 0", "Добавьте '* hard core 0'.")
    return Pass("; ".join(f"{p}: {' '.join(parts)}" for p, parts in hits))


@check(id="CORE-02", title="systemd не сохраняет core dump", category="core", cis="1.5.3",
       cis_title="Ensure core dumps are restricted", severity="low",
       mitre=["T1003"], mitre_names=["OS Credential Dumping"])
def core_02(host: Host):
    text = host.read_text("/etc/systemd/coredump.conf") or ""
    extras = host.glob("/etc/systemd/coredump.conf.d/*.conf")
    for path in extras:
        text += "\n" + (host.read_text(path) or "")
    storage = None
    process = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("Storage"):
            storage = line.split("=", 1)[-1].strip().lower()
        if line.startswith("ProcessSizeMax"):
            process = line.split("=", 1)[-1].strip()
    found = f"Storage={storage} ProcessSizeMax={process}"
    if storage in {"none"} or process in {"0", "0K"}:
        return Pass(found)
    if not text.strip() and not host.exists("/etc/systemd/coredump.conf"):
        return Skip("coredump.conf не найден")
    if storage in {None, "external", "journal"} and process not in {"0", "0K"}:
        return Fail(found, "Задайте Storage=none и ProcessSizeMax=0 в /etc/systemd/coredump.conf.")
    return Pass(found)
