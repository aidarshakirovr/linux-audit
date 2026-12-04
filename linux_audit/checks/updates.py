from linux_audit.checks.helpers import parse_int
from linux_audit.checks.registry import Fail, Pass, Skip, Warn, check
from linux_audit.host import Host


@check(id="UPD-01", title="Установлены обновления безопасности", category="updates", cis="1.2.2.1",
       cis_title="Ensure updates, patches, and additional security software are installed", severity="high",
       mitre=["T1190", "T1203"], mitre_names=["Exploit Public-Facing Application", "Exploitation for Client Execution"])
def upd_01(host: Host):
    # Debian/Ubuntu: /usr/lib/update-notifier/apt-check prints pending;security on stderr
    res = host.run(["/usr/lib/update-notifier/apt-check"])
    text = (res.stderr or res.stdout or "").strip()
    if text and ";" in text and text[0].isdigit():
        pending, _, rest = text.partition(";")
        security = rest.split(";")[0] if rest else "0"
        p, s = parse_int(pending, 0) or 0, parse_int(security, 0) or 0
        found = f"ожидают обновления: {p}, из них security: {s}"
        if s > 0:
            return Fail(found, "apt-get update && apt-get upgrade --security или unattended-upgrades.")
        if p > 0:
            return Warn(found, "Установите накопленные обновления: apt-get upgrade.")
        return Pass(found)
    # fixture overlay: commands.json may give JSON
    res2 = host.run(["apt-get", "-s", "upgrade"])
    if res2.ok or res2.stdout:
        sec = 0
        inst = 0
        for line in res2.stdout.splitlines():
            if line.startswith("Inst "):
                inst += 1
                if "security" in line.lower() or "-security" in line.lower():
                    sec += 1
        if inst or "Inst " in res2.stdout:
            found = f"симуляция apt-get upgrade: пакетов {inst}, security {sec}"
            if sec > 0:
                return Fail(found, "Установите обновления безопасности.")
            if inst > 0:
                return Warn(found, "Установите накопленные обновления.")
            return Pass("симуляция apt-get upgrade: обновлений нет")
    if host.is_virtual:
        return Skip("нет данных о пакетах обновлений в фикстуре")
    return Skip("не удалось определить число обновлений (нужны apt или root)")


@check(id="UPD-02", title="Включены автоматические обновления безопасности", category="updates", cis="1.2.2.1 (доп.)",
       cis_title="Ensure unattended-upgrades is configured", severity="medium",
       mitre=["T1190"], mitre_names=["Exploit Public-Facing Application"])
def upd_02(host: Host):
    inst, name = host.package_installed("unattended-upgrades")
    conf = host.read_text("/etc/apt/apt.conf.d/20auto-upgrades") or host.read_text("/etc/apt/apt.conf.d/50unattended-upgrades") or ""
    enabled = "APT::Periodic::Unattended-Upgrade" in conf and "1" in conf
    if not inst and not conf and not host.exists("/etc/apt/apt.conf.d"):
        # rpm world
        dnf = host.read_text("/etc/dnf/automatic.conf") or ""
        if "apply_updates = yes" in dnf:
            return Pass("dnf-automatic: apply_updates = yes")
        if host.is_virtual and not inst:
            return Fail("unattended-upgrades не установлен", "apt-get install unattended-upgrades && dpkg-reconfigure unattended-upgrades")
        if not inst:
            return Fail("автообновления не настроены", "Установите unattended-upgrades или dnf-automatic.")
    if inst and (enabled or "Unattended-Upgrade" in conf):
        return Pass(f"{name} установлен, автообновления настроены")
    if inst and not enabled:
        return Warn("пакет установлен, но 20auto-upgrades не включает Unattended-Upgrade", 'Задайте APT::Periodic::Unattended-Upgrade "1";')
    if enabled:
        return Pass("APT::Periodic::Unattended-Upgrade включён")
    return Fail("unattended-upgrades не настроен", "apt-get install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades")


@check(id="UPD-03", title="prelink не установлен", category="updates", cis="1.5.4",
       cis_title="Ensure prelink is not installed", severity="low",
       mitre=["T1574", "T1036"], mitre_names=["Hijack Execution Flow", "Masquerading"])
def upd_03(host: Host):
    inst, name = host.package_installed("prelink")
    if inst:
        return Fail(f"установлен {name}", "apt-get purge prelink  # prelink ломает ASLR и целостность бинарников")
    return Pass("prelink не установлен")
