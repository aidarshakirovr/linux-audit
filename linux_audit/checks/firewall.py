from linux_audit.checks.registry import Fail, Pass, Skip, Warn, check
from linux_audit.host import Host


@check(id="FW-01", title="Активен межсетевой экран", category="firewall", cis="4.1.3 / 4.2.9 / 4.3",
       cis_title="Ensure a host-based firewall is enabled (ufw/nftables/iptables)", severity="high",
       mitre=["T1562.004", "T1190"], mitre_names=["Disable or Modify System Firewall", "Exploit Public-Facing Application"])
def fw_01(host: Host):
    ufw = host.run(["ufw", "status"])
    if ufw.ok and "Status: active" in ufw.stdout:
        return Pass("ufw активен")
    # service
    if host.service_state("ufw") == "active":
        return Pass("служба ufw active")
    nft = host.run(["nft", "list", "ruleset"])
    if nft.ok and nft.stdout.strip() and "hook" in nft.stdout:
        return Pass("обнаружены правила nftables")
    ipt = host.run(["iptables", "-L"])
    if ipt.ok and ("DROP" in ipt.stdout or "REJECT" in ipt.stdout or "policy DROP" in ipt.stdout.lower()):
        return Pass("обнаружены правила iptables")
    if not ufw.ran and not nft.ran and not ipt.ran and not host.is_virtual:
        return Skip("нет прав или утилит файрвола", "Проверьте ufw/nft/iptables с правами root.")
    return Fail(
        "активный файрвол не обнаружен",
        "Включите ufw (ufw enable) либо настройте nftables/iptables с политикой по умолчанию deny.",
    )


@check(id="FW-02", title="Политика файрвола по умолчанию — deny incoming", category="firewall", cis="4.1.7",
       cis_title="Ensure ufw default deny firewall policy", severity="medium",
       mitre=["T1562.004", "T1190"], mitre_names=["Disable or Modify System Firewall", "Exploit Public-Facing Application"])
def fw_02(host: Host):
    ufw = host.run(["ufw", "status", "verbose"])
    if ufw.ok and ufw.stdout.strip():
        text = ufw.stdout.lower()
        if "status: inactive" in text:
            return Fail("ufw выключен", "ufw default deny incoming && ufw enable")
        if "deny (incoming)" in text or "default: deny (incoming)" in text:
            return Pass("ufw: incoming deny")
        return Fail(ufw.stdout.strip().splitlines()[0:4].__repr__(), "ufw default deny incoming")
    ipt = host.run(["iptables", "-L", "INPUT"])
    if ipt.ok and "policy DROP" in ipt.stdout:
        return Pass("iptables INPUT policy DROP")
    if ipt.ok and "policy REJECT" in ipt.stdout:
        return Pass("iptables INPUT policy REJECT")
    nft = host.run(["nft", "list", "ruleset"])
    if nft.ok and "policy drop" in nft.stdout.lower():
        return Pass("nftables содержит policy drop")
    if host.is_virtual:
        return Fail("политика deny incoming не найдена", "Настройте default deny incoming.")
    return Skip("не удалось определить политику по умолчанию")
