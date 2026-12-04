from linux_audit.checks.helpers import file_perm_result, mode_not_wider
from linux_audit.checks.registry import Fail, Pass, Skip, check
from linux_audit.host import Host, resolve_owner


@check(id="CRON-01", title="Служба cron включена", category="cron", cis="2.4.1.1",
       cis_title="Ensure cron daemon is enabled and active", severity="low",
       mitre=["T1053.003"], mitre_names=["Scheduled Task/Job: Cron"])
def cron_01(host: Host):
    for name in ("cron", "crond", "cronie"):
        state = host.service_state(name)
        if state == "active":
            return Pass(f"{name}={state}")
    if host.exists("/usr/sbin/cron") or host.exists("/usr/sbin/crond"):
        return Fail("демон cron установлен, но не активен", "systemctl enable --now cron")
    return Skip("служба cron не обнаружена")


@check(id="CRON-02", title="crontab ограничен через cron.allow", category="cron", cis="2.4.1.8",
       cis_title="Ensure crontab is restricted to authorized users", severity="medium",
       mitre=["T1053.003"], mitre_names=["Scheduled Task/Job: Cron"])
def cron_02(host: Host):
    allow = host.exists("/etc/cron.allow")
    deny = host.exists("/etc/cron.deny")
    if allow:
        st = host.stat("/etc/cron.allow")
        owner = st.owner if not st.owner.isdigit() else resolve_owner(host, st)[0]
        if mode_not_wider(st.mode, 0o600) and owner == "root":
            extra = " (cron.deny тоже есть — преимущество у allow)" if deny else ""
            return Pass(f"/etc/cron.allow {st.mode_oct()}{extra}")
        return Fail(
            f"/etc/cron.allow {st.mode_oct()} {owner}",
            "chown root:root /etc/cron.allow && chmod 0600 /etc/cron.allow",
        )
    if deny:
        return Fail(
            "есть только /etc/cron.deny, нет /etc/cron.allow",
            "Создайте /etc/cron.allow со списком доверенных пользователей и правами 0600. При наличии allow файл deny не используется.",
        )
    return Fail(
        "нет ни /etc/cron.allow, ни корректного ограничения",
        "Создайте /etc/cron.allow (хотя бы с root) и права 0600.",
    )


@check(id="CRON-03", title="at ограничен через at.allow", category="cron", cis="2.4.2.1",
       cis_title="Ensure at is restricted to authorized users", severity="low",
       mitre=["T1053.002"], mitre_names=["Scheduled Task/Job: At"])
def cron_03(host: Host):
    if not host.exists("/usr/bin/at") and not host.package_installed("at")[0] and not host.exists("/etc/at.allow") and not host.exists("/etc/at.deny"):
        return Pass("at не установлен")
    if host.exists("/etc/at.allow"):
        st = host.stat("/etc/at.allow")
        owner = st.owner if not st.owner.isdigit() else resolve_owner(host, st)[0]
        if mode_not_wider(st.mode, 0o600) and owner == "root":
            return Pass(f"/etc/at.allow {st.mode_oct()}")
        return Fail(f"/etc/at.allow {st.mode_oct()} {owner}", "chown root:root /etc/at.allow && chmod 0600 /etc/at.allow")
    if host.exists("/etc/at.deny"):
        return Fail("есть только /etc/at.deny", "Создайте /etc/at.allow с правами 0600.")
    return Fail("at не ограничен", "Создайте /etc/at.allow или удалите пакет at, если он не нужен.")
