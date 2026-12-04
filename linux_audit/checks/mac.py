from linux_audit.checks.registry import Fail, Pass, Skip, Warn, check
from linux_audit.host import Host


@check(id="MAC-01", title="AppArmor или SELinux установлен", category="mac", cis="1.3.1.1",
       cis_title="Ensure AppArmor is installed", severity="high",
       mitre=["T1611", "T1055"], mitre_names=["Escape to Host", "Process Injection"])
def mac_01(host: Host):
    inst, name = host.package_installed("apparmor")
    if inst or host.exists("/sys/module/apparmor") or host.exists("/sbin/apparmor_status") or host.exists("/usr/sbin/aa-status"):
        return Pass("AppArmor установлен")
    if host.exists("/sys/fs/selinux") or host.package_installed("selinux-policy")[0]:
        return Pass("обнаружен SELinux")
    return Fail("ни AppArmor, ни SELinux не найдены", "apt-get install apparmor apparmor-utils && systemctl enable --now apparmor")


@check(id="MAC-02", title="AppArmor/SELinux включён", category="mac", cis="1.3.1.2",
       cis_title="Ensure AppArmor is enabled in the bootloader configuration", severity="high",
       mitre=["T1562.001", "T1611"], mitre_names=["Disable or Modify Tools", "Escape to Host"])
def mac_02(host: Host):
    # apparmor
    if host.exists("/sys/module/apparmor/parameters/enabled"):
        val = (host.read_text("/sys/module/apparmor/parameters/enabled") or "").strip()
        if val.lower() in {"y", "1", "yes"}:
            return Pass(f"AppArmor enabled={val}")
        return Fail(f"AppArmor enabled={val}", "Включите apparmor в параметрах ядра (apparmor=1 security=apparmor).")
    # cmdline
    cmdline = host.read_text("/proc/cmdline") or ""
    if "apparmor=1" in cmdline or "security=apparmor" in cmdline:
        return Pass(f"в cmdline: apparmor включён")
    if "apparmor=0" in cmdline:
        return Fail("в cmdline указано apparmor=0", "Уберите apparmor=0 из GRUB_CMDLINE_LINUX.")
    # selinux
    enforce = host.read_text("/sys/fs/selinux/enforce")
    if enforce is not None:
        if enforce.strip() in {"1", "0"}:
            mode = "enforcing" if enforce.strip() == "1" else "permissive"
            if mode == "enforcing":
                return Pass(f"SELinux {mode}")
            return Warn("SELinux permissive", "Переведите SELinux в enforcing, когда политики проверены.")
    state = host.service_state("apparmor")
    if state == "active":
        return Pass("служба apparmor active")
    if host.package_installed("apparmor")[0] or host.exists("/etc/apparmor"):
        return Fail("AppArmor установлен, но не видно, что он включён", "systemctl enable --now apparmor и проверьте параметры ядра.")
    return Fail("MAC не включён", "Включите AppArmor или SELinux.")


@check(id="MAC-03", title="Профили AppArmor в enforce или complain", category="mac", cis="1.3.1.3",
       cis_title="Ensure all AppArmor Profiles are in enforce or complain mode", severity="medium",
       mitre=["T1611"], mitre_names=["Escape to Host"])
def mac_03(host: Host):
    res = host.run(["apparmor_status"])
    if not res.ok:
        res = host.run(["aa-status"])
    text = res.stdout or res.stderr
    if not text:
        if host.exists("/sys/module/apparmor"):
            return Skip("не удалось получить apparmor_status")
        if host.exists("/sys/fs/selinux/enforce"):
            return Pass("используется SELinux, профили AppArmor не требуются")
        return Skip("нет данных о профилях AppArmor")
    # parse "N profiles are in enforce mode"
    import re
    enforce = complain = unconfined = 0
    m = re.search(r"(\d+)\s+profiles are in enforce mode", text)
    if m:
        enforce = int(m.group(1))
    m = re.search(r"(\d+)\s+profiles are in complain mode", text)
    if m:
        complain = int(m.group(1))
    m = re.search(r"(\d+)\s+processes are unconfined", text)
    if m:
        unconfined = int(m.group(1))
    found = f"enforce={enforce} complain={complain} unconfined_procs={unconfined}"
    if enforce + complain == 0:
        return Fail(found, "Загрузите профили AppArmor (aa-enforce /etc/apparmor.d/*).")
    if unconfined > 0:
        return Warn(found, "Проверьте процессы без профиля AppArmor.")
    return Pass(found)
