from linux_audit.checks.helpers import parse_int
from linux_audit.checks.registry import Fail, Pass, Skip, check
from linux_audit.host import Host
from linux_audit.parsers import parse_sudoers, pam_has_module


@check(
    id="SUDO-01",
    title="Пакет sudo установлен",
    category="sudo",
    cis="5.2.1",
    cis_title="Ensure sudo is installed",
    severity="medium",
    mitre=["T1548.003"],
    mitre_names=["Abuse Elevation Control Mechanism: Sudo and Sudo Caching"],
)
def sudo_01(host: Host):
    ok, name = host.package_installed("sudo", "sudo-ldap")
    if ok:
        return Pass(f"установлен: {name}")
    if host.exists("/usr/bin/sudo") or host.exists("/bin/sudo"):
        return Pass("бинарный файл sudo найден")
    return Fail("sudo не установлен", "apt-get install sudo  # или эквивалент для дистрибутива")


@check(
    id="SUDO-02",
    title="sudo использует PTY (use_pty)",
    category="sudo",
    cis="5.2.2",
    cis_title="Ensure sudo commands use pty",
    severity="medium",
    mitre=["T1548.003", "T1059.004"],
    mitre_names=["Sudo and Sudo Caching", "Unix Shell"],
)
def sudo_02(host: Host):
    if not host.exists("/etc/sudoers"):
        return Skip("/etc/sudoers не найден")
    data = parse_sudoers(host)
    defaults = data["defaults"]
    if defaults.get("use_pty") == "true" or "use_pty" in defaults:
        if defaults.get("use_pty") != "false":
            return Pass("Defaults содержит use_pty")
    return Fail("use_pty не задан в Defaults", "Добавьте в /etc/sudoers строку: Defaults use_pty")


@check(
    id="SUDO-03",
    title="Задан лог sudo",
    category="sudo",
    cis="5.2.3",
    cis_title="Ensure sudo log file exists",
    severity="medium",
    mitre=["T1562.003", "T1070"],
    mitre_names=["Impair Command History Logging", "Indicator Removal"],
)
def sudo_03(host: Host):
    if not host.exists("/etc/sudoers"):
        return Skip("/etc/sudoers не найден")
    data = parse_sudoers(host)
    log = data["defaults"].get("logfile")
    if log:
        return Pass(f"Defaults logfile={log}")
    return Fail("logfile не задан", 'Добавьте: Defaults logfile="/var/log/sudo.log"')


@check(
    id="SUDO-04",
    title="Нет NOPASSWD в sudoers",
    category="sudo",
    cis="5.2.4",
    cis_title="Ensure users must provide password for privilege escalation",
    severity="high",
    mitre=["T1548.003"],
    mitre_names=["Sudo and Sudo Caching"],
)
def sudo_04(host: Host):
    if not host.exists("/etc/sudoers"):
        return Skip("/etc/sudoers не найден")
    data = parse_sudoers(host)
    if data["nopasswd"]:
        sample = "; ".join(data["nopasswd"][:5])
        return Fail(sample, "Уберите NOPASSWD: из sudoers и файлов в /etc/sudoers.d.")
    return Pass("NOPASSWD не найден")


@check(
    id="SUDO-05",
    title="Нет !authenticate в sudoers",
    category="sudo",
    cis="5.2.5",
    cis_title="Ensure re-authentication for privilege escalation is not disabled globally",
    severity="high",
    mitre=["T1548.003"],
    mitre_names=["Sudo and Sudo Caching"],
)
def sudo_05(host: Host):
    if not host.exists("/etc/sudoers"):
        return Skip("/etc/sudoers не найден")
    data = parse_sudoers(host)
    if data["no_authenticate"]:
        sample = "; ".join(data["no_authenticate"][:5])
        return Fail(sample, "Уберите !authenticate из Defaults в sudoers.")
    return Pass("!authenticate не найден")


@check(
    id="SUDO-06",
    title="timestamp_timeout sudo не больше 15 минут",
    category="sudo",
    cis="5.2.6",
    cis_title="Ensure sudo authentication timeout is configured correctly",
    severity="low",
    mitre=["T1548.003"],
    mitre_names=["Sudo and Sudo Caching"],
)
def sudo_06(host: Host):
    if not host.exists("/etc/sudoers"):
        return Skip("/etc/sudoers не найден")
    data = parse_sudoers(host)
    raw = data["defaults"].get("timestamp_timeout")
    if raw is None:
        return Pass("timestamp_timeout не задан, действует значение по умолчанию 15 минут")
    val = parse_int(raw)
    if val is None:
        return Fail(f"timestamp_timeout={raw}", "Задайте timestamp_timeout от 0 до 15.")
    if val < 0 or val > 15:
        return Fail(f"timestamp_timeout={val}", "Установите Defaults timestamp_timeout=15 или меньше. Значение -1 отключает таймаут.")
    return Pass(f"timestamp_timeout={val}")


@check(
    id="SUDO-07",
    title="Команда su ограничена (pam_wheel)",
    category="sudo",
    cis="5.2.7",
    cis_title="Ensure access to the su command is restricted",
    severity="medium",
    mitre=["T1548", "T1078"],
    mitre_names=["Abuse Elevation Control Mechanism", "Valid Accounts"],
)
def sudo_07(host: Host):
    text = host.read_text("/etc/pam.d/su")
    if text is None:
        return Skip("/etc/pam.d/su не найден")
    if pam_has_module(text, "pam_wheel.so"):
        return Pass("в /etc/pam.d/su подключён pam_wheel.so")
    return Fail(
        "pam_wheel.so не используется в /etc/pam.d/su",
        "Добавьте: auth required pam_wheel.so use_uid  и включите нужных пользователей в группу wheel или sucsoders.",
    )
