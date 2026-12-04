from linux_audit.checks.helpers import parse_int
from linux_audit.checks.registry import Fail, Pass, Skip, check
from linux_audit.host import Host
from linux_audit.parsers import pam_has_module, pam_module_args, parse_faillock, parse_pwquality


def _pam_files(host: Host) -> str:
    parts = []
    for path in (
        "/etc/pam.d/common-password",
        "/etc/pam.d/common-auth",
        "/etc/pam.d/common-account",
        "/etc/pam.d/system-auth",
        "/etc/pam.d/password-auth",
    ):
        text = host.read_text(path)
        if text:
            parts.append(text)
    return "\n".join(parts)


@check(
    id="PAM-01",
    title="Модуль pam_pwquality включён",
    category="pam",
    cis="5.3.2.3",
    cis_title="Ensure pam_pwquality module is enabled",
    severity="high",
    mitre=["T1110.001", "T1556.003"],
    mitre_names=["Password Guessing", "Pluggable Authentication Modules"],
)
def pam_01(host: Host):
    text = _pam_files(host)
    if not text:
        return Skip("файлы PAM не найдены")
    if pam_has_module(text, "pam_pwquality.so"):
        return Pass("pam_pwquality.so подключён")
    installed, _ = host.package_installed("libpam-pwquality")
    if not installed:
        return Fail("pam_pwquality не подключён", "apt-get install libpam-pwquality и включите модуль в common-password.")
    return Fail("пакет есть, но модуль не подключён в pam.d", "Добавьте password requisite pam_pwquality.so в /etc/pam.d/common-password.")


@check(
    id="PAM-02",
    title="Минимальная длина пароля не меньше 14",
    category="pam",
    cis="5.3.3.2.2",
    cis_title="Ensure minimum password length is configured",
    severity="high",
    mitre=["T1110.001"],
    mitre_names=["Password Guessing"],
)
def pam_02(host: Host):
    conf = parse_pwquality(host.read_text("/etc/security/pwquality.conf") or "")
    val = parse_int(conf.get("minlen"))
    # also pam args
    args = pam_module_args(_pam_files(host), "pam_pwquality.so")
    for a in args:
        if a.startswith("minlen="):
            val = parse_int(a.split("=", 1)[1])
    found = f"minlen={val}"
    if val is None or val < 14:
        return Fail(found, "Задайте minlen=14 (или больше) в /etc/security/pwquality.conf.")
    return Pass(found)


@check(
    id="PAM-03",
    title="Сложность пароля (классы символов)",
    category="pam",
    cis="5.3.3.2.3",
    cis_title="Ensure password complexity is configured",
    severity="medium",
    mitre=["T1110.001"],
    mitre_names=["Password Guessing"],
)
def pam_03(host: Host):
    conf = parse_pwquality(host.read_text("/etc/security/pwquality.conf") or "")
    minclass = parse_int(conf.get("minclass"))
    credits = [parse_int(conf.get(k), 0) or 0 for k in ("dcredit", "ucredit", "lcredit", "ocredit")]
    found = f"minclass={minclass} dcredit/ucredit/lcredit/ocredit={credits}"
    if minclass is not None and minclass >= 3:
        return Pass(found)
    # negative credits mean required class
    required = sum(1 for c in credits if c < 0)
    if required >= 3:
        return Pass(found)
    return Fail(found, "Задайте minclass=4 либо отрицательные dcredit/ucredit/lcredit/ocredit в pwquality.conf.")


@check(
    id="PAM-04",
    title="Модуль pam_faillock включён",
    category="pam",
    cis="5.3.2.2",
    cis_title="Ensure pam_faillock module is enabled",
    severity="high",
    mitre=["T1110"],
    mitre_names=["Brute Force"],
)
def pam_04(host: Host):
    text = _pam_files(host)
    if not text:
        return Skip("файлы PAM не найдены")
    if pam_has_module(text, "pam_faillock.so"):
        return Pass("pam_faillock.so подключён")
    return Fail("pam_faillock не подключён", "Включите pam_faillock в /etc/pam.d/common-auth и common-account.")


@check(
    id="PAM-05",
    title="Порог блокировки faillock (deny) не больше 5",
    category="pam",
    cis="5.3.3.1.1",
    cis_title="Ensure password failed attempts lockout is configured",
    severity="high",
    mitre=["T1110"],
    mitre_names=["Brute Force"],
)
def pam_05(host: Host):
    conf = parse_faillock(host.read_text("/etc/security/faillock.conf") or "")
    val = parse_int(conf.get("deny"))
    args = pam_module_args(_pam_files(host), "pam_faillock.so")
    for a in args:
        if a.startswith("deny="):
            val = parse_int(a.split("=", 1)[1])
    found = f"deny={val}"
    if val is None or val < 1 or val > 5:
        return Fail(found, "Задайте deny=5 в /etc/security/faillock.conf.")
    return Pass(found)


@check(
    id="PAM-06",
    title="Время разблокировки faillock не меньше 900 секунд",
    category="pam",
    cis="5.3.3.1.2",
    cis_title="Ensure password unlock time is configured",
    severity="medium",
    mitre=["T1110"],
    mitre_names=["Brute Force"],
)
def pam_06(host: Host):
    conf = parse_faillock(host.read_text("/etc/security/faillock.conf") or "")
    val = parse_int(conf.get("unlock_time"))
    args = pam_module_args(_pam_files(host), "pam_faillock.so")
    for a in args:
        if a.startswith("unlock_time="):
            raw = a.split("=", 1)[1]
            val = 0 if raw in {"never"} else parse_int(raw)
    found = f"unlock_time={val}"
    # 0 means never auto-unlock — acceptable and stricter
    if val is None:
        return Fail(found, "Задайте unlock_time=900 (или 0 = вручную) в faillock.conf.")
    if val == 0 or val >= 900:
        return Pass(found)
    return Fail(found, "unlock_time должен быть не меньше 900 либо 0 (без авторазблокировки).")


@check(
    id="PAM-07",
    title="Блокировка faillock действует на root",
    category="pam",
    cis="5.3.3.1.3",
    cis_title="Ensure password failed attempts lockout includes root account",
    severity="medium",
    mitre=["T1110", "T1078.001"],
    mitre_names=["Brute Force", "Default Accounts"],
)
def pam_07(host: Host):
    conf = parse_faillock(host.read_text("/etc/security/faillock.conf") or "")
    args = pam_module_args(_pam_files(host), "pam_faillock.so")
    even = str(conf.get("even_deny_root", "")).lower() in {"yes", "1", "true"} or "even_deny_root" in args
    root_t = parse_int(conf.get("root_unlock_time"))
    if even or (root_t is not None and root_t >= 60):
        return Pass(f"even_deny_root={even} root_unlock_time={root_t}")
    return Fail(
        "root не включён в faillock",
        "Добавьте even_deny_root в /etc/security/faillock.conf.",
    )


@check(
    id="PAM-08",
    title="История паролей (remember) не меньше 5",
    category="pam",
    cis="5.3.3.3.1",
    cis_title="Ensure password history remember is configured",
    severity="medium",
    mitre=["T1098", "T1110"],
    mitre_names=["Account Manipulation", "Brute Force"],
)
def pam_08(host: Host):
    text = _pam_files(host)
    args = pam_module_args(text, "pam_pwhistory.so")
    val = None
    for a in args:
        if a.startswith("remember="):
            val = parse_int(a.split("=", 1)[1])
    conf = host.read_text("/etc/security/pwhistory.conf") or ""
    for line in conf.splitlines():
        s = line.split("#", 1)[0].strip()
        if s.startswith("remember"):
            val = parse_int(s.split("=", 1)[-1])
    found = f"remember={val}"
    if not pam_has_module(text, "pam_pwhistory.so") and val is None:
        return Fail("pam_pwhistory не настроен", "Включите pam_pwhistory.so remember=5 в common-password.")
    if val is None or val < 5:
        return Fail(found, "Задайте remember=5 или больше.")
    return Pass(found)


@check(
    id="PAM-09",
    title="В pam_unix нет nullok",
    category="pam",
    cis="5.3.3.4.1",
    cis_title="Ensure pam_unix does not include nullok",
    severity="critical",
    mitre=["T1078"],
    mitre_names=["Valid Accounts"],
)
def pam_09(host: Host):
    text = _pam_files(host)
    if not text:
        return Skip("файлы PAM не найдены")
    args = pam_module_args(text, "pam_unix.so")
    if "nullok" in args:
        return Fail("pam_unix.so содержит nullok", "Уберите параметр nullok из pam_unix в /etc/pam.d.")
    return Pass("nullok не используется")


@check(
    id="PAM-10",
    title="pam_unix использует sha512 или yescrypt",
    category="pam",
    cis="5.3.3.4.3",
    cis_title="Ensure pam_unix includes a strong password hashing algorithm",
    severity="high",
    mitre=["T1110.002", "T1003.008"],
    mitre_names=["Password Cracking", "/etc/passwd and /etc/shadow"],
)
def pam_10(host: Host):
    text = _pam_files(host)
    if not text:
        return Skip("файлы PAM не найдены")
    args = pam_module_args(text, "pam_unix.so")
    strong = [a for a in args if a.lower() in {"sha512", "yescrypt"}]
    if strong:
        return Pass(f"pam_unix: {', '.join(strong)}")
    # ENCRYPT_METHOD may be used instead
    defs = host.read_text("/etc/login.defs") or ""
    if "SHA512" in defs or "YESCRYPT" in defs:
        return Pass("алгоритм задан в ENCRYPT_METHOD /etc/login.defs")
    return Fail("сильный алгоритм не задан в pam_unix", "Добавьте sha512 или yescrypt к pam_unix.so.")
