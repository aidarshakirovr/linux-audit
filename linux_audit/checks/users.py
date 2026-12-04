from linux_audit.checks.helpers import env_and_profile_umask, parse_int
from linux_audit.checks.registry import Fail, Pass, Skip, Warn, check
from linux_audit.host import Host
from linux_audit.parsers import parse_login_defs

LOGIN_SHELLS = {"/bin/sh", "/bin/bash", "/bin/dash", "/bin/zsh", "/bin/ksh", "/usr/bin/zsh", "/usr/bin/bash", "/usr/bin/fish"}


def _passwd(host: Host) -> list[list[str]]:
    text = host.read_text("/etc/passwd")
    if text is None:
        return []
    rows = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) >= 7:
            rows.append(parts)
    return rows


def _shadow(host: Host) -> list[list[str]] | None:
    text = host.read_text("/etc/shadow")
    if text is None:
        return None
    rows = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        rows.append(line.split(":"))
    return rows


@check(
    id="USER-01",
    title="Только root имеет UID 0",
    category="users",
    cis="5.4.2.1",
    cis_title="Ensure root is the only UID 0 account",
    severity="critical",
    mitre=["T1136.001", "T1078.003"],
    mitre_names=["Create Account: Local Account", "Valid Accounts: Local Accounts"],
)
def user_01(host: Host):
    rows = _passwd(host)
    if not rows:
        return Skip("/etc/passwd недоступен")
    zeros = [r[0] for r in rows if r[2] == "0"]
    extra = [n for n in zeros if n != "root"]
    if extra:
        return Fail(f"UID 0: {', '.join(zeros)}", "У всех учёток, кроме root, смените UID. Учётку-дубль заблокируйте.")
    if "root" not in zeros:
        return Fail("в /etc/passwd нет root с UID 0", "Восстановите учётную запись root.")
    return Pass("единственный UID 0: root")


@check(
    id="USER-02",
    title="В shadow нет пустых паролей",
    category="users",
    cis="7.2.2",
    cis_title="Ensure /etc/shadow password fields are not empty",
    severity="critical",
    mitre=["T1078", "T1110"],
    mitre_names=["Valid Accounts", "Brute Force"],
)
def user_02(host: Host):
    rows = _shadow(host)
    if rows is None:
        if host.exists("/etc/shadow"):
            return Skip("нет прав на чтение /etc/shadow", "Запустите с правами root, чтобы проверить пустые пароли.")
        return Skip("/etc/shadow не найден")
    empty = [r[0] for r in rows if len(r) > 1 and r[1] == ""]
    if empty:
        return Fail(f"пустой пароль: {', '.join(empty)}", "passwd -l <user> или задайте пароль. Пустое поле в shadow означает вход без пароля.")
    return Pass("пустых паролей нет")


@check(
    id="USER-03",
    title="Учётные записи используют shadow-пароли",
    category="users",
    cis="7.2.1",
    cis_title="Ensure accounts in /etc/passwd use shadowed passwords",
    severity="high",
    mitre=["T1552.001"],
    mitre_names=["Unsecured Credentials: Credentials In Files"],
)
def user_03(host: Host):
    rows = _passwd(host)
    if not rows:
        return Skip("/etc/passwd недоступен")
    bad = [r[0] for r in rows if r[1] != "x"]
    if bad:
        return Fail(f"пароль не в shadow: {', '.join(bad)}", "Поле пароля в /etc/passwd должно быть 'x'. Перенесите хеши в /etc/shadow.")
    return Pass("все учётные записи ссылаются на shadow")


@check(
    id="USER-04",
    title="Нет дублирующихся UID",
    category="users",
    cis="7.2.5",
    cis_title="Ensure no duplicate UIDs exist",
    severity="high",
    mitre=["T1136.001", "T1078"],
    mitre_names=["Create Account: Local Account", "Valid Accounts"],
)
def user_04(host: Host):
    rows = _passwd(host)
    if not rows:
        return Skip("/etc/passwd недоступен")
    by_uid: dict[str, list[str]] = {}
    for r in rows:
        by_uid.setdefault(r[2], []).append(r[0])
    dups = {u: ns for u, ns in by_uid.items() if len(ns) > 1}
    if dups:
        text = "; ".join(f"UID {u}: {', '.join(ns)}" for u, ns in dups.items())
        return Fail(text, "Назначьте уникальные UID каждой учётной записи.")
    return Pass("дублирующихся UID нет")


@check(
    id="USER-05",
    title="Группа shadow пуста",
    category="users",
    cis="7.2.4",
    cis_title="Ensure shadow group is empty",
    severity="medium",
    mitre=["T1003.008"],
    mitre_names=["OS Credential Dumping: /etc/passwd and /etc/shadow"],
)
def user_05(host: Host):
    text = host.read_text("/etc/group")
    if text is None:
        return Skip("/etc/group недоступен")
    members = None
    gid = None
    for line in text.splitlines():
        parts = line.split(":")
        if parts and parts[0] == "shadow" and len(parts) >= 4:
            gid = parts[2]
            members = [x for x in parts[3].split(",") if x]
    if members is None:
        return Pass("группы shadow нет либо она не задана")
    # also users with primary gid == shadow
    primaries = [r[0] for r in _passwd(host) if gid and r[3] == gid]
    all_m = list(dict.fromkeys(members + primaries))
    if all_m:
        return Fail(f"члены группы shadow: {', '.join(all_m)}", "Уберите пользователей из группы shadow.")
    return Pass("группа shadow пуста")


@check(
    id="USER-06",
    title="PASS_MAX_DAYS не больше 365",
    category="users",
    cis="5.4.1.1",
    cis_title="Ensure password expiration is configured",
    severity="medium",
    mitre=["T1078", "T1110"],
    mitre_names=["Valid Accounts", "Brute Force"],
)
def user_06(host: Host):
    text = host.read_text("/etc/login.defs")
    if text is None:
        return Skip("/etc/login.defs не найден")
    val = parse_int(parse_login_defs(text).get("PASS_MAX_DAYS"))
    found = f"PASS_MAX_DAYS={val}"
    if val is None or val < 0 or val > 365:
        return Fail(found, "Задайте PASS_MAX_DAYS 365 или меньше, но не -1.")
    return Pass(found)


@check(
    id="USER-07",
    title="PASS_MIN_DAYS не меньше 1",
    category="users",
    cis="5.4.1.2",
    cis_title="Ensure minimum password age is configured",
    severity="low",
    mitre=["T1098"],
    mitre_names=["Account Manipulation"],
)
def user_07(host: Host):
    text = host.read_text("/etc/login.defs")
    if text is None:
        return Skip("/etc/login.defs не найден")
    val = parse_int(parse_login_defs(text).get("PASS_MIN_DAYS"), 0)
    found = f"PASS_MIN_DAYS={val}"
    if val is None or val < 1:
        return Fail(found, "Задайте PASS_MIN_DAYS 1 или больше.")
    return Pass(found)


@check(
    id="USER-08",
    title="PASS_WARN_AGE не меньше 7",
    category="users",
    cis="5.4.1.3",
    cis_title="Ensure password expiration warning days is configured",
    severity="low",
    mitre=["T1078"],
    mitre_names=["Valid Accounts"],
)
def user_08(host: Host):
    text = host.read_text("/etc/login.defs")
    if text is None:
        return Skip("/etc/login.defs не найден")
    val = parse_int(parse_login_defs(text).get("PASS_WARN_AGE"), 0)
    found = f"PASS_WARN_AGE={val}"
    if val is None or val < 7:
        return Fail(found, "Задайте PASS_WARN_AGE 7 или больше.")
    return Pass(found)


@check(
    id="USER-09",
    title="Сильный алгоритм хеширования паролей",
    category="users",
    cis="5.4.1.4",
    cis_title="Ensure strong password hashing algorithm is configured",
    severity="high",
    mitre=["T1003.008", "T1110.002"],
    mitre_names=["/etc/passwd and /etc/shadow", "Password Cracking"],
)
def user_09(host: Host):
    text = host.read_text("/etc/login.defs")
    if text is None:
        return Skip("/etc/login.defs не найден")
    val = (parse_login_defs(text).get("ENCRYPT_METHOD") or "").upper()
    if val in {"SHA512", "YESCRYPT"}:
        return Pass(f"ENCRYPT_METHOD={val}")
    return Fail(f"ENCRYPT_METHOD={val or 'не задан'}", "Задайте ENCRYPT_METHOD SHA512 или YESCRYPT в /etc/login.defs.")


@check(
    id="USER-10",
    title="Блокировка неактивных учёток (INACTIVE)",
    category="users",
    cis="5.4.1.5",
    cis_title="Ensure inactive password lock is configured",
    severity="medium",
    mitre=["T1078"],
    mitre_names=["Valid Accounts"],
)
def user_10(host: Host):
    # default in /etc/default/useradd INACTIVE= or useradd -D
    text = host.read_text("/etc/default/useradd") or ""
    val = None
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith("INACTIVE"):
            _, raw = line.split("=", 1)
            val = parse_int(raw)
    if val is None:
        res = host.run(["useradd", "-D"])
        for line in res.stdout.splitlines():
            if line.startswith("INACTIVE"):
                val = parse_int(line.split("=", 1)[-1])
    found = f"INACTIVE={val}"
    if val is None:
        return Fail("INACTIVE не задан", "useradd -D -f 45  # 1–45 дней, не -1")
    if val < 0 or val > 45 or val == 0:
        # 0 means disable at creation in some versions; CIS wants 1-45, not -1
        return Fail(found, "Задайте INACTIVE от 1 до 45 (useradd -D -f 45).")
    return Pass(found)


@check(
    id="USER-11",
    title="Umask по умолчанию 027 или строже",
    category="users",
    cis="5.4.3.3",
    cis_title="Ensure default user umask is configured",
    severity="medium",
    mitre=["T1222.002"],
    mitre_names=["Linux and Mac File Permissions"],
)
def user_11(host: Host):
    found = env_and_profile_umask(host)
    if not found:
        return Fail("umask нигде не задан", "Задайте UMASK 027 в /etc/login.defs и umask 027 в /etc/profile.")
    bad = []
    ok = []
    for path, raw in found:
        try:
            mask = int(raw, 8)
        except ValueError:
            bad.append(f"{path}:{raw}")
            continue
        # 027 or more restrictive: group/other write and other r-x off at least
        if (mask & 0o027) == 0o027:
            ok.append(f"{path}={raw}")
        else:
            bad.append(f"{path}={raw}")
    if bad:
        return Fail("; ".join(bad), "Установите umask 027 или 077.")
    return Pass("; ".join(ok))


@check(
    id="USER-12",
    title="Таймаут оболочки TMOUT не больше 900 секунд",
    category="users",
    cis="5.4.3.2",
    cis_title="Ensure default user shell timeout is configured",
    severity="low",
    mitre=["T1021"],
    mitre_names=["Remote Services"],
)
def user_12(host: Host):
    found = []
    for path in ("/etc/profile", "/etc/bash.bashrc", "/etc/profile.d/tmout.sh", "/etc/login.defs"):
        text = host.read_text(path)
        if not text:
            continue
        for line in text.splitlines():
            s = line.split("#", 1)[0].strip().replace("readonly ", "")
            if s.startswith("TMOUT") or "TMOUT=" in s:
                found.append((path, s))
    if not found:
        return Fail("TMOUT не задан", "Добавьте TMOUT=900 и readonly TMOUT в /etc/profile.d/tmout.sh.")
    values = []
    for path, s in found:
        for part in s.replace("=", " = ").split():
            if part.isdigit():
                values.append((path, int(part)))
    if not values:
        return Fail(str(found), "Задайте TMOUT в диапазоне 1–900.")
    bad = [f"{p}={v}" for p, v in values if v <= 0 or v > 900]
    if bad:
        return Fail("; ".join(bad), "TMOUT должен быть от 1 до 900 секунд.")
    return Pass(", ".join(f"{p}={v}" for p, v in values))
