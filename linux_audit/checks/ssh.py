from linux_audit.checks.helpers import csv_lower, file_perm_result, has_any, parse_int, sshd, sshd_missing
from linux_audit.checks.registry import Fail, Pass, Skip, Warn, check
from linux_audit.host import Host

# Слабые алгоритмы — CIS Ubuntu 22.04 LTS Benchmark v2.0.0, п. 5.1.6 / 5.1.12 / 5.1.15
WEAK_CIPHERS = {
    "3des-cbc",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "blowfish-cbc",
    "cast128-cbc",
    "arcfour",
    "arcfour128",
    "arcfour256",
    "rijndael-cbc@lysator.liu.se",
}
WEAK_MACS = {
    "hmac-md5",
    "hmac-md5-96",
    "hmac-ripemd160",
    "hmac-sha1",
    "hmac-sha1-96",
    "umac-64@openssh.com",
    "hmac-md5-etm@openssh.com",
    "hmac-md5-96-etm@openssh.com",
    "hmac-ripemd160-etm@openssh.com",
    "hmac-sha1-etm@openssh.com",
    "hmac-sha1-96-etm@openssh.com",
    "umac-64-etm@openssh.com",
}
WEAK_KEX = {
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "ecdh-sha1",
}


def _need(host: Host):
    cfg, src = sshd(host)
    if not cfg and src == "unavailable":
        if not host.exists("/etc/ssh/sshd_config") and not host.package_installed("openssh-server")[0]:
            return None, None, Skip("OpenSSH server не установлен", "Раздел 5.1 можно пропустить, если SSH не используется.")
        return None, None, Skip(sshd_missing(), "Установите openssh-server или предоставьте sshd_config.")
    return cfg, src, None


@check(
    id="SSH-01",
    title="Права на /etc/ssh/sshd_config",
    category="ssh",
    cis="5.1.1",
    cis_title="Ensure permissions on /etc/ssh/sshd_config are configured",
    severity="high",
    mitre=["T1222.002"],
    mitre_names=["File and Directory Permissions Modification: Linux and Mac File Permissions"],
    rationale="Слишком открытый sshd_config позволяет изменить параметры входа.",
)
def ssh_01(host: Host):
    if not host.exists("/etc/ssh/sshd_config"):
        return Skip("/etc/ssh/sshd_config не найден")
    return file_perm_result(host, "/etc/ssh/sshd_config", 0o600, ("root",), ("root",))


@check(
    id="SSH-02",
    title="Ограничен список пользователей SSH",
    category="ssh",
    cis="5.1.4",
    cis_title="Ensure sshd access is configured",
    severity="medium",
    mitre=["T1021.004", "T1078"],
    mitre_names=["Remote Services: SSH", "Valid Accounts"],
)
def ssh_02(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    keys = ("allowusers", "allowgroups", "denyusers", "denygroups")
    present = {k: cfg.get(k) for k in keys if cfg.get(k)}
    if present:
        return Pass(f"{src}: " + ", ".join(f"{k} {v}" for k, v in present.items()))
    return Fail(
        f"{src}: AllowUsers/AllowGroups/DenyUsers/DenyGroups не заданы",
        "Добавьте AllowUsers или AllowGroups в sshd_config и перезапустите sshd.",
    )


@check(
    id="SSH-03",
    title="Баннер SSH настроен",
    category="ssh",
    cis="5.1.5",
    cis_title="Ensure sshd Banner is configured",
    severity="low",
    mitre=["T1078"],
    mitre_names=["Valid Accounts"],
)
def ssh_03(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    banner = (cfg.get("banner") or "").strip()
    if banner and banner not in {"none", "none"}:
        return Pass(f"{src}: Banner {banner}")
    return Fail(f"{src}: Banner не задан", "Укажите Banner /etc/issue.net в sshd_config.")


@check(
    id="SSH-04",
    title="Отключены слабые SSH Ciphers",
    category="ssh",
    cis="5.1.6",
    cis_title="Ensure sshd Ciphers are configured",
    severity="high",
    mitre=["T1557", "T1040"],
    mitre_names=["Adversary-in-the-Middle", "Network Sniffing"],
)
def ssh_04(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    raw = cfg.get("ciphers") or ""
    if not raw:
        return Fail(f"{src}: Ciphers не заданы явно", "Задайте Ciphers без CBC/3DES/arcfour, например aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr.")
    weak = has_any(csv_lower(raw), WEAK_CIPHERS)
    if weak:
        return Fail(f"{src}: слабые шифры: {', '.join(weak)}", "Уберите CBC/3DES/arcfour из Ciphers и перезапустите sshd.")
    return Pass(f"{src}: Ciphers {raw}")


@check(
    id="SSH-05",
    title="Таймаут простоя SSH (ClientAlive*)",
    category="ssh",
    cis="5.1.7",
    cis_title="Ensure sshd ClientAliveInterval and ClientAliveCountMax are configured",
    severity="medium",
    mitre=["T1021.004"],
    mitre_names=["Remote Services: SSH"],
)
def ssh_05(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    interval = parse_int(cfg.get("clientaliveinterval"), 0)
    count = parse_int(cfg.get("clientalivecountmax"), 3)
    found = f"{src}: ClientAliveInterval={interval} ClientAliveCountMax={count}"
    if interval is None or count is None:
        return Fail(found, "Задайте ClientAliveInterval 1–300 и ClientAliveCountMax 0–3.")
    if interval == 0 and count == 0:
        return Fail(found, "Нулевой интервал и счётчик отключают таймаут. Задайте Interval 1–300.")
    if 1 <= interval <= 300 and 0 <= count <= 3:
        return Pass(found)
    return Fail(found, "ClientAliveInterval должен быть 1–300, ClientAliveCountMax 0–3.")


@check(
    id="SSH-06",
    title="Перенаправление SSH отключено",
    category="ssh",
    cis="5.1.8",
    cis_title="Ensure sshd DisableForwarding is enabled",
    severity="medium",
    mitre=["T1572", "T1021"],
    mitre_names=["Protocol Tunneling", "Remote Services"],
)
def ssh_06(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    disable = (cfg.get("disableforwarding") or "").lower()
    x11 = (cfg.get("x11forwarding") or "yes").lower()
    tcp = (cfg.get("allowtcpforwarding") or "yes").lower()
    found = f"{src}: DisableForwarding={disable or 'не задано'} X11Forwarding={x11} AllowTcpForwarding={tcp}"
    if disable == "yes" or (x11 == "no" and tcp == "no"):
        return Pass(found)
    return Fail(found, "Установите DisableForwarding yes (или X11Forwarding no и AllowTcpForwarding no).")


@check(
    id="SSH-07",
    title="GSSAPIAuthentication отключён",
    category="ssh",
    cis="5.1.9",
    cis_title="Ensure sshd GSSAPIAuthentication is disabled",
    severity="low",
    mitre=["T1558"],
    mitre_names=["Steal or Forge Kerberos Tickets"],
)
def ssh_07(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    val = (cfg.get("gssapiauthentication") or "no").lower()
    if val == "no":
        return Pass(f"{src}: GSSAPIAuthentication {val}")
    return Fail(f"{src}: GSSAPIAuthentication {val}", "Установите GSSAPIAuthentication no.")


@check(
    id="SSH-08",
    title="HostbasedAuthentication отключён",
    category="ssh",
    cis="5.1.10",
    cis_title="Ensure sshd HostbasedAuthentication is disabled",
    severity="high",
    mitre=["T1078", "T1550"],
    mitre_names=["Valid Accounts", "Use Alternate Authentication Material"],
)
def ssh_08(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    val = (cfg.get("hostbasedauthentication") or "no").lower()
    if val == "no":
        return Pass(f"{src}: HostbasedAuthentication {val}")
    return Fail(f"{src}: HostbasedAuthentication {val}", "Установите HostbasedAuthentication no.")


@check(
    id="SSH-09",
    title="IgnoreRhosts включён",
    category="ssh",
    cis="5.1.11",
    cis_title="Ensure sshd IgnoreRhosts is enabled",
    severity="medium",
    mitre=["T1078", "T1550.003"],
    mitre_names=["Valid Accounts", "Pass the Ticket"],
)
def ssh_09(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    val = (cfg.get("ignorerhosts") or "yes").lower()
    if val == "yes":
        return Pass(f"{src}: IgnoreRhosts {val}")
    return Fail(f"{src}: IgnoreRhosts {val}", "Установите IgnoreRhosts yes.")


@check(
    id="SSH-10",
    title="Отключены слабые KexAlgorithms",
    category="ssh",
    cis="5.1.12",
    cis_title="Ensure sshd KexAlgorithms is configured",
    severity="high",
    mitre=["T1557"],
    mitre_names=["Adversary-in-the-Middle"],
)
def ssh_10(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    raw = cfg.get("kexalgorithms") or ""
    if not raw:
        return Fail(f"{src}: KexAlgorithms не заданы явно", "Задайте современные KEX, без group1-sha1 и group-exchange-sha1.")
    weak = has_any(csv_lower(raw), WEAK_KEX)
    if weak:
        return Fail(f"{src}: слабые KEX: {', '.join(weak)}", "Уберите SHA1 KEX из KexAlgorithms.")
    return Pass(f"{src}: KexAlgorithms {raw}")


@check(
    id="SSH-11",
    title="LoginGraceTime не больше 60 секунд",
    category="ssh",
    cis="5.1.13",
    cis_title="Ensure sshd LoginGraceTime is configured",
    severity="medium",
    mitre=["T1110"],
    mitre_names=["Brute Force"],
)
def ssh_11(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    raw = (cfg.get("logingracetime") or "120").strip().lower()
    seconds = _time_to_seconds(raw)
    found = f"{src}: LoginGraceTime {raw}"
    if seconds is None or seconds == 0 or seconds > 60:
        return Fail(found, "Установите LoginGraceTime 60 или меньше, но не 0.")
    return Pass(found)


@check(
    id="SSH-12",
    title="LogLevel INFO или VERBOSE",
    category="ssh",
    cis="5.1.14",
    cis_title="Ensure sshd LogLevel is configured",
    severity="low",
    mitre=["T1562.003"],
    mitre_names=["Impair Defenses: Impair Command History Logging"],
)
def ssh_12(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    val = (cfg.get("loglevel") or "INFO").upper()
    if val in {"INFO", "VERBOSE"}:
        return Pass(f"{src}: LogLevel {val}")
    return Fail(f"{src}: LogLevel {val}", "Установите LogLevel INFO или VERBOSE.")


@check(
    id="SSH-13",
    title="Отключены слабые SSH MACs",
    category="ssh",
    cis="5.1.15",
    cis_title="Ensure sshd MACs are configured",
    severity="high",
    mitre=["T1557", "T1040"],
    mitre_names=["Adversary-in-the-Middle", "Network Sniffing"],
)
def ssh_13(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    raw = cfg.get("macs") or ""
    if not raw:
        return Fail(f"{src}: MACs не заданы явно", "Задайте MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256.")
    weak = has_any(csv_lower(raw), WEAK_MACS)
    if weak:
        return Fail(f"{src}: слабые MAC: {', '.join(weak)}", "Уберите MD5/SHA1/umac-64 из MACs.")
    return Pass(f"{src}: MACs {raw}")


@check(
    id="SSH-14",
    title="MaxAuthTries не больше 4",
    category="ssh",
    cis="5.1.16",
    cis_title="Ensure sshd MaxAuthTries is configured",
    severity="medium",
    mitre=["T1110"],
    mitre_names=["Brute Force"],
)
def ssh_14(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    val = parse_int(cfg.get("maxauthtries"), 6)
    found = f"{src}: MaxAuthTries {val}"
    if val is not None and 1 <= val <= 4:
        return Pass(found)
    return Fail(found, "Установите MaxAuthTries 4 или меньше.")


@check(
    id="SSH-15",
    title="MaxSessions не больше 10",
    category="ssh",
    cis="5.1.17",
    cis_title="Ensure sshd MaxSessions is configured",
    severity="low",
    mitre=["T1021.004"],
    mitre_names=["Remote Services: SSH"],
)
def ssh_15(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    if "maxsessions" not in cfg and src != "sshd -T":
        return Fail(f"{src}: MaxSessions не задан явно", "Задайте MaxSessions 10 или меньше в sshd_config.")
    val = parse_int(cfg.get("maxsessions"), 10)
    found = f"{src}: MaxSessions {val}"
    if val is not None and val <= 10:
        return Pass(found)
    return Fail(found, "Установите MaxSessions 10 или меньше.")


@check(
    id="SSH-16",
    title="MaxStartups ограничен",
    category="ssh",
    cis="5.1.18",
    cis_title="Ensure sshd MaxStartups is configured",
    severity="medium",
    mitre=["T1110", "T1499"],
    mitre_names=["Brute Force", "Endpoint Denial of Service"],
)
def ssh_16(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    raw = (cfg.get("maxstartups") or "10:30:100").strip()
    found = f"{src}: MaxStartups {raw}"
    parts = raw.split(":")
    try:
        nums = [int(x) for x in parts] if ":" in raw else [int(raw)]
    except ValueError:
        return Fail(found, "Задайте MaxStartups 10:30:60 или строже.")
    # CIS: 10:30:60 or more restrictive
    if len(nums) == 1:
        if nums[0] <= 10:
            return Pass(found)
        return Fail(found, "Задайте MaxStartups 10:30:60 или строже.")
    if len(nums) == 3 and nums[0] <= 10 and nums[1] <= 30 and nums[2] <= 60:
        return Pass(found)
    return Fail(found, "Задайте MaxStartups 10:30:60 или строже.")


@check(
    id="SSH-17",
    title="PermitEmptyPasswords отключён",
    category="ssh",
    cis="5.1.19",
    cis_title="Ensure sshd PermitEmptyPasswords is disabled",
    severity="critical",
    mitre=["T1078"],
    mitre_names=["Valid Accounts"],
)
def ssh_17(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    val = (cfg.get("permitemptypasswords") or "no").lower()
    if val == "no":
        return Pass(f"{src}: PermitEmptyPasswords {val}")
    return Fail(f"{src}: PermitEmptyPasswords {val}", "Установите PermitEmptyPasswords no.")


@check(
    id="SSH-18",
    title="Вход root по SSH запрещён",
    category="ssh",
    cis="5.1.20",
    cis_title="Ensure sshd PermitRootLogin is disabled",
    severity="critical",
    mitre=["T1078.001", "T1021.004"],
    mitre_names=["Valid Accounts: Default Accounts", "Remote Services: SSH"],
)
def ssh_18(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    val = (cfg.get("permitrootlogin") or "yes").lower()
    if val == "no":
        return Pass(f"{src}: PermitRootLogin {val}")
    return Fail(f"{src}: PermitRootLogin {val}", "Установите PermitRootLogin no и перезапустите sshd.")


@check(
    id="SSH-19",
    title="PermitUserEnvironment отключён",
    category="ssh",
    cis="5.1.21",
    cis_title="Ensure sshd PermitUserEnvironment is disabled",
    severity="medium",
    mitre=["T1574", "T1059.004"],
    mitre_names=["Hijack Execution Flow", "Command and Scripting Interpreter: Unix Shell"],
)
def ssh_19(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    val = (cfg.get("permituserenvironment") or "no").lower()
    if val == "no":
        return Pass(f"{src}: PermitUserEnvironment {val}")
    return Fail(f"{src}: PermitUserEnvironment {val}", "Установите PermitUserEnvironment no.")


@check(
    id="SSH-20",
    title="UsePAM включён",
    category="ssh",
    cis="5.1.22",
    cis_title="Ensure sshd UsePAM is enabled",
    severity="high",
    mitre=["T1556.003"],
    mitre_names=["Modify Authentication Process: Pluggable Authentication Modules"],
)
def ssh_20(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    val = (cfg.get("usepam") or "no").lower()
    if val == "yes":
        return Pass(f"{src}: UsePAM {val}")
    return Fail(f"{src}: UsePAM {val}", "Установите UsePAM yes выше директив Include.")


@check(
    id="SSH-21",
    title="PasswordAuthentication отключён (доп. ужесточение)",
    category="ssh",
    cis="доп. (не L1 v2.0.0)",
    cis_title="Disable SSH password authentication (hardening)",
    severity="high",
    mitre=["T1110.001", "T1021.004"],
    mitre_names=["Brute Force: Password Guessing", "Remote Services: SSH"],
    rationale="В CIS Ubuntu 22.04 v2.0.0 Level 1 отдельного пункта нет. Рекомендуется вход только по ключам.",
)
def ssh_21(host: Host):
    cfg, src, skip = _need(host)
    if skip:
        return skip
    val = (cfg.get("passwordauthentication") or "yes").lower()
    if val == "no":
        return Pass(f"{src}: PasswordAuthentication {val}")
    return Fail(
        f"{src}: PasswordAuthentication {val}",
        "Для входа только по ключам установите PasswordAuthentication no. Сначала проверьте, что ключи работают.",
    )


@check(
    id="SSH-22",
    title="Права на приватные ключи хоста SSH",
    category="ssh",
    cis="5.1.2",
    cis_title="Ensure permissions on SSH private host key files are configured",
    severity="high",
    mitre=["T1552.004"],
    mitre_names=["Unsecured Credentials: Private Keys"],
)
def ssh_22(host: Host):
    keys = [p for p in host.glob("/etc/ssh/ssh_host_*_key") if not p.endswith(".pub")]
    if not keys:
        # common names
        for name in ("ssh_host_rsa_key", "ssh_host_ecdsa_key", "ssh_host_ed25519_key"):
            path = f"/etc/ssh/{name}"
            if host.exists(path):
                keys.append(path)
    if not keys:
        return Skip("приватные ключи хоста SSH не найдены")
    bad = []
    ok = []
    for path in keys:
        st = host.stat(path)
        from linux_audit.host import resolve_owner
        from linux_audit.checks.helpers import mode_not_wider

        owner, group = st.owner, st.group
        if owner.isdigit():
            owner, group = resolve_owner(host, st)
        if st.exists and mode_not_wider(st.mode, 0o600) and owner == "root":
            ok.append(f"{path} {st.mode_oct()}")
        else:
            bad.append(f"{path} {st.mode_oct()} {owner}:{group}")
    if bad:
        return Fail("; ".join(bad), "chmod 0600 /etc/ssh/ssh_host_*_key и chown root:root.")
    return Pass("; ".join(ok))


def _time_to_seconds(raw: str) -> int | None:
    raw = raw.strip().lower()
    try:
        if raw.endswith("s"):
            return int(raw[:-1])
        if raw.endswith("m"):
            return int(raw[:-1]) * 60
        if raw.endswith("h"):
            return int(raw[:-1]) * 3600
        return int(raw)
    except ValueError:
        return None
