"""Разбор sshd_config, sudoers, /proc/net и login.defs."""

from __future__ import annotations

import os
import re
from typing import Iterable

from linux_audit.host import Host


def _strip_comment(line: str) -> str:
    if not line:
        return ""
    out = []
    in_quote = False
    for ch in line:
        if ch == '"' and not in_quote:
            in_quote = True
            out.append(ch)
        elif ch == '"' and in_quote:
            in_quote = False
            out.append(ch)
        elif ch == "#" and not in_quote:
            break
        else:
            out.append(ch)
    return "".join(out).strip()


def parse_key_value_conf(lines: Iterable[str]) -> dict[str, str]:
    """Простой conf: KEY = value или KEY value, последнее вхождение побеждает."""
    values: dict[str, str] = {}
    for raw in lines:
        line = _strip_comment(raw)
        if not line:
            continue
        if "=" in line:
            key, val = line.split("=", 1)
        else:
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            key, val = parts
        values[key.strip()] = val.strip()
    return values


def parse_login_defs(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            values[parts[0]] = parts[1]
    return values


def parse_sshd_config(host: Host, path: str = "/etc/ssh/sshd_config") -> dict[str, str]:
    """Первое вхождение побеждает (правило OpenSSH). Блоки Match пропускаются.

    Include раскрывается относительно каталога конфига (/etc/ssh).
    """
    values: dict[str, str] = {}
    seen: set[str] = set()
    _walk_sshd(host, path, values, seen, skip_match=True)
    return values


def _walk_sshd(host: Host, path: str, values: dict[str, str], seen: set[str], skip_match: bool) -> None:
    real = host.abspath(path)
    if real in seen:
        return
    seen.add(real)
    text = host.read_text(path)
    if text is None:
        return
    in_match = False
    base_dir = os.path.dirname(path) or "/etc/ssh"
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line:
            continue
        parts = line.split(None, 1)
        key = parts[0]
        rest = parts[1] if len(parts) > 1 else ""
        low = key.lower()
        if low == "match":
            in_match = True
            continue
        if in_match:
            # Новый глобальный ключ на том же уровне не бывает: Match до конца файла
            # в типичном sshd_config. Если встретился Include внутри Match — тоже пропуск.
            continue
        if low == "include":
            for pattern in rest.split():
                inc = pattern if pattern.startswith("/") else f"{base_dir}/{pattern}"
                for matched in _expand_include(host, inc):
                    _walk_sshd(host, matched, values, seen, skip_match)
            continue
        if low not in values:
            values[low] = rest.strip()


def _expand_include(host: Host, pattern: str) -> list[str]:
    if any(ch in pattern for ch in "*?["):
        return host.glob(pattern)
    return [pattern] if host.exists(pattern) else []


def sshd_effective(host: Host) -> tuple[dict[str, str], str]:
    """Предпочитает `sshd -T`, иначе парсит sshd_config с Include."""
    res = host.run(["sshd", "-T"])
    if res.ok and res.stdout.strip():
        values: dict[str, str] = {}
        for line in res.stdout.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                values[parts[0].lower()] = parts[1].strip()
            elif len(parts) == 1:
                values[parts[0].lower()] = ""
        return values, "sshd -T"
    parsed = parse_sshd_config(host)
    if parsed or host.exists("/etc/ssh/sshd_config"):
        return parsed, "sshd_config"
    return {}, "unavailable"


def parse_sudoers(host: Host) -> dict[str, object]:
    """Собирает Defaults и признаки NOPASSWD / !authenticate по всем sudoers.

    Раскрывает #include, @include, #includedir и @includedir, с защитой от циклов.
    """
    files: list[str] = []
    seen: set[str] = set()
    defaults: dict[str, str] = {}
    flags: list[str] = []
    nopasswd: list[str] = []
    no_auth: list[str] = []
    raw_lines: list[str] = []
    include_re = re.compile(r"^[#@](include(?:dir)?)\s+(\S+)", re.I)

    def _add(path: str) -> None:
        try:
            real = host.abspath(path)
        except Exception:
            return
        if real in seen:
            return
        seen.add(real)
        files.append(path)
        text = host.read_text(path)
        if text is None:
            return
        buf = ""
        for raw in text.splitlines():
            stripped = raw.rstrip()
            if stripped.endswith("\\"):
                buf += stripped[:-1] + " "
                continue
            combined = (buf + stripped).strip()
            buf = ""
            if not combined:
                continue
            match = include_re.match(combined)
            if match:
                kind = match.group(1).lower()
                target = match.group(2).strip().strip('"').strip("'")
                if not target.startswith("/"):
                    parent = path.rsplit("/", 1)[0] if "/" in path else "/"
                    target = f"{parent}/{target}"
                if kind == "includedir":
                    for name in host.listdir(target):
                        # visudo: в includedir пропускаются имена с точкой и ~
                        if name.startswith(".") or name.endswith("~") or "." in name:
                            continue
                        _add(f"{target.rstrip('/')}/{name}")
                else:
                    _add(target)
                continue
            line = _strip_comment(combined)
            if not line:
                continue
            raw_lines.append(f"{path}: {line}")
            if line.lower().startswith("defaults"):
                body = re.sub(r"^[Dd]efaults(?:\s*:\s*\S+|\s*>\s*\S+)?\s*", "", line)
                for item in _split_sudo_defaults(body):
                    item = item.strip()
                    if not item:
                        continue
                    if item.startswith("!"):
                        flags.append(item)
                        name = item[1:].split("=", 1)[0]
                        defaults[name] = "false"
                    elif "=" in item:
                        k, v = item.split("=", 1)
                        defaults[k.strip()] = v.strip().strip('"')
                        flags.append(item)
                    else:
                        defaults[item] = "true"
                        flags.append(item)
            if re.search(r"\bNOPASSWD\s*:", line, re.I):
                nopasswd.append(f"{path}: {line}")
            if re.search(r"!authenticate", line, re.I):
                no_auth.append(f"{path}: {line}")

    _add("/etc/sudoers")
    if host.exists("/etc/sudoers.d"):
        for name in host.listdir("/etc/sudoers.d"):
            # как в #includedir: visudo игнорирует имена с точкой и ~
            if name.startswith(".") or name.endswith("~") or "." in name:
                continue
            _add(f"/etc/sudoers.d/{name}")
    return {
        "defaults": defaults,
        "flags": flags,
        "nopasswd": nopasswd,
        "no_authenticate": no_auth,
        "files": files,
        "lines": raw_lines,
    }

def _split_sudo_defaults(body: str) -> list[str]:
    items = []
    buf = []
    in_quote = False
    for ch in body:
        if ch == '"':
            in_quote = not in_quote
            buf.append(ch)
        elif ch == "," and not in_quote:
            items.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        items.append("".join(buf))
    return items


# /proc/net/{tcp,tcp6,udp,udp6}
_STATE_LISTEN = "0A"

# IPv4 address in /proc/net/tcp is little-endian hex.
def parse_proc_net(text: str, ipv6: bool = False) -> list[dict[str, str]]:
    listeners = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        local, state = parts[1], parts[3].upper()
        if state != _STATE_LISTEN:
            continue
        ip_hex, port_hex = local.split(":")
        port = int(port_hex, 16)
        ip = _hex_ip(ip_hex, ipv6=ipv6)
        listeners.append({"ip": ip, "port": port, "state": "LISTEN"})
    return listeners


def _hex_ip(ip_hex: str, ipv6: bool = False) -> str:
    if not ipv6 and len(ip_hex) == 8:
        raw = bytes.fromhex(ip_hex)
        return ".".join(str(b) for b in raw[::-1])
    # IPv6: 32 hex chars, groups of 4 bytes little-endian each
    if len(ip_hex) == 32:
        parts = []
        for i in range(0, 32, 8):
            chunk = bytes.fromhex(ip_hex[i : i + 8])
            parts.append(chunk[::-1].hex())
        # compress a bit
        hextets = []
        for part in parts:
            hextets.append(part[0:4])
            hextets.append(part[4:8])
        return ":".join(hextets)
    return ip_hex


def parse_ss_listen(text: str) -> list[dict[str, object]]:
    """Разбор `ss -tulpn` / `ss -lntu`."""
    out: list[dict[str, object]] = []
    for line in text.splitlines()[1:]:
        if "LISTEN" not in line.upper() and "UNCONN" not in line.upper():
            # UDP often shown as UNCONN
            if not line.strip():
                continue
            # still try
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        # ss format: Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port
        local = None
        for token in parts:
            if ":" in token and not token.startswith(("users:", "uid:")):
                # last address-like before peer
                if token.count(":") >= 1:
                    local = token
                    # first address after queues is local
                    # heuristic: skip State words
                    if token.upper() in {"LISTEN", "UNCONN", "ESTAB"}:
                        continue
                    if local and not token[0].isdigit() and token[0] not in "[*":
                        # maybe process later
                        pass
        # Better parse: columns 4 is local for standard ss
        if len(parts) >= 5:
            local = parts[4]
        ip, port = _split_addr(local or "")
        proc = ""
        m = re.search(r'users:\(\("([^"]+)"', line)
        if m:
            proc = m.group(1)
        out.append({"ip": ip, "port": port, "proto": proto, "process": proc, "raw": line})
    return [x for x in out if x["port"]]


def _split_addr(local: str) -> tuple[str, int]:
    local = local.strip()
    if not local:
        return "", 0
    if local.startswith("["):
        # [ip]:port
        m = re.match(r"\[(.+)\]:(\d+)$", local)
        if m:
            return m.group(1), int(m.group(2))
    if local.count(":") == 1:
        ip, port = local.rsplit(":", 1)
        try:
            return ip, int(port)
        except ValueError:
            return local, 0
    # IPv6 without brackets, last field is port
    if ":" in local:
        ip, port = local.rsplit(":", 1)
        try:
            return ip, int(port)
        except ValueError:
            return local, 0
    return local, 0


DANGEROUS_PORTS = {
    21: "ftp",
    23: "telnet",
    37: "time",
    69: "tftp",
    79: "finger",
    87: "ttylink",
    111: "rpcbind",
    512: "rexec",
    513: "rlogin",
    514: "rsh/shell",
    2049: "nfs",
    2375: "docker-unencrypted",
    3306: "mysql",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    27017: "mongodb",
}


def collect_listeners(host: Host) -> list[dict[str, object]]:
    res = host.run(["ss", "-tulpn"])
    if res.ok and res.stdout.strip():
        return parse_ss_listen(res.stdout)
    listeners: list[dict[str, object]] = []
    mapping = {
        "/proc/net/tcp": False,
        "/proc/net/tcp6": True,
        "/proc/net/udp": False,
        "/proc/net/udp6": True,
    }
    for path, ipv6 in mapping.items():
        text = host.read_text(path)
        if not text:
            continue
        proto = "tcp" if "tcp" in path else "udp"
        for item in parse_proc_net(text, ipv6=ipv6):
            item["proto"] = proto
            item["process"] = ""
            listeners.append(item)
    return listeners


def parse_mounts(host: Host) -> list[dict[str, str]]:
    text = host.read_text("/proc/mounts") or host.read_text("/etc/mtab") or host.read_text("/etc/fstab") or ""
    mounts = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        # fstab has fs_spec fs_file fs_vfstype fs_mntops
        source, target, fstype, opts = parts[0], parts[1], parts[2], parts[3]
        mounts.append({"source": source, "target": target, "fstype": fstype, "opts": opts})
    return mounts


def mount_opts(host: Host, target: str) -> dict[str, str] | None:
    mounts = parse_mounts(host)
    found = None
    for item in mounts:
        if item["target"] == target:
            found = item
            # /proc/mounts later lines can override; keep last
    return found


def parse_modprobe_blacklist(host: Host) -> dict[str, set[str]]:
    """module -> set of actions (blacklist, install /bin/true, etc.)."""
    actions: dict[str, set[str]] = {}
    files = host.glob("/etc/modprobe.d/*") + (["/etc/modprobe.conf"] if host.exists("/etc/modprobe.conf") else [])
    for path in files:
        for raw in host.read_lines(path):
            line = _strip_comment(raw)
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "blacklist":
                actions.setdefault(parts[1], set()).add("blacklist")
            elif len(parts) >= 3 and parts[0] == "install":
                mod = parts[1]
                cmd = " ".join(parts[2:])
                if "/bin/true" in cmd or "/bin/false" in cmd or cmd.strip() in {"true", "false"}:
                    actions.setdefault(mod, set()).add("install_true")
    return actions


def module_status(host: Host, name: str, blacklists: dict[str, set[str]] | None = None) -> tuple[str, str]:
    """Состояние модуля: loaded / disabled / blacklist_only / available."""
    blacklists = blacklists if blacklists is not None else parse_modprobe_blacklist(host)
    actions = blacklists.get(name, set())
    loaded_text = host.read_text("/proc/modules") or ""
    loaded = any(line.split()[0] == name for line in loaded_text.splitlines() if line.strip())
    if loaded:
        return "loaded", "загружен"
    has_install = "install_true" in actions
    has_blacklist = "blacklist" in actions
    if has_install:
        extra = " и blacklist" if has_blacklist else ""
        return "disabled", f"отключён в modprobe: install /bin/false{extra}"
    if has_blacklist:
        return "blacklist_only", "есть только blacklist, нет install /bin/false"
    if host.exists(f"/sys/module/{name}"):
        return "available", "присутствует в /sys/module"
    return "available", "нет явного запрета в modprobe.d"


def module_available(host: Host, name: str, blacklists: dict[str, set[str]] | None = None) -> tuple[bool, str]:
    """True если модуль всё ещё можно загрузить (не отключён через install)."""
    state, detail = module_status(host, name, blacklists)
    return state != "disabled", detail


def parse_pwquality(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = _strip_comment(raw)
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip()
    return values


def parse_faillock(text: str) -> dict[str, str]:
    return parse_pwquality(text)


def pam_has_module(text: str, module: str) -> bool:
    for raw in (text or "").splitlines():
        line = _strip_comment(raw)
        if module in line:
            return True
    return False


def pam_module_args(text: str, module: str) -> list[str]:
    args: list[str] = []
    for raw in (text or "").splitlines():
        line = _strip_comment(raw)
        if module in line:
            args.extend(line.split())
    return args
