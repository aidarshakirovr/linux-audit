"""Доступ к файлам и командам хоста. При --root ничего за пределами корня не читается."""

from __future__ import annotations

import json
import os
import pwd
import grp
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from linux_audit.safeio import read_nofollow


class PathEscapeError(ValueError):
    pass


@dataclass
class FileStat:
    exists: bool
    path: str
    mode: int = 0
    uid: int = -1
    gid: int = -1
    owner: str = ""
    group: str = ""
    is_dir: bool = False
    is_file: bool = False
    is_symlink: bool = False
    size: int = 0
    suid: bool = False
    sgid: bool = False
    world_writable: bool = False
    sticky: bool = False
    denied: bool = False

    def mode_oct(self) -> str:
        return format(self.mode & 0o7777, "04o") if self.exists else "----"


@dataclass
class CmdResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    ran: bool
    reason: str = ""

    @property
    def ok(self) -> bool:
        return self.ran and self.returncode == 0

    @property
    def text(self) -> str:
        return self.stdout if self.stdout else self.stderr


class Host:
    """Абстракция файловой системы и команд.

    Если задан root отличный от /, команды берутся из
    <root>/.linux-audit/commands.json, пакеты из packages.txt,
    службы из services.json. Живые команды при этом не запускаются.
    """

    def __init__(
        self,
        root: str = "/",
        command_map: dict[str, str] | None = None,
        packages: set[str] | None = None,
        services: dict[str, str] | None = None,
        timeout: float = 8.0,
    ) -> None:
        self.root = os.path.abspath(root)
        self.timeout = timeout
        self._command_map = {self._norm_cmd(k): v for k, v in (command_map or {}).items()}
        self._packages = set(packages or [])
        self._services = dict(services or {})
        self._stat_overlay: dict[str, dict] = {}
        self._load_overlay()

    @property
    def is_virtual(self) -> bool:
        return os.path.normpath(self.root) != "/"

    @property
    def is_root_user(self) -> bool:
        if self.is_virtual:
            return True
        return os.geteuid() == 0

    def _load_overlay(self) -> None:
        base = self.abspath("/.linux-audit")
        cmd_file = os.path.join(base, "commands.json")
        raw = self._read_abs_nofollow(cmd_file)
        if raw:
            data = json.loads(raw)
            for key, value in data.items():
                self._command_map.setdefault(self._norm_cmd(key), value)
        pkg_file = os.path.join(base, "packages.txt")
        raw = self._read_abs_nofollow(pkg_file)
        if raw:
            for line in raw.splitlines():
                name = line.strip()
                if name and not name.startswith("#"):
                    self._packages.add(name)
        svc_file = os.path.join(base, "services.json")
        raw = self._read_abs_nofollow(svc_file)
        if raw:
            data = json.loads(raw)
            for key, value in data.items():
                self._services.setdefault(key, value)
        stat_file = os.path.join(base, "stat.json")
        raw = self._read_abs_nofollow(stat_file)
        if raw:
            data = json.loads(raw)
            if isinstance(data, dict):
                self._stat_overlay.update(data)

    @staticmethod
    def _norm_cmd(cmd: str | list[str]) -> str:
        if isinstance(cmd, (list, tuple)):
            return " ".join(str(x) for x in cmd)
        return " ".join(str(cmd).split())

    def abspath(self, unix_path: str) -> str:
        raw = unix_path if unix_path.startswith("/") else "/" + unix_path
        if self.is_virtual:
            rel = raw.lstrip("/")
            full = os.path.normpath(os.path.join(self.root, rel))
        else:
            full = os.path.normpath(raw)
        root = os.path.normpath(self.root)
        # Корень "/" после склейки даёт префикс "//", его проверять нельзя.
        if root == os.sep:
            if not os.path.isabs(full):
                raise PathEscapeError(f"путь вне корня аудита: {unix_path}")
        elif full != root and not (full.startswith(root + os.sep)):
            raise PathEscapeError(f"путь вне корня аудита: {unix_path}")
        return full

    def _root_real(self) -> str:
        try:
            return os.path.realpath(self.root)
        except OSError:
            return os.path.normpath(self.root)

    def _is_inside_root(self, path: str) -> bool:
        root = self._root_real()
        try:
            real = os.path.realpath(path)
        except OSError:
            return False
        if root == os.sep:
            return os.path.isabs(real)
        return real == root or real.startswith(root + os.sep)

    def _read_abs_nofollow(self, path: str, max_bytes: int = 1_000_000) -> str | None:
        """Читает абсолютный путь внутри корня через O_RDONLY|O_NOFOLLOW и fstat."""
        if not os.path.lexists(path):
            return None
        if not self._is_inside_root(path):
            return None
        real = os.path.realpath(path)
        if not self._is_inside_root(real):
            return None
        try:
            data = read_nofollow(real, max_bytes=max_bytes)
        except (FileNotFoundError, PermissionError, IsADirectoryError, OSError):
            return None
        return data.decode("utf-8", errors="replace")

    def exists(self, unix_path: str) -> bool:
        try:
            return os.path.lexists(self.abspath(unix_path))
        except PathEscapeError:
            return False

    def stat(self, unix_path: str, follow: bool = False) -> FileStat:
        try:
            path = self.abspath(unix_path)
        except PathEscapeError:
            return FileStat(exists=False, path=unix_path)
        if follow and not self._is_inside_root(path):
            return FileStat(exists=False, path=unix_path, denied=True)
        try:
            st = os.stat(path, follow_symlinks=follow)
        except FileNotFoundError:
            return FileStat(exists=False, path=unix_path)
        except (PermissionError, OSError):
            if not os.path.lexists(path):
                return FileStat(exists=False, path=unix_path)
            return FileStat(exists=False, path=unix_path, denied=True)
        if follow and not self._is_inside_root(path):
            return FileStat(exists=False, path=unix_path, denied=True)
        mode = stat.S_IMODE(st.st_mode)
        owner = _name_or_id(st.st_uid, pwd_name)
        group = _gname_or_id(st.st_gid)
        uid, gid = st.st_uid, st.st_gid
        overlay = self._stat_overlay.get(unix_path) or self._stat_overlay.get(unix_path.rstrip("/"))
        if overlay:
            if "mode" in overlay:
                mode = int(str(overlay["mode"]), 8) if isinstance(overlay["mode"], str) else int(overlay["mode"])
            uid = int(overlay.get("uid", uid))
            gid = int(overlay.get("gid", gid))
            owner = str(overlay.get("owner", owner))
            group = str(overlay.get("group", group))
        return FileStat(
            exists=True,
            path=unix_path,
            mode=mode,
            uid=uid,
            gid=gid,
            owner=owner,
            group=group,
            is_dir=stat.S_ISDIR(st.st_mode),
            is_file=stat.S_ISREG(st.st_mode),
            is_symlink=os.path.islink(path),
            size=st.st_size,
            suid=bool(st.st_mode & stat.S_ISUID),
            sgid=bool(st.st_mode & stat.S_ISGID),
            world_writable=bool(mode & 0o002),
            sticky=bool(st.st_mode & stat.S_ISVTX),
        )

    def read_text(self, unix_path: str, max_bytes: int = 1_000_000) -> str | None:
        try:
            path = self.abspath(unix_path)
            return self._read_abs_nofollow(path, max_bytes=max_bytes)
        except (FileNotFoundError, PermissionError, IsADirectoryError, OSError, PathEscapeError):
            return None

    def read_lines(self, unix_path: str) -> list[str]:
        text = self.read_text(unix_path)
        if text is None:
            return []
        return text.splitlines()

    def listdir(self, unix_path: str) -> list[str]:
        try:
            path = self.abspath(unix_path)
            if not self._is_inside_root(path):
                return []
            real = os.path.realpath(path)
            if not self._is_inside_root(real):
                return []
            fd = os.open(real, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                return sorted(os.listdir(fd))
            finally:
                os.close(fd)
        except (FileNotFoundError, PermissionError, OSError, PathEscapeError):
            return []

    def glob(self, unix_pattern: str) -> list[str]:
        import glob as _glob

        try:
            # Pattern is a unix path, possibly with wildcards.
            if any(ch in unix_pattern for ch in "*?["):
                parent, name = os.path.split(unix_pattern)
                base = self.abspath(parent or "/")
                matches = _glob.glob(os.path.join(base, name))
                out = []
                root = os.path.normpath(self.root)
                for match in matches:
                    if self.is_virtual:
                        rel = os.path.relpath(match, root)
                        out.append("/" + rel.replace(os.sep, "/"))
                    else:
                        out.append(match)
                return sorted(out)
            return [unix_pattern] if self.exists(unix_pattern) else []
        except (OSError, PathEscapeError):
            return []

    def run(self, argv: list[str], timeout: float | None = None) -> CmdResult:
        key = self._norm_cmd(argv)
        if key in self._command_map:
            value = self._command_map[key]
            if isinstance(value, dict):
                return CmdResult(
                    argv=list(argv),
                    returncode=int(value.get("code", 0)),
                    stdout=str(value.get("stdout", "")),
                    stderr=str(value.get("stderr", "")),
                    ran=True,
                )
            return CmdResult(argv=list(argv), returncode=0, stdout=str(value), stderr="", ran=True)
        # prefix match for commands with variable tails
        for stored, value in self._command_map.items():
            if key.startswith(stored + " ") or stored.startswith(key + " "):
                if isinstance(value, dict):
                    return CmdResult(
                        argv=list(argv),
                        returncode=int(value.get("code", 0)),
                        stdout=str(value.get("stdout", "")),
                        stderr=str(value.get("stderr", "")),
                        ran=True,
                    )
                return CmdResult(argv=list(argv), returncode=0, stdout=str(value), stderr="", ran=True)
        if self.is_virtual:
            return CmdResult(
                argv=list(argv),
                returncode=127,
                stdout="",
                stderr="",
                ran=False,
                reason="команда недоступна в фикстуре",
            )
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout or self.timeout,
                check=False,
            )
            return CmdResult(
                argv=list(argv),
                returncode=proc.returncode,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
                ran=True,
            )
        except FileNotFoundError:
            return CmdResult(list(argv), 127, "", "", False, "команда не найдена")
        except subprocess.TimeoutExpired:
            return CmdResult(list(argv), 124, "", "", False, "таймаут команды")
        except (PermissionError, OSError) as exc:
            return CmdResult(list(argv), 1, "", str(exc), False, str(exc))

    def package_installed(self, *names: str) -> tuple[bool, str]:
        if self._packages:
            found = [n for n in names if n in self._packages]
            return (bool(found), ", ".join(found) if found else ", ".join(names))
        # dpkg
        for name in names:
            res = self.run(["dpkg-query", "-W", "-f=${Status}", name])
            if res.ok and "install ok installed" in res.stdout:
                return True, name
        # rpm
        for name in names:
            res = self.run(["rpm", "-q", name])
            if res.ok and "not installed" not in res.stdout:
                return True, name
        # which / path
        for name in names:
            if self.exists(f"/usr/bin/{name}") or self.exists(f"/usr/sbin/{name}") or self.exists(f"/bin/{name}"):
                return True, name
        return False, ", ".join(names)

    def service_state(self, name: str) -> str:
        """active / inactive / unknown."""
        if name in self._services:
            return self._services[name]
        res = self.run(["systemctl", "is-active", name])
        if res.ran and res.stdout.strip():
            return res.stdout.strip()
        # fallback: service command or pid files
        if self.exists(f"/run/{name}.pid") or self.exists(f"/var/run/{name}.pid"):
            return "active"
        return "unknown"

    def service_enabled(self, name: str) -> str:
        key = f"{name}:enabled"
        if name + ".enabled" in self._services:
            return self._services[name + ".enabled"]
        if key in self._services:
            return self._services[key]
        res = self.run(["systemctl", "is-enabled", name])
        if res.ran and res.stdout.strip():
            return res.stdout.strip()
        return "unknown"

    def sysctl(self, key: str) -> str | None:
        proc_path = "/proc/sys/" + key.replace(".", "/")
        text = self.read_text(proc_path)
        if text is not None:
            return text.strip().split()[0] if text.strip() else ""
        res = self.run(["sysctl", "-n", key])
        if res.ok:
            return res.stdout.strip().split()[0] if res.stdout.strip() else ""
        # Не подставляем значение из sysctl.conf: это не runtime.
        return None

    def _read_sysctl_conf(self) -> dict[str, str]:
        values: dict[str, str] = {}
        files = ["/etc/sysctl.conf"] + self.glob("/etc/sysctl.d/*.conf")
        for path in files:
            for line in self.read_lines(path):
                raw = line.split("#", 1)[0].strip()
                if not raw or "=" not in raw:
                    continue
                name, val = raw.split("=", 1)
                values[name.strip()] = val.strip()
        return values

    def hostname(self) -> str:
        text = self.read_text("/etc/hostname")
        if text:
            return text.strip().splitlines()[0]
        res = self.run(["hostname"])
        if res.ok and res.stdout.strip():
            return res.stdout.strip()
        return "unknown"


def pwd_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, TypeError, OSError):
        return str(uid)


def _name_or_id(uid: int, _fn=None) -> str:
    # In virtual roots, /etc/passwd may have names that don't exist on the host.
    return str(uid)  # resolved later if needed


def _gname_or_id(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except (KeyError, TypeError, OSError):
        return str(gid)


# Fix owner resolution: for virtual roots, parse fixture passwd/group.
def resolve_owner(host: Host, st: FileStat) -> tuple[str, str]:
    owner, group = st.owner, st.group
    passwd = host.read_text("/etc/passwd") or ""
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2].isdigit() and int(parts[2]) == st.uid:
            owner = parts[0]
            break
    else:
        try:
            owner = pwd.getpwuid(st.uid).pw_name
        except (KeyError, TypeError, OSError):
            owner = str(st.uid)
    group_text = host.read_text("/etc/group") or ""
    for line in group_text.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2].isdigit() and int(parts[2]) == st.gid:
            group = parts[0]
            break
    else:
        try:
            group = grp.getgrgid(st.gid).gr_name
        except (KeyError, TypeError, OSError):
            group = str(st.gid)
    return owner, group
