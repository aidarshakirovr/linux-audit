#!/usr/bin/env python3
"""Собирает деревья фикстур hardened и vulnerable для тестов и демо-отчётов."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"

HARD_SSHD_T = """
port 22
addressfamily any
listenaddress 0.0.0.0:22
permitrootlogin no
passwordauthentication no
permitemptypasswords no
maxauthtries 3
x11forwarding no
allowtcpforwarding no
disableforwarding yes
logingracetime 30
clientaliveinterval 300
clientalivecountmax 2
usepam yes
permituserenvironment no
hostbasedauthentication no
ignorerhosts yes
gssapiauthentication no
loglevel VERBOSE
banner /etc/issue.net
maxsessions 4
maxstartups 10:30:60
allowusers ubuntu
ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
macs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
kexalgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256
""".strip() + "\n"

VULN_SSHD_T = """
port 22
permitrootlogin yes
passwordauthentication yes
permitemptypasswords yes
maxauthtries 10
x11forwarding yes
allowtcpforwarding yes
disableforwarding no
logingracetime 120
clientaliveinterval 0
clientalivecountmax 0
usepam no
permituserenvironment yes
hostbasedauthentication yes
ignorerhosts no
gssapiauthentication yes
loglevel DEBUG
maxsessions 50
maxstartups 100:50:200
ciphers 3des-cbc,aes128-cbc,aes256-cbc,aes256-ctr
macs hmac-md5,hmac-sha1,hmac-sha1-96,hmac-sha2-256
kexalgorithms diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,curve25519-sha256
""".strip() + "\n"

# /proc/net/tcp: listen 0.0.0.0:22 for hardened, plus 23/21/2375 for vulnerable
# IP 00000000 = 0.0.0.0, port 0016 = 22, 0015 = 21, 0017 = 23, 0947 = 2375
PROC_TCP_SSH = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000 100 0 0 10 0
"""
PROC_TCP_VULN = PROC_TCP_SSH + """   1: 00000000:0015 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346 1 00000000 100 0 0 10 0
   2: 00000000:0017 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12347 1 00000000 100 0 0 10 0
   3: 00000000:0947 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12348 1 00000000 100 0 0 10 0
"""

HARD_SS = """Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=1,fd=3))
"""
VULN_SS = HARD_SS + """tcp   LISTEN 0      128          0.0.0.0:21         0.0.0.0:*    users:(("vsftpd",pid=9,fd=3))
tcp   LISTEN 0      128          0.0.0.0:23         0.0.0.0:*    users:(("telnetd",pid=10,fd=3))
tcp   LISTEN 0      128          0.0.0.0:2375       0.0.0.0:*    users:(("dockerd",pid=11,fd=3))
"""

AA_STATUS = """apparmor module is loaded.
25 profiles are loaded.
25 profiles are in enforce mode.
0 profiles are in complain mode.
0 processes are unconfined
"""


def write(path: Path, content: str, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if mode is not None:
        os.chmod(path, mode)


def ensure_dir(path: Path, mode: int | None = None) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if mode is not None:
        os.chmod(path, mode)


def build_common(base: Path, hardened: bool) -> dict:
    hostname = "hardened.example" if hardened else "vulnerable.example"
    write(base / "etc/hostname", hostname + "\n")

    passwd = (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
        "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
        "sync:x:4:65534:sync:/bin:/bin/sync\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
    )
    if not hardened:
        passwd += "toor:x:0:0:toor:/root:/bin/bash\n"
        passwd += "alice:$6$weak:1001:1001:Alice:/home/alice:/bin/bash\n"
        passwd += "bob:x:1001:1002:Bob:/home/bob:/bin/bash\n"  # duplicate UID 1001
    write(base / "etc/passwd", passwd, 0o644)
    write(base / "etc/passwd-", passwd, 0o644)

    if hardened:
        shadow = (
            "root:$6$rounds=5000$abcd$hashed:19000:1:365:7:45::\n"
            "daemon:*:19000:0:99999:7:::\n"
            "ubuntu:$6$rounds=5000$efgh$hashed:19000:1:365:7:45::\n"
            "nobody:*:19000:0:99999:7:::\n"
        )
    else:
        shadow = (
            "root::19000:0:99999:7:::\n"
            "toor::19000:0:99999:7:::\n"
            "ubuntu:$1$weak$xx:19000:0:99999:7:::\n"
            "alice::19000:0:99999:7:::\n"
            "bob:*:19000:0:99999:7:::\n"
        )
    write(base / "etc/shadow", shadow, 0o640)
    write(base / "etc/gshadow", "root:*::\nshadow:*::\nubuntu:*::\n" + ("" if hardened else "shadow:*::ubuntu,alice\n"), 0o640)

    group = (
        "root:x:0:\n"
        "daemon:x:1:\n"
        "shadow:x:42:" + ("" if hardened else "ubuntu,alice") + "\n"
        "sudo:x:27:ubuntu\n"
        "ubuntu:x:1000:\n"
        + ("" if hardened else "docker:x:998:alice,bob,ubuntu\n")
    )
    write(base / "etc/group", group, 0o644)
    write(base / "etc/group-", group, 0o644 if hardened else 0o666)
    write(base / "etc/shadow-", shadow, 0o640 if hardened else 0o644)

    write(base / "etc/shells", "/bin/sh\n/bin/bash\n/usr/sbin/nologin\n", 0o644)

    if hardened:
        login = """PASS_MAX_DAYS 365
PASS_MIN_DAYS 1
PASS_WARN_AGE 7
ENCRYPT_METHOD SHA512
UMASK 027
"""
        useradd = "INACTIVE=45\n"
        profile = 'umask 027\nTMOUT=900\nreadonly TMOUT\n'
    else:
        login = """PASS_MAX_DAYS 99999
PASS_MIN_DAYS 0
PASS_WARN_AGE 0
ENCRYPT_METHOD MD5
UMASK 022
"""
        useradd = "INACTIVE=-1\n"
        profile = "umask 022\n"
    write(base / "etc/login.defs", login)
    write(base / "etc/default/useradd", useradd)
    write(base / "etc/profile", profile)
    write(base / "etc/bash.bashrc", profile)
    write(base / "etc/profile.d/umask.sh", "umask 027\n" if hardened else "umask 002\n")
    if hardened:
        write(base / "etc/profile.d/tmout.sh", "TMOUT=900\nreadonly TMOUT\n")

    # ssh
    if hardened:
        sshd_cfg = """# global first
Include /etc/ssh/sshd_config.d/*.conf
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
AllowTcpForwarding no
DisableForwarding yes
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
UsePAM yes
PermitUserEnvironment no
HostbasedAuthentication no
IgnoreRhosts yes
GSSAPIAuthentication no
LogLevel VERBOSE
Banner /etc/issue.net
MaxSessions 4
MaxStartups 10:30:60
AllowUsers ubuntu
Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group16-sha512
"""
        include = "Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr\n"
    else:
        sshd_cfg = """PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords yes
MaxAuthTries 10
X11Forwarding yes
AllowTcpForwarding yes
LoginGraceTime 120
UsePAM no
PermitUserEnvironment yes
HostbasedAuthentication yes
IgnoreRhosts no
GSSAPIAuthentication yes
LogLevel DEBUG
MaxSessions 50
MaxStartups 100:50:200
Ciphers 3des-cbc,aes128-cbc,aes256-ctr
MACs hmac-md5,hmac-sha1
KexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256
"""
        include = ""
    write(base / "etc/ssh/sshd_config", sshd_cfg, 0o600 if hardened else 0o644)
    if include:
        write(base / "etc/ssh/sshd_config.d/ciphers.conf", include, 0o600)
    write(base / "etc/ssh/ssh_host_ed25519_key", "FAKEPRIVATE\n", 0o600 if hardened else 0o644)
    write(base / "etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAA\n", 0o644)

    # sudo
    if hardened:
        sudoers = """Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=10
root ALL=(ALL:ALL) ALL
ubuntu ALL=(ALL) ALL
"""
    else:
        sudoers = """Defaults !authenticate
Defaults timestamp_timeout=-1
ubuntu ALL=(ALL) NOPASSWD: ALL
"""
    write(base / "etc/sudoers", sudoers, 0o440)
    if not hardened:
        write(base / "etc/sudoers.d/99-nopass", "alice ALL=(ALL) NOPASSWD: /bin/bash\n", 0o440)

    # pam
    if hardened:
        common_pw = "password requisite pam_pwquality.so retry=3\npassword required pam_pwhistory.so remember=5 use_authtok\npassword [success=1 default=ignore] pam_unix.so obscure sha512 use_authtok\n"
        common_auth = "auth required pam_faillock.so preauth silent\nauth [success=1 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail\n"
        common_acc = "account required pam_faillock.so\naccount required pam_unix.so\n"
        pwq = "minlen = 14\nminclass = 4\ndcredit = -1\nucredit = -1\nlcredit = -1\nocredit = -1\ndictcheck = 1\n"
        fail = "deny = 5\nunlock_time = 900\neven_deny_root\nroot_unlock_time = 900\n"
        su = "auth required pam_wheel.so use_uid\nauth sufficient pam_rootok.so\n"
    else:
        common_pw = "password [success=1 default=ignore] pam_unix.so nullok md5\n"
        common_auth = "auth [success=1 default=ignore] pam_unix.so nullok\n"
        common_acc = "account required pam_unix.so\n"
        pwq = "minlen = 6\nminclass = 0\n"
        fail = "deny = 20\nunlock_time = 60\n"
        su = "auth sufficient pam_rootok.so\n"
    write(base / "etc/pam.d/common-password", common_pw)
    write(base / "etc/pam.d/common-auth", common_auth)
    write(base / "etc/pam.d/common-account", common_acc)
    write(base / "etc/pam.d/su", su)
    write(base / "etc/security/pwquality.conf", pwq)
    write(base / "etc/security/faillock.conf", fail)
    if hardened:
        write(base / "etc/security/pwhistory.conf", "remember = 5\n")
        write(base / "etc/security/limits.conf", "* hard core 0\n* soft core 0\n")
        write(base / "etc/systemd/coredump.conf", "[Coredump]\nStorage=none\nProcessSizeMax=0\n")
    else:
        write(base / "etc/security/limits.conf", "* soft core unlimited\n")
        write(base / "etc/systemd/coredump.conf", "[Coredump]\nStorage=external\n")

    # banners
    legal = "Authorized use only. All activity is monitored.\n"
    leak = "Ubuntu 22.04.4 LTS \\n \\l \\m \\r \\s \\v\n"
    write(base / "etc/motd", legal if hardened else leak, 0o644)
    write(base / "etc/issue", legal if hardened else leak, 0o644)
    write(base / "etc/issue.net", legal if hardened else leak, 0o644)

    # cron
    write(base / "etc/crontab", "SHELL=/bin/sh\n", 0o600 if hardened else 0o666)
    for d in ("cron.hourly", "cron.daily", "cron.weekly", "cron.monthly", "cron.d"):
        ensure_dir(base / "etc" / d, 0o700 if hardened else 0o755)
    if hardened:
        write(base / "etc/cron.allow", "root\nubuntu\n", 0o600)
        write(base / "etc/at.allow", "root\n", 0o600)
    else:
        write(base / "etc/cron.deny", "nobody\n", 0o644)
        write(base / "etc/at.deny", "nobody\n", 0o644)

    # journald
    if hardened:
        write(base / "etc/systemd/journald.conf", "[Journal]\nStorage=persistent\nCompress=yes\n")
        write(base / "etc/apt/apt.conf.d/20auto-upgrades", 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n')
    else:
        write(base / "etc/systemd/journald.conf", "[Journal]\nStorage=volatile\nCompress=no\n")
        write(base / "usr/sbin/cron", "#!/bin/sh\n")

    # audit
    if hardened:
        write(base / "etc/audit/audit.rules", "-w /etc/sudoers -p wa -k scope\n-w /etc/passwd -p wa -k identity\n-e 2\n")
        write(base / "etc/audit/rules.d/audit.rules", "-w /etc/shadow -p wa -k identity\n")
    else:
        ensure_dir(base / "etc/audit/rules.d")

    # sysctl files + /proc/sys
    sysctls_h = {
        "net.ipv4.ip_forward": "0",
        "net.ipv4.conf.all.send_redirects": "0",
        "net.ipv4.conf.default.send_redirects": "0",
        "net.ipv4.icmp_ignore_bogus_error_responses": "1",
        "net.ipv4.icmp_echo_ignore_broadcasts": "1",
        "net.ipv4.conf.all.accept_redirects": "0",
        "net.ipv4.conf.default.accept_redirects": "0",
        "net.ipv4.conf.all.secure_redirects": "0",
        "net.ipv4.conf.default.secure_redirects": "0",
        "net.ipv4.conf.all.rp_filter": "1",
        "net.ipv4.conf.default.rp_filter": "1",
        "net.ipv4.conf.all.accept_source_route": "0",
        "net.ipv4.conf.default.accept_source_route": "0",
        "net.ipv4.conf.all.log_martians": "1",
        "net.ipv4.conf.default.log_martians": "1",
        "net.ipv4.tcp_syncookies": "1",
        "net.ipv6.conf.all.accept_ra": "0",
        "net.ipv6.conf.default.accept_ra": "0",
        "kernel.randomize_va_space": "2",
        "kernel.yama.ptrace_scope": "1",
        "fs.suid_dumpable": "0",
    }
    sysctls_v = {k: "0" for k in sysctls_h}
    sysctls_v.update({
        "net.ipv4.ip_forward": "1",
        "net.ipv4.conf.all.send_redirects": "1",
        "net.ipv4.conf.default.send_redirects": "1",
        "net.ipv4.icmp_ignore_bogus_error_responses": "0",
        "net.ipv4.icmp_echo_ignore_broadcasts": "0",
        "net.ipv4.conf.all.accept_redirects": "1",
        "net.ipv4.conf.default.accept_redirects": "1",
        "net.ipv4.conf.all.secure_redirects": "1",
        "net.ipv4.conf.default.secure_redirects": "1",
        "net.ipv4.conf.all.rp_filter": "0",
        "net.ipv4.conf.default.rp_filter": "0",
        "net.ipv4.conf.all.accept_source_route": "1",
        "net.ipv4.conf.default.accept_source_route": "1",
        "net.ipv4.conf.all.log_martians": "0",
        "net.ipv4.conf.default.log_martians": "0",
        "net.ipv4.tcp_syncookies": "0",
        "net.ipv6.conf.all.accept_ra": "1",
        "net.ipv6.conf.default.accept_ra": "1",
        "kernel.randomize_va_space": "0",
        "kernel.yama.ptrace_scope": "0",
        "fs.suid_dumpable": "2",
    })
    chosen = sysctls_h if hardened else sysctls_v
    conf_lines = "\n".join(f"{k} = {v}" for k, v in chosen.items()) + "\n"
    write(base / "etc/sysctl.d/99-audit.conf", conf_lines)
    write(base / "etc/sysctl.conf", conf_lines)
    for key, val in chosen.items():
        write(base / "proc/sys" / Path(*key.split(".")), val + "\n")

    # mounts
    if hardened:
        mounts = (
            "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,relatime 0 0\n"
            "tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec,relatime 0 0\n"
            "/dev/sda1 / ext4 rw,relatime 0 0\n"
        )
    else:
        mounts = (
            "/dev/sda1 / ext4 rw,relatime 0 0\n"
            "tmpfs /dev/shm tmpfs rw,relatime 0 0\n"
        )
    write(base / "proc/mounts", mounts)
    write(base / "etc/fstab", mounts)

    # modules
    write(base / "proc/modules", "ext4 1 1 - Live 0x0\n" + ("" if hardened else "cramfs 1 0 - Live 0x0\nusb_storage 1 0 - Live 0x0\nsctp 1 0 - Live 0x0\n"))
    if hardened:
        for mod in ("cramfs", "freevxfs", "hfs", "hfsplus", "jffs2", "udf", "usb-storage", "dccp", "tipc", "rds", "sctp", "squashfs"):
            write(base / f"etc/modprobe.d/{mod}.conf", f"install {mod} /bin/false\nblacklist {mod}\n")

    # apparmor / cmdline
    if hardened:
        write(base / "sys/module/apparmor/parameters/enabled", "Y\n")
        write(base / "proc/cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/sda1 apparmor=1 security=apparmor\n")
        write(base / "etc/default/apport", "enabled=0\n")
    else:
        write(base / "proc/cmdline", "BOOT_IMAGE=/vmlinuz root=/dev/sda1 apparmor=0\n")
        write(base / "etc/default/apport", "enabled=1\n")

    # logs
    ensure_dir(base / "var/log", 0o755 if hardened else 0o777)
    write(base / "var/log/syslog", "log\n", 0o640 if hardened else 0o666)

    # world-writable / suid in vulnerable
    ensure_dir(base / "tmp", 0o1777)
    ensure_dir(base / "var/tmp", 0o1777)
    ensure_dir(base / "home/ubuntu", 0o755)
    ensure_dir(base / "opt")
    ensure_dir(base / "root", 0o700)
    if not hardened:
        write(base / "tmp/backdoor.sh", "#!/bin/sh\n", 0o777)
        evil = base / "tmp/suid-evil"
        write(evil, "ELF\n")
        os.chmod(evil, 0o4755)
        write(base / "home/ubuntu/world.txt", "secret\n", 0o666)

    # docker socket
    if not hardened:
        write(base / "var/run/docker.sock", "", 0o777)

    # packages / services / commands
    hard_pkgs = {
        "sudo", "openssh-server", "libpam-pwquality", "apparmor", "apparmor-utils",
        "auditd", "unattended-upgrades", "cron", "chrony", "rsyslog",
    }
    vuln_pkgs = {
        "sudo", "openssh-server", "telnet", "rsh-client", "talk", "nis", "ftp",
        "vsftpd", "xinetd", "tftpd-hpa", "prelink", "apport", "docker.io",
    }
    pkgs = hard_pkgs if hardened else vuln_pkgs
    write(base / ".linux-audit/packages.txt", "\n".join(sorted(pkgs)) + "\n")

    if hardened:
        services = {
            "auditd": "active",
            "auditd.enabled": "enabled",
            "cron": "active",
            "cron.enabled": "enabled",
            "chrony": "active",
            "chrony.enabled": "enabled",
            "systemd-journald": "active",
            "systemd-journald.enabled": "enabled",
            "rsyslog": "active",
            "apparmor": "active",
            "apparmor.enabled": "enabled",
            "ufw": "active",
            "ufw.enabled": "enabled",
            "apport": "inactive",
        }
        commands = {
            "sshd -T": HARD_SSHD_T,
            "ss -tulpn": HARD_SS,
            "ufw status": "Status: active\n",
            "ufw status verbose": "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n",
            "apparmor_status": AA_STATUS,
            "aa-status": AA_STATUS,
            "/usr/lib/update-notifier/apt-check": {"code": 0, "stdout": "", "stderr": "0;0"},
            "apt-get -s upgrade": "Reading package lists...\n0 upgraded, 0 newly installed\n",
            "timedatectl": "System clock synchronized: yes\nNTP service: active\n",
        }
    else:
        services = {
            "auditd": "inactive",
            "auditd.enabled": "disabled",
            "cron": "inactive",
            "chrony": "inactive",
            "systemd-timesyncd": "inactive",
            "ntp": "inactive",
            "systemd-journald": "inactive",
            "rsyslog": "inactive",
            "apparmor": "inactive",
            "ufw": "inactive",
            "apport": "active",
        }
        commands = {
            "sshd -T": VULN_SSHD_T,
            "ss -tulpn": VULN_SS,
            "ufw status": "Status: inactive\n",
            "ufw status verbose": "Status: inactive\n",
            "nft list ruleset": "",
            "iptables -L": "Chain INPUT (policy ACCEPT)\n",
            "iptables -L INPUT": "Chain INPUT (policy ACCEPT)\n",
            "apparmor_status": "apparmor module is loaded.\n0 profiles are loaded.\n0 profiles are in enforce mode.\n",
            "/usr/lib/update-notifier/apt-check": {"code": 0, "stdout": "", "stderr": "42;12"},
            "apt-get -s upgrade": "Inst openssl [1] (1.1.1-security Ubuntu:22.04/jammy-security)\nInst curl [1] (1.0 Ubuntu:22.04)\n",
            "timedatectl": "System clock synchronized: no\nNTP service: inactive\n",
        }
    write(base / ".linux-audit/services.json", json.dumps(services, indent=2) + "\n")
    write(base / ".linux-audit/commands.json", json.dumps(commands, indent=2) + "\n")

    # ownership overlay for files we cannot chown
    owners = {
        "/etc/passwd": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/passwd-": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/shadow": {"owner": "root", "group": "shadow", "uid": 0, "gid": 42},
        "/etc/gshadow": {"owner": "root", "group": "shadow", "uid": 0, "gid": 42},
        "/etc/group": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/group-": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/shadow-": {"owner": "root", "group": "shadow", "uid": 0, "gid": 42},
        "/etc/shells": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/ssh/sshd_config": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/ssh/ssh_host_ed25519_key": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/crontab": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/cron.hourly": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/cron.daily": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/cron.weekly": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/cron.monthly": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/cron.d": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/issue": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/issue.net": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/motd": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/cron.allow": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/etc/at.allow": {"owner": "root", "group": "root", "uid": 0, "gid": 0},
        "/var/run/docker.sock": {"owner": "root", "group": "docker", "uid": 0, "gid": 998},
        "/var/log": {"owner": "root", "group": "syslog", "uid": 0, "gid": 0},
    }
    write(base / ".linux-audit/stat.json", json.dumps(owners, indent=2) + "\n")
    # proc net
    write(base / "proc/net/tcp", PROC_TCP_SSH if hardened else PROC_TCP_VULN)
    write(base / "proc/net/tcp6", "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
    write(base / "proc/net/udp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
    write(base / "proc/modules", (base / "proc/modules").read_text())
    return {"hostname": hostname, "packages": sorted(pkgs)}


def main() -> int:
    for name, hardened in (("hardened", True), ("vulnerable", True if False else False)):
        base = FIX / name
        if base.exists():
            import shutil
            shutil.rmtree(base)
        base.mkdir(parents=True)
        build_common(base, hardened=hardened)
        print(f"built {base}")
    # also copy into demo/fixtures for discoverability
    import shutil
    demo = ROOT / "demo" / "fixtures"
    if demo.exists():
        shutil.rmtree(demo)
    shutil.copytree(FIX, demo, symlinks=True)
    print(f"copied to {demo}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
