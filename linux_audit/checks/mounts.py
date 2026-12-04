from linux_audit.checks.registry import Fail, Pass, Skip, Warn, check
from linux_audit.host import Host
from linux_audit.parsers import mount_opts


def _opts_check(host: Host, target: str, flag: str, cis_id: str):
    info = mount_opts(host, target)
    if not info:
        return Fail(
            f"{target} не смонтирован как отдельная точка",
            f"Вынесите {target} на отдельный раздел и добавьте {flag} в опции монтирования (fstab).",
        )
    opts = {o.strip() for o in info["opts"].split(",") if o.strip()}
    found = f"{target} {info['source']} opts={info['opts']}"
    if flag in opts:
        return Pass(found)
    return Fail(found, f"Добавьте {flag} в опции {target} в /etc/fstab и перемонтируйте.")


@check(id="MNT-01", title="/tmp на отдельном разделе", category="mounts", cis="1.1.2.1.1",
       cis_title="Ensure /tmp is a separate partition", severity="medium",
       mitre=["T1059.004", "T1548.001"], mitre_names=["Unix Shell", "Setuid and Setgid"])
def mnt_01(host: Host):
    info = mount_opts(host, "/tmp")
    if info and info["target"] == "/tmp":
        return Pass(f"/tmp смонтирован с {info['source']} ({info['fstype']})")
    return Fail("/tmp не является отдельной точкой монтирования", "Вынесите /tmp на отдельный раздел или tmpfs.")


@check(id="MNT-02", title="На /tmp задан nodev", category="mounts", cis="1.1.2.1.2",
       cis_title="Ensure nodev option set on /tmp partition", severity="medium",
       mitre=["T1200"], mitre_names=["Hardware Additions"])
def mnt_02(host: Host):
    return _opts_check(host, "/tmp", "nodev", "1.1.2.1.2")


@check(id="MNT-03", title="На /tmp задан nosuid", category="mounts", cis="1.1.2.1.3",
       cis_title="Ensure nosuid option set on /tmp partition", severity="medium",
       mitre=["T1548.001"], mitre_names=["Setuid and Setgid"])
def mnt_03(host: Host):
    return _opts_check(host, "/tmp", "nosuid", "1.1.2.1.3")


@check(id="MNT-04", title="На /tmp задан noexec", category="mounts", cis="1.1.2.1.4",
       cis_title="Ensure noexec option set on /tmp partition", severity="medium",
       mitre=["T1059.004", "T1574"], mitre_names=["Unix Shell", "Hijack Execution Flow"])
def mnt_04(host: Host):
    return _opts_check(host, "/tmp", "noexec", "1.1.2.1.4")


@check(id="MNT-05", title="/dev/shm на отдельном разделе", category="mounts", cis="1.1.2.2.1",
       cis_title="Ensure /dev/shm is a separate partition", severity="medium",
       mitre=["T1059.004", "T1548.001"], mitre_names=["Unix Shell", "Setuid and Setgid"])
def mnt_05(host: Host):
    info = mount_opts(host, "/dev/shm")
    if info:
        return Pass(f"/dev/shm смонтирован с {info['source']} ({info['fstype']})")
    return Fail("/dev/shm не смонтирован отдельно", "Смонтируйте tmpfs на /dev/shm с nodev,nosuid,noexec.")


@check(id="MNT-06", title="На /dev/shm задан nodev", category="mounts", cis="1.1.2.2.2",
       cis_title="Ensure nodev option set on /dev/shm partition", severity="medium",
       mitre=["T1200"], mitre_names=["Hardware Additions"])
def mnt_06(host: Host):
    return _opts_check(host, "/dev/shm", "nodev", "1.1.2.2.2")


@check(id="MNT-07", title="На /dev/shm задан nosuid", category="mounts", cis="1.1.2.2.3",
       cis_title="Ensure nosuid option set on /dev/shm partition", severity="medium",
       mitre=["T1548.001"], mitre_names=["Setuid and Setgid"])
def mnt_07(host: Host):
    return _opts_check(host, "/dev/shm", "nosuid", "1.1.2.2.3")


@check(id="MNT-08", title="На /dev/shm задан noexec", category="mounts", cis="1.1.2.2.4",
       cis_title="Ensure noexec option set on /dev/shm partition", severity="medium",
       mitre=["T1059.004"], mitre_names=["Unix Shell"])
def mnt_08(host: Host):
    return _opts_check(host, "/dev/shm", "noexec", "1.1.2.2.4")
