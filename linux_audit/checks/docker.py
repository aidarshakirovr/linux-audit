from linux_audit.checks.helpers import mode_not_wider
from linux_audit.checks.registry import Fail, Pass, Skip, Warn, check
from linux_audit.host import Host, resolve_owner
from linux_audit.parsers import collect_listeners


@check(id="DOCK-01", title="Права на сокет Docker", category="docker", cis="CIS Docker 3.14 / 3.15",
       cis_title="Ensure docker.sock is not world-accessible", severity="high",
       mitre=["T1609", "T1610", "T1611"],
       mitre_names=["Container Administration Command", "Deploy Container", "Escape to Host"])
def dock_01(host: Host):
    path = "/var/run/docker.sock"
    if not host.exists(path):
        alt = "/run/docker.sock"
        path = alt if host.exists(alt) else path
    if not host.exists(path):
        return Skip("Docker-сокет не найден (Docker, скорее всего, не установлен)")
    st = host.stat(path)
    owner, group = st.owner, st.group
    if owner.isdigit():
        owner, group = resolve_owner(host, st)
    found = f"{path} {st.mode_oct()} {owner}:{group}"
    if st.world_writable or not mode_not_wider(st.mode, 0o660):
        return Fail(found, "chmod 0660 /var/run/docker.sock && chown root:docker /var/run/docker.sock")
    if owner != "root" or group not in {"docker", "root"}:
        return Fail(found, "Владелец сокета должен быть root, группа docker или root.")
    return Pass(found)


@check(id="DOCK-02", title="Демон Docker не слушает на 2375/tcp", category="docker", cis="CIS Docker 2.6",
       cis_title="Ensure the Docker daemon is not listening on an unencrypted TCP socket", severity="critical",
       mitre=["T1609", "T1046"], mitre_names=["Container Administration Command", "Network Service Discovery"])
def dock_02(host: Host):
    # skip if docker not present at all
    sock = host.exists("/var/run/docker.sock") or host.exists("/run/docker.sock")
    inst = host.package_installed("docker-ce", "docker.io", "docker-engine")[0]
    listeners = collect_listeners(host)
    hits = [i for i in listeners if int(i.get("port") or 0) in {2375, 2376} and i.get("proto", "tcp").startswith("tcp")]
    open2375 = [i for i in hits if int(i["port"]) == 2375]
    if open2375:
        desc = ", ".join(f"{i.get('ip')}:{i.get('port')}" for i in open2375)
        return Fail(f"открыт незашифрованный Docker API: {desc}", "Уберите -H tcp://0.0.0.0:2375. Если нужен удалённый API, используйте TLS на 2376 и ограничьте доступ.")
    if not sock and not inst and not hits:
        return Skip("Docker не установлен")
    if any(int(i["port"]) == 2376 for i in hits):
        return Warn("Docker API слушает 2376/tcp", "Убедитесь, что включён TLS и доступ ограничен.")
    return Pass("незашифрованный Docker API на 2375 не слушает")


@check(id="DOCK-03", title="Состав группы docker", category="docker", cis="CIS Docker 1.2.1",
       cis_title="Ensure only trusted users are in the docker group", severity="high",
       mitre=["T1548", "T1611"], mitre_names=["Abuse Elevation Control Mechanism", "Escape to Host"])
def dock_03(host: Host):
    text = host.read_text("/etc/group")
    if text is None:
        return Skip("/etc/group недоступен")
    members = None
    for line in text.splitlines():
        parts = line.split(":")
        if parts and parts[0] == "docker" and len(parts) >= 4:
            members = [x for x in parts[3].split(",") if x]
            break
    if members is None:
        if host.package_installed("docker-ce", "docker.io", "docker-engine")[0] or host.exists("/var/run/docker.sock"):
            return Warn("группа docker не найдена, но Docker, похоже, установлен", "Проверьте установку и членство в группе.")
        return Skip("группа docker отсутствует, Docker не обнаружен")
    if not members:
        return Pass("группа docker пуста (кроме системных процессов)")
    # любой пользователь в docker фактически root
    return Warn(
        "члены группы docker (фактически root): " + ", ".join(members),
        "Оставьте в группе docker только доверенных администраторов.",
    )
