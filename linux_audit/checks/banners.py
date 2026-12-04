import re

from linux_audit.checks.helpers import file_perm_result
from linux_audit.checks.registry import Fail, Pass, Skip, check
from linux_audit.host import Host

# CIS: banners must not leak OS info via \m \r \s \v or actual names sometimes
_LEAK = re.compile(r"(\\m|\\r|\\s|\\v)|Ubuntu|Debian|Kernel|SUSE|Red Hat|CentOS|AlmaLinux|Rocky", re.I)


def _banner_ok(path: str, text: str) -> tuple[bool, str]:
    if not text or not text.strip() or text.strip() in {"\\n", ""}:
        return False, "пустой баннер"
    if _LEAK.search(text):
        return False, "баннер раскрывает ОС или содержит escape-коды \\m/\\r/\\s/\\v"
    return True, text.strip().splitlines()[0][:80]


@check(id="BAN-01", title="MOTD не раскрывает версию ОС", category="banners", cis="1.6.1",
       cis_title="Ensure message of the day is configured properly", severity="low",
       mitre=["T1592"], mitre_names=["Gather Victim Host Information"])
def ban_01(host: Host):
    # /etc/motd may be missing — that's OK if no leak. CIS wants a proper legal banner.
    text = host.read_text("/etc/motd")
    if text is None:
        return Fail("/etc/motd отсутствует", "Создайте /etc/motd с юридическим предупреждением без версии ОС.")
    ok, detail = _banner_ok("/etc/motd", text)
    if ok:
        return Pass(f"/etc/motd: {detail}")
    return Fail(f"/etc/motd: {detail}", "Уберите данные об ОС и коды \\m \\r \\s \\v, оставьте предупреждение о доступе.")


@check(id="BAN-02", title="Локальный баннер /etc/issue настроен", category="banners", cis="1.6.2",
       cis_title="Ensure local login warning banner is configured properly", severity="low",
       mitre=["T1592"], mitre_names=["Gather Victim Host Information"])
def ban_02(host: Host):
    text = host.read_text("/etc/issue")
    if text is None:
        return Fail("/etc/issue отсутствует", "Создайте /etc/issue с предупреждением без версии ОС.")
    ok, detail = _banner_ok("/etc/issue", text)
    if ok:
        return Pass(f"/etc/issue: {detail}")
    return Fail(f"/etc/issue: {detail}", "Очистите /etc/issue от данных об ОС, задайте текст предупреждения.")


@check(id="BAN-03", title="Удалённый баннер /etc/issue.net настроен", category="banners", cis="1.6.3",
       cis_title="Ensure remote login warning banner is configured properly", severity="low",
       mitre=["T1592"], mitre_names=["Gather Victim Host Information"])
def ban_03(host: Host):
    text = host.read_text("/etc/issue.net")
    if text is None:
        return Fail("/etc/issue.net отсутствует", "Создайте /etc/issue.net с предупреждением без версии ОС.")
    ok, detail = _banner_ok("/etc/issue.net", text)
    if ok:
        return Pass(f"/etc/issue.net: {detail}")
    return Fail(f"/etc/issue.net: {detail}", "Очистите /etc/issue.net от данных об ОС.")


@check(id="BAN-04", title="Права на /etc/issue", category="banners", cis="1.6.5",
       cis_title="Ensure access to /etc/issue is configured", severity="low",
       mitre=["T1222.002"], mitre_names=["Linux and Mac File Permissions"])
def ban_04(host: Host):
    if not host.exists("/etc/issue"):
        return Skip("/etc/issue не найден")
    return file_perm_result(host, "/etc/issue", 0o644, ("root",), ("root",))
