"""Реестр проверок. Импорт модулей регистрирует их."""

from linux_audit.checks.registry import all_checks, get_check, load_checks, CheckSpec

# side-effect imports
from linux_audit.checks import (  # noqa: F401
    ssh,
    sudo,
    users,
    pam,
    files,
    mounts,
    modules,
    sysctl,
    firewall,
    updates,
    packages,
    ports,
    logging,
    auditd,
    cron,
    banners,
    mac,
    core,
    ntp,
    docker,
)

__all__ = ["all_checks", "get_check", "load_checks", "CheckSpec"]
