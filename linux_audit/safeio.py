"""Запись отчётов с ограниченными правами."""

from __future__ import annotations

import os


def write_private(path: str, text: str, mode: int = 0o600) -> None:
    """Создаёт или перезаписывает файл с режимом 0600 (не зависит от umask)."""
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fd = -1  # closed by fdopen
    finally:
        if fd >= 0:
            os.close(fd)
    os.chmod(path, mode)
