"""Запись и чтение файлов без следования по симлинкам, с режимом 0600."""

from __future__ import annotations

import os
import stat


def write_private(path: str, text: str, mode: int = 0o600) -> None:
    """Создаёт или перезаписывает файл с режимом 0600 до записи. Симлинки отклоняются."""
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    fd = os.open(path, flags, mode)
    try:
        os.fchmod(fd, mode)
        data = text.encode("utf-8")
        written = 0
        while written < len(data):
            written += os.write(fd, data[written:])
    finally:
        os.close(fd)


def read_nofollow(path: str, max_bytes: int = 1_000_000) -> bytes:
    """Читает обычный файл, не следуя по симлинку (O_NOFOLLOW)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise IsADirectoryError(path)
        return os.read(fd, max_bytes)
    finally:
        os.close(fd)
