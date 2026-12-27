from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from demo.build_fixtures import build_common
from linux_audit.engine import run_scan
from linux_audit.host import Host


@pytest.fixture(scope="session")
def fixture_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    # Git не сохраняет все биты прав доступа, которые проверяет аудит.
    root = tmp_path_factory.mktemp("hosts")
    for name, hardened in (("hardened", True), ("vulnerable", False)):
        base = root / name
        base.mkdir()
        build_common(base, hardened=hardened)
    return root


@pytest.fixture(scope="session")
def hardened_host(fixture_root: Path) -> Host:
    return Host(root=str(fixture_root / "hardened"))


@pytest.fixture(scope="session")
def vulnerable_host(fixture_root: Path) -> Host:
    return Host(root=str(fixture_root / "vulnerable"))


@pytest.fixture(scope="session")
def hardened_report(hardened_host):
    return run_scan(hardened_host)


@pytest.fixture(scope="session")
def vulnerable_report(vulnerable_host):
    return run_scan(vulnerable_host)


@pytest.fixture(scope="session")
def all_ids(hardened_report):
    return [r.id for r in hardened_report.results]
