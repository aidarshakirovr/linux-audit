from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from linux_audit.engine import run_scan
from linux_audit.host import Host

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture(scope="session")
def hardened_host() -> Host:
    return Host(root=str(FIXTURES / "hardened"))


@pytest.fixture(scope="session")
def vulnerable_host() -> Host:
    return Host(root=str(FIXTURES / "vulnerable"))


@pytest.fixture(scope="session")
def hardened_report(hardened_host):
    return run_scan(hardened_host)


@pytest.fixture(scope="session")
def vulnerable_report(vulnerable_host):
    return run_scan(vulnerable_host)


@pytest.fixture(scope="session")
def all_ids(hardened_report):
    return [r.id for r in hardened_report.results]
