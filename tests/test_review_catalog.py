import re
from pathlib import Path

from linux_audit.checks.registry import load_checks
from linux_audit.cli import main


def test_catalog_prints_one_cis_prefix(capsys):
    assert main(["list", "--category", "docker"]) == 0
    text = capsys.readouterr().out
    assert "DOCK-01" in text and "CIS Docker" in text
    assert "CIS CIS" not in text


def test_readme_catalog_matches_registry():
    text = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    rows = {}
    sections = 0
    for part in text.split("\n### ")[1:]:
        items = re.findall(r"^\| ([A-Z0-9]+-\d+) \| ([^|]+) \| [^|]+ \| ([^|]+) \|", part, re.M)
        if not items:
            continue
        sections += 1
        assert part.splitlines()[0].endswith(f"({len(items)})")
        for code, cis, title in items:
            assert code not in rows
            rows[code] = (cis, title)
    specs = load_checks()
    assert rows == {spec.id: (spec.cis, spec.title) for spec in specs}
    assert f"**{len(specs)} проверок** в {sections} категориях" in text


def test_ftp_and_tftp_count_separately():
    class Inventory:
        def __init__(self, package):
            self.package = package

        def package_installed(self, *names):
            return self.package in names, self.package

    specs = {s.id: s for s in load_checks()}
    for package, ftp, tftp in [("tftpd-hpa", "PASS", "FAIL"), ("vsftpd", "FAIL", "PASS")]:
        host = Inventory(package)
        assert specs["PKG-06"].func(host).status == ftp
        assert specs["PKG-08"].func(host).status == tftp
