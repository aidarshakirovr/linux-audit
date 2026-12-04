from linux_audit.checks.registry import load_checks
from linux_audit.models import SEVERITY_ORDER


def test_unique_ids_and_required_fields():
    specs = load_checks()
    assert len(specs) >= 50
    ids = [s.id for s in specs]
    assert len(ids) == len(set(ids))
    for spec in specs:
        assert spec.title
        assert spec.category
        assert spec.cis
        assert spec.cis_title
        assert spec.severity in SEVERITY_ORDER
        assert spec.mitre, spec.id
        assert all(t.startswith("T") or t.startswith("CIS") or t.startswith("M") for t in spec.mitre), spec
        assert spec.func is not None


def test_cis_ids_look_like_benchmark_numbers():
    specs = load_checks()
    # большинство ссылается на официальные пункты вида 5.1.20
    official = [s for s in specs if s.cis[0].isdigit()]
    assert len(official) >= 50
