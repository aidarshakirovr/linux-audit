# linux-audit: проверки, демо-отчёты, сравнение оценок.
SHELL := /bin/bash
PYTHON ?= python3
export PYTHONPATH := $(CURDIR)

.PHONY: help venv test scan demo reports diff clean

help:
	@echo "make test      - pytest (создаст .venv при необходимости)"
	@echo "make scan      - аудит текущей системы (без root часть проверок будет SKIP)"
	@echo "make demo      - прогон по фикстурам hardened и vulnerable, отчёты в docs/proof"
	@echo "make reports   - то же, что demo"
	@echo "make list      - каталог проверок"

venv:
	$(PYTHON) -m venv .venv
	.venv/bin/pip install -q pytest .

test:
	@if [ ! -x .venv/bin/pytest ]; then $(MAKE) venv; fi
	.venv/bin/pytest -q

list:
	$(PYTHON) -m linux_audit list

scan:
	$(PYTHON) -m linux_audit scan --json docs/proof/local.json --html docs/proof/local.html --fail-on never

demo reports:
	@mkdir -p docs/proof
	$(PYTHON) demo/build_fixtures.py
	$(PYTHON) -m linux_audit scan --root tests/fixtures/hardened --json docs/proof/hardened.json --html docs/proof/hardened.html --fix-script docs/proof/hardened-fix.sh --fail-on never
	$(PYTHON) -m linux_audit scan --root tests/fixtures/vulnerable --json docs/proof/vulnerable.json --html docs/proof/vulnerable.html --fix-script docs/proof/vulnerable-fix.sh --fail-on never
	$(PYTHON) -m linux_audit diff docs/proof/vulnerable.json docs/proof/hardened.json --html docs/proof/diff.html

clean:
	rm -rf .pytest_cache __pycache__ linux_audit/__pycache__ linux_audit/checks/__pycache__ linux_audit/reports/__pycache__
