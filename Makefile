PYTHON ?= python3
DEMO_PYTHON = .venv/bin/python

.PHONY: demo
demo: .venv/.demo-installed
	@$(DEMO_PYTHON) poc/scripts/demo.py

$(DEMO_PYTHON):
	@$(PYTHON) -m venv .venv

.venv/.demo-installed: $(DEMO_PYTHON) poc/pyproject.toml
	@$(DEMO_PYTHON) -m pip install --quiet -e ./poc
	@touch $@
