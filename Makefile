PYTHON ?= python3
DEMO_PYTHON = .venv/bin/python

.PHONY: demo demo-isolated
demo: .venv/.demo-installed
	@$(DEMO_PYTHON) poc/scripts/demo.py

demo-isolated:
	@$(PYTHON) poc/scripts/demo_isolated.py

$(DEMO_PYTHON):
	@$(PYTHON) -m venv .venv

.venv/.demo-installed: $(DEMO_PYTHON) poc/pyproject.toml
	@$(DEMO_PYTHON) -m pip install --quiet -e ./poc
	@touch $@
