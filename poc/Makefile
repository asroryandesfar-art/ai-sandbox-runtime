PYTHON ?= python3
PIP_INSTALL = $(PYTHON) -m pip install --quiet

.PHONY: install test unit demo clean

install:
	$(PIP_INSTALL) -e .

test:
	$(PYTHON) -m pytest

unit:
	$(PYTHON) -m pytest -m "not integration"

integration:
	$(PYTHON) -m pytest -m "integration" -v

demo:
	@$(PYTHON) scripts/demo.py

render:
	@for s in clean suspicious compromised; do \
		dot -Tsvg reports/demo/$$s/provenance.dot -o reports/demo/$$s/provenance.svg 2>/dev/null \
		&& echo "wrote reports/demo/$$s/provenance.svg" \
		|| echo "skipped $$s (install graphviz to render)"; \
	done

clean:
	rm -rf reports/*.json reports/*.dot reports/*.jsonl
