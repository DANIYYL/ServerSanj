PYTHON ?= python3

.PHONY: pyz
pyz:
	$(PYTHON) scripts/build_pyz.py
