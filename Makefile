# make is not always available on Windows; README.md lists the equivalent
# commands. On Windows the recipes run under cmd.exe, hence the backslashes.
ifeq ($(OS),Windows_NT)
PYTHON ?= py -3
PY := .venv\Scripts\python.exe
RM_CACHES := for /d /r . %%d in (__pycache__ .pytest_cache) do @if exist "%%d" rd /s /q "%%d"
else
PYTHON ?= python3
PY := .venv/bin/python
RM_CACHES := find . -type d \( -name __pycache__ -o -name .pytest_cache \) -prune -exec rm -rf {} +
endif

.PHONY: install test experiments challenge platform report clean

install:
	$(PYTHON) -m venv .venv
	$(PY) -m pip install -r requirements.txt

test:
	$(PY) -m pytest

experiments:
	$(PY) -m experiments.exp_trial_vs_size
	$(PY) -m experiments.exp_fermat_vs_gap
	$(PY) -m experiments.exp_gcd_scaling
	$(PY) -m experiments.exp_scenario_matrix
	$(PY) -m experiments.exp_shor
	$(PY) -m experiments.exp_shor_qiskit

# Interactive platform, opens in the browser (demo/plateforme.py).
platform:
	$(PY) -m streamlit run demo/plateforme.py --server.address localhost --browser.gatherUsageStats false

# Usage: make challenge DATA=data/sample_challenge.json
challenge:
	$(PY) -m rsalab.cli challenge --data "$(DATA)"

report:
	cd report && latexmk -pdf -interaction=nonstopmode main.tex

# Removes caches and LaTeX build files; keeps the measurements and figures.
clean:
	$(RM_CACHES)
	cd report && latexmk -C main.tex
