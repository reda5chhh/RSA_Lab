# rsa-lab

Pedagogical RSA cryptanalysis lab for a university course: factorisation and
weak key generation. Everything runs on **self-generated keys with controlled
parameters** (plus the key handed out by the teacher for the final challenge).
It never targets real systems.

## Structure

- `rsalab/core.py`: arithmetic, primality, key generation (healthy and weakened), textbook RSA
- `rsalab/recover.py`: n, e, p -> full private key, verified
- `rsalab/attacks/`: one module per attack; `__init__.py` holds the shared `AttackResult` and `Budget`
- `rsalab/triage.py`, `rsalab/cli.py`: try every attack on an unknown key
- `experiments/`: one script per figure; CSV to `data/results/`, PNG to `report/figures/`
- `notebooks/`, `tests/`, `data/`, `report/` (LaTeX, French), `slides/`, `demo/`

## Rules

- Python 3.11+, type hints everywhere.
- Docstrings explain the math (why it works, when it fails, complexity).
- pytest tests for every module; `pytest` must pass before each commit.
- Fixed random seeds: every key and figure is reproducible (timings vary by machine).
- Core algorithms are written by hand. Big-integer primitives of the standard
  library (`pow`, `math.gcd`, `math.isqrt`) are fine. gmpy2 is allowed only for
  speed and for cross-checking in tests.
- No unexplained magic numbers: name the constant and say where it comes from.
- Minimal code, no extra features.

## Commands

`make install | test | experiments | challenge DATA=path | report | clean`.
Without make (Windows), see the equivalent commands in README.md.
