# Contributing

## Setup

```bash
git clone https://github.com/reversinglabs-ats/rl-pdf.git
cd rl-pdf
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Running checks

```bash
ruff check .              # lint
ruff format --check .     # format check
mypy src                  # type check
pytest                    # tests
```

To auto-fix lint and formatting issues:

```bash
ruff check . --fix
ruff format .
```

## Pre-commit hooks

Install pre-commit hooks to run checks automatically on each commit:

```bash
pip install pre-commit
pre-commit install
```

## Submitting changes

1. Fork the repository and create a branch from `main`.
2. Make your changes. Add tests if applicable.
3. Run the full check suite (`ruff check`, `ruff format --check`, `mypy src`, `pytest`).
4. Open a pull request against `main`.

All pull requests must pass CI (lint, type check, tests, security scans) before merging.
