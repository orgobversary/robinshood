# Contributing

Use a project-local environment and keep generated evidence, credentials, and
machine paths out of diffs. Read [AGENTS.md](AGENTS.md) for module conventions.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -c constraints/ci.txt -e '.[dev]' ruff mypy pytest-cov bandit pip-audit build twine
ruff check .
ruff format --check .
mypy src/robinshood
pytest -q --cov=robinshood --cov-report=term-missing
bandit -c pyproject.toml -r src/robinshood
pip-audit --strict
python -m build
python -m twine check --strict dist/*
bash scripts/check-wheel.sh dist/*.whl
git diff --check
```

Mock HTTP and optional binaries in tests. Use descriptive Conventional Commit
subjects, such as `fix(cache): bypass credentialed requests`. Open a pull request
with the behavior change, relevant offline test results, and any compatibility
impact. Follow the [SCM governance guide](docs/SCM_GOVERNANCE.md) for branch
synchronization, required checks, squash merges, release tags and rollbacks.
The initial branch-enabled coverage run reported 72%
combined coverage. CI uses a 70% minimum while interface-level coverage grows.

To prepare a release, review the changelog, confirm the package version, and
verify the approved commit on main. An authorized maintainer pushes the matching
version tag to trigger the draft-release workflow. Review the generated notes
and attached wheel and sdist before publishing the draft.
