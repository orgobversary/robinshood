# Contributing

Use a project-local environment and keep generated evidence, credentials, and
machine paths out of diffs. Read [AGENTS.md](AGENTS.md) for module conventions.

## Development environment

Follow the [uv installation instructions](INSTALL.md#development-setup).
Use the exact release in `.uv-version` for development and lock updates.
0.11.33 is in the v0.11 series listed in
[GitHub’s Dependabot support table](https://docs.github.com/en/code-security/dependabot/ecosystems-supported-by-dependabot/supported-ecosystems-and-repositories).
The project declares a uv minimum so compatible updater executables can
read the project. The weekly pip and Actions updaters remain enabled.
CI uses locked uv groups. The clean wheel smoke also exercises public pip
installation independently of those groups.

```bash
uv lock --check
uv sync --locked --extra tui --extra analytics
uv pip check
uv run --locked --no-sync ruff check .
uv run --locked --no-sync ruff format --check .
uv run --locked --no-sync mypy src/robinshood scripts/verify_distributions.py
uv run --locked --no-sync pytest -q --cov=robinshood --cov-report=term-missing
uv run --locked --no-sync bandit -c pyproject.toml -r src/robinshood scripts/verify_distributions.py
uv run --locked --no-sync robinshood --help
uv run --locked --no-sync robinshood list
git diff --check
```

The `test` group supplies pytest, asyncio, coverage and Textual. The
`quality` group supplies Ruff and mypy, `security` supplies Bandit and
pip-audit, and `release` supplies build and Twine. The default `dev` group
includes all four. Select a subset with, for example,
`uv sync --locked --no-default-groups --group quality`. The public `tui`
extra controls what wheel consumers install. The legacy public `dev` extra
remains available for pip consumers and is included in the advisory scan.
Review any removal separately and give callers notice.

The matrix requires the `analytics` extra for real SQL and Parquet tests.
Without DuckDB, local pytest runs skip those integration cases. For a local
advisory scan, export the same third-party application, analytics and legacy
development dependencies as CI.

```bash
audit_input=$(mktemp)
uv export --locked --no-default-groups --extra dev --extra analytics --no-emit-project --output-file "$audit_input" >/dev/null
uv run --locked --no-sync pip-audit --strict --require-hashes -r "$audit_input"
```

## Offline experiments

Use the [intelligence lab](labs/intelligence/README.md) for short experiments
with synthetic data. Run `uv run --locked --offline --no-sync pytest -q
tests/test_intelligence_lab.py` after changing a block. This runs the required
examples with disposable inputs, exercises invalid fixtures and checks Bash
syntax for the optional Graphviz and temporary uv examples. Verify those two
separately with the prerequisites documented in the guide.

## Maintaining the lock

Use `uv lock` after an intentional manifest edit. Use `uv lock --check` and
`uv sync --locked` for verification. Commit the manifest and generated
`uv.lock` together. The lock includes platform and interpreter markers.
Keep the public package requirements flexible and compare engineering pins
with [constraints/ci.txt](constraints/ci.txt) for existing pip consumers.

Use `uv add --group quality PACKAGE` or `uv remove --group quality PACKAGE`
to change tooling membership. Use `uv add --optional tui PACKAGE` only for
a dependency that TUI consumers need. For an approved version change, update
the relevant exact pin or constraint and run `uv lock --upgrade-package PACKAGE`.
Inspect the lock diff for transitive changes and test affected Python versions.

## Building distributions

`uv sync` builds the editable project in isolation. `uv build` builds the
sdist and then its wheel. Both use the root project's
`tool.uv.build-constraint-dependencies` to select setuptools 84.2.1. The
published PEP 517 requirement remains `setuptools>=77.0.3`. From a trusted
clean checkout with the development environment above, use a fresh
directory. The following Bash commands stop at the first failure. The
build and isolated pip installs may require access to package indexes.
The SBOM export, distribution checks and behavioral tests work offline
with the locked environment available.

```bash
set -euo pipefail
test -z "$(git status --porcelain)"
work=$(mktemp -d)
mkdir "$work/evidence"
uv lock --check
uv build --python 3.12 --no-create-gitignore --out-dir "$work/dist"
uv run --locked --no-sync python -m twine check --strict "$work"/dist/*
uv export --locked --offline --no-default-groups --extra tui --extra analytics \
  --format cyclonedx1.5 > "$work/evidence/dependencies.cdx.json"
uv run --locked --no-sync python -I scripts/verify_distributions.py \
  "$work/dist" "$work/evidence" --commit "$(git rev-parse HEAD)"
(cd "$work/dist" && sha256sum --check --strict "$work/evidence/SHA256SUMS")
uv run --locked --no-sync bash scripts/check-wheel.sh "$work"/dist/*.whl
```

Inspect `$work/evidence` for the [build record](docs/SCM_GOVERNANCE.md#distribution-verification),
checksums and dependency inventory. The verifier reads only local files.
Use new output directories on each attempt. The wheel smoke runs from a
disposable directory and fails on missing CLI behavior or extra leakage.

To replay the suite from the source archive, continue in the same shell
after the checks above. Use only the trusted package just built. This
creates a separate test environment with its own fixture and installer
tests. A cold cache needs package index access during synchronization.

```bash
(
  mkdir "$work/replay"
  tar -xzf "$work"/dist/*.tar.gz --strip-components=1 -C "$work/replay"
  cd "$work/replay"
  export UV_PROJECT_ENVIRONMENT="$work/replay-env"
  uv sync --locked --python 3.12 --no-default-groups --group test --extra analytics --no-build-package duckdb
  uv run --locked --offline --no-sync pytest -q --cov=robinshood --cov-report=term-missing
)
```

The tests must pass without missing fixtures or checkout imports. Review
failures before using any artifacts. Retain the records needed for review
and remove the temporary directory when finished.

## Review and release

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
