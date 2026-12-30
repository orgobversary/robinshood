# Linux amd64 manifests, verified against the upstream registries.
FROM ghcr.io/astral-sh/uv:0.11.33@sha256:8876e42c633ff18826b6bc2c1ebe8b4b0c4e056a2cab6e6a48e736ccc0bcad64 AS uv
FROM docker.io/library/python:3.12.16-slim@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217

COPY --from=uv /uv /usr/local/bin/uv
RUN useradd --create-home --uid 10001 validator && mkdir -p /work /opt/validation && chown -R validator:validator /work /opt/validation
ENV UV_PYTHON_DOWNLOADS=never UV_CACHE_DIR=/opt/validation/cache UV_LINK_MODE=copy
WORKDIR /work
COPY --chown=validator:validator pyproject.toml uv.lock .python-version .uv-version README.md LICENSE ./
COPY --chown=validator:validator src/ src/
COPY --chown=validator:validator tests/ tests/
COPY --chown=validator:validator MANIFEST.in ./
COPY --chown=validator:validator labs/intelligence/README.md labs/intelligence/
COPY --chown=validator:validator scripts/install-cli-tools.sh scripts/install-cli-tools.sh
COPY --chown=validator:validator scripts/check-wheel.sh scripts/verify_distributions.py scripts/
COPY --chown=validator:validator scripts/container-wheel-smoke.sh scripts/container-wheel-smoke.sh
USER 10001:10001
RUN test "$(uv --version | cut -d ' ' -f 2)" = "$(cat .uv-version)" \
    && uv lock --check \
    && uv sync --locked --no-default-groups --group test --extra analytics --no-build-package duckdb \
    && UV_PROJECT_ENVIRONMENT=/opt/validation/core uv sync --locked --no-default-groups --no-install-project \
    && UV_PROJECT_ENVIRONMENT=/opt/validation/tui uv sync --locked --no-default-groups --no-install-project --extra tui \
    && UV_PROJECT_ENVIRONMENT=/opt/validation/analytics uv sync --locked --no-default-groups --no-install-project --extra analytics --no-build-package duckdb \
    && uv build --no-create-gitignore --out-dir /opt/validation/dist \
    && uv pip install --python /opt/validation/core/bin/python --no-deps /opt/validation/dist/*.whl \
    && uv pip install --python /opt/validation/tui/bin/python --no-deps /opt/validation/dist/*.whl \
    && uv pip install --python /opt/validation/analytics/bin/python --no-deps /opt/validation/dist/*.whl
CMD ["uv", "run", "--locked", "--no-sync", "pytest", "-q", "--cov=robinshood", "--cov-report=term-missing"]
