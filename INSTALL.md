# Installing Robinshood

Robinshood supports Python 3.10 and newer. Use a virtual environment so the
project does not alter the host Python installation.

## Core CLI

```bash
git clone https://github.com/orgobversary/robinshood.git
cd robinshood
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/robinshood list
```

The last command lists discovered modules from the checkout. Resolve any
pip errors before running it. The core includes HTTP and SOCKS
proxy support and the offline `inspect-document`, `verify-case`, `compare-runs`
and `report-case` commands. The TUI, DuckDB and third-party OSINT binaries
are separate. Development builds may share a version string with a previous
release. See [distribution verification](docs/SCM_GOVERNANCE.md#distribution-verification).

## Optional terminal interface

```bash
.venv/bin/python -m pip install -e ".[tui]"
.venv/bin/robinshood tui
```

Without the extra, `robinshood tui` exits with an installation hint.

## Optional case analytics

From the checkout, install the analytics extra in the same virtual
environment to enable [offline case profiles](docs/OPERATOR_GUIDE.md#offline-case-analytics).

```bash
.venv/bin/python -m pip install --only-binary duckdb -e ".[analytics]"
.venv/bin/robinshood analyze-case --help
```

The first command requires a compatible native DuckDB wheel. If none is
available, pip stops without building DuckDB. The second prints the case
and export arguments offline. Running analysis without the extra exits
with an installation hint. No separate database server is required.

## Development setup

From the checkout, install the uv version recorded in `.uv-version` (0.11.33).
On Linux, download and run the versioned standalone installer as your user:

```bash
installer=$(mktemp)
uv_version=$(cat .uv-version)
curl -fsSLo "$installer" "https://astral.sh/uv/$uv_version/install.sh" && sh "$installer"
```

Follow the installer's PATH instructions and check that `uv --version` reports
0.11.33. See the [uv installation guide](https://docs.astral.sh/uv/getting-started/installation/)
for other platforms. From the project root:

```bash
uv sync --locked --extra tui --extra analytics
uv pip check
uv run --locked --no-sync pytest -q --cov=robinshood
uv run --locked --no-sync robinshood list
```

uv manages the project environment in `.venv`. To keep an existing pip
environment, set `UV_PROJECT_ENVIRONMENT=.venv-uv` before syncing and use
`uv pip check --python .venv-uv/bin/python` to inspect that environment.
The `.python-version` file selects Python 3.12 for development. The package
supports Python 3.10 and newer, and CI tests 3.10 through 3.14.

The default `dev` group installs all engineering tools, including Textual for
offline TUI tests. Use `uv sync --locked --no-default-groups` for core only
or add `--extra tui` for the terminal interface and `--extra analytics` for
DuckDB. Use the same group and extra
flags with `uv run` to retain the selected environment. The public pip
`.[dev]` extra continues to install its historical test dependencies. See
[Contributing](CONTRIBUTING.md) for lock updates and source archive checks.

## Optional local tools

Eight modules wrap local programs: `dig`, `sherlock`, `maigret`, `subfinder`,
`amass`, `gau`, ProjectDiscovery `httpx`, and `photon`. Install only the tools
needed for your authorized workflow. The helper manages the seven user-local
tools; install BIND `dig` through the package manager inside your development
container or VM (`bind-utils` on Fedora-family systems, `dnsutils` on Debian-family
systems).

```bash
./scripts/install-cli-tools.sh             # all supported tools
./scripts/install-cli-tools.sh subfinder   # one tool
command -v dig sherlock maigret subfinder amass gau httpx photon
```

The installer targets the user environment, not system directories. Review the
script before running it. Missing tools remain visible in `robinshood list` and
are skipped by a normal sweep.

## Optional API keys

```bash
export HIBP_API_KEY="..."
export NUMLOOKUP_API_KEY="..."
```

Keys are read from the process environment. Do not add them to repository files,
shell history, case data, or bug reports.

## Runtime data

Cases default to `./cases`. Keep real investigation data outside the checkout:

```bash
export ROBINSHOOD_CASES_DIR="/path/to/authorized-cases"
robinshood run dns_doh example.com
```

For Markdown export, name an explicit destination:

```bash
export ROBINSHOOD_VAULT_DIR="/path/to/vault/Recon"
robinshood export --all --dry-run
robinshood export --all
```

Use a path visible from the environment where Robinshood runs. In a container,
that may differ from the path used by a host application.

## Proxy and Tor

Any HTTP, HTTPS, or SOCKS5 proxy accepted by HTTPX can be supplied with
`--proxy` or `ROBINSHOOD_PROXY`:

```bash
export ROBINSHOOD_PROXY="socks5h://127.0.0.1:9050"
robinshood whoami
```

Confirm `whoami` before relying on the route. CLI-wrapper tools receive standard
proxy environment variables, but support varies by upstream tool.

Tor identity rotation additionally requires a reachable control port:

```bash
robinshood \
  --proxy socks5h://127.0.0.1:9050 \
  --tor-rotate \
  run dns_doh example.com
```

The default control address is `127.0.0.1:9051`. Override it with
`--tor-control` and, when configured, `--tor-control-password`. Rotation failure
blocks the run.

## Troubleshooting

```bash
.venv/bin/python --version
.venv/bin/python -m pip show robinshood httpx
.venv/bin/robinshood --help
.venv/bin/robinshood list
```

If a moved or copied virtual environment reports a bad interpreter, delete that
generated `.venv` directory and recreate it in the current checkout. Virtual
environments are not portable project artifacts.

## Optional tool versions and licenses

The installer pins these upstream versions. Existing commands on `PATH` are
reported and reused. Check the installed version separately when verifying a
specific wrapper.

| Tool | Default pin | Upstream license |
| --- | --- | --- |
| Sherlock | 0.16.2 | [MIT](https://github.com/sherlock-project/sherlock/blob/v0.16.2/LICENSE) |
| Maigret | 0.6.7 | [MIT](https://github.com/soxoj/maigret/blob/v0.6.7/LICENSE) |
| Subfinder | 2.15.0 | [MIT](https://github.com/projectdiscovery/subfinder/blob/v2.15.0/LICENSE.md) |
| Amass | 4.2.0 | [Apache-2.0](https://github.com/owasp-amass/amass/blob/v4.2.0/LICENSE) |
| gau | 2.2.4 | [MIT](https://github.com/lc/gau/blob/v2.2.4/LICENSE) |
| ProjectDiscovery httpx | 1.6.10 | [MIT](https://github.com/projectdiscovery/httpx/blob/v1.6.10/LICENSE.md) |
| Photon | `c8d2566841d69a268b244609921143d84b72b0c6` | [GPL-3.0](https://github.com/s0md3v/Photon/blob/c8d2566841d69a268b244609921143d84b72b0c6/LICENSE.md) |

The Python tools use pipx or an isolated venv. The Go installs use the toolchain
required by the pinned upstream release. The Subfinder release-binary fallback
supports Linux x86-64 and ARM64 and verifies the archive against upstream
checksums. The offline suite checks wrapper argument and output contracts with
fixtures. Python transitive dependencies can vary across installations.
