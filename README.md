<div align="center">
  <img src="docs/assets/robinshood-banner.svg" alt="Robinshood — evidence first · operator controlled" width="900">
</div>

<p align="center">
  <a href="pyproject.toml"><img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white"></a>
  <a href="#start-here"><img alt="CLI first" src="https://img.shields.io/badge/interface-CLI--first-0B6B53?style=flat-square"></a>
  <a href="#evidence-layout"><img alt="JSONL evidence" src="https://img.shields.io/badge/evidence-JSONL-D9902F?style=flat-square"></a>
  <a href="#why-this-version-is-leaner"><img alt="No LLM at runtime" src="https://img.shields.io/badge/runtime-no%20LLM-6F42C1?style=flat-square"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-2EA44F?style=flat-square"></a>
</p>

<p align="center">
  <code>target → typed module → normalized findings → append-only evidence</code>
</p>

# Robinshood

Robinshood is a deterministic, evidence-first OSINT toolkit for explicit,
operator-supplied targets. Each module performs one understandable lookup and
returns structured findings. There is no LLM at runtime, and suggested pivots
come from static type matching rather than autonomous decisions.

Use Robinshood only on targets you own or are authorized to investigate. Some
modules contact third-party sources; modules marked active may contact the target
itself and always require explicit confirmation.

## Why this version is leaner

- The command line is the primary interface and the default install is small.
- The optional TUI focuses on choosing modules, running them, and reviewing results.
- Export and note workflows live in the CLI instead of a second GUI wizard.
- Runtime data, generated metadata, and virtual environments stay outside Git.
- Plain Markdown documentation replaces the old themed HTML manual.

## Install

Robinshood requires Python 3.10 or newer.

```bash
git clone https://github.com/orgobversary/robinshood.git
cd robinshood
python3 -m venv .venv

# Core CLI
.venv/bin/python -m pip install -e .

# Optional terminal interface
.venv/bin/python -m pip install -e ".[tui]"

# Optional offline SQL profiles and Parquet output
.venv/bin/python -m pip install --only-binary duckdb -e ".[analytics]"
```

For development, use the pinned uv toolchain and the checked-in lockfile.
See the [development setup](INSTALL.md#development-setup) to install uv.
For an optional isolated Linux check, see the [rootless Podman validation runbook](docs/PODMAN_VALIDATION.md).

```bash
uv sync --locked --extra tui --extra analytics
uv run --locked --no-sync pytest -q
```

See [INSTALL.md](INSTALL.md) for optional local tools, API keys, and proxy/Tor
setup.

## Start here

```bash
robinshood                              # interactive banner + help
robinshood --help
robinshood list
robinshood run dns_doh example.com
robinshood run rdap_ip 8.8.8.8 --json
robinshood sweep example.com
robinshood options dns_doh              # inspect typed module controls
robinshood tui                       # requires the `tui` extra
```

The interactive welcome uses the `nomadbsd.txt` artwork from the Obversary
Studios logo library with a Robinshood text wordmark and green gradient.
Truecolor terminals receive RGB color; 256-color terminals receive a fallback
palette. Other terminals and `NO_COLOR=1` receive plain text. It appears only
when the CLI is opened without a command in a terminal, so redirected output
and JSON remain clean. Set `ROBINSHOOD_NO_BANNER=1` to suppress it.

The CLI returns `0` on success, `1` when a lookup ran but failed, and `2` for a
usage or safety precondition error. JSON output is suitable for scripts.

## Module options

Modules expose a small, typed set of upstream controls. Robinshood validates
these values and records the effective options with the run evidence; arbitrary
raw flags are deliberately not accepted.

```bash
robinshood options dns_doh
robinshood run dns_doh example.com --option record_types=A,MX,CAA

robinshood options gau
robinshood run gau example.com \
  --option include_subdomains=true \
  --option providers=wayback,otx \
  --option threads=4
```

For a sweep, scope each override to its module:

```bash
robinshood sweep example.com \
  --option dns_doh.record_types=A,AAAA,MX \
  --option wayback_cdx.limit=200
```

Direct DNS interrogation uses the optional `dig_dns` module. It is marked active
because it contacts a selected DNS server and can request a zone transfer:

```bash
robinshood options dig_dns
robinshood run dig_dns example.com \
  --option record_type=AXFR \
  --option server=ns1.example.com \
  --yes
```

Only request AXFR for a zone you own or are explicitly authorized to test. BIND
`dig` automatically uses TCP for AXFR. Other queries may select
`transport=tcp`, `transport=tls`, or `transport=https`.

## Common workflows

Run one module and optionally file the evidence under a named case:

```bash
robinshood run crtsh_subdomains example.com
robinshood run rdap_ip 8.8.8.8 --case client-acme --json
```

For a local file, [inspect-document](docs/OPERATOR_GUIDE.md#local-document-inspection)
records a SHA-256 fingerprint, byte count and format indicators in a named
case without opening a network client or extracting archive members.

For public PyPI metadata, inspect `robinshood options software_pypi` offline.
Select a project with `pkg:pypi/NAME` or a release with `pkg:pypi/NAME@VERSION`.
The [operator guide](docs/OPERATOR_GUIDE.md#public-pypi-metadata) describes
the explicit lookup, optional distribution metadata and error handling.

The [Crossref adapter](docs/OPERATOR_GUIDE.md#crossref-research-and-publishing-records)
reads one publication or publishing organization by identifier.
Sweeps run available modules for supported target types. Package, Crossref
and [owned HTTPS](docs/OPERATOR_GUIDE.md#owned-https-service) checks require
explicit selection. The active service check also requires an exact host
configured in `ROBINSHOOD_OWNED_DOMAIN`.

```bash
robinshood sweep example.com
robinshood sweep example.com --max-workers 4
robinshood sweep example.com --yes                 # approve active modules
robinshood sweep example.com --include-unavailable # record missing tools/keys
```

Sweep workers run concurrently, but Robinshood records results in module-name
order. That keeps evidence and exports deterministic even when network completion
order changes.

Inspect and export recorded cases:

```bash
robinshood export example.com --vault ~/vault/Recon --dry-run
robinshood export example.com --vault ~/vault/Recon
robinshood export --all --vault ~/vault/Recon --limit 50
robinshood note example.com --title "next steps" --vault ~/vault/Recon
robinshood label example.com authorized-scope
```

Robinshood refuses to overwrite a non-generated note unless `--force` is supplied.
Personal analysis goes into a companion `<case>-notes.md` file so regenerated
evidence does not erase it.

Cache slow or rate-limited HTTP sources explicitly:

```bash
robinshood --cache-ttl 3600 run crtsh_subdomains example.com
robinshood --cache-ttl 3600 --no-cache run crtsh_subdomains example.com
```

Caching is off by default. Evidence marks cached responses so a replay is never
presented as a fresh observation.

## Proxy and Tor

Both HTTP modules and wrapped command-line tools receive proxy settings through
shared execution boundaries:

```bash
robinshood --proxy socks5h://127.0.0.1:9050 whoami
robinshood --proxy socks5h://127.0.0.1:9050 run subfinder example.com
robinshood --proxy socks5h://127.0.0.1:9050 --tor-rotate run dns_doh example.com
```

`whoami` reports the apparent egress of its own HTTP request. Wrapper binaries
receive best-effort proxy environment settings. Requested rotation requires a
SOCKS proxy and successful Tor control request. Robinshood blocks external
binary wrappers under that requirement. A sweep sends one control request
before its workers start.

## Evidence layout

By default, cases are written beneath `./cases/<slug>/`:

```text
cases/<slug>/
├── evidence.jsonl   # one receipt per attempted module run
├── findings.jsonl   # normalized findings
├── contacts.jsonl   # outbound request/command receipts
└── labels.jsonl     # operator-added labels
```

Set `ROBINSHOOD_CASES_DIR` or use `--cases-dir` to keep investigation data in a
separate location. Case contents are ignored by Git.
Use `robinshood verify-case example-com` to inspect an existing case without
recovery. See [the evidence contract](docs/EVIDENCE_SCHEMA.md) for receipt
fields, compatibility and exit codes.

Use [`compare-runs`](docs/OPERATOR_GUIDE.md#historical-run-comparison)
to compare two explicitly selected successful runs without re-running a
module. It reports repeated observations, selected metadata changes and
references to the original records.

Use [`report-case`](docs/OPERATOR_GUIDE.md#standalone-case-reports) for a
standalone Markdown summary or a directed GraphML file. Both show existing
case records, preserve repeated findings and work offline in the core install.

The [optional analytics command](docs/OPERATOR_GUIDE.md#offline-case-analytics)
profiles one verified case offline. It can write a private Parquet file of
selected findings outside case storage. The core installation and TUI work
without DuckDB.

## Modules

HTTP modules use Robinshood's shared client. CLI wrappers require the named local
binary. Keyed modules read credentials from the environment and never write them
to case files.

| Module | Input | Output | Requirement |
|---|---|---|---|
| `gau` | domain | archived URL | `gau` binary |
| `wayback_available` | URL | archived URL and capture metadata | none |
| `wayback_cdx` | domain | archived URLs, capture times and provider digests | none |
| `hibp_breach_check` | email | breach status | `HIBP_API_KEY` |
| `crtsh_subdomains` | domain | domain | none |
| `photon` | domain | email, URL | `photon` binary |
| `dns_doh` | domain | IP (A/AAAA), CNAME target, CAA, MX, NS, SOA, SRV, TXT | none |
| `dig_dns` | domain | DNS records and zone data | `dig` binary; active confirmation |
| `ipinfo_geo` | IP | geography, ASN | none |
| `hackertarget_hostsearch` | IP | domain | none |
| `httpx_probe` | domain | URL | `httpx` binary |
| `owned_service` | owned | HTTPS status and available TLS validity dates | `ROBINSHOOD_OWNED_DOMAIN` and active confirmation |
| `shodan_internetdb` | IP | port, CPE, vulnerability | none |
| `numlookup_phone` | phone | carrier, line type, geography | `NUMLOOKUP_API_KEY` |
| `ripestat_abuse` | IP | abuse contact | none |
| `crossref_metadata` | crossref | publication or publishing organization | none |
| `ripestat_routing` | IP | ASN, prefix | none |
| `software_pypi` | package | release and optional distribution metadata | none |
| `amass` | domain | domain | `amass` binary |
| `subfinder` | domain | domain | `subfinder` binary |
| `alienvault_otx` | domain | threat pulse | none |
| `github_user_lookup` | username | exact GitHub profile and public account type | none |
| `maigret` | username | profile | `maigret` binary |
| `sherlock` | username | profile | `sherlock` binary |
| `rdap_domain` | domain | registrar, nameserver | none |
| `rdap_ip` | IP | ASN, network name | none |

The live source of truth is always:

```bash
robinshood list
```

## Project structure

```text
src/robinshood/core/      shared execution and evidence logic
src/robinshood/modules/   auto-discovered lookup modules
src/robinshood/tui/       optional Textual interface
tests/                    offline test suite
labs/intelligence/        fixture-only heredoc experiments
docs/OPERATOR_GUIDE.md    behavior, safety, and extension guide
```

Read [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md) for operational details and
[AGENTS.md](AGENTS.md) for development invariants and the module contract.
The [offline laboratory](labs/intelligence/README.md) walks through case
verification, local metadata and reporting with synthetic data.

## License

Robinshood is released under the [MIT License](LICENSE).

## Hardening and release workflow

See [Architecture](docs/ARCHITECTURE.md), [Threat model](docs/THREAT_MODEL.md),
[Privacy](docs/PRIVACY.md), and [Contributing](CONTRIBUTING.md) for execution
boundaries, evidence handling, and package checks.

The [implementation ledger](docs/INTELLIGENCE_EXPANSION.md) tracks changes
on `main`. Use the Git commit to identify a development build. A matching
package version alone cannot identify the code in a published release.
See [distribution verification](docs/SCM_GOVERNANCE.md#distribution-verification)
for build records, checksums and draft review.
