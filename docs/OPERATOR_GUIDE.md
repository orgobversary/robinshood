# Robinshood operator guide

This guide explains how Robinshood chooses work, records evidence, and protects
operator intent. The command line is authoritative; use `robinshood --help` and
subcommand help for the exact current options.

## Operating model

Robinshood does not decide what to investigate. The operator supplies a target
and either selects one module or requests a sweep. Target shape determines the
input type (`domain`, `ip`, `email`, `username`, `url`, `phone`, `package`,
`crossref` or `owned`). Package, Crossref and owned-service runs require
explicit module selection and are excluded from sweeps.

Each module declares:

- the input type it accepts;
- the finding types it can produce;
- whether it may contact the target directly;
- required environment variables or local binaries;
- the external source it uses.

Finding types form a static pivot graph. A module that produces `ip`, for
example, can lead to modules that consume `ip`. Suggestions are descriptive;
Robinshood never follows them automatically.

## Typed module options

Inspect a module before changing its defaults:

```bash
robinshood options dns_doh
robinshood run dns_doh example.com --option record_types=A,MX
```

Options are declared by the module as booleans, bounded integers, strings, or
fixed choices. The CLI validates them before any case directory or network
client is created. Effective defaults and overrides are stored in
`evidence.jsonl`. Robinshood does not forward unvalidated raw command-line flags.

Sweep overrides use `MODULE.NAME=VALUE` so one module cannot accidentally receive
another module's controls:

```bash
robinshood sweep example.com --option wayback_cdx.limit=200
```

### DNS-over-HTTPS

`dns_doh` queries a public DNS-over-HTTPS resolver and can select record types.
Findings use the type of each answer. For example, an A query can record a
CNAME target as a `domain` finding and an A record as an `ip` finding.
The source URL identifies the original query. The stored raw answer includes
the record owner, numeric type, TTL, and original data when supplied, subject
to normal evidence redaction.

Findings follow the requested query order, with each response sorted by owner,
record code, record data, and TTL. Repeated observations are retained. A single
quoted TXT segment without escapes is unquoted for display. Escaped or
multi-segment TXT answers retain their presentation. Unknown record types are
omitted when supported answers are present. An unsupported-only or malformed
answer section fails the run.

### Direct DNS and AXFR

`dig_dns` invokes the local BIND `dig` binary for direct server queries:

```bash
robinshood run dig_dns example.com \
  --option record_type=AXFR \
  --option server=ns1.example.com \
  --yes
```

The direct module is always classified active. AXFR asks the selected server for
zone data and must only be used with explicit authorization. AXFR uses TCP
automatically. Other record types may explicitly use `transport=tcp`,
`transport=tls`, or `transport=https`. Robinshood disables personal `.digrc`
defaults for this wrapper so the recorded option set maps to a predictable
invocation.

### Public PyPI metadata

Run `robinshood options software_pypi` to inspect the installed module without
contacting PyPI. It lists the boolean `include_files` control, off by default.
An unknown module indicates that the installed version lacks this adapter.

For a manual lookup, set `PROJECT` and `VERSION` to an authorized public
project and its exact release spelling. This command sends the chosen
identifier to PyPI, subject to the shared retry and cache rules. It prints
a JSON summary and appends evidence to the configured case root.

```bash
robinshood run software_pypi "pkg:pypi/${PROJECT:?}@${VERSION:?}" \
  --option include_files=true --json
```

Omit `@VERSION` for the release identified by the project response. The input
is a limited Package URL form. Names are 1–128 ASCII letters, digits, dots,
underscores or hyphens with alphanumeric ends. Names are lowercased and runs
of separators become a single hyphen for the request. Versions are 1–64 ASCII
characters beginning with a digit and ending with a letter or digit. Interior
letters, digits, dots, underscores, hyphens, `!` and `+` are allowed. Use the
literal prefix `pkg:pypi/`. Qualifiers, subpaths and percent escapes are
unsupported. Bare names retain their existing interpretation.

- `package_release` records a normalized release identifier. Its case payload
  includes the returned name and version, distribution and project-link counts,
  sorted unique declared dependency names and selected short license and
  Python requirement fields. Dependency names include optional declarations.
  No markers are evaluated and no dependencies are resolved or queried.
- `include_files=true` adds `package_distribution` findings sorted by filename
  and retained metadata. The case records the parent release, reported SHA-256
  and byte size, plus the UTC upload time and yanked flag when provided.
  Duplicate observations remain visible. No artifact is retrieved or verified.
- HTTP 404 is an empty success. A valid release with no files still produces
  a release finding. A rate limit after retries, a redirect, a mismatched
  release, invalid metadata or a response outside the supported limits fails
  the run with exit code `1`. Invalid input or controls return `2` before
  client setup. No partial findings are returned on failure.

The module requests uncompressed JSON and accepts up to 2 MiB, 512 file
entries and 1,024 declared requirements. For large project responses, supply
an exact version. The module sets a 15-second HTTP read timeout. A separate
30-second body budget is checked as chunks arrive. A pending read can still
last until its own timeout. The [offline lab](../labs/intelligence/README.md#construct-a-json-body-from-package-metadata)
uses a synthetic fixture without making requests.

### Wayback capture metadata

`robinshood options wayback_cdx` lists the row limit and collapse controls
offline. An unknown module indicates an incompatible installation.

`wayback_cdx` requests up to 50 records for the supplied domain by default.
The provider collapses by digest unless you select a different `collapse`
value. Use `none` to request repeated observations. The maximum is 10,000
rows and 8 MiB. The module sorts returned rows by capture time, URL, recorded
HTTP status, MIME type and digest. A dash or missing digest cannot establish
content equality. Digests are provider claims. No archived file is fetched.

`wayback_available` checks a single public URL of up to 4,096 characters
and accepts at most 64 KiB. Keep credentials and private query strings out
of inputs. Both modules use HTTPS without redirects, keep `archived_url`
findings and add `raw.captured_at` for complete timestamps. A year-only
closest observation retains its original precision. A valid empty reply
returns no findings. A malformed row, off-host original, excess data or
provider failure fails the run without partial findings. An eligible cache
entry can contain the complete upstream response.

### Crossref research and publishing records

`robinshood options crossref_metadata` shows the installed adapter and its
input forms offline. It has no adjustable provider options. An unknown module
means the installed version lacks this integration.

For a manual lookup, set `PUBLIC_ID` to one authorized public identifier.
The following command requests a single record through the configured client
and appends a case receipt. The JSON summary gives the normalized identifier
and source URL. Selected metadata lives in the finding's `raw` object.

```bash
robinshood run crossref_metadata "${PUBLIC_ID:?}" --json
```

- `doi:10.NNNN/SUFFIX` accepts a 4–9 digit registrant and one 1–180 character
  ASCII suffix starting with a letter or digit. Subsequent characters may
  also include `.`, `_`, `+` and `-`. The lookup uses lowercase. A publication
  keeps the work type and, when available, the first title, publisher and
  issue date with year, month or day precision.
- `crossref:member/ID` accepts 1–10 decimal digits without leading zeros.
  A publishing organization keeps its primary name and optional DOI count.

The adapter never follows links or loads a member's works. HTTP 404 is an
empty success. Rate limits after shared retries, redirects, mismatched
identities, malformed data or replies over 2 MiB produce a failure receipt
and exit `1`. Unsupported identifiers return `2` before HTTP setup. An
optional cache can retain the full reply.

### Owned HTTPS service

`robinshood options owned_service` lists the two endpoint choices offline.
An unknown module means the installed version lacks this adapter. For a
manual check, first set `ROBINSHOOD_OWNED_DOMAIN` to one exact host you
control. Use lowercase ASCII labels and a letter-only final label of at
least two letters. Wildcards, addresses, paths, ports and lists are invalid.
The value is public configuration and appears as the case target.

```bash
robinshood run owned_service "owned:${ROBINSHOOD_OWNED_DOMAIN:?}" --json
```

The CLI asks for active approval. Missing configuration, a different host
or refusal stops the run before HTTP setup (exit 2). `--yes` confirms the
active action and still requires the configured host. The TUI uses the same
checks. The module never joins a sweep.

An approved run sends HTTPS HEAD to `/` on port 443. Set
`--option endpoint=security_txt` to check only `/.well-known/security.txt`
instead. There is no redirect, body read, GET fallback or local cache replay.
The shared client uses a five-second connect timeout, a fixed ten-second
read/write budget and the usual transient retries. The JSON summary and
case findings include the status and available peer certificate expiry.
Case details include HSTS header presence and the start of the peer validity
interval. Missing transport metadata sets `tls_dates_available` to false.
The receipt's `duration_ms` includes retries and processing time.

A policy-path 404 is a recorded status observation. Other non-2xx responses,
TLS verification failures and malformed validity dates fail the run (exit 1).
Each attempted connection through the HTTP transport has a contact record.
Status alone cannot establish policy content or effectiveness. The tool
makes no claims about future availability.

## Local document inspection

Run this example from the repository root. It reads the tracked README as
a sample, prints a JSON summary and appends a local receipt and finding to
the `document-demo` case. A failed read or malformed recognized header
returns `1` with a failure receipt. Use a private case root for real files.

```bash
robinshood inspect-document README.md --case document-demo --json
```

Supply one authorized regular file up to 16 MiB via its physical path.
Symlinks in any path component and special files are rejected. Use an exact
case slug. Invalid slugs or an input inside or aliasing the case output return
`2`. No networking, proxy, Tor, cache or external utility is involved.

- The target is `sha256:` plus the digest, or `document:unreadable` when the
  bytes were unavailable. The finding records byte length and format hints.
- Text means UTF-8 without NUL bytes. Lines count LF separators and a final
  unterminated line. Empty and binary files have separate classifications.
- PDF indicators report the header version and end marker. Neither establishes
  document validity. The command does not parse pages, scripts or embedded data.
- ZIP inspection limits index reads to 1 MiB and accepts at most 1,024 entries.
  Counts and declared sizes come from the central directory. Office indicators
  identify a single recognized package family and the presence of property or
  VBA parts. Members are never opened. No publication date or author is inferred.

## Passive and active work

Most modules query third-party datasets. A module with `passive=False` may send
traffic to the target and requires explicit confirmation. A sweep presents one
confirmation for the active modules in its batch. Non-interactive use must pass
`--yes`; otherwise Robinshood refuses instead of hanging or assuming consent.

Treat "passive" as a description of network behavior, not legal authorization or
guaranteed invisibility. Third-party services still receive the query, source IP,
and user agent.

## Runs, sweeps, and failures

```bash
robinshood run dns_doh example.com
robinshood sweep example.com
```

A run records both success and failure. An empty result means the source returned
no matching data; an exception or unusable response becomes a failed evidence
record. Those states are intentionally different.

For `dns_doh`, the resolver's DNS status is checked even when HTTP succeeds.
A complete NXDOMAIN response or a NOERROR response with no answers contributes
no findings for that record type. SERVFAIL, other DNS error statuses, and
unusable responses such as a truncated reply fail the run. A DNS status error
records the numeric status and requested record type in the evidence.

For `github_user_lookup`, the module queries the supplied login once, subject to
shared retries. HTTP 404 is a successful empty result. HTTP 429 and HTTP 403
with an explicit rate-limit signal are recorded as rate-limit failures. Other
HTTP errors, redirects and unusable profile data fail the run. A usable result
includes the exact profile URL and the public account type reported by GitHub.
`User` and `Organization` identify the known account types. A missing type is
`Unknown`, and an unfamiliar type is retained as a provider label.

A sweep runs compatible modules concurrently. Unavailable modules are skipped by
default so missing binaries or keys do not bury real observations in predictable
failures. Use `--include-unavailable` when the failure record itself is useful.

Completion messages can arrive in any order, but persistence happens in sorted
module-name order. This is what makes repeated exports reproducible.

## Case evidence

Robinshood appends JSON Lines records rather than maintaining an opaque database.
The files can be inspected with any text editor or tools such as `jq`.

- `evidence.jsonl` records module, target, options, duration, status, errors, and cache use.
- `findings.jsonl` records normalized values, confidence, module, and source.
- `contacts.jsonl` records outbound HTTP requests and wrapped command executions.
- `labels.jsonl` records operator-supplied labels.

Use `--case` to group multiple targets under an engagement name. Use
`--cases-dir` or `ROBINSHOOD_CASES_DIR` to keep real case data outside the source
checkout.

## Caching

Caching is opt-in:

```bash
robinshood --cache-ttl 3600 run crtsh_subdomains example.com
```

Cache candidates are successful GET responses without credential indicators or
cache-restricting headers. Credentialed modules and modules consuming phone
numbers, email addresses, or usernames bypass the cache, as do proxied runs. Evidence records the
number and age of cached responses. `--no-cache` forces a live request without deleting cache data.
Do not describe a cached observation as current.

## Proxy and Tor behavior

Each module execution uses a configured HTTPX client, and CLI wrappers receive proxy
environment variables through one command boundary. Modules do not implement
their own proxy behavior.

```bash
robinshood --proxy socks5h://127.0.0.1:9050 whoami
```

Run `whoami` before trusting a route. A proxy can change apparent network origin;
it does not grant authorization, guarantee anonymity, or ensure that every
third-party binary implements proxy variables correctly.

Requested rotation requires a SOCKS proxy endpoint and an accepted Tor control
request. External binary wrappers are blocked under that requirement. A sweep
sends one control request before starting its workers.

## Markdown export

Preview before writing:

```bash
robinshood export --all --vault /path/to/vault --dry-run
```

The exporter groups findings by type and limits inlined values per type. Set
`--limit 0` to inline all findings, but large cases can produce unwieldy files.
Generated notes carry a marker; Robinshood will not overwrite an unrelated file
unless the operator explicitly supplies `--force`.

Analyst notes live in a companion file and are not overwritten by regeneration:

```bash
robinshood note example.com --title "review" --body "Verify ownership."
```

## Optional TUI

Install the `tui` extra and launch it explicitly:

```bash
python -m pip install "robinshood[tui]"
robinshood tui
```

The TUI provides target entry, compatible-module filtering, optional Tor
rotation, single-module execution, sweep (`F3`), result rows, and pivot hints.
Export, note, label, configuration, and diagnostics remain CLI workflows so the
interactive screen stays focused.

## Extending Robinshood

Module discovery is automatic. A module exposes one `MODULE` specification and
one `run(target, ctx)` function under `src/robinshood/modules/<category>/`.

Declare supported controls with `ModuleOption` entries on `ModuleSpec.options`
and read them through `ctx.option`. Translate each value into a fixed API
parameter or argv element; never provide a raw-flags escape hatch.

Use `ctx.http` for APIs and `ctx.exec` for local programs. Never construct an
independent network client or invoke `subprocess` directly inside a module. The
shared boundaries provide test replacement, proxying, retry, caching, egress
logging, timeouts, and consistent error handling.

For a CLI wrapper:

- pass arguments as a list and never use `shell=True`;
- reject empty or flag-shaped targets with `safe_target`;
- declare the required binary;
- use a temporary working directory if the tool creates files;
- assign `Unverified` confidence when the upstream tool has known false positives.

For an HTTP module:

- declare environment key names and read them from `ctx.env`;
- let operational exceptions reach the shared runner;
- return an empty list for a valid no-result response;
- reuse existing finding type names so pivots remain connected.

Every new behavior needs offline tests. Run the full suite and verify module
discovery before handoff:

```bash
.venv/bin/pytest -q
.venv/bin/robinshood list
```

## Verify a case without recovery

Run `robinshood verify-case example-com` using the exact case directory slug.
Use the global `--cases-dir` option if the case is stored outside the configured root.

The verifier reports malformed JSONL by filename and one-based line number,
duplicate evidence run IDs, findings or contacts without matching evidence, and
mismatches between recorded and observed finding counts. Legacy rows with
neither a schema version nor a run ID are reported separately and skipped during
correlation. A schema-1.0 row without a valid run ID is an issue.

For [schema 1.0 receipts](EVIDENCE_SCHEMA.md), the verifier also reports missing
writer fields, invalid UTC timestamps or durations, and contradictions between
status, error and cache fields. Unknown extra fields are allowed. A previously
accepted incomplete receipt can now produce exit code `1`. Preserve the original
and review the reported lines before relying on the case.

The verifier uses a read-only shared lock when the case already has a lock file.
A pending recovery journal or retention marker is reported and the scan stops
before inspecting potentially incomplete rows. Verification leaves both markers
and case records intact. The exit status is `0` when no issues are found,
`1` for integrity issues or pending operations, and `2` if the case cannot be opened.

## Offline case analytics

Install the [analytics extra](../INSTALL.md#optional-case-analytics).
Use an existing case slug under a trusted local `CASE_ROOT`. Choose an
existing private `REPORT_DIR` outside the case root and version control.

```bash
robinshood --cases-dir "${CASE_ROOT:?}" analyze-case demo --json \
  --parquet "${REPORT_DIR:?}/observations.parquet"
```

The command checks `demo`, prints a deterministic SQL profile and writes
one new private Parquet file. Omit `--parquet` to print only the profile.
Run counts distinguish positive, empty, failed and unknown outcomes. Cache
hits are a separate count of affected runs. Groups show observations and
distinct non-null values by module and type. The profile reports missing
values, observation times, source hosts and unlinked legacy findings.

The [snapshot limits](EVIDENCE_SCHEMA.md#offline-snapshots) apply. No
provider request, recovery or user SQL is executed. Exit 2 indicates missing
dependencies, an invalid or busy case, a refused destination or an analysis
error. Check the slug, run `verify-case` and choose an unused file name.
Keep the export private. Delete it separately when no longer required.

## Historical run comparison

Use the `run_id` fields of two successful `evidence.jsonl` receipts in
`demo`. Set `CASE_ROOT`, `BEFORE` and `AFTER` locally. The core CLI reads
the verified case offline and prints JSON. It creates no files and loads
no provider or database.

```bash
robinshood --cases-dir "${CASE_ROOT:?}" compare-runs demo \
  "${BEFORE:?}" "${AFTER:?}" --json
```

Use `--after-case later` if the second run is in another case under the same
root. The two filesets are read separately. Both runs must have distinct
UUIDs, schema 1.0 receipts and matching module, target, source and options.
Place the earlier finish time first. Same-second runs use the supplied order.
Two successful local document inspections can compare different digests.
Only the stored digests and metadata are read. An invalid selection, failed
run or unverifiable snapshot exits 2 without a difference report.

The result counts added, removed, changed and unchanged groups. A removal
means the later successful result lacks that observation. A cache replay,
a limited upstream response or two records from the same provider cannot
establish a live change or independent corroboration. Check each side's
finish time, cache flag and maximum replay age. The report includes the
elapsed seconds and one-based evidence and finding line numbers.
`--limit` accepts 1–1000 changed groups (default 100). Counts, including
digest conflicts, cover the full comparison. `omitted` reports the number of
hidden changed groups. See [comparison rules](EVIDENCE_SCHEMA.md#comparison-rules).

## Standalone case reports

Set `CASE_ROOT` to a trusted case root containing the existing synthetic
case `demo`. Set `REPORT_DIR` to a private, existing directory outside that
root. Each command reads one [verified snapshot](EVIDENCE_SCHEMA.md#offline-snapshots)
offline using the core install. Use one output option per invocation.

```bash
robinshood --cases-dir "${CASE_ROOT:?}" report-case demo --markdown "${REPORT_DIR:?}/demo.md"
robinshood --cases-dir "${CASE_ROOT:?}" report-case demo --graphml "${REPORT_DIR:?}/demo.graphml"
```

The first writes a summary and tables with receipt and finding references.
The second writes a directed graph of the same recorded links. Use an offline
GraphML viewer with remote content disabled. An unlinked historical finding
has a case edge only. Matching values never create extra edges. Both commands
print counts on success and leave the case unchanged. An empty case has
zero runs and findings and a single case node.

Choose a new path with the indicated suffix and no symlink components.
The file is private (mode `0600`) and limited to 64 MiB. A failed check,
inaccessible input, invalid destination or size overflow exits with `2`
without publishing a partial report. There is no overwrite flag. Choose
another filename to retain earlier reports. Use [Markdown export](#markdown-export)
for managed Obsidian notes instead.

## Evidence recovery and retention

Evidence schema 1.0 includes the package version, run ID, source, and status.
Finding and contact rows carry the same run ID. A case access recovers partial
appends by rolling back to the offsets in its pending journal. If recovery
reports invalid offsets or journal data, preserve a full copy of the case
directory before attempting manual repair.

Use `robinshood prune-cases --days 30` to list eligible records and add
`--apply` to remove them. See [Privacy](PRIVACY.md) for the storage boundaries.

## Offline demonstration

Run `robinshood --version`, `robinshood list`, and
`robinshood options dns_doh` to show the installed version, registry, and
typed options. Use `pytest -q tests/test_sweep.py tests/test_case.py` to
demonstrate execution and evidence with fixtures in a development checkout.
