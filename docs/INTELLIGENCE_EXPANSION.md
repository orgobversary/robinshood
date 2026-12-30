# Intelligence expansion

The original December 28 expansion plan places DNS correctness before provider
error classification, the heredoc laboratory, evidence validation, and software
package metadata. The DNS work is split into two independently reviewable
changes. Repository history and verification evidence establish milestone status.

## Roadmap and implementation ledger

| ID | Scope | Dependency | Status and evidence |
| --- | --- | --- | --- |
| IE-01a | Distinguish DNS resolver failure from an empty answer | — | MERGED in [#18](https://github.com/orgobversary/robinshood/pull/18) at `d9e55b0878b59e2fc4e55021b2a5a703d32b3b02`. The five-version matrix passed before merge. |
| IE-01b | Interpret DoH answers by record type and preserve observations | IE-01a | MERGED in [#19](https://github.com/orgobversary/robinshood/pull/19) at `5dd26804e9ea05d1a89c1c3b079ab94a0f358000`. The baseline passed 334 tests. Twenty-two cases reproduced the answer defects before the fix. The final patch passed 357 tests per interpreter at 80.33% combined coverage with all 40 DoH branches covered. All 16 hosted check runs passed. |
| IE-02 | Classify provider errors and review the evidence emitted by the GitHub profile adapter | IE-01b | MERGED in [#20](https://github.com/orgobversary/robinshood/pull/20) at `91b7b79fbf72c1220e04e60203219bd955e4af17`. The baseline passed 357 tests at 80.33%. The initial provider fixtures produced 18 expected failures and three passes before the fix. The final patch passed 384 tests per interpreter at 80.93% combined coverage with all 26 adapter branches covered. All 16 hosted check runs passed. |
| IE-03 | Document reproducible, fixture-only heredoc experiments | IE-02 | MERGED in [#21](https://github.com/orgobversary/robinshood/pull/21) at `6f853b85ceab40147be584aa67f2cce2b8ab63d9`. The baseline passed 384 tests. Nine initial cases failed without the guide. The final patch passed 395 tests per interpreter at 80.93% combined coverage. Both optional examples, rootless Podman, the installed-wheel smoke and all 16 hosted runs passed. |
| IE-04 | Validate evidence schema and preserve historical compatibility | IE-03 | MERGED in [#22](https://github.com/orgobversary/robinshood/pull/22) at `c835df845ca60518c148bfa2627d92c52c8d0c4a`. The baseline passed 395 tests. The initial fixtures reproduced 41 failures. The final patch passed 441 tests per interpreter at 81.76% combined coverage with all 86 verifier branches covered. All 16 hosted runs passed. |
| IE-05 | Collect metadata for an explicitly selected public software package | IE-04 | MERGED in [#23](https://github.com/orgobversary/robinshood/pull/23) at `e9ba80c0b2008a83cfb7f280d866747976185423`. The baseline passed 441 tests at 81.76%. The initial 54 cases failed before the module existed. The candidate passed 519 tests per interpreter at 83.28% combined coverage, including all 52 adapter and 16 bounded-reader branches. The standard gates, rootless Podman suite and installed-wheel smoke passed. All 16 pre-merge checks passed. |
| IE-06 | Validate and preserve Wayback capture metadata | IE-05 | MERGED in [#24](https://github.com/orgobversary/robinshood/pull/24) at `356d42c98290eeea5560c404bd5002ede2e0b3f9`. The baseline passed 519 tests. The first archive fixtures exposed 34 failures. All 50 branches in the changed archive code ran. The candidate passed 577 tests per interpreter at 84.21% combined coverage. All 16 pre-merge checks passed. |
| IE-07 | Fingerprint one explicitly supplied local document offline | IE-06 | MERGED in [#25](https://github.com/orgobversary/robinshood/pull/25) at `e3b8d537f66c5f435bdbb848a8465ef97fb8dfe4`. The baseline passed 577 tests. All 21 initial cases failed without the command. The rootless offline suite and installed-wheel smoke passed. The candidate passed 602 tests per interpreter at 85.56–85.61% combined coverage. All 16 pre-merge checks passed. |
| IE-08 | Read one public Crossref work or member record | IE-07 | MERGED in [#26](https://github.com/orgobversary/robinshood/pull/26) at `2e2e3473479c64fae394f61e5b3e6039870a09e5`. The baseline passed 602 tests. The first 54 cases failed without the adapter. All 32 adapter branches ran. The isolated core wheel passed 177 tests on Python 3.10 with HTTPX 0.27.0. The candidate passed 659 tests per interpreter at 85.98–86.03% combined coverage. All 16 pre-merge checks passed. |
| IE-09 | Observe HTTPS status and peer certificate dates for one configured owned service | IE-08 | MERGED in [#27](https://github.com/orgobversary/robinshood/pull/27) at `9a4c2c4f4dd3fd2ec636f7d7bef333752ddc25c1`. The baseline passed 659 tests. The initial 50 cases failed without the monitor. Review added coverage for invalid dates and protocol error privacy. All 12 monitor branches ran. A Python 3.10 wheel with HTTPX 0.27.0 passed 93 tests. The candidate passed 716 tests per interpreter at 87.03–87.08% combined coverage. All 16 pre-merge checks passed. |
| IE-10 | Profile a verified case with optional DuckDB and export findings to Parquet | IE-09 | MERGED in [#28](https://github.com/orgobversary/robinshood/pull/28) at `a369bfa2ab5681b6b998d64f632a8a47d90f678b`. The baseline passed 716 tests. All 37 initial cases failed without the command. Review added legacy race, file identity and symlink checks. All 44 branches in analytics and snapshot code ran. Rootless Podman passed the offline suite and three isolated wheel checks. The candidate passed 770 tests per interpreter at 87.75–87.80% combined coverage. All 16 pre-merge checks passed. |
| IE-11 | Compare two explicitly selected historical runs offline | IE-10 | MERGED in [#29](https://github.com/orgobversary/robinshood/pull/29) at `2703637fed66966b3d15fb855190a0aff2bc919a`. The baseline passed 770 tests. The initial 33 cases failed without the command. All 32 comparison branches ran. The isolated Python 3.10 core wheel passed 120 tests without DuckDB or Textual. The candidate passed 813 tests per interpreter at 88.15–88.19% combined coverage. All 16 pre-merge checks passed. |
| IE-12 | Write standalone Markdown and GraphML reports from stored evidence links | IE-11 | MERGED in [#30](https://github.com/orgobversary/robinshood/pull/30) at `7a6af040405fdca4508993cc606f006ee444239d`. The baseline passed 813 tests. The first 28 cases failed without the command. Review caught an ambiguous empty value in Markdown. All 22 reporting branches ran. The isolated Python 3.10 core wheel passed 129 tests. Each format handled 50,000 synthetic findings. The candidate passed 847 tests per interpreter at 88.42–88.46% combined coverage. All 16 pre-merge checks passed. |
| IE-13 | Validate built distributions, locked dependency inventory and draft asset transfer | IE-12 | VERIFIED locally. The baseline passed 847 tests. The original source archive had two failures and a fixture error in a 14-test replay. All 46 packaging tests passed. A full source archive replay and read-only rootless Podman each passed 893 tests. The local transfer rehearsal accepted the intact pair and refused 15 invalid scenarios. No tag or draft was created. The candidate passed 893 tests per interpreter at 88.42–88.46% combined coverage. |

IE-13 is the final planned implementation. The ledger records local results
before each merge. The [history of the distribution verifier](https://github.com/orgobversary/robinshood/commits/main/scripts/verify_distributions.py)
identifies the final integration on `main`. A release requires a separate
version, changelog review and maintainer authorization. No experimental
provider or dependency is enabled merely by its inclusion in the plan.

## ADR 01 — Separate the query from answer interpretation

`record_types` determines which questions the existing shared HTTP client sends.
Each supported response record's numeric type determines the finding. The
request URL retains the query type. The finding retains its redacted raw answer,
including any supplied TTL. A valid unknown record code is ignored alongside
supported records. An unsupported-only response fails with a diagnostic so the
case cannot present it as an empty result.

Sort each response by canonical owner, numeric type, original record data, TTL,
and a stable raw-field tie-breaker. Keep request order and all repeated supported
observations. Validate address families using the standard library. Unquote
plain single-segment TXT while preserving escaped and multi-segment presentation.
The adapter owns interpretation. The existing runner, redactor, case writer,
and verifier retain ownership of evidence.

## ADR 02 — Scope and minimize GitHub profile evidence

Use the exact public users endpoint through the shared HTTP client with
redirects disabled. Interpret provider-specific outcomes in the adapter so
existing HTTP retry and case status policies still apply. Validate the returned
login and profile URL. Keep the account type and bounded public metadata in the
existing finding payload. Historical profile rows retain their original values.

## ADR 03 — Keep the laboratory in documentation

Use [one guide](../labs/intelligence/README.md) with inline synthetic inputs.
The offline tests execute only named examples from this repository in temporary
directories. Optional tools are checked separately. Include the guide in the
source distribution and validation image so their copies of the tests have
the same input. Keep the wheel and application free of a shell-script runner.

## ADR 04 — Validate the persisted run contract at read time

The initial schema 1.0 writer in `d250491` and the current writer emit the
same receipt fields. Validate that [contract](EVIDENCE_SCHEMA.md) in the
existing read-only verifier with standard library checks. Keep the format,
writer and case recovery unchanged. Accept additional fields and preserve the
older unversioned correlation rules. A malformed receipt can still participate
in ID and count checks, so field errors do not hide unrelated mismatches.

## ADR 05 — Restrict package collection to an explicit PyPI identifier

Use `software_pypi` with a bounded `pkg:pypi/` name and optional version.
Reuse the existing module registry, `run` command and case model. Keep package
inputs out of sweeps. Select release and optional file metadata from a single
JSON response. Use an opt-in HTTP body limit before cache storage and parsing.
Declared dependency names and hashes are provider metadata. This adapter
does not resolve dependencies, retrieve distributions, match advisories or
ingest inventories. Additional providers and formats require separate review.

## ADR 06 — Keep archive capture time separate from collection time

Extend the existing Wayback adapters with bounded HTTPS reads. Retain the CDX
fields in a fixed order, including the provider digest when present. Preserve
original timestamps and add `captured_at` for complete UTC timestamps. Never
assign a precise time to a year-only observation. Keep the existing finding
type and typed collection controls. These requests retrieve metadata only.

## ADR 07 — Keep local paths out of network and case targets

Use a dedicated `inspect-document` command outside registry discovery and
sweeps. Reuse `ModuleResult`, `Finding` and `Case.record_result` with a digest
as the target. Read one bounded regular file, inspect signatures and ZIP
directory metadata without opening members, and keep free text, names and
paths out of results. This needs no document parser or HTTP context.

## ADR 08 — Use exact identifiers for research and organization metadata

The [Crossref API reference](https://github.com/CrossRef/rest-api-doc)
describes individual work and member routes. Use one passive adapter with
two explicit input forms. Match the response type and returned ID before
recording selected fields. Preserve partial issue dates. Avoid searches,
related-resource requests, author records and membership traversal.

## ADR 09 — Require exact owned-service scope before active approval

Reserve `owned:DOMAIN` for a single active module. Match the exact host to
`ROBINSHOOD_OWNED_DOMAIN` in both interfaces before network setup and in
the adapter against the run context. `ModuleSpec.requires_config` lists
nonsecret configuration separately from keys. Reuse the shared HTTPS client
for one uncached HEAD and its bounded retries. Record the endpoint status,
HSTS header presence and available peer dates without parsing a body or
connecting separately. Leave DNS observations to existing modules. No
scheduler, host expansion or automatic follow-up runs.

## ADR 10 — Bind a verified, bounded projection to an offline database

Share the verifier's read lock and run checks with a strict snapshot reader.
Only the `analyze-case` command loads DuckDB. Its MIT-licensed Python wheel
provides in-memory SQL and Parquet in one optional dependency. Keep the core
and TUI environments free of the native database. Use fixed queries with
bound data, one worker thread, a 128 MB database budget, no spill directory,
no extension downloads or automatic extension loading, and external access
disabled except for one privately staged output file. Lock the settings
before loading evidence. The database budget does not cap total process
memory. The case and output directories must be trusted local storage.

## ADR 11 — Compare compatible successful runs and preserve multiplicity

Use two specified schema 1.0 run IDs from verified snapshots. Match the
module, target, source and effective options. Compare option objects with
sorted keys. Permit two different local document targets only when each
has a single digest matching its own receipt. Use exact redacted finding
values and source hosts. Count repeated observations and selected metadata
variants. Preserve references to the original lines. Keep report limits
separate from totals. A run's finish time and cache age are evidence of
collection and replay, never proof of the current state of a service.
The comparison uses the core install. SQL and Parquet retain their previous
column lists.

## ADR 12 — Use stored run links for standalone case reports

Use the read-only snapshot and private export path for one `report-case`
output at a time. Keep receipt and finding nodes distinct by source line,
even when their contents match. Link a finding to a run only by its
verified UUID. A legacy finding without a link belongs directly to the
case. No inferred edges, follow-up requests or graph library are needed.
Preserve the existing Obsidian exporter and companion notes separately.

## ADR 13 — Keep distribution checks and build records outside the runtime

Check both artifacts against the checkout before clean wheel installs.
Ship the test fixtures, required scripts and lock inputs in the source
archive. Keep the wheel limited to runtime code, license and metadata.
Use the pinned uv exporter for a CycloneDX inventory of the locked core,
TUI and analytics sets. Preserve its original output, including generated
time and serial number. Record its SHA-256, the lock digest, tool versions,
checked-out commit and both asset digests in a short-lived build record.
Only a matching tag can advance to the draft job. The draft job
checks filenames and hashes from the package job before using its release
token. It runs no code from the downloaded assets. See
[release governance](SCM_GOVERNANCE.md#distribution-verification).

## Testing matrix

| Area | Evidence |
| --- | --- |
| Transport and DNS outcomes | The existing CLI regression in `tests/test_modules.py` exercises mocked HTTP 200 with DNS failure, empty and NXDOMAIN replies, malformed or truncated replies, and HTTP 500. It asserts exit code and stored evidence. |
| Typed options and supported records | `tests/test_module_options.py` covers a selected CAA query. `tests/test_dns_doh_answers.py` covers numeric answer codes, mixed records, and refusal of unsupported direct query options before HTTP. |
| Malformed and unsupported records | Fixture cases cover invalid answer shape, missing and invalid types and data, optional metadata validation, family mismatch, scoped addresses, and unsupported-only answers. |
| TXT, determinism and persistence | Fixture cases preserve plain, escaped, empty, Unicode and multi-segment TXT. Reversing two mixed responses yields the same findings and order in case evidence, with duplicate observations, TTLs, request provenance, redaction, and run linkage verified. |
| GitHub profile | `tests/test_github_user_lookup.py` checks the exact endpoint and bounded shared retries. Fixtures cover a user, an organization, unknown types, missing and malformed fields, timeouts, truncated JSON, HTTP 404, rate-limited and ordinary 403, 429, 500 and a redirect. Case assertions check the retained fields and distinguish empty successes from failures. |
| Lab examples | `tests/test_intelligence_lab.py` extracts six required examples, checks deterministic output and cleanup, rejects missing or oversized inputs and syntax-checks the two optional blocks. Manual offline checks cover actual SVG generation and cached uv isolation. |
| Schema 1.0 receipts | `tests/test_case_verifier.py` checks the writer, an independent historical fixture, omitted fields, types, timestamps, cache and outcome consistency, additive data, mixed versions, stable diagnostics, redaction boundaries and byte preservation. |
| Historical writer replay | A local synthetic case written by revisions `9f2559c` and `d250491` produced zero issues and three legacy rows. SHA-256 checks confirmed that both JSONL files were unchanged after verification. |
| Public package metadata | `tests/test_software_pypi.py` covers discovery, explicit targets, typed options, exact mocked requests, rate limits and missing releases, invalid data, timestamp precision, sorting, selective retention, case verification, cache receipts and Markdown typing. |
| Bounded HTTP bodies | `tests/test_http.py` and `tests/test_cache.py` check lengths, time, stale encodings and oversized cache entries. PyPI stream fixtures check retry disposal, encoding refusal and limits before storage. The wheel smoke checks option discovery. |
| Minimum HTTP client | An isolated Python 3.10 core wheel install with HTTPX 0.27.0 and no Textual passed all 106 package, HTTP and cache tests outside the checkout. |
| Archive metadata | `tests/test_archive_metadata.py` covers capture time, reordered and legacy headers, exact hosts, duplicate observations, provider errors, input limits, redaction, cache replay and case verification. |
| Local documents | `tests/test_documents.py` checks signatures, renames, size and index limits, symlinks, special files, input changes, output aliases, receipt verification, export typing and blocked HTTP setup. |
| Crossref | `tests/test_crossref.py` checks routing and scope, identity and date validation, minimized fields, empty and failed responses, per-attempt contacts, cache replay and verified cases. |
| Owned HTTPS | `tests/test_owned_service.py` and `tests/test_tui.py` cover host grammar, configuration, approval, refused sweeps, typed endpoints, blocked rotation, redirects, unread bodies, transient retries, certificate precision, error minimization, cache bypass, proxy redaction and verified receipts. |
| Case analytics | `tests/test_analytics.py` checks missing dependencies, schema and outcome counts, duplicate and legacy rows, canonical UUIDs, redaction, malformed records, pending operations, lock contention, input limits, changed files, restricted SQL, no-clobber output and Parquet readback. The Python matrix loads DuckDB explicitly. Wheel checks isolate core, TUI and analytics. |
| Historical comparison | `tests/test_comparison.py` exercises explicit UUIDs, one or two cases, document digest scope, failed versus empty runs, time order, cache metadata, source and option mismatches, duplicate counts, selected metadata changes, conflicting captures, deterministic limits, redaction and unchanged inputs. |
| Case reports | `tests/test_reporting.py` checks GraphML structure and references, repeated and unlinked observations, Markdown summaries, empty and failed runs, format isolation, redaction, control and markup escaping, output limits, refusal of invalid cases and existing paths, and byte preservation. |
| Distribution contract | `tests/test_distributions.py` uses synthetic archives to check package and source parity, metadata, extras, entry point, RECORD hashes, release tag, lock and SBOM identity, duplicate and indirect members, malformed data, stale outputs and deterministic receipts for fixed inputs. |
| Packaging replay | A clean archive must supply the shared test fixture, installer script and lab guide. Replay the offline suite from the extracted source. Verify installed core, TUI and analytics wheels separately. Exercise the download guard with intact and changed files without issuing a release command. |
| Compatibility and security gates | Run through the existing Python 3.10–3.14 matrix, branch-enabled coverage, Ruff, formatting, mypy, Bandit, pip-audit, secret scan and wheel checks. See [SCM governance](SCM_GOVERNANCE.md). |
