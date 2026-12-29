# Intelligence expansion

The original December 28 expansion plan places DNS correctness before provider
error classification, the heredoc laboratory, evidence validation, and software
package metadata. The DNS work is split into two independently reviewable
changes. Repository history and verification evidence establish milestone status.

## Roadmap and implementation ledger

| ID | Scope | Dependency | Status and evidence |
| --- | --- | --- | --- |
| IE-01a | Distinguish DNS resolver failure from an empty answer | — | MERGED in [#18](https://github.com/orgobversary/robinshood/pull/18) at `d9e55b0878b59e2fc4e55021b2a5a703d32b3b02`. The five-version matrix passed before merge. |
| IE-01b | Interpret DoH answers by record type and preserve observations | IE-01a | VERIFIED locally. The baseline passed 334 tests at 79.92% combined coverage. Twenty-two new cases reproduced the answer defects before the fix. The final patch passed 357 tests on each of Python 3.10–3.14 with 80.33% combined coverage and all 40 DoH branches covered. Lock, quality, packaging, and security gates passed. |
| IE-02 | Classify provider errors and review the evidence emitted by the GitHub profile adapter | IE-01b | Planned. |
| IE-03 | Document reproducible, fixture-only heredoc experiments | IE-02 | Planned. |
| IE-04 | Validate evidence schema and preserve historical compatibility | IE-03 | Planned. |
| IE-05 | Collect metadata for an explicitly selected public software package | IE-04 | Planned. |

Later plan items cover historical archives, local supplied documents,
publications and datasets, owned-service monitoring, analytical exports,
historical comparisons, reporting, and release validation.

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

## Testing matrix

| Area | Evidence |
| --- | --- |
| Transport and DNS outcomes | The existing CLI regression in `tests/test_modules.py` exercises mocked HTTP 200 with DNS failure, empty and NXDOMAIN replies, malformed or truncated replies, and HTTP 500. It asserts exit code and stored evidence. |
| Typed options and supported records | `tests/test_module_options.py` covers a selected CAA query. `tests/test_dns_doh_answers.py` covers numeric answer codes, mixed records, and refusal of unsupported direct query options before HTTP. |
| Malformed and unsupported records | Fixture cases cover invalid answer shape, missing and invalid types and data, optional metadata validation, family mismatch, scoped addresses, and unsupported-only answers. |
| TXT, determinism and persistence | Fixture cases preserve plain, escaped, empty, Unicode and multi-segment TXT. Reversing two mixed responses yields the same findings and order in case evidence, with duplicate observations, TTLs, request provenance, redaction, and run linkage verified. |
| Compatibility and security gates | Run through the existing Python 3.10–3.14 matrix, branch-enabled coverage, Ruff, formatting, mypy, Bandit, pip-audit, secret scan and wheel checks. See [SCM governance](SCM_GOVERNANCE.md). |
