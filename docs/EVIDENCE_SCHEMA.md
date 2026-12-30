# Evidence schema 1.0

The case writer appends UTF-8 JSON objects, one per line. One execution adds
one receipt in `evidence.jsonl`. Its `run_id` links zero or more findings and
contact receipts. A finding describes an observation. A contact describes an
HTTP attempt or a wrapped command invocation. Repeated observations remain
separate rows. Labels belong to the case as a whole.

## Run receipts

All fields in this table are present in the schema 1.0 writer. Extra fields
are allowed. The verifier checks the UUID and finding count first. With both
valid, it checks the remaining fields for records explicitly marked `1.0`.

| Fields | Contract |
| --- | --- |
| `schema_version` | String `1.0`. An unsupported explicit version is an issue. |
| `run_id` | UUID string, unique among the case's execution receipts. |
| `tool_version`, `module`, `target` | Nonblank strings. The module names the adapter and the target is the redacted input. |
| `source` | String from the module declaration. It may be empty. |
| `timestamp`, `started_at`, `finished_at` | UTC calendar timestamps in `YYYY-MM-DDTHH:MM:SSZ` form. These describe recording and execution, independent of provider publication dates. |
| `duration_ms` | Finite nonnegative number measured using the monotonic clock. |
| `options` | Object with effective module controls. Historical options are independent of today's registry. |
| `ok`, `status` | A boolean and its corresponding string, `true` with `success` or `false` with `failure`. |
| `error` | Null on success. A failure can carry a redacted diagnostic string or null. |
| `finding_count` | Nonnegative integer matching linked findings. Zero on a successful run means the lookup returned no observations. |
| `cached`, `cached_responses` | Boolean indicating whether the nonnegative integer hit count is positive. A run can include both cached and live responses. |
| `max_cache_age_s` | Null or a finite nonnegative number of seconds. Must be null without a cache hit. |

Booleans never qualify as numbers. A failed run is distinct from an empty
success. A source skipped before execution has no run receipt. Timeouts,
rate limits, invalid upstream data and local failures can appear in `error`.
Schema 1.0 has no separate machine-readable failure category.

## Linked records and compatibility

- `findings.jsonl` stores the type, value, module, target, source URL,
  confidence, observation timestamp and optional provider-specific `raw`
  data. Raw fields may be selected, normalized or redacted. A finding has no
  independent observation ID. Use the run UUID and its file and line in a
  preserved snapshot when referencing an individual row.
- `contacts.jsonl` records actual attempts, including retries. A response
  replayed from cache generates no new contact. `labels.jsonl` stores case
  labels. The verifier checks the linked run IDs and counts and parses label
  objects. It does not validate provider-specific payloads.
- A run, finding or contact row is legacy when `schema_version` and
  `run_id` are both absent. Legacy rows are reported
  separately and excluded from correlation. Unversioned runs with an ID
  retain the UUID and count checks.
  Schema 1.0 receipts missing writer fields now produce diagnostics. No
  migration or rewrite is performed.

## Offline snapshots

Analysis reads the same records it verifies under a shared lock if one
exists. It refuses pending operations, busy writers, indirect paths and
special files. The four JSONL files and lock together may occupy up to
16 MiB. The JSONL budget is 50,000 physical lines including blanks, at most
1 MiB per line. Selected text fields have a 65,536-byte UTF-8 limit.
Duplicate JSON keys and nonstandard numeric constants are rejected.
Keep lockless historical directories stable. File metadata checks detect
some concurrent changes but cannot prove authenticity.

The optional Parquet file preserves repeated findings in source line order.
Its columns are `line` (one-based), `run_id` (canonical UUID text),
`module`, `finding_type`, `value`, `observed_at` (UTC seconds as text),
`source_host` (HTTP or HTTPS host only), `outcome` and `cached`. The last
two columns come from the linked receipt. Missing information is null.
Unlinked findings remain separate. Unknown outcomes include receipts without
enough information to determine a positive or empty success. No historical
record is migrated. The profile counts runs with no findings separately.

## Comparison rules

`compare-runs` groups by finding type, redacted value and source host.
Groups sort in that order, with an absent host first. Case, Unicode spelling
and empty values are preserved. Record order and collection timestamps do
not affect equality. The report lists source lines for both sides and omits
raw payloads. Repeating an entire group changes its count. A changed mix of
metadata variants also sets `metadata_changed`.

| Adapter | Additional fields compared from `raw` |
| --- | --- |
| `wayback_cdx` | `timestamp`, `digest`, `statuscode`, `mimetype` |
| `wayback_available` | `timestamp`, `status` |
| `owned_service` | `hsts_present`, `tls_dates_available`, `valid_from` |
| `software_pypi` | `release`, `sha256`, `size`, `yanked`, `requires_python` |
| `crossref_metadata` | `issued`, `title`, `publisher`, `type`, `primary_name`, `total_dois` |
| `dns_doh` | `name`, `type`. Resolver TTL changes are ignored. |
| `document_metadata` | `format`, `size_bytes`. The digest is the finding value. |

Other adapters compare only the group keys and counts. For a CDX URL at
the same valid capture second, differing sets of known provider digests
flag a potential conflict. Missing digests and different capture times do
not establish a conflict. Each affected group counts once. Inspect the
referenced rows before drawing conclusions. This cannot verify archived
bytes, infer relationships between identities or establish source independence.

## Standalone report links

`report-case` preserves physical line order within each file. References
use one-based lines, including gaps from blank lines. The Markdown tables
show missing values as an em dash and present fields as quoted code.
Backslashes, controls, direction overrides and unsafe markup characters
use visible `\uXXXX` escapes. Both formats retain one record for every
observation, including repeats. A finding that names a different module
from its linked schema 1.0 receipt stops the report.

The directed GraphML uses string attributes. It omits unavailable fields
and preserves empty strings as present data elements. Controls and
backslashes use the same visible escapes. Node IDs are local to one snapshot.

| Source | Relation | Destination | Basis |
| --- | --- | --- | --- |
| `case` | `has_run` | `run-N` | Receipt at `evidence.jsonl:N` |
| `run-N` | `has_finding` | `finding-M` | Matching UUID at `findings.jsonl:M` |
| `case` | `unlinked_finding` | `finding-M` | Historical finding without a run ID |

Open the original case when investigating a reference. These links record
provenance only. They make no claims about identity, ownership or affiliation.

## Operator check

For an existing synthetic case in a private case root, set `CASE_ROOT` to the
root directory and run `robinshood --cases-dir "${CASE_ROOT:?}" verify-case example-com`.
This reads the case files under a shared lock when a lock file exists.
It prints file and line diagnostics and counts issues and legacy rows.
It exits with `0` for a clean
scan, `1` for issues or a pending operation and `2` for a bad slug or an
inaccessible case. The [offline example](../labs/intelligence/README.md#read-and-verify-existing-jsonl)
creates and cleans up its own fixture.

Verification checks structure and consistency. It cannot authenticate a
source or detect every edit. Use a trusted local case directory. The scan
reads one complete line at a time, retaining run IDs, counts and diagnostics
in memory. Preserve original files when investigating a reported discrepancy.
