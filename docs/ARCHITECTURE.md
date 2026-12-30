# Architecture

The CLI and optional Textual TUI select registered modules and delegate execution
to the shared runner. Modules declare typed inputs, outputs, options, and
requirements. The registry uses those types to suggest pivots. Operators choose
whether to execute another module.

HTTP and subprocess boundaries handle network receipts and proxy configuration.
An opt-in cache wraps the HTTP retry transport. Each executing module receives
independent contact and cache state. Sweeps write results in module-name order.

`software_pypi` uses the explicit `package` target type, the existing registry,
typed options and shared HTTP client. The input prefix distinguishes package
versions from email addresses. The adapter opts into a byte limit through a
request extension. The retry transport discards intermediate bodies for such
requests, and the cache bounds both newly stored bodies and replayed entries.
The streaming reader checks length, encoding and elapsed time before parsing
JSON. Other requests retain their existing transport behavior.

The case store serializes writes using advisory locks. Before appending, it
records existing file offsets in a durable journal. A subsequent locked access
can roll back an interrupted append. Versioned evidence rows associate related
JSONL records by run ID. The CLI reads case data for export.

The read-only verifier inspects [versioned run receipts](EVIDENCE_SCHEMA.md)
without constructing a recovery-capable case. It checks the persisted schema
independently of current module definitions and correlates finding and contact
IDs. It stops on pending recovery or retention markers.

## Read-only case analysis

The snapshot reader projects the same rows the verifier checks. All three
commands below run locally. Only `analyze-case` imports DuckDB. Snapshot
exports use a private staged file outside the case directory and an
exclusive hard link to the final name. A failed write or a conflicting
destination leaves the operator's existing files intact.

```mermaid
flowchart LR
    Case[Case JSONL] --> Check[Verify and project bounded rows]
    Check --> Profile[analyze-case]
    Check --> Compare[compare-runs]
    Check --> Report[report-case]
    Profile --> SQL[Optional DuckDB]
    SQL --> Parquet[Optional Parquet]
    Compare --> Changes[Selected run differences]
    Report --> Table[Markdown]
    Report --> Graph[GraphML]
    Parquet --> Write[Private new file]
    Table --> Write
    Graph --> Write
```
