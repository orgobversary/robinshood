# Architecture

The CLI and optional Textual TUI select registered modules and delegate execution
to the shared runner. Modules declare typed inputs, outputs, options, and
requirements. The registry uses those types to suggest pivots. Operators choose
whether to execute another module.

HTTP and subprocess boundaries handle network receipts and proxy configuration.
An opt-in cache wraps the HTTP retry transport. Each executing module receives
independent contact and cache state. Sweeps write results in module-name order.

The case store serializes writes using advisory locks. Before appending, it
records existing file offsets in a durable journal. A subsequent locked access
can roll back an interrupted append. Versioned evidence rows associate related
JSONL records by run ID. The CLI reads case data for export.

The read-only verifier inspects [versioned run receipts](EVIDENCE_SCHEMA.md)
without constructing a recovery-capable case. It checks the persisted schema
independently of current module definitions and correlates finding and contact
IDs. It stops on pending recovery or retention markers.
