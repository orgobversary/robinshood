# Changelog

## Unreleased

- Restore the test inputs missing from source distributions. Verify both
  packages against the checkout, retain build checksums and a locked
  dependency inventory, and verify downloaded assets before drafting.
- Add offline `report-case` Markdown and GraphML reports with explicit
  evidence links, separate repeated observations and private new files.
- Add `compare-runs` for offline, line-referenced differences between
  successful case observations, including selected metadata changes.
- Add offline `analyze-case` profiles and optional private Parquet output
  via `robinshood[analytics]`. Preserve case records and legacy rows.
- Add `owned_service` for an approved HTTPS status and TLS date observation
  on one explicitly configured owned host. Exclude it from sweeps.
- Omit potentially sensitive HTTPX remote protocol and invalid URL details
  from module failures and HTTP contact records.
- Add `crossref_metadata` for an explicit publication DOI or publisher
  member ID, with partial date precision and limited evidence fields.
- Add offline `inspect-document` for one authorized file. Record SHA-256,
  size and bounded format indicators without storing the local path.
- Validate Wayback captures over HTTPS and record UTC capture times and
  provider digests in deterministically ordered archive evidence.
- Add `software_pypi` for explicitly selected public project and release
  metadata, including optional file details without artifact downloads.
- Validate schema 1.0 run receipts in `verify-case`, including UTC timestamps,
  status and cache consistency. Verification preserves historical files.
- Add a tested offline laboratory for inspecting module declarations, local
  evidence, documents and package metadata using synthetic examples.
- Validate exact GitHub profile lookups, distinguish rate limits from missing
  profiles, and minimize public account metadata retained in evidence.
- Classify DNS-over-HTTPS findings by answer record type, validate address
  records, and preserve raw answers and TTLs in deterministic order.
- Record DNS-over-HTTPS resolver errors and truncated responses as failed runs,
  while treating valid NXDOMAIN and NOERROR responses without answers as empty.
- Redact credentials from network receipts, run results, and case reads.
- Isolate sensitive HTTP requests from the opt-in cache.
- Isolate module execution state in the TUI and validate target and routing prerequisites.
- Version case evidence and correlate findings and contacts by run ID.
- Recover interrupted case writes and add opt-in case retention.
- Add package verification, pinned CI actions, and a draft-release workflow.
