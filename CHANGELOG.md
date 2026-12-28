# Changelog

## Unreleased

- Record DNS-over-HTTPS resolver errors and truncated responses as failed runs,
  while treating valid NXDOMAIN and NOERROR responses without answers as empty.
- Redact credentials from network receipts, run results, and case reads.
- Isolate sensitive HTTP requests from the opt-in cache.
- Isolate module execution state in the TUI and validate target and routing prerequisites.
- Version case evidence and correlate findings and contacts by run ID.
- Recover interrupted case writes and add opt-in case retention.
- Add package verification, pinned CI actions, and a draft-release workflow.
