# Threat model

Robinshood processes operator-supplied inputs and untrusted provider responses.
Its controls address accidental credential disclosure, unauthorized active
execution within the interface, misattributed evidence, and interrupted writes.

- Active modules require operator confirmation. Operators are responsible for authorization.
- Owned-service monitoring also requires a matching host in trusted local
  configuration. This limits accidental scope expansion. Ownership, DNS
  resolution and proxy trust remain operator responsibilities. The client
  keeps HTTPS verification enabled and refuses to follow redirects.
- Credentials recognized by the redactor are removed from normal evidence and output.
  Arbitrary credentials embedded in provider data can escape pattern detection.
- A configured proxy describes the HTTP transport setup. External programs can
  ignore proxy environment variables. Explicit rotation requires a SOCKS endpoint
  and an accepted control request and blocks external binary wrappers.
- Case locking and recovery assume cooperating processes, a trusted local case
  directory, and filesystem support for advisory locks and durable renames.
  Filesystem owners can still alter records. Use independently controlled storage
  and verification where forensic chain of custody is required.
- Package metadata is untrusted. The PyPI adapter accepts a bounded identifier
  and a fixed HTTPS origin, refuses redirects and limits response and record
  sizes. It treats provider digests as claims. It never opens a distribution
  filename, executes package code, or follows embedded project or dependency
  links.
- Inspect authorized files on trusted local filesystems, separate from case
  storage. File and ZIP index reads are bounded. Archive metadata and file
  signatures can be forged. No member is extracted and no active document
  content is executed. Size and modification-time checks cannot rule out
  every concurrent edit. Keep the source stable during inspection.
