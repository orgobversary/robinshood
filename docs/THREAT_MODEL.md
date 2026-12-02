# Threat model

Robinshood processes operator-supplied inputs and untrusted provider responses.
Its controls address accidental credential disclosure, unauthorized active
execution within the interface, misattributed evidence, and interrupted writes.

- Active modules require operator confirmation. Operators are responsible for authorization.
- Credentials recognized by the redactor are removed from normal evidence and output.
  Arbitrary credentials embedded in provider data can escape pattern detection.
- A configured proxy describes the HTTP transport setup. External programs can
  ignore proxy environment variables. Explicit rotation requires a SOCKS endpoint
  and an accepted control request and blocks external binary wrappers.
- Case locking and recovery assume cooperating processes, a trusted local case
  directory, and filesystem support for advisory locks and durable renames.
  Filesystem owners can still alter records. Use independently controlled storage
  and verification where forensic chain of custody is required.
