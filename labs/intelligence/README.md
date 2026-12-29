# Offline intelligence laboratory

Try a transformation on a small, synthetic fixture before proposing a module.
Run each block separately in Bash with the project's locked Python environment
activated. Follow the [development setup](../../INSTALL.md#development-setup)
first. Use `source .venv/bin/activate` from the checkout for a default install.
Record the Git revision, `python --version` and `uv --version` when comparing runs.

All examples are offline. They consume only the named local code or the fixed
data shown here and write their results to stdout. Quoted delimiters keep Bash
from expanding the payload. A nonzero exit means the experiment failed. The
two temporary directories created by Python are cleaned on exit. No cleanup is
needed for the other examples. Keep real documents, case data and credentials
outside the checkout. Review code before pasting it into a shell.

## Inspect a declaration with Python

Read the installed DoH module's syntax tree and print its literal name, input
type and passive flag. Expect `dns_doh domain True`. A missing source file,
multiple declarations or a nonliteral field fails this inspection.

```bash
# lab contract
python - <<'PY'
import ast
from pathlib import Path
import robinshood

path = Path(robinshood.__file__).parent / "modules/dns/doh_lookup.py"
tree = ast.parse(path.read_text(encoding="utf-8"))
spec, = (node for node in ast.walk(tree) if isinstance(node, ast.Call)
         and isinstance(node.func, ast.Name) and node.func.id == "ModuleSpec")
fields = {item.arg: item.value for item in spec.keywords}
print(*(ast.literal_eval(fields[key]) for key in ("name", "consumes", "passive")))
PY
```

## Inspect CLI options with Bash

Read the CLI's option listing without executing a lookup. Expect `record_types`.
The script fails if the command fails or the declaration disappears.

```bash
# lab options
bash -eu <<'BASH'
options=$(python -m robinshood.cli options dns_doh)
[[ "$options" == *record_types* ]] || exit 1
printf '%s\n' record_types
BASH
```

## Read and verify existing JSONL

Build one temporary case using the normal writer, then read its stored run and
invoke `verify-case` on that directory. Expect `dns_doh success 1` and zero
issues and legacy rows. The temporary case includes generated timestamps and
a run UUID. Compare the summary across runs. Invalid JSON stops parsing and a
consistency issue exits with status 1. The example never opens the default case
root.

```bash
# lab case
python - <<'PY'
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from robinshood.cli import main
from robinshood.core.case import Case
from robinshood.core.types import Finding, ModuleResult

with TemporaryDirectory() as root:
    case = Case.open(Path(root), "example.com")
    when = "2025-01-01T00:00:00Z"
    observation = Finding("ip", "192.0.2.10", "dns_doh", "example.com", timestamp=when)
    case.record_result(ModuleResult(
        module="dns_doh", target="example.com", ok=True,
        started_at=when, finished_at=when, duration_ms=0, findings=[observation],
    ))
    with case.evidence_path.open(encoding="utf-8") as stream:
        row = json.loads(next(stream))
    print(row["module"], row["status"], row["finding_count"])
    raise SystemExit(main(["--cases-dir", root, "verify-case", case.slug]))
PY
```

## Group observations with SQL

Send a fixed query to Python's in-memory SQLite database. The three synthetic
rows yield `dns_doh 2` then `github_user_lookup 1`. A missing SQLite module or
invalid query stops execution. No database file is created.

```bash
# lab sql
python -c '
import sqlite3, sys
db = sqlite3.connect(":memory:")
for row in db.execute(sys.stdin.read()):
    print(*row)
db.close()
' <<'SQL'
WITH observations(module) AS (
    VALUES ('dns_doh'), ('github_user_lookup'), ('dns_doh')
)
SELECT module, COUNT(*) FROM observations GROUP BY module ORDER BY module;
SQL
```

## Fingerprint a supplied document

Create an eight-byte text fixture in a private temporary directory. Inspect
only that file and print its size and SHA-256 hex digest, starting with
`13550350`. The bounded read rejects files over 4096 bytes. A digest identifies
the bytes and provides no proof of authorship.

```bash
# lab document
python - <<'PY'
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

with TemporaryDirectory() as root:
    path = Path(root) / "document.txt"
    path.write_bytes(b"example\n")
    with path.open("rb") as stream:
        data = stream.read(4097)
    if len(data) > 4096:
        raise SystemExit("document too large")
    print(len(data), sha256(data).hexdigest())
PY
```

## Construct a JSON body from package metadata

Read a synthetic public release object. Only its name and version enter the
local example request body. Expect `{"name": "Example_Package", "version": "1.0.0"}`.
Malformed JSON fails decoding. A missing or invalid value produces an error.
No body is sent, and the distribution list is ignored.

```bash
# lab package
python -c '
import json, sys
payload = json.load(sys.stdin)
info = payload.get("info") if isinstance(payload, dict) else None
if not isinstance(info, dict) or not all(
    isinstance(info.get(k), str) and 0 < len(info[k]) <= 128 for k in ("name", "version")
):
    raise SystemExit("invalid package metadata")
print(json.dumps({k: info[k] for k in ("name", "version")}, sort_keys=True))
' <<'JSON'
{"info": {"name": "Example_Package", "version": "1.0.0"}, "urls": []}
JSON
```

## Optional Graphviz rendering

With Graphviz `dot` already available, render a fixed run-to-finding edge as
SVG on stdout. Expect two node labels and one edge. Layout can vary by version.
Missing `dot` or malformed DOT fails. Never interpolate untrusted labels.

```bash
# lab graph
dot -Tsvg <<'DOT'
digraph case_fixture {
    "run-1" -> "finding-1";
}
DOT
```

## Optional temporary dependency

Use the repository's pinned uv and a cached wheel and index metadata for
`packaging==26.4` to normalize the synthetic project name. Expect
`example-package`. A locked sync alone may leave the index metadata uncached.
Missing cached dependencies or a missing interpreter fail offline. uv manages its own
cache and temporary environment. The command leaves the project environment,
manifest and lock untouched.

```bash
# lab temporary
uv run --isolated --no-project --offline --no-python-downloads \
    --with 'packaging==26.4' python - <<'PY'
from packaging.utils import canonicalize_name
print(canonicalize_name("Example_Package"))
PY
```

## Promotion criteria

Keep one-off transformations here. Propose a native capability when the input
and output contracts are stable, equivalent fixtures give deterministic
results, limits and failure cases are tested, and retention and dependency
costs have been reviewed. A collector must use typed options, the existing
execution boundaries, approval rules, redaction and case writer. Offline
analysis must remain independent of collection. Robinshood never executes
these blocks at runtime.
