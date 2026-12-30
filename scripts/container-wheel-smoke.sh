#!/bin/sh
set -eu
unset PYTHONPATH PYTHONHOME
cd /tmp
for env in core tui analytics; do
    python="/opt/validation/$env/bin/python"
    "$python" -c 'import pathlib, robinshood, sys; p = pathlib.Path(robinshood.__file__).resolve(); assert p.is_relative_to(pathlib.Path(sys.prefix).resolve()), p; print(p)'
    "/opt/validation/$env/bin/robinshood" --version
    "/opt/validation/$env/bin/robinshood" list
done
if /opt/validation/core/bin/python -c 'import textual' 2>/dev/null; then
    echo 'Core installation unexpectedly contains Textual' >&2
    exit 1
fi
if /opt/validation/core/bin/robinshood tui > /tmp/core-tui-error 2>&1; then
    echo 'Core installation unexpectedly started the TUI' >&2
    exit 1
fi
grep -F 'robinshood[tui]' /tmp/core-tui-error
for env in core tui; do
    "/opt/validation/$env/bin/python" -c 'from importlib.util import find_spec; assert find_spec("duckdb") is None'
done
/opt/validation/analytics/bin/python -c 'from importlib.util import find_spec; assert find_spec("textual") is None'
printf '%s\n' 'example.org' > sample.txt
/opt/validation/core/bin/robinshood --cases-dir cases inspect-document sample.txt --case local
/opt/validation/core/bin/robinshood --cases-dir cases verify-case local
/opt/validation/core/bin/robinshood --cases-dir cases report-case local --markdown report.md
/opt/validation/core/bin/robinshood --cases-dir cases report-case local --graphml report.graphml
grep -F 'findings.jsonl:1' report.md
grep -F 'has_finding' report.graphml
mkdir -p cases/demo
printf '%s\n' '{"type":"sample","value":"example.org"}' > cases/demo/findings.jsonl
/opt/validation/analytics/bin/robinshood --cases-dir cases analyze-case demo --parquet sample.parquet --json
/opt/validation/analytics/bin/python -c 'import duckdb; assert duckdb.read_parquet("sample.parquet").fetchall()[0][4] == "example.org"'
/opt/validation/tui/bin/python - <<'PY'
import asyncio
from pathlib import Path
from textual.widgets import Input
from robinshood.tui.app import RobinshoodApp

async def main():
    async with RobinshoodApp(cases_root=Path('/tmp/cases')).run_test() as pilot:
        assert pilot.app.query_one('#target-input', Input).value == ''

asyncio.run(main())
PY
