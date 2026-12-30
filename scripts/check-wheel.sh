#!/usr/bin/env bash
set -euo pipefail
wheel="$(realpath "$1")"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
python -m venv core
core/bin/python -m pip install "$wheel"
core/bin/robinshood --version
core/bin/robinshood --help
core/bin/robinshood list
core/bin/robinshood options dns_doh
core/bin/robinshood options software_pypi
core/bin/robinshood options crossref_metadata
core/bin/robinshood options owned_service
printf '%s\n' 'example.org' > sample.txt
core/bin/robinshood --cases-dir cases inspect-document sample.txt --case local
core/bin/robinshood --cases-dir cases verify-case local
core/bin/robinshood --cases-dir cases report-case local --markdown report.md
core/bin/robinshood --cases-dir cases report-case local --graphml report.graphml
grep -F 'findings.jsonl:1' report.md
grep -F 'has_finding' report.graphml
if core/bin/robinshood tui > tui-error 2>&1; then
  echo 'Expected core-only install to require the TUI extra' >&2
  exit 1
fi
grep -F 'robinshood[tui]' tui-error
core/bin/python -c 'from importlib.util import find_spec; assert find_spec("duckdb") is None'
if core/bin/robinshood analyze-case demo > analytics-error 2>&1; then
  echo 'Expected core-only install to require the analytics extra' >&2
  exit 1
fi
grep -F 'robinshood[analytics]' analytics-error

python -m venv tui
tui/bin/python -m pip install "${wheel}[tui]"
tui/bin/python -c 'from importlib.util import find_spec; assert find_spec("duckdb") is None'
tui/bin/python - <<'PY'
import asyncio
from pathlib import Path

from textual.widgets import Input

from robinshood.tui.app import RobinshoodApp


async def main():
    app = RobinshoodApp(cases_root=Path('cases'))
    async with app.run_test():
        assert app.query_one('#target-input', Input).value == ''


asyncio.run(main())
PY

python -m venv analytics
analytics/bin/python -m pip install --only-binary duckdb "${wheel}[analytics]"
analytics/bin/python -c 'from importlib.util import find_spec; assert find_spec("textual") is None'
mkdir -p cases/demo
printf '%s\n' '{"type":"sample","value":"example.org"}' > cases/demo/findings.jsonl
analytics/bin/robinshood --cases-dir cases analyze-case demo --parquet sample.parquet --json
analytics/bin/python -c 'import duckdb; assert duckdb.read_parquet("sample.parquet").fetchall()[0][4] == "example.org"'
