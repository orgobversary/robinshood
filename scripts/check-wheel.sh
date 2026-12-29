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
if core/bin/robinshood tui > tui-error 2>&1; then
  echo 'Expected core-only install to require the TUI extra' >&2
  exit 1
fi
grep -F 'robinshood[tui]' tui-error

python -m venv tui
tui/bin/python -m pip install "${wheel}[tui]"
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
