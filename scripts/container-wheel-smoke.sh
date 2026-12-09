#!/bin/sh
set -eu
unset PYTHONPATH PYTHONHOME
cd /tmp
for env in core tui; do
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
