from __future__ import annotations

from unittest.mock import Mock

import pytest

from robinshood.tui.app import RobinshoodApp


@pytest.mark.asyncio
async def test_tui_dispatches_one_run_at_a_time(tmp_path, monkeypatch):
    app = RobinshoodApp(cases_root=tmp_path)
    dispatch = Mock()
    monkeypatch.setattr(app, "_execute", dispatch)
    async with app.run_test():
        await app._confirm_and_run("dns_doh", "example.com").wait()
        await app._confirm_and_run("dns_doh", "other.example.com").wait()
        dispatch.assert_called_once_with("dns_doh", "example.com", False)
        app._finish_run()
        await app._confirm_and_run("dns_doh", "other.example.com").wait()
        assert dispatch.call_count == 2
