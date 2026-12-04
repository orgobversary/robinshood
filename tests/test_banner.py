import re
import sys

import pytest

from robinshood.banner import BANNER, render_banner
from robinshood.cli import main


@pytest.mark.parametrize(
    ("term", "colorterm", "prefix"),
    [
        ("xterm-ghostty", "truecolor", "\x1b[38;2;"),
        ("xterm-256color", "", "\x1b[38;5;"),
        ("dumb", "truecolor", None),
        ("vt100", "", None),
    ],
)
def test_banner_color_modes(monkeypatch, term, colorterm, prefix):
    monkeypatch.setenv("TERM", term)
    monkeypatch.setenv("COLORTERM", colorterm)
    monkeypatch.delenv("NO_COLOR", raising=False)
    rendered = render_banner()
    assert re.sub(r"\x1b\[[0-9;]*m", "", rendered) == BANNER
    assert "R O B I N S H O O D" in BANNER
    if prefix:
        assert prefix in rendered
        assert rendered.endswith("\x1b[0m")
    else:
        assert "\x1b" not in rendered


def test_no_color(monkeypatch):
    monkeypatch.setenv("TERM", "xterm-ghostty")
    monkeypatch.setenv("COLORTERM", "truecolor")
    monkeypatch.setenv("NO_COLOR", "1")
    assert render_banner() == BANNER


@pytest.mark.parametrize(
    ("tty", "disabled", "visible"),
    [
        (True, False, True),
        (True, True, False),
        (False, False, False),
    ],
)
def test_bare_command_banner(monkeypatch, capsys, tty, disabled, visible):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty)
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.delenv("ROBINSHOOD_NO_BANNER", raising=False)
    if disabled:
        monkeypatch.setenv("ROBINSHOOD_NO_BANNER", "1")
    assert main([]) == 0
    output = capsys.readouterr().out
    assert ("R O B I N S H O O D" in output) == visible
    assert "usage:" in output
    assert "\x1b" not in output


def test_explicit_help_has_no_banner(monkeypatch, capsys):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    assert "R O B I N S H O O D" not in capsys.readouterr().out
