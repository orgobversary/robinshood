"""NomadBSD artwork from the Obversary Studios logo library."""

from __future__ import annotations

import os

_ART = (
    "         _======__",
    "     (===============\\",
    "   (===================\\",
    "   _              _---__",
    "  (=               ====-",
    " (=                ======",
    " (==                ======",
    " (==                ======",
    " (==\\ \\=-_      _=/ /====/",
    "  (==\\ \\========/ /====/  /====-_",
    "   (==\\ \\=====/ /==/   /===--",
    "/================/  /===-",
    "\\===========/",
)
_WORDMARK = "R O B I N S H O O D"
_TAGLINE = "evidence first · operator controlled"
_WIDTH = max(len(_TAGLINE), len(_WORDMARK), max(map(len, _ART)))
_LINES = (*_ART, "", _WORDMARK.center(_WIDTH), _TAGLINE)
BANNER = "\n".join(_LINES)
_RESET = "\x1b[0m"


def _gradient(fraction: float) -> tuple[int, int, int]:
    """Fade from neon green to dark green without losing glyphs on black."""
    start = (57, 255, 20)
    end = (33, 131, 58)
    red, green, blue = (round(a + (b - a) * fraction) for a, b in zip(start, end, strict=True))
    return red, green, blue


def _paint(text: str, rgb: tuple[int, int, int], *, truecolor: bool) -> str:
    if truecolor:
        r, g, b = rgb
        code = f"38;2;{r};{g};{b}"
    else:
        r, g, b = (round(channel * 5 / 255) for channel in rgb)
        code = f"38;5;{16 + 36 * r + 6 * g + b}"
    return f"\x1b[{code}m{text}{_RESET}"


def render_banner() -> str:
    """Render for an interactive terminal; caller controls banner visibility."""
    term = os.environ.get("TERM", "").lower()
    colorterm = os.environ.get("COLORTERM", "").lower()
    if os.environ.get("NO_COLOR") or term == "dumb":
        return BANNER
    truecolor = colorterm in {"truecolor", "24bit"} or term == "xterm-ghostty"
    if not truecolor and "256color" not in term:
        return BANNER

    lines = [
        _paint(line, _gradient(i / (len(_ART) - 1)), truecolor=truecolor)
        for i, line in enumerate(_ART)
    ]
    wordmark = _WORDMARK.center(_WIDTH)
    title = "".join(
        _paint(char, _gradient(i / (len(wordmark) - 1)), truecolor=truecolor)
        for i, char in enumerate(wordmark)
    )
    return "\n".join((*lines, "", title, _paint(_TAGLINE, (127, 230, 122), truecolor=truecolor)))
