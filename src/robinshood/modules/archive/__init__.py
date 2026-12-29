"""Shared validation for the Internet Archive metadata adapters."""

from __future__ import annotations

import json
import re
from datetime import datetime
from urllib.parse import urlsplit

from robinshood.core.http_body import BODY_LIMIT, read_limited
from robinshood.core.types import RunContext


def archive_json(
    ctx: RunContext, url: str, params: dict[str, str], limit: int
) -> tuple[object, str]:
    with ctx.http.stream(
        "GET",
        url,
        params=params,
        follow_redirects=False,
        headers={"Accept": "application/json", "Accept-Encoding": "identity"},
        extensions={BODY_LIMIT: limit},
    ) as response:
        if response.status_code != 200:
            raise RuntimeError(f"Wayback HTTP status {response.status_code}")
        body = read_limited(response, limit)
        source = str(response.request.url)
    try:
        return json.loads(body.decode("utf-8")), source
    except (ValueError, RecursionError):
        raise ValueError("invalid Wayback JSON") from None


def capture_time(value: object) -> str:
    if isinstance(value, str) and re.fullmatch("[0-9]{14}", value):
        try:
            return datetime.strptime(value, "%Y%m%d%H%M%S").isoformat() + "Z"
        except ValueError:
            pass
    raise ValueError("invalid Wayback capture time")


def validate_status(value: object) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"[1-5][0-9]{2}|-", value):
        raise ValueError("invalid Wayback capture status")


def archive_url(value: object, host: str) -> str:
    if (
        isinstance(value, str)
        and len(value) <= 8192
        and value.isprintable()
        and not any(ch.isspace() for ch in value)
        and "\\" not in value
    ):
        try:
            parsed = urlsplit(value)
            if (
                parsed.scheme in {"http", "https"}
                and parsed.hostname == host.lower()
                and parsed.username is None
                and parsed.port in {None, 80, 443}
            ):
                return value
        except ValueError:
            pass
    raise ValueError("invalid or out-of-scope Wayback URL")
