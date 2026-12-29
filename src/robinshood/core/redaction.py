"""Credential redaction for operator output and evidence."""

from __future__ import annotations

import re
from collections.abc import Mapping
from urllib.parse import quote, quote_plus, unquote, unquote_plus, urlsplit

import httpx

_SECRET_NAMES = {
    "apikey",
    "key",
    "token",
    "auth",
    "authorization",
    "password",
    "secret",
    "cookie",
    "setcookie",
    "credential",
    "signature",
}
_USERINFO = re.compile(r"(://)[^/\s?#]+@")
_QUERY = re.compile(r"([?&])([^=&#\s]+)=([^&#\s]*)")
_HEADER = re.compile(r"(?im)^([ \t]*[\w-]+[ \t]*:[ \t]*)([^\r\n]+)")


def error_summary(exc: Exception) -> str:
    """Protocol diagnostics can embed entire untrusted headers, even on refused redirects."""
    kind = type(exc).__name__
    if isinstance(exc, (httpx.RemoteProtocolError, httpx.InvalidURL)):
        return f"{kind}: invalid HTTP response or URL"
    return f"{kind}: {exc}"


def sensitive_name(name: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", name.lower())
    return normalized in _SECRET_NAMES or normalized.endswith(
        ("apikey", "token", "password", "secret", "authorization", "credential", "signature")
    )


def proxy_secrets(proxy: str | None) -> tuple[str, ...]:
    try:
        url = urlsplit(proxy or "")
        return tuple(unquote(value) for value in (url.username, url.password) if value)
    except ValueError:
        return ()


def redact(text: str, secrets: tuple[str, ...] = ()) -> str:
    text = _USERINFO.sub(r"\1REDACTED@", text)
    text = _QUERY.sub(
        lambda m: m[1] + m[2] + "=REDACTED" if sensitive_name(unquote_plus(m[2])) else m[0],
        text,
    )
    text = _HEADER.sub(
        lambda m: m[1] + "REDACTED" if sensitive_name(m[1].split(":")[0].strip()) else m[0],
        text,
    )
    variants = {
        encoded
        for value in secrets
        if value
        for encoded in (value, quote(value, safe=""), quote_plus(value))
    }
    if variants:
        pattern = "|".join(re.escape(value) for value in sorted(variants, key=len, reverse=True))
        text = re.sub(pattern, "REDACTED", text)
    return text


def redact_data(value, secrets: tuple[str, ...] = ()):
    if isinstance(value, str):
        return redact(value, secrets)
    if isinstance(value, Mapping):
        return {
            key: "REDACTED"
            if isinstance(key, str) and sensitive_name(key)
            else redact_data(item, secrets)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_data(item, secrets) for item in value]
    return value
