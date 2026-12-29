"""Opt-in response limits shared by streaming modules and the HTTP cache."""

from __future__ import annotations

from time import monotonic

import httpx

BODY_LIMIT = "robinshood_body_limit"
_MAX_BODY_SECONDS = 30.0


def read_limited(response: httpx.Response, limit: int) -> bytes:
    """Bound identity-encoded bytes before decoding or storing a response."""
    try:
        if response.headers.get("content-encoding", "identity").lower() != "identity":
            raise ValueError("unexpected HTTP response encoding")
        length = response.headers.get("content-length")
        if length is not None:
            if len(length) > 20 or not length.isascii() or not length.isdecimal():
                raise ValueError("invalid HTTP response length")
            if int(length) > limit:
                raise ValueError("HTTP response exceeds byte limit")
        deadline = monotonic() + _MAX_BODY_SECONDS
        body = bytearray()
        for chunk in response.iter_bytes():
            if monotonic() > deadline:
                raise TimeoutError("HTTP response exceeded the body read budget")
            if len(body) + len(chunk) > limit:
                raise ValueError("HTTP response exceeds byte limit")
            body.extend(chunk)
        if length is not None and len(body) != int(length):
            raise ValueError("HTTP response length mismatch")
        return bytes(body)
    finally:
        response.close()
