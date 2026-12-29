from __future__ import annotations

import base64
import hashlib
import json
import math
import tempfile
import time
import urllib.parse
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from robinshood.core.http_body import BODY_LIMIT, read_limited
from robinshood.core.redaction import sensitive_name

# Only responses that are safe to replay. A POST is never cached, and a non-200
# is never stored — a 404 or a 500 is a fact about a moment, not a durable one.
CACHEABLE_METHODS = frozenset({"GET"})
CACHEABLE_STATUS = frozenset({200})

# Stripped before replay: the stored body is already decoded, so replaying the
# original encoding headers would make httpx try to decode it a second time.
_DROP_HEADERS = frozenset({"content-encoding", "content-length", "transfer-encoding"})


@dataclass
class CacheStats:
    """Mutable, shared with the transport so the runner can report — honestly —
    how much of a run came off disk instead of the network."""

    hits: int = 0
    misses: int = 0
    ages: list[float] = field(default_factory=list)

    @property
    def max_age_s(self) -> float | None:
        return max(self.ages) if self.ages else None


def cache_key(request: httpx.Request) -> str:
    """Query parameters are sorted so the same lookup expressed in a different
    parameter order is one cache entry, not two."""
    url = request.url
    query = urllib.parse.urlencode(
        sorted(
            urllib.parse.parse_qsl(url.query.decode(), keep_blank_values=True),
            key=lambda pair: pair[0],
        )
    )
    canonical = repr(
        (
            request.method,
            url.scheme,
            url.host,
            url.port,
            url.raw_path.split(b"?", 1)[0],
            query,
            sorted(request.headers.multi_items()),
        )
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


class CachingTransport(httpx.BaseTransport):
    """Replays previously-seen GET responses from disk.

    Entries are plain JSON files, deletable by hand — the same philosophy as the
    JSONL case store. Sits *outside* RetryTransport so a hit short-circuits
    before any retry logic runs.

    Opt-in: a ttl of 0 disables it entirely, which is the default everywhere.
    """

    def __init__(
        self,
        inner: httpx.BaseTransport,
        cache_dir: Path,
        ttl: float,
        stats: CacheStats | None = None,
    ):
        self._inner = inner
        self._dir = Path(cache_dir)
        self._ttl = ttl
        self.stats = stats if stats is not None else CacheStats()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if (
            self._ttl <= 0
            or request.method not in CACHEABLE_METHODS
            or request.url.username
            or request.url.password
            or any(sensitive_name(name) for name in request.headers)
            or any(sensitive_name(name) for name in request.url.params)
            or "cache-control" in request.headers
            or "pragma" in request.headers
        ):
            return self._inner.handle_request(request)

        path = self._dir / f"v2-{cache_key(request)}.json"
        limit = request.extensions.get(BODY_LIMIT)
        cached = self._load(path, limit)
        if cached is not None:
            entry, age = cached
            self.stats.hits += 1
            self.stats.ages.append(age)
            return httpx.Response(
                entry["status"],
                headers=entry["headers"],
                content=base64.b64decode(entry["body"]),
                request=request,
            )

        self.stats.misses += 1
        response = self._inner.handle_request(request)
        if (
            response.status_code not in CACHEABLE_STATUS
            or any(
                name in response.headers
                for name in ("vary", "set-cookie", "expires", "age", "pragma")
            )
            or "cache-control" in response.headers
        ):
            return response

        body = response.read() if limit is None else read_limited(response, limit)
        self._store(path, response, body)
        # The body was consumed to store it, so hand back a fresh response
        # rather than one the caller can no longer read.
        return httpx.Response(
            response.status_code,
            headers=self._replayable_headers(response),
            content=body,
            request=request,
        )

    def _load(self, path: Path, limit: int | None = None) -> tuple[dict, float] | None:
        try:
            if limit is None:
                entry = json.loads(path.read_text(encoding="utf-8"))
            else:
                # Allow the base64 envelope and 64 KiB for headers and metadata.
                budget = 4 * ((limit + 2) // 3) + 65536
                with path.open("rb") as stream:
                    data = stream.read(budget + 1)
                if len(data) > budget:
                    return None
                entry = json.loads(data.decode("utf-8"))
            if entry["status"] not in CACHEABLE_STATUS:
                return None
            if not isinstance(entry["headers"], list):
                return None
            headers = httpx.Headers(entry["headers"])
            if limit is not None and "content-encoding" in headers:
                # Stored bodies are already decoded. Never inflate a stale entry.
                return None
            body = base64.b64decode(entry["body"], validate=True)
            if limit is not None and len(body) > limit:
                return None
            age = time.time() - float(entry["stored_at"])
        except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
            return None
        if not math.isfinite(age) or not 0 <= age <= self._ttl:
            return None
        return entry, age

    @staticmethod
    def _replayable_headers(response: httpx.Response) -> list[tuple[str, str]]:
        return [(k, v) for k, v in response.headers.items() if k.lower() not in _DROP_HEADERS]

    def _store(self, path: Path, response: httpx.Response, body: bytes) -> None:
        entry = {
            "stored_at": time.time(),
            "status": response.status_code,
            "headers": self._replayable_headers(response),
            "body": base64.b64encode(body).decode("ascii"),
        }
        tmp = None
        try:
            self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", dir=self._dir, delete=False) as fh:
                tmp = Path(fh.name)
                json.dump(entry, fh)
            tmp.replace(path)
        except OSError:
            if tmp is not None:
                with suppress(OSError):
                    tmp.unlink(missing_ok=True)

    def close(self) -> None:
        self._inner.close()
