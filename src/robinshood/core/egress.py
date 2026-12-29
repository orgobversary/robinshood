from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace

import httpx

from robinshood.core.redaction import error_summary, redact


# Duplicated from core/types.py rather than imported, to avoid a circular
# import: types.py needs EgressLog for RunContext's type hint, and this is a
# one-line format shared by both, same precedent as core/cache.py's CacheStats
# not depending on types.py either.
def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _redact_url(url: httpx.URL) -> str:
    return redact(str(url))


@dataclass(frozen=True)
class ContactEvent:
    """One outbound point of contact — a receipt of what robinshood actually
    put on the wire, from the outside looking in. Never records header
    contents (where every module's API key actually lives), only what a
    passive observer of the connection itself could have seen."""

    timestamp: str
    module: str
    kind: str  # "http" or "cli"
    destination: str  # redacted URL for http, binary name for cli
    proxy: str | None = None
    user_agent: str | None = None
    tor_rotated: bool = False
    status: str = "ok"  # "ok", "error", or an HTTP status code as a string
    error: str | None = None


class EgressLog:
    """Receipts and attribution for one module execution."""

    def __init__(self) -> None:
        self.secrets: tuple[str, ...] = ()
        self.events: list[ContactEvent] = []
        self.current_module: str = ""
        self.current_tor_rotated: bool = False

    def record(self, event: ContactEvent) -> None:
        self.events.append(
            replace(
                event,
                destination=redact(event.destination, self.secrets),
                proxy=redact(event.proxy, self.secrets) if event.proxy else None,
                error=redact(event.error, self.secrets) if event.error else None,
                user_agent=redact(event.user_agent, self.secrets) if event.user_agent else None,
            )
        )


class EgressLoggingTransport(httpx.BaseTransport):
    """Wraps the innermost transport (before retry) so every actual attempt —
    including each retry — gets its own receipt. A cache hit never reaches
    this far, which is correct: nothing left the machine, so there is nothing
    to log. Composition: CachingTransport(RetryTransport(EgressLoggingTransport(
    HTTPTransport)))."""

    def __init__(
        self,
        inner: httpx.BaseTransport,
        log: EgressLog,
        proxy: str | None,
        user_agent: str | None,
    ):
        self._inner = inner
        self._log = log
        self._proxy = proxy
        self._user_agent = user_agent

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        try:
            response = self._inner.handle_request(request)
        except Exception as exc:  # noqa: BLE001 - a failed attempt is still a receipt, re-raised after logging
            self._log.record(
                ContactEvent(
                    timestamp=utc_now(),
                    module=self._log.current_module,
                    kind="http",
                    destination=_redact_url(request.url),
                    proxy=self._proxy,
                    user_agent=self._user_agent,
                    tor_rotated=self._log.current_tor_rotated,
                    status="error",
                    error=error_summary(exc),
                )
            )
            raise
        self._log.record(
            ContactEvent(
                timestamp=utc_now(),
                module=self._log.current_module,
                kind="http",
                destination=_redact_url(request.url),
                proxy=self._proxy,
                user_agent=self._user_agent,
                tor_rotated=self._log.current_tor_rotated,
                status=str(response.status_code),
            )
        )
        return response

    def close(self) -> None:
        self._inner.close()


def logged_exec(
    exec_fn: Callable[..., str],
    log: EgressLog,
    proxy: str | None,
) -> Callable[..., str]:
    """Wraps ctx.exec the same way EgressLoggingTransport wraps ctx.http.
    robinshood cannot see what a CLI tool contacts internally — subfinder's
    own HTTP calls happen inside its own process — so this can only honestly
    record that the binary was invoked, not each of its own contacts."""

    def wrapped(argv: list[str], timeout: float | None = None, cwd: str | None = None) -> str:
        try:
            result = exec_fn(argv, timeout=timeout, cwd=cwd)
        except Exception as exc:  # noqa: BLE001 - logged, then re-raised unchanged
            log.record(
                ContactEvent(
                    timestamp=utc_now(),
                    module=log.current_module,
                    kind="cli",
                    destination=argv[0],
                    proxy=proxy,
                    tor_rotated=log.current_tor_rotated,
                    status="error",
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
            raise
        log.record(
            ContactEvent(
                timestamp=utc_now(),
                module=log.current_module,
                kind="cli",
                destination=argv[0],
                proxy=proxy,
                tor_rotated=log.current_tor_rotated,
                status="ok",
            )
        )
        return result

    return wrapped


def contact_asdict(event: ContactEvent) -> dict:
    return asdict(event)
