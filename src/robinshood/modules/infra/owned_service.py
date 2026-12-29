"""One approved HTTPS observation on a configured service."""

from __future__ import annotations

import re
from datetime import datetime
from email.utils import parsedate_to_datetime

import httpx

from robinshood.core.detect import OWNED_DOMAIN_ENV, validate_run_target
from robinshood.core.http_body import BODY_LIMIT
from robinshood.core.types import Finding, ModuleOption, ModuleSpec, RunContext

_PATHS = {"site": "/", "security_txt": "/.well-known/security.txt"}

MODULE = ModuleSpec(
    name="owned_service",
    category="infra",
    description="Active HTTPS status and certificate dates on one configured owned domain.",
    consumes="owned",
    produces=("https_status", "tls_expiry"),
    passive=False,
    http_timeout=10.0,
    requires_config=(OWNED_DOMAIN_ENV,),
    options=(
        ModuleOption(
            "endpoint",
            "HEAD the site root or the security.txt policy path without following redirects.",
            kind="choice",
            default="site",
            choices=tuple(_PATHS),
        ),
    ),
)


def _peer_date(value: str) -> datetime:
    # Check the OpenSSL GMT form before calendar validation. Converting
    # straight to epoch seconds can silently roll February 30 into March.
    if not re.fullmatch(
        r"[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4} GMT", value
    ):
        raise ValueError("invalid TLS date format")
    return parsedate_to_datetime(value)


def _dates(response: httpx.Response) -> tuple[str, str] | None:
    """Use only the verified connection, if its transport exposes the peer."""
    stream = response.extensions.get("network_stream")
    tls = stream.get_extra_info("ssl_object") if stream is not None else None
    cert = tls.getpeercert() if tls is not None else None
    if not cert:
        return None
    try:
        start, end = _peer_date(cert["notBefore"]), _peer_date(cert["notAfter"])
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        raise ValueError("invalid TLS validity dates") from exc
    if start >= end:
        raise ValueError("invalid TLS validity interval")
    return start.strftime("%Y-%m-%dT%H:%M:%SZ"), end.strftime("%Y-%m-%dT%H:%M:%SZ")


def run(target: str, ctx: RunContext) -> list[Finding]:
    validate_run_target(target, MODULE.consumes, ctx.env)
    endpoint = ctx.option("endpoint", "site")
    if endpoint not in _PATHS:
        raise ValueError("unsupported service endpoint")
    url = "https://" + target.removeprefix("owned:") + _PATHS[endpoint]
    # Close even transient responses unread. HEAD's Content-Length can
    # describe a large GET representation that we never request.
    with ctx.http.stream(
        "HEAD",
        url,
        follow_redirects=False,
        headers={"Cache-Control": "no-cache"},
        extensions={BODY_LIMIT: 0},
    ) as response:
        status = response.status_code
        if not response.is_success and not (endpoint == "security_txt" and status == 404):
            raise ValueError(f"owned service returned HTTP {status}")
        dates = _dates(response)
        findings = [
            Finding(
                "https_status",
                str(status),
                MODULE.name,
                target,
                source_url=url,
                raw={
                    "hsts_present": "strict-transport-security" in response.headers,
                    "tls_dates_available": dates is not None,
                },
            )
        ]
        if dates:
            findings.append(
                Finding(
                    "tls_expiry",
                    dates[1],
                    MODULE.name,
                    target,
                    source_url=url,
                    raw={"valid_from": dates[0]},
                )
            )
        return findings
