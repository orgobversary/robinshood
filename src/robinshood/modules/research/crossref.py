"""One Crossref work or member. Do not traverse links or retain contributor lists."""

from __future__ import annotations

import json
from datetime import date

from robinshood.core.detect import parse_crossref_target
from robinshood.core.http_body import BODY_LIMIT, read_limited
from robinshood.core.types import Finding, ModuleSpec, RunContext

MODULE = ModuleSpec(
    name="crossref_metadata",
    category="research",
    description="Public metadata for doi:10.NNNN/SUFFIX or crossref:member/ID.",
    consumes="crossref",
    produces=("publication", "publishing_organization"),
    passive=True,
    source_url="https://api.crossref.org/",
    http_timeout=15.0,
)
_MAX_BYTES = 2 * 1024 * 1024


def _text(value: object, limit: int) -> str:
    if (
        not isinstance(value, str)
        or len(value) > limit
        or not value.strip()
        or not value.isprintable()
    ):
        raise ValueError("invalid Crossref text field")
    return value.strip()


def _issued(field: object) -> str:
    parts = field.get("date-parts") if isinstance(field, dict) else None
    if (
        not isinstance(parts, list)
        or len(parts) != 1
        or not isinstance(parts[0], list)
        or not 1 <= len(parts[0]) <= 3
        or not all(type(n) is int for n in parts[0])
    ):
        raise ValueError("invalid Crossref date parts")
    values = parts[0]
    # Validate the calendar, retaining only the precision the provider supplied.
    try:
        day = date(*(values + [1] * (3 - len(values))))
    except (ValueError, OverflowError):
        raise ValueError("invalid Crossref issue date") from None
    return day.isoformat()[: (4, 7, 10)[len(values) - 1]]


def _work(record: dict, doi: str) -> dict:
    returned = record.get("DOI")
    if not isinstance(returned, str) or not returned.isascii() or returned.lower() != doi:
        raise ValueError("Crossref DOI does not match the request")
    raw = {"type": _text(record.get("type"), 80)}
    titles = record.get("title", [])
    if not isinstance(titles, list):
        raise ValueError("invalid Crossref titles")
    if titles:
        raw["title"] = _text(titles[0], 1024)
    if "publisher" in record:
        raw["publisher"] = _text(record["publisher"], 512)
    if "issued" in record:
        raw["issued"] = _issued(record["issued"])
    return raw


def _member(record: dict, identifier: str) -> dict:
    if type(record.get("id")) is not int or record["id"] != int(identifier):
        raise ValueError("Crossref member does not match the request")
    raw: dict[str, str | int] = {"primary_name": _text(record.get("primary-name"), 512)}
    counts = record.get("counts", {})
    if not isinstance(counts, dict):
        raise ValueError("invalid Crossref counts")
    if "total-dois" in counts:
        total = counts["total-dois"]
        if type(total) is not int or not 0 <= total < 2**63:
            raise ValueError("invalid Crossref DOI count")
        raw["total_dois"] = total
    return raw


def run(target: str, ctx: RunContext) -> list[Finding]:
    kind, identifier = parse_crossref_target(target)
    url = f"{MODULE.source_url}{kind}s/{identifier}"
    with ctx.http.stream(
        "GET",
        url,
        follow_redirects=False,
        headers={"Accept": "application/json", "Accept-Encoding": "identity"},
        extensions={BODY_LIMIT: _MAX_BYTES},
    ) as response:
        if response.status_code == 404:
            return []
        if response.status_code == 429:
            raise RuntimeError("Crossref rate limit (HTTP 429)")
        if response.status_code != 200:
            raise RuntimeError(f"unexpected Crossref HTTP status {response.status_code}")
        body = read_limited(response, _MAX_BYTES)
    try:
        payload = json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ValueError("invalid Crossref JSON") from None
    if (
        not isinstance(payload, dict)
        or payload.get("status") != "ok"
        or payload.get("message-type") != kind
        or not isinstance(payload.get("message"), dict)
    ):
        raise ValueError("invalid Crossref response")
    if kind == "work":
        raw = _work(payload["message"], identifier)
        finding_type = "publication"
    else:
        raw = _member(payload["message"], identifier)
        finding_type = "publishing_organization"
    return [Finding(finding_type, target.lower(), MODULE.name, target, source_url=url, raw=raw)]
