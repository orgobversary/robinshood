from __future__ import annotations

import re

from robinshood.core.types import Finding, ModuleOption, ModuleSpec, RunContext
from robinshood.modules.archive import archive_json, archive_url, capture_time, validate_status

_COLLAPSE = ("digest", "urlkey", "timestamp", "none")
_FIELDS = ("timestamp", "original", "statuscode", "mimetype", "digest")

MODULE = ModuleSpec(
    name="wayback_cdx",
    category="archive",
    description="Query the Internet Archive's CDX index for historical snapshots of a domain.",
    consumes="domain",
    produces=("archived_url",),
    passive=True,
    http_timeout=15.0,
    source_url="https://web.archive.org/cdx/search/cdx",
    options=(
        ModuleOption(
            name="limit",
            description="Maximum number of CDX rows to request.",
            kind="int",
            default=50,
            minimum=1,
            maximum=10000,
        ),
        ModuleOption(
            name="collapse",
            description="CDX field used to collapse duplicate snapshots; 'none' disables collapse.",
            kind="choice",
            default="digest",
            choices=_COLLAPSE,
        ),
    ),
)


def validate_options(options: dict) -> None:
    limit = options.get("limit", 50)
    if type(limit) is not int or not 1 <= limit <= 10000:
        raise ValueError("invalid Wayback limit")
    if options.get("collapse", "digest") not in _COLLAPSE:
        raise ValueError("invalid Wayback collapse")


def run(target: str, ctx: RunContext) -> list[Finding]:
    limit = ctx.option("limit", 50)
    params = {
        "url": f"{target}/*",
        "output": "json",
        "fl": ",".join(_FIELDS),
        "limit": str(limit),
    }
    collapse = ctx.option("collapse", "digest")
    if collapse != "none":
        params["collapse"] = collapse
    rows, source = archive_json(ctx, MODULE.source_url, params, 8 * 1024 * 1024)
    if not isinstance(rows, list) or len(rows) > limit + 1:
        raise ValueError("invalid or oversized Wayback CDX result")
    if not rows:
        return []
    header, *body = rows
    if (
        not isinstance(header, list)
        or len(header) not in (4, 5)
        or not all(isinstance(k, str) for k in header)
        or set(header) != set(_FIELDS[: len(header)])
    ):
        raise ValueError("invalid Wayback CDX header")

    records = []
    for row in body:
        if (
            not isinstance(row, list)
            or len(header) != len(row)
            or not all(isinstance(v, str) for v in row)
        ):
            raise ValueError("invalid Wayback CDX row")
        values = dict(zip(header, row, strict=True))
        record = {field: values[field] for field in _FIELDS if field in values}
        record["captured_at"] = capture_time(record["timestamp"])
        archive_url(record["original"], target)
        validate_status(record["statuscode"])
        mime = record["mimetype"]
        if not 1 <= len(mime) <= 256 or not mime.isprintable():
            raise ValueError("invalid Wayback MIME type")
        if not re.fullmatch(r"[a-zA-Z0-9:/+=_.-]{1,128}", record.get("digest", "-")):
            raise ValueError("invalid Wayback digest")
        records.append(record)
    records.sort(key=lambda record: tuple(record.get(field, "") for field in _FIELDS))
    return [
        Finding(
            "archived_url", record["original"], MODULE.name, target, source_url=source, raw=record
        )
        for record in records
    ]
