from __future__ import annotations

import re
from urllib.parse import urlsplit

from robinshood.core.redaction import redact
from robinshood.core.types import Finding, ModuleSpec, RunContext
from robinshood.modules.archive import archive_json, archive_url, capture_time, validate_status

MODULE = ModuleSpec(
    name="wayback_available",
    category="archive",
    description="Check whether a specific URL has an archived Wayback Machine snapshot.",
    consumes="url",
    produces=("archived_url",),
    passive=True,
    source_url="https://archive.org/wayback/available",
    http_timeout=15.0,
)


def run(target: str, ctx: RunContext) -> list[Finding]:
    if len(target) > 4096 or not target.isprintable() or redact(target) != target:
        raise ValueError("expected a bounded public Wayback URL without credentials")
    data, source = archive_json(ctx, MODULE.source_url, {"url": target}, 64 * 1024)
    if not isinstance(data, dict) or not isinstance(data.get("archived_snapshots"), dict):
        raise ValueError("expected Wayback archived_snapshots")
    snapshots = data["archived_snapshots"]
    if "closest" not in snapshots:
        return []
    snapshot = snapshots["closest"]
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("available"), bool):
        raise ValueError("invalid Wayback closest snapshot")
    if not snapshot["available"]:
        return []
    url = archive_url(snapshot.get("url"), "web.archive.org")
    path = urlsplit(url).path
    if not path.startswith("/web/"):
        raise ValueError("invalid Wayback snapshot path")
    timestamp, status = snapshot.get("timestamp"), snapshot.get("status")
    if status is not None:
        validate_status(status)
    raw = {"timestamp": timestamp, "status": status}
    stamp, _, original = path.removeprefix("/web/").partition("/")
    if stamp != timestamp or not original:
        raise ValueError("inconsistent Wayback snapshot time or path")
    # Preserve year-only observations without inventing a precise capture time.
    year_only = re.fullmatch(r"[1-9][0-9]{3}", stamp)
    if not year_only:
        raw["captured_at"] = capture_time(timestamp)
    # Year-only paths may end in an opaque identifier instead of a URL.
    if not year_only or not original.isalnum():
        archive_url(original, urlsplit(target).hostname or "")
    return [Finding("archived_url", url, MODULE.name, target, source_url=source, raw=raw)]
