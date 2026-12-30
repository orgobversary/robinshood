"""Compare two explicitly selected historical receipts without collection."""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from uuid import UUID

from robinshood.core.documents import DOCUMENT_MODULE
from robinshood.core.snapshot import Observation, Run, Snapshot, read_snapshot

_FIELDS = {
    "wayback_cdx": ("timestamp", "digest", "statuscode", "mimetype"),
    "wayback_available": ("timestamp", "status"),
    "owned_service": ("hsts_present", "tls_dates_available", "valid_from"),
    "software_pypi": ("release", "sha256", "size", "yanked", "requires_python"),
    "crossref_metadata": ("issued", "title", "publisher", "type", "primary_name", "total_dois"),
    "dns_doh": ("name", "type"),
    DOCUMENT_MODULE: ("format", "size_bytes"),
}
_Key = tuple[str, str, str]


def _select(snapshot: Snapshot, run_id: str) -> tuple[Run, dict[_Key, list[Observation]]]:
    run = next((r for r in snapshot.runs if r.run_id == run_id), None)
    if run is None or run.schema_version != "1.0" or run.outcome not in ("positive", "empty"):
        raise ValueError("select a successful schema 1.0 run from each case")
    groups: dict[_Key, list[Observation]] = defaultdict(list)
    for f in snapshot.findings:
        if f.run_id != run_id:
            continue
        if (
            not f.finding_type
            or f.value is None
            or f.target != run.target
            or f.module != run.module
        ):
            raise ValueError(f"incomplete or inconsistent finding at findings.jsonl:{f.line}")
        if run.module == DOCUMENT_MODULE and (
            f.finding_type != DOCUMENT_MODULE
            or not re.fullmatch("[a-f0-9]{64}", f.value)
            or run.target != "sha256:" + f.value
        ):
            raise ValueError("expected a document digest matching the receipt")
        groups[(f.finding_type, f.value, f.source_host or "")].append(f)
    if run.module == DOCUMENT_MODULE and (
        run.source != "local" or sum(map(len, groups.values())) != 1
    ):
        raise ValueError("expected exactly one local document digest")
    return run, groups


def _digests(items: list[Observation]) -> dict[str, set[str]]:
    """Only compare known CDX digests at a specific original capture time."""
    digests: dict[str, set[str]] = defaultdict(set)
    for item in items:
        fields = json.loads(item.metadata)
        stamp, digest = fields.get("timestamp"), fields.get("digest")
        if (
            isinstance(stamp, str)
            and re.fullmatch("[0-9]{14}", stamp)
            and isinstance(digest, str)
            and digest not in ("-", "REDACTED")
            and re.fullmatch(r"[a-zA-Z0-9:/+=_.-]{1,128}", digest)
        ):
            try:
                datetime.strptime(stamp, "%Y%m%d%H%M%S")
            except ValueError:
                continue
            digests[stamp].add(digest)
    return digests


def _reference(case: str, run: Run) -> dict:
    return {
        "case": case,
        "evidence_line": run.line,
        "run_id": run.run_id,
        "finished_at": run.finished_at,
        "outcome": run.outcome,
        "cached": run.cached,
        "max_cache_age_s": run.max_cache_age_s,
    }


def compare_runs(
    root: Path,
    case: str,
    before: str,
    after: str,
    *,
    after_case: str | None = None,
    limit: int = 100,
) -> dict:
    if not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")
    before, after = str(UUID(before)), str(UUID(after))
    if before == after:
        raise ValueError("select two distinct run IDs")
    other = after_case if after_case is not None else case
    left = read_snapshot(root, case, fields=_FIELDS)
    first, a = _select(left, before)
    last, b = _select(left if case == other else read_snapshot(root, other, fields=_FIELDS), after)
    if (
        first.module != last.module
        or first.source != last.source
        or first.options_digest != last.options_digest
        or (first.module != DOCUMENT_MODULE and first.target != last.target)
    ):
        raise ValueError("runs must match in module, target, source and options")
    if not first.finished_at or not last.finished_at or first.finished_at > last.finished_at:
        raise ValueError("select runs in finish-time order")
    elapsed = datetime.strptime(last.finished_at, "%Y-%m-%dT%H:%M:%SZ") - datetime.strptime(
        first.finished_at, "%Y-%m-%dT%H:%M:%SZ"
    )

    changes: list[dict] = []
    conflicts = 0
    counts = {"added": 0, "removed": 0, "changed": 0, "unchanged": 0}
    for key in sorted(a.keys() | b.keys()):
        old, new = a.get(key, []), b.get(key, [])
        old_meta = Counter(f.metadata for f in old)
        new_meta = Counter(f.metadata for f in new)
        if old_meta == new_meta:
            counts["unchanged"] += 1
            continue
        change = "changed" if old and new else "removed" if old else "added"
        counts[change] += 1
        conflict = False
        if first.module == "wayback_cdx" and key[0] == "archived_url" and old and new:
            x, y = _digests(old), _digests(new)
            conflict = any(x[t] != y[t] for t in x.keys() & y.keys())
            conflicts += int(conflict)
        if len(changes) >= limit:
            continue
        # A proportional repetition changes the count alone. Cross multiply
        # to compare proportions without introducing rounding.
        different_mix = any(
            old_meta[k] * len(new) != new_meta[k] * len(old)
            for k in old_meta.keys() | new_meta.keys()
        )
        changes.append(
            {
                "finding_type": key[0],
                "value": key[1],
                "source_host": key[2] or None,
                "change": change,
                "before_lines": [f.line for f in old],
                "after_lines": [f.line for f in new],
                "metadata_changed": different_mix,
                "digest_conflict": conflict,
            }
        )
    return {
        "before": _reference(case, first),
        "after": _reference(other, last),
        "module": first.module,
        "elapsed_seconds": int(elapsed.total_seconds()),
        "counts": counts,
        "digest_conflicts": conflicts,
        "changes": changes,
        "omitted": sum(counts.values()) - counts["unchanged"] - len(changes),
    }
