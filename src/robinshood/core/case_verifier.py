"""Inspect persisted case records without opening a recovery-capable Case."""

from __future__ import annotations

import fcntl
import json
import math
import os
import stat
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from uuid import UUID

from robinshood.core.case import slugify


def _rows(path: Path, issues: list[str]) -> Iterator[tuple[str, dict]]:
    try:
        stream = path.open("rb")
    except FileNotFoundError:
        return
    with stream:
        for number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            location = f"{path.name}:{number}"
            try:
                row = json.loads(line.decode("utf-8"))
            except (ValueError, RecursionError):
                issues.append(f"{location}: malformed JSONL")
                continue
            if not isinstance(row, dict):
                issues.append(f"{location}: malformed JSONL (expected an object)")
                continue
            yield location, row


def _run_id(row: dict, location: str, issues: list[str]) -> str | None:
    value = row.get("run_id")
    if "run_id" not in row and "schema_version" not in row:
        return None
    if isinstance(value, str):
        try:
            return str(UUID(value))
        except ValueError:
            pass
    issues.append(f"{location}: invalid or missing run_id (expected a UUID)")
    return None


def is_utc_timestamp(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 20:
        return False
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return parsed.isoformat() + "Z" == value


def _nonnegative_number(value: object) -> bool:
    if type(value) is int:
        return value >= 0
    return isinstance(value, float) and math.isfinite(value) and value >= 0


def _receipt_issues(row: dict) -> Iterator[str]:
    """Check the 1.0 writer contract after validating the run ID and count."""
    for field in ("tool_version", "module", "target"):
        value = row.get(field)
        if not isinstance(value, str) or not value.strip():
            yield f"invalid or missing {field}"
    if not isinstance(row.get("source"), str):
        yield "invalid or missing source"
    for field in ("timestamp", "started_at", "finished_at"):
        if not is_utc_timestamp(row.get(field)):
            yield f"invalid or missing {field} (expected UTC seconds)"
    if not _nonnegative_number(row.get("duration_ms")):
        yield "invalid or missing duration_ms"
    if not isinstance(row.get("options"), dict):
        yield "invalid or missing options"

    ok = row.get("ok")
    status = row.get("status")
    if not isinstance(ok, bool):
        yield "invalid or missing ok"
    if status not in ("success", "failure"):
        yield "invalid or missing status"
    elif isinstance(ok, bool) and ok != (status == "success"):
        yield "status disagrees with ok"
    error = row.get("error")
    if "error" not in row or (error is not None and not isinstance(error, str)):
        yield "invalid or missing error"
    elif ok is True and error is not None:
        yield "successful run has an error"

    cached = row.get("cached")
    hits = row.get("cached_responses")
    if not isinstance(cached, bool):
        yield "invalid or missing cached"
    if type(hits) is not int or hits < 0:
        yield "invalid or missing cached_responses"
    elif isinstance(cached, bool) and cached != bool(hits):
        yield "cached disagrees with cached_responses"
    age = row.get("max_cache_age_s")
    if "max_cache_age_s" not in row or (age is not None and not _nonnegative_number(age)):
        yield "invalid or missing max_cache_age_s"
    elif cached is False and age is not None:
        yield "uncached run has a max_cache_age_s"


def scan_case(
    directory: Path,
    read_rows: Callable[[Path, list[str]], Iterator[tuple[str, dict]]] = _rows,
) -> tuple[list[str], list[str]]:
    """Check records while the caller holds the case's read lock."""
    issues = [
        f"{marker}: pending {operation}; verification incomplete"
        for marker, operation in (
            (".pending-run", "recovery journal"),
            (".pending-prune", "retention operation"),
        )
        if (directory / marker).exists() or (directory / marker).is_symlink()
    ]
    legacy: list[str] = []
    if issues:
        return issues, legacy

    evidence: dict[str, tuple[str, int | None]] = {}
    duplicates: set[str] = set()
    for location, row in read_rows(directory / "evidence.jsonl", issues):
        if "schema_version" in row and row["schema_version"] != "1.0":
            issues.append(f"{location}: unsupported evidence schema_version")
        run_id = _run_id(row, location, issues)
        if run_id is None:
            if "run_id" not in row and "schema_version" not in row:
                legacy.append(location)
            continue
        count = row.get("finding_count")
        if type(count) is not int or count < 0:
            issues.append(f"{location}: invalid finding_count (expected a non-negative integer)")
            count = None
        elif row.get("schema_version") == "1.0":
            issues.extend(f"{location}: {issue}" for issue in _receipt_issues(row))
        if run_id in evidence:
            first_location, _ = evidence[run_id]
            issues.append(
                f"{location}: duplicate evidence run_id {run_id} (first at {first_location})"
            )
            duplicates.add(run_id)
        else:
            evidence[run_id] = (location, count)

    observed: Counter[str] = Counter()
    for filename, kind in (("findings.jsonl", "finding"), ("contacts.jsonl", "contact")):
        for location, row in read_rows(directory / filename, issues):
            run_id = _run_id(row, location, issues)
            if run_id is None:
                if "run_id" not in row and "schema_version" not in row:
                    legacy.append(location)
            elif run_id not in evidence:
                issues.append(f"{location}: orphan {kind} for run_id {run_id}")
            elif kind == "finding":
                observed[run_id] += 1

    for run_id, (location, expected) in evidence.items():
        if run_id not in duplicates and expected is not None and observed[run_id] != expected:
            issues.append(
                f"{location}: finding count mismatch for run_id {run_id} "
                f"(expected {expected}, found {observed[run_id]})"
            )
    for _ in read_rows(directory / "labels.jsonl", issues):
        pass
    return issues, legacy


@contextmanager
def case_directory(root: Path, slug: str, *, wait: bool = True) -> Iterator[Path]:
    """Share an existing lock without creating files or performing recovery."""
    if slug != slugify(slug):
        raise ValueError("Provide the exact case directory slug")
    directory = root / slug
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"No case directory named {slug!r}")

    try:
        fd = os.open(directory / ".lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        # Legacy cases may have no lock inode. Do not create one to inspect them.
        yield directory
        return
    with os.fdopen(fd, "rb") as lock:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("expected a regular case lock")
        fcntl.flock(lock, fcntl.LOCK_SH if wait else fcntl.LOCK_SH | fcntl.LOCK_NB)
        yield directory


def verify_case(root: Path, slug: str) -> tuple[list[str], list[str]]:
    """Return integrity issues and legacy row locations for an existing case."""
    with case_directory(root, slug) as directory:
        return scan_case(directory)
