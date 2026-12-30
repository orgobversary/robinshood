"""A bounded, read-only projection of verified case records."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

from robinshood.core.case_verifier import case_directory, is_utc_timestamp, scan_case
from robinshood.core.redaction import redact

_MAX_BYTES = 16 * 1024 * 1024
_MAX_LINE = 1024 * 1024
_MAX_ROWS = 50_000
_FILES = ("evidence.jsonl", "findings.jsonl", "contacts.jsonl", "labels.jsonl")


@dataclass(frozen=True)
class Run:
    run_id: str | None
    schema_version: str | None
    outcome: str
    cached: bool | None
    line: int
    module: str | None
    target: str | None
    finished_at: str | None
    max_cache_age_s: float | None
    source: str | None
    options_digest: bytes


@dataclass(frozen=True)
class Observation:
    line: int
    run_id: str | None
    module: str | None
    finding_type: str | None
    value: str | None
    observed_at: str | None
    source_host: str | None
    target: str | None
    metadata: str


@dataclass(frozen=True)
class Snapshot:
    runs: tuple[Run, ...]
    findings: tuple[Observation, ...]
    legacy_rows: int


def _state(directory: Path) -> dict[str, tuple[int, int, int, int]]:
    state = {}
    for name in (*_FILES, ".lock", ".pending-run", ".pending-prune"):
        try:
            info = (directory / name).lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{name} must be a regular file")
        state[name] = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    if sum(item[2] for item in state.values()) > _MAX_BYTES:
        raise ValueError("case exceeds the analysis byte limit")
    return state


def _unique(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _nonfinite(_: str) -> None:
    raise ValueError("non-finite JSON number")


def _text(row: dict, key: str) -> str | None:
    value = row.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or len(value.encode("utf-8")) > 65_536:
        raise ValueError("expected bounded text")
    return redact(value)


def _host(url: str | None) -> str | None:
    if not url:
        return None
    try:
        parts = urlsplit(url)
        return parts.hostname if parts.scheme in ("http", "https") else None
    except ValueError:
        return None


def _run(row: dict, run_id: str | None, line: int) -> Run:
    outcome = "unknown"
    if row.get("ok") is False:
        outcome = "failed"
    elif row.get("ok") is True and run_id:
        outcome = "positive" if row.get("finding_count") else "empty"
    cached = row.get("cached")
    current = row.get("schema_version") == "1.0"
    # Compare canonical option sets without retaining their individual values.
    options = json.dumps(row.get("options"), sort_keys=True, allow_nan=False) if current else ""
    return Run(
        run_id,
        row.get("schema_version"),
        outcome,
        cached if isinstance(cached, bool) else None,
        line,
        _text(row, "module") if current else None,
        _text(row, "target") if current else None,
        row.get("finished_at") if current else None,
        row.get("max_cache_age_s") if current else None,
        _text(row, "source") if current else None,
        hashlib.sha256(options.encode()).digest(),
    )


def _metadata(row: dict, fields: Mapping[str, tuple[str, ...]] | None) -> str:
    raw = row.get("raw")
    if not fields or not isinstance(raw, dict):
        return "{}"
    keys = fields.get(row.get("module", ""), ())
    return json.dumps({k: raw[k] for k in keys if k in raw}, sort_keys=True, allow_nan=False)


def read_snapshot(
    root: Path, slug: str, *, fields: Mapping[str, tuple[str, ...]] | None = None
) -> Snapshot:
    """Project the very rows being checked. Never reopen them after verification."""
    runs: list[Run] = []
    findings: list[Observation] = []
    count = size = 0

    def records(path: Path, _issues: list[str]) -> Iterator[tuple[str, dict]]:
        nonlocal count, size
        if path.name not in before:
            return
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or (info.st_dev, info.st_ino) != before[path.name][:2]
            ):
                raise ValueError("case input changed before reading")
            for line, data in enumerate(iter(lambda: stream.readline(_MAX_LINE + 1), b""), 1):
                size += len(data)
                count += 1
                if size > _MAX_BYTES or count > _MAX_ROWS or len(data) > _MAX_LINE:
                    raise ValueError("case exceeds an analysis size limit")
                if not data.strip():
                    continue
                location = f"{path.name}:{line}"
                try:
                    row = json.loads(
                        data.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_nonfinite
                    )
                    if not isinstance(row, dict):
                        raise ValueError("expected a JSON object")
                    yield location, row
                    if path.name not in ("evidence.jsonl", "findings.jsonl"):
                        continue
                    run_id = str(UUID(row["run_id"])) if "run_id" in row else None
                    if path.name == "evidence.jsonl":
                        runs.append(_run(row, run_id, line))
                    else:
                        timestamp = _text(row, "timestamp")
                        findings.append(
                            Observation(
                                line,
                                run_id,
                                _text(row, "module"),
                                _text(row, "type"),
                                _text(row, "value"),
                                timestamp if is_utc_timestamp(timestamp) else None,
                                _host(_text(row, "source_url")),
                                _text(row, "target") if fields else None,
                                _metadata(row, fields),
                            )
                        )
                except (ValueError, TypeError, AttributeError, RecursionError) as exc:
                    raise ValueError(f"{location} cannot be analyzed") from exc

    if Path(os.path.realpath(root, strict=True)) != root.absolute():
        raise ValueError("use a direct case root without links or parent traversal")
    with case_directory(root, slug, wait=False) as directory:
        before = _state(directory)
        issues, legacy = scan_case(directory, records)
        if issues:
            raise ValueError("case verification failed, run verify-case for details")
        if _state(directory) != before:
            raise ValueError("case changed during analysis")
    return Snapshot(tuple(runs), tuple(findings), len(legacy))
