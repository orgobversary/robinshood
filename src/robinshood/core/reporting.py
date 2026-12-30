"""Standalone reports of recorded evidence links. No pivoting or collection."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from html import escape
from pathlib import Path

from robinshood.core.export import new_export
from robinshood.core.snapshot import Observation, Run, Snapshot, read_snapshot

_MAX_OUTPUT = 64 * 1024 * 1024
# Display controls, direction overrides and invalid XML scalars as visible escapes.
_UNSAFE = re.compile(
    r"[\\\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ufffe\uffff]"
)
_MARKUP = str.maketrans({c: f"\\u{ord(c):04x}" for c in '`|[]<>"'})


def _visible(value: str) -> str:
    return _UNSAFE.sub(lambda m: f"\\u{ord(m[0]):04x}", value)


def _linked(snapshot: Snapshot) -> Iterator[tuple[Observation, Run | None]]:
    parents = {r.run_id: r for r in snapshot.runs if r.run_id is not None}
    for item in snapshot.findings:
        # The verifier already rejected duplicate and orphan UUIDs.
        run = parents[item.run_id] if item.run_id is not None else None
        if run and run.module is not None and item.module not in (None, run.module):
            raise ValueError(f"inconsistent module at findings.jsonl:{item.line}")
        yield item, run


def _cache(run: Run) -> str | None:
    return None if run.cached is None else str(run.cached).lower()


def _row(*values: str | None) -> str:
    def cell(value: str | None) -> str:
        if value is None:
            return "—"
        return f'`"{_visible(value).translate(_MARKUP)}"`'

    return "| " + " | ".join(map(cell, values)) + " |"


def _markdown(slug: str, snapshot: Snapshot) -> Iterator[str]:
    counts = Counter(run.outcome for run in snapshot.runs)
    cached = sum(run.cached is True for run in snapshot.runs)
    yield f"# Case report — {slug}\n"
    yield f"{len(snapshot.runs)} runs, {len(snapshot.findings)} findings\n"
    yield (
        f"{counts['positive']} positive, {counts['empty']} empty, {counts['failed']} failed, "
        f"{counts['unknown']} unknown, {cached} with cache hits\n"
    )
    yield "## Runs\n"
    yield "| Receipt | Run ID | Module | Outcome | Cached | Finished (UTC) |"
    yield "| --- | --- | --- | --- | --- | --- |"
    for run in snapshot.runs:
        yield _row(
            f"evidence.jsonl:{run.line}",
            run.run_id,
            run.module,
            run.outcome,
            _cache(run),
            run.finished_at,
        )
    yield "\n## Findings\n"
    yield "| Finding | Receipt | Module | Type | Value | Source host | Observed (UTC) |"
    yield "| --- | --- | --- | --- | --- | --- | --- |"
    for item, parent in _linked(snapshot):
        yield _row(
            f"findings.jsonl:{item.line}",
            f"evidence.jsonl:{parent.line}" if parent else "unlinked",
            item.module,
            item.finding_type,
            item.value,
            item.source_host,
            item.observed_at,
        )


def _node(identifier: str, **fields: str | None) -> str:
    data = "".join(
        f'<data key="{key}">{escape(_visible(value))}</data>'
        for key, value in fields.items()
        if value is not None
    )
    return f'<node id="{identifier}">{data}</node>'


def _edge(source: str, target: str, relation: str) -> str:
    return (
        f'<edge source="{source}" target="{target}"><data key="relation">{relation}</data></edge>'
    )


def _graphml(slug: str, snapshot: Snapshot) -> Iterator[str]:
    # Only fixed keys and physical line numbers are interpolated into attributes.
    yield '<?xml version="1.0" encoding="UTF-8"?>'
    yield '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">'
    for key in (
        "kind",
        "slug",
        "reference",
        "module",
        "run_id",
        "outcome",
        "cached",
        "finished_at",
        "finding_type",
        "value",
        "observed_at",
        "source_host",
    ):
        yield f'<key id="{key}" for="node" attr.name="{key}" attr.type="string"/>'
    yield '<key id="relation" for="edge" attr.name="relation" attr.type="string"/>'
    yield '<graph id="evidence" edgedefault="directed">'
    yield _node("case", kind="case", slug=slug)
    for run in snapshot.runs:
        identifier = f"run-{run.line}"
        yield _node(
            identifier,
            kind="run",
            reference=f"evidence.jsonl:{run.line}",
            module=run.module,
            run_id=run.run_id,
            outcome=run.outcome,
            cached=_cache(run),
            finished_at=run.finished_at,
        )
        yield _edge("case", identifier, "has_run")
    for item, parent in _linked(snapshot):
        identifier = f"finding-{item.line}"
        yield _node(
            identifier,
            kind="finding",
            reference=f"findings.jsonl:{item.line}",
            module=item.module,
            finding_type=item.finding_type,
            value=item.value,
            observed_at=item.observed_at,
            source_host=item.source_host,
        )
        if parent:
            yield _edge(f"run-{parent.line}", identifier, "has_finding")
        else:
            yield _edge("case", identifier, "unlinked_finding")
    yield "</graph></graphml>"


def report_case(root: Path, slug: str, path: Path, *, graphml: bool) -> tuple[int, int]:
    """Write a single private report and return run and observation counts."""
    snapshot = read_snapshot(root, slug)
    render, suffix = (_graphml, ".graphml") if graphml else (_markdown, ".md")
    with new_export(root, path, suffix) as staged, staged.open("xb") as stream:
        size = 0
        for line in render(slug, snapshot):
            block = (line + "\n").encode("utf-8")
            size += len(block)
            if size > _MAX_OUTPUT:
                raise ValueError("report exceeds the output size limit")
            stream.write(block)
    return len(snapshot.runs), len(snapshot.findings)
