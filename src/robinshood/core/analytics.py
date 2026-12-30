"""Fixed, offline SQL profiles and optional private Parquet export."""

from __future__ import annotations

import json
from contextlib import nullcontext
from importlib import import_module
from pathlib import Path
from typing import Any

from robinshood.core.export import new_export
from robinshood.core.snapshot import Snapshot, read_snapshot


def _configure(db: Any, staged: Path | None) -> None:
    if staged is not None:
        db.execute("SET allowed_paths = ?", [[str(staged)]])
    db.execute("SET enable_external_access = false")
    db.execute("SET lock_configuration = true")


def _profile(db: Any, data: Snapshot) -> dict:
    def batch(rows: tuple, columns: tuple[str, ...]) -> str:
        # Keep comparison scope, targets and provider payloads outside SQL.
        return json.dumps(
            [{k: getattr(row, k) for k in columns} for row in rows], ensure_ascii=False
        )

    # Bind a projected batch rather than executing a statement per record.
    # Explicit schemas keep empty and all-null columns typed.
    db.execute(
        """
        CREATE TABLE runs AS SELECT item.* FROM unnest(?::JSON::STRUCT(
            run_id VARCHAR, schema_version VARCHAR, outcome VARCHAR, cached BOOLEAN
        )[]) AS batch(item)
        """,
        [batch(data.runs, ("run_id", "schema_version", "outcome", "cached"))],
    )
    db.execute(
        """
        CREATE TABLE findings AS SELECT item.* FROM unnest(?::JSON::STRUCT(
            line BIGINT, run_id VARCHAR, module VARCHAR, finding_type VARCHAR,
            "value" VARCHAR, observed_at VARCHAR, source_host VARCHAR
        )[]) AS batch(item)
        """,
        [
            batch(
                data.findings,
                ("line", "run_id", "module", "finding_type", "value", "observed_at", "source_host"),
            )
        ],
    )

    def query(sql: str) -> list[dict]:
        result = db.execute(sql)
        columns = [column[0] for column in result.description]
        return [dict(zip(columns, row, strict=True)) for row in result.fetchall()]

    runs = query("""
        SELECT count(*) AS total, count(*) FILTER (schema_version = '1.0') AS schema_1_0,
               count(*) FILTER (outcome = 'positive') AS positive,
               count(*) FILTER (outcome = 'empty') AS empty,
               count(*) FILTER (outcome = 'failed') AS failed,
               count(*) FILTER (outcome = 'unknown') AS unknown,
               count(*) FILTER (cached) AS cached
          FROM runs
    """)
    findings = query("""
        SELECT count(*) AS total, count(*) FILTER (run_id IS NULL) AS unlinked,
               count(*) FILTER (value IS NULL) AS missing_value,
               count(*) FILTER (source_host IS NULL) AS missing_source_host,
               count(*) FILTER (observed_at IS NULL) AS missing_timestamp
          FROM findings
    """)
    groups = query("""
        SELECT module, finding_type, count(*) AS observations, count(DISTINCT value) AS distinct_values
          FROM findings GROUP BY module, finding_type
          ORDER BY module NULLS LAST, finding_type NULLS LAST
    """)
    return {
        "legacy_rows": data.legacy_rows,
        "runs": runs[0],
        "findings": findings[0],
        "groups": groups,
    }


def analyze_case(root: Path, slug: str, parquet: Path | None = None) -> dict:
    try:
        duckdb = import_module("duckdb")
    except ImportError as exc:
        raise ValueError("install robinshood[analytics] to analyze cases") from exc
    snapshot = read_snapshot(root, slug)
    config = {
        "threads": "1",
        "memory_limit": "128MB",
        "temp_directory": "",
        "allow_persistent_secrets": "false",
        "allow_community_extensions": "false",
        "autoinstall_known_extensions": "false",
        "autoload_known_extensions": "false",
    }
    output = new_export(root, parquet, ".parquet") if parquet else nullcontext()
    try:
        with output as staged, duckdb.connect(":memory:", config=config) as db:
            _configure(db, staged)
            summary = _profile(db, snapshot)
            if staged:
                db.execute(
                    """
                    COPY (
                        SELECT f.*, r.outcome, r.cached FROM findings f
                        LEFT JOIN runs r USING (run_id) ORDER BY f.line
                    ) TO ? (FORMAT PARQUET)
                """,
                    [str(staged)],
                )
            return summary
    except duckdb.Error as exc:
        raise ValueError("DuckDB could not complete the offline analysis") from exc
