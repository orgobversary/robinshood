from __future__ import annotations

import json
from uuid import uuid4

import pytest

from robinshood.cli import main
from robinshood.core.case import Case
from robinshood.core.types import Finding, ModuleResult


def _write_rows(directory, filename, *rows):
    (directory / filename).write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )


def _invoke(root, slug="example-com"):
    return main(["--cases-dir", str(root), "verify-case", slug])


def test_verifies_case_written_by_runner(tmp_path, capsys):
    case = Case.open(tmp_path, "example.com")
    case.record_result(
        ModuleResult(
            module="dns_doh",
            target="example.com",
            ok=True,
            started_at="2026-01-01T00:00:00Z",
            finished_at="2026-01-01T00:00:01Z",
            duration_ms=1000,
            findings=[Finding("ip", "192.0.2.1", "dns_doh", "example.com")],
        )
    )
    assert _invoke(tmp_path) == 0
    assert "0 issue(s), 0 legacy row(s)" in capsys.readouterr().out


def test_reports_bad_rows_orphans_duplicates_and_count_mismatches(tmp_path, capsys):
    directory = tmp_path / "example-com"
    directory.mkdir()
    duplicate, undercount, orphan = [str(uuid4()) for _ in range(3)]
    _write_rows(
        directory,
        "evidence.jsonl",
        {"schema_version": "1.0", "run_id": duplicate, "finding_count": 0},
        {"schema_version": "1.0", "run_id": duplicate, "finding_count": 3},
        {"schema_version": "1.0", "run_id": undercount, "finding_count": 2},
    )
    (directory / "findings.jsonl").write_bytes(
        b"{broken\n\xff\n" + json.dumps({"run_id": orphan}).encode() + b"\n"
    )
    _write_rows(directory, "contacts.jsonl", {"run_id": orphan})
    _write_rows(directory, "labels.jsonl", ["unexpected"])

    assert _invoke(tmp_path) == 1
    output = capsys.readouterr().out
    assert "evidence.jsonl:2: duplicate" in output
    assert "first at evidence.jsonl:1" in output
    assert "evidence.jsonl:3: finding count mismatch" in output
    assert "(expected 2, found 0)" in output
    assert "findings.jsonl:1: malformed JSONL" in output
    assert "findings.jsonl:2: malformed JSONL" in output
    assert "findings.jsonl:3: orphan finding" in output
    assert "contacts.jsonl:1: orphan contact" in output
    assert "labels.jsonl:1: malformed JSONL" in output
    assert not (directory / ".lock").exists()


def test_distinguishes_legacy_rows_from_invalid_schema_rows(tmp_path, capsys):
    directory = tmp_path / "example-com"
    directory.mkdir()
    _write_rows(directory, "evidence.jsonl", {"finding_count": 1})
    _write_rows(directory, "findings.jsonl", {"value": "192.0.2.1"})
    _write_rows(directory, "contacts.jsonl", {"destination": "https://example.com"})
    assert _invoke(tmp_path) == 0
    assert "0 issue(s), 3 legacy row(s)" in capsys.readouterr().out

    _write_rows(
        directory,
        "evidence.jsonl",
        {"schema_version": "1.0", "finding_count": 0},
        {"schema_version": "1.0", "run_id": str(uuid4()), "finding_count": True},
        {"schema_version": "1.0", "run_id": None, "finding_count": 0},
    )
    assert _invoke(tmp_path) == 1
    output = capsys.readouterr().out
    assert "evidence.jsonl:1: invalid or missing run_id" in output
    assert "evidence.jsonl:2: invalid finding_count" in output
    assert "evidence.jsonl:3: invalid or missing run_id" in output
    assert "3 issue(s), 2 legacy row(s)" in output


@pytest.mark.parametrize("marker", [".pending-run", ".pending-prune"])
def test_pending_operations_leave_case_untouched(tmp_path, capsys, marker):
    directory = tmp_path / "example-com"
    directory.mkdir()
    (directory / ".lock").touch()
    _write_rows(directory, "evidence.jsonl", {"finding_count": 0})
    (directory / marker).write_text(
        json.dumps(
            {
                "run_id": str(uuid4()),
                "offsets": {"evidence.jsonl": 0, "findings.jsonl": 0, "contacts.jsonl": 0},
            }
        ),
        encoding="utf-8",
    )
    before = {
        path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in directory.iterdir()
    }
    assert _invoke(tmp_path) == 1
    assert f"{marker}: pending" in capsys.readouterr().out
    assert {
        path.name: (path.read_bytes(), path.stat().st_mtime_ns) for path in directory.iterdir()
    } == before


def test_missing_case_is_not_created(tmp_path, capsys):
    assert _invoke(tmp_path) == 2
    assert "No case directory" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []
