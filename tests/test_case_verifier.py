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


# Keep this independent of the writer so changes cannot silently move both contracts.
_RECEIPT = {
    "schema_version": "1.0",
    "run_id": "00000000-0000-4000-8000-000000000001",
    "tool_version": "0.1.0",
    "source": "https://example.invalid/",
    "status": "success",
    "timestamp": "2026-01-01T00:00:01Z",
    "module": "dns_doh",
    "target": "example.com",
    "ok": True,
    "started_at": "2026-01-01T00:00:00Z",
    "finished_at": "2026-01-01T00:00:01Z",
    "duration_ms": 981.5,
    "finding_count": 0,
    "error": None,
    "options": {"record_types": ["A"]},
    "cached": False,
    "cached_responses": 0,
    "max_cache_age_s": None,
}


@pytest.mark.parametrize(
    ("changes", "field"),
    [
        ({"tool_version": ""}, "tool_version"),
        ({"module": None}, "module"),
        ({"target": []}, "target"),
        ({"source": 42}, "source"),
        ({"status": ["success"]}, "status"),
        ({"status": "failure"}, "status"),
        ({"ok": 1}, "ok"),
        ({"error": {"token": "sensitive-fixture"}}, "error"),
        ({"error": "sensitive-fixture"}, "error"),
        ({"options": []}, "options"),
        ({"timestamp": "2025-02-29T00:00:00Z"}, "timestamp"),
        ({"started_at": "2026-01-01T00:00:00+02:00"}, "started_at"),
        ({"finished_at": 42}, "finished_at"),
        ({"finished_at": "2026-1-1T0:0:0Z"}, "finished_at"),
        ({"duration_ms": -1}, "duration_ms"),
        ({"duration_ms": False}, "duration_ms"),
        ({"duration_ms": float("nan")}, "duration_ms"),
        ({"duration_ms": float("inf")}, "duration_ms"),
        ({"cached": "false"}, "cached"),
        ({"cached_responses": True}, "cached_responses"),
        ({"cached_responses": -1}, "cached_responses"),
        ({"cached": True}, "cached"),
        ({"cached_responses": 1}, "cached"),
        ({"max_cache_age_s": 0.0}, "max_cache_age_s"),
        ({"cached": True, "cached_responses": 1, "max_cache_age_s": -0.5}, "max_cache_age_s"),
    ],
)
def test_invalid_receipt_fields_are_reported_without_exposing_values(
    tmp_path, capsys, changes, field
):
    case = Case(tmp_path, "example-com")
    _write_rows(case.dir, "evidence.jsonl", {**_RECEIPT, **changes})
    before = case.evidence_path.read_bytes()
    assert _invoke(tmp_path) == 1
    output = capsys.readouterr().out
    assert "evidence.jsonl:1:" in output
    assert field in output
    assert "sensitive-fixture" not in output
    assert case.evidence_path.read_bytes() == before
    assert not (case.dir / ".lock").exists()


@pytest.mark.parametrize("field", sorted(_RECEIPT.keys() - {"schema_version"}))
def test_versioned_receipt_requires_writer_fields(tmp_path, capsys, field):
    case = Case(tmp_path, "example-com")
    _write_rows(case.dir, "evidence.jsonl", {k: v for k, v in _RECEIPT.items() if k != field})
    assert _invoke(tmp_path) == 1
    assert field in capsys.readouterr().out


def test_mixed_receipts_preserve_legacy_and_additive_data(tmp_path, capsys):
    case = Case(tmp_path, "example-com")
    _write_rows(
        case.dir,
        "evidence.jsonl",
        {"module": "historic", "ok": True},
        {"run_id": str(uuid4()), "finding_count": 0},
        {**_RECEIPT, "extra": {"note": "café"}, "source": ""},
        {
            **_RECEIPT,
            "run_id": str(uuid4()),
            "cached": True,
            "cached_responses": 2,
            "max_cache_age_s": 0.0,
        },
        {
            **_RECEIPT,
            "run_id": str(uuid4()),
            "status": "failure",
            "ok": False,
            "error": "ReadTimeout: fixture",
        },
    )
    before = case.evidence_path.read_bytes(), case.evidence_path.stat().st_mtime_ns
    assert _invoke(tmp_path) == 0
    output = capsys.readouterr().out
    assert "evidence.jsonl:1: legacy row" in output
    assert "0 issue(s), 1 legacy row(s)" in output
    assert (case.evidence_path.read_bytes(), case.evidence_path.stat().st_mtime_ns) == before


def test_receipt_diagnostics_are_deterministic_and_version_specific(tmp_path, capsys):
    case = Case(tmp_path, "example-com")
    corrupted = {**_RECEIPT, "status": "failure", "duration_ms": -1, "cached": True}
    future = {"schema_version": "2.0", "run_id": str(uuid4()), "finding_count": 0}
    outputs = []
    for row in (corrupted, dict(reversed(corrupted.items()))):
        _write_rows(case.dir, "evidence.jsonl", row, future)
        assert _invoke(tmp_path) == 1
        output = capsys.readouterr().out
        assert "evidence.jsonl:2: unsupported evidence schema_version" in output
        assert "4 issue(s), 0 legacy row(s)" in output
        outputs.append(output)
    assert outputs[0] == outputs[1]


def test_field_diagnostics_preserve_correlation_and_line_numbers(tmp_path, capsys):
    case = Case(tmp_path, "example-com")
    receipt = {**_RECEIPT, "duration_ms": -1, "finding_count": 1}
    case.evidence_path.write_text("\n" + json.dumps(receipt) + "\n", encoding="utf-8")
    _write_rows(case.dir, "findings.jsonl", {"run_id": "bad-id"})
    _write_rows(case.dir, "contacts.jsonl", {"run_id": receipt["run_id"]})
    _write_rows(case.dir, "labels.jsonl", {"label": "fixture"})
    assert _invoke(tmp_path) == 1
    output = capsys.readouterr().out
    assert "evidence.jsonl:2: invalid or missing duration_ms" in output
    assert "findings.jsonl:1: invalid or missing run_id" in output
    assert "evidence.jsonl:2: finding count mismatch" in output
    assert "3 issue(s), 0 legacy row(s)" in output


def test_verifier_requires_the_exact_case_slug(tmp_path, capsys):
    case = Case(tmp_path, "example-com")
    _write_rows(case.dir, "evidence.jsonl", _RECEIPT)
    assert _invoke(tmp_path, "example.com") == 2
    assert "exact case directory slug" in capsys.readouterr().err
