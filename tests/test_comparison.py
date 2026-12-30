from __future__ import annotations

import json
import sys

import httpx
import pytest

from robinshood import cli
from robinshood.core.case import Case
from robinshood.core.documents import inspect_document
from robinshood.core.types import Finding, ModuleResult

_LEFT = "00000000-0000-4000-8000-000000000001"
_RIGHT = "00000000-0000-4000-8000-000000000002"
_T0 = "2024-02-29T23:59:59Z"
_T1 = "2024-03-01T00:00:01Z"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setitem(sys.modules, "duckdb", None)
    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: pytest.fail("unexpected HTTP setup"))
    monkeypatch.setattr(cli, "load_registry", lambda: pytest.fail("unexpected module dispatch"))


def _call(root, *args, before=_LEFT, after=_RIGHT):
    return cli.main(["--cases-dir", str(root), "compare-runs", "demo", before, after, *args])


def _record(
    case,
    run_id,
    values,
    *,
    module="fixture",
    target="example.org",
    source="https://example.invalid/record",
    options=None,
    ok=True,
    cached=False,
    when=None,
    host="example.invalid",
    kind="sample",
):
    when = when or (_T0 if run_id == _LEFT else _T1)
    findings = []
    for item in values:
        value, raw = item if isinstance(item, tuple) else (item, None)
        findings.append(
            Finding(
                kind,
                value,
                module,
                target,
                timestamp=when,
                raw=raw,
                source_url=f"https://{host}/private?token=private",
            )
        )
    case.record_result(
        ModuleResult(
            module=module,
            target=target,
            started_at=when,
            finished_at=when,
            duration_ms=0,
            ok=ok,
            error=None if ok else "private failure",
            findings=findings,
            run_id=run_id,
            source=source,
            options=options or {},
            cached_responses=int(cached),
            max_cache_age_s=8.5 if cached else None,
        )
    )


def _state(case):
    return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in case.dir.iterdir()}


def _read(root, capsys, *args, **kw):
    assert _call(root, *args, "--json", **kw) == 0
    captured = capsys.readouterr()
    assert not captured.err and "private" not in captured.out
    return json.loads(captured.out)


def test_explicit_runs_keep_counts_cache_and_provenance(tmp_path, capsys):
    case = Case.open(tmp_path, "demo")
    _record(case, _LEFT, ["b", "a", "a", "same"], options={"one": 1, "two": 2})
    _record(case, _RIGHT, ["café", "a", "same"], options={"two": 2, "one": 1}, cached=True)
    _record(case, "00000000-0000-4000-8000-000000000003", ["newer"])
    state = _state(case)
    result = _read(tmp_path, capsys)
    assert _read(tmp_path, capsys, before=_LEFT.replace("-", "")) == result
    assert result["module"] == "fixture" and result["elapsed_seconds"] == 2
    assert result["before"] == {
        "case": "demo",
        "evidence_line": 1,
        "run_id": _LEFT,
        "finished_at": _T0,
        "outcome": "positive",
        "cached": False,
        "max_cache_age_s": None,
    }
    assert result["after"] == {
        "case": "demo",
        "evidence_line": 2,
        "run_id": _RIGHT,
        "finished_at": _T1,
        "outcome": "positive",
        "cached": True,
        "max_cache_age_s": 8.5,
    }
    assert result["counts"] == {"added": 1, "removed": 1, "changed": 1, "unchanged": 1}
    assert result["omitted"] == 0
    assert [c["value"] for c in result["changes"]] == ["a", "b", "café"]
    changed, removed, added = result["changes"]
    assert (
        changed["change"] == "changed"
        and changed["before_lines"] == [2, 3]
        and changed["after_lines"] == [6]
    )
    assert changed["source_host"] == "example.invalid" and changed["finding_type"] == "sample"
    assert not changed["metadata_changed"] and not changed["digest_conflict"]
    assert removed["change"] == "removed" and removed["after_lines"] == []
    assert added["change"] == "added" and added["before_lines"] == []
    assert _state(case) == state


def test_empty_success_and_limited_output(tmp_path, capsys):
    case = Case.open(tmp_path, "demo")
    _record(case, _LEFT, ["z", "b", "b", "a"])
    _record(case, _RIGHT, [])
    result = _read(tmp_path, capsys, "--limit", "1")
    assert result["after"]["outcome"] == "empty"
    assert result["counts"]["removed"] == 3 and result["omitted"] == 2
    assert [c["value"] for c in result["changes"]] == ["a"]
    assert _call(tmp_path, "--limit", "1") == 0
    text = capsys.readouterr().out
    assert "3 removed" in text and "2 omitted" in text and "empty" in text


def test_two_cases_same_second_exact_unicode_and_redaction(tmp_path, capsys):
    a, b = Case.open(tmp_path, "demo"), Case.open(tmp_path, "later")
    _record(a, _LEFT, ["é", "https://example.org/p?token=private", ""])
    _record(b, _RIGHT, ["e\u0301", "https://example.org/p?token=other", ""], when=_T0)
    result = _read(tmp_path, capsys, "--after-case", "later")
    assert result["after"]["case"] == "later" and result["elapsed_seconds"] == 0
    assert result["counts"] == {"added": 1, "removed": 1, "changed": 0, "unchanged": 2}


@pytest.mark.parametrize(
    "opts",
    [
        {"ok": False},
        {"module": "other"},
        {"target": "sub.example.org"},
        {"source": "https://example.invalid/different"},
        {"options": {"n": True}},
        {"when": "2023-02-28T00:00:00Z"},
    ],
)
def test_incomparable_runs_do_not_imply_disappearance(tmp_path, capsys, opts):
    case = Case.open(tmp_path, "demo")
    _record(case, _LEFT, ["prior"])
    _record(case, _RIGHT, [], **opts)
    state = _state(case)
    assert _call(tmp_path, "--json") == 2
    output = capsys.readouterr()
    assert not output.out and "error" in output.err and "private" not in output.err
    assert state == _state(case)


@pytest.mark.parametrize(
    "first,second", [(_LEFT, _LEFT), ("bad", _RIGHT), (_LEFT, ""), (_LEFT, _RIGHT)]
)
def test_bad_or_missing_selection(tmp_path, first, second):
    case = Case.open(tmp_path, "demo")
    _record(case, _LEFT, [])
    assert _call(tmp_path, before=first, after=second) == 2


@pytest.mark.parametrize("limit", ["0", "-1", "1001"])
def test_invalid_limits(tmp_path, limit):
    case = Case.open(tmp_path, "demo")
    _record(case, _LEFT, [])
    _record(case, _RIGHT, [])
    assert _call(tmp_path, "--limit", limit) == 2


@pytest.mark.parametrize("field", ["target", "module", "value", "type"])
def test_incomplete_or_misattributed_findings_refused(tmp_path, field):
    case = Case.open(tmp_path, "demo")
    _record(case, _LEFT, ["x"])
    _record(case, _RIGHT, [])
    row = json.loads(case.findings_path.read_text())
    row[field] = "other" if field in ("target", "module") else None
    case.findings_path.write_text(json.dumps(row) + "\n")
    assert _call(tmp_path) == 2


def test_only_verified_schema_one_receipts(tmp_path):
    case = Case.open(tmp_path, "demo")
    _record(case, _LEFT, ["x"])
    _record(case, _RIGHT, [])
    receipts = case.load_evidence()
    del receipts[1]["schema_version"]
    case.evidence_path.write_text("".join(json.dumps(r) + "\n" for r in receipts))
    assert _call(tmp_path) == 2
    (case.dir / ".pending-prune").touch()
    assert _call(tmp_path) == 2


@pytest.mark.parametrize(
    "second,conflict",
    [
        ({"timestamp": "20240229000000", "digest": "different"}, True),
        ({"timestamp": "20240229000000", "digest": "-"}, False),
        ({"timestamp": "20240229000000"}, False),
        ({"timestamp": "20240301000000", "digest": "different"}, False),
    ],
)
def test_capture_digest_conflict_requires_same_capture_and_two_known_digests(
    tmp_path, capsys, second, conflict
):
    case = Case.open(tmp_path, "demo")
    value = "https://example.org/article"
    _record(
        case,
        _LEFT,
        [(value, {"timestamp": "20240229000000", "digest": "initial"})],
        module="wayback_cdx",
        kind="archived_url",
    )
    _record(case, _RIGHT, [(value, second)], module="wayback_cdx", kind="archived_url")
    result = _read(tmp_path, capsys)
    (change,) = result["changes"]
    assert change["metadata_changed"] and change["digest_conflict"] is conflict
    assert change["change"] == "changed" and "initial" not in str(change)


@pytest.mark.parametrize(
    "module,key,before,after",
    [
        ("owned_service", "hsts_present", True, False),
        ("owned_service", "valid_from", _T0, _T1),
        ("software_pypi", "sha256", "a" * 64, "b" * 64),
        ("crossref_metadata", "issued", "2024", "2024-02"),
        ("dns_doh", "type", 1, 28),
    ],
)
def test_selected_metadata_changes_without_printing_raw(
    tmp_path, capsys, module, key, before, after
):
    case = Case.open(tmp_path, "demo")
    _record(case, _LEFT, [("same", {key: before, "extra": "private"})], module=module)
    _record(case, _RIGHT, [("same", {key: after})], module=module)
    result = _read(tmp_path, capsys)
    assert result["counts"]["changed"] == 1 and result["changes"][0]["metadata_changed"]


def test_volatile_ttl_unknown_fields_and_order_do_not_change_a_group(tmp_path, capsys):
    case = Case.open(tmp_path, "demo")
    _record(case, _LEFT, [("a", {"TTL": 3, "type": 1}), ("b", {"type": 1})], module="dns_doh")
    _record(
        case,
        _RIGHT,
        [("b", {"type": 1}), ("a", {"type": 1, "TTL": 0, "other": "private"})],
        module="dns_doh",
    )
    result = _read(tmp_path, capsys)
    assert result["counts"]["unchanged"] == 2 and not result["changes"]


def test_provenance_change_is_visible_and_never_cross_correlated(tmp_path, capsys):
    case = Case.open(tmp_path, "demo")
    _record(case, _LEFT, ["same"], host="a.example.org")
    _record(case, _RIGHT, ["same"], host="b.example.org")
    result = _read(tmp_path, capsys)
    assert [c["change"] for c in result["changes"]] == ["removed", "added"]


def test_document_digest_comparison_uses_no_source_files(tmp_path, capsys):
    case = Case.open(tmp_path, "demo")
    for run_id, body, when in [(_LEFT, "first", _T0), (_RIGHT, "second", _T1)]:
        path = tmp_path / "private"
        path.write_text(body)
        result = inspect_document(path)
        result.run_id = run_id
        result.started_at = result.finished_at = when
        case.record_result(result)
        path.unlink()
    output = _read(tmp_path, capsys)
    assert output["counts"] == {"added": 1, "removed": 1, "changed": 0, "unchanged": 0}
    assert all(len(c["value"]) == 64 for c in output["changes"])


@pytest.mark.parametrize(
    "stamp,conflicts", [("20240229000000", 1), ("20240230000000", 0), ("2024", 0)]
)
def test_conflicts_counted_beyond_display_limit_only_for_valid_dates(
    tmp_path, capsys, stamp, conflicts
):
    case = Case.open(tmp_path, "demo")
    value = "https://example.org/b"
    for run_id, digest in [(_LEFT, "one"), (_RIGHT, "two")]:
        rows = [(value, {"timestamp": stamp, "digest": digest})]
        if run_id == _LEFT:
            rows.append(("https://example.org/a", {}))
        _record(case, run_id, rows, module="wayback_cdx", kind="archived_url")
    all_rows = _read(tmp_path, capsys)
    assert all_rows["changes"][-1]["digest_conflict"] == bool(conflicts)
    limited = _read(tmp_path, capsys, "--limit", "1")
    assert limited["digest_conflicts"] == conflicts and limited["omitted"] == 1


def test_changed_mix_of_repeated_metadata(tmp_path, capsys):
    case = Case.open(tmp_path, "demo")
    a, b = ("value", {"name": "a.example.org"}), ("value", {"name": "b.example.org"})
    _record(case, _LEFT, [a, b, a], module="dns_doh")
    _record(case, _RIGHT, [a, b, b], module="dns_doh")
    (change,) = _read(tmp_path, capsys)["changes"]
    assert change["change"] == "changed" and change["metadata_changed"]


@pytest.mark.parametrize("values", [[], ["bad"], ["a" * 64], ["b" * 64, "b" * 64]])
def test_document_exception_requires_one_matching_digest(tmp_path, values):
    case = Case.open(tmp_path, "demo")
    kwargs = {"module": "document_metadata", "kind": "document_metadata", "source": "local"}
    _record(case, _LEFT, ["a" * 64], target="sha256:" + "a" * 64, **kwargs)
    _record(case, _RIGHT, values, target="sha256:" + "b" * 64, **kwargs)
    assert _call(tmp_path) == 2


def test_failed_baseline_does_not_imply_additions(tmp_path):
    case = Case.open(tmp_path, "demo")
    _record(case, _LEFT, [], ok=False)
    _record(case, _RIGHT, ["observed"])
    assert _call(tmp_path) == 2


def test_document_scope_exception_requires_local_source(tmp_path):
    case = Case.open(tmp_path, "demo")
    for run_id, digest in [(_LEFT, "a" * 64), (_RIGHT, "b" * 64)]:
        _record(
            case,
            run_id,
            [digest],
            module="document_metadata",
            kind="document_metadata",
            target="sha256:" + digest,
            source="https://example.invalid/",
        )
    assert _call(tmp_path) == 2
