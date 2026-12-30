from __future__ import annotations

import fcntl
import json
import os
import sys

import httpx
import pytest

from robinshood import cli
from robinshood.core import analytics, snapshot
from robinshood.core.case import Case
from robinshood.core.export import new_export
from robinshood.core.types import Finding, ModuleResult

_TIME = "2026-01-02T03:04:05Z"
_ID = "00000000-0000-4000-8000-000000000001"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: pytest.fail("analysis used HTTP"))
    monkeypatch.setattr(cli, "load_registry", lambda: pytest.fail("analysis loaded modules"))


def _invoke(root, *args, slug="demo"):
    return cli.main(["--cases-dir", str(root), "analyze-case", slug, *args])


def _case(root):
    case = Case.open(root, "demo")
    for i, (ok, count) in enumerate([(True, 2), (True, 0), (False, 0)], start=1):
        case.record_result(
            ModuleResult(
                module="fixture",
                target="example.org",
                ok=ok,
                started_at=_TIME,
                finished_at=_TIME,
                duration_ms=2,
                error=None if ok else "omitted-error",
                options={"detail": "omitted-option"},
                cached_responses=int(i == 1),
                run_id=f"00000000-0000-4000-8000-{i:012d}",
                findings=[
                    Finding(
                        "publication",
                        "café",
                        "fixture",
                        "example.org",
                        timestamp=_TIME,
                        source_url="https://example.org/omitted-path?token=omitted-token",
                        raw={"author": "omitted-name"},
                    )
                    for _ in range(count)
                ],
            )
        )
    return case


def _files(directory):
    return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in directory.iterdir()}


def test_missing_extra_is_actionable_and_side_effect_free(tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "duckdb", None)
    assert _invoke(tmp_path) == 2
    assert "robinshood[analytics]" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


def test_verified_summary_and_private_parquet(tmp_path, capsys):
    duckdb = pytest.importorskip("duckdb")
    root = tmp_path / "cases"
    case = _case(root)
    before = _files(case.dir)
    outputs = []
    for name in ("a ' quote.parquet", "second.parquet"):
        out = tmp_path / name
        assert _invoke(root, "--json", "--parquet", str(out)) == 0
        output = capsys.readouterr()
        assert not output.err and "omitted" not in output.out and "café" not in output.out
        outputs.append(output.out)
        assert out.stat().st_mode & 0o777 == 0o600
        assert out.read_bytes().startswith(b"PAR1") and b"omitted" not in out.read_bytes()
        with duckdb.connect() as db:
            rows = db.execute("select * from read_parquet(?) order by line", [str(out)]).fetchall()
        assert rows == [
            (line, _ID, "fixture", "publication", "café", _TIME, "example.org", "positive", True)
            for line in (1, 2)
        ]
    assert outputs[0] == outputs[1]
    data = json.loads(outputs[0])
    assert data == {
        "legacy_rows": 0,
        "runs": {
            "total": 3,
            "schema_1_0": 3,
            "positive": 1,
            "empty": 1,
            "failed": 1,
            "unknown": 0,
            "cached": 1,
        },
        "findings": {
            "total": 2,
            "unlinked": 0,
            "missing_value": 0,
            "missing_source_host": 0,
            "missing_timestamp": 0,
        },
        "groups": [
            {
                "module": "fixture",
                "finding_type": "publication",
                "observations": 2,
                "distinct_values": 1,
            }
        ],
    }
    assert _invoke(root) == 0
    assert "3 runs" in capsys.readouterr().out
    assert _files(case.dir) == before


def test_older_rows_without_a_lock_and_canonical_ids(tmp_path, capsys):
    duckdb = pytest.importorskip("duckdb")
    root = tmp_path / "cases"
    directory = root / "demo"
    directory.mkdir(parents=True)
    (directory / "evidence.jsonl").write_text(
        "{}\n" + json.dumps({"run_id": _ID, "finding_count": 1}) + "\n"
    )
    (directory / "findings.jsonl").write_text(
        "\n{}\n"
        + json.dumps(
            {
                "run_id": _ID.replace("-", ""),
                "module": "a",
                "type": "sample",
                "value": "https://example.org/?token=omitted-key",
                "source_url": "https://user:omitted@example.org/path",
                "timestamp": "unknown",
            }
        )
        + "\n"
    )
    (directory / "contacts.jsonl").write_text("{}\n")
    before = _files(directory)
    out = tmp_path / "legacy.parquet"
    assert _invoke(root, "--json", "--parquet", str(out)) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["legacy_rows"] == 3
    assert data["runs"]["unknown"] == 2 and data["runs"]["schema_1_0"] == 0
    assert data["findings"] == {
        "total": 2,
        "unlinked": 1,
        "missing_value": 1,
        "missing_source_host": 1,
        "missing_timestamp": 2,
    }
    assert data["groups"][-1]["module"] is None
    with duckdb.connect() as db:
        rows = db.execute(
            "select line,run_id,value,source_host,outcome,cached from read_parquet(?) order by line",
            [str(out)],
        ).fetchall()
    assert rows == [
        (2, None, None, None, None, None),
        (3, _ID, "https://example.org/?token=REDACTED", "example.org", "unknown", None),
    ]
    assert before == _files(directory)


def test_empty_case_exports_typed_empty_table(tmp_path, capsys):
    duckdb = pytest.importorskip("duckdb")
    root = tmp_path / "cases"
    (root / "demo").mkdir(parents=True)
    out = tmp_path / "empty.parquet"
    assert _invoke(root, "--json", "--parquet", str(out)) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["runs"]["total"] == data["findings"]["total"] == 0 and data["groups"] == []
    with duckdb.connect() as db:
        assert (
            db.execute("select line,run_id,outcome from read_parquet(?)", [str(out)]).fetchall()
            == []
        )


@pytest.mark.parametrize(
    "name,contents",
    [
        (".pending-run", b"private"),
        (".pending-prune", b"private"),
        ("labels.jsonl", b"{broken"),
        ("contacts.jsonl", b'{"run_id":"bad"}\n'),
        ("findings.jsonl", b"\xff"),
        ("evidence.jsonl", b'{"schema_version":"2"}\n'),
        ("findings.jsonl", b'{"value":"\\ud800"}\n'),
        ("findings.jsonl", b'{"module":"x","type":"v","value":5}\n'),
        ("findings.jsonl", b'{"value":"x","value":"y"}\n'),
        ("findings.jsonl", b'{"value":NaN}\n'),
    ],
)
def test_bad_snapshot_cannot_be_exported(tmp_path, capsys, name, contents):
    pytest.importorskip("duckdb")
    root = tmp_path / "cases"
    directory = root / "demo"
    directory.mkdir(parents=True)
    (directory / name).write_bytes(contents)
    before = _files(directory)
    out = tmp_path / "bad.parquet"
    assert _invoke(root, "--json", "--parquet", str(out)) == 2
    err = capsys.readouterr().err
    assert "private" not in err and "error" in err
    assert not out.exists() and _files(directory) == before


@pytest.mark.parametrize(
    "name", [".lock", "evidence.jsonl", "findings.jsonl", "contacts.jsonl", "labels.jsonl"]
)
@pytest.mark.parametrize("kind", ["symlink", "directory", "fifo"])
def test_special_inputs_rejected_without_opening(tmp_path, name, kind):
    pytest.importorskip("duckdb")
    directory = tmp_path / "demo"
    directory.mkdir()
    path = directory / name
    if kind == "symlink":
        path.symlink_to(tmp_path / "nonexistent")
    elif kind == "directory":
        path.mkdir()
    else:
        os.mkfifo(path)
    assert _invoke(tmp_path) == 2


def test_bad_slug_missing_case_and_busy_writer(tmp_path):
    pytest.importorskip("duckdb")
    assert _invoke(tmp_path, slug="../other") == 2
    assert _invoke(tmp_path) == 2 and not list(tmp_path.iterdir())
    case = _case(tmp_path)
    with (case.dir / ".lock").open("rb") as writer:
        fcntl.flock(writer, fcntl.LOCK_EX)
        assert _invoke(tmp_path) == 2


@pytest.mark.parametrize("kind", ["inside", "exists", "symlink", "parent", "extension", "missing"])
def test_no_clobber_or_unsafe_destination(tmp_path, kind):
    pytest.importorskip("duckdb")
    root = tmp_path / "cases"
    case = _case(root)
    existing = tmp_path / "precious.parquet"
    existing.write_bytes(b"unrelated")
    out = tmp_path / "new.parquet"
    if kind == "inside":
        out = case.dir / "new.parquet"
    elif kind == "exists":
        out = existing
    elif kind == "symlink":
        out.symlink_to(existing)
    elif kind == "parent":
        (tmp_path / "alias").symlink_to(tmp_path, target_is_directory=True)
        out = tmp_path / "alias" / out.name
    elif kind == "extension":
        out = tmp_path / "report.md"
    elif kind == "missing":
        out = tmp_path / "missing" / out.name
    before = set(tmp_path.iterdir()), _files(case.dir)
    assert _invoke(root, "--parquet", str(out)) == 2
    assert (set(tmp_path.iterdir()), _files(case.dir)) == before
    assert existing.read_bytes() == b"unrelated"


def test_group_order_and_sql_values_are_data(tmp_path, capsys):
    pytest.importorskip("duckdb")
    directory = tmp_path / "demo"
    directory.mkdir()
    marker = "z'); DROP TABLE findings; --"
    (directory / "findings.jsonl").write_text(
        "".join(
            json.dumps({"module": mod, "type": "sample", "value": "x"}) + "\n"
            for mod in [marker, "a", marker]
        )
    )
    assert _invoke(tmp_path, "--json") == 0
    data = json.loads(capsys.readouterr().out)
    assert [(g["module"], g["observations"]) for g in data["groups"]] == [("a", 1), (marker, 2)]


@pytest.mark.parametrize("limit", ["_MAX_ROWS", "_MAX_LINE", "_MAX_BYTES"])
def test_snapshot_limits_include_blank_lines_and_all_files(tmp_path, monkeypatch, limit):
    path = tmp_path / "demo"
    path.mkdir()
    (path / "labels.jsonl").write_bytes(b"\n")
    (path / "findings.jsonl").write_bytes(b"{}\n")
    monkeypatch.setattr(snapshot, limit, {"_MAX_ROWS": 2, "_MAX_LINE": 3, "_MAX_BYTES": 4}[limit])
    assert snapshot.read_snapshot(tmp_path, "demo").legacy_rows == 1
    monkeypatch.setattr(snapshot, limit, getattr(snapshot, limit) - 1)
    with pytest.raises(ValueError, match="limit"):
        snapshot.read_snapshot(tmp_path, "demo")


@pytest.mark.parametrize("name", ["labels.jsonl", ".pending-run", ".pending-prune"])
def test_snapshot_detects_changes_during_legacy_read(tmp_path, monkeypatch, name):
    directory = tmp_path / "demo"
    directory.mkdir()
    scan = snapshot.scan_case

    def changed(*args):
        result = scan(*args)
        (directory / name).write_text("{}\n")
        return result

    monkeypatch.setattr(snapshot, "scan_case", changed)
    with pytest.raises(ValueError):
        snapshot.read_snapshot(tmp_path, "demo")


def test_no_linked_roots_or_cases(tmp_path):
    root = tmp_path / "cases"
    _case(root)
    (root / "alias").symlink_to(root / "demo", target_is_directory=True)
    (tmp_path / "alias").symlink_to(root, target_is_directory=True)
    with pytest.raises(ValueError):
        snapshot.read_snapshot(root, "alias")
    with pytest.raises(ValueError):
        snapshot.read_snapshot(tmp_path / "alias", "demo")


@pytest.mark.parametrize("output", [False, True])
def test_link_loops_are_cli_errors(tmp_path, output):
    pytest.importorskip("duckdb")
    root = tmp_path / "cases"
    _case(root)
    cycle = tmp_path / "cycle"
    cycle.symlink_to(cycle, target_is_directory=True)
    if output:
        assert _invoke(root, "--parquet", str(cycle / "demo.parquet")) == 2
    else:
        assert _invoke(cycle) == 2


@pytest.mark.parametrize("replace_with_fifo", [False, True])
def test_opened_input_must_be_the_prechecked_file(tmp_path, monkeypatch, replace_with_fifo):
    directory = tmp_path / "demo"
    directory.mkdir()
    original = directory / "findings.jsonl"
    original.write_text("{}\n")
    replacement = directory / "other"
    if replace_with_fifo:
        os.mkfifo(replacement)
    else:
        replacement.write_text('{"value":"unexpected"}\n')
    real_open = os.open

    def substitute(path, flags, *args, **kwargs):
        return real_open(replacement if path == original else path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", substitute)
    with pytest.raises(ValueError):
        snapshot.read_snapshot(tmp_path, "demo")


@pytest.mark.parametrize("body", [b"[]", b'{"value":"' + b"a" * 65537 + b'"}', b'{"run_id":null}'])
def test_snapshot_invalid_shapes(tmp_path, body):
    directory = tmp_path / "demo"
    directory.mkdir()
    (directory / "findings.jsonl").write_bytes(body)
    with pytest.raises(ValueError, match="findings.jsonl:1"):
        snapshot.read_snapshot(tmp_path, "demo")


def test_snapshot_source_is_host_only(tmp_path):
    directory = tmp_path / "demo"
    directory.mkdir()
    urls = ["https://Example.ORG:443/a?b", "http://[private", "file:///private", None]
    (directory / "findings.jsonl").write_text(
        "".join(json.dumps({"source_url": url}) + "\n" for url in urls)
    )
    data = snapshot.read_snapshot(tmp_path, "demo")
    assert [f.source_host for f in data.findings] == ["example.org", None, None, None]


def test_mid_export_collision_keeps_other_file(tmp_path):
    destination = tmp_path / "out.parquet"
    with (
        pytest.raises(FileExistsError),
        new_export(tmp_path / "cases", destination, ".parquet") as stage,
    ):
        stage.write_bytes(b"generated")
        destination.write_bytes(b"unrelated")
    assert list(tmp_path.iterdir()) == [destination]
    assert destination.read_bytes() == b"unrelated"


def test_engine_cannot_open_other_files_and_failure_leaves_no_staging(
    tmp_path, monkeypatch, capsys
):
    duckdb = pytest.importorskip("duckdb")
    root = tmp_path / "cases"
    _case(root)
    other = tmp_path / "sensitive.txt"
    other.write_text("private")
    checks = []

    def denied(db, data):
        assert db.execute(
            "select current_setting('enable_external_access'), current_setting('lock_configuration')"
        ).fetchone() == (False, True)
        with pytest.raises(duckdb.PermissionException):
            db.execute("SELECT * FROM read_text(?)", [str(other)])
        checks.append(True)
        raise duckdb.Error("private")

    monkeypatch.setattr(analytics, "_profile", denied)
    assert _invoke(root, "--parquet", str(tmp_path / "new.parquet")) == 2
    assert checks == [True] and "private" not in capsys.readouterr().err
    assert set(tmp_path.iterdir()) == {root, other}
