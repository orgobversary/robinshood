from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET

import httpx
import pytest

from robinshood import cli
from robinshood.core.case import Case
from robinshood.core.export import is_generated
from robinshood.core.types import Finding, ModuleResult

_TIME = "2026-01-02T03:04:05Z"
_ID = "00000000-0000-4000-8000-000000000001"
_NS = "{http://graphml.graphdrawing.org/xmlns}"
_FORMATS = [("--markdown", ".md"), ("--graphml", ".graphml")]


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: pytest.fail("report used HTTP"))
    monkeypatch.setattr(cli, "load_registry", lambda: pytest.fail("report loaded modules"))
    for name in ("networkx", "duckdb", "textual"):
        monkeypatch.setitem(sys.modules, name, None)


@pytest.fixture
def case(tmp_path):
    case = Case.open(tmp_path / "cases", "demo")
    for i, (ok, count) in enumerate([(True, 2), (False, 0), (True, 0)], start=1):
        case.record_result(
            ModuleResult(
                module="fixture",
                target="omit-input",
                ok=ok,
                duration_ms=1,
                started_at=_TIME,
                finished_at=_TIME,
                run_id=f"00000000-0000-4000-8000-{i:012d}",
                cached_responses=int(i == 1),
                source="https://example.org/omit-api",
                options={"detail": "omit-option"},
                error=None if ok else "omit-error",
                findings=[
                    Finding(
                        "title",
                        "Café & tea",
                        "fixture",
                        "omit-input",
                        timestamp=_TIME,
                        source_url="https://example.org/omit-path",
                        raw={"private": "omit-person"},
                    )
                    for _ in range(count)
                ],
            )
        )
    case.record_label("omit-label")
    case.contacts_path.write_text(json.dumps({"run_id": _ID, "url": "omit-contact"}) + "\n")
    return case


def _invoke(tmp_path, *args):
    return cli.main(
        ["--cases-dir", str(tmp_path / "cases"), "report-case", "demo", *map(str, args)]
    )


def _files(directory):
    return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in directory.iterdir()}


def _parse(path):
    root = ET.parse(path).getroot()
    assert root.tag == _NS + "graphml"
    keys = {k.attrib["id"]: k.attrib for k in root.findall(_NS + "key")}
    graph = root.find(_NS + "graph")
    assert graph.attrib["edgedefault"] == "directed"

    def fields(element):
        data = {}
        for item in element.findall(_NS + "data"):
            key = keys[item.attrib["key"]]
            assert _NS + key["for"] == element.tag
            assert key["attr.type"] == "string"
            name = key["attr.name"]
            assert name not in data
            data[name] = item.text or ""
        return data

    nodes = {node.attrib["id"]: fields(node) for node in graph.findall(_NS + "node")}
    assert len(nodes) == len(graph.findall(_NS + "node"))
    edges = [
        (edge.attrib["source"], edge.attrib["target"], fields(edge)["relation"])
        for edge in graph.findall(_NS + "edge")
    ]
    assert all(source in nodes and target in nodes for source, target, _ in edges)
    return nodes, edges


@pytest.mark.parametrize(("flag", "suffix"), _FORMATS)
def test_private_deterministic_verified_report(tmp_path, case, capsys, flag, suffix):
    before = _files(case.dir)
    contents = []
    for name in ("first", "second"):
        path = tmp_path / (name + suffix)
        assert _invoke(tmp_path, flag, path) == 0
        captured = capsys.readouterr()
        assert "3 runs, 2 findings" in captured.out
        assert "Café" not in captured.out and not captured.err
        assert path.stat().st_mode & 0o777 == 0o600
        contents.append(path.read_bytes())
    assert contents[0] == contents[1]
    assert b"omit-" not in contents[0]
    assert _files(case.dir) == before


def test_directed_graph_keeps_individual_observations_and_empty_runs(tmp_path, case):
    out = tmp_path / "demo.graphml"
    assert _invoke(tmp_path, "--graphml", out) == 0
    nodes, edges = _parse(out)
    assert list(nodes) == ["case", "run-1", "run-2", "run-3", "finding-1", "finding-2"]
    assert nodes["case"] == {"kind": "case", "slug": "demo"}
    assert nodes["run-1"] == {
        "kind": "run",
        "reference": "evidence.jsonl:1",
        "module": "fixture",
        "run_id": _ID,
        "outcome": "positive",
        "cached": "true",
        "finished_at": _TIME,
    }
    assert nodes["run-2"]["outcome"] == "failed"
    assert nodes["run-3"]["outcome"] == "empty"
    assert nodes["run-3"]["cached"] == "false"
    assert edges == [
        ("case", "run-1", "has_run"),
        ("case", "run-2", "has_run"),
        ("case", "run-3", "has_run"),
        ("run-1", "finding-1", "has_finding"),
        ("run-1", "finding-2", "has_finding"),
    ]
    for line in (1, 2):
        assert nodes[f"finding-{line}"] == {
            "kind": "finding",
            "reference": f"findings.jsonl:{line}",
            "module": "fixture",
            "finding_type": "title",
            "value": "Café & tea",
            "observed_at": _TIME,
            "source_host": "example.org",
        }


def test_markdown_is_a_standalone_receipt_and_finding_report(tmp_path, case):
    out = tmp_path / "summary.md"
    assert _invoke(tmp_path, "--markdown", out) == 0
    text = out.read_text()
    assert text.startswith("# Case report") and not is_generated(out)
    for part in (
        "demo",
        "1 positive",
        "1 empty",
        "1 failed",
        "0 unknown",
        "1 with cache hits",
        "## Runs",
        "## Findings",
        _ID,
        _TIME,
        "fixture",
        "example.org",
        "title",
        "evidence.jsonl:3",
        "findings.jsonl:1",
        "findings.jsonl:2",
    ):
        assert part in text
    assert text.count("Café & tea") == 2
    assert text.count("evidence.jsonl:1") == 3


def test_historical_unlinked_rows_and_canonical_linkage(tmp_path):
    directory = tmp_path / "cases" / "demo"
    directory.mkdir(parents=True)
    (directory / "evidence.jsonl").write_text(
        "{}\n\n" + json.dumps({"run_id": _ID, "finding_count": 1}) + "\n"
    )
    (directory / "findings.jsonl").write_text(
        '\n{"value": ""}\n' + json.dumps({"run_id": _ID.replace("-", "")}) + "\n"
    )
    before = _files(directory)
    xml, md = tmp_path / "demo.graphml", tmp_path / "demo.md"
    assert _invoke(tmp_path, "--graphml", xml) == _invoke(tmp_path, "--markdown", md) == 0
    nodes, edges = _parse(xml)
    assert nodes["run-1"] == {"kind": "run", "reference": "evidence.jsonl:1", "outcome": "unknown"}
    assert nodes["run-3"]["run_id"] == _ID
    assert nodes["finding-2"]["value"] == ""
    assert "value" not in nodes["finding-3"]
    assert edges[-2:] == [
        ("case", "finding-2", "unlinked_finding"),
        ("run-3", "finding-3", "has_finding"),
    ]
    assert "unlinked" in md.read_text() and "2 unknown" in md.read_text()
    assert _files(directory) == before


def test_hostile_fields_are_inert_and_redacted(tmp_path):
    directory = tmp_path / "cases" / "demo"
    directory.mkdir(parents=True)
    value = "Café\x00\x1b\n```\u202e\ufffe\uffff | [[link]] ![x](url) <img> </data> &"
    row = {
        "module": "fixture\n# header",
        "type": "</data><node id='x'>",
        "value": value + " https://example.org/?token=omit-secret",
        "source_url": "https://user:omit-password@example.org/omit-path",
    }
    (directory / "findings.jsonl").write_text(json.dumps(row) + "\n")
    xml, md = tmp_path / "demo.graphml", tmp_path / "demo.md"
    assert _invoke(tmp_path, "--graphml", xml) == _invoke(tmp_path, "--markdown", md) == 0
    nodes, edges = _parse(xml)
    assert len(nodes) == 2 and len(edges) == 1
    assert nodes["finding-1"]["finding_type"] == row["type"]
    assert nodes["finding-1"]["source_host"] == "example.org"
    for content in (xml.read_text(), md.read_text()):
        assert "token=REDACTED" in content and "Café" in content
        for unsafe in (
            "omit-",
            "\x00",
            "\x1b",
            "\n# header",
            "\u202e",
            "\ufffe",
            "\uffff",
            "<img>",
        ):
            assert unsafe not in content
    for unsafe in ("[[link]]", "```", "![x]", " | [["):
        assert unsafe not in md.read_text()


def test_markdown_preserves_empty_missing_quotes_and_padding(tmp_path):
    directory = tmp_path / "cases" / "demo"
    directory.mkdir(parents=True)
    rows = [{}, {"value": ""}, {"value": '""'}, {"value": " a "}, {"value": "a"}]
    (directory / "findings.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    path = tmp_path / "demo.md"
    assert _invoke(tmp_path, "--markdown", path) == 0
    cells = [
        line.split("|")[5].strip()
        for line in path.read_text().splitlines()
        if "findings.jsonl:" in line
    ]
    assert len(set(cells)) == len(rows)
    assert cells[0] == "—" and cells[1] == '`""`' and cells[3] == '`" a "`'


@pytest.mark.parametrize(("flag", "suffix"), _FORMATS)
def test_output_budget_cleans_up_partial_files(tmp_path, case, monkeypatch, capsys, flag, suffix):
    from robinshood.core import reporting

    path = tmp_path / ("demo" + suffix)
    monkeypatch.setattr(reporting, "_MAX_OUTPUT", 160)
    assert _invoke(tmp_path, flag, path) == 2
    assert "output size limit" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == [tmp_path / "cases"]


@pytest.mark.parametrize(
    "args",
    [[], ["--markdown", "a.md", "--graphml", "a.graphml"], ["--markdown", "a.md", "--force"]],
)
def test_exactly_one_report_without_overwrite_option(tmp_path, case, args, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as error:
        _invoke(tmp_path, *args)
    assert error.value.code == 2
    assert list(tmp_path.iterdir()) == [tmp_path / "cases"]


@pytest.mark.parametrize(("flag", "suffix"), _FORMATS)
def test_empty_case_has_no_invented_relationships(tmp_path, flag, suffix):
    (tmp_path / "cases" / "demo").mkdir(parents=True)
    path = tmp_path / ("empty" + suffix)
    assert _invoke(tmp_path, flag, path) == 0
    if flag == "--markdown":
        assert "0 runs, 0 findings" in path.read_text()
    else:
        assert _parse(path) == ({"case": {"kind": "case", "slug": "demo"}}, [])


@pytest.mark.parametrize(("flag", "suffix"), _FORMATS)
@pytest.mark.parametrize("problem", ["orphan", "corrupt", "pending", "module", "oversize"])
def test_no_export_from_invalid_snapshot(tmp_path, case, capsys, flag, suffix, problem):
    if problem == "orphan":
        case.evidence_path.write_text("")
    elif problem == "corrupt":
        case.contacts_path.write_text("{omit-secret")
    elif problem == "pending":
        (case.dir / ".pending-run").write_text("omit-secret")
    else:
        row = {"module": "omit-mismatch"} if problem == "module" else {"value": "x" * 65537}
        case.findings_path.write_text((json.dumps({"run_id": _ID, **row}) + "\n") * 2)
    before = _files(case.dir)
    path = tmp_path / ("bad" + suffix)
    assert _invoke(tmp_path, flag, path) == 2
    err = capsys.readouterr().err
    assert err and "omit-" not in err
    assert _files(case.dir) == before and list(tmp_path.iterdir()) == [tmp_path / "cases"]


@pytest.mark.parametrize(("flag", "suffix"), _FORMATS)
@pytest.mark.parametrize("problem", ["existing", "symlink", "internal", "suffix", "parent"])
def test_protected_destinations(tmp_path, case, flag, suffix, problem):
    path = tmp_path / ("out" + suffix)
    if problem == "existing":
        path.write_text("keep")
    elif problem == "symlink":
        path.symlink_to(tmp_path / "missing")
    elif problem == "internal":
        path = case.dir / path.name
    elif problem == "suffix":
        path = path.with_suffix(".txt")
    else:
        path = tmp_path / "absent" / path.name
    assert _invoke(tmp_path, flag, path) == 2
    if problem == "existing":
        assert path.read_text() == "keep"
    elif problem == "symlink":
        assert path.is_symlink() and not (tmp_path / "missing").exists()
    else:
        assert not path.exists()
