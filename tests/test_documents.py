from __future__ import annotations

import hashlib
import io
import json
import os
import zipfile

import httpx
import pytest

from robinshood import cli
from robinshood.core.case import Case
from robinshood.core.case_verifier import verify_case
from robinshood.core.registry import load_registry


@pytest.fixture(autouse=True)
def no_egress(monkeypatch):
    def blocked(*args, **kwargs):
        pytest.fail("unexpected network or external setup")

    monkeypatch.setattr(httpx, "Client", blocked)
    monkeypatch.setattr(cli, "module_context", blocked)
    monkeypatch.setattr(cli, "new_identity", blocked)
    monkeypatch.setenv("ROBINSHOOD_TOR_ROTATE", "1")
    monkeypatch.delenv("ROBINSHOOD_CASES_DIR", raising=False)
    monkeypatch.delenv("ROBINSHOOD_EXPORT_LIMIT", raising=False)


def _invoke(path, root, capsys, *, ok=True):
    status = cli.main(
        ["--cases-dir", str(root), "inspect-document", str(path), "--case", "review", "--json"]
    )
    assert status == (0 if ok else 1)
    output = capsys.readouterr()
    assert not output.err and str(path) not in output.out and path.name not in output.out
    report = json.loads(output.out)
    assert report["ok"] is ok
    case = Case(root, "review")
    assert not case.contacts_path.exists()
    assert verify_case(root, "review") == ([], [])
    run = case.load_evidence()[-1]
    assert run["run_id"] == report["run_id"] and run["ok"] is ok
    assert run["target"] == report["target"] and run["module"] == "document_metadata"
    assert run["source"] == "local" and run["options"] == {} and not run["cached"]
    assert path.name not in case.evidence_path.read_text()
    if ok:
        finding = case.load_findings()[-1]
        assert finding["run_id"] == report["run_id"]
        assert finding["type"] == "document_metadata"
        assert finding["raw"] == report["metadata"]
        assert finding["target"] == report["target"]
        assert path.name not in case.findings_path.read_text()
    else:
        assert report["error"] == run["error"] and report["metadata"] is None
        assert run["finding_count"] == 0
    return report


@pytest.mark.parametrize(
    "data,expected",
    [
        (b"", {"format": "empty"}),
        ("Café\nsecret text\n".encode(), {"format": "utf8-text", "lines": 2}),
        (b"\x00\x01", {"format": "binary"}),
        (b"\xff", {"format": "binary"}),
        (
            b"%PDF-1.7\nprivate\n%%EOF\n",
            {"format": "pdf", "pdf_version": "1.7", "eof_marker": True},
        ),
        (b"%PDF-2.0\n", {"format": "pdf", "pdf_version": "2.0", "eof_marker": False}),
    ],
)
def test_identities_and_minimal_metadata(tmp_path, capsys, data, expected):
    file = tmp_path / "sensitive-name.docx"
    file.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    first = _invoke(file, tmp_path, capsys)
    assert first["metadata"] == {"size_bytes": len(data), "sha256": digest, **expected}
    assert first["target"] == "sha256:" + digest
    moved = file.rename(tmp_path / "another-name")
    second = _invoke(moved, tmp_path, capsys)
    assert first["metadata"] == second["metadata"]
    assert first["run_id"] != second["run_id"]
    assert moved.read_bytes() == data
    assert "secret text" not in Case(tmp_path, "review").findings_path.read_text()
    assert "document_metadata" not in load_registry()


def _zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in entries:
            archive.writestr(name, b"private")
    return buf.getvalue()


@pytest.mark.parametrize(
    "member,kind",
    [
        ("word/document.xml", "word"),
        ("xl/workbook.xml", "spreadsheet"),
        ("ppt/presentation.xml", "presentation"),
    ],
)
def test_office_structure_only(tmp_path, capsys, member, kind, monkeypatch):
    path = tmp_path / "supplied.bin"
    path.write_bytes(
        _zip(["[Content_Types].xml", member, "docProps/core.xml", "other/vbaProject.bin"])
    )
    monkeypatch.setattr(zipfile.ZipFile, "open", lambda *a, **kw: pytest.fail("member opened"))
    raw = _invoke(path, tmp_path, capsys)["metadata"]
    assert raw["format"] == "zip" and raw["office_family"] == kind
    assert raw["core_properties"] and raw["vba_project"]
    assert raw["entries"] == 4 and raw["declared_bytes"] == 28


def test_never_extracts_or_records_member_names(tmp_path, capsys):
    path = tmp_path / "supplied.zip"
    path.write_bytes(_zip(["../secret-filename", "/absolute/x", "sub/archive.zip"]))
    raw = _invoke(path, tmp_path, capsys)["metadata"]
    assert raw["format"] == "zip" and raw["entries"] == 3
    assert "office_family" not in raw
    assert "secret-filename" not in json.dumps(raw)
    assert not (tmp_path.parent / "secret-filename").exists()


@pytest.mark.parametrize(
    "kind",
    [
        "missing",
        "directory",
        "symlink",
        "parent_link",
        "fifo",
        "oversize",
        "invalid_zip",
        "too_many_entries",
        "large_index",
        "invalid_pdf",
    ],
)
def test_rejected_document_has_private_failure_receipt(tmp_path, capsys, kind):
    path = tmp_path / "private-item"
    if kind == "directory":
        path.mkdir()
    elif kind == "symlink":
        src = tmp_path / "src"
        src.write_bytes(b"text")
        path.symlink_to(src)
    elif kind == "parent_link":
        path.symlink_to(tmp_path)
        path = path / "hidden"
        (tmp_path / "hidden").write_bytes(b"text")
    elif kind == "fifo":
        os.mkfifo(path)
    elif kind == "oversize":
        with path.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
    elif kind == "invalid_zip":
        path.write_bytes(b"PK\x03\x04bad")
    elif kind == "too_many_entries":
        path.write_bytes(_zip([str(i) for i in range(1025)]))
    elif kind == "large_index":
        path.write_bytes(_zip([str(i) + "x" * 40000 for i in range(30)]))
    elif kind == "invalid_pdf":
        path.write_bytes(b"%PDF-x.x")
    output = _invoke(path, tmp_path, capsys, ok=False)
    assert output["error"] and "private" not in output["error"]
    assert not (tmp_path / "review" / "findings.jsonl").exists()


def test_command_text_and_case_boundary(tmp_path, capsys):
    file = tmp_path / "sample"
    file.write_bytes(b"example\n")
    args = ["--cases-dir", str(tmp_path), "inspect-document", str(file), "--case"]
    assert cli.main([*args, "../unsafe"]) == 2
    assert "case" in capsys.readouterr().err
    assert cli.main([*args, "review"]) == 0
    output = capsys.readouterr().out
    assert "13550350" in output and "utf8-text" in output and "8" in output
    assert cli.main([*args[:-2], str(tmp_path / "missing"), "--case", "review"]) == 1
    assert "failed" in capsys.readouterr().err.lower()
    assert verify_case(tmp_path, "review") == ([], [])


def test_prevent_case_writes_to_input(tmp_path, capsys):
    path = tmp_path / "sample"
    path.write_bytes(b"example")
    _invoke(path, tmp_path, capsys)
    case = Case(tmp_path, "review")
    before = (case.evidence_path.read_bytes(), case.findings_path.read_bytes())
    alias = tmp_path / "alias"
    os.link(case.findings_path, alias)
    for source in (case.evidence_path, alias):
        assert (
            cli.main(
                ["--cases-dir", str(tmp_path), "inspect-document", str(source), "--case", "review"]
            )
            == 2
        )
        assert "case" in capsys.readouterr().err
    assert before == (case.evidence_path.read_bytes(), case.findings_path.read_bytes())


def test_relative_source_and_export(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "file.bin"
    path.write_bytes(_zip(["[Content_Types].xml", "word/document.xml", "xl/workbook.xml"]))
    assert cli.main(["inspect-document", "file.bin", "--case", "review"]) == 0
    assert "office_family" not in capsys.readouterr().out
    assert cli.main(["export", "review", "--vault", "vault"]) == 0
    note = next((tmp_path / "vault").rglob("*.md")).read_text()
    assert "target_type: document" in note
    assert "categories: [document]" in note and "passive_only: true" in note
    assert "file.bin" not in note


def test_overlong_path_does_not_disclose_input_with_existing_case(tmp_path, capsys):
    p = tmp_path / "sample-okay"
    p.write_bytes(b"test")
    _invoke(p, tmp_path, capsys)
    _invoke(tmp_path / ("private" * 620), tmp_path, capsys, ok=False)


def test_changed_input_records_no_observation(tmp_path, capsys, monkeypatch):
    p = tmp_path / "changing-input"
    p.write_bytes(b"before")
    original = os.fstat
    inode = p.stat().st_ino

    def change(fd):
        info = original(fd)
        if info.st_ino == inode and info.st_size == 6:
            p.write_bytes(b"after")
        return info

    monkeypatch.setattr(os, "fstat", change)
    report = _invoke(p, tmp_path, capsys, ok=False)
    assert "changed" in report["error"]
