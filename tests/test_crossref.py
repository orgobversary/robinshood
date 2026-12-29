from __future__ import annotations

import json

import httpx
import pytest

from robinshood import cli
from robinshood.core.case import Case
from robinshood.core.case_verifier import verify_case
from robinshood.core.detect import detect_target_type, validate_target
from robinshood.core.pivot import suggest_next
from robinshood.core.registry import load_registry
from robinshood.core.runner import run_module
from robinshood.core.sweep import SweepError, select_modules
from robinshood.core.types import RunContext

_NAME = "crossref_metadata"
_DOI = "doi:10.1234/Sample.1"
_MEMBER = "crossref:member/123"
_ROOT = "https://api.crossref.org/"
_WORK = {
    "DOI": "10.1234/sample.1",
    "type": "journal-article",
    "title": ["Science et données"],
    "publisher": "Example Press",
    "issued": {"date-parts": [[2024, 2, 29]]},
    "author": [{"family": "private"}],
    "link": [{"URL": "https://example.invalid/private"}],
    "member": "123",
    "abstract": "private",
}
_ORG = {
    "id": 123,
    "primary-name": "Éditions Exemple",
    "counts": {"total-dois": 30},
    "location": "private",
    "prefixes": ["private"],
    "contacts": ["private"],
}


def _reply(message, kind="work"):
    return httpx.Response(
        200, json={"status": "ok", "message-type": kind, "message": message, "extra": "ignored"}
    )


def _lookup(reply, target=_DOI, *, requests=1):
    calls = []

    def handler(request):
        calls.append(request)
        if isinstance(reply, Exception):
            raise reply
        return reply

    with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True) as client:
        reg = load_registry()
        result = run_module(reg[_NAME], target, RunContext(http=client, env={}))
    assert len(calls) == requests
    if requests:
        (call,) = calls
        route = "members/123" if target == _MEMBER else "works/10.1234/sample.1"
        assert call.method == "GET" and str(call.url) == _ROOT + route
        assert call.headers["accept-encoding"] == "identity" and "authorization" not in call.headers
    assert "private" not in str(result.findings) and "private" not in (result.error or "")
    assert not suggest_next(reg, result.findings)
    return result


def test_discovery_and_explicit_scope():
    registry = load_registry()
    spec = registry[_NAME].spec
    assert spec.passive and not spec.requires_key and not spec.requires_bin
    assert spec.category == "research" and spec.consumes == "crossref"
    for value in (_DOI, _MEMBER):
        assert detect_target_type(value) == "crossref"
        validate_target(value, "crossref")
        with pytest.raises(SweepError, match="explicit"):
            select_modules(registry, value, {})
    assert detect_target_type("123") == "username"
    assert detect_target_type("https://example.org/article") == "url"


@pytest.mark.parametrize(
    "target",
    [
        "123",
        "10.1234/sample",
        "doi:10.123/short",
        "doi:10.1234/../host",
        "doi:10.1234/bad%2Fpath",
        "doi:10.1234/x?query",
        "doi:10.1234/x#frag",
        "doi:10.1234/é",
        "doi:10.1234/" + "a" * 181,
        "doi:10.1234/article@sample.org",
        "crossref:member/0",
        "crossref:member/0001",
        "crossref:member/123/works",
        "crossref:member/1@sample.org",
        "crossref:member/12345678901",
    ],
)
def test_invalid_identifier_never_requests(target):
    result = _lookup(_reply(_WORK), target, requests=0)
    assert not result.ok and not result.findings
    if ":" in target:
        assert detect_target_type(target) is None
        with pytest.raises(ValueError):
            validate_target(target, "email")


@pytest.mark.parametrize(
    "parts,issued", [([2024], "2024"), ([2024, 2], "2024-02"), ([2024, 2, 29], "2024-02-29")]
)
def test_work_keeps_partial_date_and_minimal_fields(parts, issued):
    result = _lookup(_reply({**_WORK, "issued": {"date-parts": [parts]}}))
    assert result.ok, result.error
    (f,) = result.findings
    assert f.target == _DOI and f.type == "publication" and f.value == _DOI.lower()
    assert f.source_url == _ROOT + "works/10.1234/sample.1"
    assert f.raw == {
        "title": "Science et données",
        "publisher": "Example Press",
        "type": "journal-article",
        "issued": issued,
    }


def test_organization_record():
    result = _lookup(_reply(_ORG, "member"), _MEMBER)
    assert result.ok
    (f,) = result.findings
    assert f.type == "publishing_organization" and f.value == _MEMBER
    assert f.source_url == _ROOT + "members/123"
    assert f.raw == {"primary_name": "Éditions Exemple", "total_dois": 30}


@pytest.mark.parametrize(
    "target,kind,record",
    [
        (_DOI, "work", {"DOI": _WORK["DOI"], "type": "book", "title": []}),
        (_MEMBER, "member", {"id": 123, "primary-name": "Example"}),
    ],
)
def test_minimal_record(target, kind, record):
    result = _lookup(_reply(record, kind), target)
    assert result.ok and len(result.findings) == 1
    assert "issued" not in result.findings[0].raw


@pytest.mark.parametrize(
    "body",
    [
        {"DOI": "10.1234/other"},
        {"DOI": None},
        {"type": False},
        {"publisher": 123},
        {"title": "not a list"},
        {"title": ["bad\ntext"]},
        {"title": ["x" * 1025]},
        {"issued": None},
        {"issued": {"date-parts": []}},
        {"issued": {"date-parts": [[]]}},
        {"issued": {"date-parts": [[True]]}},
        {"issued": {"date-parts": [[2023, 2, 29]]}},
        {"issued": {"date-parts": [[2024, 13]]}},
        {"issued": {"date-parts": [[2020], [2021]]}},
    ],
)
def test_work_rejects_invalid_data(body):
    result = _lookup(_reply({**_WORK, **body}))
    assert not result.ok and "Crossref" in result.error and not result.findings


@pytest.mark.parametrize(
    "body",
    [
        {"id": 456},
        {"id": "123"},
        {"primary-name": ""},
        {"counts": False},
        {"counts": {"total-dois": True}},
        {"counts": {"total-dois": -1}},
    ],
)
def test_member_rejects_invalid_data(body):
    result = _lookup(_reply({**_ORG, **body}, "member"), _MEMBER)
    assert not result.ok and "Crossref" in result.error and not result.findings


@pytest.mark.parametrize(
    "reply,error",
    [
        (httpx.Response(404), None),
        (httpx.Response(429), "429"),
        (httpx.Response(500, text="private"), "500"),
        (httpx.Response(302, headers={"location": "https://example.invalid/private"}), "302"),
        (httpx.Response(200, content=b'{"private":'), "JSON"),
        (httpx.Response(200, headers={"Content-Length": "2097153"}), "byte limit"),
        (httpx.Response(200, json=[]), "Crossref"),
        (httpx.Response(200, json={"status": "error", "message": "private"}), "Crossref"),
        (_reply(None), "Crossref"),
        (_reply(_ORG, "member"), "Crossref"),
        (httpx.ReadTimeout("timeout"), "ReadTimeout"),
    ],
)
def test_provider_outcomes(reply, error):
    result = _lookup(reply)
    assert not result.findings and result.ok == (error is None)
    if error:
        assert error in result.error


def test_cli_receipts_and_cache(tmp_path, monkeypatch, capsys):
    calls = []

    def reply(request):
        calls.append(str(request.url))
        return _reply(_WORK)

    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: httpx.MockTransport(reply))
    for key in ("CACHE_DIR", "TOR_ROTATE", "USER_AGENT", "PROXY"):
        monkeypatch.delenv("ROBINSHOOD_" + key, raising=False)
    args = ["--cases-dir", str(tmp_path), "--cache-ttl", "300", "run", _NAME]
    assert cli.main([*args, "doi:invalid"]) == 2 and not calls
    assert list(tmp_path.iterdir()) == []
    for hits in (0, 1):
        assert cli.main([*args, _DOI, "--case", "demo", "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["cached_responses"] == hits
    case = Case(tmp_path, "demo")
    assert calls == [_ROOT + "works/10.1234/sample.1"]
    assert len(case.load_contacts()) == 1 and verify_case(tmp_path, "demo") == ([], [])
    assert "private" not in case.findings_path.read_text()
    assert case.load_findings()[0]["raw"]["issued"] == "2024-02-29"


@pytest.mark.parametrize("status,code", [(404, 0), (429, 1), (500, 1)])
def test_empty_failure_and_retry_receipts(tmp_path, monkeypatch, capsys, status, code):
    requests = []

    def reply(request):
        requests.append(str(request.url))
        return httpx.Response(status, text="private", headers={"Retry-After": "0"})

    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: httpx.MockTransport(reply))
    for key in ("TOR_ROTATE", "USER_AGENT", "PROXY"):
        monkeypatch.delenv("ROBINSHOOD_" + key, raising=False)
    args = [
        "--cases-dir",
        str(tmp_path),
        "--no-cache",
        "run",
        _NAME,
        _MEMBER,
        "--json",
        "--case",
        "demo",
    ]
    assert cli.main(args) == code
    output = json.loads(capsys.readouterr().out)
    case = Case(tmp_path, "demo")
    (receipt,) = case.load_evidence()
    assert receipt["ok"] is output["ok"] is (code == 0)
    assert receipt["finding_count"] == 0 and not case.findings_path.exists()
    assert "private" not in case.evidence_path.read_text()
    assert requests == [_ROOT + "members/123"] * (3 if status == 429 else 1)
    assert [row["destination"] for row in case.load_contacts()] == requests
    assert verify_case(tmp_path, "demo") == ([], [])
