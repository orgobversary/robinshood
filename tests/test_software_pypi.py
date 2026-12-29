from __future__ import annotations

import json

import httpx
import pytest

from robinshood import cli
from robinshood.core.case import Case
from robinshood.core.case_verifier import verify_case
from robinshood.core.detect import detect_target_type, validate_target
from robinshood.core.export import render_note
from robinshood.core.http import RetryTransport
from robinshood.core.pivot import suggest_next
from robinshood.core.registry import load_registry
from robinshood.core.runner import run_module
from robinshood.core.sweep import SweepError, select_modules
from robinshood.core.types import RunContext

_NAME = "software_pypi"
_PROJECT = "pkg:pypi/Example_Package"
_PIN = f"{_PROJECT}@1.0.0"
_BASE = "https://pypi.org/pypi/example-package"
_URL = f"{_BASE}/1.0.0/json"
_INFO = {
    "name": "Example.Package",
    "version": "1.0.0",
    "requires_python": ">=3.10",
    "license": "MIT",
    "requires_dist": ["Example_Dependency>=2", "Other @ https://example.invalid/private"],
    "project_urls": {"Homepage": "https://example.invalid/secret-link"},
    "author_email": "person@example.org",
    "description": "ignored biography",
}
_FILE = {
    "filename": "example_package-1.0.0.tar.gz",
    "size": 1234,
    "digests": {"sha256": "ab" * 32},
    "upload_time_iso_8601": "2026-01-02T03:04:05.123456Z",
    "yanked": False,
    "url": "https://example.invalid/do-not-download",
}
_BODY = {"info": _INFO, "urls": [_FILE], "unexpected": "ignored"}


@pytest.fixture(autouse=True)
def _isolate_operator_settings(monkeypatch):
    for key in ("PROXY", "TOR_ROTATE", "USER_AGENT", "CACHE_DIR", "CACHE_TTL"):
        monkeypatch.delenv(f"ROBINSHOOD_{key}", raising=False)


def _lookup(response, *, target=_PIN, options=None, expected_url=_URL, attempts=1):
    calls = []

    def handler(request):
        calls.append((request.method, str(request.url)))
        if isinstance(response, Exception):
            raise response
        return response

    transport = RetryTransport(httpx.MockTransport(handler), sleep=lambda _: None)
    with httpx.Client(transport=transport, follow_redirects=True) as client:
        ctx = RunContext(http=client, env={}, options=options or {})
        result = run_module(load_registry()[_NAME], target, ctx)
    assert calls == [("GET", expected_url)] * attempts
    return result


def test_registry_and_target_scope():
    registry = load_registry()
    spec = registry[_NAME].spec
    assert spec.category == "software"
    assert spec.passive and not spec.requires_bin and not spec.requires_key
    assert spec.consumes == "package"
    assert spec.produces == ("package_release", "package_distribution")
    assert detect_target_type(_PIN) == detect_target_type(_PROJECT) == "package"
    assert detect_target_type("example-package") == "username"
    assert detect_target_type("example.org") == "domain"
    with pytest.raises(ValueError):
        validate_target(_PIN, "email")
    assert detect_target_type(_PIN.upper()) is None
    with pytest.raises(ValueError):
        validate_target(_PIN.upper(), "email")
    with pytest.raises(SweepError, match="explicit"):
        select_modules(registry, _PIN, {})


@pytest.mark.parametrize(
    "target",
    [
        "example-package",
        "pkg:npm/example-package",
        "pkg:pypi/",
        "pkg:pypi/-option",
        "pkg:pypi/../example",
        "pkg:pypi/example%2fpath",
        "pkg:pypi/example?text=secret",
        "pkg:pypi/naïve",
        "pkg:pypi/" + "x" * 129,
        "pkg:pypi/example@",
        "pkg:pypi/example@1/0.0",
        "pkg:pypi/example@1.0.0#fragment",
        "pkg:pypi/example@" + "1" * 65,
    ],
)
def test_rejects_invalid_identifiers_before_http(target):
    result = _lookup(httpx.Response(200, json=_BODY), target=target, attempts=0)
    assert not result.ok and "package" in result.error
    if target.startswith("pkg:"):
        assert detect_target_type(target) is None


def test_project_metadata_is_scoped_and_minimal():
    result = _lookup(httpx.Response(200, json=_BODY), target=_PROJECT, expected_url=f"{_BASE}/json")
    assert result.ok, result.error
    assert result.options == {"include_files": False}
    (release,) = result.findings
    assert release.type == "package_release"
    assert release.target == _PROJECT
    assert release.value == "pkg:pypi/example-package@1.0.0"
    assert release.source_url == f"{_BASE}/json"
    assert release.raw == {
        "name": "Example.Package",
        "version": "1.0.0",
        "requires_python": ">=3.10",
        "license": "MIT",
        "dependency_names": ["example-dependency", "other"],
        "project_url_count": 1,
        "distribution_count": 1,
    }
    assert suggest_next(load_registry(), result.findings) == []


def test_distribution_order_duplicates_and_retained_fields():
    other = {**_FILE, "filename": "example_package-1.0.0-py3-none-any.whl", "yanked": True}
    orders = []
    for files in ([_FILE, other, _FILE], [_FILE, _FILE, other]):
        result = _lookup(
            httpx.Response(200, json={**_BODY, "urls": files}), options={"include_files": True}
        )
        assert result.ok, result.error
        assert all(finding.source_url == _URL for finding in result.findings)
        release, *rows = result.findings
        assert [f.value for f in rows] == [other["filename"], _FILE["filename"], _FILE["filename"]]
        assert all(f.type == "package_distribution" for f in rows)
        assert rows[-1].raw == {
            "release": release.value,
            "sha256": "ab" * 32,
            "size": 1234,
            "upload_time_iso_8601": _FILE["upload_time_iso_8601"],
            "yanked": False,
        }
        orders.append([(f.type, f.value, f.raw) for f in result.findings])
    assert orders[0] == orders[1]


@pytest.mark.parametrize("fraction", ["", ".1", ".123", ".12345", ".123456"])
def test_upload_time_keeps_provider_precision(fraction):
    uploaded = f"2024-02-29T03:04:05{fraction}Z"
    body = {**_BODY, "urls": [{**_FILE, "upload_time_iso_8601": uploaded}]}
    result = _lookup(httpx.Response(200, json=body), options={"include_files": True})
    assert result.ok, result.error
    assert result.findings[1].raw["upload_time_iso_8601"] == uploaded


def test_minimal_release_with_no_files():
    info = {"name": "example-package", "version": "1.0.0", "requires_dist": None}
    result = _lookup(
        httpx.Response(200, json={"info": info, "urls": []}), options={"include_files": True}
    )
    assert result.ok, result.error
    (release,) = result.findings
    assert release.raw["distribution_count"] == 0
    assert release.raw["dependency_names"] == []


def test_metadata_is_bounded_and_dependency_names_are_normalized():
    info = {
        **_INFO,
        "license": "legacy text\nprivate@example.org",
        "license_expression": "BSD-3-Clause",
        "requires_dist": ["Zed [extra]", "A.B>=2", "a___b; python_version < '3.11'"],
    }
    short = {key: _FILE[key] for key in ("filename", "size", "digests")}
    result = _lookup(
        httpx.Response(200, json={"info": info, "urls": [short]}),
        options={"include_files": True},
    )
    assert result.ok, result.error
    release, artifact = result.findings
    assert release.raw["dependency_names"] == ["a-b", "zed"]
    assert release.raw["license_expression"] == "BSD-3-Clause"
    assert "license" not in release.raw
    assert set(artifact.raw) == {"size", "release", "sha256"}


def test_direct_options_must_be_boolean():
    result = _lookup(
        httpx.Response(200, json=_BODY), options={"include_files": "false"}, attempts=0
    )
    assert not result.ok and "include_files" in result.error


def test_distribution_count_requires_object_rows_even_without_details():
    result = _lookup(httpx.Response(200, json={**_BODY, "urls": [None]}))
    assert not result.ok and "distribution" in result.error


@pytest.mark.parametrize(
    ("response", "error", "attempts"),
    [
        (httpx.Response(404), None, 1),
        (httpx.Response(301, headers={"Location": "https://example.invalid/secret"}), "301", 1),
        (httpx.Response(206, json=_BODY), "206", 1),
        (httpx.Response(429), "rate limit", 3),
        (httpx.Response(500, text="secret"), "500", 1),
        (httpx.ReadTimeout("slow"), "ReadTimeout", 1),
        (httpx.Response(200, content=b'{"info":'), "JSON", 1),
        (httpx.Response(200, content=b"\xff"), "JSON", 1),
    ],
)
def test_provider_outcomes(response, error, attempts):
    result = _lookup(response, attempts=attempts)
    assert result.findings == []
    assert result.ok is (error is None)
    if error is not None:
        assert error in result.error
        assert "secret" not in result.error


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {},
        {"info": None, "urls": []},
        {"info": _INFO},
        {**_BODY, "urls": {}},
        {**_BODY, "urls": [_FILE] * 513},
        {**_BODY, "info": {**_INFO, "name": "different"}},
        {**_BODY, "info": {**_INFO, "name": "Example_Package\n"}},
        {**_BODY, "info": {**_INFO, "version": "2.0.0"}},
        {**_BODY, "info": {**_INFO, "version": None}},
        {**_BODY, "info": {**_INFO, "requires_python": 3}},
        {**_BODY, "info": {**_INFO, "requires_dist": "not-a-list"}},
        {**_BODY, "info": {**_INFO, "requires_dist": [42]}},
        {**_BODY, "info": {**_INFO, "requires_dist": ["/invalid"]}},
        {**_BODY, "info": {**_INFO, "requires_dist": ["-invalid"]}},
        {**_BODY, "info": {**_INFO, "requires_dist": ["example"] * 1025}},
        {**_BODY, "info": {**_INFO, "project_urls": []}},
        {**_BODY, "urls": [None]},
        {**_BODY, "urls": [_FILE, {**_FILE, "filename": "../escape"}]},
        {**_BODY, "urls": [{**_FILE, "size": True}]},
        {**_BODY, "urls": [{**_FILE, "digests": {"sha256": "secret"}}]},
        {**_BODY, "urls": [{**_FILE, "yanked": "false"}]},
        {**_BODY, "urls": [{**_FILE, "upload_time_iso_8601": "yesterday"}]},
        {**_BODY, "urls": [{**_FILE, "upload_time_iso_8601": "2025-02-29T00:00:00Z"}]},
    ],
)
def test_invalid_metadata_fails_without_partial_findings(payload):
    result = _lookup(httpx.Response(200, json=payload), options={"include_files": True})
    assert not result.ok
    assert "PyPI" in result.error
    assert "secret" not in result.error
    assert result.findings == []


def test_cli_package_lookup_cache_and_evidence(monkeypatch, tmp_path, capsys):
    requests = []

    def reply(request):
        requests.append(request)
        return httpx.Response(200, json=_BODY)

    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: httpx.MockTransport(reply))
    args = [
        "--cases-dir",
        str(tmp_path),
        "--cache-ttl",
        "300",
        "run",
        _NAME,
        _PIN,
        "--option",
        "include_files=true",
        "--case",
        "demo",
        "--json",
    ]
    for hits in (0, 1):
        assert cli.main(args) == 0
        output = json.loads(capsys.readouterr().out)
        assert output["cached_responses"] == hits
        assert output["options"] == {"include_files": True}
        assert [row["type"] for row in output["findings"]] == [
            "package_release",
            "package_distribution",
        ]
    (request,) = requests
    assert (request.method, str(request.url)) == ("GET", _URL)
    assert request.headers["accept-encoding"] == "identity"
    assert request.extensions["timeout"]["read"] == 15.0
    assert "authorization" not in request.headers
    case = Case(tmp_path, "demo")
    receipts = case.load_evidence()
    assert [row["cached"] for row in receipts] == [False, True]
    assert all(row["options"] == {"include_files": True} for row in receipts)
    (contact,) = case.load_contacts()
    assert contact["destination"] == _URL
    assert contact["run_id"] == receipts[0]["run_id"]
    assert "secret-link" not in case.findings_path.read_text()
    assert "person@example.org" not in case.findings_path.read_text()
    assert verify_case(tmp_path, "demo") == ([], [])
    note = render_note(
        "demo", case.load_findings(), receipts, module_info={_NAME: ("software", True)}
    )
    assert "target_type: package" in note and "categories: [software]" in note
    assert "pkg:pypi/example-package@1.0.0" in note


@pytest.mark.parametrize("status, code", [(404, 0), (500, 1)])
def test_cli_records_missing_and_unavailable_releases(status, code, monkeypatch, tmp_path, capsys):
    requests = []

    def reply(request):
        requests.append(str(request.url))
        return httpx.Response(status, text="private detail")

    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: httpx.MockTransport(reply))
    args = [
        "--cases-dir",
        str(tmp_path),
        "--no-cache",
        "run",
        _NAME,
        _PIN,
        "--case",
        "demo",
        "--json",
    ]
    assert cli.main(args) == code
    assert requests == [_URL]
    output = json.loads(capsys.readouterr().out)
    case = Case(tmp_path, "demo")
    (row,) = case.load_evidence()
    assert row["ok"] is output["ok"] is (code == 0)
    assert row["error"] == output["error"]
    assert row["finding_count"] == 0 and not case.findings_path.exists()
    assert "private detail" not in case.evidence_path.read_text()
    assert verify_case(tmp_path, "demo") == ([], [])


@pytest.mark.parametrize("option", ["include_files=maybe", "url=https://example.invalid/"])
def test_cli_rejects_unsupported_controls_before_setup(option, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "module_context", lambda *a, **kw: pytest.fail("unexpected setup"))
    assert cli.main(["--cases-dir", str(tmp_path), "run", _NAME, _PIN, "--option", option]) == 2
    assert "option" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


class _Stream(httpx.SyncByteStream):
    def __init__(self, chunks):
        self.chunks = chunks
        self.closed = False

    def __iter__(self):
        yield from self.chunks
        pytest.fail("read past response boundary")

    def close(self):
        self.closed = True


@pytest.mark.parametrize("ttl", ["0", "60"])
@pytest.mark.parametrize(
    ("headers", "chunks"),
    [
        ({"Content-Length": "2097153"}, []),
        ({"Content-Encoding": "gzip"}, []),
        ({}, [b"x" * 1048576, b"y" * 1048576, b"z"]),
    ],
)
def test_response_limit_precedes_cache_and_json(
    headers, chunks, ttl, monkeypatch, tmp_path, capsys
):
    stream = _Stream(chunks)
    calls = []

    def reply(request):
        calls.append(str(request.url))
        return httpx.Response(200, headers=headers, stream=stream)

    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: httpx.MockTransport(reply))
    args = [
        "--cases-dir",
        str(tmp_path),
        "--cache-ttl",
        ttl,
        "run",
        _NAME,
        _PIN,
        "--case",
        "demo",
        "--json",
    ]
    assert cli.main(args) == 1
    output = json.loads(capsys.readouterr().out)
    assert "response" in output["error"] and output["findings"] == []
    assert stream.closed and calls == [_URL]
    assert not list((tmp_path / ".cache").glob("*.json"))
    case = Case(tmp_path, "demo")
    (row,) = case.load_evidence()
    assert row["status"] == "failure" and row["finding_count"] == 0
    assert verify_case(tmp_path, "demo") == ([], [])


def test_retry_bodies_are_closed_without_unbounded_reads():
    streams = []

    def reply(request):
        stream = _Stream([])
        streams.append(stream)
        return httpx.Response(429, stream=stream)

    transport = RetryTransport(httpx.MockTransport(reply), sleep=lambda _: None)
    with httpx.Client(transport=transport) as client:
        result = run_module(load_registry()[_NAME], _PIN, RunContext(http=client, env={}))
    assert not result.ok and "rate limit" in result.error
    assert len(streams) == 3 and all(stream.closed for stream in streams)
