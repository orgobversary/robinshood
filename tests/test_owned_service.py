from __future__ import annotations

import json
from unittest.mock import Mock

import httpx
import pytest

from robinshood import cli
from robinshood.core.api_library import build_api_index, render_api_note
from robinshood.core.case import Case
from robinshood.core.case_verifier import verify_case
from robinshood.core.detect import detect_target_type, validate_target
from robinshood.core.pivot import suggest_next
from robinshood.core.registry import load_registry
from robinshood.core.runner import run_module
from robinshood.core.sweep import SweepError, missing_requirements, select_modules
from robinshood.core.types import RunContext

_NAME = "owned_service"
_ENV = "ROBINSHOOD_OWNED_DOMAIN"
_TARGET = "owned:example.org"
_URL = "https://example.org/"
_POLICY = _URL + ".well-known/security.txt"


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    for key in ("OWNED_DOMAIN", "CACHE_DIR", "TOR_ROTATE", "USER_AGENT", "PROXY"):
        monkeypatch.delenv("ROBINSHOOD_" + key, raising=False)
    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: pytest.fail("unexpected client"))
    monkeypatch.setattr(cli, "new_identity", lambda *args: pytest.fail("unexpected rotation"))


def test_active_configured_module_only(capsys):
    reg = load_registry()
    entry = reg[_NAME]
    assert not entry.spec.passive and not entry.spec.requires_bin and not entry.spec.requires_key
    assert missing_requirements(entry, {}) == [_ENV]
    assert missing_requirements(entry, {_ENV: "example.org"}) == []
    assert detect_target_type(_TARGET) == entry.spec.consumes == "owned"
    assert detect_target_type("example.org") == "domain"
    assert entry not in reg.consuming("domain")
    with pytest.raises(SweepError, match="explicit"):
        select_modules(reg, _TARGET, {_ENV: "example.org"}, include_unavailable=True)
    for env, configured in [({}, False), ({_ENV: "example.org"}, True)]:
        row = next(row for row in build_api_index(reg, env) if _NAME in row.used_by_modules)
        assert row.configured is configured and not row.passive and not row.requires_key
        assert f"requires_config: [{_ENV}]" in render_api_note(row)
        assert "example.org" not in render_api_note(row)
    assert cli.main(["list"]) == 0
    assert _ENV in next(line for line in capsys.readouterr().out.splitlines() if _NAME in line)


@pytest.mark.parametrize(
    "host",
    [
        "",
        "example.org.",
        "Example.org",
        "example.org:443",
        "example.org/a",
        "example.org?x=1",
        "example.org#frag",
        "example.org%00",
        "sub@example.org",
        "*.example.org",
        "example.org\n",
        "192.0.2.1",
        "[2001:db8::1]",
        "0x7f.0x1",
        "localhost",
        ".example.org",
        "é.example.org",
        "example..org",
        "-host.example.org",
        "a" * 64 + ".org",
        ".".join(["a" * 63] * 4),
    ],
)
def test_no_address_path_or_ambiguous_host(host):
    value = "owned:" + host
    with pytest.raises(ValueError):
        validate_target(value, "owned")
    with pytest.raises(ValueError):
        validate_target(value, "email")
    if value == value.strip():
        assert detect_target_type(value) is None
    entry = load_registry()[_NAME]
    client = Mock()
    with pytest.raises(ValueError):
        entry.run(value, RunContext(http=client, env={_ENV: host}))
    assert not client.mock_calls


@pytest.mark.parametrize(
    "configured", [None, "", "other.example.org", "org", "*.org", "example.org,example.net"]
)
def test_exact_configuration_required_before_tor_and_client(
    configured, monkeypatch, tmp_path, capsys
):
    env = {}
    if configured is not None:
        monkeypatch.setenv(_ENV, configured)
        env[_ENV] = configured
    args = [
        "--cases-dir",
        str(tmp_path),
        "--proxy",
        "socks5://example.invalid:9050",
        "--tor-rotate",
        "run",
        _NAME,
        _TARGET,
        "--yes",
    ]
    assert cli.main(args) == 2
    assert _ENV in capsys.readouterr().err
    assert not list(tmp_path.iterdir())
    client = Mock()
    result = run_module(load_registry()[_NAME], _TARGET, RunContext(http=client, env=env))
    assert not result.ok and _ENV in result.error and not client.mock_calls


def test_active_confirmation_options_and_rotation(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv(_ENV, "example.org")
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    args = ["--cases-dir", str(tmp_path), "run", _NAME, _TARGET]
    assert cli.main(args) == 2 and "confirmation" in capsys.readouterr().err
    assert cli.main([*args, "--yes", "--option", "endpoint=//example.invalid"]) == 2
    assert "endpoint" in capsys.readouterr().err
    assert cli.main(["--tor-rotate", *args, "--yes"]) == 2
    assert "SOCKS" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


class _NoBody(httpx.SyncByteStream):
    def __iter__(self):
        pytest.fail("HEAD body consumed")


def _response(status, cert=None, headers=None):
    extensions = {}
    if cert is not None:
        stream = Mock()
        stream.get_extra_info.return_value.getpeercert.return_value = cert
        extensions["network_stream"] = stream
    return httpx.Response(status, headers=headers, stream=_NoBody(), extensions=extensions)


def _run(response, options=None):
    calls = []

    def handler(request):
        calls.append((request.method, str(request.url)))
        if isinstance(response, Exception):
            raise response
        return response

    with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True) as client:
        ctx = RunContext(http=client, env={_ENV: "example.org"}, options=options or {})
        result = run_module(load_registry()[_NAME], _TARGET, ctx)
    assert calls == [("HEAD", _POLICY if options else _URL)]
    assert not suggest_next(load_registry(), result.findings)
    assert "private" not in str(result)
    return result


def test_minimized_https_and_certificate_metadata():
    cert = {
        "notBefore": "Feb 29 12:34:56 2024 GMT",
        "notAfter": "Mar  1 10:11:12 2025 GMT",
        "subjectAltName": [("DNS", "private.example.org")],
    }
    headers = {
        "strict-transport-security": "private",
        "set-cookie": "id=private",
        "content-length": "999999999",
    }
    response = _response(200, cert, headers)
    result = _run(response)
    assert result.ok, result.error
    status, validity = result.findings
    assert (status.type, status.value) == ("https_status", "200")
    assert status.raw == {"hsts_present": True, "tls_dates_available": True}
    assert (validity.type, validity.value) == ("tls_expiry", "2025-03-01T10:11:12Z")
    assert validity.raw == {"valid_from": "2024-02-29T12:34:56Z"}
    assert status.source_url == validity.source_url == _URL
    assert result.options == {"endpoint": "site"}
    response.extensions["network_stream"].get_extra_info.assert_called_once_with("ssl_object")
    assert response.is_closed


@pytest.mark.parametrize("status", [200, 204, 404])
def test_explicit_policy_path_and_unavailable_tls(status):
    result = _run(_response(status), {"endpoint": "security_txt"})
    assert result.ok
    (f,) = result.findings
    assert f.source_url == _POLICY and f.value == str(status)
    assert f.raw == {"hsts_present": False, "tls_dates_available": False}


@pytest.mark.parametrize(
    "cert",
    [
        {"notBefore": "private"},
        {"notBefore": 123, "notAfter": "private"},
        {"notBefore": "Mar  1 10:11:12 2025 GMT", "notAfter": "Feb 29 12:34:56 2024 GMT"},
        {"notBefore": "private", "notAfter": "Mar  1 10:11:12 2025 GMT"},
        {"notBefore": "Feb 30 10:11:12 2024 GMT", "notAfter": "Mar  1 10:11:12 2025 GMT"},
        {"notBefore": "Feb 28 10:11:12 2024 GMT", "notAfter": "Mar  1 10:11:12 2025 PST"},
    ],
)
def test_invalid_certificate_dates(cert):
    result = _run(_response(200, cert))
    assert not result.ok and not result.findings and "TLS" in result.error


@pytest.mark.parametrize("status", [301, 302, 307, 308, 401, 403, 404, 405, 429, 500])
def test_no_redirects_or_error_details(status):
    result = _run(_response(status, headers={"Location": "https://example.invalid/private"}))
    assert not result.ok and not result.findings and str(status) in result.error


def test_timeout():
    result = _run(httpx.ReadTimeout("timeout"))
    assert not result.ok and "ReadTimeout" in result.error


def test_invalid_url_error_preserves_class_without_header_content():
    result = _run(httpx.InvalidURL("private"))
    assert not result.ok and "InvalidURL" in result.error


@pytest.mark.parametrize("malformed_redirect", [True, False])
def test_protocol_errors_omit_untrusted_headers(tmp_path, monkeypatch, capsys, malformed_redirect):
    calls = []

    def reply(request):
        calls.append(str(request.url))
        if malformed_redirect:
            return _response(302, headers={"location": "https://example.invalid:private"})
        raise httpx.RemoteProtocolError("illegal header line: private")

    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: httpx.MockTransport(reply))
    monkeypatch.setenv(_ENV, "example.org")
    code = cli.main(
        ["--cases-dir", str(tmp_path), "run", _NAME, _TARGET, "--case", "demo", "--yes", "--json"]
    )
    assert code == 1 and calls == [_URL]
    output = capsys.readouterr()
    assert "private" not in output.out + output.err
    case = Case(tmp_path, "demo")
    assert all("private" not in p.read_text() for p in case.dir.glob("*.jsonl"))
    (contact,) = case.load_contacts()
    assert contact["status"] == ("302" if malformed_redirect else "error")
    assert verify_case(tmp_path, "demo") == ([], [])


def test_direct_unknown_option_stays_offline():
    ctx = RunContext(http=Mock(), env={_ENV: "example.org"}, options={"endpoint": "elsewhere"})
    result = run_module(load_registry()[_NAME], _TARGET, ctx)
    assert not result.ok and not ctx.http.mock_calls


def test_transport_failure_records_no_finding(tmp_path, monkeypatch, capsys):
    def reply(request):
        raise httpx.ReadError("TLS unavailable")

    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: httpx.MockTransport(reply))
    monkeypatch.setenv(_ENV, "example.org")
    code = cli.main(
        [
            "--cases-dir",
            str(tmp_path),
            "--proxy",
            "http://user:private@example.invalid:3128",
            "run",
            _NAME,
            _TARGET,
            "--yes",
            "--case",
            "demo",
            "--json",
        ]
    )
    assert code == 1
    captured = capsys.readouterr()
    assert "private" not in captured.out + captured.err
    case = Case(tmp_path, "demo")
    (row,) = case.load_contacts()
    assert row["destination"] == _URL and "REDACTED" in row["proxy"] and row["status"] == "error"
    assert not case.load_findings() and not case.load_evidence()[0]["ok"]
    assert verify_case(tmp_path, "demo") == ([], [])


def test_retry_no_cache_and_case_receipts(tmp_path, monkeypatch, capsys):
    calls = []

    def reply(request):
        calls.append((request.method, str(request.url)))
        return _response(
            503 if len(calls) in (1, 2) else 200, headers={"retry-after": "0", "server": "private"}
        )

    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kw: httpx.MockTransport(reply))
    monkeypatch.setenv(_ENV, "example.org")
    args = [
        "--cases-dir",
        str(tmp_path),
        "--cache-ttl",
        "300",
        "run",
        _NAME,
        _TARGET,
        "--yes",
        "--option",
        "endpoint=security_txt",
        "--case",
        "demo",
        "--json",
    ]
    for _ in range(2):
        assert cli.main(args) == 0
        result = json.loads(capsys.readouterr().out)
        assert result["cached_responses"] == 0 and result["options"] == {"endpoint": "security_txt"}
    assert calls == [("HEAD", _POLICY)] * 4
    case = Case(tmp_path, "demo")
    assert [e["status"] for e in case.load_contacts()] == ["503", "503", "200", "200"]
    assert len(case.load_evidence()) == 2 and len(case.load_findings()) == 2
    assert all(e["duration_ms"] >= 0 for e in case.load_evidence())
    assert all("private" not in p.read_text() for p in case.dir.glob("*.jsonl"))
    assert not list((tmp_path / ".cache").glob("*.json"))
    assert verify_case(tmp_path, "demo") == ([], [])
