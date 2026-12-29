from __future__ import annotations

import json

import httpx
import pytest

from robinshood import cli
from robinshood.core.case import Case
from robinshood.core.case_verifier import verify_case
from robinshood.core.registry import load_registry
from robinshood.core.runner import run_module
from robinshood.core.types import RunContext

_HEADER = ["timestamp", "original", "statuscode", "mimetype", "digest"]
_ROW = ["20240229120506", "https://example.org/post", "200", "text/html", "A" * 32]
_SNAPSHOT = {
    "available": True,
    "url": "https://web.archive.org/web/20240229120506/https://example.org/post",
    "timestamp": _ROW[0],
    "status": "200",
}


def _run(response, *, closest=False, options=None):
    calls = []

    def reply(request):
        calls.append(request)
        if isinstance(response, Exception):
            raise response
        return response

    name = "wayback_available" if closest else "wayback_cdx"
    target = _ROW[1] if closest else "example.org"
    with httpx.Client(transport=httpx.MockTransport(reply), follow_redirects=True) as client:
        ctx = RunContext(http=client, env={}, options=options or {})
        result = run_module(load_registry()[name], target, ctx)
    assert len(calls) == 1
    return result, calls[0]


def test_capture_time_digest_and_determinism():
    earlier = ["20230101000000", "http://example.org/start", "301", "-", "-"]
    seen = []
    for rows in ([_ROW, earlier, _ROW], [earlier, _ROW, _ROW]):
        result, request = _run(httpx.Response(200, json=[_HEADER, *rows]))
        assert result.ok, result.error
        assert request.method == "GET"
        assert str(request.url).split("?")[0] == "https://web.archive.org/cdx/search/cdx"
        assert dict(request.url.params) == {
            "url": "example.org/*",
            "output": "json",
            "fl": ",".join(_HEADER),
            "limit": "50",
            "collapse": "digest",
        }
        assert request.headers["accept-encoding"] == "identity"
        first, second, third = result.findings
        assert first.value == earlier[1]
        assert second.value == third.value == _ROW[1]
        assert second.raw == {
            **dict(zip(_HEADER, _ROW, strict=True)),
            "captured_at": "2024-02-29T12:05:06Z",
        }
        assert second.source_url == str(request.url)
        seen.append([f.raw for f in result.findings])
    assert seen[0] == seen[1]


def test_header_order_and_old_fields_without_digest():
    response = httpx.Response(200, json=[_HEADER[3::-1], _ROW[3::-1]])
    result, _ = _run(response)
    assert result.ok
    assert result.findings[0].raw["captured_at"] == "2024-02-29T12:05:06Z"
    assert "digest" not in result.findings[0].raw
    assert list(result.findings[0].raw) == [*_HEADER[:-1], "captured_at"]


@pytest.mark.parametrize("body", [[], [_HEADER]])
def test_cdx_empty(body):
    result, _ = _run(httpx.Response(200, json=body))
    assert result.ok and result.findings == []


@pytest.mark.parametrize(
    "body",
    [
        {},
        False,
        [None],
        [[]],
        [["timestamp"]],
        [[*_HEADER, "timestamp"]],
        [_HEADER, _ROW, _ROW[:-1]],
        [_HEADER, [*_ROW, "extra"]],
        [_HEADER, "abcde"],
        [_HEADER, ["20230229120506", *_ROW[1:]]],
        [_HEADER, ["2024", *_ROW[1:]]],
        [_HEADER, [1, *_ROW[1:]]],
        [_HEADER, [_ROW[0], "https://other.example.org", *_ROW[2:]]],
        [_HEADER, [_ROW[0], "https://key@example.org", *_ROW[2:]]],
        [_HEADER, [_ROW[0], "https://example.org/x\n", *_ROW[2:]]],
        [_HEADER, [*_ROW[:2], "700", *_ROW[3:]]],
        [_HEADER, [*_ROW[:3], None, "-"]],
        [_HEADER, [*_ROW[:4], "x\ny"]],
        [_HEADER, [*_ROW[:4], "x" * 129]],
        [_HEADER, [*_ROW[:3], "bad\nmime", "-"]],
        [_HEADER, [_ROW[0], "https://example.org:bad", *_ROW[2:]]],
    ],
)
def test_invalid_cdx_response_has_no_partial_observations(body):
    result, _ = _run(httpx.Response(200, json=body))
    assert not result.ok
    assert result.findings == [] and "Wayback" in result.error


def test_upstream_must_observe_limit():
    result, _ = _run(httpx.Response(200, json=[_HEADER, _ROW, _ROW]), options={"limit": 1})
    assert not result.ok and "oversized" in result.error and not result.findings


@pytest.mark.parametrize(
    "module,target,options",
    [
        ("wayback_cdx", "example.org", {"limit": True}),
        ("wayback_cdx", "example.org", {"collapse": "other"}),
        ("wayback_available", "https://example.org/?token=secret", {}),
        ("wayback_available", "https://example.org/" + "x" * 4096, {}),
    ],
)
def test_invalid_inputs_blocked_before_request(module, target, options):
    def unexpected(request):
        pytest.fail("unexpected HTTP request")

    with httpx.Client(transport=httpx.MockTransport(unexpected)) as client:
        ctx = RunContext(http=client, env={}, options=options)
        result = run_module(load_registry()[module], target, ctx)
    assert not result.ok and "Wayback" in result.error and "secret" not in result.target


def test_closest_capture():
    result, request = _run(
        httpx.Response(200, json={"archived_snapshots": {"closest": _SNAPSHOT}}), closest=True
    )
    assert result.ok
    assert str(request.url).startswith("https://archive.org/wayback/available?")
    assert dict(request.url.params) == {"url": _ROW[1]}
    (finding,) = result.findings
    assert finding.value == _SNAPSHOT["url"]
    assert finding.raw == {
        "timestamp": _ROW[0],
        "status": "200",
        "captured_at": "2024-02-29T12:05:06Z",
    }


@pytest.mark.parametrize("snapshot", [{}, {"closest": {"available": False}}])
def test_closest_empty(snapshot):
    result, _ = _run(httpx.Response(200, json={"archived_snapshots": snapshot}), closest=True)
    assert result.ok and result.findings == []


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"archived_snapshots": []},
        {"archived_snapshots": {"closest": "x"}},
        {"archived_snapshots": {"closest": {"available": "false"}}},
        {"archived_snapshots": {"closest": {**_SNAPSHOT, "timestamp": "20231308120000"}}},
        {"archived_snapshots": {"closest": {**_SNAPSHOT, "status": True}}},
        {"archived_snapshots": {"closest": {**_SNAPSHOT, "url": "https://example.invalid/x"}}},
        {"archived_snapshots": {"closest": {**_SNAPSHOT, "url": "https://web.archive.org/x"}}},
        {"archived_snapshots": {"closest": {**_SNAPSHOT, "timestamp": "20240101000000"}}},
        {"archived_snapshots": {"closest": {**_SNAPSHOT, "timestamp": "2023"}}},
        {
            "archived_snapshots": {
                "closest": {
                    **_SNAPSHOT,
                    "timestamp": "2024",
                    "url": "https://web.archive.org/web/2024/https://example.invalid/",
                }
            }
        },
        {
            "archived_snapshots": {
                "closest": {
                    **_SNAPSHOT,
                    "url": _SNAPSHOT["url"].replace("example.org", "example.invalid"),
                }
            }
        },
    ],
)
def test_malformed_closest_is_failure(body):
    result, _ = _run(httpx.Response(200, json=body), closest=True)
    assert not result.ok and not result.findings and "Wayback" in result.error


@pytest.mark.parametrize("closest", [False, True])
@pytest.mark.parametrize(
    "response,error",
    [
        (lambda: httpx.Response(302, headers={"location": "https://example.invalid/"}), "302"),
        (lambda: httpx.Response(429), "429"),
        (lambda: httpx.Response(500), "500"),
        (lambda: httpx.Response(200, content=b'{"private":'), "JSON"),
        (lambda: httpx.Response(200, headers={"Content-Length": "8388609"}), "byte limit"),
        (lambda: httpx.ReadTimeout("timeout"), "ReadTimeout"),
    ],
)
def test_archive_errors(closest, response, error):
    result, _ = _run(response(), closest=closest)
    assert not result.ok and not result.findings and error in result.error
    assert "private" not in result.error


def test_archived_evidence_round_trip(tmp_path, monkeypatch, capsys):
    calls = []

    def reply(request):
        calls.append(str(request.url))
        row = [_ROW[0], "https://example.org/café?token=private", *_ROW[2:]]
        return httpx.Response(200, json=[_HEADER, row])

    for key in ("PROXY", "TOR_ROTATE", "CACHE_DIR", "USER_AGENT"):
        monkeypatch.delenv("ROBINSHOOD_" + key, raising=False)
    monkeypatch.setattr(httpx, "HTTPTransport", lambda **kwargs: httpx.MockTransport(reply))
    args = [
        "--cases-dir",
        str(tmp_path),
        "--cache-ttl",
        "60",
        "run",
        "wayback_cdx",
        "example.org",
        "--case",
        "demo",
        "--json",
        "--option",
        "collapse=none",
    ]
    for hits in (0, 1):
        assert cli.main(args) == 0
        output = capsys.readouterr().out
        assert json.loads(output)["cached_responses"] == hits
        assert "private" not in output
    case = Case(tmp_path, "demo")
    assert len(calls) == len(case.load_contacts()) == 1
    assert verify_case(tmp_path, "demo") == ([], [])
    assert "private" not in case.findings_path.read_text()
    assert [f["raw"]["digest"] for f in case.load_findings()] == [_ROW[-1]] * 2
