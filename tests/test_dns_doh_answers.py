from __future__ import annotations

import httpx
import pytest

from robinshood.core.case import Case
from robinshood.core.case_verifier import verify_case
from robinshood.core.registry import load_registry
from robinshood.core.runner import run_module
from robinshood.core.types import RunContext
from robinshood.modules.dns import doh_lookup


def test_mixed_answers_are_sorted_and_preserved_in_case_evidence(tmp_path):
    alias = {"name": "example.com.", "type": 5, "TTL": 0, "data": "edge.example.org."}
    ipv6 = {"name": "edge.example.org.", "type": 28, "TTL": 60, "data": "2001:db8::1"}
    ipv4 = {"name": "edge.example.org.", "type": 1, "TTL": 60, "data": "192.0.2.1"}
    low_ttl = {**ipv4, "TTL": 10}
    redacted = {**ipv4, "token": "demo-secret"}
    other_owner = {**ipv4, "name": "other.example.org."}
    unsupported = {"type": 65, "data": "1 ."}
    answers_a = [other_owner, redacted, ipv4, unsupported, ipv4, low_ttl, alias]
    responses = {
        "AAAA": iter(([ipv6, alias], [alias, ipv6])),
        "A": iter((answers_a, answers_a[::-1])),
    }
    entry = load_registry()["dns_doh"]
    case = Case(tmp_path, "example-com")
    expected = [
        ("ip", ipv6, "AAAA"),
        ("domain", alias, "AAAA"),
        ("ip", low_ttl, "A"),
        ("ip", {**redacted, "token": "REDACTED"}, "A"),
        ("ip", ipv4, "A"),
        ("ip", ipv4, "A"),
        ("domain", alias, "A"),
        ("ip", other_owner, "A"),
    ]

    requests = []

    def reply(request: httpx.Request) -> httpx.Response:
        requests.append((request.method, request.url))
        answers = next(responses[request.url.params["type"]])
        return httpx.Response(200, json={"Status": 0, "Answer": answers})

    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        ctx = RunContext(http=client, env={}, options={"record_types": ("AAAA", "A")})
        for _ in range(2):
            result = run_module(entry, "example.com", ctx)
            assert result.ok, result.error
            case.record_result(result)
            rows = [row for row in case.load_findings() if row["run_id"] == result.run_id]
            assert [(row["type"], row["value"], row["raw"], row["source_url"]) for row in rows] == [
                (
                    finding_type,
                    raw["data"],
                    raw,
                    f"https://dns.google/resolve?name=example.com&type={query}",
                )
                for finding_type, raw, query in expected
            ]

    assert (
        requests
        == [
            ("GET", httpx.URL(f"https://dns.google/resolve?name=example.com&type={query}"))
            for query in ("AAAA", "A")
        ]
        * 2
    )
    assert [row["finding_count"] for row in case.load_evidence()] == [8, 8]
    assert verify_case(tmp_path, "example-com") == ([], [])


@pytest.mark.parametrize(
    ("code", "raw", "finding_type", "value"),
    [
        (2, "ns1.example.org.", "ns", "ns1.example.org."),
        (
            6,
            "ns1.example.org. hostmaster.example.org. 1 2 3 4 5",
            "soa",
            "ns1.example.org. hostmaster.example.org. 1 2 3 4 5",
        ),
        (15, "10 mx.example.org.", "mx", "10 mx.example.org."),
        (33, "0 5 443 service.example.org.", "srv", "0 5 443 service.example.org."),
        (16, '"café"', "txt", "café"),
        (16, '""', "txt", ""),
        (16, "bare", "txt", "bare"),
        (16, r'"embedded \"quote\""', "txt", r'"embedded \"quote\""'),
        (16, '"one" "two"', "txt", '"one" "two"'),
    ],
)
def test_doh_finding_uses_answer_type_and_preserves_raw_data(
    mock_ctx, code, raw, finding_type, value
):
    answer = {"type": code, "data": raw}
    ctx = mock_ctx({"type=A": {"Status": 0, "Answer": [answer]}})
    ctx.options = {"record_types": ("A",)}
    (finding,) = doh_lookup.run("example.com", ctx)
    assert (finding.type, finding.value, finding.raw) == (finding_type, value, answer)


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        (None, "expected a DNS Answer object"),
        ({"data": "192.0.2.1"}, "invalid or missing DNS Answer type"),
        ({"type": True, "data": "192.0.2.1"}, "invalid or missing DNS Answer type"),
        ({"type": 65536, "data": "192.0.2.1"}, "invalid or missing DNS Answer type"),
        ({"type": 1, "data": " "}, "invalid or missing DNS Answer data"),
        ({"type": 1, "data": "192.0.2.1", "name": None}, "invalid DNS Answer name"),
        ({"type": 1, "data": "192.0.2.1", "TTL": -1}, "invalid DNS Answer TTL"),
        ({"type": 1, "data": "not-an-address"}, "invalid IPv4 address in DNS Answer"),
        ({"type": 1, "data": "2001:db8::1"}, "invalid IPv4 address in DNS Answer"),
        ({"type": 28, "data": "192.0.2.1"}, "invalid IPv6 address in DNS Answer"),
        ({"type": 28, "data": "2001:db8::1%eth0"}, "invalid IPv6 address in DNS Answer"),
        ({"type": 65, "data": "1 ."}, "no supported DNS Answer types"),
    ],
)
def test_doh_rejects_unusable_answers(mock_ctx, answer, error):
    ctx = mock_ctx({"type=A": {"Status": 0, "Answer": [answer]}})
    ctx.options = {"record_types": ("A",)}
    result = run_module(load_registry()["dns_doh"], "example.com", ctx)
    assert not result.ok
    assert result.findings == []
    assert error in result.error


def test_doh_rejects_unsupported_query_before_http():
    def unexpected_request(request: httpx.Request):
        pytest.fail(f"unexpected HTTP request: {request.url}")

    with httpx.Client(transport=httpx.MockTransport(unexpected_request)) as client:
        ctx = RunContext(http=client, env={}, options={"record_types": ("ANY",)})
        with pytest.raises(ValueError, match="unsupported DNS query record type"):
            doh_lookup.run("example.com", ctx)
