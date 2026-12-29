from __future__ import annotations

import httpx
import pytest

from robinshood.core.case import Case
from robinshood.core.http import RetryTransport
from robinshood.core.registry import load_registry
from robinshood.core.runner import run_module
from robinshood.core.types import RunContext

_LOGIN = "example-account"
_API_URL = f"https://api.github.com/users/{_LOGIN}"
_PROFILE_URL = f"https://github.com/{_LOGIN}"
_PROFILE = {"login": _LOGIN, "html_url": _PROFILE_URL}


def _lookup(status, payload, *, headers=None):
    calls = []

    def reply(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        return httpx.Response(status, json=payload, headers=headers)

    transport = RetryTransport(httpx.MockTransport(reply), sleep=lambda _: None)
    with httpx.Client(transport=transport, follow_redirects=True) as client:
        result = run_module(
            load_registry()["github_user_lookup"], _LOGIN, RunContext(http=client, env={})
        )
    return result, calls


@pytest.mark.parametrize("account_type", ["User", "Organization", "Bot", None])
def test_profile_keeps_only_minimal_public_metadata(account_type, tmp_path):
    payload = {
        **_PROFILE,
        "type": account_type,
        "id": 42,
        "public_repos": 0,
        "created_at": "2025-01-02T03:04:05Z",
        "name": "Example Person",
        "company": "Example Org",
        "email": "person@example.com",
        "location": "Example City",
        "blog": "https://example.com/",
        "bio": "Example biography",
        "extra": {"access_token": "fixture-secret"},
    }
    result, calls = _lookup(200, payload)

    assert calls == [("GET", _API_URL)]
    assert result.ok, result.error
    (finding,) = result.findings
    assert (finding.type, finding.value, finding.source_url) == ("profile", _PROFILE_URL, _API_URL)
    case = Case(tmp_path, _LOGIN)
    case.record_result(result)
    (row,) = case.load_findings()
    assert row["raw"] == {
        "login": _LOGIN,
        "type": account_type or "Unknown",
        "id": 42,
        "public_repos": 0,
        "created_at": "2025-01-02T03:04:05Z",
    }


def test_profile_accepts_missing_optional_metadata():
    result, calls = _lookup(200, _PROFILE)
    assert calls == [("GET", _API_URL)]
    assert result.ok, result.error
    (finding,) = result.findings
    assert finding.raw == {"login": _LOGIN, "type": "Unknown"}


@pytest.mark.parametrize(
    ("payload", "error"),
    [
        ([], "expected a GitHub profile object"),
        ({"html_url": _PROFILE_URL}, "invalid GitHub profile login"),
        ({**_PROFILE, "login": "another-account"}, "invalid GitHub profile login"),
        ({"login": _LOGIN}, "invalid GitHub profile URL"),
        ({**_PROFILE, "html_url": "https://example.invalid/"}, "invalid GitHub profile URL"),
        ({**_PROFILE, "type": []}, "invalid GitHub account type"),
        ({**_PROFILE, "type": "free text"}, "invalid GitHub account type"),
        ({**_PROFILE, "id": True}, "invalid GitHub profile id"),
        ({**_PROFILE, "public_repos": -1}, "invalid GitHub profile public_repos"),
        ({**_PROFILE, "created_at": 42}, "invalid GitHub profile created_at"),
        ({**_PROFILE, "created_at": "yesterday"}, "invalid GitHub profile created_at"),
        ({**_PROFILE, "created_at": "2025-1-2T3:4:5Z"}, "invalid GitHub profile created_at"),
        ({**_PROFILE, "created_at": "2025-02-29T03:04:05Z"}, "invalid GitHub profile created_at"),
    ],
)
def test_invalid_profile_fails_without_recording_upstream_payload(payload, error):
    result, calls = _lookup(200, payload)
    assert calls == [("GET", _API_URL)]
    assert result.findings == []
    assert not result.ok
    assert error in result.error


@pytest.mark.parametrize(
    ("status", "headers", "attempts", "error"),
    [
        (404, {}, 1, None),
        (429, {}, 3, "GitHub API rate limit (HTTP 429)"),
        (403, {"X-RateLimit-Remaining": "0"}, 1, "GitHub API rate limit (HTTP 403)"),
        (403, {"Retry-After": "20"}, 1, "GitHub API rate limit (HTTP 403)"),
        (403, {}, 1, "HTTPStatusError"),
        (500, {}, 1, "HTTPStatusError"),
        (
            301,
            {"Location": "https://example.invalid/another-account"},
            1,
            "unexpected GitHub profile redirect (HTTP 301)",
        ),
    ],
)
def test_github_http_outcomes_use_exact_endpoint(status, headers, attempts, error, tmp_path):
    result, calls = _lookup(status, {"message": "untrusted detail"}, headers=headers)
    assert calls == [("GET", _API_URL)] * attempts
    assert result.findings == []
    assert result.ok is (error is None)
    if error is None:
        assert result.error is None
    else:
        assert error in result.error
        assert "untrusted detail" not in result.error
    case = Case(tmp_path, _LOGIN)
    case.record_result(result)
    (row,) = case.load_evidence()
    assert row["status"] == ("success" if error is None else "failure")
    assert row["error"] == result.error
    assert row["finding_count"] == 0
    assert case.load_findings() == []


@pytest.mark.parametrize("failure", ["ReadTimeout", "JSONDecodeError"])
def test_unusable_github_response_is_not_a_missing_profile(failure):
    calls = []

    def reply(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if failure == "ReadTimeout":
            raise httpx.ReadTimeout("timed out", request=request)
        return httpx.Response(200, content=b'{"login":"truncated')

    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        result = run_module(
            load_registry()["github_user_lookup"], _LOGIN, RunContext(http=client, env={})
        )
    assert calls == [_API_URL]
    assert not result.ok
    assert failure in result.error
    assert result.findings == []
