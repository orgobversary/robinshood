from __future__ import annotations

from datetime import datetime

from robinshood.core.types import Finding, ModuleSpec, RunContext

MODULE = ModuleSpec(
    name="github_user_lookup",
    category="username",
    description="Look up the public GitHub profile for one supplied account login.",
    consumes="username",
    produces=("profile",),
    passive=True,
    source_url="https://api.github.com/users/",
)


def run(target: str, ctx: RunContext) -> list[Finding]:
    url = f"{MODULE.source_url}{target}"
    resp = ctx.http.get(url, follow_redirects=False)
    if resp.status_code == 404:
        return []
    if resp.status_code == 429 or (
        resp.status_code == 403
        and (resp.headers.get("x-ratelimit-remaining") == "0" or resp.headers.get("retry-after"))
    ):
        raise RuntimeError(f"GitHub API rate limit (HTTP {resp.status_code})")
    if resp.is_redirect:
        raise RuntimeError(f"unexpected GitHub profile redirect (HTTP {resp.status_code})")
    resp.raise_for_status()
    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("expected a GitHub profile object")
    login = data.get("login")
    if not isinstance(login, str) or not login.isascii() or login.lower() != target.lower():
        raise ValueError("invalid GitHub profile login")
    profile_url = data.get("html_url")
    if (
        not isinstance(profile_url, str)
        or profile_url.lower() != f"https://github.com/{login.lower()}"
    ):
        raise ValueError("invalid GitHub profile URL")

    account_type = data.get("type")
    if account_type is None:
        account_type = "Unknown"
    elif not (
        isinstance(account_type, str)
        and len(account_type) <= 32
        and account_type.isascii()
        and account_type.isidentifier()
    ):
        raise ValueError("invalid GitHub account type")

    raw: dict[str, str | int] = {"login": login, "type": account_type}
    for field, minimum in (("id", 1), ("public_repos", 0)):
        value = data.get(field)
        if value is not None:
            if type(value) is not int or value < minimum:
                raise ValueError(f"invalid GitHub profile {field}")
            raw[field] = value
    created_at = data.get("created_at")
    if created_at is not None:
        if not isinstance(created_at, str) or not created_at.isascii() or len(created_at) != 20:
            raise ValueError("invalid GitHub profile created_at")
        try:
            datetime.strptime(created_at, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            raise ValueError("invalid GitHub profile created_at") from None
        raw["created_at"] = created_at

    return [
        Finding(
            type="profile",
            value=profile_url,
            module=MODULE.name,
            target=target,
            source_url=url,
            raw=raw,
        )
    ]
