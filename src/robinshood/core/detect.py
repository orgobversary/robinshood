from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping

OWNED_DOMAIN_ENV = "ROBINSHOOD_OWNED_DOMAIN"

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DOMAIN_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,39}$")
_CROSSREF_RE = re.compile(
    r"doi:(10\.[0-9]{4,9}/[A-Za-z0-9][A-Za-z0-9._+-]{0,179})|crossref:member/([1-9][0-9]{0,9})"
)
# An explicit PyPI identifier keeps bare names out of package collection.
_PYPI_RE = re.compile(
    r"pkg:pypi/([A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?)"
    r"(?:@([0-9](?:[A-Za-z0-9._!+-]{0,62}[A-Za-z0-9])?))?"
)
# E.164-ish: optional leading +, 8-15 digits total (ITU E.164's actual max),
# never bare enough to collide with a plausible domain or username.
_PHONE_RE = re.compile(r"^\+?[1-9]\d{7,14}$")


def parse_pypi_target(value: str) -> tuple[str, str | None]:
    """Parse a bounded subset of Package URLs without qualifiers or subpaths."""
    match = _PYPI_RE.fullmatch(value)
    if not match:
        raise ValueError("expected a package target pkg:pypi/NAME or pkg:pypi/NAME@VERSION")
    return re.sub(r"[-_.]+", "-", match[1]).lower(), match[2]


def parse_crossref_target(value: str) -> tuple[str, str]:
    """Select a singleton record, never a query or related resource."""
    match = _CROSSREF_RE.fullmatch(value)
    if not match:
        raise ValueError("expected a Crossref target doi:10.NNNN/SUFFIX or crossref:member/ID")
    if match[1]:
        return "work", match[1].lower()
    return "member", match[2]


def _owned_host(value: str) -> str | None:
    # A single canonical DNS name. A letter-only suffix excludes numeric
    # address forms that some resolvers accept in place of a host name.
    host = value.removeprefix("owned:")
    if (
        host != value
        and len(host) <= 253
        and host == host.lower()
        and _DOMAIN_RE.fullmatch(host)
        and re.fullmatch("[a-z]{2,63}", host.rsplit(".", 1)[1])
    ):
        return host
    return None


def validate_run_target(value: str, expected: str, env: Mapping[str, str]) -> None:
    """Apply operator scope before approval or any network setup."""
    validate_target(value, expected)
    if expected == "owned" and value.removeprefix("owned:") != env.get(OWNED_DOMAIN_ENV):
        raise ValueError(f"owned target must exactly match {OWNED_DOMAIN_ENV}")


def detect_target_type(value: str) -> str | None:
    """Classify for selection and display. Each module still validates its input."""
    value = value.strip()
    if not value:
        return None
    if value[:6].lower() == "owned:":
        return "owned" if _owned_host(value) else None
    if value[:4].lower() == "pkg:":
        return "package" if _PYPI_RE.fullmatch(value) else None
    if value[:9].lower().startswith(("doi:", "crossref:")):
        return "crossref" if _CROSSREF_RE.fullmatch(value) else None
    if value.startswith(("http://", "https://")):
        return "url"
    if "@" in value and _EMAIL_RE.match(value):
        return "email"
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    # Checked before domain/username: a bare "+15551234567" or "15551234567"
    # would never match _DOMAIN_RE (no dot) but could pass _USERNAME_RE, so
    # phone has to be resolved first to avoid misrouting it.
    if _PHONE_RE.match(value):
        return "phone"
    if _DOMAIN_RE.match(value):
        return "domain"
    if _USERNAME_RE.match(value):
        return "username"
    return None


def validate_target(value: str, expected: str) -> None:
    """Validate against the selected module, including ambiguous numeric usernames."""
    from urllib.parse import urlsplit

    if expected == "owned":
        if not _owned_host(value):
            raise ValueError("expected an owned target owned:lowercase.domain")
        return
    if expected == "package":
        parse_pypi_target(value)
        return
    if expected == "crossref":
        parse_crossref_target(value)
        return
    if value[:9].lower().startswith(("pkg:", "doi:", "crossref:", "owned:")):
        # Never route malformed explicit identifiers to an email provider.
        raise ValueError(f"expected a valid {expected} target")

    patterns = {
        "email": _EMAIL_RE,
        "domain": _DOMAIN_RE,
        "username": _USERNAME_RE,
        "phone": _PHONE_RE,
    }
    valid = False
    if value == value.strip() and not value.startswith("-"):
        if expected == "url":
            try:
                url = urlsplit(value)
                valid = (
                    url.scheme in {"http", "https"}
                    and bool(url.hostname)
                    and url.username is None
                    and not any(c.isspace() for c in value)
                )
                _ = url.port
            except ValueError:
                valid = False
        elif expected == "ip":
            try:
                ipaddress.ip_address(value)
                valid = True
            except ValueError:
                pass
        elif expected in patterns:
            valid = patterns[expected].fullmatch(value) is not None
            if expected == "domain" and valid:
                valid = detect_target_type(value) == "domain"
    if not valid:
        raise ValueError(f"expected a valid {expected} target")
