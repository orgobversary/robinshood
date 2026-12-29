"""Read one PyPI project or release without following links or fetching files."""

from __future__ import annotations

import json
import re
from datetime import datetime

from robinshood.core.detect import parse_pypi_target
from robinshood.core.http_body import BODY_LIMIT, read_limited
from robinshood.core.types import Finding, ModuleOption, ModuleSpec, RunContext

MODULE = ModuleSpec(
    name="software_pypi",
    category="software",
    description="Public PyPI metadata for pkg:pypi/NAME or pkg:pypi/NAME@VERSION.",
    consumes="package",
    produces=("package_release", "package_distribution"),
    passive=True,
    source_url="https://pypi.org/pypi/",
    http_timeout=15.0,
    options=(
        ModuleOption(
            name="include_files",
            kind="bool",
            default=False,
            description="Record the release's distribution metadata without downloading files.",
        ),
    ),
)

_MAX_BYTES = 2 * 1024 * 1024
_MAX_FILES = 512


def validate_options(options: dict) -> None:
    if not isinstance(options.get("include_files", False), bool):
        raise ValueError("include_files must be a boolean")


def _dependency_names(requirements: object) -> list[str]:
    """Keep only the leading distribution names, never URLs or marker text."""
    if requirements is None:
        return []
    if not isinstance(requirements, list) or len(requirements) > 1024:
        raise ValueError("invalid PyPI requirements")
    names = set()
    for requirement in requirements:
        if not isinstance(requirement, str):
            raise ValueError("invalid PyPI requirement")
        match = re.match(r"([A-Za-z0-9._-]{1,128})(?=[\s\[(;@<>=!~]|$)", requirement.lstrip())
        if not match:
            raise ValueError("invalid PyPI requirement name")
        try:
            name, _ = parse_pypi_target(f"pkg:pypi/{match[1]}")
        except ValueError:
            raise ValueError("invalid PyPI requirement name") from None
        names.add(name)
    return sorted(names)


def _release(info: dict, count: int) -> dict:
    links = info.get("project_urls")
    if links is not None and not isinstance(links, dict):
        raise ValueError("invalid PyPI project URLs")
    raw = {
        "name": info["name"],
        "version": info["version"],
        "dependency_names": _dependency_names(info.get("requires_dist")),
        "project_url_count": len(links or {}),
        "distribution_count": count,
    }
    for key in ("requires_python", "license_expression", "license"):
        value = info.get(key)
        if value is None:
            continue
        if not isinstance(value, str):
            raise ValueError(f"invalid PyPI {key}")
        # Legacy license strings may contain an entire document or contact details.
        if re.fullmatch(r"[A-Za-z0-9 ._()=<>!,+*~-]{1,128}", value):
            raw[key] = value
    return raw


def _distribution(row: dict, release: str, target: str, url: str) -> Finding:
    filename = row.get("filename")
    size = row.get("size")
    digests = row.get("digests")
    sha256 = digests.get("sha256") if isinstance(digests, dict) else None
    if not isinstance(filename, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._+-]{0,254}", filename
    ):
        raise ValueError("invalid PyPI filename")
    if type(size) is not int or size < 0:
        raise ValueError("invalid PyPI distribution size")
    if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        raise ValueError("invalid PyPI distribution digest")
    raw = {"release": release, "size": size, "sha256": sha256.lower()}
    if "yanked" in row:
        if not isinstance(row["yanked"], bool):
            raise ValueError("invalid PyPI yanked flag")
        raw["yanked"] = row["yanked"]
    if "upload_time_iso_8601" in row:
        uploaded = row["upload_time_iso_8601"]
        if not isinstance(uploaded, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", uploaded
        ):
            raise ValueError("invalid PyPI upload time")
        try:
            # The regex validates the fraction. Python 3.10 only parses some
            # fractional widths, so use the whole seconds for calendar checks.
            datetime.fromisoformat(uploaded[:19])
        except ValueError:
            raise ValueError("invalid PyPI upload time") from None
        raw["upload_time_iso_8601"] = uploaded
    return Finding("package_distribution", filename, MODULE.name, target, source_url=url, raw=raw)


def run(target: str, ctx: RunContext) -> list[Finding]:
    name, pin = parse_pypi_target(target)
    url = f"{MODULE.source_url}{name}/" + (f"{pin}/" if pin else "") + "json"
    with ctx.http.stream(
        "GET",
        url,
        follow_redirects=False,
        headers={"Accept": "application/json", "Accept-Encoding": "identity"},
        extensions={BODY_LIMIT: _MAX_BYTES},
    ) as response:
        if response.status_code == 404:
            return []
        if response.status_code == 429:
            raise RuntimeError("PyPI rate limit (HTTP 429)")
        if response.status_code != 200:
            raise RuntimeError(f"unexpected PyPI HTTP status {response.status_code}")
        body = read_limited(response, _MAX_BYTES)
    try:
        payload = json.loads(body.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ValueError("invalid PyPI JSON") from None
    if not isinstance(payload, dict) or not isinstance(payload.get("info"), dict):
        raise ValueError("expected a PyPI info object")
    info = payload["info"]
    project, version = info.get("name"), info.get("version")
    if not isinstance(project, str) or not isinstance(version, str):
        raise ValueError("invalid PyPI release identity")
    try:
        returned_name, returned_version = parse_pypi_target(f"pkg:pypi/{project}@{version}")
    except ValueError:
        raise ValueError("invalid PyPI release identity") from None
    if returned_name != name or (pin and returned_version != pin):
        raise ValueError("PyPI release does not match the requested package")
    files = payload.get("urls")
    if (
        not isinstance(files, list)
        or len(files) > _MAX_FILES
        or not all(isinstance(row, dict) for row in files)
    ):
        raise ValueError("invalid PyPI distribution list")
    release = f"pkg:pypi/{name}@{version}"
    finding = Finding(
        "package_release",
        release,
        MODULE.name,
        target,
        source_url=url,
        raw=_release(info, len(files)),
    )
    if not ctx.option("include_files", False):
        return [finding]
    distributions = [_distribution(row, release, target, url) for row in files]
    distributions.sort(key=lambda f: (f.value, json.dumps(f.raw, sort_keys=True)))
    return [finding, *distributions]
