"""Check a local Robinshood build without extracting it or importing package code."""

from __future__ import annotations

import argparse
import base64
import csv
import gzip
import hashlib
import io
import json
import platform
import re
import stat
import sys
import tarfile
import zipfile
import zlib
from email.parser import BytesHeaderParser
from pathlib import Path

_LIMIT = 32 * 1024 * 1024
_SOURCE_FILES = (
    "LICENSE",
    "README.md",
    "pyproject.toml",
    "MANIFEST.in",
    "uv.lock",
    ".uv-version",
    ".python-version",
    "tests/conftest.py",
    "labs/intelligence/README.md",
    "scripts/install-cli-tools.sh",
    "scripts/check-wheel.sh",
    "scripts/verify_distributions.py",
)


class ValidationError(ValueError):
    """A diagnostic that does not repeat untrusted archive data."""


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise ValidationError(message)


def _read(path: Path) -> bytes:
    _check(stat.S_ISREG(path.lstat().st_mode), "expected regular files")
    with path.open("rb") as stream:
        data = stream.read(_LIMIT + 1)
    _check(len(data) <= _LIMIT, "file exceeds 32 MiB")
    return data


def _wheel(data: bytes, info: str) -> dict[str, bytes]:
    files = {}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        _check(sum(i.file_size for i in archive.infolist()) <= _LIMIT, "wheel exceeds 32 MiB")
        for entry in archive.infolist():
            name = entry.filename
            _check(
                name not in files
                and entry.orig_filename == name
                and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG),
                "duplicate or non-regular wheel member",
            )
            files[name] = archive.read(entry)

    record = info + "RECORD"
    rows = list(csv.reader(io.StringIO(files[record].decode("utf-8")), strict=True))
    expected = [[record, "", ""]]
    for name, content in files.items():
        if name != record:
            digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=")
            expected.append([name, "sha256=" + digest.decode("ascii"), str(len(content))])
    _check(sorted(rows) == sorted(expected), "wheel RECORD mismatch")
    return files


def _sdist(data: bytes, stem: str) -> dict[str, bytes]:
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
        payload = compressed.read(_LIMIT + 1)
    _check(len(payload) <= _LIMIT, "source archive exceeds 32 MiB")
    files = {}
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive:
            parts = member.name.split("/")
            _check(
                parts[0] == stem
                and not set(parts) & {"", ".", ".."}
                and "\\" not in member.name
                and member.name not in seen,
                "invalid or duplicate source path",
            )
            seen.add(member.name)
            if member.isdir():
                continue
            _check(member.isreg() and not member.issparse(), "unexpected source member type")
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError("unreadable source member")
            with stream:
                files["/".join(parts[1:])] = stream.read()
    return files


def _contents(wheel: dict[str, bytes], source: dict[str, bytes], info: str, version: str) -> None:
    modules = {
        p.relative_to("src").as_posix(): _read(p) for p in Path("src/robinshood").rglob("*.py")
    }
    expected = {name: _read(Path(name)) for name in _SOURCE_FILES}
    expected.update({p.as_posix(): _read(p) for p in Path("tests").glob("test_*.py")})
    expected.update({"src/" + name: data for name, data in modules.items()})
    generated = {"PKG-INFO", "setup.cfg"} | {
        "src/robinshood.egg-info/" + name
        for name in (
            "PKG-INFO",
            "SOURCES.txt",
            "dependency_links.txt",
            "entry_points.txt",
            "requires.txt",
            "top_level.txt",
        )
    }
    _check(
        {k: v for k, v in source.items() if k not in generated} == expected,
        "source distribution differs from checkout",
    )
    metadata = {
        "METADATA",
        "entry_points.txt",
        "WHEEL",
        "RECORD",
        "top_level.txt",
        "licenses/LICENSE",
    }
    _check(
        set(wheel) == set(modules) | {info + name for name in metadata},
        "unexpected or missing wheel files",
    )
    _check(all(wheel[k] == v for k, v in modules.items()), "wheel differs from checkout")
    _check(wheel[info + "licenses/LICENSE"] == expected["LICENSE"], "wheel license mismatch")
    _check(
        wheel[info + "entry_points.txt"].strip()
        == b"[console_scripts]\nrobinshood = robinshood.cli:main",
        "unexpected CLI entry point",
    )
    _check(wheel[info + "METADATA"] == source["PKG-INFO"], "distribution metadata mismatch")
    wheel_headers = BytesHeaderParser().parsebytes(wheel[info + "WHEEL"])
    _check(
        wheel_headers.get_all("Tag") == ["py3-none-any"]
        and wheel_headers.get_all("Root-Is-Purelib") == ["true"],
        "expected a pure Python wheel",
    )
    headers = BytesHeaderParser().parsebytes(source["PKG-INFO"])
    _check(
        sorted(headers.get_all("Provides-Extra", [])) == ["analytics", "dev", "tui"],
        "unexpected package extras",
    )
    for key, value in (
        ("Name", "robinshood"),
        ("Version", version),
        ("Requires-Python", ">=3.10"),
        ("License-Expression", "MIT"),
    ):
        _check(headers.get_all(key) == [value], f"unexpected {key} metadata")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify(dist: Path, evidence: Path, commit: str, tag: str | None) -> None:
    _check(re.fullmatch("[0-9a-f]{40}", commit) is not None, "expected a full commit SHA")
    versions = re.findall(
        r"""^__version__\s*=\s*['"]([0-9]+\.[0-9]+\.[0-9]+)['"]$""",
        _read(Path("src/robinshood/__init__.py")).decode(),
        re.M,
    )
    _check(len(versions) == 1, "expected one MAJOR.MINOR.PATCH package version")
    version = versions[0]
    _check(tag is None or tag == "v" + version, "tag differs from package version")
    stem = "robinshood-" + version
    wheel, sdist = stem + "-py3-none-any.whl", stem + ".tar.gz"
    _check(
        not dist.is_symlink() and {p.name for p in dist.iterdir()} == {wheel, sdist},
        "expected exactly one wheel and sdist",
    )
    _check(
        not evidence.is_symlink()
        and {p.name for p in evidence.iterdir()} == {"dependencies.cdx.json"},
        "use a fresh evidence directory containing only dependencies.cdx.json",
    )
    files = {name: _read(dist / name) for name in (wheel, sdist)}
    info = stem + ".dist-info/"
    _contents(_wheel(files[wheel], info), _sdist(files[sdist], stem), info, version)

    uv = _read(Path(".uv-version")).decode().strip()
    bom = _read(evidence / "dependencies.cdx.json")
    doc = json.loads(bom)
    _check(
        doc["bomFormat"] == "CycloneDX"
        and doc["specVersion"] == "1.5"
        and doc["metadata"]["component"]["name"] == "robinshood"
        and any(t["name"] == "uv" and t["version"] == uv for t in doc["metadata"]["tools"])
        and {"httpx", "duckdb", "textual"} <= {p["name"] for p in doc["components"]},
        "unexpected runtime SBOM",
    )
    hashes = {name: _sha(data) for name, data in files.items()}
    receipt = {
        "commit": commit,
        "tag": tag,
        "version": version,
        "python": platform.python_version(),
        "uv": uv,
        "uv_lock_sha256": _sha(_read(Path("uv.lock"))),
        "sbom_sha256": _sha(bom),
        "distributions": hashes,
    }
    with (evidence / "build.json").open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    with (evidence / "SHA256SUMS").open("x", encoding="ascii") as stream:
        for name, digest in hashes.items():
            stream.write(f"{digest}  {name}\n")
    # Only these two validated, fixed-length hashes reach GitHub job outputs.
    print("wheel_sha256=" + hashes[wheel])
    print("sdist_sha256=" + hashes[sdist])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("evidence", type=Path, help="Directory containing dependencies.cdx.json")
    parser.add_argument("--commit", required=True, help="Source checkout commit SHA")
    parser.add_argument("--tag", help="Require the exact release tag for a draft build")
    args = parser.parse_args()
    try:
        verify(args.dist, args.evidence, args.commit, args.tag)
    except (
        ValueError,
        OSError,
        EOFError,
        KeyError,
        TypeError,
        RecursionError,
        RuntimeError,
        csv.Error,
        zipfile.BadZipFile,
        tarfile.TarError,
        zlib.error,
    ) as exc:
        detail = str(exc) if isinstance(exc, ValidationError) else type(exc).__name__
        print(f"Distribution validation failed ({detail})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
