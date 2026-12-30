"""Offline release contract using synthetic distributions and a fake commit."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify_distributions.py"
_COMMIT = "a" * 40
_STEM = "robinshood-1.2.3"
_WHEEL = _STEM + "-py3-none-any.whl"
_SDIST = _STEM + ".tar.gz"
_INFO = _STEM + ".dist-info/"
_META = (
    b"Name: robinshood\nVersion: 1.2.3\nRequires-Python: >=3.10\nLicense-Expression: MIT\n"
    b"Provides-Extra: tui\nProvides-Extra: analytics\nProvides-Extra: dev\n\n"
)
_ENTRY = b"[console_scripts]\nrobinshood = robinshood.cli:main\n"
_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "metadata": {
        "tools": [{"name": "uv", "version": "1.2.0"}],
        "component": {"name": "robinshood"},
    },
    "components": [{"name": name} for name in ("httpx", "textual", "duckdb")],
}


def _digest(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def package(tmp_path):
    (tmp_path / "dist").mkdir()
    (tmp_path / "evidence").mkdir()
    (tmp_path / "evidence/dependencies.cdx.json").write_text(json.dumps(_SBOM))
    source = {
        "src/robinshood/__init__.py": b'__version__ = "1.2.3"\n',
        "src/robinshood/cli.py": b"raise RuntimeError('never import package code')\n",
        "LICENSE": b"fixture",
        "README.md": b"readme",
        "MANIFEST.in": b"",
        "pyproject.toml": b"[project]\n",
        "uv.lock": b"fixture lock",
        ".uv-version": b"1.2.0\n",
        ".python-version": b"3.12\n",
        "tests/conftest.py": b"fixture",
        "tests/test_sample.py": b"sample",
        "scripts/install-cli-tools.sh": b"installer",
        "scripts/check-wheel.sh": b"wheel check",
        "scripts/verify_distributions.py": b"verify",
        "labs/intelligence/README.md": b"offline examples",
    }
    for name, data in source.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    wheel = {k.removeprefix("src/"): v for k, v in source.items() if k.startswith("src/")}
    wheel.update(
        {
            _INFO + "METADATA": _META,
            _INFO + "licenses/LICENSE": source["LICENSE"],
            _INFO + "entry_points.txt": _ENTRY,
            _INFO + "WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            _INFO + "top_level.txt": b"robinshood\n",
        }
    )
    source["PKG-INFO"] = _META
    return wheel, source


def _build(root, package, special=""):
    wheel, source = package
    record = _INFO + "RECORD"
    lines = []
    with zipfile.ZipFile(root / "dist" / _WHEEL, "w") as archive:
        for name, data in wheel.items():
            archive.writestr(name, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            lines.append(f"{name},sha256={digest},{len(data)}\n")
        lines.append(f"{record},,\n")
        if special == "record":
            lines[0] = lines[0].replace("sha256=", "sha256=X")
        if special == "duplicate":
            with pytest.warns(UserWarning, match="Duplicate name"):
                archive.writestr(_INFO + "METADATA", _META)
        if special == "wheel-link":
            link = zipfile.ZipInfo("robinshood/linked.py")
            link.external_attr = 0o120777 << 16
            archive.writestr(link, "../../private")
        archive.writestr(record, "".join(lines))
    with tarfile.open(root / "dist" / _SDIST, "w:gz") as archive:
        for name, data in source.items():
            item = tarfile.TarInfo(_STEM + "/" + name)
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
        if special == "tar-link":
            link = tarfile.TarInfo(_STEM + "/link")
            link.type = tarfile.SYMTYPE
            link.linkname = "../private"
            archive.addfile(link)
        if special == "tar-duplicate":
            archive.addfile(tarfile.TarInfo(_STEM + "/README.md"))


def _run(root, *args, commit=_COMMIT):
    return subprocess.run(
        [sys.executable, "-I", str(_SCRIPT), "dist", "evidence", "--commit", commit, *args],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=15,
    )


@pytest.mark.parametrize("tag", [None, "v1.2.3"])
def test_ties_both_exact_files_to_checkout_lock_and_sbom(tmp_path, package, tag):
    _build(tmp_path, package)
    evidence = tmp_path / "evidence"
    outputs = []
    for _ in range(2):
        result = _run(tmp_path, *(["--tag", tag] if tag else []))
        assert result.returncode == 0, result.stderr
        assets = {
            name: _digest((tmp_path / "dist" / name).read_bytes()) for name in (_WHEEL, _SDIST)
        }
        assert result.stdout.splitlines() == [
            f"wheel_sha256={assets[_WHEEL]}",
            f"sdist_sha256={assets[_SDIST]}",
        ]
        receipt = (evidence / "build.json").read_text()
        info = json.loads(receipt)
        assert info["commit"] == _COMMIT and info["tag"] == tag
        assert info["version"] == "1.2.3" and info["uv"] == "1.2.0"
        assert info["distributions"] == assets
        assert info["uv_lock_sha256"] == _digest(b"fixture lock")
        assert info["sbom_sha256"] == _digest((evidence / "dependencies.cdx.json").read_bytes())
        checksums = (evidence / "SHA256SUMS").read_text()
        assert checksums == "".join(f"{digest}  {name}\n" for name, digest in assets.items())
        assert str(tmp_path) not in receipt
        outputs.append((receipt, checksums))
        for name in ("build.json", "SHA256SUMS"):
            (evidence / name).unlink()
    assert outputs[0] == outputs[1]


def _reject(root, *args, **kwargs):
    result = _run(root, *args, **kwargs)
    assert result.returncode == 1 and "validation failed" in result.stderr, result
    assert not result.stdout and "Traceback" not in result.stderr
    assert not (root / "evidence" / "SHA256SUMS").exists()
    assert not (root / "evidence" / "build.json").exists()


@pytest.mark.parametrize(
    "kind, name, value",
    [
        ("source", "tests/conftest.py", None),
        ("source", "scripts/install-cli-tools.sh", None),
        ("source", "labs/intelligence/README.md", None),
        ("source", "tests/test_sample.py", None),
        ("source", "uv.lock", b"old lock"),
        ("source", "src/robinshood/cli.py", b"stale"),
        ("source", "PKG-INFO", b"Version: 1.2.2\n"),
        ("source", "../private", b"path"),
        ("source", ".env", b"private"),
        ("wheel", "robinshood/cli.py", b"stale"),
        ("wheel", "robinshood/cli.py", None),
        ("wheel", "robinshood/.env", b"private"),
        ("wheel", "other.pth", b"import bad"),
        ("wheel", "../outside.py", b"path"),
        ("wheel", _INFO + "licenses/LICENSE", b"changed"),
        ("wheel", _INFO + "entry_points.txt", b"[console_scripts]\nrobinshood = other:main\n"),
        ("wheel", _INFO + "METADATA", b"Name: other\n"),
        ("wheel", _INFO + "WHEEL", None),
        ("wheel", _INFO + "WHEEL", b"Tag: py3-none-linux_x86_64\nRoot-Is-Purelib: true\n"),
        ("wheel", _INFO + "WHEEL", b"Tag: py3-none-any\nRoot-Is-Purelib: false\n"),
    ],
)
def test_refuses_content_drift(tmp_path, package, kind, name, value):
    archive = package[0 if kind == "wheel" else 1]
    if value is None:
        del archive[name]
    else:
        archive[name] = value
    _build(tmp_path, package)
    _reject(tmp_path)
    assert not (tmp_path / "outside.py").exists()


@pytest.mark.parametrize(
    "special", ["duplicate", "record", "tar-duplicate", "tar-link", "wheel-link"]
)
def test_archive_integrity(tmp_path, package, special):
    _build(tmp_path, package, special)
    _reject(tmp_path)


@pytest.mark.parametrize(
    "problem",
    [
        "wrong-name",
        "wrong-version",
        "duplicate-version",
        "wrong-python",
        "wrong-tag",
        "commit",
        "unexpected-file",
        "missing-tui",
        "missing",
        "symlink",
        "zip",
        "gzip",
        "oversized",
        "bad-sbom",
        "missing-extra",
        "wrong-uv",
    ],
)
def test_rejects_mismatches_without_emitting_digests(tmp_path, package, problem):
    if problem in {"wrong-name", "wrong-version", "duplicate-version", "wrong-python"}:
        meta = {
            "wrong-name": _META.replace(b"robinshood", b"other"),
            "wrong-version": _META.replace(b"1.2.3", b"1.2.2"),
            "duplicate-version": b"Version: 1.2.3\n" + _META,
            "wrong-python": _META.replace(b"3.10", b"3.12"),
        }[problem]
        package[0][_INFO + "METADATA"] = package[1]["PKG-INFO"] = meta
    _build(tmp_path, package)
    dist = tmp_path / "dist"
    wheel = dist / _WHEEL
    sbom = tmp_path / "evidence" / "dependencies.cdx.json"
    if problem == "wrong-tag":
        return _reject(tmp_path, "--tag", "v1.2.4")
    if problem == "commit":
        return _reject(tmp_path, commit="missing")
    if problem == "unexpected-file":
        (dist / ".hidden").write_text("stale")
    elif problem == "missing-tui":
        package[0][_INFO + "METADATA"] = package[1]["PKG-INFO"] = _META.replace(
            b"Provides-Extra: tui\n", b""
        )
        _build(tmp_path, package)
    elif problem == "missing":
        wheel.unlink()
    elif problem == "symlink":
        wheel.rename(tmp_path / _WHEEL)
        wheel.symlink_to(tmp_path / _WHEEL)
    elif problem == "zip":
        wheel.write_bytes(b"broken")
    elif problem == "gzip":
        (dist / _SDIST).write_bytes(b"broken")
    elif problem == "oversized":
        with wheel.open("wb") as stream:
            stream.truncate(32 * 1024 * 1024 + 1)
    elif problem == "bad-sbom":
        sbom.write_text("{")
    elif problem == "missing-extra":
        sbom.write_text(json.dumps({**_SBOM, "components": [{"name": "httpx"}]}))
    elif problem == "wrong-uv":
        sbom.write_text(sbom.read_text().replace("1.2.0", "0.0.1"))
    _reject(tmp_path)


@pytest.mark.parametrize("existing", ["SHA256SUMS", "build.json", "stale.txt"])
def test_requires_fresh_evidence_directory(tmp_path, package, existing):
    _build(tmp_path, package)
    evidence = tmp_path / "evidence"
    (evidence / existing).write_text("keep")
    result = _run(tmp_path)
    assert result.returncode == 1 and not result.stdout
    assert "evidence directory" in result.stderr
    assert {p.name for p in evidence.iterdir()} == {"dependencies.cdx.json", existing}
    assert (evidence / existing).read_text() == "keep"
