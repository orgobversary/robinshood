"""Run the documented, repository-owned lab examples with disposable inputs."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

_GUIDE = Path(__file__).resolve().parents[1] / "labs" / "intelligence" / "README.md"


def _example(name: str) -> str:
    markdown = _GUIDE.read_text(encoding="utf-8")
    (block,) = re.findall(rf"^```bash\n# lab {name}\n(.*?)^```$", markdown, re.M | re.S)
    return block


def _run(block: str, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", "-eu", "-o", "pipefail"],
        input=block,
        cwd=tmp_path,
        env={
            "HOME": str(tmp_path),
            "TMPDIR": str(tmp_path),
            "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE": "1",
            "UV_OFFLINE": "1",
        },
        capture_output=True,
        text=True,
        timeout=15,
    )


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("contract", "dns_doh domain True\n"),
        ("options", "record_types\n"),
        ("case", "dns_doh success 1\nexample-com: 0 issue(s), 0 legacy row(s)\n"),
        ("sql", "dns_doh 2\ngithub_user_lookup 1\n"),
        ("document", "8 13550350a8681c84c861aac2e5b440161c2b33a3e4f302ac680ca5b686de48de\n"),
        ("package", '{"name": "Example_Package", "version": "1.0.0"}\n'),
    ],
)
def test_offline_example(name, expected, tmp_path):
    result = _run(_example(name), tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout == expected
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("name", "original", "replacement", "error"),
    [
        ("package", '"version": "1.0.0"', '"extra": true', "invalid package metadata"),
        ("package", '"1.0.0"', '"' + "a" * 129 + '"', "invalid package metadata"),
        ("document", r'b"example\n"', 'b"x" * 4097', "document too large"),
    ],
)
def test_invalid_fixture(name, original, replacement, error, tmp_path):
    block = _example(name).replace(original, replacement)
    result = _run(block, tmp_path)
    assert result.returncode == 1
    assert error in result.stderr
    assert result.stdout == ""
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", ["graph", "temporary"])
def test_optional_examples_have_valid_bash_syntax(name):
    subprocess.run(["/bin/bash", "-n"], input=_example(name), text=True, check=True, timeout=5)
