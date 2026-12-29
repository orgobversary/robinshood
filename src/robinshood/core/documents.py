"""Bounded local file identification. This path has no network context."""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import time
import zipfile
from pathlib import Path

from robinshood.core.types import Finding, ModuleResult, utc_now

DOCUMENT_MODULE = "document_metadata"
_MAX_BYTES = 16 * 1024 * 1024
_MAX_INDEX = 1024 * 1024
_MAX_ENTRIES = 1024


class _DocumentError(ValueError):
    """A diagnostic safe to persist without the operator's file path."""


def _read_file(path: Path) -> bytes:
    if not path.name or len(os.fsencode(path)) > 4096:
        raise _DocumentError("expected a bounded regular file path")
    # Pin each directory before opening its child. Refuse symlinks throughout.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(path.anchor or ".", flags)
    try:
        for component in path.parts[bool(path.anchor) : -1]:
            child = os.open(component, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        if not stat.S_ISREG(os.stat(path.name, dir_fd=parent, follow_symlinks=False).st_mode):
            raise _DocumentError("expected a regular file without symlinks")
        fd = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY, dir_fd=parent
        )
    finally:
        os.close(parent)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > _MAX_BYTES:
            raise _DocumentError("expected a regular file of at most 16 MiB")
        data = stream.read(_MAX_BYTES + 1)
        after = os.fstat(fd)
    if (
        len(data) != before.st_size
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
    ):
        raise _DocumentError("document changed during inspection")
    return data


class _IndexBuffer(io.BytesIO):
    """Limit central directory reads before ZipFile allocates member objects."""

    def read(self, size: int | None = -1) -> bytes:
        if size is None or size < 0:
            size = len(self.getbuffer()) - self.tell()
        if size > _MAX_INDEX:
            raise _DocumentError("ZIP index exceeds 1 MiB")
        return super().read(size)


def _zip_metadata(data: bytes) -> dict:
    # Inspect central directory metadata only. Never open a member.
    with zipfile.ZipFile(_IndexBuffer(data)) as archive:
        entries = archive.infolist()
        if len(entries) > _MAX_ENTRIES:
            raise _DocumentError("ZIP exceeds 1024 entries")
        names = {entry.filename for entry in entries}
        result = {
            "format": "zip",
            "entries": len(entries),
            "declared_bytes": sum(entry.file_size for entry in entries),
            "encrypted_entries": sum(bool(entry.flag_bits & 1) for entry in entries),
        }
        if "[Content_Types].xml" in names:
            parts = {
                "word/document.xml": "word",
                "xl/workbook.xml": "spreadsheet",
                "ppt/presentation.xml": "presentation",
            }
            families = [family for part, family in parts.items() if part in names]
            if len(families) == 1:
                result.update(
                    office_family=families[0],
                    core_properties="docProps/core.xml" in names,
                    vba_project=any(name.lower().endswith("/vbaproject.bin") for name in names),
                )
        return result


def _structure(data: bytes) -> dict:
    if not data:
        return {"format": "empty"}
    if data.startswith(b"%PDF-"):
        match = re.match(rb"%PDF-(1\.[0-7]|2\.0)(?:[\r\n]|$)", data)
        if not match:
            raise _DocumentError("invalid PDF version header")
        return {
            "format": "pdf",
            "pdf_version": match[1].decode("ascii"),
            "eof_marker": data.rstrip().endswith(b"%%EOF"),
        }
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return _zip_metadata(data)
    if b"\x00" not in data:
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            pass
        else:
            return {
                "format": "utf8-text",
                "lines": data.count(b"\n") + int(not data.endswith(b"\n")),
            }
    return {"format": "binary"}


def inspect_document(path: Path) -> ModuleResult:
    """Return a standard receipt, identifying the source by digest instead of path."""
    started_at = utc_now()
    start = time.monotonic()
    target = "document:unreadable"
    findings = []
    error = None
    try:
        data = _read_file(path)
        digest = hashlib.sha256(data).hexdigest()
        target = "sha256:" + digest
        raw = {"size_bytes": len(data), "sha256": digest, **_structure(data)}
        findings.append(Finding(DOCUMENT_MODULE, digest, DOCUMENT_MODULE, target, raw=raw))
    except _DocumentError as exc:
        error = str(exc)
    except OSError:
        error = "cannot read local document"
    except (ValueError, zipfile.BadZipFile, NotImplementedError, OverflowError):
        error = "invalid or unsupported document structure"
    return ModuleResult(
        module=DOCUMENT_MODULE,
        target=target,
        source="local",
        ok=error is None,
        started_at=started_at,
        finished_at=utc_now(),
        duration_ms=(time.monotonic() - start) * 1000,
        findings=findings,
        error=error,
    )
