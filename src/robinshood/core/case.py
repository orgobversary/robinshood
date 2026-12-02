from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from uuid import UUID

from robinshood import __version__
from robinshood.core.egress import ContactEvent, contact_asdict
from robinshood.core.redaction import redact_data
from robinshood.core.types import Finding, ModuleResult, utc_now

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def slugify(text: str) -> str:
    slug = _SLUG_RE.sub("-", text.strip().lower()).strip("-")
    return slug or "case"


def list_cases(root: Path) -> list[str]:
    """Slugs of every case on disk, in stable order."""
    if not root.is_dir():
        return []
    return sorted(
        p.name
        for p in root.iterdir()
        if not p.is_symlink()
        and p.is_dir()
        and ((p / "findings.jsonl").exists() or (p / "evidence.jsonl").exists())
    )


def _read_jsonl(path: Path) -> list[dict]:
    """Iterates the open file rather than read_text().splitlines(), so a large
    findings.jsonl never holds the raw text, a list of lines, and a list of
    dicts in memory at the same time."""
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as fh:
        return [redact_data(json.loads(line)) for line in fh if line.strip()]


class Case:
    """One investigation. Findings/evidence are append-only JSONL files —
    plain text, greppable, deletable, and fully rebuildable from re-runs."""

    def __init__(self, root: Path, slug: str):
        self.slug = slug
        if slug != slugify(slug):
            raise ValueError(f"Invalid case slug: {slug!r}")
        self.dir = root / slug
        if self.dir.is_symlink():
            raise ValueError(f"Case directory cannot be a symbolic link: {self.dir}")
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.findings_path = self.dir / "findings.jsonl"
        self.evidence_path = self.dir / "evidence.jsonl"
        self.labels_path = self.dir / "labels.jsonl"
        self.contacts_path = self.dir / "contacts.jsonl"

    @classmethod
    def open(cls, root: Path, name: str, *, explicit: bool = False) -> Case:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(root / ".cases.lock", os.O_RDWR | os.O_CREAT, 0o600)
        with os.fdopen(fd, "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if explicit and name == slugify(name):
                if (root / name).is_dir():
                    return cls(root, name)
            slug = slugify(name)
            case = cls(root, slug)
            with case._locked():
                identity = case.dir / ".case-name"
                if identity.exists():
                    if identity.read_text(encoding="utf-8") == name:
                        return case
                else:
                    rows = _read_jsonl(case.evidence_path)
                    targets = {row.get("target") for row in rows}
                    if rows and targets != {name}:
                        raise ValueError(f"Legacy case {slug!r} needs explicit case selection")
                    case._record_name(name)
                    return case
            suffix = hashlib.sha256(name.encode()).hexdigest()[:16]
            case = cls(root, f"{slug}-{suffix}")
            with case._locked():
                identity = case.dir / ".case-name"
                if identity.exists() and identity.read_text(encoding="utf-8") != name:
                    raise ValueError(f"Case identity collision at {case.dir}")
                if not identity.exists():
                    case._record_name(name)
            return case

    def _record_name(self, name: str) -> None:
        pending = self.dir / ".case-name.tmp"
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(name)
            fh.flush()
            os.fsync(fh.fileno())
        pending.replace(self.dir / ".case-name")
        self._sync_directory()

    @contextmanager
    def _locked(self):
        fd = os.open(self.dir / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        with os.fdopen(fd, "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self._recover()
            self._finish_prune()
            yield

    def _sync_directory(self) -> None:
        fd = os.open(self.dir, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _recover(self) -> None:
        journal = self.dir / ".pending-run"
        if not journal.exists():
            return
        paths = (self.evidence_path, self.findings_path, self.contacts_path)
        try:
            data = json.loads(journal.read_text(encoding="utf-8"))
            UUID(data["run_id"])
            offsets = data["offsets"]
            if set(offsets) != {path.name for path in paths}:
                raise ValueError("unexpected journal paths")
            for path in paths:
                offset = offsets[path.name]
                if type(offset) is not int or offset < 0:
                    raise ValueError("invalid journal offset")
                if offset > (path.stat().st_size if path.exists() else 0):
                    raise ValueError("journal offset exceeds file length")
            for path in paths:
                if path.exists():
                    with path.open("r+b") as fh:
                        fh.truncate(offsets[path.name])
                        os.fsync(fh.fileno())
        except (OSError, TypeError, ValueError, KeyError, AttributeError) as exc:
            raise ValueError(f"Cannot recover case {self.dir}: {exc}") from exc
        journal.unlink()
        self._sync_directory()

    @staticmethod
    @contextmanager
    def _append(path: Path):
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            yield fh
            fh.flush()
            os.fsync(fh.fileno())

    def record_result(self, result: ModuleResult) -> None:
        with self._locked():
            paths = (self.evidence_path, self.findings_path, self.contacts_path)
            offsets = {p.name: p.stat().st_size if p.exists() else 0 for p in paths}
            journal = self.dir / ".pending-run"
            staging = self.dir / ".pending-run.tmp"
            fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"run_id": result.run_id, "offsets": offsets}, fh)
                fh.flush()
                os.fsync(fh.fileno())
            staging.replace(journal)
            self._sync_directory()
            self._append_evidence(result)
            self._append_findings(result.findings, result.run_id)
            self._append_contacts(result.contacts, result.run_id)
            self._sync_directory()
            journal.unlink()
            self._sync_directory()

    def _append_findings(self, findings: list[Finding], run_id: str) -> None:
        """One open() per module run, not per finding. A subdomain sweep emits
        tens of thousands of findings; opening the file for each one turned a
        single append into 25k open/write/close cycles."""
        if not findings:
            return
        with self._append(self.findings_path) as fh:
            fh.writelines(
                json.dumps(redact_data({**asdict(f), "run_id": run_id}), ensure_ascii=False) + "\n"
                for f in findings
            )

    def _append_contacts(self, contacts: list[ContactEvent], run_id: str) -> None:
        """The egress receipts for one module run — a fourth append-only
        JSONL alongside findings/evidence/labels, same one-open()-per-run
        batching as _append_findings."""
        if not contacts:
            return
        with self._append(self.contacts_path) as fh:
            fh.writelines(
                json.dumps(redact_data({**contact_asdict(c), "run_id": run_id}), ensure_ascii=False)
                + "\n"
                for c in contacts
            )

    def _append_evidence(self, result: ModuleResult) -> None:
        entry = {
            "schema_version": "1.0",
            "run_id": result.run_id,
            "tool_version": __version__,
            "source": result.source,
            "status": "success" if result.ok else "failure",
            "timestamp": utc_now(),
            "module": result.module,
            "target": result.target,
            "ok": result.ok,
            "started_at": result.started_at,
            "finished_at": result.finished_at,
            "duration_ms": result.duration_ms,
            "finding_count": len(result.findings),
            "error": result.error,
            "options": result.options,
            # The audit trail must never present a replayed response as a live
            # lookup. False whenever the cache is off, which is the default.
            "cached": bool(result.cached_responses),
            "cached_responses": result.cached_responses,
            "max_cache_age_s": (
                round(result.max_cache_age_s, 1) if result.max_cache_age_s is not None else None
            ),
        }
        with self._append(self.evidence_path) as fh:
            fh.write(json.dumps(redact_data(entry), ensure_ascii=False) + "\n")

    def _finish_prune(self) -> None:
        marker = self.dir / ".pending-prune"
        if marker.exists():
            for path in (
                self.evidence_path,
                self.findings_path,
                self.contacts_path,
                self.labels_path,
            ):
                path.unlink(missing_ok=True)
            self._sync_directory()
            marker.unlink()
            self._sync_directory()

    def prune_if_expired(self, cutoff: float, *, apply: bool) -> bool:
        """Expire case contents while preserving its identity and lock inode."""
        with self._locked():
            paths = (self.evidence_path, self.findings_path, self.contacts_path, self.labels_path)
            existing = [path for path in paths if path.exists()]
            if not existing or max(path.stat().st_mtime for path in existing) >= cutoff:
                return False
            if apply:
                marker = self.dir / ".pending-prune"
                marker.touch(mode=0o600)
                self._sync_directory()
                self._finish_prune()
            return True

    def load_snapshot(self) -> tuple[list[dict], list[dict], list[dict], list[dict]]:
        """Read the four export datasets under one case lock."""
        with self._locked():
            return (
                _read_jsonl(self.findings_path),
                _read_jsonl(self.evidence_path),
                _read_jsonl(self.labels_path),
                _read_jsonl(self.contacts_path),
            )

    def load_findings(self) -> list[dict]:
        with self._locked():
            return _read_jsonl(self.findings_path)

    def load_evidence(self) -> list[dict]:
        with self._locked():
            return _read_jsonl(self.evidence_path)

    def record_label(self, label: str) -> None:
        """Append-only, like findings — dedupe happens at render time, not here."""
        entry = {"label": slugify(label), "added_at": utc_now()}
        with self._locked(), self._append(self.labels_path) as fh:
            fh.write(json.dumps(redact_data(entry), ensure_ascii=False) + "\n")

    def load_labels(self) -> list[dict]:
        with self._locked():
            return _read_jsonl(self.labels_path)

    def load_contacts(self) -> list[dict]:
        with self._locked():
            return _read_jsonl(self.contacts_path)
