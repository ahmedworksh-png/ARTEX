"""Content-addressed, durable storage for immutable HTTP evidence bodies."""
from __future__ import annotations

import hashlib
import os
import re
import tempfile
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_COPY_CHUNK = 1024 * 1024


class EvidenceIntegrityError(ValueError):
    """A body does not match the hash/length asserted by its snapshot."""


def _field(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, dict):
        return value.get(name, default)
    return getattr(value, name, default)


def hash_path(root: str | os.PathLike[str], digest: str) -> Path:
    """Resolve a lowercase SHA-256 digest into its sharded immutable blob path."""
    if not isinstance(digest, str) or not _HASH_RE.fullmatch(digest):
        raise ValueError("invalid evidence hash")
    return Path(root) / "blobs" / digest[:2] / (digest + ".bin")


def _fsync_directory(path: Path) -> None:
    if not hasattr(os, "O_DIRECTORY"):
        return
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _copy_and_hash(source: BinaryIO, destination: BinaryIO) -> tuple[int, str]:
    digest = hashlib.sha256()
    length = 0
    while chunk := source.read(_COPY_CHUNK):
        if not isinstance(chunk, (bytes, bytearray)):
            raise TypeError("evidence source streams must return bytes")
        destination.write(chunk)
        digest.update(chunk)
        length += len(chunk)
    return length, digest.hexdigest()


class EvidenceBlobStore:
    """Verified immutable content-addressed body store.

    This class deliberately owns filesystem durability and integrity only.
    Database advisory locks, metadata transactions and retention decisions are
    coordinated by the persistence layer, which must not run GC without a
    transactionally consistent set of referenced hashes.
    """

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root)

    def body_path(self, digest: str) -> Path:
        return hash_path(self.root, digest)

    @staticmethod
    def verify_file(
        path: str | os.PathLike[str],
        digest: str,
        expected_length: int,
    ) -> None:
        if expected_length < 0:
            raise ValueError("expected body length must be non-negative")
        if not _HASH_RE.fullmatch(digest or ""):
            raise ValueError("invalid evidence hash")
        hasher = hashlib.sha256()
        actual_length = 0
        try:
            with open(path, "rb") as source:
                while chunk := source.read(_COPY_CHUNK):
                    actual_length += len(chunk)
                    hasher.update(chunk)
        except OSError:
            raise
        if actual_length != expected_length or hasher.hexdigest() != digest:
            raise EvidenceIntegrityError(f"evidence body verification failed: {digest}")

    def write_body(
        self,
        source: bytes | bytearray | BinaryIO,
        expected_length: int,
        expected_hash: str = "",
    ) -> str:
        """Durably stage, hash, verify and atomically publish one immutable body."""
        if expected_length < 0:
            raise ValueError("expected body length must be non-negative")
        if expected_hash and not _HASH_RE.fullmatch(expected_hash):
            raise ValueError("invalid expected evidence hash")

        staging = self.root / ".staging"
        staging.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(prefix="body-", dir=staging)
        temporary = Path(temporary_name)
        actual_hash = ""
        actual_length = 0
        try:
            with os.fdopen(descriptor, "wb") as destination:
                if isinstance(source, (bytes, bytearray)):
                    import io
                    reader: BinaryIO = io.BytesIO(source)
                    close_reader = True
                else:
                    reader = source
                    close_reader = False
                try:
                    actual_length, actual_hash = _copy_and_hash(reader, destination)
                finally:
                    if close_reader:
                        reader.close()
                if actual_length != expected_length:
                    raise EvidenceIntegrityError(
                        f"incomplete body: expected {expected_length} bytes, read {actual_length} bytes"
                    )
                if expected_hash and expected_hash != actual_hash:
                    raise EvidenceIntegrityError("original traffic body hash mismatch")
                destination.flush()
                os.fsync(destination.fileno())

            target = self.body_path(actual_hash)
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                target_stat = target.lstat()
            except FileNotFoundError:
                target_stat = None
            if target_stat is not None:
                if not target_stat or not target.is_file():
                    raise EvidenceIntegrityError("existing evidence blob is not a regular file")
                self.verify_file(target, actual_hash, actual_length)
                now = datetime.now().timestamp()
                os.utime(target, (now, now))
                return actual_hash

            try:
                os.replace(temporary, target)
                _fsync_directory(target.parent)
            except FileExistsError:
                # Another writer won the content-addressed race. Its bytes must
                # still be verified before the row is allowed to reference them.
                self.verify_file(target, actual_hash, actual_length)
                now = datetime.now().timestamp()
                os.utime(target, (now, now))
            return actual_hash
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    def open_body(self, snapshot: Any, side: str) -> tuple[BinaryIO, int]:
        """Open and verify a request/response body, returning its stream and length."""
        if side == "request":
            digest = _field(snapshot, "req_hash", "")
            length = int(_field(snapshot, "req_len", 0))
        elif side == "response":
            digest = _field(snapshot, "resp_hash", "")
            length = int(_field(snapshot, "resp_len", 0))
        else:
            raise ValueError("side must be request or response")

        path = self.body_path(digest)
        source = open(path, "rb")
        try:
            hasher = hashlib.sha256()
            actual_length = 0
            while chunk := source.read(_COPY_CHUNK):
                hasher.update(chunk)
                actual_length += len(chunk)
            if actual_length != length or hasher.hexdigest() != digest:
                raise EvidenceIntegrityError(f"evidence body verification failed: {digest}")
            source.seek(0)
            return source, length
        except BaseException:
            source.close()
            raise

    def zip_body_opener(self, snapshot: Any, side: str, stage: str) -> BinaryIO:
        """Adapter for the findings ZIP writer; stage is already this store's root."""
        del stage
        source, _ = self.open_body(snapshot, side)
        return source

    def copy_snapshots(
        self,
        snapshots: Iterable[Any],
        destination: str | os.PathLike[str],
    ) -> None:
        """Copy verified request and response blobs into a portable evidence root."""
        target_store = EvidenceBlobStore(destination)
        for snapshot in snapshots:
            for side in ("request", "response"):
                digest_key = "req_hash" if side == "request" else "resp_hash"
                length_key = "req_len" if side == "request" else "resp_len"
                digest = str(_field(snapshot, digest_key, "") or "")
                length = int(_field(snapshot, length_key, 0))
                source, _ = self.open_body(snapshot, side)
                try:
                    target = target_store.body_path(digest)
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    if target.exists():
                        target_store.verify_file(target, digest, length)
                        continue
                    descriptor, temporary_name = tempfile.mkstemp(
                        prefix=".copy-", dir=target.parent
                    )
                    temporary = Path(temporary_name)
                    try:
                        with os.fdopen(descriptor, "wb") as output:
                            actual_length, actual_hash = _copy_and_hash(source, output)
                            if actual_length != length or actual_hash != digest:
                                raise EvidenceIntegrityError(
                                    f"incomplete snapshot copy: expected {length} bytes, copied {actual_length} bytes"
                                )
                            output.flush()
                            os.fsync(output.fileno())
                        try:
                            os.replace(temporary, target)
                            _fsync_directory(target.parent)
                        except FileExistsError:
                            target_store.verify_file(target, digest, length)
                    finally:
                        try:
                            temporary.unlink()
                        except FileNotFoundError:
                            pass
                finally:
                    source.close()

    def collect_unreferenced(
        self,
        referenced_hashes: set[str],
        *,
        older_than: float,
    ) -> tuple[Path, ...]:
        """Remove old orphan blobs/staging files using a caller-supplied DB snapshot.

        Callers must obtain referenced_hashes under the same evidence lock used
        for writes. Unreferenced bodies younger than the retention grace period
        are kept, so in-flight commits can finish safely.
        """
        removed: list[Path] = []
        for root in (self.root / "blobs", self.root / ".staging"):
            if not root.exists():
                continue
            for path in root.rglob("*"):
                if not path.is_file():
                    continue
                if root.name == "blobs" and path.name.endswith(".bin"):
                    if path.stem in referenced_hashes:
                        continue
                if path.stat().st_mtime >= older_than:
                    continue
                path.unlink()
                removed.append(path)
        return tuple(removed)
