from __future__ import annotations

import hashlib
import io
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from artex.evidence.store import (
    EvidenceBlobStore,
    EvidenceIntegrityError,
    hash_path,
)


def _snapshot(req: bytes, resp: bytes):
    return SimpleNamespace(
        req_hash=hashlib.sha256(req).hexdigest(),
        resp_hash=hashlib.sha256(resp).hexdigest(),
        req_len=len(req),
        resp_len=len(resp),
    )


def test_hash_path_accepts_only_lowercase_sha256():
    root = Path("/tmp/evidence")
    digest = hashlib.sha256(b"body").hexdigest()
    assert hash_path(root, digest) == root / "blobs" / digest[:2] / (digest + ".bin")
    for bad in ("", "../" + digest, "A" * 64, "f" * 63, "g" * 64):
        with pytest.raises(ValueError, match="invalid evidence hash"):
            hash_path(root, bad)


def test_write_and_open_body_verify_hash_and_exact_length(tmp_path):
    body = b"immutable request bytes\x00\xff"
    digest = hashlib.sha256(body).hexdigest()
    store = EvidenceBlobStore(tmp_path / "evidence")
    actual = store.write_body(io.BytesIO(body), len(body), digest)

    assert actual == digest
    path = store.body_path(digest)
    assert path.read_bytes() == body
    assert not list((store.root / ".staging").glob("body-*"))

    snapshot = _snapshot(body, b"response")
    opened, length = store.open_body(snapshot, "request")
    try:
        assert length == len(body)
        assert opened.read() == body
    finally:
        opened.close()


def test_write_body_rejects_length_and_hash_mismatches_without_publishing(tmp_path):
    store = EvidenceBlobStore(tmp_path / "evidence")
    body = b"actual body"
    digest = hashlib.sha256(body).hexdigest()

    with pytest.raises(EvidenceIntegrityError, match="incomplete body"):
        store.write_body(body, len(body) + 1)
    with pytest.raises(EvidenceIntegrityError, match="hash mismatch"):
        store.write_body(body, len(body), "0" * 64)

    assert not store.body_path(digest).exists()
    assert not list((store.root / ".staging").glob("body-*"))


def test_open_body_rejects_corruption_and_unknown_side(tmp_path):
    request = b"request"
    response = b"response"
    snapshot = _snapshot(request, response)
    store = EvidenceBlobStore(tmp_path / "evidence")
    store.write_body(request, len(request), snapshot.req_hash)
    store.write_body(response, len(response), snapshot.resp_hash)

    path = store.body_path(snapshot.resp_hash)
    path.write_bytes(b"tampered")
    with pytest.raises(EvidenceIntegrityError, match="verification failed"):
        store.open_body(snapshot, "response")
    with pytest.raises(ValueError, match="side must be request or response"):
        store.open_body(snapshot, "headers")


def test_copy_snapshots_verifies_source_and_destination(tmp_path):
    request = b"GET /resource HTTP/1.1\r\n"
    response = b"HTTP/1.1 200 OK\r\n"
    snapshot = _snapshot(request, response)
    source = EvidenceBlobStore(tmp_path / "source")
    destination = tmp_path / "portable"
    source.write_body(request, len(request), snapshot.req_hash)
    source.write_body(response, len(response), snapshot.resp_hash)

    source.copy_snapshots([snapshot], destination)
    target = EvidenceBlobStore(destination)
    assert target.body_path(snapshot.req_hash).read_bytes() == request
    assert target.body_path(snapshot.resp_hash).read_bytes() == response

    # A second copy validates and reuses the content-addressed destination.
    source.copy_snapshots([snapshot], destination)


def test_copy_snapshots_fails_closed_when_source_blob_is_corrupted(tmp_path):
    request, response = b"request", b"response"
    snapshot = _snapshot(request, response)
    source = EvidenceBlobStore(tmp_path / "source")
    source.write_body(request, len(request), snapshot.req_hash)
    source.write_body(response, len(response), snapshot.resp_hash)
    source.body_path(snapshot.req_hash).write_bytes(b"broken")

    with pytest.raises(EvidenceIntegrityError):
        source.copy_snapshots([snapshot], tmp_path / "destination")
    assert not EvidenceBlobStore(tmp_path / "destination").body_path(snapshot.req_hash).exists()


def test_collect_unreferenced_keeps_live_and_recent_blobs(tmp_path):
    store = EvidenceBlobStore(tmp_path / "evidence")
    live = b"referenced"
    orphan = b"old orphan"
    recent = b"recent staging body"
    live_hash = store.write_body(live, len(live))
    orphan_hash = store.write_body(orphan, len(orphan))
    recent_hash = store.write_body(recent, len(recent))

    old_time = time.time() - 48 * 3600
    os.utime(store.body_path(orphan_hash), (old_time, old_time))
    os.utime(store.body_path(live_hash), (old_time, old_time))
    removed = store.collect_unreferenced({live_hash}, older_than=time.time() - 24 * 3600)

    assert store.body_path(live_hash).exists()
    assert not store.body_path(orphan_hash).exists()
    assert store.body_path(recent_hash).exists()
    assert store.body_path(orphan_hash) in removed


def test_existing_blob_is_verified_before_being_reused(tmp_path):
    body = b"same content"
    digest = hashlib.sha256(body).hexdigest()
    store = EvidenceBlobStore(tmp_path / "evidence")
    store.write_body(body, len(body), digest)
    assert store.write_body(body, len(body), digest) == digest

    store.body_path(digest).write_bytes(b"wrong")
    with pytest.raises(EvidenceIntegrityError):
        store.write_body(body, len(body), digest)
