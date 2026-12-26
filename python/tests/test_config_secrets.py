from __future__ import annotations

import base64
import json
import os
import stat

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from artex.config.secrets import (
    SEALED_JSON_KEY,
    SECRET_PREFIX,
    SecretBox,
    SecretColumn,
    SecretError,
    load_secret_key,
    open_secret,
    parse_secret_key,
    seal_secret,
)


def test_secret_key_parser_accepts_base64_and_hex_only_at_32_bytes():
    key = bytes(range(32))
    assert parse_secret_key(base64.b64encode(key).decode("ascii")) == key
    assert parse_secret_key(key.hex()) == key
    for invalid in ("", "not a key", "00" * 31, "00" * 33):
        with pytest.raises(SecretError, match="32 bytes"):
            parse_secret_key(invalid)


def test_aes_gcm_text_envelope_is_randomized_authenticated_and_column_bound():
    key = bytes(range(32))
    box = SecretBox(key)
    column = SecretColumn("traffic_evidence_snapshots", "req_head")
    plaintext = "GET /private HTTP/1.1\r\nAuthorization: Bearer secret\r\n"
    first = box.seal_text(column, plaintext)
    second = box.seal_text(column, plaintext)

    assert first.startswith(SECRET_PREFIX)
    assert second.startswith(SECRET_PREFIX)
    assert first != second
    assert box.open_text(column, first) == plaintext
    assert box.open_text(column, second) == plaintext

    with pytest.raises(SecretError, match="authentication failed"):
        box.open_text(SecretColumn("traffic_evidence_snapshots", "resp_head"), first)
    with pytest.raises(SecretError, match="authentication failed"):
        SecretBox(b"x" * 32).open_text(column, first)


def test_text_seal_is_go_aes_gcm_compatible_for_a_fixed_nonce():
    key = bytes(range(32))
    nonce = bytes(range(12))
    box = SecretBox(key)
    column = SecretColumn("traffic_evidence_snapshots", "req_head")
    plaintext = "Cookie: session=abc"
    sealed = box.encrypt(column.aad, plaintext, nonce=nonce)

    expected = AESGCM(key).encrypt(nonce, plaintext.encode(), column.aad.encode())
    assert base64.b64decode(sealed.removeprefix(SECRET_PREFIX)) == nonce + expected
    assert box.decrypt(column.aad, sealed) == plaintext


def test_empty_and_legacy_plaintext_values_keep_go_semantics():
    box = SecretBox(b"k" * 32)
    column = SecretColumn("traffic_evidence_snapshots", "req_head")
    assert box.seal_text(column, "") == ""
    assert box.open_text(column, "legacy clear header") == "legacy clear header"
    assert open_secret(column, "legacy clear header", None) == "legacy clear header"
    with pytest.raises(SecretError, match="key not initialized"):
        open_secret(column, SECRET_PREFIX + "AAAA", None)


def test_json_column_envelope_is_canonical_and_preserves_number_tokens():
    box = SecretBox(b"j" * 32)
    column = SecretColumn("mcp_servers", "env", json_value=True)
    raw = '{"z":3,"safe":"<&>","decimal":1.20,"items":[true,2]}'
    envelope = seal_secret(column, raw, box)
    parsed = json.loads(envelope)

    assert list(parsed) == [SEALED_JSON_KEY]
    canonical = box.decrypt(column.aad, parsed[SEALED_JSON_KEY])
    assert canonical == '{"decimal":1.20,"items":[true,2],"safe":"\\u003c\\u0026\\u003e","z":3}'
    assert open_secret(column, envelope, box) == canonical


def test_json_empty_object_null_and_reserved_key_behave_like_go():
    box = SecretBox(b"j" * 32)
    column = SecretColumn("mcp_servers", "env", json_value=True)
    assert seal_secret(column, "{}", box) == "{}"
    assert seal_secret(column, "null", box) == "null"
    with pytest.raises(SecretError, match="reserved"):
        seal_secret(column, json.dumps({SEALED_JSON_KEY: "user data"}), box)
    with pytest.raises(SecretError, match="invalid JSON"):
        seal_secret(column, "{not-json", box)


def test_open_json_requires_exact_sealed_envelope_and_key():
    box = SecretBox(b"z" * 32)
    column = SecretColumn("notification_channels", "config", json_value=True)
    envelope = seal_secret(column, '{"token":"abc"}', box)
    assert open_secret(column, envelope, box) == '{"token":"abc"}'
    with pytest.raises(SecretError, match="key not initialized"):
        open_secret(column, envelope, None)
    assert open_secret(column, '{"normal":"config"}', None) == '{"normal":"config"}'


def test_load_secret_key_generates_owner_only_file_and_reuses_it(tmp_path):
    key_dir = tmp_path / "keys"
    key = load_secret_key(key_dir, environment={})
    path = key_dir / "secret.key"
    assert len(key) == 32
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(key_dir.stat().st_mode) == 0o700
    assert load_secret_key(key_dir, environment={}) == key


def test_load_secret_key_environment_precedes_file_and_missing_key_refuses_encrypted_db(tmp_path):
    expected = b"e" * 32
    encoded = base64.b64encode(expected).decode("ascii")
    assert load_secret_key(
        tmp_path,
        environment={"ARTEX_SECRET_KEY": encoded},
        encrypted_values_exist=True,
    ) == expected

    with pytest.raises(SecretError, match="refusing to generate a new key"):
        load_secret_key(
            tmp_path / "missing",
            environment={},
            encrypted_values_exist=True,
        )


def test_load_secret_key_repairs_exposed_file_permissions(tmp_path):
    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    path = key_dir / "secret.key"
    path.write_text(base64.b64encode(b"p" * 32).decode("ascii"), encoding="ascii")
    os.chmod(path, 0o644)

    assert load_secret_key(key_dir, environment={}) == b"p" * 32
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
