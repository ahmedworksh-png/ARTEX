"""AES-256-GCM helpers compatible with ARTEX's Go enc:v1 secret format."""
from __future__ import annotations

import base64
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SECRET_PREFIX = "enc:v1:"
SEALED_JSON_KEY = "__artex_enc"
SECRET_KEY_ENV = "ARTEX_SECRET_KEY"
SECRET_KEY_FILE = "secret.key"
NONCE_BYTES = 12


class SecretError(ValueError):
    """Secret material could not be parsed, decrypted or safely initialized."""


@dataclass(frozen=True, slots=True)
class SecretColumn:
    table: str
    column: str
    setting: str = ""
    json_value: bool = False

    @property
    def aad(self) -> str:
        return f"settings.{self.setting}" if self.setting else f"{self.table}.{self.column}"


TRAFFIC_REQUEST_HEAD = SecretColumn("traffic_evidence_snapshots", "req_head")
TRAFFIC_RESPONSE_HEAD = SecretColumn("traffic_evidence_snapshots", "resp_head")


class SecretBox:
    """AES-256-GCM box with per-value nonces and table/column AAD."""

    def __init__(self, key: bytes) -> None:
        if not isinstance(key, bytes) or len(key) != 32:
            raise SecretError("secret key must contain exactly 32 bytes")
        self._key = key
        self._aead = AESGCM(key)

    def encrypt(self, aad: str, plaintext: str, *, nonce: bytes | None = None) -> str:
        if plaintext == "":
            return ""
        nonce = os.urandom(NONCE_BYTES) if nonce is None else nonce
        if len(nonce) != NONCE_BYTES:
            raise SecretError("AES-GCM nonce must contain exactly 12 bytes")
        ciphertext = self._aead.encrypt(
            nonce,
            plaintext.encode("utf-8"),
            aad.encode("utf-8"),
        )
        return SECRET_PREFIX + base64.b64encode(nonce + ciphertext).decode("ascii")

    def decrypt(self, aad: str, value: str) -> str:
        if not value.startswith(SECRET_PREFIX):
            raise SecretError("value is not encrypted with enc:v1")
        try:
            raw = base64.b64decode(value[len(SECRET_PREFIX):], validate=True)
        except (ValueError, base64.binascii.Error) as exc:
            raise SecretError(f"decrypt {aad}: malformed ciphertext") from exc
        if len(raw) < NONCE_BYTES + 16:
            raise SecretError(f"decrypt {aad}: malformed ciphertext")
        try:
            plain = self._aead.decrypt(
                raw[:NONCE_BYTES],
                raw[NONCE_BYTES:],
                aad.encode("utf-8"),
            )
        except InvalidTag as exc:
            raise SecretError(
                f"decrypt {aad}: authentication failed (wrong key or altered value)"
            ) from exc
        try:
            return plain.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SecretError(f"decrypt {aad}: plaintext is not valid UTF-8") from exc

    def seal_text(self, column: SecretColumn, plaintext: str) -> str:
        return self.encrypt(column.aad, plaintext)

    def open_text(self, column: SecretColumn, value: str) -> str:
        # Legacy plaintext is deliberately passed through. A prefixed value
        # without a valid authentication tag must never be returned as plaintext.
        if not value.startswith(SECRET_PREFIX):
            return value
        return self.decrypt(column.aad, value)


def parse_secret_key(value: str) -> bytes:
    """Parse a 32-byte key encoded as standard base64 or hexadecimal."""
    value = value.strip()
    try:
        decoded = base64.b64decode(value, validate=True)
        if len(decoded) == 32:
            return decoded
    except (ValueError, base64.binascii.Error):
        pass
    try:
        decoded = bytes.fromhex(value)
        if len(decoded) == 32:
            return decoded
    except ValueError:
        pass
    raise SecretError("must be 32 bytes, base64 or hex encoded")


def load_secret_key(
    key_dir: str | os.PathLike[str],
    *,
    environment: dict[str, str] | None = None,
    encrypted_values_exist: bool = False,
) -> bytes:
    """Load ARTEX_SECRET_KEY or secret.key; create a key only for an unsealed DB."""
    env = os.environ if environment is None else environment
    configured = env.get(SECRET_KEY_ENV, "").strip()
    if configured:
        try:
            return parse_secret_key(configured)
        except SecretError as exc:
            raise SecretError(f"{SECRET_KEY_ENV} {exc}") from exc

    directory = Path(key_dir)
    path = directory / SECRET_KEY_FILE
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        if encrypted_values_exist:
            raise SecretError(
                f"the database holds encrypted secrets but no key is available: "
                f"set {SECRET_KEY_ENV} or restore {path} (refusing to generate a new key)"
            )
    except OSError as exc:
        raise SecretError(f"read secret key: {exc}") from exc
    else:
        try:
            permissions = stat.S_IMODE(path.stat().st_mode)
            if permissions & 0o077 or not permissions & 0o400:
                os.chmod(path, 0o600)
        except OSError as exc:
            raise SecretError(f"chmod secret key: {exc}") from exc
        try:
            return parse_secret_key(data.decode("ascii"))
        except (UnicodeDecodeError, SecretError) as exc:
            raise SecretError(f"secret key {path} is invalid: {exc}") from exc

    key = os.urandom(32)
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except FileExistsError:
        # Another process initialized the instance concurrently; load exactly
        # the file it won the exclusive-create race with.
        try:
            return parse_secret_key(path.read_text("ascii"))
        except (OSError, SecretError) as exc:
            raise SecretError(f"read concurrently created secret key: {exc}") from exc
    except OSError as exc:
        raise SecretError(f"create secret key: {exc}") from exc

    try:
        with os.fdopen(descriptor, "w", encoding="ascii", newline="\n") as output:
            output.write(base64.b64encode(key).decode("ascii") + "\n")
            output.flush()
            os.fsync(output.fileno())
    except OSError as exc:
        try:
            path.unlink()
        except OSError:
            pass
        raise SecretError(f"write secret key: {exc}") from exc
    return key


class _JsonNumber(str):
    """Preserve the exact JSON number token as Go's Decoder.UseNumber does."""


def _canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, _JsonNumber):
        return str(value)
    if isinstance(value, str):
        rendered = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        return (
            rendered.replace("&", r"\u0026")
            .replace("<", r"\u003c")
            .replace(">", r"\u003e")
            .replace("\u2028", r"\u2028")
            .replace("\u2029", r"\u2029")
        )
    if isinstance(value, list):
        return "[" + ",".join(_canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise SecretError("JSON object keys must be strings")
        return "{" + ",".join(
            _canonical_json(key) + ":" + _canonical_json(value[key])
            for key in sorted(value)
        ) + "}"
    raise SecretError(f"unsupported JSON value type: {type(value).__name__}")


def seal_json(column: SecretColumn, raw_json: str, box: SecretBox) -> str:
    """Encrypt a JSON value using Go-compatible canonical JSON and envelope shape."""
    try:
        parsed = json.loads(
            raw_json,
            parse_int=_JsonNumber,
            parse_float=_JsonNumber,
            parse_constant=lambda value: (_ for _ in ()).throw(
                SecretError(f"invalid JSON number {value}")
            ),
        )
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SecretError(f"{column.aad}: invalid JSON") from exc

    if parsed is None or parsed == {}:
        return raw_json
    if isinstance(parsed, dict) and SEALED_JSON_KEY in parsed:
        raise SecretError(f'{column.aad}: key "{SEALED_JSON_KEY}" is reserved')
    canonical = _canonical_json(parsed)
    encrypted = box.encrypt(column.aad, canonical)
    return json.dumps({SEALED_JSON_KEY: encrypted}, separators=(",", ":"))


def open_json(column: SecretColumn, raw_json: str, box: SecretBox | None) -> str:
    """Open the exact encrypted JSON envelope; malformed sealed values fail closed."""
    try:
        parsed = json.loads(raw_json)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return raw_json
    if not isinstance(parsed, dict) or set(parsed) != {SEALED_JSON_KEY}:
        return raw_json
    encrypted = parsed.get(SEALED_JSON_KEY)
    if not isinstance(encrypted, str) or not encrypted.startswith(SECRET_PREFIX):
        return raw_json
    if box is None:
        raise SecretError("secrets at rest: key not initialized")
    return box.decrypt(column.aad, encrypted)


def seal_secret(column: SecretColumn, value: str, box: SecretBox) -> str:
    return seal_json(column, value, box) if column.json_value else box.seal_text(column, value)


def open_secret(column: SecretColumn, value: str, box: SecretBox | None) -> str:
    if column.json_value:
        return open_json(column, value, box)
    if not value.startswith(SECRET_PREFIX):
        return value
    if box is None:
        raise SecretError("secrets at rest: key not initialized")
    return box.decrypt(column.aad, value)
