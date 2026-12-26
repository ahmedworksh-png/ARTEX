"""Python port of Norma's append-only JSONL transcript contract.

A main session and every delegated agent have independent append-only JSONL files.
Records carry UUID parent links so a transcript is auditable and can be resumed.
The store serializes appends within the process; it does not claim cross-process
locking, matching Norma's original in-process synchronization contract.
"""

from __future__ import annotations

import json
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from artex.llm.models import Message, Usage


def _new_id() -> str:
    return secrets.token_hex(16)


def new_session_id() -> str:
    return _new_id()


def new_agent_id() -> str:
    return _new_id()


@dataclass(frozen=True, slots=True)
class Record:
    uuid: str
    session_id: str
    timestamp: str
    type: str
    parent_uuid: str = ""
    agent_id: str = ""
    is_sidechain: bool = False
    message: Message | None = None
    usage: Usage | None = None
    boundary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "uuid": self.uuid,
            "session_id": self.session_id,
            "timestamp": self.timestamp,
            "type": self.type,
        }
        if self.parent_uuid:
            value["parent_uuid"] = self.parent_uuid
        if self.agent_id:
            value["agent_id"] = self.agent_id
        if self.is_sidechain:
            value["is_sidechain"] = True
        if self.message is not None:
            value["message"] = self.message.to_dict()
        if self.usage is not None:
            value["usage"] = self.usage.to_dict()
        if self.boundary is not None:
            value["boundary"] = self.boundary
        return value

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> Record:
        message_value = value.get("message")
        usage_value = value.get("usage")
        return cls(
            uuid=str(value.get("uuid", "")),
            parent_uuid=str(value.get("parent_uuid", "")),
            session_id=str(value.get("session_id", "")),
            agent_id=str(value.get("agent_id", "")),
            is_sidechain=bool(value.get("is_sidechain", False)),
            timestamp=str(value.get("timestamp", "")),
            type=str(value.get("type", "message")),
            message=Message.from_dict(message_value) if isinstance(message_value, dict) else None,
            usage=Usage(**usage_value) if isinstance(usage_value, dict) else None,
            boundary=value.get("boundary") if isinstance(value.get("boundary"), dict) else None,
        )


class Store:
    """Directory-backed transcript storage with ordered, serialized appends."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self._lock = threading.Lock()

    def main_path(self, session_id: str) -> Path:
        _validate_identifier(session_id, "session_id")
        return self.directory / f"{session_id}.jsonl"

    def agent_path(self, session_id: str, agent_id: str) -> Path:
        _validate_identifier(session_id, "session_id")
        _validate_identifier(agent_id, "agent_id")
        return self.directory / session_id / "subagents" / f"agent-{agent_id}.jsonl"

    def append(self, path: str | Path, *records: Record) -> None:
        """Append records as JSONL; no-op for an empty record list."""
        if not records:
            return
        target = Path(path)
        payload = "".join(
            json.dumps(record.to_dict(), ensure_ascii=False, separators=(",", ":")) + "\n"
            for record in records
        )
        with self._lock:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
                handle.flush()

    def load(self, path: str | Path) -> list[Record]:
        """Load a transcript; a missing file represents a fresh session."""
        target = Path(path)
        try:
            with target.open("r", encoding="utf-8") as handle:
                records: list[Record] = []
                for line_number, line in enumerate(handle, start=1):
                    if not line.strip():
                        continue
                    try:
                        value = json.loads(line)
                        if not isinstance(value, dict):
                            raise ValueError("record must be a JSON object")
                        records.append(Record.from_dict(value))
                    except (json.JSONDecodeError, TypeError, ValueError) as exc:
                        raise ValueError(
                            f"transcript: corrupt line {line_number}: {exc}"
                        ) from exc
                return records
        except FileNotFoundError:
            return []

    def new_writer(self, session_id: str, agent_id: str = "") -> Writer:
        return Writer(self, session_id, agent_id)

    def resume_writer(self, session_id: str, last_uuid: str) -> Writer:
        return Writer(self, session_id, "", last_uuid=last_uuid)


class Writer:
    """Assign UUIDs and parent links while retaining the first append error."""

    def __init__(
        self,
        store: Store,
        session_id: str,
        agent_id: str = "",
        *,
        last_uuid: str = "",
    ) -> None:
        _validate_identifier(session_id, "session_id")
        if agent_id:
            _validate_identifier(agent_id, "agent_id")
        self._store = store
        self._session_id = session_id
        self._agent_id = agent_id
        self._last_uuid = last_uuid
        self._is_sidechain = bool(agent_id)
        self._path = (
            store.main_path(session_id)
            if not agent_id
            else store.agent_path(session_id, agent_id)
        )
        self._lock = threading.Lock()
        self._error: OSError | None = None

    @property
    def error(self) -> OSError | None:
        with self._lock:
            return self._error

    @property
    def last_uuid(self) -> str:
        with self._lock:
            return self._last_uuid

    def record_message(self, message: Message, usage: Usage | None = None) -> None:
        nonzero_usage = usage is not None and any(usage.to_dict().values())
        self._write(
            Record(
                uuid="",
                session_id=self._session_id,
                agent_id=self._agent_id,
                is_sidechain=self._is_sidechain,
                timestamp="",
                type="message",
                message=message,
                usage=usage if nonzero_usage else None,
            )
        )

    def record_boundary(self, boundary: dict[str, Any]) -> None:
        self._write(
            Record(
                uuid="",
                session_id=self._session_id,
                agent_id=self._agent_id,
                is_sidechain=self._is_sidechain,
                timestamp="",
                type="boundary",
                boundary=boundary,
            )
        )

    def _write(self, record: Record) -> None:
        with self._lock:
            if self._error is not None:
                return
            now = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
                "+00:00", "Z"
            )
            assigned = Record(
                uuid=_new_id(),
                parent_uuid=self._last_uuid,
                session_id=self._session_id,
                agent_id=self._agent_id,
                is_sidechain=self._is_sidechain,
                timestamp=now,
                type=record.type,
                message=record.message,
                usage=record.usage,
                boundary=record.boundary,
            )
            try:
                self._store.append(self._path, assigned)
            except OSError as exc:
                self._error = exc
                return
            self._last_uuid = assigned.uuid


def _validate_identifier(value: str, field: str) -> None:
    if not value or value in {".", ".."} or "/" in value or "\\" in value:
        raise ValueError(f"{field} must be a non-empty path-safe identifier")
