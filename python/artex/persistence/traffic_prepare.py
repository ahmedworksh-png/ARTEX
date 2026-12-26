"""Prepare task-owned capture exchanges as immutable finding evidence."""
from __future__ import annotations

import inspect
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, BinaryIO

from artex.domain.traffic import (
    TrafficRef,
    normalize_traffic_refs,
    sorted_unique_int64,
)
from artex.evidence.snapshot import traffic_snapshot_id
from artex.evidence.store import EvidenceBlobStore
from artex.persistence.traffic_evidence import (
    PreparedTrafficEvidence,
    TrafficEvidenceSnapshot,
)


class TrafficPreparationError(RuntimeError):
    """A capture exchange cannot safely become finding evidence."""


@dataclass(frozen=True, slots=True)
class TrafficEvidenceExchange:
    """One complete capture exchange supplied by the live traffic store."""

    id: str
    captured_at: int
    url: str
    method: str
    status: int
    content_type: str
    req_head: str | bytes
    resp_head: str | bytes
    request_body: bytes | bytearray | BinaryIO
    response_body: bytes | bytearray | BinaryIO
    req_hash: str
    resp_hash: str
    req_len: int
    resp_len: int


def _get(value: Any, key: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(key, default)
    return getattr(value, key, default)


async def _invoke(method: Any, *args: Any) -> Any:
    result = method(*args)
    return await result if inspect.isawaitable(result) else result


def _text(value: str | bytes) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if not isinstance(value, str):
        raise TypeError("HTTP request/response heads must be text or bytes")
    return value


def _unowned_complete(exchange_info: Any) -> bool:
    if exchange_info is None:
        return False
    owner = _get(exchange_info, "task_id")
    incomplete = _get(exchange_info, "incomplete", 0)
    if isinstance(incomplete, bool):
        incomplete_flag = incomplete
    else:
        try:
            incomplete_flag = int(incomplete or 0) != 0
        except (TypeError, ValueError):
            return False
    owner_empty = owner is None or owner == "" or owner == 0
    return owner_empty and not incomplete_flag


class TrafficEvidencePreparer:
    """Task-ownership gate and immutable body/snapshot preparation service.

    The capture store adapter must implement exchange_exists_for_task(task_id,
    traffic_id), exchange_info(traffic_id), read_evidence(traffic_ids), and
    rewrite_info(traffic_id). These methods may be synchronous or asynchronous.
    read_evidence returns an iterable of TrafficEvidenceExchange objects.
    """

    def __init__(self, capture_store: Any, blob_store: EvidenceBlobStore) -> None:
        self.capture_store = capture_store
        self.blob_store = blob_store

    def _write_body(
        self,
        stream: bytes | bytearray | BinaryIO,
        expected_length: int,
        expected_hash: str,
        *,
        label: str,
    ) -> str:
        close = getattr(stream, "close", None)
        try:
            return self.blob_store.write_body(
                stream,
                expected_length,
                expected_hash,
            )
        except (OSError, ValueError, TypeError) as exc:
            raise TrafficPreparationError(f"store {label} body: {exc}") from exc
        finally:
            if callable(close):
                close()

    async def _read_exchanges(self, traffic_ids: Sequence[str]) -> tuple[Any, ...]:
        read = getattr(self.capture_store, "read_evidence", None)
        if not callable(read):
            raise TrafficPreparationError("traffic recording store unavailable")
        result = await _invoke(read, tuple(traffic_ids))
        if isinstance(result, Mapping):
            values = tuple(result.values())
        elif hasattr(result, "__aiter__"):
            collected = []
            async for item in result:
                collected.append(item)
            values = tuple(collected)
        else:
            try:
                values = tuple(result)
            except TypeError as exc:
                raise TrafficPreparationError(
                    "read_evidence must return an iterable of exchanges"
                ) from exc
        by_id: dict[str, Any] = {}
        for exchange in values:
            exchange_id = str(_get(exchange, "id", "") or "")
            if not exchange_id:
                raise TrafficPreparationError("capture exchange has an empty ID")
            if exchange_id in by_id:
                raise TrafficPreparationError(
                    f"capture store returned exchange {exchange_id!r} more than once"
                )
            by_id[exchange_id] = exchange
        missing = [identifier for identifier in traffic_ids if identifier not in by_id]
        if missing:
            raise TrafficPreparationError(
                "capture exchange no longer exists: " + ", ".join(missing)
            )
        return tuple(by_id[identifier] for identifier in traffic_ids)

    async def _verify_ownership(
        self,
        task_id: int,
        refs: Sequence[TrafficRef],
        *,
        allow_unowned: bool,
    ) -> None:
        if task_id < 0 or (task_id == 0 and not allow_unowned):
            raise TrafficPreparationError("traffic binding requires a task owner")
        exists = getattr(self.capture_store, "exchange_exists_for_task", None)
        info = getattr(self.capture_store, "exchange_info", None)
        if task_id > 0 and not callable(exists):
            raise TrafficPreparationError("task-scoped traffic ownership check is unavailable")
        if allow_unowned and not callable(info):
            raise TrafficPreparationError("unowned capture ownership check is unavailable")

        for ref in refs:
            if task_id > 0:
                found = await _invoke(exists, task_id, ref.traffic_id)
                if found:
                    continue
            if allow_unowned:
                exchange_info = await _invoke(info, ref.traffic_id)
                if _unowned_complete(exchange_info):
                    continue
            raise TrafficPreparationError(
                f"traffic {ref.traffic_id} does not belong to this task"
            )

    async def prepare(
        self,
        task_id: int,
        refs: Sequence[TrafficRef],
        *,
        allow_unowned: bool = False,
    ) -> tuple[PreparedTrafficEvidence, ...]:
        """Validate ownership, persist bodies, and compute immutable snapshot IDs."""
        normalized_refs = normalize_traffic_refs(tuple(refs))
        if not normalized_refs:
            return ()
        if self.capture_store is None:
            raise TrafficPreparationError("traffic recording store unavailable")

        await self._verify_ownership(
            task_id,
            normalized_refs,
            allow_unowned=allow_unowned,
        )
        traffic_ids = tuple(ref.traffic_id for ref in normalized_refs)
        exchanges = await self._read_exchanges(traffic_ids)
        refs_by_id = {ref.traffic_id: ref for ref in normalized_refs}

        prepared: list[PreparedTrafficEvidence] = []
        for exchange in exchanges:
            exchange_id = str(_get(exchange, "id", "") or "")
            request_hash = self._write_body(
                _get(exchange, "request_body"),
                int(_get(exchange, "req_len", -1)),
                str(_get(exchange, "req_hash", "") or ""),
                label=f"{exchange_id} request",
            )
            response_hash = self._write_body(
                _get(exchange, "response_body"),
                int(_get(exchange, "resp_len", -1)),
                str(_get(exchange, "resp_hash", "") or ""),
                label=f"{exchange_id} response",
            )
            snapshot = TrafficEvidenceSnapshot(
                id="",
                source_traffic_id=exchange_id,
                captured_at=int(_get(exchange, "captured_at", 0) or 0),
                url=_text(_get(exchange, "url", "") or ""),
                method=_text(_get(exchange, "method", "") or ""),
                status=int(_get(exchange, "status", 0) or 0),
                content_type=_text(_get(exchange, "content_type", "") or ""),
                req_head=_text(_get(exchange, "req_head", "") or ""),
                resp_head=_text(_get(exchange, "resp_head", "") or ""),
                req_hash=request_hash,
                resp_hash=response_hash,
                req_len=int(_get(exchange, "req_len", 0) or 0),
                resp_len=int(_get(exchange, "resp_len", 0) or 0),
                created_at=datetime.min.replace(tzinfo=timezone.utc),
            ).normalize()
            snapshot = TrafficEvidenceSnapshot(
                **{
                    field: getattr(snapshot, field)
                    for field in snapshot.__dataclass_fields__
                    if field != "id"
                },
                id=traffic_snapshot_id(snapshot),
            )
            prepared.append(
                PreparedTrafficEvidence(
                    ref=refs_by_id[exchange_id],
                    snapshot=snapshot,
                )
            )

        # Query rewrite provenance only after the capture store has finished
        # reading exchange bodies; this avoids re-entering its writer lock.
        rewritten_items: list[PreparedTrafficEvidence] = []
        rewrite_info = getattr(self.capture_store, "rewrite_info", None)
        if not callable(rewrite_info):
            raise TrafficPreparationError("traffic rewrite provenance is unavailable")
        for item in prepared:
            result = await _invoke(rewrite_info, item.snapshot.source_traffic_id)
            if not isinstance(result, (tuple, list)) or len(result) != 2:
                raise TrafficPreparationError("rewrite_info returned an invalid result")
            rewritten, rule_ids = result
            if not isinstance(rewritten, bool):
                raise TrafficPreparationError("rewrite_info rewritten flag must be boolean")
            try:
                normalized_ids = sorted_unique_int64(tuple(rule_ids or ()))
            except (TypeError, ValueError) as exc:
                raise TrafficPreparationError(f"invalid rewrite rule IDs: {exc}") from exc
            snapshot = item.snapshot
            if rewritten or normalized_ids:
                snapshot = TrafficEvidenceSnapshot(
                    **{
                        field: getattr(snapshot, field)
                        for field in snapshot.__dataclass_fields__
                        if field not in {"rewritten", "rewrite_rule_ids"}
                    },
                    rewritten=rewritten,
                    rewrite_rule_ids=normalized_ids,
                )
            if traffic_snapshot_id(snapshot) != snapshot.id:
                raise TrafficPreparationError(
                    "rewrite provenance unexpectedly changed snapshot identity"
                )
            rewritten_items.append(
                PreparedTrafficEvidence(item.ref, snapshot)
            )
        return tuple(rewritten_items)


__all__ = [
    "TrafficEvidenceExchange",
    "TrafficEvidencePreparer",
    "TrafficPreparationError",
]
