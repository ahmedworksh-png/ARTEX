"""Embedded, attributed security-taxonomy pack (ATT&CK, CWE, OWASP WSTG)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Any

_CWE_ID_PATTERN = re.compile(r"(?i)^CWE-([1-9][0-9]*)$")


@dataclass(frozen=True, slots=True)
class Entry:
    id: str
    name: str
    category: tuple[str, ...] = ()
    status: str = ""
    description: str = ""
    truncated: bool = False
    url: str = ""


@dataclass(frozen=True, slots=True)
class SourceInfo:
    source: str
    title: str
    license: str
    license_url: str
    source_url: str
    retrieved_at: str
    entries: int


@dataclass(frozen=True, slots=True)
class _Source:
    info: SourceInfo
    entries: tuple[Entry, ...]
    by_id: dict[str, int]


class Pack:
    """A validated immutable-by-convention collection of taxonomy sources."""

    def __init__(self, sources: dict[str, _Source]) -> None:
        self._sources = dict(sources)
        self._names = tuple(sorted(sources))

    def source_names(self) -> tuple[str, ...]:
        return self._names

    def source_info(self, name: str) -> SourceInfo | None:
        source = self._sources.get(name.strip().lower())
        return source.info if source is not None else None

    def search(self, source: str, query: str, limit: int = 5) -> tuple[tuple[Entry, ...], int]:
        if not isinstance(query, str) or not query.strip():
            raise ValueError("query is required")
        source_name = source.strip().lower()
        selected = self._sources.get(source_name)
        if selected is None:
            raise ValueError(
                f"unknown knowledge source {source!r} (valid: {', '.join(self._names)})"
            )
        value = query.strip()
        exact = selected.by_id.get(value.upper())
        if exact is not None:
            return (selected.entries[exact],), 1

        tokens = value.lower().split()
        if not tokens:
            raise ValueError("query is required")
        lowered_query = value.lower()
        hits: list[tuple[int, str, Entry]] = []
        for entry in selected.entries:
            haystack = " ".join(
                (entry.id, entry.name, " ".join(entry.category), entry.status, entry.description)
            ).lower()
            if not all(token in haystack for token in tokens):
                continue
            score = 1
            name = entry.name.lower()
            identifier = entry.id.lower()
            if name.startswith(lowered_query):
                score += 4
            elif lowered_query in name:
                score += 3
            if identifier.startswith(lowered_query):
                score += 2
            hits.append((score, entry.id, entry))

        hits.sort(key=lambda item: (-item[0], item[1]))
        total = len(hits)
        if limit <= 0:
            limit = 5
        limit = min(limit, 20)
        return tuple(hit[2] for hit in hits[:limit]), total


def load() -> Pack:
    """Load and validate the three embedded upstream datasets."""
    root = files(__package__).joinpath("data")
    sources: dict[str, _Source] = {}
    for name in ("attack", "wstg", "cwe"):
        resource = root.joinpath(name + ".json")
        try:
            payload: Any = json.loads(resource.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"knowledge: read {name}: {exc}") from exc
        if not isinstance(payload, dict):
            raise RuntimeError(f"knowledge: {name}.json must contain an object")
        if payload.get("source") != name:
            raise RuntimeError(
                f"knowledge: {name}.json declares source {payload.get('source')!r}"
            )
        raw_entries = payload.get("entries")
        if not isinstance(raw_entries, list) or not raw_entries:
            raise RuntimeError(f"knowledge: {name} has no entries")

        entries: list[Entry] = []
        by_id: dict[str, int] = {}
        for raw in raw_entries:
            if not isinstance(raw, dict):
                raise RuntimeError(f"knowledge: {name} has a non-object entry")
            identifier = str(raw.get("id") or "").strip()
            title = str(raw.get("name") or "").strip()
            if not identifier or not title:
                raise RuntimeError(f"knowledge: {name} has an entry without id or name")
            key = identifier.upper()
            if key in by_id:
                raise RuntimeError(f"knowledge: {name} has duplicate id {identifier}")
            categories = raw.get("category") or []
            if not isinstance(categories, list):
                raise RuntimeError(f"knowledge: {name} entry {identifier} has invalid category")
            entry = Entry(
                id=identifier,
                name=title,
                category=tuple(str(item) for item in categories),
                status=str(raw.get("status") or ""),
                description=str(raw.get("description") or ""),
                truncated=bool(raw.get("truncated", False)),
                url=str(raw.get("url") or ""),
            )
            by_id[key] = len(entries)
            entries.append(entry)

        info = SourceInfo(
            source=name,
            title=str(payload.get("title") or ""),
            license=str(payload.get("license") or ""),
            license_url=str(payload.get("license_url") or ""),
            source_url=str(payload.get("source_url") or ""),
            retrieved_at=str(payload.get("retrieved_at") or ""),
            entries=len(entries),
        )
        if not info.title or not info.license or not info.source_url or not info.retrieved_at:
            raise RuntimeError(f"knowledge: {name} source metadata is incomplete")
        sources[name] = _Source(info=info, entries=tuple(entries), by_id=by_id)
    return Pack(sources)


@lru_cache(maxsize=1)
def default() -> Pack:
    """Return the embedded knowledge pack, loaded once per process."""
    return load()


def canonical_cwe(value: str) -> str:
    """Return a canonical CWE only when it exists in the MITRE dataset."""
    match = _CWE_ID_PATTERN.fullmatch(value.strip())
    if match is None:
        return ""
    canonical = "CWE-" + match.group(1)
    try:
        source = default()._sources.get("cwe")
    except RuntimeError:
        return ""
    if source is None:
        return ""
    index = source.by_id.get(canonical.upper())
    return source.entries[index].id if index is not None else ""


def cwe_source_info() -> SourceInfo:
    info = default().source_info("cwe")
    if info is None:
        raise RuntimeError("embedded knowledge pack has no CWE source")
    return info


def known_cwe_count() -> int:
    return cwe_source_info().entries
