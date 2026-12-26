"""MITRE CWE identifiers used by ARTEX exports and security workflows.

Only canonical CWE IDs present in the embedded upstream source are accepted.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import Any

_CWE_ID_PATTERN = re.compile(r"(?i)^CWE-([1-9][0-9]*)$")


@dataclass(frozen=True, slots=True)
class CWESourceInfo:
    source: str
    title: str
    license: str
    license_url: str
    source_url: str
    retrieved_at: str
    entries: int


@lru_cache(maxsize=1)
def _load_cwe() -> tuple[CWESourceInfo, dict[str, str]]:
    resource = files(__package__).joinpath("data", "cwe.json")
    try:
        payload: Any = json.loads(resource.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"read embedded CWE pack: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("source") != "cwe":
        raise RuntimeError("embedded CWE pack has an invalid source declaration")
    raw_entries = payload.get("entries")
    if not isinstance(raw_entries, list) or not raw_entries:
        raise RuntimeError("embedded CWE pack has no entries")

    by_id: dict[str, str] = {}
    for entry in raw_entries:
        if not isinstance(entry, dict):
            raise RuntimeError("embedded CWE pack contains a non-object entry")
        identifier = str(entry.get("id") or "").strip()
        name = str(entry.get("name") or "").strip()
        if not identifier or not name:
            raise RuntimeError("embedded CWE entry is missing id or name")
        key = identifier.upper()
        if key in by_id:
            raise RuntimeError(f"embedded CWE pack contains duplicate id {key}")
        by_id[key] = identifier

    info = CWESourceInfo(
        source=str(payload.get("source") or ""),
        title=str(payload.get("title") or ""),
        license=str(payload.get("license") or ""),
        license_url=str(payload.get("license_url") or ""),
        source_url=str(payload.get("source_url") or ""),
        retrieved_at=str(payload.get("retrieved_at") or ""),
        entries=len(raw_entries),
    )
    return info, by_id


def canonical_cwe(value: str) -> str:
    """Return a known canonical CWE ID; never infer a weakness from free text."""
    match = _CWE_ID_PATTERN.fullmatch(value.strip())
    if match is None:
        return ""
    canonical = "CWE-" + match.group(1)
    try:
        _info, entries = _load_cwe()
    except RuntimeError:
        return ""
    return entries.get(canonical.upper(), "")


def cwe_source_info() -> CWESourceInfo:
    """Return provenance and license metadata for the embedded CWE dataset."""
    return _load_cwe()[0]


def known_cwe_count() -> int:
    """Return the number of validated identifiers in the embedded dataset."""
    return len(_load_cwe()[1])
