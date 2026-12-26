"""Read-only attribution lookup against ARTEX's SQLite traffic index."""
from __future__ import annotations

import asyncio
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, urlsplit

MAX_REPLAY_ROWS = 5000
_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")


class ReplayLookupError(RuntimeError):
    """The traffic index could not safely answer a replay-attribution query."""


@dataclass(frozen=True, slots=True)
class _HTTPURL:
    scheme: str
    host: str
    effective_port: str
    path: str


def _parse_http_url(raw_url: str) -> _HTTPURL:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("the exchange has no usable URL")
    raw = raw_url.strip()
    if _PERCENT_ESCAPE_RE.search(raw):
        raise ValueError("the exchange URL contains an invalid percent escape")
    try:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
            raise ValueError("the exchange has no usable HTTP URL")
        port = parsed.port
        host = parsed.hostname.lower().rstrip(".")
        if not host:
            raise ValueError("the exchange URL has no host")
        if port is None:
            effective_port = "80" if scheme == "http" else "443"
        else:
            effective_port = str(int(port))
        path = unquote(parsed.path or "/", errors="strict")
    except (ValueError, UnicodeError) as exc:
        raise ValueError(f"the exchange has no usable HTTP URL: {exc}") from exc
    return _HTTPURL(scheme, host, effective_port, path or "/")


def _origin_matches(got: _HTTPURL, want: _HTTPURL) -> bool:
    return (
        got.scheme == want.scheme
        and got.host == want.host
        and got.effective_port == want.effective_port
    )


@dataclass(frozen=True, slots=True)
class ReplayCapturedStore:
    """Queries the existing ARTEX traffic index without modifying it.

    The index is owned by the Go traffic recorder today. Python opens it with
    SQLite read-only mode; it never creates the database or schema as a fallback.
    """

    database_path: Path | str
    timeout_seconds: float = 5.0
    page_size: int = MAX_REPLAY_ROWS

    def __post_init__(self) -> None:
        path = Path(self.database_path).expanduser()
        object.__setattr__(self, "database_path", path)
        if isinstance(self.page_size, bool) or not isinstance(self.page_size, int):
            raise TypeError("page_size must be an integer")
        if not 1 <= self.page_size <= MAX_REPLAY_ROWS:
            raise ValueError(f"page_size must be between 1 and {MAX_REPLAY_ROWS}")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")

    def replay_captured(
        self,
        method: str,
        raw_url: str,
        owner: str,
        since: datetime,
    ) -> bool:
        """Match an attributed, complete exchange on origin/path since a time."""
        if not isinstance(method, str) or not method.strip():
            raise ValueError("replay lookup requires an HTTP method")
        owner = owner.strip() if isinstance(owner, str) else ""
        if not owner:
            raise ValueError("replay lookup requires a retest owner")
        if not isinstance(since, datetime) or since.tzinfo is None:
            raise ValueError("since must be an offset-aware datetime")
        want = _parse_http_url(raw_url)
        last_ts = int(since.timestamp())
        last_id = ""
        first_page = True

        path = Path(self.database_path)
        if not path.is_file():
            raise ReplayLookupError(f"traffic index does not exist: {path}")

        try:
            uri = path.resolve().as_uri() + "?mode=ro"
            with closing(
                sqlite3.connect(
                    uri,
                    uri=True,
                    timeout=self.timeout_seconds,
                )
            ) as connection:
                connection.execute("PRAGMA query_only=ON")
                while True:
                    if first_page:
                        query = """
                            SELECT ts,id,url
                            FROM exchanges
                            WHERE task_id=? AND ts>=?
                              AND method=? COLLATE NOCASE
                              AND incomplete=0
                            ORDER BY ts,id
                            LIMIT ?
                        """
                        args = (owner, last_ts, method, self.page_size)
                        first_page = False
                    else:
                        query = """
                            SELECT ts,id,url
                            FROM exchanges
                            WHERE task_id=? AND method=? COLLATE NOCASE
                              AND incomplete=0
                              AND (ts>? OR (ts=? AND id>?))
                            ORDER BY ts,id
                            LIMIT ?
                        """
                        args = (
                            owner,
                            method,
                            last_ts,
                            last_ts,
                            last_id,
                            self.page_size,
                        )

                    rows = connection.execute(query, args).fetchall()
                    count = 0
                    for timestamp, exchange_id, recorded_url in rows:
                        count += 1
                        last_ts = int(timestamp)
                        last_id = str(exchange_id)
                        try:
                            got = _parse_http_url(str(recorded_url))
                        except ValueError:
                            continue
                        if _origin_matches(got, want) and got.path == want.path:
                            return True

                    if count < self.page_size:
                        return False
        except sqlite3.Error as exc:
            raise ReplayLookupError(f"traffic replay lookup failed: {exc}") from exc

    async def probe(
        self,
        method: str,
        raw_url: str,
        owner: str,
        since: datetime,
    ) -> bool:
        """Async adapter matching the CleanRoomRun replay-probe contract."""
        return await asyncio.to_thread(
            self.replay_captured,
            method,
            raw_url,
            owner,
            since,
        )


__all__ = [
    "MAX_REPLAY_ROWS",
    "ReplayCapturedStore",
    "ReplayLookupError",
]
