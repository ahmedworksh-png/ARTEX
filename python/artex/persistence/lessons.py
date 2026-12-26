"""Deterministic evidence-gated RSI lesson extraction and withdrawal."""
from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from typing import Any

LESSON_CUE_MAX = 160
LESSON_ACTION_MAX = 320
LESSON_DETAIL_MAX = 200


def lesson_text(value: str, limit: int = 0) -> str:
    """Mirror Go lessonText: flatten controls/whitespace and cap Unicode runes."""
    if not isinstance(value, str):
        value = str(value or "")
    cleaned = "".join(" " if ord(char) < 32 or ord(char) == 127 else char for char in value)
    cleaned = " ".join(cleaned.split())
    return cleaned[:limit] if limit > 0 else cleaned


def lesson_dedupe_key(
    kind: str,
    category_id: int,
    company_id: int,
    cue: str,
    action: str,
) -> str:
    raw = (
        f"{kind}|{category_id}|{company_id}|"
        f"{cue.lower()}|{action.lower()}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _value(row: Any, key: str, default: Any = None) -> Any:
    if row is None:
        return default
    try:
        return row[key]
    except (KeyError, TypeError, IndexError):
        return getattr(row, key, default)


async def _task_lesson_scope(connection: Any, task_id: int) -> tuple[int, tuple[int, ...]]:
    row = await connection.fetchrow(
        "SELECT category_id FROM tasks WHERE id=$1 AND deleted_at IS NULL",
        task_id,
    )
    if row is None:
        raise LookupError(f"task {task_id} does not exist or is deleted")
    category_raw = _value(row, "category_id")
    category_id = int(category_raw or 0)
    company_rows = await connection.fetch(
        """
        SELECT company_id
        FROM task_scope
        WHERE task_id=$1
          AND kind='company'
          AND company_id IS NOT NULL
          AND approved_by_operator=true
        ORDER BY id
        """,
        task_id,
    )
    company_ids = tuple(
        int(_value(item, "company_id", item[0] if not hasattr(item, "keys") else 0))
        for item in company_rows
    )
    return category_id, company_ids


async def _upsert_lesson(
    connection: Any,
    *,
    key: str,
    kind: str,
    cue: str,
    action: str,
    category_id: int,
    company_id: int,
) -> int:
    value = await connection.fetchval(
        """
        INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,category_id,company_id)
        VALUES($1,$2,$3,$4,NULLIF($5,0),NULLIF($6,0))
        ON CONFLICT (dedupe_key) DO UPDATE SET
            updated_at=now(),
            status=CASE
                WHEN rsi_lessons.status='retired'
                 AND NOT EXISTS (
                     SELECT 1 FROM rsi_lesson_evidence e
                     WHERE e.lesson_id=rsi_lessons.id
                       AND e.withdrawn_at IS NULL
                 )
                THEN 'candidate'
                ELSE rsi_lessons.status
            END
        RETURNING id
        """,
        key,
        kind,
        cue,
        action,
        category_id,
        company_id,
    )
    return int(value)


async def _add_lesson_evidence(
    connection: Any,
    touched: set[int],
    *,
    kind: str,
    action: str,
    cue: str,
    category_id: int,
    company_id: int,
    source_kind: str,
    source_id: int,
    detail: str,
) -> None:
    action = lesson_text(action, LESSON_ACTION_MAX)
    if not cue or not action or source_id == 0:
        return
    key = lesson_dedupe_key(kind, category_id, company_id, cue, action)
    lesson_id = await _upsert_lesson(
        connection,
        key=key,
        kind=kind,
        cue=cue,
        action=action,
        category_id=category_id,
        company_id=company_id,
    )
    await connection.execute(
        """
        INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail)
        VALUES($1,$2,$3,$4)
        ON CONFLICT (lesson_id,source_kind,source_id) WHERE withdrawn_at IS NULL
        DO UPDATE SET detail=EXCLUDED.detail
        """,
        lesson_id,
        source_kind,
        source_id,
        lesson_text(detail, LESSON_DETAIL_MAX),
    )
    touched.add(lesson_id)


async def _retire_empty_lessons(connection: Any, lesson_ids: Iterable[int]) -> None:
    ids = tuple(dict.fromkeys(int(value) for value in lesson_ids))
    if not ids:
        return
    await connection.execute(
        """
        UPDATE rsi_lessons l
        SET status='retired',updated_at=now()
        WHERE l.id=ANY($1::bigint[])
          AND l.status<>'retired'
          AND NOT EXISTS (
              SELECT 1 FROM rsi_lesson_evidence e
              WHERE e.lesson_id=l.id AND e.withdrawn_at IS NULL
          )
        """,
        list(ids),
    )


async def _retract_lesson_evidence(
    connection: Any,
    source_kind: str,
    source_id: int,
    from_kind: str,
    keep_action: str = "",
) -> None:
    rows = await connection.fetch(
        """
        UPDATE rsi_lesson_evidence e
        SET withdrawn_at=now()
        FROM rsi_lessons l
        WHERE e.lesson_id=l.id
          AND e.withdrawn_at IS NULL
          AND l.kind=$1
          AND e.source_kind=$2
          AND e.source_id=$3
          AND ($4='' OR lower(l.action)<>lower($4))
        RETURNING e.lesson_id
        """,
        from_kind,
        source_kind,
        source_id,
        keep_action,
    )
    await _retire_empty_lessons(
        connection,
        (int(_value(row, "lesson_id", row[0] if not hasattr(row, "keys") else 0)) for row in rows),
    )


async def _retract_finding_retest_evidence(
    connection: Any,
    finding_id: int,
    from_kind: str,
) -> None:
    rows = await connection.fetch(
        """
        UPDATE rsi_lesson_evidence e
        SET withdrawn_at=now()
        FROM rsi_lessons l,finding_retests r
        WHERE e.lesson_id=l.id
          AND e.withdrawn_at IS NULL
          AND l.kind=$1
          AND e.source_kind='retest'
          AND e.source_id=r.id
          AND r.finding_id=$2
        RETURNING e.lesson_id
        """,
        from_kind,
        finding_id,
    )
    await _retire_empty_lessons(
        connection,
        (int(_value(row, "lesson_id", row[0] if not hasattr(row, "keys") else 0)) for row in rows),
    )


async def extract_lessons_for_task_tx(connection: Any, task_id: int) -> int:
    """Extract/retract deterministic lessons for one task inside the caller's transaction."""
    if isinstance(task_id, bool) or not isinstance(task_id, int) or task_id <= 0:
        return 0

    from artex.domain.findings import normalize_severity

    category_id, company_ids = await _task_lesson_scope(connection, task_id)
    write = len(company_ids) <= 1
    company_id = company_ids[0] if len(company_ids) == 1 else 0

    rows = await connection.fetch(
        """
        SELECT f.id,f.vulnclass,f.name,f.summary,f.severity,f.status,
               COALESCE(r.id,0) AS retest_id,COALESCE(r.verdict,'') AS verdict
        FROM findings f
        LEFT JOIN LATERAL (
            SELECT id,verdict
            FROM finding_retests
            WHERE finding_id=f.id AND status='completed' AND verdict<>''
            ORDER BY id DESC
            LIMIT 1
        ) r ON true
        WHERE f.task_id=$1
        ORDER BY f.id
        """,
        task_id,
    )

    touched: set[int] = set()
    for row in rows:
        finding_id = int(_value(row, "id", 0))
        vulnclass = str(_value(row, "vulnclass", "") or "")
        name = str(_value(row, "name", "") or "")
        summary = str(_value(row, "summary", "") or "")
        severity = normalize_severity(str(_value(row, "severity", "") or ""))
        status = str(_value(row, "status", "") or "")
        retest_id = int(_value(row, "retest_id", 0) or 0)
        verdict = str(_value(row, "verdict", "") or "")

        cue = lesson_text(vulnclass, LESSON_CUE_MAX)
        if not cue:
            cue = lesson_text(name, LESSON_CUE_MAX)
        if not cue:
            cue = "finding"
        label = lesson_text(summary, LESSON_ACTION_MAX)
        if not label:
            label = lesson_text(name, LESSON_ACTION_MAX)
        if not label:
            label = "a confirmed issue"
        source_detail = f"finding #{finding_id} status={status} severity={severity}"

        if status in {"confirmed", "resolved", "fixed"}:
            if write:
                await _add_lesson_evidence(
                    connection,
                    touched,
                    kind="positive",
                    action=f"Confirmed {cue}: {label}",
                    cue=cue,
                    category_id=category_id,
                    company_id=company_id,
                    source_kind="finding",
                    source_id=finding_id,
                    detail=source_detail,
                )
                if retest_id > 0 and verdict == "reproduced":
                    await _add_lesson_evidence(
                        connection,
                        touched,
                        kind="positive",
                        action=f"Reproduced {cue} on retest: {label}",
                        cue=cue,
                        category_id=category_id,
                        company_id=company_id,
                        source_kind="retest",
                        source_id=retest_id,
                        detail="verdict=reproduced",
                    )
                if retest_id > 0 and verdict in {"fixed", "inconclusive"}:
                    await _add_lesson_evidence(
                        connection,
                        touched,
                        kind="caution",
                        action=f"Recheck before reporting {cue}: a prior retest was {verdict}",
                        cue=cue,
                        category_id=category_id,
                        company_id=company_id,
                        source_kind="retest",
                        source_id=retest_id,
                        detail=f"verdict={verdict}",
                    )
            await _retract_lesson_evidence(
                connection,
                "finding",
                finding_id,
                "negative",
            )

        elif status in {"false_positive", "duplicate", "ignored", "risk_accepted"}:
            prefix = "Do not re-report without new mechanics: "
            suffix = f" (prior {status})"
            room = LESSON_ACTION_MAX - len(prefix) - len(suffix)
            action = lesson_text(
                prefix + lesson_text(label, room) + suffix,
                LESSON_ACTION_MAX,
            )
            await _retract_lesson_evidence(
                connection,
                "finding",
                finding_id,
                "negative",
                action,
            )
            if write:
                await _add_lesson_evidence(
                    connection,
                    touched,
                    kind="negative",
                    action=action,
                    cue=cue,
                    category_id=category_id,
                    company_id=company_id,
                    source_kind="finding",
                    source_id=finding_id,
                    detail=source_detail,
                )
            await _retract_lesson_evidence(
                connection,
                "finding",
                finding_id,
                "positive",
            )
            await _retract_finding_retest_evidence(
                connection,
                finding_id,
                "positive",
            )
            await _retract_finding_retest_evidence(
                connection,
                finding_id,
                "caution",
            )

    return len(touched)


async def sync_lessons_for_findings_tx(
    connection: Any,
    finding_ids: Iterable[int],
) -> int:
    """Re-extract once per distinct task for the changed findings."""
    seen: set[int] = set()
    touched = 0
    for finding_id in finding_ids:
        row = await connection.fetchrow(
            "SELECT task_id FROM findings WHERE id=$1",
            finding_id,
        )
        if row is None:
            continue
        raw_task_id = _value(row, "task_id")
        task_id = int(raw_task_id or 0)
        if task_id <= 0 or task_id in seen:
            continue
        seen.add(task_id)
        touched += await extract_lessons_for_task_tx(connection, task_id)
    return touched


__all__ = [
    "LESSON_ACTION_MAX",
    "LESSON_CUE_MAX",
    "LESSON_DETAIL_MAX",
    "extract_lessons_for_task_tx",
    "lesson_dedupe_key",
    "lesson_text",
    "sync_lessons_for_findings_tx",
]
