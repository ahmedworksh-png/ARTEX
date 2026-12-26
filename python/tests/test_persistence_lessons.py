from __future__ import annotations

import pytest

from artex.persistence.lessons import (
    LESSON_ACTION_MAX,
    LESSON_CUE_MAX,
    LESSON_DETAIL_MAX,
    _task_lesson_scope,
    extract_lessons_for_task_tx,
    lesson_dedupe_key,
    lesson_text,
)


class LessonConnection:
    def __init__(self, *, task=None, companies=(), findings=()):
        self.task = task
        self.companies = tuple(companies)
        self.findings = tuple(findings)
        self.calls = []

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT category_id FROM tasks" in query:
            return self.task
        raise AssertionError(f"unexpected fetchrow: {query}")

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "FROM task_scope" in query:
            return self.companies
        if "LEFT JOIN LATERAL" in query:
            return self.findings
        raise AssertionError(f"unexpected fetch: {query}")

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        raise AssertionError(f"unexpected fetchval: {query}")

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        raise AssertionError(f"unexpected execute: {query}")


def test_lesson_text_flattens_controls_and_caps_by_unicode_runes():
    raw = " \t Confirmed\nXSS\x00 from \u00a0 another account \x7f "
    assert lesson_text(raw) == "Confirmed XSS from another account"

    cjk = "界" * (LESSON_CUE_MAX + 9)
    assert lesson_text(cjk, LESSON_CUE_MAX) == "界" * LESSON_CUE_MAX
    assert len(lesson_text("界" * (LESSON_ACTION_MAX + 1), LESSON_ACTION_MAX)) == LESSON_ACTION_MAX
    assert len(lesson_text("é" * (LESSON_DETAIL_MAX + 10), LESSON_DETAIL_MAX)) == LESSON_DETAIL_MAX


def test_lesson_dedupe_key_is_case_insensitive_and_scope_sensitive():
    key = lesson_dedupe_key("positive", 5, 9, "XSS", "Confirmed XSS")
    assert key == lesson_dedupe_key("positive", 5, 9, "xss", "confirmed xss")
    assert key != lesson_dedupe_key("negative", 5, 9, "xss", "confirmed xss")
    assert key != lesson_dedupe_key("positive", 6, 9, "xss", "confirmed xss")
    assert key != lesson_dedupe_key("positive", 5, 10, "xss", "confirmed xss")


@pytest.mark.asyncio
async def test_task_lesson_scope_uses_only_operator_approved_company_ids():
    connection = LessonConnection(
        task={"category_id": 4},
        companies=({"company_id": 21}, {"company_id": 34}),
    )
    category, companies = await _task_lesson_scope(connection, 77)
    assert category == 4
    assert companies == (21, 34)
    assert "approved_by_operator=true" in connection.calls[1][1]


@pytest.mark.asyncio
async def test_task_lesson_scope_rejects_deleted_or_missing_tasks():
    connection = LessonConnection(task=None)
    with pytest.raises(LookupError, match="does not exist or is deleted"):
        await _task_lesson_scope(connection, 77)


@pytest.mark.asyncio
async def test_lesson_extraction_noops_invalid_task_ids_without_database_access():
    connection = LessonConnection()
    assert await extract_lessons_for_task_tx(connection, 0) == 0
    assert await extract_lessons_for_task_tx(connection, True) == 0
    assert connection.calls == []
