from __future__ import annotations

from contextlib import asynccontextmanager

import pytest

from artex.persistence.counterevidence import (
    FindingTaskOwnershipError,
    append_finding_counterevidence_for_task,
)
from artex.persistence.traffic_locks import FindingNotFoundError
from artex.persistence.traffic_evidence import FINDING_EVIDENCE_LOCK_KEY


class CounterevidenceConnection:
    def __init__(self):
        self.calls = []
        self.finding_exists = True
        self.owner_task_id = 9
        self.current = "Existing reproduction."
        self.updates = []

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "UPDATE findings SET counterevidence" in query:
            self.updates.append(args)
            self.current = args[0]
        return "UPDATE 1"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT task_id FROM findings WHERE id=$1" in query:
            return {"task_id": self.owner_task_id} if self.finding_exists else None
        if "SELECT deleted_at FROM tasks" in query:
            return {"deleted_at": None}
        if "SELECT state FROM task_archives" in query:
            return None
        if "SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE" in query:
            return {"evidence_version": 4}
        if "SELECT task_id,COALESCE(counterevidence,'') AS counterevidence" in query:
            return {
                "task_id": self.owner_task_id,
                "counterevidence": self.current,
            } if self.finding_exists else None
        raise AssertionError(f"unexpected fetchrow: {query}")


class CounterevidenceDatabase:
    def __init__(self, connection=None):
        self.connection = connection or CounterevidenceConnection()
        self.committed = False
        self.rolled_back = False

    @asynccontextmanager
    async def transaction(self):
        try:
            yield self.connection
        except BaseException:
            self.rolled_back = True
            raise
        else:
            self.committed = True


@pytest.mark.asyncio
async def test_append_counterevidence_trims_note_and_updates_once_under_evidence_lock():
    database = CounterevidenceDatabase()
    changed = await append_finding_counterevidence_for_task(
        database,
        9,
        77,
        "  The endpoint also exposes a second object.  ",
    )

    assert changed is True
    assert database.committed
    assert not database.rolled_back
    assert database.connection.current == (
        "Existing reproduction.\nThe endpoint also exposes a second object."
    )
    assert database.connection.updates == [
        (database.connection.current, 77)
    ]
    assert database.connection.calls[0][0] == "execute"
    assert database.connection.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)


@pytest.mark.asyncio
async def test_append_counterevidence_skips_substring_duplicate_and_blank_note():
    connection = CounterevidenceConnection()
    connection.current = "Existing note from the impact analyzer."
    database = CounterevidenceDatabase(connection)

    changed = await append_finding_counterevidence_for_task(
        database,
        9,
        77,
        "impact analyzer",
    )
    assert changed is False
    assert connection.updates == []
    assert database.committed

    before = len(connection.calls)
    changed = await append_finding_counterevidence_for_task(
        database,
        9,
        77,
        " \t \n ",
    )
    assert changed is False
    assert len(connection.calls) == before


@pytest.mark.asyncio
async def test_append_counterevidence_rejects_another_task_and_unowned_findings():
    connection = CounterevidenceConnection()
    connection.owner_task_id = 10
    database = CounterevidenceDatabase(connection)

    with pytest.raises(FindingTaskOwnershipError, match="another task"):
        await append_finding_counterevidence_for_task(database, 9, 77, "new note")
    assert database.rolled_back
    assert connection.updates == []

    connection = CounterevidenceConnection()
    connection.owner_task_id = None
    database = CounterevidenceDatabase(connection)

    with pytest.raises(FindingTaskOwnershipError, match="another task"):
        await append_finding_counterevidence_for_task(database, 9, 77, "new note")
    assert connection.updates == []


@pytest.mark.asyncio
async def test_append_counterevidence_reports_missing_finding():
    connection = CounterevidenceConnection()
    connection.finding_exists = False
    database = CounterevidenceDatabase(connection)

    with pytest.raises(FindingNotFoundError, match="finding 77"):
        await append_finding_counterevidence_for_task(database, 9, 77, "note")

    assert database.rolled_back
    assert connection.updates == []


@pytest.mark.asyncio
async def test_append_counterevidence_preserves_existing_lines_and_avoids_empty_separators():
    connection = CounterevidenceConnection()
    connection.current = ""
    database = CounterevidenceDatabase(connection)

    await append_finding_counterevidence_for_task(database, 9, 77, "New note")
    assert connection.current == "New note"

    connection = CounterevidenceConnection()
    connection.current = "   "
    database = CounterevidenceDatabase(connection)
    await append_finding_counterevidence_for_task(database, 9, 77, "  note  ")
    assert connection.current == "note"


@pytest.mark.asyncio
async def test_append_counterevidence_noops_nonpositive_ids_and_rejects_bool_ids():
    database = CounterevidenceDatabase()

    assert await append_finding_counterevidence_for_task(database, 0, 77, "note") is False
    assert await append_finding_counterevidence_for_task(database, 9, 0, "note") is False
    assert database.connection.calls == []

    with pytest.raises(TypeError, match="task_id must be an integer"):
        await append_finding_counterevidence_for_task(database, True, 77, "note")
    with pytest.raises(TypeError, match="finding_id must be an integer"):
        await append_finding_counterevidence_for_task(database, 9, True, "note")
