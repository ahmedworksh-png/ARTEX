from __future__ import annotations

import json
import threading

import pytest

from artex.llm.models import Message, Usage
from artex.transcripts import Record, Store, new_agent_id, new_session_id


def test_missing_transcript_is_a_fresh_session(tmp_path) -> None:
    store = Store(tmp_path)
    assert store.load(tmp_path / "missing.jsonl") == []


def test_writer_appends_messages_with_uuid_parent_chain_and_usage(tmp_path) -> None:
    store = Store(tmp_path)
    session = new_session_id()
    writer = store.new_writer(session)
    writer.record_message(Message.user_text("hello"))
    writer.record_message(Message.user_text("world"), Usage(input_tokens=3, output_tokens=2))

    records = store.load(store.main_path(session))
    assert len(records) == 2
    assert records[0].parent_uuid == ""
    assert records[1].parent_uuid == records[0].uuid
    assert records[0].message.text() == "hello"
    assert records[1].usage == Usage(input_tokens=3, output_tokens=2)
    assert all(record.timestamp.endswith("Z") for record in records)


def test_subagent_records_are_written_to_separate_sidechain(tmp_path) -> None:
    store = Store(tmp_path)
    session, agent = new_session_id(), new_agent_id()
    writer = store.new_writer(session, agent)
    writer.record_message(Message.user_text("worker result"))
    records = store.load(store.agent_path(session, agent))
    assert len(records) == 1
    assert records[0].agent_id == agent
    assert records[0].is_sidechain
    assert store.load(store.main_path(session)) == []


def test_resume_writer_continues_parent_uuid_chain(tmp_path) -> None:
    store = Store(tmp_path)
    session = new_session_id()
    original = store.new_writer(session)
    original.record_message(Message.user_text("before restart"))
    prior = original.last_uuid

    resumed = store.resume_writer(session, prior)
    resumed.record_message(Message.user_text("after restart"))
    records = store.load(store.main_path(session))
    assert records[-1].parent_uuid == prior


def test_boundary_records_are_persisted_and_recoverable(tmp_path) -> None:
    store = Store(tmp_path)
    session = new_session_id()
    writer = store.new_writer(session)
    writer.record_boundary({"reason": "context_compaction", "kept": 12})
    records = store.load(store.main_path(session))
    assert records[0].type == "boundary"
    assert records[0].boundary == {"reason": "context_compaction", "kept": 12}


def test_corrupt_line_reports_line_number(tmp_path) -> None:
    path = tmp_path / "broken.jsonl"
    path.write_text('{"uuid":"ok"}\n{bad json}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="corrupt line 2"):
        Store(tmp_path).load(path)


def test_identifiers_cannot_escape_store_directory(tmp_path) -> None:
    store = Store(tmp_path)
    with pytest.raises(ValueError):
        store.main_path("../outside")
    with pytest.raises(ValueError):
        store.agent_path("session", "../../outside")


def test_concurrent_writes_preserve_every_valid_record(tmp_path) -> None:
    store = Store(tmp_path)
    session = new_session_id()
    path = store.main_path(session)
    threads = [
        threading.Thread(
            target=lambda n=n: store.append(
                path,
                *[
                    Record(
                        uuid=f"{n}-{i}", session_id=session, timestamp="now", type="boundary",
                        boundary={"worker": n, "index": i},
                    )
                    for i in range(20)
                ],
            )
        )
        for n in range(8)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 160
    assert all(isinstance(json.loads(line), dict) for line in lines)
