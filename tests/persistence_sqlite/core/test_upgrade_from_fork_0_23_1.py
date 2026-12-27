"""A store the fork's 0.23.1 line wrote opens here: it migrates, its search index is kept as it is, and search works.

``tests/fixtures/state_db_fork_0_23_1.sql`` is that line's own schema, frozen, with ``messages.platform_delivery``,
which nothing reads any more.
"""
from __future__ import annotations

import logging
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from persistence.sqlite._holder import StoreHolder
from persistence.sqlite._schema import _FTS_TRIGGERS
from persistence.sqlite._schema_ddl import SCHEMA_VERSION
from persistence.sqlite.admin import SQLiteStoreAdmin
from persistence.sqlite.conversation._store.messages import append_message
from persistence.sqlite.conversation._store.search import search_messages

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "state_db_fork_0_23_1.sql"


@pytest.fixture
def path(tmp_path):
    path = tmp_path / "state.db"
    with closing(sqlite3.connect(path)) as conn:
        try:
            conn.executescript(FIXTURE.read_text(encoding="utf-8"))
        except sqlite3.OperationalError as exc:
            pytest.skip(f"SQLite without FTS5 or its trigram tokenizer: {exc}")
        conn.executemany("INSERT INTO sessions (id, source, started_at) VALUES (?, ?, ?)",
                         [("chat", "telegram", 1000.0), ("nightly", "cron", 1001.0)])
        conn.executemany(
            "INSERT INTO messages (session_id, role, content, tool_name, timestamp, platform_delivery) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [("chat", "user", "plan the garden irrigation", None, 1002.0, None),
             ("chat", "assistant", "the irrigation plan has three valves", None, 1003.0, '{"state": "sent"}'),
             ("chat", "tool", "valve inventory", "read_file", 1004.0, None),
             ("chat", "user", "灌溉计划已完成", None, 1005.0, None),
             ("nightly", "assistant", "irrigation report", None, 1006.0, None)])
        conn.commit()
    return path


def _query(path, sql):
    with closing(sqlite3.connect(path)) as conn:
        return conn.execute(sql).fetchall()


def _index_blocks(path):
    return [_query(path, f"SELECT id, block FROM {table}_data ORDER BY id")
            for table in ("messages_fts", "messages_fts_trigram")]


def test_the_store_migrates_without_a_rebuild_and_search_finds_its_rows(path, caplog):
    rows = _query(path, "SELECT id, session_id, role, content, platform_delivery FROM messages ORDER BY id")
    blocks = _index_blocks(path)
    assert _query(path, "SELECT version FROM schema_version") == [(33,)]

    with caplog.at_level(logging.WARNING), closing(StoreHolder(path)) as holder:
        assert (holder._fts_enabled, holder._trigram_available, holder._fts_stale) == (True, True, False)
        assert _index_blocks(path) == blocks
        assert [r["id"] for r in search_messages(holder, "valves")] == [2]
        assert [r["id"] for r in search_messages(holder, "灌溉计划")] == [4]
        new_id = append_message(holder, "chat", "user", "order one more valve seal")
        assert [r["id"] for r in search_messages(holder, "seal")] == [new_id]

    assert not [m for m in caplog.messages if "index" in m]
    assert _query(path, "SELECT version FROM schema_version") == [(SCHEMA_VERSION,)]
    assert _query(path, "SELECT id, session_id, role, content, platform_delivery FROM messages "
                        "WHERE id <= 5 ORDER BY id") == rows
    installed = {name for (name,) in _query(path, "SELECT name FROM sqlite_master WHERE type = 'trigger'")}
    assert set(_FTS_TRIGGERS) <= installed
    assert SQLiteStoreAdmin(path).integrity_check() == "ok"
    assert SQLiteStoreAdmin(path, read_only=False).fts_optimize_available() is False
