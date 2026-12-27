"""The deferred check after an unclean exit detaches a damaged search index and never rebuilds it."""
from __future__ import annotations

import logging
import sqlite3
from contextlib import closing

import pytest

import persistence.sqlite._holder as holder_module
from gateway.lifecycle_ledger import run_deferred_integrity_check
from persistence import StoreContention
from persistence.sqlite._holder import StoreHolder
from persistence.sqlite.admin.store import SQLiteStoreAdmin
from persistence.sqlite.conversation._store.messages import append_message
from persistence.sqlite.conversation._store.search import search_messages
from storage_errors import fts_index_in_finding
from tests.gateway.test_lifecycle_state_db_check import _DEAD_PID
from tests.persistence_sqlite.admin.test_fts_index_rebuild import _store, connect, damage_index_blob

_LOGGER = "gateway.lifecycle_ledger"

# The deferred check only scans a WAL store, and PRAGMA integrity_check reports FTS5 index damage from SQLite 3.44.
pytestmark = [pytest.mark.requires_wal,
              pytest.mark.skipif(sqlite3.sqlite_version_info < (3, 44), reason="SQLite before 3.44 skips FTS5 checks")]


@pytest.fixture(autouse=True)
def _no_other_holders(monkeypatch):
    """Nothing else holds these temporary stores; the real scan would walk this host's processes."""
    monkeypatch.setattr(holder_module, "_foreign_state_db_holders", lambda path: [])


def _index_blocks(path):
    with connect(path) as conn:
        return [conn.execute(f"SELECT id, block FROM {table}_data ORDER BY id").fetchall()
                for table in ("messages_fts", "messages_fts_trigram")]


@pytest.mark.parametrize("table", ["messages_fts", "messages_fts_trigram"])
def test_unclean_exit_does_not_rebuild_search_index(tmp_path, caplog, table):
    path = _store(tmp_path / "state.db", rows=12)
    damage_index_blob(path, table)
    damaged = _index_blocks(path)

    with closing(StoreHolder(path)) as gateway:
        assert gateway._fts_enabled is True
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            verdict = run_deferred_integrity_check({"prior_pid": _DEAD_PID}, home=tmp_path, deadline_s=60.0)
            append_message(gateway, "s1", role="user", content="note 12 about the zebra deploy")
            # The zeroed block held the first message alone, so the index would answer with the other twelve.
            assert len(search_messages(gateway, "zebra")) == 13
            # Whole words: "note 1" is one message, not also 10, 11 and 12.
            assert [r["id"] for r in search_messages(gateway, "zebra AND 1")] == [2]

    assert fts_index_in_finding(verdict) == table
    [line] = caplog.messages
    assert line.startswith(f"state.db search index {table} is damaged after an unclean gateway exit (")
    assert "It is not rebuilt while the gateway runs; search reads the messages themselves." in line
    assert _index_blocks(path) == damaged


def test_an_index_that_cannot_be_detached_is_reported(tmp_path, caplog, monkeypatch):
    damage_index_blob(_store(tmp_path / "state.db", rows=12), "messages_fts")

    def busy(self):
        raise StoreContention("database is locked")

    monkeypatch.setattr(SQLiteStoreAdmin, "detach_fts_indexes", busy)
    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        verdict = run_deferred_integrity_check({"prior_pid": _DEAD_PID}, home=tmp_path, deadline_s=60.0)

    assert fts_index_in_finding(verdict) == "messages_fts"
    [line] = [r.getMessage() for r in caplog.records if r.name == _LOGGER]
    assert "it could not be detached (database is locked), so search may miss messages" in line
