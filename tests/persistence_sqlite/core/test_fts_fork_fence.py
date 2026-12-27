"""An open store never rebuilds its search index: a damaged or incomplete index is detached and search reads the
messages, until ``optimize-storage`` rebuilds it with every other process stopped."""
from __future__ import annotations

import logging
import sqlite3
from contextlib import closing

import pytest

from persistence.sqlite._holder import StoreHolder
from persistence.sqlite._schema import _FTS_TRIGGERS, retry_deferred_fts_recovery
from persistence.sqlite._schema_ddl import FTS_STALE_KEY
from persistence.sqlite._state import holders
from persistence.sqlite._state.repair import repair_state_db_schema
from persistence.sqlite.admin import SQLiteStoreAdmin
from persistence.sqlite.admin import _maintenance
from persistence.sqlite.admin._maintenance import _FtsStorageOptimizer
from persistence.sqlite.conversation._store import search
from persistence.sqlite.conversation._store.messages import append_message
from persistence.sqlite.conversation._store.search import rebuild_fts, search_messages
from persistence.sqlite.conversation._store.sessions import create_session

DETACHED = "state.db search index is detached and is not rebuilt while the store is open"


@pytest.fixture(autouse=True)
def _no_other_holders(monkeypatch):
    """Nothing else holds these temporary stores; the real scan would walk this host's processes."""
    monkeypatch.setattr(holders, "foreign_state_db_holders", lambda path: [])


@pytest.fixture
def path(tmp_path):
    """A store with three indexed messages."""
    path = tmp_path / "state.db"
    with closing(StoreHolder(path)) as holder:
        if not holder._trigram_available:
            pytest.skip("SQLite FTS5 trigram tokenizer unavailable")
        create_session(holder, "s1", source="cli")
        for text in ("TKtx12 turn", "TKtx128 turn", "TKtx129 turn"):
            append_message(holder, "s1", "user", text)
    return path


def _query(path, sql, *params):
    with closing(sqlite3.connect(path)) as conn, conn:
        return conn.execute(sql, params).fetchall()


def _index_blocks(path):
    """The stored index itself; a rebuild writes it anew."""
    return [_query(path, f"SELECT id, block FROM {table}_data ORDER BY id")
            for table in ("messages_fts", "messages_fts_trigram")]


def _triggers(path):
    return {name for (name,) in _query(path, "SELECT name FROM sqlite_master WHERE type = 'trigger'")} & set(_FTS_TRIGGERS)


def _damage(path):
    """Zero one leaf block of the word index."""
    _query(path, "UPDATE messages_fts_data SET block = zeroblob(length(block)) "
                 "WHERE id = (SELECT min(id) FROM messages_fts_data WHERE id > 10)")


def _detach(path):
    """What a write that hits a damaged index leaves behind."""
    _query(path, "INSERT INTO state_meta (key, value) VALUES (?, '1')", FTS_STALE_KEY)
    for name in _FTS_TRIGGERS:
        _query(path, f"DROP TRIGGER IF EXISTS {name}")


def _found(holder, query, **kwargs):
    return [row["snippet"] for row in search_messages(holder, query, **kwargs)]


def test_rebuild_fts_only_logs(path, caplog):
    _damage(path)
    before = _index_blocks(path)
    with closing(StoreHolder(path)) as holder, caplog.at_level(logging.WARNING):
        caplog.clear()
        assert rebuild_fts(holder) == 0
        assert [m for m in caplog.messages if "search index is not rebuilt while the store is open" in m] == caplog.messages
        assert len(caplog.messages) == 1
    assert _index_blocks(path) == before


def test_a_detached_index_stays_detached_and_is_reported_at_open(path, caplog):
    _detach(path)
    before = _index_blocks(path)
    with caplog.at_level(logging.WARNING), closing(StoreHolder(path)) as holder:
        assert holder._fts_stale is True
        assert [retry_deferred_fts_recovery(holder) for _ in range(3)] == [False] * 3
        append_message(holder, "s1", "user", "written while detached")
        assert _found(holder, "detached") == ["written while detached"]
    assert len([m for m in caplog.messages if m.startswith(DETACHED)]) == 1
    assert _index_blocks(path) == before
    assert _triggers(path) == set()


def test_a_healthy_index_is_not_reported(path, caplog):
    with caplog.at_level(logging.WARNING), closing(StoreHolder(path)) as holder:
        assert retry_deferred_fts_recovery(holder) is False
        assert holder._fts_enabled and holder._trigram_available
    assert caplog.messages == []


def test_messages_stored_without_the_index_detach_it(path, caplog):
    """A trigger is gone and nothing says why: reinstalling it would publish an index with a hole."""
    _query(path, "DROP TRIGGER messages_fts_insert")
    _query(path, "INSERT INTO messages (session_id, role, content, timestamp) VALUES ('s1', 'user', 'unindexed note', 9)")
    before = _index_blocks(path)
    with caplog.at_level(logging.WARNING), closing(StoreHolder(path)) as holder:
        assert _found(holder, "unindexed") == ["unindexed note"]
    assert len([m for m in caplog.messages if m.startswith(DETACHED)]) == 1
    assert _query(path, "SELECT value FROM state_meta WHERE key = ?", FTS_STALE_KEY) == [("1",)]
    assert _index_blocks(path) == before
    assert _triggers(path) == set()


def test_a_missing_trigram_index_on_a_used_store_detaches_both(path):
    """One rule for both indexes: reinstalling one that missed messages would publish a hole."""
    for name in _FTS_TRIGGERS:
        if "trigram" in name:
            _query(path, f"DROP TRIGGER {name}")
    _query(path, "DROP TABLE messages_fts_trigram")
    with closing(StoreHolder(path)) as holder:
        append_message(holder, "s1", "user", "部署计划已完成")
        assert holder._fts_stale is True
        assert _found(holder, "TKtx12") == ["TKtx12 turn"]
        assert len(search_messages(holder, "部署计划")) == 1
    assert _query(path, "SELECT 1 FROM sqlite_master WHERE name = 'messages_fts_trigram'") == []
    assert _triggers(path) == set()


def test_a_missing_trigram_trigger_detaches_for_every_handle(path):
    _query(path, "DROP TRIGGER messages_fts_trigram_insert")
    _query(path, "INSERT INTO messages (session_id, role, content, timestamp) VALUES ('s1', 'user', '部署计划已完成', 9)")
    before = _index_blocks(path)
    with closing(StoreHolder(path)) as writer, closing(StoreHolder(path, read_only=True)) as reader:
        assert writer._fts_stale is True
        assert len(search_messages(writer, "部署计划")) == len(search_messages(reader, "部署计划")) == 1
    assert _index_blocks(path) == before
    assert _triggers(path) == set()


def test_optimize_killed_between_the_two_indexes_leaves_no_hole(path, monkeypatch):
    """The word index and the trigram index are created by separate commits."""
    _detach(path)
    ensure = _maintenance._ensure_fts_schema

    def killed_before_the_trigram_index(holder, cursor, table_name, ddl):
        if table_name == "messages_fts_trigram":
            raise RuntimeError("process killed")
        return ensure(holder, cursor, table_name, ddl)

    monkeypatch.setattr(_maintenance, "_ensure_fts_schema", killed_before_the_trigram_index)
    with pytest.raises(RuntimeError):
        SQLiteStoreAdmin(path, read_only=False).optimize_fts_storage()
    monkeypatch.setattr(_maintenance, "_ensure_fts_schema", ensure)
    assert _query(path, "SELECT 1 FROM sqlite_master WHERE name = 'messages_fts_trigram'") == []

    # More than the 1,000 ids the final boundary sweep re-reads above the old high-water mark.
    with closing(StoreHolder(path)) as holder:
        for i in range(1200):
            append_message(holder, "s1", "user", f"部署计划 {i:04d}")

    assert SQLiteStoreAdmin(path, read_only=False).optimize_fts_storage()["ok"] is True

    assert SQLiteStoreAdmin(path).integrity_check() == "ok"
    for table, match, expected in (("messages_fts_trigram", "部署计划", 1200), ("messages_fts_trigram", "turn", 3),
                                   ("messages_fts", "turn", 3)):
        assert _query(path, f"SELECT count(*) FROM {table} WHERE {table} MATCH ?", match) == [(expected,)]
    with closing(StoreHolder(path)) as holder:
        assert len(search_messages(holder, "部署计划", limit=2000)) == 1200


def test_display_indexes_exist(path):
    names = {name for (name,) in _query(path, "SELECT name FROM sqlite_master WHERE name LIKE 'idx_messages_display%'")}
    assert {"idx_messages_display_page", "idx_messages_display_backfill", "idx_messages_display_identity"} <= names


def test_detached_search_matches_whole_words_before_it_pages(path, monkeypatch):
    _detach(path)
    with closing(StoreHolder(path)) as holder:
        assert _found(holder, "TKtx12", limit=1) == ["TKtx12 turn"]
        assert _found(holder, "TKtx12", limit=1, offset=1) == []
        assert len(_found(holder, "TKtx12*")) == 3
        assert _found(holder, "turn NOT TKtx12", sort="oldest") == ["TKtx128 turn", "TKtx129 turn"]
        assert _found(holder, '"TKtx128 turn"') == ["TKtx128 turn"]
        # Many near misses, newer than the only real match: one scan of the table finds it.
        for i in range(300):
            append_message(holder, "s1", "user", f"TKtx12{i:04d} later")
        scans, scan = [], search._like_rows
        monkeypatch.setattr(search, "_like_rows", lambda *args, **kwargs: scans.append(1) or scan(*args, **kwargs))
        assert _found(holder, "TKtx12", limit=1, sort="newest") == ["TKtx12 turn"]
        assert len(scans) == 1


def test_optimize_storage_rebuilds_a_detached_index(path):
    _damage(path)
    _detach(path)
    with closing(StoreHolder(path)) as holder:
        append_message(holder, "s1", "user", "written while detached")
    admin = SQLiteStoreAdmin(path, read_only=False)
    assert admin.fts_optimize_available() is True

    assert admin.optimize_fts_storage()["ok"] is True

    assert SQLiteStoreAdmin(path).integrity_check() == "ok"
    assert _query(path, "SELECT key FROM state_meta WHERE key = ? OR key LIKE 'fts_rebuild%'", FTS_STALE_KEY) == []
    assert _query(path, "SELECT name FROM sqlite_master WHERE name LIKE 'fts_v22_trash_%'") == []
    assert _triggers(path) == set(_FTS_TRIGGERS)
    assert _query(path, "SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'detached'") == [(1,)]
    with closing(StoreHolder(path)) as holder:
        assert (holder._fts_enabled, holder._fts_stale) == (True, False)
        assert _found(holder, "TKtx12") == [">>>TKtx12<<< turn"]


@pytest.mark.parametrize("detached_again", [False, True])
def test_optimize_storage_resumes_a_detached_index_it_did_not_finish(path, monkeypatch, detached_again):
    _detach(path)
    step = _FtsStorageOptimizer.fts_rebuild_step

    def killed(self, progress=None):
        raise RuntimeError("process killed")

    monkeypatch.setattr(_FtsStorageOptimizer, "fts_rebuild_step", killed)
    with pytest.raises(RuntimeError):
        SQLiteStoreAdmin(path, read_only=False).optimize_fts_storage()
    with closing(StoreHolder(path)) as holder:
        assert _found(holder, "TKtx12") == ["TKtx12 turn"]
    monkeypatch.setattr(_FtsStorageOptimizer, "fts_rebuild_step", step)
    if detached_again:  # beside the tables the killed run had not deleted yet
        _detach(path)

    assert SQLiteStoreAdmin(path, read_only=False).optimize_fts_storage()["ok"] is True

    assert SQLiteStoreAdmin(path).integrity_check() == "ok"
    assert _query(path, "SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'turn'") == [(3,)]
    assert _query(path, "SELECT name FROM sqlite_master WHERE name LIKE 'fts_v22_trash_%'") == []


def test_optimize_storage_does_not_settle_a_detached_index(path, monkeypatch):
    """Another process opens the store between the demote commit and the new tables, and detaches."""
    _detach(path)
    ensure = _FtsStorageOptimizer._ensure_v23_fts_tables

    def peer_opens_first(self, failure_message):
        StoreHolder(path).close()
        ensure(self, failure_message)

    monkeypatch.setattr(_FtsStorageOptimizer, "_ensure_v23_fts_tables", peer_opens_first)
    result = SQLiteStoreAdmin(path, read_only=False).optimize_fts_storage()
    assert (result["ok"], result["reason"]) == (False, "index_detached")
    monkeypatch.setattr(_FtsStorageOptimizer, "_ensure_v23_fts_tables", ensure)
    assert SQLiteStoreAdmin(path, read_only=False).optimize_fts_storage()["ok"] is True
    assert _query(path, "SELECT key FROM state_meta WHERE key = ?", FTS_STALE_KEY) == []


@pytest.mark.skipif(sqlite3.sqlite_version_info < (3, 44), reason="SQLite before 3.44 skips FTS5 checks")
def test_repair_drops_a_damaged_index_and_optimize_storage_rebuilds_it(path):
    """The two commands the gateway's damage report names, in that order."""
    _damage(path)
    assert SQLiteStoreAdmin(path).integrity_check() != "ok"

    report = repair_state_db_schema(path)

    assert (report["repaired"], report["strategy"]) == (True, "drop_fts_rebuild")
    assert _query(path, "SELECT count(*) FROM messages") == [(3,)]
    with closing(StoreHolder(path)) as holder:
        assert holder._fts_stale is True
        assert _found(holder, "TKtx12") == ["TKtx12 turn"]
    with closing(StoreHolder(path, read_only=True)) as reader:  # the dashboard's handle
        assert _found(reader, "TKtx12") == ["TKtx12 turn"]
    assert SQLiteStoreAdmin(path, read_only=False).optimize_fts_storage()["ok"] is True
    assert SQLiteStoreAdmin(path).integrity_check() == "ok"
    assert _query(path, "SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'turn'") == [(3,)]


def test_a_store_recovered_from_a_detached_one_opens_with_its_index(path, tmp_path):
    _damage(path)
    repair_state_db_schema(path)
    StoreHolder(path).close()
    assert _query(path, "SELECT count(*) FROM state_meta WHERE key = 'fts_stale'") == [(1,)]

    output = tmp_path / "recovered.db"
    assert SQLiteStoreAdmin.recover_transcripts(path, output)["complete"] is True

    with closing(StoreHolder(output)) as holder:
        assert (holder._fts_enabled, holder._fts_stale) == (True, False)
        assert _found(holder, "TKtx12") == [">>>TKtx12<<< turn"]  # marked by the index
