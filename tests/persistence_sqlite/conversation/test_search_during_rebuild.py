"""Search must page over the whole transcript, even with only part of the index rebuilt."""

import sqlite3
from contextlib import closing

import pytest

from persistence import SessionId
from persistence.conversation.search import SearchSort
from persistence.conversation.sessions import NewSession
from persistence.sqlite import _holder
from persistence.sqlite.admin import SQLiteStoreAdmin
from persistence.sqlite.admin._maintenance import _FtsStorageOptimizer
from persistence.sqlite.conversation._store.search import fts_rebuild_status
from tests.persistence_sqlite.conftest import store_for


def test_ordered_search_pages_during_index_rebuild(backend, scope_a, monkeypatch):
    monkeypatch.setattr(_holder, "_foreign_state_db_holders", lambda path: [])
    monkeypatch.setattr(_FtsStorageOptimizer, "_FTS_REBUILD_CHUNK_ROWS", 500)
    monkeypatch.setattr(_FtsStorageOptimizer, "_FTS_REBUILD_MIN_PAUSE", 0.0)
    monkeypatch.setattr(_FtsStorageOptimizer, "_FTS_REBUILD_DUTY_FACTOR", 0.0)
    store = backend.open(scope_a)
    store.sessions.create(NewSession(SessionId("s1"), "cli"))
    if not store.holder()._trigram_available:
        pytest.skip("SQLite trigram tokenizer unavailable")
    path = store_for(scope_a)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.executemany(
            "INSERT INTO messages (session_id, role, content, timestamp) VALUES ('s1', ?, ?, ?)",
            [("user" if i % 2 else "assistant", f"zebra crossing {i}", i) for i in range(1, 601)],
        )

    def page(sort, offset, query="zebra", **filters):
        hits = store.search.search_messages(query, sort=sort, limit=2, offset=offset, fields=["id"], **filters)
        return [hit.message_id for hit in hits]

    def check_pages():
        assert page(SearchSort.NEWEST, 0) == [600, 599]
        assert page(SearchSort.NEWEST, 2) == [598, 597]
        assert page(SearchSort.OLDEST, 0) == [1, 2]
        assert page(SearchSort.OLDEST, 2) == [3, 4]
        assert page(SearchSort.NEWEST, 2, '"zebra crossing" NOT 599', role_filter=["user"]) == [593, 591]

    check_pages()
    # What an optimize-storage run that was stopped leaves: empty indexes, then partly filled ones.
    optimizer = _FtsStorageOptimizer(store.holder())
    optimizer._demote_legacy_fts_to_trash()
    check_pages()
    assert optimizer.fts_rebuild_step() is True
    assert fts_rebuild_status(store.holder())["indexed"] == 500
    check_pages()
    assert SQLiteStoreAdmin(path, read_only=False).optimize_fts_storage(vacuum=False)["ok"]
    check_pages()
