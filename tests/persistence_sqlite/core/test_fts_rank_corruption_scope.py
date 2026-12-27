"""FTS index damage must stay index-scoped on the ranked search path.

A ``messages_fts`` posting whose ``_docsize`` row is gone (left behind by an
external-content 'delete' that was handed different text than was indexed) makes
bm25 raise ``SQLITE_CORRUPT_VTAB``. ``ORDER BY rank`` runs bm25 inside FTS5's
nested sorter statement, and SQLite masks that statement's error to the primary
code, so the search read surfaced bare ``SQLITE_CORRUPT``: the store latched as
structurally corrupt and every session create/resume answered
``storage_unavailable`` until restart, although the canonical tables were intact.
"""

import sqlite3

import pytest

from persistence.sqlite._holder import StoreHolder
from persistence.sqlite._state.health import STORAGE_CORRUPT, STORAGE_OK, reset_storage_state, storage_state
from persistence.sqlite.conversation._store.messages import append_message
from persistence.sqlite.conversation._store.search import search_messages
from persistence.sqlite.conversation._store.sessions import create_session


def _open(path):
    holder = StoreHolder(db_path=path)
    if not holder._fts_enabled:
        holder.close()
        pytest.skip("SQLite FTS5 unavailable")
    return holder


@pytest.fixture(autouse=True)
def _clean_latch():
    reset_storage_state()
    yield
    reset_storage_state()


def _orphan_posting(holder, session_id: str) -> None:
    """Index 'orphanword keepword', then 'delete' it with only 'keepword': FTS5 drops the
    row's _docsize entry and the 'orphanword' posting stays behind."""
    row_id = append_message(holder, session_id, role="user", content="orphanword keepword")
    holder._execute_write(lambda conn: conn.execute(
        "INSERT INTO messages_fts(messages_fts, rowid, content, tool_name, tool_calls) "
        "VALUES('delete', ?, 'keepword', NULL, NULL)", (row_id,)))


def test_ranked_search_over_orphaned_posting_stays_index_scoped(tmp_path):
    path = tmp_path / "state.db"
    holder = _open(path)
    try:
        create_session(holder, "s", source="cli")
        append_message(holder, "s", role="user", content="orphanword survives in this row")
        _orphan_posting(holder, "s")

        rows = search_messages(holder, "orphanword")

        assert any("survives" in (row.get("snippet") or "") for row in rows)
        assert holder._fts_stale
        assert storage_state(path) == STORAGE_OK
        create_session(holder, "after", source="cli")
    finally:
        holder.close()


def test_ranked_search_on_a_read_only_handle_answers_from_canonical_rows(tmp_path):
    """A read-only handle cannot persist the detach; it still answers this and later searches by LIKE."""
    path = tmp_path / "state.db"
    holder = _open(path)
    try:
        create_session(holder, "s", source="cli")
        append_message(holder, "s", role="user", content="orphanword survives in this row")
        _orphan_posting(holder, "s")
    finally:
        holder.close()

    reader = StoreHolder(db_path=path, read_only=True)
    try:
        assert reader._fts_enabled
        for _ in range(2):
            rows = search_messages(reader, "orphanword")
            assert any("survives" in (row.get("snippet") or "") for row in rows)
        assert storage_state(path) == STORAGE_OK
    finally:
        reader.close()
    raw = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        assert raw.execute("SELECT 1 FROM state_meta WHERE key = 'fts_stale'").fetchone() is None
    finally:
        raw.close()


def test_trigram_fallback_over_orphaned_posting_fails_open(tmp_path):
    """The zero-hit trigram retry is a ranked MATCH too: its damage must detach, not raise,
    and the triggering request still answers from canonical rows."""
    path = tmp_path / "state.db"
    holder = _open(path)
    try:
        if not holder._trigram_available:
            pytest.skip("trigram tokenizer unavailable")
        create_session(holder, "s", source="cli")
        row_id = append_message(holder, "s", role="user", content="xyzorphan qqkeep")
        holder._execute_write(lambda conn: conn.execute(
            "INSERT INTO messages_fts_trigram(messages_fts_trigram, rowid, content, tool_name) "
            "VALUES('delete', ?, 'qqkeep', NULL)", (row_id,)))
        holder._execute_write(lambda conn: conn.execute(
            "INSERT INTO messages_fts(messages_fts, rowid, content, tool_name, tool_calls) "
            "VALUES('delete', ?, 'xyzorphan qqkeep', NULL, NULL)", (row_id,)))  # unicode61 misses -> trigram retry

        rows = search_messages(holder, "yzorph")

        assert any("xyzorphan" in (row.get("snippet") or "") for row in rows)
        assert storage_state(path) == STORAGE_OK
    finally:
        holder.close()


def test_or_relaxed_retry_over_orphaned_posting_answers_from_canonical_rows(tmp_path):
    path = tmp_path / "state.db"
    holder = _open(path)
    try:
        create_session(holder, "s", source="cli")
        append_message(holder, "s", role="user", content="orphanword survives in this row")
        _orphan_posting(holder, "s")

        for _ in range(2):  # the triggering request and the next, already-detached one agree
            rows = search_messages(holder, "missingterm orphanword")
            assert any("survives" in (row.get("snippet") or "") for row in rows)
        assert storage_state(path) == STORAGE_OK
    finally:
        holder.close()


def test_a_transient_ioerr_in_the_rank_probe_replays_the_read(tmp_path, monkeypatch):
    """A probe that hits a disk I/O error proves nothing: the read is retried, not latched."""
    path = tmp_path / "state.db"
    holder = _open(path)
    try:
        create_session(holder, "s", source="cli")
        append_message(holder, "s", role="user", content="orphanword survives in this row")
        _orphan_posting(holder, "s")
        original = holder._read_retrying_ioerr
        probe_failures = []

        class FlakyProbe:
            def __init__(self, conn):
                self._conn = conn

            @property
            def in_transaction(self):
                return self._conn.in_transaction

            def create_function(self, *args, **kwargs):  # the LIKE fallback's word-boundary check
                self._conn.create_function(*args, **kwargs)

            def execute(self, sql, *args):
                if sql.startswith("SELECT bm25(") and not probe_failures:
                    probe_failures.append(sql)
                    raise sqlite3.OperationalError("disk I/O error")
                return self._conn.execute(sql, *args)

        monkeypatch.setattr(holder, "_read_retrying_ioerr", lambda fn: original(lambda conn: fn(FlakyProbe(conn))))
        rows = search_messages(holder, "orphanword")

        assert len(probe_failures) == 1
        assert any("survives" in (row.get("snippet") or "") for row in rows)
        assert storage_state(path) == STORAGE_OK
    finally:
        holder.close()


def test_a_plain_ioerr_inside_a_caller_handling_corruption_stays_an_ioerr(tmp_path, monkeypatch):
    """Only the probe's own IOERR carries a corruption to restore; an unrelated exception the caller is
    handling never becomes the search's error."""
    path = tmp_path / "state.db"
    holder = _open(path)
    try:
        create_session(holder, "s", source="cli")
        append_message(holder, "s", role="user", content="healthyword")
        original = holder._read_retrying_ioerr

        class IoerrRankedRead:
            def __init__(self, conn):
                self._conn = conn

            @property
            def in_transaction(self):
                return self._conn.in_transaction

            def execute(self, sql, *args):
                if "ORDER BY rank" in sql:
                    raise sqlite3.OperationalError("disk I/O error")
                return self._conn.execute(sql, *args)

        monkeypatch.setattr(holder, "_read_retrying_ioerr", lambda fn: original(lambda conn: fn(IoerrRankedRead(conn))))
        try:
            raise sqlite3.DatabaseError("database disk image is malformed")
        except sqlite3.DatabaseError:
            assert search_messages(holder, "healthyword") == []
        assert storage_state(path) == STORAGE_OK
    finally:
        holder.close()


def test_structural_error_the_index_does_not_reproduce_still_latches(tmp_path, monkeypatch):
    """A bare SQLITE_CORRUPT the index alone does not reproduce stays structural and latches."""
    path = tmp_path / "state.db"
    holder = _open(path)
    try:
        create_session(holder, "s", source="cli")
        append_message(holder, "s", role="user", content="healthyword")
        original = holder._read_retrying_ioerr

        class CorruptRankedRead:
            def __init__(self, conn):
                self._conn = conn

            @property
            def in_transaction(self):
                return self._conn.in_transaction

            def execute(self, sql, *args):
                if "ORDER BY rank" in sql:
                    exc = sqlite3.DatabaseError("database disk image is malformed")
                    exc.sqlite_errorcode = sqlite3.SQLITE_CORRUPT
                    raise exc
                return self._conn.execute(sql, *args)

        monkeypatch.setattr(holder, "_read_retrying_ioerr", lambda fn: original(lambda conn: fn(CorruptRankedRead(conn))))
        with pytest.raises(sqlite3.DatabaseError) as raised:
            search_messages(holder, "healthyword")
        assert raised.value.sqlite_errorcode == sqlite3.SQLITE_CORRUPT
        assert storage_state(path) == STORAGE_CORRUPT
    finally:
        holder.close()


@pytest.mark.parametrize("probe_error, retries", [("database is locked", False), ("disk I/O error", True)])
def test_an_inconclusive_rank_probe_keeps_the_corruption_closed(tmp_path, monkeypatch, probe_error, retries):
    """A probe that never answers (a non-IOERR failure, or an IOERR outlasting the retry budget)
    leaves the bare SQLITE_CORRUPT as the read reported it: raised and latched, never an empty answer."""
    path = tmp_path / "state.db"
    holder = _open(path)
    try:
        create_session(holder, "s", source="cli")
        append_message(holder, "s", role="user", content="healthyword")
        original = holder._read_retrying_ioerr
        ranked_reads = []

        class CorruptReadFailingProbe:
            def __init__(self, conn):
                self._conn = conn

            @property
            def in_transaction(self):
                return self._conn.in_transaction

            def execute(self, sql, *args):
                if "ORDER BY rank" in sql:
                    ranked_reads.append(sql)
                    exc = sqlite3.DatabaseError("database disk image is malformed")
                    exc.sqlite_errorcode = sqlite3.SQLITE_CORRUPT
                    raise exc
                if sql.startswith("SELECT bm25("):
                    raise sqlite3.OperationalError(probe_error)
                return self._conn.execute(sql, *args)

        monkeypatch.setattr(holder, "_read_retrying_ioerr",
                            lambda fn: original(lambda conn: fn(CorruptReadFailingProbe(conn))))
        with pytest.raises(sqlite3.DatabaseError) as raised:
            search_messages(holder, "healthyword")
        assert raised.value.sqlite_errorcode == sqlite3.SQLITE_CORRUPT
        assert storage_state(path) == STORAGE_CORRUPT
        assert (len(ranked_reads) > 1) is retries
    finally:
        holder.close()
