"""``integrity_findings`` lists every problem the check finds, and ``optimize_fts_storage`` rebuilds damaged search
indexes from the messages, a short transaction at a time, from the older layout (each index keeps its own copy of the
text) too. Each store is built here and damaged on purpose."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import pytest

import persistence.sqlite._holder as holder_module
import persistence.sqlite.admin._maintenance as maintenance
from persistence.sqlite._holder import StoreHolder
from persistence.sqlite._schema import _FTS_TRIGGERS
from persistence.sqlite._schema_ddl import LEGACY_FTS_SQL, LEGACY_FTS_TRIGRAM_SQL
from persistence.sqlite.admin import SQLiteStoreAdmin
from persistence.sqlite.conversation._store.messages import append_message
from persistence.sqlite.conversation._store.sessions import create_session

LEGACY_FINDING = "malformed inverted index for FTS5 table main.messages_fts_trigram"

# PRAGMA integrity_check reports FTS5 index damage from SQLite 3.44.
pytestmark = pytest.mark.skipif(sqlite3.sqlite_version_info < (3, 44), reason="SQLite before 3.44 skips FTS5 checks")


@contextmanager
def connect(path: Path):
    """A raw connection that commits on success and is always closed."""
    conn = sqlite3.connect(path)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _store(path: Path, rows: int = 30) -> Path:
    holder = StoreHolder(db_path=path)
    if not holder._trigram_available:
        holder.close()
        pytest.skip("SQLite FTS5 trigram tokenizer unavailable")
    try:
        create_session(holder, session_id="s1", source="cli")
        for i in range(rows):
            append_message(holder, "s1", role="user", content=f"note {i} about the zebra deploy")
    finally:
        holder.close()
    return path


def legacy_store(path: Path, rows: int = 30) -> Path:
    """The older layout the July stores still carry: each index keeps its own copy of the text."""
    _store(path, rows)
    with connect(path) as conn:
        conn.executescript("".join(f"DROP TRIGGER IF EXISTS {name};" for name in _FTS_TRIGGERS)
                           + "DROP TABLE messages_fts; DROP TABLE messages_fts_trigram;"
                           + "DROP VIEW IF EXISTS messages_fts_src; DROP VIEW IF EXISTS messages_fts_trigram_src;")
        conn.executescript(LEGACY_FTS_SQL + LEGACY_FTS_TRIGRAM_SQL)
        for table in ("messages_fts", "messages_fts_trigram"):
            conn.execute(f"INSERT INTO {table}(rowid, content) SELECT id, content FROM messages")
    return path


def damage_legacy_trigram(path: Path) -> None:
    """Change one message and the trigram index's own copy of it, but not the index: the copy still agrees with
    the message, and the index no longer matches either, as on the July stores."""
    with connect(path) as conn:
        conn.executescript("".join(f"DROP TRIGGER IF EXISTS {name};" for name in _FTS_TRIGGERS))
        conn.execute("UPDATE messages SET content = 'text the index never saw' WHERE id = (SELECT min(id) FROM messages)")
        conn.execute("UPDATE messages_fts_trigram_content SET c0 = 'text the index never saw' "
                     "WHERE id = (SELECT min(id) FROM messages_fts_trigram_content)")
        conn.executescript(LEGACY_FTS_SQL + LEGACY_FTS_TRIGRAM_SQL)


def damage_index_blob(path: Path, table: str = "messages_fts_trigram") -> None:
    """Zero one leaf blob of the index itself."""
    with connect(path) as conn:
        conn.execute(f"UPDATE {table}_data SET block = zeroblob(length(block)) "
                     f"WHERE id = (SELECT min(id) FROM {table}_data WHERE id > 10)")


def optimize(path: Path, **kwargs):
    return SQLiteStoreAdmin(path, read_only=False).optimize_fts_storage(vacuum=False, **kwargs)


def quick_check(path: Path) -> list[str]:
    with connect(path) as conn:
        return [row[0] for row in conn.execute("PRAGMA quick_check")]


def table_sql(path: Path, name: str) -> str:
    with connect(path) as conn:
        return conn.execute("SELECT sql FROM sqlite_master WHERE name = ?", (name,)).fetchone()[0]


@pytest.fixture(autouse=True)
def _no_other_holders(monkeypatch):
    """Nothing else holds these temporary stores; the real scan would walk this host's processes."""
    monkeypatch.setattr(holder_module, "_foreign_state_db_holders", lambda path: [])
    # A holder paces the chunks; the pauses only slow these small stores down.
    monkeypatch.setattr(maintenance._FtsStorageOptimizer, "_FTS_REBUILD_MIN_PAUSE", 0.0)
    monkeypatch.setattr(maintenance._FtsStorageOptimizer, "_FTS_REBUILD_DUTY_FACTOR", 0.0)


def hits(path: Path, word: str) -> tuple[int, int]:
    """Messages the trigram index finds for *word*, and messages that contain it."""
    with connect(path) as conn:
        return (conn.execute("SELECT count(*) FROM messages_fts_trigram WHERE messages_fts_trigram MATCH ?",
                             (word,)).fetchone()[0],
                conn.execute("SELECT count(*) FROM messages WHERE content LIKE ?", (f"%{word}%",)).fetchone()[0])


def leftovers(path: Path) -> list[str]:
    """Trash tables and backfill markers a finished rebuild must not leave behind."""
    with connect(path) as conn:
        trash = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE name LIKE 'fts_v22_trash_%'")]
        marks = [r[0] for r in conn.execute("SELECT key FROM state_meta WHERE key IN "
                                            "('fts_rebuild_high_water', 'fts_rebuild_progress')")]
    return trash + marks


def test_findings_list_every_damaged_index_and_the_check_still_answers_with_the_first(tmp_path):
    path = legacy_store(tmp_path / "state.db")
    damage_legacy_trigram(path)
    damage_index_blob(path, "messages_fts")
    admin = SQLiteStoreAdmin(path)

    findings = admin.integrity_findings()

    assert len(findings) == 2 and LEGACY_FINDING in findings
    assert admin.integrity_check() == findings[0]
    assert SQLiteStoreAdmin(tmp_path / "missing.db").integrity_findings() == ("absent",)


def test_an_older_layout_index_is_rebuilt_from_the_messages_in_the_current_layout(tmp_path):
    path = legacy_store(tmp_path / "state.db")
    damage_legacy_trigram(path)
    assert quick_check(path) == [LEGACY_FINDING]

    result = optimize(path)

    assert result["ok"] is True
    assert quick_check(path) == ["ok"]
    assert "content='messages_fts_trigram_src'" in table_sql(path, "messages_fts_trigram")
    assert hits(path, "zebra") == (29, 29)
    assert leftovers(path) == []


def test_writes_during_the_rebuild_are_indexed(tmp_path, monkeypatch):
    monkeypatch.setattr(maintenance._FtsStorageOptimizer, "_FTS_REBUILD_CHUNK_ROWS", 5)
    monkeypatch.setattr(maintenance._FtsStorageOptimizer, "_next_chunk_rows", lambda self, rows, cost, target: 5)
    path = legacy_store(tmp_path / "state.db", rows=60)
    damage_legacy_trigram(path)
    step = maintenance._FtsStorageOptimizer.fts_rebuild_step
    writes = iter([
        "INSERT INTO messages (session_id, role, content, timestamp) VALUES ('s1', 'user', 'late zebra note', 100)",
        "UPDATE messages SET content = 'quokka instead' WHERE id = (SELECT max(id) - 3 FROM messages WHERE id < 60)",
        "DELETE FROM messages WHERE id = (SELECT max(id) - 1 FROM messages WHERE id < 60)",
    ])

    def step_then_write(self, progress=None):
        more = step(self, progress)
        if (sql := next(writes, None)) is not None:
            with connect(path) as conn:  # another connection, as the dashboard would write
                conn.execute(sql)
        return more

    monkeypatch.setattr(maintenance._FtsStorageOptimizer, "fts_rebuild_step", step_then_write)

    assert optimize(path)["ok"] is True

    assert quick_check(path) == ["ok"]
    assert hits(path, "zebra") == (58, 58)
    assert hits(path, "quokka") == (1, 1)
    assert leftovers(path) == []


def test_a_rebuild_cut_off_halfway_leaves_a_usable_store_and_resumes(tmp_path, monkeypatch):
    monkeypatch.setattr(maintenance._FtsStorageOptimizer, "_FTS_REBUILD_CHUNK_ROWS", 5)
    monkeypatch.setattr(maintenance._FtsStorageOptimizer, "_next_chunk_rows", lambda self, rows, cost, target: 5)
    path = legacy_store(tmp_path / "state.db", rows=60)
    damage_legacy_trigram(path)
    step = maintenance._FtsStorageOptimizer.fts_rebuild_step
    calls = iter(range(10**6))

    def dies_after_two_chunks(self, progress=None):
        if next(calls) == 2:
            raise RuntimeError("process killed")
        return step(self, progress)

    monkeypatch.setattr(maintenance._FtsStorageOptimizer, "fts_rebuild_step", dies_after_two_chunks)
    with pytest.raises(RuntimeError):
        optimize(path)

    assert quick_check(path) == ["ok"]
    assert SQLiteStoreAdmin(path, read_only=False).fts_optimize_available() is True
    holder = StoreHolder(db_path=path)
    try:
        append_message(holder, "s1", role="user", content="written mid rebuild, zebra")
    finally:
        holder.close()

    monkeypatch.setattr(maintenance._FtsStorageOptimizer, "fts_rebuild_step", step)
    assert optimize(path)["ok"] is True

    assert quick_check(path) == ["ok"]
    assert hits(path, "zebra") == (60, 60)
    assert leftovers(path) == []
    assert SQLiteStoreAdmin(path, read_only=False).fts_optimize_available() is False


def test_a_connection_open_across_the_rebuild_searches_and_writes_after_it(tmp_path):
    path = legacy_store(tmp_path / "state.db")
    damage_legacy_trigram(path)
    other = sqlite3.connect(path, isolation_level=None)
    match = "SELECT count(*) FROM messages_fts_trigram WHERE messages_fts_trigram MATCH 'zebra'"
    try:
        assert other.execute(match).fetchone()[0] == 30  # the damaged index still has the changed row

        optimize(path)

        assert other.execute(match).fetchone()[0] == 29  # the rebuilt index agrees with the messages again
        other.execute("INSERT INTO messages (session_id, role, content, timestamp) "
                      "VALUES ('s1', 'user', 'one more zebra', 99)")
        assert other.execute(match).fetchone()[0] == 30
    finally:
        other.close()
    assert quick_check(path) == ["ok"]


def test_only_the_search_indexes_own_tables_are_moved_aside(tmp_path):
    path = legacy_store(tmp_path / "state.db")
    damage_legacy_trigram(path)
    with connect(path) as conn:
        conn.execute("CREATE TABLE messages_fts_backup (note TEXT)")
        conn.execute("INSERT INTO messages_fts_backup VALUES ('kept')")
        conn.execute("CREATE TABLE fts_v22_trash_notes (note TEXT)")
        conn.execute("INSERT INTO fts_v22_trash_notes VALUES ('kept')")

    assert optimize(path)["ok"] is True

    with connect(path) as conn:
        assert conn.execute("SELECT note FROM messages_fts_backup").fetchall() == [("kept",)]
        assert conn.execute("SELECT note FROM fts_v22_trash_notes").fetchall() == [("kept",)]
        assert not maintenance._has_fts_trash(None, conn)
    assert quick_check(path) == ["ok"]


def test_a_second_optimize_is_refused_while_one_is_running(tmp_path):
    path = legacy_store(tmp_path / "state.db", rows=1800)
    refused = []

    def during_backfill(info):
        if info["phase"] == "backfill" and info["indexed"] == 0:
            refused.append(worker.submit(optimize, path).result(timeout=10))

    with ThreadPoolExecutor(max_workers=1) as worker:
        assert optimize(path, progress_cb=during_backfill)["ok"] is True

    assert refused == [{"ok": False, "reason": "fts_rebuild_busy"}]
    assert hits(path, "zebra") == (1800, 1800)
    assert leftovers(path) == []
