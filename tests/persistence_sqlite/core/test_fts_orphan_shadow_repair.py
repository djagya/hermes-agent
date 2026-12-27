"""#103840: a ``sqlite3 .recover`` restore re-emits FTS5 shadow tables as ordinary tables
but cannot re-emit the ``CREATE VIRTUAL TABLE`` row. The next StoreHolder open then failed
in ``_ensure_fts_schema`` with "fts5: error creating shadow table messages_fts_data: table
already exists". Only families whose vtable row is absent may lose their shadows; a healthy family's
must survive untouched. The open store searches the messages until ``optimize-storage`` rebuilds the index.
"""

import sqlite3

from persistence.sqlite._holder import StoreHolder
from persistence.sqlite.admin.store import SQLiteStoreAdmin
from persistence.sqlite.conversation._store.messages import append_message
from persistence.sqlite.conversation._store.search import search_messages
from persistence.sqlite.conversation._store.sessions import create_session


def _orphan_family(db_path, family: str) -> None:
    """Emulate the ``.recover`` residue for one family: vtable row gone, shadows kept."""
    raw = sqlite3.connect(db_path)
    raw.isolation_level = None
    raw.execute("PRAGMA writable_schema=ON")
    raw.execute(
        "DELETE FROM sqlite_master WHERE name = ? AND sql LIKE 'CREATE VIRTUAL TABLE%'", (family,),
    )
    version = raw.execute("PRAGMA schema_version").fetchone()[0]
    raw.execute(f"PRAGMA schema_version={version + 1}")
    raw.execute("PRAGMA writable_schema=OFF")
    raw.close()


def _fts_tables(db_path, prefix: str) -> list:
    raw = sqlite3.connect(db_path)
    try:
        return raw.execute(
            "SELECT rowid, name FROM sqlite_master WHERE type = 'table' AND name LIKE ? ESCAPE '\\' ORDER BY rowid",
            (prefix.replace("_", "\\_") + "%",),
        ).fetchall()
    finally:
        raw.close()


def test_orphaned_base_family_is_detached_and_healthy_trigram_untouched(tmp_path):
    db_path = tmp_path / "state.db"
    db = StoreHolder(db_path=db_path)
    create_session(db, "s1", source="cli", model="m")
    for i in range(3):
        append_message(db, "s1", "user", f"recovered orphan {i}")
    db.close()

    _orphan_family(db_path, "messages_fts")
    trigram_before = _fts_tables(db_path, "messages_fts_trigram")
    assert trigram_before, "fixture needs a live trigram family"
    raw = sqlite3.connect(db_path)
    orphan_shadows = raw.execute(
        "SELECT count(*) FROM sqlite_master WHERE name IN ('messages_fts_data', 'messages_fts_config')"
    ).fetchone()[0]
    raw.close()
    assert orphan_shadows == 2, "fixture must leave the base shadows behind"

    reopened = StoreHolder(db_path=db_path)
    try:
        assert (reopened._fts_enabled, reopened._fts_stale) == (False, True)
        assert len(search_messages(reopened, "orphan")) == 3
    finally:
        reopened.close()
    # Same rowids: the healthy family was neither dropped nor recreated.
    assert _fts_tables(db_path, "messages_fts_trigram") == trigram_before

    assert SQLiteStoreAdmin(db_path, read_only=False).optimize_fts_storage(vacuum=False)["ok"] is True
    raw = sqlite3.connect(db_path)
    hits = raw.execute("SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'orphan'").fetchone()[0]
    raw.close()
    assert hits == 3, "the index must be rebuilt from the canonical messages table"
