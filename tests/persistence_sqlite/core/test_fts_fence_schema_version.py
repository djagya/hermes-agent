"""A store whose trigram index needs a rebuild opens and works, and its version does not claim the rebuild.

Upstream rebuilds the trigram index at version 30. An open store is never rebuilt here, so ``schema_version``
stays below 30 while everything else of the newer schema is applied.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing

import persistence.sqlite._schema as schema
from persistence.sqlite._holder import StoreHolder
from persistence.sqlite._schema_ddl import SCHEMA_VERSION
from persistence.sqlite.conversation._store.sessions import create_session, update_session_cwd


def _older_store(path) -> None:
    """A version 25 store without the ``git_metadata_generation`` column."""
    StoreHolder(path).close()
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("ALTER TABLE sessions DROP COLUMN git_metadata_generation")
        conn.execute("UPDATE schema_version SET version = 25")


def _version(path) -> int:
    with closing(sqlite3.connect(path)) as conn:
        return conn.execute("SELECT version FROM schema_version").fetchone()[0]


def test_a_missing_column_is_added_while_the_version_holds(tmp_path):
    path = tmp_path / "state.db"
    _older_store(path)

    reopened = StoreHolder(path)
    try:
        with closing(sqlite3.connect(path)) as conn:
            assert "git_metadata_generation" in {row[1] for row in conn.execute("PRAGMA table_info('sessions')")}
        assert 25 <= _version(path) < 30
        create_session(reopened, "session", "desktop", cwd="/repo")
        assert update_session_cwd(reopened, "session", "/repo") == 1
    finally:
        reopened.close()


def test_the_version_advances_once_the_trigram_index_needs_no_rebuild(tmp_path, monkeypatch):
    path = tmp_path / "state.db"
    _older_store(path)
    monkeypatch.setattr(schema, "_migrate_trigram_cron_exclusion", lambda *args: True)

    StoreHolder(path).close()

    assert _version(path) == SCHEMA_VERSION
