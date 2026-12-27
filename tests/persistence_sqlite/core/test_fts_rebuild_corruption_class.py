"""The per-index FTS merge must catch the corruption class (#133375).

SQLITE_CORRUPT — ``sqlite3.DatabaseError("database disk image is malformed")`` — is not an
``OperationalError`` (its subclass); it is a sibling. Catching only ``OperationalError`` let the
error of one damaged index escape the loop over all of them.
"""

import sqlite3

import pytest

from persistence.sqlite._holder import StoreHolder
from persistence.sqlite._schema import _present_fts_tables
from persistence.sqlite.admin._maintenance import _optimize_fts
from persistence.sqlite.conversation._store.messages import append_message
from persistence.sqlite.conversation._store.sessions import create_session


@pytest.fixture
def db(tmp_path):
    d = StoreHolder(db_path=tmp_path / "state.db")
    if not d._fts_enabled:
        d.close()
        pytest.skip("FTS5 unavailable in this build")
    create_session(d, "s1", source="test")
    append_message(d, "s1", "user", "hello world")
    yield d
    d.close()


_MALFORMED = sqlite3.DatabaseError("database disk image is malformed")


def test_one_corrupt_index_does_not_stop_the_remaining_indexes(db, monkeypatch):
    """Only messages_fts is corrupt; the trigram index must still be processed. The trailing ``(``
    keeps the match off ``messages_fts_trigram``."""
    expected = len(_present_fts_tables(db)) - 1
    real_execute = db._conn.execute

    def execute(sql, *args, **kwargs):
        if sql.startswith("INSERT INTO messages_fts(") and "VALUES('optimize')" in sql:
            raise _MALFORMED
        return real_execute(sql, *args, **kwargs)

    monkeypatch.setattr(db._conn, "execute", execute)
    assert _optimize_fts(db) == expected
