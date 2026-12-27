"""No production code rebuilds the full-text index of a store that other processes may have open.

A new rebuild statement anywhere in the tree fails here, so it is decided on purpose. The one allowed
statement fills the new file a salvage writes, before anything else can open it.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SALVAGE = "persistence/sqlite/admin/_lost_and_found.py"
_SKIPPED_DIRS = {"tests", "node_modules", "venv", "site-packages", "__pycache__", "build", "dist"}

# The command as a literal in the statement (also with an escaped quote), or bound as its only parameter.
_REBUILD = re.compile(r"""VALUES\s*\(\s*\\?['"]rebuild\b|[(\[]\s*['"]rebuild['"]\s*,?\s*[)\]]""", re.IGNORECASE)


def _production_sources():
    for folder, names, files in os.walk(ROOT):
        names[:] = [n for n in names if n not in _SKIPPED_DIRS and not n.startswith(".")]
        yield from (Path(folder, f) for f in files if f.endswith(".py"))


def _rebuild_sites(sources) -> list[str]:
    return [path.relative_to(ROOT).as_posix() for path in sources
            for _ in _REBUILD.finditer(path.read_text(encoding="utf-8"))]


def test_only_the_salvage_of_a_new_file_rebuilds_an_index():
    sources = list(_production_sources())
    scanned = {path.relative_to(ROOT).as_posix() for path in sources}
    assert {"gateway/lifecycle_ledger.py", "persistence/sqlite/_schema.py", "persistence/sqlite/_state/repair.py",
            "persistence/sqlite/conversation/_store/search.py", SALVAGE} <= scanned
    assert _rebuild_sites(sources) == [SALVAGE]


def test_the_scan_sees_every_spelling_of_the_command():
    for statement in ("INSERT INTO messages_fts(messages_fts) VALUES('rebuild')",
                      "INSERT INTO \"{table}\" (\"{table}\") VALUES (\\'rebuild\\')",
                      "insert into t(t)\n  values ( \"rebuild\" )",
                      "conn.execute(sql, ('rebuild',))", "conn.execute(sql, [\"rebuild\"])"):
        assert _REBUILD.search(statement), statement
    assert not _REBUILD.search("VALUES('optimize')")
