"""Cross-process admission for full structural FTS rebuilds (PR #93200 class).

Several independent Hermes processes routinely share one state.db (gateway,
Desktop's ``hermes serve`` backend, CLI sessions, the TUI slash worker). Two
of them detecting FTS corruption at once each ran the full FTS5 'rebuild' on
the same file in parallel, colliding on write and structurally corrupting
state.db (two documented production incidents, 2026-08-15 and 2026-08-23).

An open store never rebuilds; the offline ``optimize-storage`` admits through
one cross-process file lock (``fts_rebuild_admission`` in
``persistence.sqlite._state.common``) and FAILS CLOSED: a process that cannot acquire the
authority defers the rebuild instead of racing the holder. These tests use
real spawned processes holding the real lock file, per the review contract
on PR #93200 — the bug is cross-process ownership, so monkeypatched helpers
prove nothing.
"""

import contextlib
import errno
import subprocess
import sys
import time
from pathlib import Path

import pytest

from persistence.sqlite._holder import StoreHolder
from persistence.sqlite._state import common as state_common
from persistence.sqlite.admin.store import SQLiteStoreAdmin
from persistence.sqlite.conversation._store.messages import append_message
from persistence.sqlite.conversation._store.sessions import create_session

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX flock child-process harness"
)


_HOLD_LOCK_SCRIPT = """
import sys, time, fcntl, pathlib
lock_path = pathlib.Path({lock!r})
handle = lock_path.open("a+b")
fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
print("locked", flush=True)
time.sleep({hold})
"""


def _lock_file(db_path: Path) -> Path:
    return db_path.with_name(db_path.name + ".fts_rebuild.lock")


@contextlib.contextmanager
def _rebuild_lock_held_by_other_process(db_path: Path, hold_seconds: float = 30.0):
    """Hold the FTS rebuild authority for *db_path* in a real child process."""
    script = _HOLD_LOCK_SCRIPT.format(
        lock=str(_lock_file(db_path)), hold=hold_seconds
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script], stdout=subprocess.PIPE, text=True
    )
    try:
        assert proc.stdout.readline().strip() == "locked"
        yield proc
    finally:
        proc.kill()
        proc.wait(timeout=10)


@pytest.fixture
def fast_timeout(monkeypatch):
    monkeypatch.setattr(
        state_common, "_FTS_REBUILD_LOCK_TIMEOUT_SECONDS", 0.5
    )


@pytest.fixture
def db(tmp_path):
    d = StoreHolder(db_path=tmp_path / "state.db")
    if not d._fts_enabled:
        d.close()
        pytest.skip("FTS5 unavailable in this build")
    create_session(d, "s1", source="test")
    for i in range(5):
        append_message(d, "s1", "user", f"hello world {i}")
    yield d
    try:
        d.close()
    except Exception:
        pass


class TestRebuildAdmission:
    def test_optimize_storage_is_refused_while_another_process_rebuilds(self, db):
        admin = SQLiteStoreAdmin(db.db_path, read_only=False)
        with _rebuild_lock_held_by_other_process(db.db_path):
            assert admin.optimize_fts_storage(vacuum=False) == {"ok": False, "reason": "fts_rebuild_busy"}
        assert admin.optimize_fts_storage(vacuum=False)["ok"] is True

    def test_admission_yields_true_for_pathless_db(self):
        """In-memory / pathless stores have no cross-process surface."""
        with state_common.fts_rebuild_admission(None) as admitted:
            assert admitted is True


# ---------------------------------------------------------------------------
# Orphaned-fd staleness break (issue #100108).
#
# flock belongs to the open file DESCRIPTION, which fork() duplicates into
# children. A holder that forks (multiprocessing worker, daemonized helper)
# and then crashes leaves the flock held by the child forever — the kernel's
# holder-death release never fires, and every contender deferred forever
# ("FTS rebuild lock ... held by another process for more than 120s").
# The fix records the acquirer's pid + start time under the lock; a contender
# that times out breaks the lock ONLY when that recorded holder is provably
# dead, and fails closed on any indeterminate state.
# ---------------------------------------------------------------------------

_ORPHANING_HOLDER_SCRIPT = """
import os, sys, time
sys.path.insert(0, {repo!r})
import persistence.sqlite._state.common

admission = persistence.sqlite._state.common.fts_rebuild_admission({db!r})
admitted = admission.__enter__()
assert admitted is True
pid = os.fork()
if pid == 0:
    # Forked child: shares the lock fd's open file description. Sleep far
    # beyond the test, never releasing.
    time.sleep(600)
    os._exit(0)
print("child", pid, flush=True)
# Crash WITHOUT releasing (no __exit__): simulates the production holder
# dying mid-rebuild after having forked.
os._exit(1)
"""


@contextlib.contextmanager
def _orphaned_fork_holder(db_path: Path):
    """Real #100108 shape: acquirer records itself, forks, dies."""
    import os
    import signal

    script = _ORPHANING_HOLDER_SCRIPT.format(
        repo=str(Path(state_common.__file__).parents[3]), db=str(db_path)
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script], stdout=subprocess.PIPE, text=True
    )
    line = proc.stdout.readline().strip()
    assert line.startswith("child ")
    grandchild = int(line.split()[1])
    proc.wait(timeout=10)  # the acquirer is now dead; grandchild holds the fd
    try:
        yield grandchild
    finally:
        with contextlib.suppress(OSError):
            os.kill(grandchild, signal.SIGKILL)


class TestOrphanedHolderStalenessBreak:
    @pytest.mark.live_system_guard_bypass
    def test_admission_breaks_lock_of_dead_forker(self, tmp_path, fast_timeout):
        """The #100108 repro: recorded holder dead, forked child holds the
        flock. The contender must break the orphaned lock and be admitted."""
        db_path = tmp_path / "state.db"
        with _orphaned_fork_holder(db_path):
            with state_common.fts_rebuild_admission(db_path) as admitted:
                assert admitted is True

    def test_admission_fails_closed_for_live_recorded_holder(self, tmp_path, fast_timeout):
        """A record naming a live pid must defer even after timeout."""
        import json

        db_path = tmp_path / "state.db"
        lock = _lock_file(db_path)
        with _rebuild_lock_held_by_other_process(db_path) as proc:
            record = {
                "pid": proc.pid,
                "start_ticks": state_common._proc_start_ticks(proc.pid),
                "acquired_at": 0,
            }
            lock.write_bytes(json.dumps(record).encode())
            with state_common.fts_rebuild_admission(db_path) as admitted:
                assert admitted is False

    def test_holder_record_cleared_on_normal_release(self, tmp_path):
        lock = tmp_path / "x.db.fts_rebuild.lock"
        with state_common.fts_rebuild_admission(tmp_path / "x.db") as ok:
            assert ok is True
            assert b"pid" in lock.read_bytes()
        assert lock.read_bytes() == b""

    @pytest.mark.live_system_guard_bypass
    def test_repair_lock_breaks_orphaned_holder(self, tmp_path, monkeypatch):
        """_cross_process_repair_lock shares the same staleness break."""
        from persistence.sqlite._state import repair

        monkeypatch.setattr(repair, "_REPAIR_LOCK_TIMEOUT_SECONDS", 0.5)
        db_path = tmp_path / "state.db"
        db_path.touch()

        script = f"""
import os, sys, time
sys.path.insert(0, {str(Path(state_common.__file__).parents[3])!r})
from pathlib import Path
import persistence.sqlite._state.repair

lock_cm = persistence.sqlite._state.repair._cross_process_repair_lock(Path({str(db_path)!r}))
assert lock_cm.__enter__() is True
pid = os.fork()
if pid == 0:
    time.sleep(600)
    os._exit(0)
print("child", pid, flush=True)
os._exit(1)
"""
        import os
        import signal

        proc = subprocess.Popen(
            [sys.executable, "-c", script], stdout=subprocess.PIPE, text=True
        )
        grandchild = int(proc.stdout.readline().strip().split()[1])
        proc.wait(timeout=10)
        try:
            from persistence.sqlite._state import repair as state_repair

            with state_repair._cross_process_repair_lock(db_path) as holding:
                assert holding is True
        finally:
            with contextlib.suppress(OSError):
                os.kill(grandchild, signal.SIGKILL)


class TestNonContentionErrnoFailsFast:
    def test_non_contention_oserror_does_not_wait_out_timeout(
        self, tmp_path, monkeypatch
    ):
        import fcntl

        monkeypatch.setattr(
            state_common, "_FTS_REBUILD_LOCK_TIMEOUT_SECONDS", 30.0
        )

        def _flock(*_args, **_kwargs):
            raise OSError(getattr(errno, "ESTALE", errno.EIO), "stale handle")

        monkeypatch.setattr(fcntl, "flock", _flock)
        db_path = tmp_path / "state.db"
        t0 = time.monotonic()
        with state_common.fts_rebuild_admission(db_path) as admitted:
            assert admitted is False
        assert time.monotonic() - t0 < 2.0

    def test_non_contention_errno_skips_holder_warning(
        self, tmp_path, monkeypatch, caplog
    ):
        """The fast-fail must not ALSO log the misleading 'held by another
        process for more than Ns' line — there is no holder."""
        import fcntl
        import logging

        monkeypatch.setattr(
            state_common, "_FTS_REBUILD_LOCK_TIMEOUT_SECONDS", 30.0
        )

        def _flock(*_args, **_kwargs):
            raise OSError(errno.ENOTSUP, "no locks on this fs")

        monkeypatch.setattr(fcntl, "flock", _flock)
        with caplog.at_level(logging.INFO, logger="hermes_state"):
            with state_common.fts_rebuild_admission(
                tmp_path / "state.db"
            ) as admitted:
                assert admitted is False
        messages = [r.getMessage() for r in caplog.records]
        assert any("non-contention error" in m for m in messages)
        assert not any("held by another process" in m for m in messages)

    def test_repair_lock_non_contention_errno_fails_fast(
        self, tmp_path, monkeypatch
    ):
        """Sibling site: the state.db repair lock shares the errno filter."""
        import fcntl

        from persistence.sqlite._state import repair as state_repair

        monkeypatch.setattr(state_repair, "_REPAIR_LOCK_TIMEOUT_SECONDS", 30.0)

        def _flock(*_args, **_kwargs):
            raise OSError(errno.EIO, "i/o error")

        monkeypatch.setattr(fcntl, "flock", _flock)
        t0 = time.monotonic()
        with state_repair._cross_process_repair_lock(tmp_path / "state.db") as ok:
            assert ok is False
        assert time.monotonic() - t0 < 2.0

    @pytest.mark.parametrize(
        "exc, expected",
        [
            (BlockingIOError(errno.EAGAIN, "x"), True),
            (OSError(errno.EACCES, "x"), True),
            (OSError(errno.ENOLCK, "x"), False),
            (ValueError("not an oserror"), False),
        ],
    )
    def test_is_advisory_lock_contention_table(self, exc, expected):
        assert state_common.is_advisory_lock_contention(exc) is expected
