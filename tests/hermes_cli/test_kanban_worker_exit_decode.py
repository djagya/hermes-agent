"""Worker exit classification must not depend on POSIX-only ``os.WIF*`` helpers.

``_classify_worker_exit`` feeds the dead-worker reclaim: a ``rate_limited``
verdict requeues the card without counting a failure, ``unknown`` counts as a
crash. Windows has neither ``os.WIFEXITED`` nor ``waitpid(-1)``, so both the
decode and the reaper's exit capture have a Windows-independent path.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from hermes_cli import kanban_db as kb
from hermes_cli import kanban_db_dispatch as kbd


def _spawn_exit(code: int) -> subprocess.Popen:
    proc = subprocess.Popen([sys.executable, "-c", f"raise SystemExit({code})"])
    proc.wait()
    return proc




@pytest.mark.platforms("windows")
def test_native_windows_reaper_and_decode(monkeypatch):
    """Native Windows, nothing patched: ``_IS_WINDOWS`` selects the Popen-poll
    reaper and the decode runs where ``os.WIFEXITED`` does not exist, so the
    rate-limit sentinel exit is a requeue, not a crash."""
    monkeypatch.setattr(kbd, "_live_worker_procs", {})
    monkeypatch.setattr(kbd, "_recent_worker_exits", {})
    assert not hasattr(os, "WIFEXITED")
    proc = _spawn_exit(kb.KANBAN_RATE_LIMIT_EXIT_CODE)
    kbd._live_worker_procs[proc.pid] = proc
    assert kbd.reap_worker_zombies() == [proc.pid]
    assert kbd._classify_worker_exit(proc.pid) == ("rate_limited", kb.KANBAN_RATE_LIMIT_EXIT_CODE)


def _exited_unreaped(argv: list[str]) -> subprocess.Popen:
    """A child that has exited but is still waitable (a zombie)."""
    proc = subprocess.Popen(argv)
    os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT)
    return proc


@pytest.mark.platforms("posix")
def test_reaper_leaves_other_children_exit_status(monkeypatch):
    """Regression (ops review recurring-3): the gateway's embedded dispatcher
    reaped with ``waitpid(-1)``, stealing the exit status of every other child
    of the gateway, so a terminal command that exited 3 read as exit 0."""
    monkeypatch.setattr(kbd, "_live_worker_procs", {})
    monkeypatch.setattr(kbd, "_recent_worker_exits", {})
    proc = _exited_unreaped([sys.executable, "-c", "raise SystemExit(3)"])
    assert kbd.reap_worker_zombies() == []
    assert proc.wait() == 3


@pytest.mark.platforms("posix")
def test_reaper_classifies_parked_workers(monkeypatch):
    """Parked worker handles are polled on POSIX too, and a signal death stays ``signaled``."""
    monkeypatch.setattr(kbd, "_live_worker_procs", {})
    monkeypatch.setattr(kbd, "_recent_worker_exits", {})
    failed = _exited_unreaped([sys.executable, "-c", "raise SystemExit(3)"])
    killed = _exited_unreaped([sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)"])
    kbd._live_worker_procs.update({failed.pid: failed, killed.pid: killed})
    assert sorted(kbd.reap_worker_zombies()) == sorted([failed.pid, killed.pid])
    assert kbd._classify_worker_exit(failed.pid) == ("nonzero_exit", 3)
    assert kbd._classify_worker_exit(killed.pid) == ("signaled", 15)
