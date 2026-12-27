"""``active_agents`` in ``gateway_state.json`` falls back to 0 once late work is over.

A deferred worker or a background delegation ends outside any turn, so no turn boundary writes the
count again; a worker thread that never returns would hold it above 0 for the life of the process.
A restart gate waiting for an idle gateway reads that number.
"""

import asyncio
import threading
import time
from types import SimpleNamespace

import pytest

import gateway.run as gateway_run
from gateway import run_shutdown
from gateway.status import flush_runtime_status, read_runtime_status
from tests.gateway.restart_test_helpers import make_restart_runner
from tests.waiting import async_wait_until


class _OneTick:
    def __init__(self):
        self.waited = False

    def is_set(self):
        return self.waited

    def wait(self, timeout=None):
        self.waited = True
        return True


async def _written_count_after_a_tick(runner):
    """One real housekeeping pass on its own thread, as the gateway runs it, then the file."""
    await asyncio.to_thread(gateway_run._start_gateway_housekeeping, _OneTick(),
                            loop=asyncio.get_running_loop(), interval=0, runner=runner)
    await asyncio.sleep(0)  # the recount the pass posted to this loop
    return _written_count()


def _written_count():
    assert flush_runtime_status()
    return read_runtime_status()["active_agents"]


@pytest.mark.asyncio
async def test_active_agents_count_rewritten_when_late_worker_ends():
    runner, _adapter = make_restart_runner()
    worker = asyncio.get_running_loop().create_future()
    runner._track_deferred_agent_worker(worker, object())
    runner._persist_active_agents()  # the turn that started it is over
    assert _written_count() == 1

    worker.set_result(None)

    assert await _written_count_after_a_tick(runner) == 0


@pytest.mark.asyncio
async def test_active_agents_count_rewritten_when_delegation_ends():
    import agent.subagents.background as background

    runner, _adapter = make_restart_runner()
    release = threading.Event()
    try:
        handle = background.dispatch_async_delegation(
            goal="late", context=None, toolsets=None, role="leaf", model="m", session_key="",
            runner=lambda: release.wait(10) and {"status": "completed", "summary": "done"})
        assert handle["status"] == "dispatched"
        runner._persist_active_agents()
        assert _written_count() == 1

        release.set()
        await async_wait_until(lambda: background.active_count() == 0, what="the delegation ended")

        assert await _written_count_after_a_tick(runner) == 0
    finally:
        release.set()
        with background._records_lock:
            background._records.clear()


@pytest.mark.asyncio
async def test_stuck_worker_stops_counting_after_limit(monkeypatch):
    runner, _adapter = make_restart_runner()
    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(run_shutdown, "time", SimpleNamespace(monotonic=lambda: clock.now, time=time.time))
    worker = asyncio.get_running_loop().create_future()  # never finishes
    runner._track_deferred_agent_worker(worker, object())

    clock.now = 1899.0
    runner._track_deferred_agent_worker(worker, object())  # deferring a tracked worker keeps its start
    assert await _written_count_after_a_tick(runner) == 1
    assert runner._awaitable_work_count() == 1

    clock.now = 1900.0  # 1800 s after it was tracked
    assert await _written_count_after_a_tick(runner) == 0
    assert runner._awaitable_work_count() == 0
    # The drain and the SessionDB close gate still see the thread: it can still write.
    assert runner._active_deferred_agent_worker_count() == 1


@pytest.mark.parametrize("silent_s, prompt, count", [(1700, None, 1), (1900, None, 0), (1900, "clarify", 1)])
def test_silent_managed_worker_stops_counting_after_limit(silent_s, prompt, count):
    runner, _adapter = make_restart_runner()
    live = SimpleNamespace(task=None, route="r", controls=SimpleNamespace(remote_responders={prompt} - {None}))
    runner.session_authority = SimpleNamespace(sessions={"s": live}, _managed_workers={"s": SimpleNamespace(
        closed=threading.Event(), last_frame_at=time.monotonic() - silent_s)})

    assert runner._active_work_count() == count
