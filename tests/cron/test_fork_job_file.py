"""A job file written by the previous fork release loads, runs once and is saved with every kept
field; keys of retired features are inert."""
import json
from datetime import datetime, timezone

import pytest

from cron import jobs, scheduler

NOW = datetime(2026, 3, 2, 9, 0, 30, tzinfo=timezone.utc)
SLOT = "2026-03-02T09:00:00+00:00"

# Written by the operator: a run must hand every one of these back untouched.
AUTHORED = {
    "id": "a1b2c3d4e5f6", "name": "Demo refresh", "prompt": "Summarise the demo feed.",
    "skills": ["demo-skill"], "skill": "demo-skill", "model": "demo/model-1", "provider": "openrouter",
    "base_url": None, "script": "refresh.py", "interpreter": None, "no_agent": False,
    "schedule": {"kind": "interval", "minutes": 60, "display": "every 60m"}, "schedule_display": "every 60m",
    "enabled": True, "created_at": "2026-01-05T08:00:00+00:00",
    "deliver": "telegram:-1000000000001:7", "failure_deliver": "telegram:-1000000000001:8",
    "origin": {"platform": "telegram", "chat_id": "-1000000000001", "thread_id": "7", "chat_name": "Demo"},
    "enabled_toolsets": ["web", "file"], "context_from": None, "workdir": None,
    "monitor_script": None, "monitor_url": None, "attach_to_session": True,
    "reasoning_effort": "low", "timezone": "Europe/Berlin", "catch_up": True,
    "provider_snapshot": None, "model_snapshot": None, "profile": None,
    # Fields only the fork writes.
    "script_timeout_seconds": 5400, "alert_after_consecutive_failures": 3,
}
# Written by the scheduler.
STATE = {
    "state": "scheduled", "paused_at": None, "paused_reason": None, "next_run_at": SLOT,
    "last_run_at": "2026-03-02T08:00:10+00:00", "last_status": "error", "last_error": "demo feed 503",
    "last_delivery_error": None, "last_run_silent": False, "repeat": {"times": None, "completed": 41},
    "run_claim": None, "fire_claim": None,
    "failure_streak": 1, "failing_since": "2026-03-02T08:00:10+00:00",
    "last_failure": {"at": "2026-03-02T08:00:10+00:00", "detail": "demo feed 503"},
    "network_failing_since": "2026-03-02T07:00:10+00:00",
    "preflight_alerted": True, "preflight_alerted_at": "2026-03-01T09:00:00+00:00",
}
RETIRED = {
    "fallback_providers": [{"provider": "openrouter", "model": "demo/model-2"}],
    "alert_when_stale_minutes": 45, "catch_up_missed": True,
}


@pytest.fixture
def stored(tmp_path, monkeypatch):
    """Read the job back from disk; the store holds one job in the previous release's shape."""
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.setattr(jobs, "_hermes_now", lambda: NOW)
    path = tmp_path / "cron" / "jobs.json"
    path.parent.mkdir()
    path.write_text(json.dumps({"jobs": [{**AUTHORED, **STATE, **RETIRED}],
                                "updated_at": "2026-03-02T08:00:11+00:00"}), encoding="utf-8")
    with jobs.use_cron_store(tmp_path):
        yield lambda: json.loads(path.read_text(encoding="utf-8"))["jobs"][0]


@pytest.mark.parametrize("success", [True, False])
def test_job_file_loads_runs_once_and_keeps_every_field(stored, monkeypatch, success):
    ran = []
    monkeypatch.setattr(scheduler, "run_job", lambda job, **_kw: ran.append(dict(job)) or (
        (True, "doc", "fresh summary", None) if success else (False, "doc", "", "demo feed 503")))
    monkeypatch.setattr(scheduler, "_deliver_result", lambda *_a, **_kw: None)

    [due] = jobs.get_due_jobs()
    assert scheduler.run_one_job(due)
    scheduler.drain_delivery_queue(adapters={}, loop=None)  # a platform target leaves through the queue
    assert len(ran) == 1
    assert {k: ran[0][k] for k in AUTHORED} == AUTHORED

    after = stored()
    assert {k: after.get(k, "lost") for k in AUTHORED} == AUTHORED
    assert after["repeat"] == {"times": None, "completed": 42}
    assert after["next_run_at"] == "2026-03-02T10:00:30+00:00"
    assert "preflight_alerted" not in after and "preflight_alerted_at" not in after  # the job really ran
    if success:
        assert (after["last_status"], after["last_error"], after["failure_streak"]) == ("ok", None, 0)
        assert "failing_since" not in after and "network_failing_since" not in after
        assert after["last_failure"] == STATE["last_failure"]
    else:
        assert (after["last_status"], after["failure_streak"]) == ("error", 2)
        assert after["failing_since"] == STATE["failing_since"]
        assert after["network_failing_since"] == STATE["network_failing_since"]
    assert jobs.get_due_jobs() == []


def test_retired_fields_change_nothing(stored):
    """A pinned job has no backup model, and the alert waits for the streak, not for minutes."""
    [due] = jobs.get_due_jobs()
    assert not scheduler._job_fallback_chain(due, {"fallback_providers": [{"provider": "x", "model": "y"}]})
    assert scheduler._alert_withheld_by_policy({**due, "failing_since": "2026-01-01T00:00:00+00:00"})


def test_an_edit_keeps_the_fork_fields(stored):
    jobs.update_job(AUTHORED["id"], {"name": "Demo refresh 2"})
    after = stored()
    assert {k: after.get(k, "lost") for k in AUTHORED} == {**AUTHORED, "name": "Demo refresh 2"}
