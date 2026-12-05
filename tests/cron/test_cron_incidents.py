"""Durable cron failure incidents: signature dedup, lifecycle, ack, CLI."""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from cron import incidents
import cron.jobs as cron_jobs
import cron.scheduler as sched
from hermes_time import now as _hermes_now


def _point_db(monkeypatch, tmp_path):
    """Point the incident store at a throwaway executions.db (same file shape
    the scheduler uses). ``cron.executions.EXECUTIONS_FILE`` stays None so the
    incident store falls back to its own override."""
    monkeypatch.setattr(incidents, "EXECUTIONS_FILE", tmp_path / "cron" / "executions.db")
    return incidents


def _job(**overrides):
    job = {
        "id": "incident-gating-test",
        "name": "incident gating test",
        "prompt": "hello",
        "enabled": True,
        "state": "scheduled",
        "schedule": {"kind": "interval", "minutes": 5, "display": "every 5m"},
        "deliver": "slack:alerts",
        "model": "test-model",
        "provider": None,
        "provider_snapshot": "openrouter",
        "base_url": None,
    }
    job.update(overrides)
    return job


def _tick_failing(job, tmp_path, deliveries, error="boom unrelated", *, settle=False, during=None):
    """Run one run_one_job tick whose agent raises ``error`` (the failure
    path that composes the per-run failure ping). Mirrors the preflight alert-once
    harness so the incident gating is exercised through the real scheduler.
    ``settle=True`` emulates the durable queue's drain, which marks the incident
    alerted once the ping has left the process (``drain_delivery_queue.send``).
    ``during`` runs inside the agent's turn, before it raises. A no_agent job runs no agent."""

    (tmp_path / "config.yaml").write_text(
        "platforms:\n  slack:\n    enabled: true\n    token: xoxb-test\n"
    )

    def fake_deliver(execution_id, jb, content, **kwargs):
        deliveries.append(content)
        if settle and kwargs.get("for_failure"):
            sched._mark_incident_alerted(jb.get("_failure_incident_id"))
        return {"status": "pending"}

    with cron_jobs.use_cron_store(tmp_path), \
         patch("cron.scheduler._hermes_home", tmp_path), \
         patch("cron.scheduler_delivery._resolve_origin", return_value=None), \
         patch("hermes_cli.env_loader.load_hermes_dotenv"), \
         patch("hermes_cli.env_loader.reset_secret_source_cache"), \
         patch("tools.mcp_tool_discovery.discover_mcp_tools", return_value=[]), \
         patch("hermes_cli.runtime_provider.resolve_runtime_provider",
               return_value={
                   "api_key": "test-key",
                   "base_url": "https://example.invalid/v1",
                   "provider": "openrouter",
                   "api_mode": "chat_completions",
               }), \
         patch("cron.delivery_queue.enqueue", side_effect=fake_deliver), \
         patch("run_agent.AIAgent") as mock_agent_cls:
        mock_agent = MagicMock()

        def _turn(*_a, **_k):
            if during is not None:
                during()
            raise RuntimeError(error)

        mock_agent.run_conversation.side_effect = _turn
        mock_agent_cls.return_value = mock_agent
        sched.run_one_job(dict(job))
        assert mock_agent.run_conversation.called != bool(job.get("no_agent"))
    return mock_agent_cls.called


# ── Store + dedup ──────────────────────────────────────────────────────────


def test_new_failure_creates_incident_and_is_new(monkeypatch, tmp_path):
    inc = _point_db(monkeypatch, tmp_path)

    inc_id, is_new = inc.upsert_incident("job-1", "Provider timeout: read timed out")

    assert is_new is True
    assert inc_id.startswith("job-1_")
    row = inc.get_incident(inc_id)
    assert row is not None
    assert row["job_id"] == "job-1"
    assert row["state"] == "detected"
    assert row["failure_type"] == "timeout"
    assert row["first_seen_at"] == row["last_seen_at"]
    assert inc.count_incidents() == 1


def test_incidents_list_newest_instant_first_across_dst_fall_back(monkeypatch, tmp_path):
    """01:10-05:00 is 20 minutes after 01:50-04:00 but sorts first as text."""
    from datetime import datetime
    from zoneinfo import ZoneInfo

    inc = _point_db(monkeypatch, tmp_path)
    new_york = ZoneInfo("America/New_York")
    monkeypatch.setattr(
        inc, "_hermes_now", lambda: datetime(2026, 11, 1, 1, 50, tzinfo=new_york, fold=0)
    )
    earlier, _ = inc.upsert_incident("job-1", "first failure")
    monkeypatch.setattr(
        inc, "_hermes_now", lambda: datetime(2026, 11, 1, 1, 10, tzinfo=new_york, fold=1)
    )
    later, _ = inc.upsert_incident("job-2", "second failure")

    assert [row["id"] for row in inc.list_incidents()] == [later, earlier]


def _run_tokens(rng):
    """One run's worth of per-run tokens, drawn from the alphabets the tools that make them use."""
    import string
    alnum, hexdigits = string.ascii_letters + string.digits, "0123456789abcdef"

    def draw(alphabet, n):
        return "".join(rng.choice(alphabet) for _ in range(n))

    stamp = f"2026-11-{rng.randint(10, 28)}T{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}Z"
    return {
        "tmp10": draw(alnum, 10),  # bare mktemp: $TMPDIR/tmp.XXXXXXXXXX
        "py": "tmp" + draw(string.ascii_lowercase + string.digits + "_", 8),  # tempfile.mkdtemp()
        "pyfile": "tmp" + draw(string.ascii_lowercase + string.digits + "_", 8) + ".json",  # mkstemp(suffix=)
        "sha": draw(hexdigits, 64), "sha1": draw(hexdigits, 40), "md5": draw(hexdigits, 32),
        "bytes": rng.randint(10, 9_999_999),
        "stamp": stamp,
        "compact": stamp.replace("-", "").replace(":", ""),
        "clock": f"{rng.randint(0, 23):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}",
        "asctime": f"{stamp[:10]} {stamp[11:19]},{rng.randint(0, 999):03d}",  # Python logging's default
        "secs": rng.randint(1, 3000),
    }


_PER_RUN_TEMPLATE = (
    "script failed: {asctime} ERROR manifest rejected at /tmp/{py}/scripts/sync.mjs:12:34\n"
    "log /var/folders/ab/cd12/T/tmp.{tmp10} and /private/tmp/{py}/out.json at {clock}, /tmp/{pyfile}.gz; "
    "{clock}: manifest missing; "
    "receipt /srv/receipts/{compact}.json sha256={sha} sha1={sha1} md5={md5} ({bytes} bytes) "
    "started {stamp}, waited {secs}s"
)

_TRACEBACK = ("Script exited with code 1\nstderr:\nTraceback (most recent call last):\n"
              '  File "/opt/data/scripts/dekra_scan.py", line 212, in <module>\n    main()\n'
              '  File "/opt/data/scripts/dekra_scan.py", line 198, in main\n    scan(account)\n')

# Two different failures of one job that must never share a signature: every collision a review round found.
_MUST_DIFFER = (
    ("open /var/data/a.sqlite3 failed", "open /var/data/a.sqlite4 failed"),
    ("open data.sqlite failed: HTTP 502", "open data.config failed: HTTP 503"),
    ("E: Version '1:20.0' for 'demo' was not found", "E: Version '1:30.0' for 'demo' was not found"),
    ("  12:34  error  'x' is not defined  no-undef", "  56:07  error  'x' is not defined  no-undef"),
    ("TypeError: manifest rejected at sync.mjs:12:34", "TypeError: manifest rejected at sync.mjs:12:35"),
    ("TypeError: manifest rejected at sync.mjs:12:19", "TypeError: manifest rejected at sync.mjs:13:19"),
    ("at /tmp/worktree.aB3xY9/scripts/sync.mjs:12:34", "at /tmp/worktree.aB3xY9/scripts/sync.mjs:13:34"),
    ("open /tmp/sums.sha256sum failed", "open /tmp/sums.sha512sum failed"),
    ("Could not find database with ID: 59833787-2cf9-4fdf-8782-e53db20768a5.",
     "Could not find database with ID: 1b2c3d4e-5f60-4a7b-8c9d-0e1f2a3b4c5d."),
    (_TRACEBACK + "KeyError: 'messages'", _TRACEBACK + "RefreshError: invalid_grant"),  # the cause is last
    ("The model `gpt-4o-2024-05-13` does not exist", "The model `gpt-4o-2024-08-06` does not exist"),
    ("Unsupported api-version 2024-02-15-preview", "Unsupported api-version 2024-08-01-preview"),
    ("denied: '/tmp/tmpk3j2h1g0.json'", "denied: '/tmp/tmpk3j2h1g0.csv'"),
    ("open /tmp/report.2024q1 failed", "open /tmp/report.2024q2 failed"),
    ("open /tmp/model.v2beta1 failed", "open /tmp/model.v2beta2 failed"),
    ("link 10:20:30:ab:cd:ef down", "link 10:20:31:ab:cd:ef down"),
    ("crashed builtins.KeyError: 'k'", "crashed builtins.EOFError: 'k'"),
    ("process exited 0xc0000005", "process exited 0xc0000409"),
    ("exit status c0000005", "exit status c0000409"),
    ("script exited with code 1234567", "script exited with code 7654321"),
    ("script exited with code 137", "script exited with code 143"),
    ("pkg 1.2.345678 rejected", "pkg 1.2.345679 rejected"),
    ("expected 01:20 got 01:25", "expected 01:30 got 01:25"),
    ("import pkg.Module1 failed", "import pkg.Module2 failed"),
    ("HEAD at abc1234 failed", "HEAD at def5678 failed"),
    ("open /srv/data/Report2024.csv failed", "open /srv/data/Report2025.csv failed"),
    ("missing /tmp/build.log", "missing /tmp/cache.db"),
    ("missing /tmp/build1.log", "missing /tmp/build2.log"),
    ("open /tmp/Report2024.csv failed", "open /tmp/Report2025.csv failed"),
    ("open /tmp/a.sqlite3 failed", "open /tmp/a.sqlite4 failed"),
    ("2026-11-24T10:00:00,404,/api failed", "2026-11-24T10:00:00,500,/api failed"),
    ("at 10:00:00,5 rows rejected", "at 10:00:00,6 rows rejected"),
    ("open /tmp/report.202401 failed", "open /tmp/report.202402 failed"),
    ("open /tmp/data.SQLITE3 failed", "open /tmp/data.SQLITE4 failed"),
    ("disk full: 512 MiB left", "disk full: 768 MiB left"),
)


def test_signature_ignores_per_run_tokens_and_keeps_meaningful_ones(monkeypatch, tmp_path):
    """The same failure with fresh per-run tokens (bare mktemp's 10-character names, Python tempfile
    names, clocks, timestamps, digests, byte counts, durations) is ONE signature, so the
    repeat-alert cooldown applies. Two failures that differ in a meaningful token are two: a shared
    signature with a closed incident would hide the second one for good."""
    import random
    inc = _point_db(monkeypatch, tmp_path)
    rng = random.Random(1123)
    sigs = {inc._error_signature("job-1", _PER_RUN_TEMPLATE.format(**_run_tokens(rng))) for _ in range(500)}
    assert len(sigs) == 1, sigs
    base = _PER_RUN_TEMPLATE.format(**_run_tokens(rng))
    for other in (base.replace("manifest rejected", "schema rejected"), base.replace("sync.mjs:12", "sync.mjs:13"),
                  base.replace("script failed", "script crashed")):
        assert inc._error_signature("job-1", other) not in sigs
    assert inc._error_signature("job-2", base) not in sigs  # same text, other job
    shared = [(a, b) for a, b in _MUST_DIFFER if inc._error_signature("j", a) == inc._error_signature("j", b)]
    assert not shared, shared


def test_signature_of_a_huge_error_is_linear(monkeypatch, tmp_path):
    """Script stderr is not bounded before the signature: a long temp-path component must not backtrack."""
    import time
    inc = _point_db(monkeypatch, tmp_path)
    started = time.monotonic()
    inc._error_signature("job-1", "/tmp/" + "a" * 200_000 + " failed")
    assert time.monotonic() - started < 2.0


def test_same_signature_dedups_same_incident(monkeypatch, tmp_path):
    inc = _point_db(monkeypatch, tmp_path)

    id1, new1 = inc.upsert_incident("job-1", "Provider timeout: read timed out")
    id2, new2 = inc.upsert_incident("job-1", "PROVIDER TIMEOUT: read timed out   ")

    assert id1 == id2, "normalized (case/whitespace) signature must dedup"
    assert new1 is True
    assert new2 is False
    assert inc.count_incidents() == 1
    # Refresh updates last_seen but never resets an open state.
    assert inc.get_incident(id1)["state"] == "detected"


def test_error_change_mints_new_incident(monkeypatch, tmp_path):
    inc = _point_db(monkeypatch, tmp_path)

    id1, _ = inc.upsert_incident("job-1", "provider timeout")
    id2, new2 = inc.upsert_incident("job-1", "provider rate limit 429")

    assert id1 != id2
    assert new2 is True
    assert inc.count_incidents() == 2


# ── Redaction / classification ─────────────────────────────────────────────


def test_redaction_applied_to_incident_error(monkeypatch, tmp_path):
    # agent.redact snapshots _REDACT_ENABLED from HERMES_REDACT_SECRETS at
    # module-import time. When another collected test module imports the
    # gateway/scheduler chain (e.g. test_codex_execution_paths.py), that
    # import happens at COLLECTION time — before the conftest env scrub —
    # so a developer shell exporting HERMES_REDACT_SECRETS=false freezes
    # redaction off and this test fails only in full-directory runs.
    # Pin the flag explicitly, matching the repo-wide pattern.
    monkeypatch.setattr("agent.redact._REDACT_ENABLED", True, raising=False)
    inc = _point_db(monkeypatch, tmp_path)
    secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"

    inc_id, _ = inc.upsert_incident("job-1", f"failed: {secret} boom")

    row = inc.get_incident(inc_id)
    assert secret not in row["error"]
    assert "boom" in row["error"]


def test_error_truncated_to_bounded_length(monkeypatch, tmp_path):
    inc = _point_db(monkeypatch, tmp_path)
    long_error = "x" * 2000

    inc_id, _ = inc.upsert_incident("job-1", long_error)

    assert len(inc.get_incident(inc_id)["error"]) <= 500


def test_failure_type_classification(monkeypatch, tmp_path):
    inc = _point_db(monkeypatch, tmp_path)
    cases = [
        ("delivery failed for telegram chat", "delivery"),
        ("Provider read timed out after 60s", "timeout"),
        ("authentication failed: invalid API key", "auth"),
        ("HTTP 429: rate limit exceeded", "rate_limit"),
        ("RateLimitError: Too Many Requests", "rate_limit"),
        ("google.api_core.exceptions.ResourceExhausted: RESOURCE_EXHAUSTED", "rate_limit"),
        ("google.api_core.exceptions.ResourceExhausted: too many concurrent requests", "rate_limit"),
        ("configuration validation blocked the run", "config"),
        ("script exited with code 1", "script"),
        ("agent crashed mid-conversation", "agent"),
        ("something completely unexpected happened", "unknown"),
    ]
    for error, expected in cases:
        assert inc._classify_failure_type(error) == expected, (error, expected)


def test_bare_quota_is_not_a_rate_limit(monkeypatch, tmp_path):
    """An error that merely mentions "quota" (disk, calendar, mailbox) is not labelled ``rate_limit``;
    a real 429 that mentions it still is."""
    inc = _point_db(monkeypatch, tmp_path)
    for error in ("disk quota exceeded writing /var/out", "calendar quota check skipped", "mailbox quota full"):
        assert inc._classify_failure_type(error) != "rate_limit", error
    assert inc._classify_failure_type("Codex provider quota exhausted (429); retry after 900s") == "rate_limit"


def test_auth_type_requires_runtime_auth_evidence(monkeypatch, tmp_path):
    """Real credential failures stay ``auth``; prose that merely mentions OAuth or an
    auth-scoped route does not claim a credential failure."""
    inc = _point_db(monkeypatch, tmp_path)
    for error in (
        "Error code: 401 - {'error': 'invalid token'}",
        "HTTP 401 Unauthorized from provider",
        "OAuthNonInteractiveError: Token refresh failed: 400 invalid_grant",
        "AuthenticationError: invalid API key",
    ):
        assert inc._classify_failure_type(error) == "auth", error
    for prose in (
        "Readmodel answered HTTP 200 through the allowed scoped-auth route; account check incomplete.",
        "Correction published to the OAuth PR, but CI could not start the full run.",
        "The author's report is incomplete: open orders were not observable.",
    ):
        assert inc._classify_failure_type(prose) != "auth", prose


def test_auth_type_counts_raised_auth_exception_names(monkeypatch, tmp_path):
    """A raised ``AuthError`` (or ``*OAuthError``) recorded as ``Name: message`` is a credential
    failure, while prose words that merely contain "auth" still are not."""
    inc = _point_db(monkeypatch, tmp_path)
    for error in (
        "AuthError: Nous refresh token expired",
        "AnthropicOAuthError: refresh rejected",
        "MicrosoftGraphAuthError: consent revoked",
    ):
        assert inc._classify_failure_type(error) == "auth", error
    for prose in (
        "Checked the author's changelog: 3 items still open",
        "Release notes list two authorized reviewers",
        "Posted the summary to the OAuth PR thread; nothing else to report",
    ):
        assert inc._classify_failure_type(prose) != "auth", prose


def test_agent_declared_failure_records_agent_reported_type(monkeypatch, tmp_path):
    """A ``[CRON_FAILURE]`` verdict is the agent's own judgement: even when its prose names a 401,
    the incident is typed ``agent_reported`` instead of being re-diagnosed by keywords."""
    from cron import scheduler

    inc = _point_db(monkeypatch, tmp_path)
    verdict = "home.example.test answered 401 without login; live channel still 502."

    _, incident_id = scheduler._upsert_incident_for_failure(
        _job(id="verdict-job"), verdict, agent_declared=True)
    _, runtime_id = scheduler._upsert_incident_for_failure(
        _job(id="runtime-job"), "Error code: 401 - unauthorized")

    assert inc.get_incident(incident_id)["failure_type"] == inc.AGENT_REPORTED_FAILURE_TYPE
    assert inc.get_incident(runtime_id)["failure_type"] == "auth"


# ── Lifecycle / ack ────────────────────────────────────────────────────────


def test_lifecycle_transitions(monkeypatch, tmp_path):
    inc = _point_db(monkeypatch, tmp_path)
    inc_id, _ = inc.upsert_incident("job-1", "boom")

    assert inc.get_incident(inc_id)["state"] == "detected"
    assert inc.set_incident_state(inc_id, "alerted") is True
    assert inc.set_incident_state(inc_id, "closed") is True
    row = inc.get_incident(inc_id)
    assert row["state"] == "closed"
    assert row["acked_at"] and row["closed_at"]

    # Closed is terminal for that signature: no re-open, no re-transition.
    assert inc.set_incident_state(inc_id, "alerted") is False
    assert inc.set_incident_state(inc_id, "closed") is False
    assert inc.ack_incident(inc_id) is False
    assert inc.get_incident(inc_id)["state"] == "closed"

    # Invalid states are rejected, not raised.
    assert inc.set_incident_state(inc_id, "bogus") is False
    assert inc.list_incidents(state="bogus") == []
    assert inc.count_incidents(state="bogus") == 0


def test_acked_signature_stays_closed_on_refresh(monkeypatch, tmp_path):
    """Ack is per-signature: upserting the same error after ack must NOT
    resurrect the incident — a changed error is what mints a new one."""
    inc = _point_db(monkeypatch, tmp_path)
    inc_id, _ = inc.upsert_incident("job-1", "same failure text")
    inc.ack_incident(inc_id)

    same_id, is_new = inc.upsert_incident("job-1", "SAME FAILURE TEXT")

    assert same_id == inc_id
    assert is_new is False
    assert inc.get_incident(inc_id)["state"] == "closed"


# ── Missing DB / lazy schema ───────────────────────────────────────────────


def test_missing_db_no_crash(monkeypatch, tmp_path):
    inc = _point_db(monkeypatch, tmp_path)

    inc_id, is_new = inc.upsert_incident("job-1", "boom")

    assert is_new is True
    assert (tmp_path / "cron" / "executions.db").is_file()
    assert inc.list_incidents() == [inc.get_incident(inc_id)]
    assert inc.count_incidents() == 1
    assert inc.get_incident("nope") is None


# ── Scheduler gating ───────────────────────────────────────────────────────


def test_repeat_failure_alerts_once_then_reminds_after_cooldown(monkeypatch, tmp_path, cron_owner):
    """Same job + same error: the first failing run delivers, the repeat is withheld (but still
    recorded as a run), one reminder goes out once ``cron.failure_repeat_alert_hours`` has
    elapsed, and a green run re-arms the signature so the same error alerts again."""
    inc = _point_db(monkeypatch, tmp_path)
    deliveries = []
    # A real (non-local) lane: the ping leaves the process, so the incident is marked alerted.
    job = _job()
    with cron_jobs.use_cron_store(tmp_path):
        cron_jobs.save_jobs([job])
        _tick_failing(job, tmp_path, deliveries, error="repeat boom", settle=True)
        _tick_failing(job, tmp_path, deliveries, error="repeat boom", settle=True)
        assert len(deliveries) == 1, "an alerted signature must not re-ping on every run"
        rows = inc.list_incidents()
        assert len(rows) == 1 and rows[0]["state"] == "alerted" and rows[0]["alerted_at"]
        stored = next(j for j in cron_jobs.load_jobs() if j["id"] == job["id"])
        assert stored["last_status"] == "error", "the withheld run is still recorded"

        # Cooldown elapsed: exactly one reminder, then silent again.
        stale = (_hermes_now() - timedelta(hours=7)).isoformat()
        with inc._transaction() as conn:
            conn.execute("UPDATE cron_incidents SET alerted_at=?", (stale,))
        _tick_failing(job, tmp_path, deliveries, error="repeat boom", settle=True)
        _tick_failing(job, tmp_path, deliveries, error="repeat boom", settle=True)
        assert len(deliveries) == 2, "one reminder after the cooldown, not one per run"

        # Recovery re-arms: the same error after a green run alerts immediately.
        sched._resolve_incidents_for_recovered_job(job)
        _tick_failing(job, tmp_path, deliveries, error="repeat boom", settle=True)
        assert len(deliveries) == 3
        assert inc.count_incidents() == 1


def _open_incidents(inc, job_id):
    return [r for r in inc.list_incidents() if r["job_id"] == job_id and r["state"] in ("detected", "alerted")]


def test_auto_pause_during_a_failing_run_leaves_no_open_incident(monkeypatch, tmp_path, cron_owner):
    """ops review operations-2 (r1 review): _block_and_pause_job pauses before the same run
    records its failure, so pause_job had nothing to resolve yet and the fresh incident stayed
    open on a job that never runs again."""
    inc = _point_db(monkeypatch, tmp_path)
    deliveries = []
    job = _job(no_agent=True, script=None)
    with cron_jobs.use_cron_store(tmp_path):
        cron_jobs.save_jobs([job])
        _tick_failing(job, tmp_path, deliveries, settle=True)
        assert cron_jobs.get_job(job["id"])["state"] == "paused"
    assert inc.list_incidents(), "the failure is recorded"
    assert _open_incidents(inc, job["id"]) == []


def test_pausing_while_a_failing_run_is_in_flight_leaves_no_open_incident(
        monkeypatch, tmp_path, cron_owner):
    """The operator pauses while the run is failing: the pause lands before the run records its
    incident (and the queue drain marks it alerted after), which must not leave it open."""
    inc = _point_db(monkeypatch, tmp_path)
    deliveries = []
    job = _job()
    with cron_jobs.use_cron_store(tmp_path):
        cron_jobs.save_jobs([job])
        _tick_failing(job, tmp_path, deliveries, settle=True,
                      during=lambda: cron_jobs.pause_job(job["id"], reason="operator"))
    assert len(deliveries) == 1
    assert inc.list_incidents(), "the failure is recorded"
    assert _open_incidents(inc, job["id"]) == []


def test_ack_suppresses_alert_until_signature_changes(monkeypatch, tmp_path, cron_owner):
    inc = _point_db(monkeypatch, tmp_path)
    deliveries = []
    job = _job()
    with cron_jobs.use_cron_store(tmp_path):
        cron_jobs.save_jobs([job])
        # First failure: alert delivered, incident minted.
        _tick_failing(job, tmp_path, deliveries, error="boom signature A")
        assert len(deliveries) == 1
        rows = inc.list_incidents()
        assert len(rows) == 1 and rows[0]["state"] == "detected"
        inc_id = rows[0]["id"]

        # Acknowledge it.
        assert inc.ack_incident(inc_id) is True

        # Same signature: alert suppressed, incident stays closed.
        _tick_failing(job, tmp_path, deliveries, error="boom signature A")
        assert len(deliveries) == 1, "acked signature must not re-ping"
        assert inc.get_incident(inc_id)["state"] == "closed"

        # Changed signature: new incident, alert again.
        _tick_failing(job, tmp_path, deliveries, error="boom signature B")
        assert len(deliveries) == 2, "changed signature must re-alert"
        assert inc.count_incidents() == 2


def test_ack_holds_when_only_a_measured_duration_differs(monkeypatch, tmp_path, cron_owner):
    """The inactivity watchdog polls every few seconds, so the same stall reports a slightly
    different idle time each run. That is the same failure: the ack must keep it silent."""
    inc = _point_db(monkeypatch, tmp_path)
    deliveries = []
    job = _job()
    stall = "Cron job 'x' idle for {}s (limit 600s) — last activity: waiting for tool"
    with cron_jobs.use_cron_store(tmp_path):
        cron_jobs.save_jobs([job])
        _tick_failing(job, tmp_path, deliveries, error=stall.format(601))
        assert len(deliveries) == 1
        (first,) = inc.list_incidents()
        assert inc.ack_incident(first["id"]) is True

        _tick_failing(job, tmp_path, deliveries, error=stall.format(604))

        assert len(deliveries) == 1, "acked stall must not re-ping on a new idle reading"
        assert [row["id"] for row in inc.list_incidents()] == [first["id"]]


def test_mark_incident_alerted_sets_state_never_resurrects(monkeypatch, tmp_path):
    """The post-delivery 'alerted' transition records that a ping went out,
    and is a no-op on a closed (acked) incident — it can never resurrect one."""
    inc = _point_db(monkeypatch, tmp_path)

    inc_id, _ = inc.upsert_incident("job-1", "boom")
    sched._mark_incident_alerted(inc_id)
    assert inc.get_incident(inc_id)["state"] == "alerted"

    inc.ack_incident(inc_id)
    sched._mark_incident_alerted(inc_id)
    assert inc.get_incident(inc_id)["state"] == "closed"

    # Best-effort: bad/missing ids never raise.
    sched._mark_incident_alerted(None)
    sched._mark_incident_alerted("nonexistent")


def test_best_effort_incident_store_failure_withholds_nothing(monkeypatch, tmp_path):
    """An incident-store error must never break the cron delivery path."""
    _point_db(monkeypatch, tmp_path)
    with patch("cron.incidents.upsert_incident",
               side_effect=RuntimeError("db locked")):
        assert sched._upsert_incident_for_failure(_job(), "boom") == ("", None)


# ── CLI ────────────────────────────────────────────────────────────────────


def test_cli_list_and_ack(monkeypatch, tmp_path, capsys):
    from hermes_cli.cron import cron_incidents

    inc = _point_db(monkeypatch, tmp_path)
    inc_id, _ = inc.upsert_incident("job-1", "provider timeout boom")

    # List.
    list_args = argparse.Namespace(
        incident_action="list", state=None, incident_id=None
    )
    assert cron_incidents(list_args) == 0
    out = capsys.readouterr().out
    assert inc_id in out
    assert "job-1" in out

    # State filter.
    filter_args = argparse.Namespace(
        incident_action="list", state="closed", incident_id=None
    )
    assert cron_incidents(filter_args) == 0
    out = capsys.readouterr().out
    assert "No cron failure incidents recorded." in out

    # Ack.
    ack_args = argparse.Namespace(
        incident_action="ack", state=None, incident_id=inc_id
    )
    assert cron_incidents(ack_args) == 0
    assert inc.get_incident(inc_id)["state"] == "closed"
    out = capsys.readouterr().out
    assert "acknowledged" in out.lower()

    # Ack again: already closed, still a clean exit.
    assert cron_incidents(ack_args) == 0
    out = capsys.readouterr().out
    assert "already closed" in out.lower()

    # Ack with a missing id is a usage error.
    missing_args = argparse.Namespace(
        incident_action="ack", state=None, incident_id=None
    )
    assert cron_incidents(missing_args) == 1
def test_alerted_gate_honours_cooldown_opt_out_and_legacy_rows(monkeypatch, tmp_path):
    """Unit level: ``alerted`` withholds only inside the cooldown; ``0`` restores per-run
    alerts; a pre-migration row (state alerted, no ``alerted_at``) delivers rather than
    swallowing the alert; ``closed`` still wins regardless of the cooldown."""
    inc = _point_db(monkeypatch, tmp_path)
    monkeypatch.setattr(sched, "_failure_repeat_alert_hours", lambda: 6.0)
    job = _job()
    # A job missing from the store counts as removed (its incidents resolve): stand in for it.
    monkeypatch.setattr(cron_jobs, "get_job", lambda job_id: job)
    withheld, inc_id = sched._upsert_incident_for_failure(job, "repeat boom")
    assert withheld == "" and inc_id is not None
    sched._mark_incident_alerted(inc_id)
    assert inc.get_incident(inc_id)["state"] == "alerted"
    assert sched._upsert_incident_for_failure(job, "repeat boom") == ("suppressed_cooldown", inc_id)

    monkeypatch.setattr(sched, "_failure_repeat_alert_hours", lambda: 0)
    assert sched._upsert_incident_for_failure(job, "repeat boom") == ("", inc_id)

    monkeypatch.setattr(sched, "_failure_repeat_alert_hours", lambda: 6.0)
    with inc._transaction() as conn:
        conn.execute("UPDATE cron_incidents SET alerted_at=NULL WHERE id=?", (inc_id,))
    assert sched._upsert_incident_for_failure(job, "repeat boom") == ("", inc_id)

    # Re-alerting restarts the window (the reminder stamps alerted_at again).
    sched._mark_incident_alerted(inc_id)
    assert inc.get_incident(inc_id)["alerted_at"]
    assert sched._upsert_incident_for_failure(job, "repeat boom") == ("suppressed_cooldown", inc_id)

    assert inc.ack_incident(inc_id) is True
    monkeypatch.setattr(sched, "_failure_repeat_alert_hours", lambda: 0)
    assert sched._upsert_incident_for_failure(job, "repeat boom") == ("suppressed_acked", inc_id)
