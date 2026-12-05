"""Durable cron failure incidents with signature dedup and ack.

The executions ledger records every attempt; this module groups the *failures* into incidents keyed
by ``(job_id, error signature)`` so the same job failing with the same error does not re-ping the
operator every run once acknowledged. Lifecycle: ``detected`` → ``alerted`` → ``closed``. The same
job + same normalized error resolves to the SAME incident id, so a closed incident stays closed
until the error text changes and mints a new one. ``alerted`` means a failure ping actually reached
the operator (``alerted_at`` = when the latest one did; the scheduler withholds repeats until
``cron.failure_repeat_alert_hours`` have passed). Incidents share ``cron/executions.db`` with
``cron.executions`` (one ledger file).
"""

from __future__ import annotations

import hashlib
import logging
import re
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from cron import executions as _executions
from hermes_constants import get_hermes_home
from hermes_time import now as _hermes_now

logger = logging.getLogger(__name__)

# Optional test override (mirrors ``cron.executions.EXECUTIONS_FILE``).
EXECUTIONS_FILE: Optional[Path] = None

# ``resolved``: the job ran OK after the failure (auto); ``closed``: the operator acked the signature
# and wants it silent. Only ``closed`` is terminal; a repeat of a resolved error re-opens it.
INCIDENT_STATES = ("detected", "alerted", "resolved", "closed")
# Type for a failure the agent declared itself (``[CRON_FAILURE]``): its prose is a verdict about
# the job's subject, not runtime evidence, so keyword classification would invent a cause.
AGENT_REPORTED_FAILURE_TYPE = "agent_reported"
_FAILURE_TYPE_ORDER = (
    # Rate-limit evidence only: HTTP 429, its reason phrase, or the SDK's ``RateLimitError`` class. A bare
    # "quota" is not a signal (it labelled spending, disk and calendar quota errors ``rate_limit``).
    ("rate_limit", (r"\b429\b", "rate limit", "ratelimit", "rate_limit", "too many requests", "usage limit", "resource_exhausted", "resourceexhausted")),
    ("timeout", ("timeout", "timed out")),
    # Runtime auth evidence only: a bare "auth" substring matched agent prose ("OAuth",
    # "scoped-auth route", "authorized") and mislabelled ordinary verdicts as credential failures.
    ("auth", (
        r"\b401\b", "unauthorized", "authentication failed", "authentication error",
        "authenticationerror", "invalid api key", "invalid_api_key", "invalid_grant",
        "oauthnoninteractiveerror", "token refresh failed",
        # A raised auth exception's class name ("AuthError: ...", "AnthropicOAuthError: ..."):
        # the run path records ``f"{type(e).__name__}: {e}"``, so the name is runtime evidence.
        r"\b\w*autherror\b",
    )),
    ("delivery", ("delivery", "deliver", "delivering")),
    ("config", ("config", "configuration", "validation")),
    ("script", ("script", "no_agent")),
    ("agent", ("agent", "model", "provider", "inference")),
)
MAX_ERROR_CHARS = 500
# Per-run tokens differ for the same failure, so they are masked out of the signature (one incident per
# real error, not per run). Allow-list only: a mask that over-matches merges two real errors, and a
# closed incident then hides the second one for good, so only shapes that cannot carry meaning are
# masked. Date-and-time timestamps (a bare date, as in gpt-4o-2024-05-13, counts), HH:MM:SS clocks, 32-64 hex digests and ids, "N bytes" and
# measured durations ("idle for 603s", "retry in 12.5 seconds"). Short SHAs, file:LINE:COL, versions,
# exit codes and other numbers count.
_PER_RUN_TOKENS = tuple((re.compile(pattern), mask) for pattern, mask in (
    (r"\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}(?::\d{2}(?:\.\d+|,\d{3}(?![\d,]))?)?(?:z|[+-]\d{2}:?\d{2})?", "#t"),
    (r"\b\d{8}[t_-]\d{6}z?\b", "#t"),
    (r"(?<![:\w.])\d{2}:\d{2}:\d{2}(?:\.\d+|,\d{3}(?![\d,]))?(?!\d|:[\da-f])", "#t"),
    (r"\b[0-9a-f]{32,64}\b", "#h"),
    (r"\b\d+\s*bytes?\b", "#b"),
    (r"\b\d+(?:\.\d+)?\s*(?:ms|s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?)\b", "#s"),
))
# Temp names by context and template: the entry right under a temp root (``/tmp``, ``/var/tmp``,
# ``/private/tmp``, macOS ``$TMPDIR`` ``/var/folders/*/*/T``) is masked only when it is Python's
# ``tempfile`` name (``tmp`` + 8 of ``[a-z0-9_]``; a dot-led ``suffix=`` such as ``.tar.gz`` is kept) or bare
# ``mktemp``'s ``tmp.XXXXXXXXXX``.
# A named template (``worktree.XXXXXX``) is not guessed at: its random part looks like a stable name
# (``report.2024q1``), and one extra alert per run is the safe error. Linear on any error length.
# no-tmp: ok — matches temp roots in error text; writes nothing there
_TEMP_ENTRY_RE = re.compile(r"(?<![\w.-])((?:/private)?(?:/tmp|/var/tmp|/var/folders/[^/\s]+/[^/\s]+/T)/)([^/\s:;,'\"()]+)")
_TEMP_NAME_RE = re.compile(r"tmp(?:[a-z\d_]{8}((?:\.[A-Za-z\d]{1,10})*)|\.[A-Za-z\d]{10})")


def _mask_temp_entry(match: re.Match) -> str:
    name = _TEMP_NAME_RE.fullmatch(match.group(2))
    return match.group(1) + ("#" + (name.group(1) or "") if name else match.group(2))


_lock = threading.RLock()


def _db_path() -> Path:
    """Shared cron DB path. The ``cron.executions`` override wins when installed so redirecting the
    executions ledger also redirects the incident table (they must stay in the SAME database); then
    this module's own override, then the canonical profile home."""
    for override in (_executions.EXECUTIONS_FILE, EXECUTIONS_FILE):
        if override is not None:
            return Path(override)
    return get_hermes_home().resolve() / "cron" / "executions.db"


def _connect() -> sqlite3.Connection:
    # Late imports: a scheduler daemon that outlives an on-disk upgrade already has the OLD
    # ``hermes_cli.sqlite_util`` / ``cron.jobs`` cached, so new names must be resolved at call time,
    # not at import time (the guarantee cron/ledger.py used to carry, see e24c8499).
    from cron.jobs import _ensure_cron_dir
    from hermes_cli.sqlite_util import open_db

    path = _db_path()
    _ensure_cron_dir(path.parent)
    return open_db(path, db_label="cron/executions.db", synchronous_full=True, initialize=_initialize_schema)


def _initialize_schema(conn: sqlite3.Connection) -> None:
    from hermes_cli.sqlite_util import add_column_if_missing

    conn.execute(
        """CREATE TABLE IF NOT EXISTS cron_incidents (
             id            TEXT PRIMARY KEY,
             job_id        TEXT NOT NULL,
             error_sig     TEXT NOT NULL,
             state         TEXT NOT NULL,
             failure_type  TEXT NOT NULL DEFAULT 'unknown',
             first_seen_at TEXT NOT NULL,
             last_seen_at  TEXT NOT NULL,
             acked_at      TEXT,
             alerted_at    TEXT,
             closed_at     TEXT,
             error         TEXT NOT NULL,
             output_file   TEXT
           )"""
    )
    # Ledgers created before the alert-once gate lack ``alerted_at``; add it in place.
    add_column_if_missing(conn, "cron_incidents", "alerted_at", "alerted_at TEXT")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_cron_incidents_job "
        "ON cron_incidents(job_id)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_cron_incidents_state "
        "ON cron_incidents(state)"
    )


@contextmanager
def _transaction() -> Iterator[sqlite3.Connection]:
    from hermes_cli.sqlite_util import transaction

    with _lock, transaction(_connect()) as conn:
        yield conn


def _normalize_error(error: str) -> str:
    """Strip whitespace and lowercase before signing (dedup normalization)."""
    return re.sub(r"\s+", " ", str(error or "")).strip().lower()


def _redact_error(error: str) -> str:
    """Redact secrets (best-effort; the scheduler path never fails on it) then bound the length."""
    text = str(error or "")
    try:
        from agent.redact import redact_sensitive_text

        text = redact_sensitive_text(text, force=True)  # persisted to disk: always scrub
    except Exception:
        pass
    return text[:MAX_ERROR_CHARS]


def _error_signature(job_id: str, error: str) -> str:
    """Dedup key: stable for same job + same error once per-run tokens are masked."""
    normalized = _normalize_error(_TEMP_ENTRY_RE.sub(_mask_temp_entry, str(error or "")))
    for pattern, mask in _PER_RUN_TOKENS:
        normalized = pattern.sub(mask, normalized)
    return hashlib.sha256(job_id.encode() + normalized.encode()).hexdigest()[:12]


def _incident_id(job_id: str, error_sig: str) -> str:
    return f"{job_id[:6]}_{error_sig}"


def _classify_failure_type(error: str) -> str:
    """Classify a failure from error-text keywords; ``unknown`` is the default."""
    text = _normalize_error(error)
    if not text:
        return "unknown"
    # Exhausted credits first. The provider's wording overlaps the ``rate_limit`` ("quota") and
    # ``script`` ("subscription") keywords, and xAI sends it as a 403 that reads like ``auth``.
    from cron.provider_budget import BUDGET_FAILURE_TYPE, is_provider_budget_error

    if is_provider_budget_error(text):
        return BUDGET_FAILURE_TYPE
    for kind, patterns in _FAILURE_TYPE_ORDER:
        for pattern in patterns:
            if pattern.startswith("\\b") and pattern.endswith("\\b"):
                if re.search(pattern, text):
                    return kind
            elif pattern in text:
                return kind
    return "unknown"


def upsert_incident(
    job_id: str, error: str, *, job_name: Optional[str] = None, failure_type: Optional[str] = None,
    output_file: Optional[str] = None,
) -> tuple[str, bool]:
    """Record (or refresh) the incident for ``job_id`` + ``error``; returns ``(incident_id,
    is_new)``. An existing row for the signature refreshes
    ``last_seen_at``/``error``/``output_file`` (and ``failure_type`` when the caller passes one
    explicitly: the same text can be re-read as a different kind of failure; a keyword-classified
    type is never re-derived) and keeps its state — a ``closed`` incident stays
    closed, while a ``resolved`` one (job recovered, then broke the same way again) re-opens as
    ``detected`` so the operator is alerted once more. A changed error text mints a new incident."""
    job_id = str(job_id or "")
    sig = _error_signature(job_id, error)
    stored_error = _redact_error(error)
    incident_id = _incident_id(job_id, sig)
    now = _hermes_now().isoformat()
    explicit_failure_type = failure_type
    failure_type = failure_type or _classify_failure_type(error)
    output_file = str(output_file) if output_file is not None else None

    with _transaction() as conn:
        row = conn.execute(
            "SELECT id, state FROM cron_incidents WHERE id=?", (incident_id,)
        ).fetchone()
        if row is not None:
            reopen = row["state"] == "resolved"
            conn.execute(
                """UPDATE cron_incidents
                   SET last_seen_at=?, error=?, output_file=?,
                       failure_type=COALESCE(?, failure_type),
                       state=CASE WHEN state='resolved' THEN 'detected' ELSE state END,
                       alerted_at=CASE WHEN state='resolved' THEN NULL ELSE alerted_at END,
                       closed_at=CASE WHEN state='resolved' THEN NULL ELSE closed_at END
                   WHERE id=?""",
                (now, stored_error, output_file, explicit_failure_type, incident_id),
            )
            return incident_id, reopen
        conn.execute(
            """INSERT INTO cron_incidents
               (id, job_id, error_sig, state, failure_type,
                first_seen_at, last_seen_at, error, output_file)
               VALUES (?, ?, ?, 'detected', ?, ?, ?, ?, ?)""",
            (incident_id, job_id, sig, failure_type, now, now,
             stored_error, output_file),
        )
        return incident_id, True


def set_incident_state(incident_id: str, state: str) -> bool:
    """Transition an incident's lifecycle state; return whether it changed. ``closed`` is terminal
    for that signature (re-open happens by a changed error minting a NEW incident). Unknown states
    are rejected (no-op, ``False``). ``alerted`` also stamps ``alerted_at`` — every time, so the
    cooldown reminder (see ``cron.scheduler._upsert_incident_for_failure``) restarts its window."""
    if state not in INCIDENT_STATES:
        return False
    now = _hermes_now().isoformat()
    with _transaction() as conn:
        row = conn.execute(
            "SELECT state FROM cron_incidents WHERE id=?", (incident_id,)
        ).fetchone()
        if row is None or row["state"] == "closed":
            return False
        if state == "alerted":
            if row["state"] == "resolved":  # a late delivery mark never re-opens a resolved one
                return False
            conn.execute(
                "UPDATE cron_incidents SET state='alerted', alerted_at=? WHERE id=?",
                (now, incident_id),
            )
            return True
        if row["state"] == state:
            return False
        if state == "closed":
            conn.execute(
                """UPDATE cron_incidents
                   SET state='closed', closed_at=?, acked_at=?
                   WHERE id=? AND state != 'closed'""",
                (now, now, incident_id),
            )
        else:
            conn.execute(
                "UPDATE cron_incidents SET state=? WHERE id=?",
                (state, incident_id),
            )
        return True


def ack_incident(incident_id: str) -> bool:
    """Acknowledge (close) an incident; ``False`` when missing or already closed."""
    return set_incident_state(incident_id, "closed")


def close_incidents_for_recovered_job(job_id: str) -> int:
    """Mark every open incident for ``job_id`` ``resolved`` after a successful run; returns how many.
    Without this the ledger only ever grows: a one-off failure (a config drift skip, a provider
    outage) stayed ``detected``/``alerted`` forever after the job recovered, so ``hermes cron
    incidents`` showed dozens of "open" incidents for jobs that had been green for weeks (32 of 32 on
    one install). ``resolved`` is distinct from the operator's ``closed`` on purpose: a repeat of the
    same error re-opens a resolved incident and alerts again (see ``upsert_incident``), whereas
    ``closed`` keeps that signature silent."""
    now = _hermes_now().isoformat()
    with _transaction() as conn:
        cursor = conn.execute(
            """UPDATE cron_incidents SET state='resolved', closed_at=?
               WHERE job_id=? AND state IN ('detected', 'alerted')""",
            (now, str(job_id or "")),
        )
        return int(cursor.rowcount or 0)


def resolve_incidents_if_stopped(job_id: str) -> None:
    """A paused, disabled or removed job never runs green again, so resolve its open incidents now
    (an operator's ``closed`` ack stays). ``pause_job``/``remove_job`` call it, and so does every
    failing run right after recording its incident, which covers an auto-pause or a pause landing
    while the run was in flight. Best-effort: errors log at debug."""
    try:
        from cron.jobs import get_job

        job = get_job(job_id)
        if job is None or not job.get("enabled", True):
            close_incidents_for_recovered_job(job_id)
    except Exception:
        logger.debug("Failed to resolve incidents for stopped job %s", job_id, exc_info=True)


def count_alerted_incidents(job_id: str) -> int:
    """How many of ``job_id``'s open incidents already pinged the operator (``alerted``). A
    ledger query for operators and tests; there is no recovery notice to gate (a green run only
    resolves the incidents, see ``close_incidents_for_recovered_job``)."""
    with _transaction() as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM cron_incidents WHERE job_id=? AND state='alerted'",
            (str(job_id or ""),),
        ).fetchone()
    return int(row[0] or 0) if row else 0


def _state_filter(state: Optional[str]) -> tuple[str, tuple]:
    return ("", ()) if state is None else (" WHERE state=?", (state,))


def list_incidents(state: Optional[str] = None) -> list[dict[str, Any]]:
    """Return incidents, newest-activity first, optionally filtered by state."""
    if state is not None and state not in INCIDENT_STATES:
        return []
    where, params = _state_filter(state)
    with _transaction() as conn:
        # last_seen_at carries a DST-varying offset: order by instant, not text.
        rows = conn.execute(
            "SELECT * FROM cron_incidents" + where
            + " ORDER BY julianday(last_seen_at) DESC, last_seen_at DESC, id DESC",
            params,
        ).fetchall()
    return [dict(row) for row in rows]


def get_incident(incident_id: str) -> Optional[dict[str, Any]]:
    with _transaction() as conn:
        row = conn.execute(
            "SELECT * FROM cron_incidents WHERE id=?", (incident_id,)
        ).fetchone()
    return dict(row) if row is not None else None


def count_incidents(state: Optional[str] = None) -> int:
    if state is not None and state not in INCIDENT_STATES:
        return 0
    where, params = _state_filter(state)
    with _transaction() as conn:
        row = conn.execute("SELECT COUNT(*) AS n FROM cron_incidents" + where, params).fetchone()
    return int(row["n"]) if row is not None else 0
