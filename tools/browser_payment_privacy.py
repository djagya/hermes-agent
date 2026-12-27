"""Capture guard after native card ingress.

A card fill marks the surface it wrote into. In managed browser-control mode
that surface is the leased slot, an isolated Chrome container named by
control; elsewhere it is the whole profile. ``browser_exec`` checks the slot
its own lease resolved to (:func:`capture_blocked_for_surface`), so a
research slot stays capturable while the payment slot does not. Tools that
cannot name an authoritative slot (built-in browser tools, raw CDP, desktop
capture) still refuse while any mark exists (:func:`payment_session_sensitive`).

Marks never clear on navigation, lease release, a new browser generation or a
gateway restart: a persistent profile, and a temporary slot restarted without
a wipe, can restore the payment tab. They persist in
``$HERMES_HOME/browser/payment-capture-guard.json``. One mark clears by itself:
a mark on a *temporary* slot that recorded control's wipe counter at fill time,
once control reports that slot with a higher counter and a different browser
generation (its profile was wiped after the fill; :func:`_prune_wiped`). Any
missing, malformed or unreachable answer keeps the mark. dlz: a slot mark of any
profile kind also clears once control reports an explicit human clear on that
slot (``GET /v1/capture-guard`` ``human_clear``, the slots-board button) later
than the mark, with control's own flag off (D2-A); control records only a
Serve/Access principal there, never a controller-key caller. Every other mark
is cleared only by an operator (``python -m tools.browser_payment_privacy clear``)
after confirming the slot's payment tab is gone. Each clear, automatic or
operator, is appended to ``payment-capture-guard.log`` beside the file. An
unreadable mark file refuses every capture.

The first mark also writes a sentinel outside the ``browser/`` directory
(``$HERMES_HOME/payment-capture-guard.sentinel``). A missing mark file while
the sentinel exists (a restore or reset that dropped ``browser/``, an ``rm``)
refuses every capture; a fresh install that never marked has neither and stays
clean. Restores and resets keep or drop both together; the operator reset is
deleting both after confirming no payment tab survives.

This prevents accidental capture through standard browser tools; arbitrary
terminal/code execution is not a containment boundary. In managed mode the
enforcement lives in browser-control: card fill first sets control's
set-only capture guard on the lease's slot (``browser_control_route.
set_capture_guard``; the fill is refused when that fails), and control's CDP
splice then refuses every capture method on that slot, whatever the code
text or token. Control clears it only on a temporary-profile wipe or by a
human. This file and :func:`_wants_capture` stay as defense in depth and
cover the unmanaged paths. Not covered anywhere: reading the card text
itself (``Runtime.evaluate`` on the provider iframe, the accessibility
tree); only the registered-value redaction limits that. Contract: monolith
``services/browser/README.md`` (Capture guard on the CDP splice).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hermes_constants import get_hermes_home

logger = logging.getLogger(__name__)

# The file is the only state, so an operator clear reaches a running gateway.
_LOCK = threading.Lock()

PROFILE_SCOPE = "profile"
SLOT_SCOPE = "slot"


def _state_path() -> Path:
    return Path(get_hermes_home()) / "browser" / "payment-capture-guard.json"


def _sentinel_path() -> Path:
    return Path(get_hermes_home()) / "payment-capture-guard.sentinel"


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _read_marks(path: Path) -> list[dict[str, Any]] | None:
    """Marks on disk; [] when there is no file, None when it cannot be trusted."""
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        # Never marked = clean; marked once and the file vanished = untrusted.
        return None if _sentinel_path().exists() else []
    except OSError:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    marks = data.get("marks") if isinstance(data, dict) else None
    if not isinstance(marks, list) or not all(isinstance(m, dict) for m in marks):
        return None
    return marks


def _write_marks(path: Path, marks: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".payment-capture-guard.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "marks": marks}, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _all_marks() -> list[dict[str, Any]] | None:
    """Marks for the current profile; None = fail closed."""
    return _read_marks(_state_path())


def mark_payment_session(task_id: str, surface: dict[str, str] | None = None) -> None:
    """Record card ingress before the write. Raises when the mark cannot be persisted.

    ``surface`` is ``{"slot_id", "browser_generation"}`` from the managed lease the
    fill used; anything less marks the whole profile.
    """
    slot_id = str((surface or {}).get("slot_id") or "").strip()
    generation = str((surface or {}).get("browser_generation") or "").strip()
    wipe_count = str((surface or {}).get("wipe_count") or "").strip()
    profile_kind = str((surface or {}).get("profile_kind") or "").strip()
    # dlz: marked_epoch (D2-A) orders the mark against control's human-clear time without the
    # ISO string's second truncation.
    mark: dict[str, Any] = {"task_id": str(task_id or ""), "marked_at": _now(), "marked_epoch": time.time()}
    if slot_id and generation:
        mark.update(scope=SLOT_SCOPE, slot_id=slot_id, browser_generation=generation)
        if profile_kind:
            mark["profile_kind"] = profile_kind
        # Control's wipe counter for a TEMPORARY slot when the card went in; only
        # a plain decimal is recorded, so a mark without it never auto-clears and
        # a persistent mark never costs a control lookup.
        if profile_kind == "temporary" and wipe_count.isdecimal() and wipe_count.isascii():
            mark["wipe_count"] = int(wipe_count)
    else:
        mark["scope"] = PROFILE_SCOPE
    with _LOCK:
        path = _state_path()
        disk = _read_marks(path)
        # An unreadable file already refuses every capture; leave it for the operator.
        if disk is None:
            raise OSError(f"payment capture guard state unreadable: {path}")
        sentinel = _sentinel_path()
        if not sentinel.exists():
            sentinel.parent.mkdir(parents=True, exist_ok=True)
            sentinel.write_text(json.dumps({"guard": str(path), "since": _now()}) + "\n", encoding="utf-8")
        _write_marks(path, disk + [mark])


def _int_field(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _wiped_since(mark: dict[str, Any], row: dict[str, Any]) -> bool:
    """Control attests this slot's temporary profile was wiped after ``mark``. Fail closed."""
    marked = _int_field(mark.get("wipe_count"))
    current = _int_field(row.get("wipe_count"))
    if marked is None or current is None or current <= marked:
        return False
    if row.get("error") or row.get("slot_id") != mark.get("slot_id") or row.get("kind") != "temporary":
        return False
    generation = str(row.get("browser_generation") or "")
    return generation != str(mark.get("browser_generation") or "")


def _mark_epoch(mark: dict[str, Any]) -> float | None:
    """When the mark was written (epoch s), rounded up when only the second-truncated ISO time is known."""
    raw = mark.get("marked_epoch")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool) and raw > 0:
        return float(raw)
    try:
        return datetime.fromisoformat(str(mark.get("marked_at") or "")).timestamp() + 1.0
    except ValueError:
        return None


def _human_cleared_since(mark: dict[str, Any], view: dict[str, Any]) -> str:
    """dlz: D2-A. The ``human:<principal>`` of a human clear control recorded on this slot after
    ``mark``, with control's own flag now off; "" otherwise (missing, malformed or older = keep)."""
    if not isinstance(view, dict) or view.get("error") or view.get("slot_id") != mark.get("slot_id"):
        return ""
    if view.get("capture_blocked") is not False:
        return ""
    clear = view.get("human_clear")
    if not isinstance(clear, dict):
        return ""
    at = clear.get("at")
    principal = str(clear.get("principal") or "").strip()
    marked = _mark_epoch(mark)
    if isinstance(at, bool) or not isinstance(at, (int, float)) or not principal or marked is None:
        return ""
    return f"human:{principal}"[:160] if float(at) > marked else ""


def _prune_wiped(marks: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
    """Drop slot marks control reports cleared since the mark: a wipe of the slot's temporary
    profile, or (D2-A) an explicit human clear on the slots board, on any profile kind.

    Asks control once per marked slot, outside the lock; any failure keeps the
    mark. The file is re-read under the lock so a mark added meanwhile stays.
    """
    if not marks or not _managed():
        return marks
    observed = _window_generations()
    wiped_candidates = {
        str(m.get("slot_id")) for m in marks
        if m.get("scope") == SLOT_SCOPE and m.get("slot_id") and m.get("profile_kind") == "temporary"
        and _int_field(m.get("wipe_count")) is not None
    }
    slots = {str(m.get("slot_id")) for m in marks if m.get("scope") == SLOT_SCOPE and m.get("slot_id")}
    if not slots:
        return marks
    try:
        from tools.browser_control_route import capture_guard_view, slot_status
    except Exception:  # health: allow BLE001 -- no control client: keep every mark
        return marks
    rows: dict[str, dict[str, Any]] = {}
    views: dict[str, dict[str, Any]] = {}
    for slot_id in sorted(slots):
        try:
            view = capture_guard_view(slot_id)
        except Exception:  # health: allow BLE001 -- control unreachable: keep the mark
            view = None
        if isinstance(view, dict):
            views[slot_id] = view
        if slot_id not in wiped_candidates:
            continue
        try:
            row = slot_status(slot_id)
        except Exception:  # health: allow BLE001 -- control unreachable: keep the mark
            continue
        if isinstance(row, dict):
            rows[slot_id] = row
    _narrow_unlocked(views, observed)
    if not rows and not views:
        return marks

    def cleared_by(mark: dict[str, Any]) -> str:
        if mark.get("scope") != SLOT_SCOPE:
            return ""
        slot_id = str(mark.get("slot_id") or "")
        row = rows.get(slot_id)
        if mark.get("profile_kind") == "temporary" and row is not None and _wiped_since(mark, row):
            return "auto:temporary-profile-wiped"
        view = views.get(slot_id)
        return _human_cleared_since(mark, view) if view is not None else ""

    def stale(mark: dict[str, Any]) -> bool:
        return bool(cleared_by(mark))

    with _LOCK:
        path = _state_path()
        disk = _read_marks(path)
        if disk is None:
            return None
        removed = [m for m in disk if stale(m)]
        if not removed:
            return disk
        kept = [m for m in disk if not stale(m)]
        _write_marks(path, kept)
        with path.with_suffix(".log").open("a", encoding="utf-8") as log:
            for slot_id in sorted({str(m.get("slot_id")) for m in removed}):
                slot_marks = [m for m in removed if str(m.get("slot_id")) == slot_id]
                entry: dict[str, Any] = {
                    "cleared_at": _now(), "slot_id": slot_id,
                    "confirmed_by": ",".join(sorted({cleared_by(m) for m in slot_marks})),
                    "marks": slot_marks,
                }
                if slot_id in rows:
                    entry["wipe_count"] = rows[slot_id].get("wipe_count")
                if slot_id in views and isinstance(views[slot_id].get("human_clear"), dict):
                    entry["human_clear_at"] = views[slot_id]["human_clear"].get("at")
                log.write(json.dumps(entry, sort_keys=True) + "\n")
    # dlz: an old mark's prune never ends a slot's exposure while another mark (the live payment's) covers it
    covered = {str(m.get("slot_id")) for m in kept if m.get("scope") == SLOT_SCOPE}
    _released_slots({str(m.get("slot_id")) for m in removed} - covered, observed)
    return kept


def _window_generations() -> dict:
    """The payment windows' generations, read before the marks: a release fenced by them leaves a window
    that a claim or a card fill touched since."""
    try:
        from agent.redact_vault import card_window_generations

        return card_window_generations()
    except Exception:  # health: allow BLE001 -- nothing observed: nothing is released
        return {}


def _surface_unlocked(view: Any, slot_id: str) -> bool:
    """Control's capture-guard view of ``slot_id`` says, in full, that no payment lock holds it:
    ``payment_surface {locked: false, tabs: [], unverified: false}``. Anything else (an error, another slot,
    a control without the field, a lock record that did not read back) is not an unlock."""
    if not isinstance(view, dict) or view.get("error") or view.get("slot_id") != slot_id:
        return False
    surface = view.get("payment_surface")
    return (isinstance(surface, dict) and surface.get("locked") is False and surface.get("tabs") == []
            and surface.get("unverified") is False)


def _narrow_unlocked(views: dict, observed: dict) -> None:
    """dlz: a slot control reports unlocked stops masking non-browser output, whoever closed the payment tab."""
    try:
        from tools.browser_payment_card_values import release_unlocked_slot

        for slot_id, view in views.items():
            if _surface_unlocked(view, slot_id):
                release_unlocked_slot(slot_id, observed)
    except Exception as exc:  # health: allow BLE001 -- window kept: more masking, never less
        logger.info("payment window not narrowed (%s)", type(exc).__name__)


def reconcile_payment_windows() -> None:
    """dlz: managed mode, at every browser_exec of this profile. Each slot whose payment window still masks
    every output is looked up in control (``GET /v1/capture-guard``, the same view the marks use); one that
    control reports unlocked narrows to browser results, fenced by the generations read before the lookup. A
    payment tab closed by someone else, with no supervisor left on that slot to read its status, would
    otherwise mask the profile until the next card fill. No open window: no lookup. Any failure keeps it."""
    try:
        from tools.browser_payment_card_values import unreleased_slots

        slots = unreleased_slots()
        if not slots or not _managed():
            return
        from tools.browser_control_route import capture_guard_view

        observed = _window_generations()
        _narrow_unlocked({slot_id: capture_guard_view(slot_id) for slot_id in slots}, observed)
    except Exception as exc:  # health: allow BLE001 -- window kept: more masking, never less
        logger.info("payment windows not reconciled (%s)", type(exc).__name__)


def _released_slots(slot_ids: set, observed: dict) -> None:
    """dlz: a cleared mark ends its slot's payment exposure: the card values kept for it go too."""
    try:
        from tools.browser_payment_card_values import release_slot

        for slot_id in slot_ids:
            release_slot(slot_id, observed)
    except Exception as exc:  # health: allow BLE001 -- values kept: more masking, never less
        logger.info("payment card values not released (%s)", type(exc).__name__)


def payment_session_sensitive(task_id: str | None) -> bool:
    """Profile-wide answer for tools that cannot name an authoritative slot."""
    with _LOCK:
        marks = _all_marks()
    marks = _prune_wiped(marks)
    return marks is None or bool(marks)


def slot_has_mark(slot_id: str) -> bool:
    """Raw, local answer (no control lookup): any mark that covers ``slot_id``.
    An unreadable file or a profile-wide mark answer True; a missing slot id, any mark at all."""
    with _LOCK:
        marks = _all_marks()
    if marks is None:
        return True
    if not str(slot_id or "").strip():
        return bool(marks)
    return any(m.get("scope") != SLOT_SCOPE or m.get("slot_id") in (None, "", slot_id) for m in marks)


def capture_blocked_for_surface(slot_id: str, browser_generation: str) -> bool:
    """Whether a capture in the managed slot ``slot_id`` must be refused.

    The slot and generation must come from the lease control granted for this
    call. A missing identity, an unreadable mark file, a profile-wide mark or
    any mark on the same slot (whatever its generation) refuses.
    """
    if not str(slot_id or "").strip() or not str(browser_generation or "").strip():
        return payment_session_sensitive(None)
    with _LOCK:
        marks = _all_marks()
    marks = _prune_wiped(marks)
    if marks is None:
        return True
    return any(m.get("scope") != SLOT_SCOPE or m.get("slot_id") in (None, "", slot_id) for m in marks)


def clear_payment_surface(slot_id: str, *, confirmed_by: str) -> int:
    """Operator-only: drop the marks for ``slot_id`` (``profile`` = profile-wide marks).

    Returns the number of marks removed and appends an audit line to the log.
    """
    if not str(confirmed_by or "").strip():
        raise ValueError("confirmed_by is required")
    observed = _window_generations()
    with _LOCK:
        path = _state_path()
        disk = _read_marks(path)
        if disk is None:
            raise OSError(f"payment capture guard state unreadable: {path}")

        def keep(mark: dict[str, Any]) -> bool:
            if slot_id == PROFILE_SCOPE:
                return mark.get("scope") == SLOT_SCOPE
            return mark.get("slot_id") != slot_id

        kept = [m for m in disk if keep(m)]
        removed = [m for m in disk if not keep(m)]
        _write_marks(path, kept)
        with path.with_suffix(".log").open("a", encoding="utf-8") as log:
            log.write(json.dumps({"cleared_at": _now(), "slot_id": slot_id,
                                  "confirmed_by": confirmed_by, "marks": removed}, sort_keys=True) + "\n")
    _released_slots({str(m.get("slot_id") or "") for m in removed} | ({slot_id} if slot_id != PROFILE_SCOPE else set()),
                    observed)
    return len(removed)


def reset_guard(*, confirmed_by: str) -> None:
    """Operator-only: start an empty mark file (after a restore lost it, with the sentinel kept).
    Only after confirming no slot still shows a payment tab; audited like a clear."""
    if not str(confirmed_by or "").strip():
        raise ValueError("confirmed_by is required")
    with _LOCK:
        path = _state_path()
        _write_marks(path, [])
        with path.with_suffix(".log").open("a", encoding="utf-8") as log:
            log.write(json.dumps({"cleared_at": _now(), "slot_id": "*reset*", "confirmed_by": confirmed_by,
                                  "marks": []}, sort_keys=True) + "\n")


# "ux_capture" is the browser_exec capture helper namespace (tools/browser_capture.py);
# "recorder" / "bh_record" reach the harness's own per-action recorder and its env switch.
_CAPTURE_TOKENS = ("screenshot", "printtopdf", "screencast", "recording", "ux_capture", "recorder", "bh_record")


def _wants_capture(code: str) -> bool:
    lowered = (code or "").lower()
    return any(token in lowered for token in _CAPTURE_TOKENS)


def _managed() -> bool:
    from tools.browser_control_route import is_managed

    return is_managed()


def exec_capture_refusal(code: str, task_id: str | None) -> str | None:
    """browser_exec, before routing: the profile-wide refusal outside managed mode."""
    if _wants_capture(code) and not _managed() and payment_session_sensitive(task_id):
        return json.dumps(screenshot_refusal())
    return None


def exec_slot_capture_refusal(code: str, env: dict[str, str]) -> str | None:
    """browser_exec, after routing: refuse a capture on the managed slot this call was granted."""
    if not _wants_capture(code) or not _managed():
        return None
    slot_id = str(env.get("HERMES_BROWSER_SLOT_ID") or "")
    generation = str(env.get("HERMES_BROWSER_GENERATION") or "")
    return json.dumps(screenshot_refusal()) if capture_blocked_for_surface(slot_id, generation) else None


def screenshot_refusal() -> dict:
    return {
        "success": False,
        "error_type": "payment_screenshot_blocked",
        "error": "Screenshots/PDF/recordings are disabled on this browser after card fill. Use redacted "
        "text inspection, or capture with browser_exec in a research slot that never held the payment page. "
        "Danil can lift it with Clear payment guard on the slots board once the payment tab is closed.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tools.browser_payment_privacy",
        description="List or clear post-card-fill capture marks (operator only).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    clear = sub.add_parser("clear", help="only after confirming the slot's payment tab is gone")
    clear.add_argument("slot_id", help="managed slot id, or 'profile' for profile-wide marks")
    clear.add_argument("--confirmed-by", required=True)
    reset = sub.add_parser("reset", help="mark file lost (sentinel present): start empty, after confirming no payment tab")
    reset.add_argument("--confirmed-by", required=True)
    ns = parser.parse_args(argv)
    if ns.cmd == "reset":
        reset_guard(confirmed_by=ns.confirmed_by)
        print("payment capture guard reset to no marks")
        return 0
    if ns.cmd == "list":
        marks = _read_marks(_state_path())
        if marks is None:
            print(f"unreadable: {_state_path()}", file=sys.stderr)
            return 1
        print(json.dumps(marks, indent=2, sort_keys=True))
        return 0
    removed = clear_payment_surface(ns.slot_id, confirmed_by=ns.confirmed_by)
    print(f"removed {removed} mark(s) for {ns.slot_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
