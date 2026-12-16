"""dlz: a card-payment lock whose Hermes connection is gone (an orphaned lock) is closed through Sera's own payment
calls, never left for a person to look at.

A gateway restart ends the lock's native socket and its adoption ticket with it (memory only), so no
connection becomes native again, and control keeps the lock while the payment tab is open. The runtime tells such a
lock apart with ``Hermes.paymentSurfaceOwner`` (``native_connected`` false) and decides by what this profile's store
knows of it: ``browser_payment_return``'s stored locks, each task's latest confirmed claim with its owning tabs, its
Pay presses (written before every press) and a detected order. A lock is matched to a stored one by its owning tabs
(``Hermes.paymentSurfaceStatus``), never adopted without a ticket.

- **No Pay press, no order, presses known** (exactly one stored lock holds the lock's tabs; when control says this
  connection runs the claiming task, it is this task's): Hermes closes the lock's owning tabs with
  ``Hermes.closePaymentSurface`` (control records a ``payment-tabs-closed`` row with the claiming task) and waits,
  bounded, for control's watcher to release the slot; Sera then opens the checkout again and fills.
- **Otherwise** (a Pay press, a detected order, unknown presses, no stored lock or more than one): nothing is
  closed. Sera asks the owner whether the order went through; only after he says it did not does she call
  payment_close (which closes an orphaned lock the same way). The asking task carries the facts as a returned payment
  (``carry_asked``), so its next checkout's card names them (another task's: as an earlier payment on this browser
  that may have pressed Pay, not as one that came back) and only his tap answers them.
- **Closed by control** (the watcher after the payment hold, a Chrome restart, an operator, another task): the task's
  next fill or payment_done finds a ``payment-tabs-closed`` row in ``GET /v1/capture-guard`` that names its stored lock
  (one of its tabs among ``targets``, whatever ``closed`` says; several rows are one event): with an unanswered Pay
  press, an order or unknown presses the owner is asked as above, else the fill goes on as a fresh one.
- **Control does not answer**: nothing is closed or pressed; Sera retries the call (no owner step).

An older control that does not know these methods answers ``cdp_method_blocked``: everything stays as before."""

from __future__ import annotations

import logging
import time
from typing import Any, Optional

from tools import browser_payment_return as ret
from tools import browser_payment_surface as surface

logger = logging.getLogger("tools.browser_payment_surface")

OWNER_METHOD = "Hermes.paymentSurfaceOwner"
CLOSE_METHOD = "Hermes.closePaymentSurface"
CLOSE_EVENT = "payment-tabs-closed"
_CALL_TIMEOUT_S = 5.0
_RELEASE_WAIT_S = 10.0  # control's watcher proves the tabs destroyed within about a second
_RELEASE_POLL_S = 0.5
_monotonic = time.monotonic  # tests stub the clock and the wait
_sleep = time.sleep

CLOSED = "payment_lock_closed"
ORPHANED = "payment_lock_orphaned"
UNANSWERED = "payment_lock_unanswered"
_CLOSED_TEXT = (
    "This browser held a card-payment lock whose Hermes connection was gone (Hermes restarted), and Hermes' record of "
    "it shows no Pay press and no order, so Hermes closed that payment tab and browser control released the browser. "
    "Nothing was pressed. Open the checkout again, go on to the step where the card form shows and fill.")
_CLOSING_TEXT = (
    "This browser held a card-payment lock whose Hermes connection was gone, with no Pay press and no order in it, so "
    "Hermes closed that payment tab; browser control has not confirmed the release yet. Nothing was pressed. Retry "
    "this call in a moment.")
_CONTROL_CLOSED_TEXT = (
    "The payment tab of this task's earlier payment was closed by browser control (its Hermes connection was gone), "
    "with no Pay press and no order in it. Nothing was pressed. Open the checkout again, go on to the step where the "
    "card form shows and fill.")
_ASK_TEXT = (
    "This browser holds a card-payment lock left by an earlier payment whose Hermes connection is gone (Hermes "
    "restarted), and Pay may have been pressed or an order detected in it (or Hermes cannot tell). Press nothing, do "
    "not fill the card again and do not buy again: ask the owner in chat whether that order went through. Only "
    "if he says it did not, call browser_vault payment_close (it closes that payment tab and browser control then "
    "releases the browser), open the checkout again, go on to the card form and fill: its card names the earlier Pay "
    "presses and his Approve on it decides.")
_CLEAN_CLOSE_NOTE = ("The payment tab of a lock whose Hermes connection was gone was closed without a confirmation; "
                     "nothing was pressed in it. Open the checkout again and fill.")
_UNANSWERED_TEXT = (
    "Browser control did not answer about this browser's card-payment lock, so nothing was read, closed or pressed. "
    "Retry this call in a moment.")


def _call(sup: Any, method: str) -> Any:
    """``method`` on ``sup``'s socket: its result, ``"old"`` when control answered with an error (an older control's
    ``cdp_method_blocked``, a refusal), or None when nothing came back (a timeout, the socket gone)."""
    try:
        reply = surface._wait(sup._cdp(method, {}, timeout=_CALL_TIMEOUT_S), sup._loop, timeout=_CALL_TIMEOUT_S + 2)
    except Exception as exc:  # health: allow BLE001 -- fixed type only; an error reply is control's answer
        return "old" if str(exc).startswith("CDP error on id=") else None
    return reply.get("result") if isinstance(reply, dict) else "old"


def _owner(sup: Any) -> Any:
    """``Hermes.paymentSurfaceOwner`` as ``(locked, native_connected, task_match)``, ``"old"`` (an error reply or
    another shape: an older control) or None (no answer)."""
    result = _call(sup, OWNER_METHOD)
    if result is None or result == "old":
        return result
    if not (isinstance(result, dict) and set(result) == {"locked", "native_connected", "task_match"}
            and all(type(v) is bool for v in result.values())):
        return "old"
    return result["locked"], result["native_connected"], result["task_match"]


def needed(sup: Any) -> bool:
    """Local state only: whether a payment call on ``sup`` asks control first. Not while this process holds a live
    lock record on ``sup``'s socket; yes when control reported the slot locked by another connection, when this
    process's record lost its socket, or when ``sup``'s task has a stored lock no live record holds. Never while a
    record of the task waits to be taken back with its ticket, or another supervisor of the task holds one that may
    still be parked (the task's next supervisor adopts it)."""
    task = getattr(sup, "task_id", None)
    with surface._LOCK:
        if task in ret._PARKED or any(
                s is not sup and getattr(s, "task_id", None) == task and g.ticket and not g.native_lost
                for s, g in list(surface._GENS.items()) if s in surface._HELD):
            return False
        gen = surface._GENS.get(sup) if sup in surface._HELD else None
        if gen is not None and gen.owned is not None:
            return gen.native_lost or gen.ws is not getattr(sup, "_ws", None)
        if gen is None and sup in surface._NOT_NATIVE:
            return True
        if getattr(sup, "task_id", None) is None or getattr(sup, "home", None) is None:
            return False
        return ret.stored_locks(sup).get(sup.task_id) is not None


def meet(sup: Any, *, fill: bool = False) -> Optional[dict]:
    """The answer a payment call (``fill``: a card fill) gives instead of going on, or None to go on as before
    (also when :func:`needed` says control need not be asked). See the module docstring."""
    if not needed(sup):
        return None
    owner = _owner(sup)
    if owner == "old":
        return None
    if owner is None:
        return surface._refusal(UNANSWERED, _UNANSWERED_TEXT)
    locked, native_connected, task_match = owner
    if locked and not native_connected:
        return _orphan(sup, task_match)
    if not locked:
        return _closed_by_control(sup, fill)
    return None


def _owning(sup: Any) -> Optional[frozenset]:
    """The lock's owning tabs from ``Hermes.paymentSurfaceStatus`` on ``sup``'s socket; None when unread."""
    result = _call(sup, surface.STATUS_METHOD)
    state, tabs = surface.parse_lock_status(None if result in (None, "old") else result)
    return tabs if state == "locked" else None


def _match(sup: Any, tabs: frozenset, task_match: bool) -> Optional[tuple]:
    """Must hold ``surface._LOCK``: ``(task, record)`` of the one stored lock holding ``tabs``, None when none or
    more than one does, or when control says this connection runs the claiming task and the stored one is another
    task's."""
    found = [(task, gen) for task, gen in ret.stored_locks(sup).items() if gen.owned and gen.owned & tabs]
    if len(found) != 1 or (task_match and found[0][0] != sup.task_id):
        return None
    return found[0]


def _orphan(sup: Any, task_match: bool) -> dict:
    tabs = _owning(sup)
    if tabs is None:
        return surface._refusal(UNANSWERED, _UNANSWERED_TEXT)
    with surface._LOCK:
        found = _match(sup, tabs, task_match)
        if found is None or ret.asks(found[1]):
            ret.carry_asked(sup, found[1] if found else None, not task_match)
            asked = True
        else:
            asked = False
    if asked:
        logger.warning("payment lock orphaned with a possible Pay press or order (or unknown): the owner is asked")
        return surface._refusal(ORPHANED, _ASK_TEXT)
    closed, released = _close(sup, *found)
    if not closed:
        return surface._refusal(UNANSWERED, _UNANSWERED_TEXT)
    return surface._refusal(CLOSED, _CLOSED_TEXT if released else _CLOSING_TEXT)


def _close(sup: Any, task: Optional[str], gen: Any) -> tuple:
    """``Hermes.closePaymentSurface`` on ``sup``'s socket, then a bounded wait for control's release (its watcher's
    proof): ``(tabs Chrome closed, released)``. A close Chrome confirmed ends ``task``'s stored lock ``gen``."""
    result = _call(sup, CLOSE_METHOD)
    closed = len(result["closed"]) if isinstance(result, dict) and isinstance(result.get("closed"), list) else 0
    if not closed:
        logger.info("orphaned payment lock not closed (control refused or did not answer)")
        return 0, False
    with surface._LOCK:
        ret.untrack(sup, task, gen)
    deadline = _monotonic() + _RELEASE_WAIT_S
    while surface.lock_status(sup) != "unlocked":
        if _monotonic() >= deadline:
            logger.info("orphaned payment lock closed (%d tabs); release not yet confirmed", closed)
            return closed, False
        _sleep(_RELEASE_POLL_S)
    logger.warning("orphaned payment lock closed (%d tabs) and released", closed)
    return closed, True


def _closed_by_control(sup: Any, fill: bool) -> Optional[dict]:
    """The slot is not locked: when ``sup``'s task has a stored lock that ended without this process ending it, a
    ``payment-tabs-closed`` row naming it means control closed it."""
    from tools.browser_control_route import capture_guard_view
    from tools.browser_payment_card_values import slot_of

    with surface._LOCK:
        gen = ret.stored_locks(sup).get(getattr(sup, "task_id", None))
    slot = slot_of(sup) if gen is not None else ""
    if not slot:
        return None
    try:
        view = capture_guard_view(slot)
    except Exception:  # health: allow BLE001 -- unread: the retry text below
        view = None
    rows = view.get("history") if isinstance(view, dict) and not view.get("error") else None
    if not isinstance(rows, list):
        return surface._refusal(UNANSWERED, _UNANSWERED_TEXT)
    named = any(isinstance(row, dict) and row.get("event") == CLOSE_EVENT and isinstance(row.get("targets"), list)
                and gen.owned & set(t for t in row["targets"] if isinstance(t, str)) for row in rows)
    with surface._LOCK:
        ret.untrack(sup, sup.task_id, gen)
        if named and ret.asks(gen):
            ret.carry_asked(sup, gen, False)
    if not named:
        return None  # it ended another way: as before
    logger.warning("payment lock of this task was closed by browser control (owner asked %s)", ret.asks(gen))
    if ret.asks(gen):
        return surface._refusal(ORPHANED, ret.RETURNED_CLOSED_ASKED)
    return None if fill else surface._refusal(CLOSED, _CONTROL_CLOSED_TEXT)


def close(sup: Any) -> Optional[dict]:
    """payment_close on an orphaned lock (after the owner's answer when he was asked): the lock's owning tabs closed
    with ``Hermes.closePaymentSurface``, whatever was pressed in it, and the release awaited as above. None when the
    lock is not orphaned (or control is older): payment_close closes as before."""
    if not needed(sup):
        return None
    owner = _owner(sup)
    if owner is None:
        return surface._refusal(UNANSWERED, _UNANSWERED_TEXT)
    if owner == "old" or not (owner[0] and not owner[1]):
        return None
    tabs = _owning(sup)
    if tabs is None:
        return {**surface._refusal(UNANSWERED, _UNANSWERED_TEXT), "closed_tabs": 0, "lock_released": False}
    with surface._LOCK:
        found = _match(sup, tabs, owner[2])
        asked = found is None or ret.asks(found[1])
        if asked:
            ret.carry_asked(sup, found[1] if found else None, not owner[2])
    closed, released = _close(sup, *(found or (None, None)))
    if not closed:
        return {**surface._refusal(UNANSWERED, _UNANSWERED_TEXT), "closed_tabs": 0, "lock_released": False}
    return {"success": True, "closed_tabs": closed, "lock_released": released,
            "note": ret.RETURNED_CLOSED_ASKED if asked else _CLEAN_CLOSE_NOTE}
