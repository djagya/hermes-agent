"""dlz: a card-payment lock whose Hermes connection is gone (an orphaned lock) is closed through Sera's own payment
calls, never left for a person to look at.

A gateway restart ends the lock's native socket and its adoption ticket with it (memory only), so no
connection becomes native again, and control keeps the lock while the payment tab is open. The runtime tells such a
lock apart with ``Hermes.paymentSurfaceOwner`` (``native_connected`` false) and decides by what this profile's store
knows of it: ``browser_payment_return``'s stored locks, each task's latest confirmed claim with its slot and owning
tabs, its Pay presses (written before every press) and a detected order. A lock is matched to a stored one by its
owning tabs (``Hermes.paymentSurfaceStatus``), never adopted without a ticket.

- **No Pay press, no order, presses known** (exactly one stored lock holds the lock's tabs; when control says this
  connection runs the claiming task, it is this task's): Hermes closes the lock's owning tabs with
  ``Hermes.closePaymentSurface`` (control records a ``payment-tabs-closed`` row with the claiming task) and waits,
  bounded, for control's watcher to release the slot; Sera then opens the checkout again and fills.
- **Otherwise** (a Pay press, a detected order, unknown presses, no stored lock or more than one): nothing is
  closed. Sera asks the owner whether the order went through and, after either answer, calls payment_close (which
  closes an orphaned lock the same way); she buys again only if he said it did not. The asking task carries the
  facts as a returned payment (``carry_asked``), so its next checkout's card names them (another task's: as an
  earlier payment on this browser that may have pressed Pay, not as one that came back) and only his tap answers
  them.
- **Ended without this process** (control closed it: its watcher after the payment hold, a Chrome restart, an
  operator, the board): the slot is unlocked and the profile's store still holds a lock of it. The stored lock is
  the evidence (control's close rows are not read): every payment call of that slot, by any task of the profile,
  meets it. One that asks stays and the owner is asked as above (the calling task carries it) until payment_close
  after his answer ends it; one that does not ask is forgotten and the call goes on.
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
_ON_ANSWER = (  # D-0984 a: either answer ends the earlier payment; only "it did not" leads to a new purchase
    "If he says it went through, do not buy it again: tell him it is done. If he says it did not, open the checkout "
    "again, go on to the step where the card form shows and fill: its card names the earlier Pay presses and his "
    "Approve on it decides.")
_ASK_TEXT = (
    "This browser holds a card-payment lock left by an earlier payment whose Hermes connection is gone (Hermes "
    "restarted), and Pay may have been pressed or an order detected in it (or Hermes cannot tell). Press nothing, do "
    "not fill the card again and do not buy again: ask the owner in chat whether that order went through. After his "
    "answer, whichever it is, call browser_vault payment_close (it closes that payment tab and browser control then "
    "releases the browser). " + _ON_ANSWER)
_ENDED_ASK_TEXT = (
    "An earlier payment on this browser (this task's, or another of Sera's tasks') lost its Hermes connection and "
    "browser control closed its payment tab without a confirmation, and Pay may have been pressed or an order "
    "detected in it (or Hermes cannot tell). Press nothing, do not fill the card and do not buy again: ask the owner "
    "in chat whether that order went through. After his answer, whichever it is, call browser_vault payment_close (it "
    "ends Hermes' record of that payment). " + _ON_ANSWER)
_ANSWERED_NOTE = (
    "The earlier payment's lock is closed and Hermes' record of it ended. If you have not asked the owner yet whether "
    "that order went through, ask him now and wait for his answer. " + _ON_ANSWER)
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
    process's record lost its socket, or when the profile's store holds a lock of ``sup``'s slot (any task's). Never
    while a record of the task waits to be taken back with its ticket, or another supervisor of the task holds one
    that may still be parked (the task's next supervisor adopts it)."""
    from tools.browser_payment_card_values import slot_of

    task, slot = getattr(sup, "task_id", None), slot_of(sup)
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
        if task is None or getattr(sup, "home", None) is None:
            return False
        return bool(slot) and any(gen.slot == slot for gen in ret.stored_locks(sup).values())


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
        return _ended(sup, fill)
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


def _ended_locks(sup: Any, forget_asked: bool) -> tuple:
    """``(asked, own)`` over the stored locks of ``sup``'s slot, which control reports unlocked: each one that asks is
    carried by ``sup``'s task (another task's named as such) and forgotten only with ``forget_asked`` (payment_close,
    after the owner's answer); every other one is forgotten. ``own``: one of them was ``sup``'s task's."""
    from tools.browser_payment_card_values import slot_of

    slot, task = slot_of(sup), getattr(sup, "task_id", None)
    asked = own = False
    if not slot or task is None:
        return asked, own
    with surface._LOCK:
        for owner, gen in ret.stored_locks(sup).items():
            if gen.slot != slot:
                continue
            own = own or owner == task
            if ret.asks(gen):
                asked = True
                ret.carry_asked(sup, gen, owner != task)
                if not forget_asked:
                    continue
            ret.untrack(sup, owner, gen)
    return asked, own


def _ended(sup: Any, fill: bool) -> Optional[dict]:
    """The slot is not locked, and the profile's store holds a lock of it: that lock ended without this process
    (control closed it). One that asks keeps asking the owner on every payment call of the slot until payment_close;
    else the call goes on (a call other than a fill of the task whose lock it was says what happened)."""
    asked, own = _ended_locks(sup, forget_asked=False)
    if asked:
        logger.warning("payment lock of this slot was closed by browser control with a possible Pay press or order "
                       "(or unknown): the owner is asked")
        return surface._refusal(ORPHANED, _ENDED_ASK_TEXT)
    return surface._refusal(CLOSED, _CONTROL_CLOSED_TEXT) if own and not fill else None


def close(sup: Any) -> Optional[dict]:
    """payment_close on an orphaned lock (after the owner's answer when he was asked): the lock's owning tabs closed
    with ``Hermes.closePaymentSurface``, whatever was pressed in it, and the release awaited as above. On an
    unlocked slot it ends the stored locks of the slot that control closed (the one way an asking one ends). None
    when there is nothing of that kind (also a live lock, or an older control): payment_close closes as before."""
    if not needed(sup):
        return None
    owner = _owner(sup)
    if owner is None:
        return surface._refusal(UNANSWERED, _UNANSWERED_TEXT)
    if owner == "old":
        return None
    if not owner[0]:
        asked = _ended_locks(sup, forget_asked=True)[0]
        return {"success": True, "closed_tabs": 0, "lock_released": True, "note": _ANSWERED_NOTE} if asked else None
    if owner[1]:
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
            "note": _ANSWERED_NOTE if asked else _CLEAN_CLOSE_NOTE}
