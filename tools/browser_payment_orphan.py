"""dlz: a card-payment lock whose Hermes connection is gone (an orphaned lock) is closed through Sera's own payment
calls, never left for a person to look at.

A gateway restart ends the lock's native socket and its adoption ticket with it (memory only), so no
connection becomes native again, and control keeps the lock while the payment tab is open. The runtime tells such a
lock apart with ``Hermes.paymentSurfaceOwner`` (``native_connected`` false) and decides by the file of its claim
(``browser_payment_claims``: the slot's file whose owning tabs overlap the lock's, ``Hermes.paymentSurfaceStatus``),
never by an adoption without a ticket.

- **No Pay press, no order, presses known, the owner never had the tab** (exactly one file holds the lock's tabs;
  when control says this connection runs the claiming task, it is this task's): Hermes closes the lock's owning tabs
  with ``Hermes.closePaymentSurface`` and waits, bounded, for control's watcher to release the slot; Sera then opens
  the checkout again and fills.
- **Settled** (payment_done read its order confirmation, but the payment tab stayed open, and Hermes restarted): the
  purchase is done. The lock's tabs are closed the same way and the answer says so (``payment_lock_settled``): never
  "nothing was pressed, fill again". The same task never buys again; another session (the same purchase may be asked
  again in a new session) buys only a purchase that is surely a different one, else it tells the owner and asks.
- **Otherwise** (a Pay press, a detected order, unknown presses, the owner had the tab, no file or more than one):
  nothing is closed. Sera asks the owner whether the order went through and, after either answer, calls
  payment_close (which closes an orphaned lock the same way); she buys again only if he said it did not. The file
  stays: the slot's next card names that payment until his tap on it (``browser_payment_return.observe``).
- **Ended** (control reports the slot unlocked: its watcher, control's own clear after the payment hold, an
  operator, the board): every lock of the slot ended, so its files that ask nothing go
  (``browser_payment_claims.sweep``) and the call goes on; one that asks never blocks the slot.
- **Control does not answer**: nothing is closed or pressed; Sera retries the call (no owner step).

An older control that does not know these methods answers ``cdp_method_blocked``: everything stays as before."""

from __future__ import annotations

import logging
import time
from typing import Any, Optional

from tools import browser_payment_claims as claims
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
SETTLED = "payment_lock_settled"
_CLOSED_TEXT = (
    "This browser held a card-payment lock whose Hermes connection was gone (Hermes restarted), and Hermes' record of "
    "it shows no Pay press and no order, so Hermes closed that payment tab and browser control released the browser. "
    "Nothing was pressed. Open the checkout again, go on to the step where the card form shows and fill.")
_CLOSING_TEXT = (
    "This browser held a card-payment lock whose Hermes connection was gone, with no Pay press and no order in it, so "
    "Hermes closed that payment tab; browser control has not confirmed the release yet. Nothing was pressed. Retry "
    "this call in a moment.")
_SETTLED = (
    "This browser held a card-payment lock of yours whose Hermes connection was gone (Hermes restarted), and its "
    "order confirmation was already read: that purchase is done. Hermes closed that payment tab. Do not buy it again; "
    "tell the owner it is done if you have not.")
_SETTLED_OTHER = (  # another session's settled lock: it may be the same purchase asked again in a new session
    "This browser held the card-payment lock of an earlier purchase by another of Sera's sessions, whose Hermes "
    "connection was gone (Hermes restarted); its order confirmation was already read, so that purchase is done. "
    "Hermes closed that payment tab. If the owner's request may be that same "
    "purchase (he asked for it before, or its result never reached him), do not buy it again: tell him it is done and "
    "ask him before any new purchase. Only a different purchase goes on.")
_RETRY_NOW = " Browser control released the browser: retry the call you wanted."
_RETRY_SOON = " Browser control has not confirmed the release yet: retry the call you wanted in a moment."
_SETTLED_TEXT = _SETTLED + _RETRY_NOW
_SETTLED_CLOSING_TEXT = _SETTLED + _RETRY_SOON
_SETTLED_OTHER_TEXT = _SETTLED_OTHER + _RETRY_NOW
_SETTLED_OTHER_CLOSING_TEXT = _SETTLED_OTHER + _RETRY_SOON
_SETTLED_NOTE = ("The payment tab of a lock of yours whose Hermes connection was gone was closed: its order "
                 "confirmation was already read, so that purchase is done. Do not buy it again; tell the owner it is "
                 "done if you have not.")
_SETTLED_OTHER_NOTE = _SETTLED_OTHER + " For a different purchase, retry the call you wanted."
_ON_ANSWER = (  # D-0984 a: either answer ends the earlier payment; only "it did not" leads to a new purchase
    "If he says it went through, do not buy it again: tell him it is done. If he says it did not, open the checkout "
    "again, go on to the step where the card form shows and fill.")
_ASK_TEXT = (
    "This browser holds a card-payment lock left by an earlier payment whose Hermes connection is gone (Hermes "
    "restarted), and Pay may have been pressed or an order detected in it (or Hermes cannot tell). Press nothing, do "
    "not fill the card again and do not buy again: ask the owner in chat whether that order went through. After his "
    "answer, whichever it is, call browser_vault payment_close (it closes that payment tab and browser control then "
    "releases the browser). " + _ON_ANSWER)
_ANSWERED_NOTE = (
    "The earlier payment's lock is closed. If you have not asked the owner yet whether that order went through, ask "
    "him now and wait for his answer. " + _ON_ANSWER)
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
    """Whether a payment call on ``sup`` asks control first. Not while this process holds a live lock record on
    ``sup``'s socket; yes when control reported the slot locked by another connection, when this process's record
    lost its socket, or when ``sup``'s slot has a claim's file (any task's of the profile). Never while a record of the
    task waits to be taken back with its ticket, or another supervisor of the task holds one that may still be
    parked (the task's next supervisor adopts it)."""
    from tools.browser_payment_card_values import slot_of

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
    return task is not None and getattr(sup, "home", None) is not None and bool(claims.read(sup.home, slot_of(sup)))


def meet(sup: Any) -> Optional[dict]:
    """The answer a payment call gives instead of going on, or None to go on as before (also when :func:`needed` says
    control need not be asked). See the module docstring."""
    if not needed(sup):
        return None
    owner = _owner(sup)
    if owner == "old":
        return None
    if owner is None:
        return surface._refusal(UNANSWERED, _UNANSWERED_TEXT)
    locked, native_connected, task_match = owner
    if not locked:
        _ended(sup)
    elif not native_connected:
        return _orphan(sup, task_match)
    return None


def _owning(sup: Any) -> Optional[frozenset]:
    """The lock's owning tabs from ``Hermes.paymentSurfaceStatus`` on ``sup``'s socket; None when unread."""
    result = _call(sup, surface.STATUS_METHOD)
    state, tabs = surface.parse_lock_status(None if result in (None, "old") else result)
    return tabs if state == "locked" else None


def _verdict(sup: Any, tabs: frozenset, task_match: bool) -> str:
    """What the orphaned lock owning ``tabs`` is: ``"ask"`` (the owner is asked) unless exactly one file of the slot
    holds them (and, when control says this connection runs the claiming task, it is this task's); then ``"settled"``
    (its order confirmation was read; ``"settled_other"`` when the file is another task's), ``"ask"`` again when it
    asks, else ``"clean"``."""
    from tools.browser_payment_card_values import slot_of

    found = [rec for _name, rec in claims.read(sup.home, slot_of(sup)) if set(rec["tabs"]) & tabs]
    if len(found) != 1 or (task_match and found[0]["task"] != sup.task_id):
        return "ask"
    if found[0]["settled"]:
        return "settled" if found[0]["task"] == sup.task_id else "settled_other"
    return "ask" if claims.asks(found[0]) else "clean"


def _orphan(sup: Any, task_match: bool) -> dict:
    tabs = _owning(sup)
    if tabs is None:
        return surface._refusal(UNANSWERED, _UNANSWERED_TEXT)
    verdict = _verdict(sup, tabs, task_match)
    if verdict == "ask":
        logger.warning("payment lock orphaned with a possible Pay press or order (or unknown): the owner is asked")
        return surface._refusal(ORPHANED, _ASK_TEXT)
    closed, released = _close(sup)
    if not closed:
        return surface._refusal(UNANSWERED, _UNANSWERED_TEXT)
    if verdict == "settled":
        return surface._refusal(SETTLED, _SETTLED_TEXT if released else _SETTLED_CLOSING_TEXT)
    if verdict == "settled_other":
        return surface._refusal(SETTLED, _SETTLED_OTHER_TEXT if released else _SETTLED_OTHER_CLOSING_TEXT)
    return surface._refusal(CLOSED, _CLOSED_TEXT if released else _CLOSING_TEXT)


def _close(sup: Any) -> tuple:
    """``Hermes.closePaymentSurface`` on ``sup``'s socket, then a bounded wait for control's release (its watcher's
    proof): ``(tabs Chrome closed, released)``. The claim's file stays until a payment call sees the slot unlocked."""
    result = _call(sup, CLOSE_METHOD)
    closed = len(result["closed"]) if isinstance(result, dict) and isinstance(result.get("closed"), list) else 0
    if not closed:
        logger.info("orphaned payment lock not closed (control refused or did not answer)")
        return 0, False
    deadline = _monotonic() + _RELEASE_WAIT_S
    while surface.lock_status(sup) != "unlocked":
        if _monotonic() >= deadline:
            logger.info("orphaned payment lock closed (%d tabs); release not yet confirmed", closed)
            return closed, False
        _sleep(_RELEASE_POLL_S)
    logger.warning("orphaned payment lock closed (%d tabs) and released", closed)
    return closed, True


def _ended(sup: Any) -> None:
    """Control reports ``sup``'s slot unlocked: every lock of it ended, so its files that ask nothing go."""
    from tools.browser_payment_card_values import slot_of

    claims.sweep(sup.home, slot_of(sup))


def close(sup: Any) -> Optional[dict]:
    """payment_close on an orphaned lock (after the owner's answer when he was asked): the lock's owning tabs closed
    with ``Hermes.closePaymentSurface``, whatever was pressed in it, and the release awaited as above; its file stays
    (one that asks is named on the slot's next card). None when there is no orphaned lock (an unlocked slot, whose
    files that ask nothing go first; a live lock; an older control): payment_close closes as before."""
    if not needed(sup):
        return None
    owner = _owner(sup)
    if owner is None:
        return surface._refusal(UNANSWERED, _UNANSWERED_TEXT)
    if owner == "old" or owner[1]:
        return None
    if not owner[0]:
        _ended(sup)
        return None
    tabs = _owning(sup)
    if tabs is None:
        return {**surface._refusal(UNANSWERED, _UNANSWERED_TEXT), "closed_tabs": 0, "lock_released": False}
    verdict = _verdict(sup, tabs, owner[2])
    closed, released = _close(sup)
    if not closed:
        return {**surface._refusal(UNANSWERED, _UNANSWERED_TEXT), "closed_tabs": 0, "lock_released": False}
    return {"success": True, "closed_tabs": closed, "lock_released": released,
            "note": {"ask": _ANSWERED_NOTE, "settled": _SETTLED_NOTE,
                     "settled_other": _SETTLED_OTHER_NOTE}.get(verdict, _CLEAN_CLOSE_NOTE)}
