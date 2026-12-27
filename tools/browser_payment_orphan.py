"""dlz: browser control's record of each card-payment lock is the one record of what happened in it. Hermes reports
to it and decides by it; it keeps no copy of its own (control-v1 ``cdp_methods``, the browser service).

- **Report.** The claim says ``notes: true``. Before every press (Pay-like or not) Hermes notes it on the lock's
  native connection (:func:`note` ``press``, ``browser_payment_return.before_press``): no acknowledgement, no press.
  A detected order notes ``ordered``, payment_done's confirmation ``settled``.
- **Decide** (:func:`verdict`, the one rule): a lock (or an ended lock's row) whose order confirmation was read is
  ``settled``; one with no press, presses known, no order and no human take of the slot asks nothing (``clean``);
  anything else asks the owner whether the order went through.
- **An orphaned lock** (locked, no native connection: a restart or a lost socket ended Hermes' socket and its adoption
  ticket with it; never adopted without a ticket): clean or settled, Hermes closes its owning tabs (``Hermes.closePaymentSurface``),
  waits, bounded, for control's watcher to release the slot and answers the ended row (``Hermes.answerPaymentLock``):
  clean, the agent fills again; settled, the answer says that purchase is done (``payment_lock_settled``: the same task
  never buys it again; another session's may be the owner's same request, so she asks him before any new purchase).
  Otherwise nothing is closed: the agent asks the owner and, after either answer, calls payment_close (:func:`close`),
  which closes it the same way whatever was pressed.
- **Ended rows** (control's watcher, its own clear after the payment hold, an operator, the board): the slot's next
  payment call answers those that ask nothing and goes on (a settled one: once, with the purchase-done text). One
  that asks is put to the owner once per process (the first payment call after it is refused with the question;
  :func:`asked` also holds an orphaned lock's own question and payment_close's note), then never blocks: the slot's
  next card names it (``browser_payment_return.observe``) and the owner's tap answers exactly the rows that card
  named (``browser_payment_return.answered``). Rows are read one by one: one Hermes cannot read asks, the rest is read.
- **Fail closed.** Control does not answer: nothing is closed or pressed, the agent retries (no owner step). Control
  refuses to close the lock, an older control (the method refused) or a record Hermes cannot read: the owner is
  asked, never "go on as before"."""

from __future__ import annotations

import logging
import math
import time
from typing import Any, Optional

from tools import browser_payment_surface as surface
from tools.browser_payment_card_values import window_key

logger = logging.getLogger("tools.browser_payment_surface")

OWNER_METHOD = "Hermes.paymentSurfaceOwner"
CLOSE_METHOD = "Hermes.closePaymentSurface"
NOTE_METHOD = "Hermes.notePayment"
ANSWER_METHOD = "Hermes.answerPaymentLock"
_CALL_TIMEOUT_S = 5.0
_NOTE_TIMEOUT_S = 4.0  # inside payment_click's budget: a note that does not come back refuses the press
_RELEASE_WAIT_S = 10.0  # control's watcher proves the tabs destroyed within about a second
_RELEASE_POLL_S = 0.5
_monotonic = time.monotonic  # tests stub the clock and the wait
_sleep = time.sleep

CLOSED = "payment_lock_closed"
ORPHANED = "payment_lock_orphaned"
UNANSWERED = "payment_lock_unanswered"
SETTLED = "payment_lock_settled"
_CLOSED_TEXT = (
    "This browser held a card-payment lock whose Hermes connection was gone, and browser control's "
    "record of it shows no press and no order, so Hermes closed that payment tab and browser control released the "
    "browser. Nothing was pressed. Open the checkout again, go on to the step where the card form shows and fill.")
_CLOSING_TEXT = (
    "This browser held a card-payment lock whose Hermes connection was gone, with no press and no order in it, so "
    "Hermes closed that payment tab; browser control has not confirmed the release yet. Nothing was pressed. Retry "
    "this call in a moment.")
_SETTLED = (
    "This browser held a card-payment lock of yours whose order confirmation was already read: that purchase is done. "
    "Hermes closed that payment tab. Do not buy it again; tell the owner it is done if you have not.")
_SETTLED_OTHER = (  # another session's settled lock: it may be the same purchase asked again in a new session
    "This browser held the card-payment lock of an earlier purchase by another of the agent's sessions, whose order "
    "confirmation was already read, so that purchase is done. Hermes closed that payment tab. If the owner's request "
    "may be that same purchase (he asked for it before, or its result never reached him), do not buy it again: tell "
    "him it is done and ask him before any new purchase. Only a different purchase goes on.")
_RETRY_NOW = " Browser control released the browser: retry the call you wanted."
_RETRY_SOON = " Browser control has not confirmed the release yet: retry the call you wanted in a moment."
_SETTLED_NOTE = ("The payment tab of a lock of yours whose Hermes connection was gone was closed: its order "
                 "confirmation was already read, so that purchase is done. Do not buy it again; tell the owner it is "
                 "done if you have not.")
_SETTLED_OTHER_NOTE = _SETTLED_OTHER + " For a different purchase, retry the call you wanted."
_ON_ANSWER = (  # either answer ends the earlier payment; only "it did not" leads to a new purchase
    "If he says it went through, do not buy it again: tell him it is done. If he says it did not, open the checkout "
    "again, go on to the step where the card form shows and fill.")
_ASK_TEXT = (
    "This browser holds a card-payment lock left by an earlier payment whose Hermes connection is gone, and "
    "something was pressed or an order detected in it, or the owner had its tab (or Hermes cannot tell). Press "
    "nothing, do not fill the card again and do not buy again: ask the owner in chat whether that order went "
    "through. After his answer, whichever it is, call browser_vault payment_close (it closes that payment tab and "
    "browser control then releases the browser). " + _ON_ANSWER)
_ENDED_ASK_TEXT = (  # an ended row that asks (control cleared the lock, or the owner left it): the slot is free
    "An earlier card payment on this browser ended without Hermes (browser control cleared its lock), and something "
    "was pressed or an order detected in it, or the owner had its tab (or Hermes cannot tell). Press nothing, do "
    "not fill the card again and do not buy again yet: ask the owner in chat whether that order went through. "
    + _ON_ANSWER + " The card of a new checkout names that earlier payment, and his tap on it answers it.")
_REFUSED_TEXT = (  # control answered the close with a refusal (a person has the browser, it is changing hands, ...)
    "Browser control refused to close this browser's card-payment lock (the owner may have the browser, or it is "
    "changing hands), so nothing was closed, filled or pressed. Do not fill the card again and do not buy again: tell "
    "the owner the lock could not be closed and ask him in chat whether that earlier order went through. Call "
    "browser_vault payment_close again after his answer.")
_REFUSED_CLEAN_TEXT = (  # the same refusal on a lock with no press and no order (or a settled one): no order to ask about
    "Browser control refused to close this browser's card-payment lock (the owner may have the browser, or it is "
    "changing hands), so nothing was closed, filled or pressed. Nothing was pressed in that lock and no order was "
    "detected in it (or its purchase is done), so there is no order to ask the owner about. Retry this call in a "
    "moment; if control keeps refusing, tell the owner the browser's lock could not be closed.")
_OLD_TEXT = (  # an older browser control or a record Hermes cannot read: nothing says an earlier payment is answered
    "Browser control did not give Hermes a record it can read of the card payments on this browser (it may be an "
    "older browser control), so Hermes cannot tell whether an earlier payment here was pressed or went through. Press "
    "nothing, do not fill a card and do not buy: ask the owner in chat whether an earlier order on this browser went "
    "through, and tell him card payments here wait until browser control is updated.")
_ANSWERED_NOTE = (
    "The earlier payment's lock is closed. If you have not asked the owner yet whether that order went through, ask "
    "him now and wait for his answer. " + _ON_ANSWER)
_CLEAN_CLOSE_NOTE = ("The payment tab of a lock whose Hermes connection was gone was closed without a confirmation; "
                     "nothing was pressed in it. Open the checkout again and fill.")
_UNANSWERED_TEXT = (
    "Browser control did not answer about this browser's card-payment lock, so nothing was read, closed or pressed. "
    "Retry this call in a moment.")

# Hermes.paymentSurfaceOwner: the facts of the current lock and of each unanswered ended row (counts and flags only)
_FACTS = {"own": bool, "presses": int, "known": bool, "ordered": bool, "settled": bool, "human_had": bool,
          "asks": bool, "closes": int}
_LOCK_KEYS = {"locked", "native_connected", "claimed_at", "ended", *_FACTS}
_ROW_KEYS = {"claimed_at", "ended_by", "ended_at", *_FACTS}
# a row Hermes cannot read: it asks, whatever it was (control writes ``claimed_at`` 0 for one that did not read back)
_UNREAD = {"own": False, "presses": 0, "known": False, "ordered": False, "settled": False, "human_had": False,
           "asks": True, "closes": 0, "ended_by": "", "ended_at": 0.0}
# the locks (slot, ``claimed_at``) whose question this process already put to the owner (:func:`asked`). Memory only: a
# restart asks once more (more, never fewer).
_ASKED: set = set()


def asked(sup: Any, *claimed_at: Any) -> None:
    """The owner is asked about these locks (``claimed_at``) of ``sup``'s slot: an orphaned lock's question, an ended
    row's (:func:`_ended`), or the note of payment_close on a lock this process held that asks. Their rows, once
    ended, are not put to him again by the slot's next payment call: his card names them and his tap answers them."""
    _ASKED.update((window_key(sup), at) for at in claimed_at)


def stamp(value: Any) -> bool:
    """A lock's key as control sends it: a positive finite number of seconds (``claimed_at``)."""
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _facts_ok(rec: dict) -> bool:
    return all(type(rec[k]) is t and (t is bool or rec[k] >= 0) for k, t in _FACTS.items())


def _row(row: Any) -> dict:
    """One ended row as the contract's keys and types, a key control adds later left out; a row that is not that
    asks (:data:`_UNREAD`), keeping its ``claimed_at`` when that is a number, so a tap can still answer it."""
    if (isinstance(row, dict) and _ROW_KEYS <= set(row) and _facts_ok(row) and stamp(row["claimed_at"])
            and isinstance(row["ended_by"], str) and type(row["ended_at"]) in (int, float)):
        return {k: row[k] for k in _ROW_KEYS}
    at = row.get("claimed_at") if isinstance(row, dict) else None
    return {**_UNREAD, "claimed_at": float(at) if type(at) in (int, float) and math.isfinite(at) and at >= 0 else 0.0}  # ty: ignore[invalid-argument-type, unsupported-operator]


def parse(result: Any) -> Optional[dict]:
    """``Hermes.paymentSurfaceOwner``'s record, or None for any other shape: the contract's keys and types (a key
    control adds later is left out); a locked slot names its lock's ``claimed_at``, an unlocked one 0. The current
    lock must read; each ended row is read on its own (:func:`_row`)."""
    if not (isinstance(result, dict) and _LOCK_KEYS <= set(result) and _facts_ok(result)
            and all(type(result[k]) is bool for k in ("locked", "native_connected"))
            and isinstance(result["ended"], list)):
        return None
    if not (stamp(result["claimed_at"]) if result["locked"] else result["claimed_at"] == 0):
        return None
    return {**{k: result[k] for k in _LOCK_KEYS}, "ended": [_row(row) for row in result["ended"]]}


def verdict(rec: dict) -> str:
    """The one rule over a lock's facts (the current lock's or an ended row's): ``"settled"`` (its confirmation was
    read), ``"clean"`` (no press, presses known, no order, no human take: it asks nothing) or ``"ask"``.
    Control's own ``asks`` counts too: either one asking asks."""
    if rec["settled"]:
        return "settled"
    asks = rec["asks"] or rec["presses"] > 0 or not rec["known"] or rec["ordered"] or rec["human_had"]
    return "ask" if asks else "clean"


def _call(sup: Any, method: str, params: Optional[dict] = None) -> Any:
    """``method`` on ``sup``'s socket (tool thread): its result, ``"old"`` when control answered with an error (an
    older control's ``cdp_method_blocked``, a refusal), or None when nothing came back (a timeout, the socket gone)."""
    try:
        reply = surface._wait(sup._cdp(method, params or {}, timeout=_CALL_TIMEOUT_S), sup._loop,
                              timeout=_CALL_TIMEOUT_S + 2)
    except Exception as exc:  # health: allow BLE001 -- fixed type only; an error reply is control's answer
        return "old" if str(exc).startswith("CDP error on id=") else None
    return reply.get("result") if isinstance(reply, dict) else "old"


def read(sup: Any) -> Any:
    """Control's record for ``sup``'s slot (:func:`parse`), ``"old"`` (an error reply or another shape: an older
    control, a record Hermes cannot read) or None (no answer)."""
    result = _call(sup, OWNER_METHOD)
    if result is None or result == "old":
        return result
    return parse(result) or "old"


def answer(sup: Any, claimed_at: Any) -> bool:
    """``Hermes.answerPaymentLock`` for the lock ``claimed_at`` on ``sup``'s socket (tool thread): True once control
    confirmed it (its question is answered: an ended row is deleted). A refusal or no answer leaves the row, so a
    later call or card meets it again (more, never fewer)."""
    result = _call(sup, ANSWER_METHOD, {"claimed_at": claimed_at})
    done = result == {"answered": True, "claimed_at": claimed_at}
    if not done:
        logger.info("payment lock record not answered (control refused or did not answer)")
    return done


async def note(sup: Any, claimed_at: Any, kind: str) -> bool:
    """``Hermes.notePayment {kind, claimed_at}`` on ``sup``'s socket (loop side): True once control confirmed it
    stored the note on that lock (only the lock's native connection may note). Anything else is False (logged)."""
    if not stamp(claimed_at):
        return False
    try:
        reply = await sup._cdp(NOTE_METHOD, {"kind": kind, "claimed_at": claimed_at}, timeout=_NOTE_TIMEOUT_S)
    except Exception as exc:  # health: allow BLE001 -- not recorded: the caller refuses (a press) or asks later
        logger.warning("payment lock %s note not recorded (%s)", kind, type(exc).__name__)
        return False
    result = reply.get("result") if isinstance(reply, dict) else None
    if isinstance(result, dict) and result.get("noted") == kind and result.get("claimed_at") == claimed_at:
        return True
    logger.warning("payment lock %s note not confirmed by control", kind)
    return False


def needed(sup: Any) -> bool:
    """Whether a payment call on ``sup`` reads control's record first: on a managed browser, unless this process holds
    a live lock record on ``sup``'s socket, a record of the task waits to be taken back with its ticket, or another
    supervisor of the task holds one that may still be parked (the task's next supervisor adopts it)."""
    from tools import browser_payment_return as ret

    if not surface._managed():
        return False
    task = getattr(sup, "task_id", None)
    with surface._LOCK:
        if task in ret._PARKED or any(
                s is not sup and getattr(s, "task_id", None) == task and g.ticket and not g.native_lost
                for s, g in list(surface._GENS.items()) if s in surface._HELD):
            return False
        gen = surface._GENS.get(sup) if sup in surface._HELD else None
        if gen is not None and gen.owned is not None:
            return gen.native_lost or gen.ws is not getattr(sup, "_ws", None)
    return True


def meet(sup: Any) -> Optional[dict]:
    """The answer a payment call gives instead of going on, or None to go on (also when :func:`needed` says control
    need not be read, and for a lock with a live native connection: whose it is is told as before). See the module
    docstring."""
    if not needed(sup):
        return None
    rec = read(sup)
    if rec is None:
        return surface._refusal(UNANSWERED, _UNANSWERED_TEXT)
    if rec == "old":
        return surface._refusal(ORPHANED, _OLD_TEXT)
    if not rec["locked"]:
        return _ended(sup, rec, ask=True)
    if rec["native_connected"]:
        return None
    found = verdict(rec)
    if found == "ask":
        logger.warning("payment lock orphaned with a press, an order or a human take (or unknown): the owner is asked")
        asked(sup, rec["claimed_at"])
        return surface._refusal(ORPHANED, _ASK_TEXT)
    closed, released = _close(sup, rec)
    if not closed:
        return _not_closed(closed, found)
    if released:
        _ended(sup, read(sup))  # its row (and any other that asks nothing) is answered; the text below says it
    if found == "settled":
        text = _SETTLED if rec["own"] else _SETTLED_OTHER
        return surface._refusal(SETTLED, text + (_RETRY_NOW if released else _RETRY_SOON))
    return surface._refusal(CLOSED, _CLOSED_TEXT if released else _CLOSING_TEXT)


def _ended(sup: Any, rec: Any, ask: bool = False) -> Optional[dict]:
    """``sup``'s slot is unlocked (``rec``: control's record, or not one when unread): its ended rows that ask nothing
    are answered, and the call goes on (None), unless one was settled: then once ``payment_lock_settled`` (the row is
    answered only after it was read here, so a call that never returned leaves it for the next). Rows that ask stay
    for the slot's next card; with ``ask`` (the call that would go on to a fill) one this process has not put to the
    owner yet is: once ``payment_lock_orphaned`` with the question, and a later call goes on."""
    if not isinstance(rec, dict):
        return None
    settled, unasked = [], []
    for row in rec["ended"]:
        found = verdict(row)
        if found != "ask":
            answer(sup, row["claimed_at"])
        if found == "settled":
            settled.append(row)
        if found == "ask" and (window_key(sup), row["claimed_at"]) not in _ASKED:
            unasked.append(row)
    if settled:
        own = any(row["own"] for row in settled)
        return surface._refusal(SETTLED, (_SETTLED if own else _SETTLED_OTHER) + _RETRY_NOW)
    if unasked and ask:
        logger.warning("ended payment lock with a press, an order or a human take (or unknown): the owner is asked")
        asked(sup, *(row["claimed_at"] for row in unasked))
        return surface._refusal(ORPHANED, _ENDED_ASK_TEXT)
    return None


def _close(sup: Any, rec: dict) -> tuple:
    """``Hermes.closePaymentSurface`` on ``sup``'s socket, then a bounded wait for control's release (its watcher's
    proof): ``(tabs Chrome closed, released)``. Nothing closed: the count is 0 when control refused (an error reply,
    or one that closed nothing: a person has the browser, it is changing hands: ``human_had``) and None when retrying
    is the way (no answer, or the lock's tabs were closed before, ``closes`` rows: it only waits for its release)."""
    result = _call(sup, CLOSE_METHOD)
    closed = len(result["closed"]) if isinstance(result, dict) and isinstance(result.get("closed"), list) else 0
    if not closed:
        refused = result == "old" or (result is not None and (not rec["closes"] or rec["human_had"]))
        logger.info("orphaned payment lock not closed (control %s)", "refused" if refused else "did not answer")
        return (0 if refused else None), False
    deadline = _monotonic() + _RELEASE_WAIT_S
    while surface.lock_status(sup) != "unlocked":
        if _monotonic() >= deadline:
            logger.info("orphaned payment lock closed (%d tabs); release not yet confirmed", closed)
            return closed, False
        _sleep(_RELEASE_POLL_S)
    logger.warning("orphaned payment lock closed (%d tabs) and released", closed)
    return closed, True


def _not_closed(closed: Optional[int], found: str) -> dict:
    """What a close that closed nothing answers: retry, no owner step (None) or control refused (0: nothing is closed
    from here; the owner is asked whether the order went through only when ``found`` (:func:`verdict`) says it may
    have, else to retry: a clean or settled lock has no order to ask about)."""
    if closed is None:
        return surface._refusal(UNANSWERED, _UNANSWERED_TEXT)
    return surface._refusal(*((ORPHANED, _REFUSED_TEXT) if found == "ask" else (UNANSWERED, _REFUSED_CLEAN_TEXT)))


def close(sup: Any) -> Optional[dict]:
    """payment_close on an orphaned lock (after the owner's answer when he was asked): the lock's owning tabs closed
    with ``Hermes.closePaymentSurface``, whatever was pressed in it, and the release awaited as above; a row that asks
    nothing is answered, one that asks is named on the slot's next card. None when there is no orphaned lock (an
    unlocked slot, a live lock, an older control): payment_close closes as before."""
    if not needed(sup):
        return None
    rec = read(sup)
    if rec is None:
        return {**surface._refusal(UNANSWERED, _UNANSWERED_TEXT), "closed_tabs": 0, "lock_released": False}
    if rec == "old" or not rec["locked"] or rec["native_connected"]:
        return None
    found = verdict(rec)
    closed, released = _close(sup, rec)
    if not closed:
        return {**_not_closed(closed, found), "closed_tabs": 0, "lock_released": False}
    if released and found != "ask":
        _ended(sup, read(sup))
    text = (_ANSWERED_NOTE if found == "ask" else _CLEAN_CLOSE_NOTE if found == "clean"
            else _SETTLED_NOTE if rec["own"] else _SETTLED_OTHER_NOTE)
    return {"success": True, "closed_tabs": closed, "lock_released": released, "note": text}
