"""dlz (D-0878 a, owner 2026-11-24): Sera takes a card payment back after the owner took the tab and pressed
Return to Sera.

A take ends the lease the payment's supervisor dialled with: its redial is refused (403), its thread ends, and the
payment's lock record (weak-keyed by that supervisor) used to end with it; the task's next supervisor then met
"another connection's lock". Now the record has one owner at every moment and moves:

- **Ticket.** After each confirmed claim the supervisor asks control for the lock's adoption ticket
  (``Hermes.paymentSurfaceTicket``, answered on the lock's native connection only) and keeps it with the lock
  record, in memory only. It proves to control that a later connection belongs to the process that made the claim:
  model code can read a lease token, never this.
- **Park.** A supervisor that is done (stopped, or its connection is gone for good) leaves its lock record to its
  task (:func:`park`) before it leaves the registry, so a replacement always finds it.
- **Take back.** The task's next supervisor takes that record on its first dial (:func:`take_back`) and sends
  ``Hermes.adoptPaymentSurface {ticket}``. Control confirmed (this socket is now the lock's native connection) and
  the payment tab attached: the record is live on this socket, marked ``returned``, with no approval and with
  Sera's presses in the lock still counted. Anything else (no ticket, an older control, a refusal, a timeout,
  another reply, a failed attach): the record is lost for good (it stays lost on every later supervisor too), every
  payment action answers ``payment_native_lost`` and nothing is pressed.
- **Fresh approval** (D-0922 a, D-0942 a, D-0961). The record comes back without its approved total and stays
  ``returned`` until the lock ends. owner_go does not count on it until a new card fill's approval is bound, and
  until then she accepts no confirm dialog of the shop (:func:`report` gives ``next``). Before that fill's
  approval card is built, the payment tab's top document is read once (:func:`observe`: the value-free wording scan,
  bounded); the card says what it saw ("Order wording seen on the checked page", none seen, or not read), how often
  Sera already pressed Pay in this lock, and that Approve confirms the owner has not already paid. The read only
  advises: it never refuses a press and never spends the record. The owner's tap is the answer; after it Sera presses
  what the checkout needs, as on a lock that was never returned (D-0961: no step is left to the owner). A page past
  the card step (the fill finds no card fields; :func:`press_page`: the record's merchant shows the stated total and
  a Pay-like control) gets the same card in its press-only form; the tap binds the total as a fill's would.
- **Fill-only tap** (D-2156 b, 2026-12-11). A fresh card that covers only the fill (its card page shows no total; the
  approval is ``surface.FILL_ONLY``) answers the return, but not Pay, and owner_go still does not count: after a return no
  press goes out on it, not a step, link, checkbox, radio, Pay or shop confirm (``RETURNED_FILL_ONLY``). A page that
  shows the total and a Pay-like control gets the press-only card (his tap binds that total, so every press goes
  through the total check); a card page with no total ends this checkout: payment_close and a new one. Once an order
  was detected or she pressed Pay in the lock taken back (before the take back too), the owner is asked first: every
  text of that lock says so (``RETURNED_ASKED``, D-0984 a). A later
  card he does not approve (declined, unanswered, expired) voids that tap (:func:`void`): the record waits for a fresh
  approval.
- **New checkout** (D-2320 c, 2026-12-15). The task's next lock after payment_close carries the return (:func:`resume`:
  ``returned`` and ``carried``, its Pay presses, a detected order), and every press on it is refused until the owner's
  tap on its own card, which says it is a new checkout and that Approve confirms he has not already paid. That tap
  (fill-only too) makes it an ordinary lock (:func:`answered`): owner_go, steps and Pay as on any first purchase. The
  lock that was taken back stays strict.
- **Any other page** (:func:`way_out`): payment_done for an order confirmation or a bank step, else payment_close and
  a new checkout and on to its card form (``RETURNED_REFILL``); once the owner is asked, ``RETURNED_ASKED`` (D-0984 a: he is asked whether the
  order went through, and she buys again only on a new checkout after he says it did not). That the payment came
  back, Sera's Pay presses and a detected order belong to the task (``_RETURNED``): that card says them.
- **Restart**. ``_RETURNED``'s facts (Pay presses, presses known, an order detected) are also kept in
  ``browser/payment-returned.json`` under the profile home of the tool call that made the supervisor (``sup.home``;
  one gateway process may serve several profiles, and the supervisor's own thread binds none), written on every
  change (:func:`_save`), so a gateway restart between a take back or payment_close and the task's next checkout
  does not forget them (the task id is the session's). A store that cannot be read fails closed (:func:`_carry`):
  every task of that home gets a next lock that carries a return with unknown presses until its carry ends (his tap
  on a new checkout's card, payment_done). The unreadable file is linked aside (mode 0600) and replaced by a
  store that says ``unread`` with the tasks whose carry ended since, so every later process fails closed the same way;
  when that write fails the original stays and fails closed again.
- **Every lock** (one that never came back too) also has the file of its claim (``browser_payment_claims``): its
  Pay presses (each written before it goes out), a detected order, that the owner had its tab (:func:`park` after
  the lease ended) and its confirmation (:func:`settle`). A lock whose Hermes connection is gone is decided by it
  (``browser_payment_orphan``), and once such a lock ended the slot's next card names it (:func:`observe`) until his
  tap on that card (:func:`answered`).

The same holds when the supervisor was replaced for another reason while the lock held (the texts say so).
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Optional

from tools import browser_payment_claims as claims
from tools import browser_payment_surface as surface

logger = logging.getLogger("tools.browser_payment_surface")

# control-v1 additions (monolith services/browser): an older control answers both ``cdp_method_blocked``.
TICKET_METHOD = "Hermes.paymentSurfaceTicket"
ADOPT_METHOD = "Hermes.adoptPaymentSurface"
_TICKET_RE = re.compile(r"[0-9a-f]{64}")
# each of adoption, attach and ticket (after the dial): on a start, a slow control can pass start()'s 15 s budget;
# start() then fails and the record is parked again (lost if control had already spent the ticket): nothing is pressed
_CALL_TIMEOUT_S = 4.0
_MAX_PARKED = 64
PRESS_UNRECORDED = "payment_press_unrecorded"
_PRESS_UNRECORDED_TEXT = (
    "Hermes could not record this Pay press, so nothing was pressed. Call "
    "payment_controls and try the press again; if it is refused again, tell the owner Hermes cannot record Pay "
    "presses (its disk may be full) and press nothing.")
# task id -> (lock record, its payments): left by a supervisor that ended, until the task's next one dials.
# Read and written under ``surface._LOCK``.
_PARKED: dict = {}
# profile home (``sup.home``) -> {task id -> the task's latest returned lock record (its lock may have ended:
# payment_close), until payment_done reads the order confirmation}: the task's next lock starts from it
# (:func:`resume`). A home is in it once this process read its store (:func:`_tasks`). Under ``surface._LOCK``.
_RETURNED: dict = {}
# profile home whose store could not be read -> the tasks whose carry ended since: every other task of that home
# gets a next lock that carries a return with unknown presses. Under ``surface._LOCK``.
_UNREAD: dict = {}

_OBSERVE_TIMEOUT_S = 6.0  # the one read of the page before a fresh approval card (unread: the card says so)
RETURNED_NEXT = (
    "This payment came back to Hermes on a new browser connection (the owner, Danil, took the tab over and returned "
    "it, or the connection was replaced). No approval from before counts and owner_go does not count: before any Pay "
    "press or confirm, fill the card again with the current cart (on a page past the card step the same call asks him "
    "only to approve the Pay press). Its approval card tells him what the page shows now and asks him to confirm he "
    "has not already paid; his Approve covers the presses this checkout needs (when the card page shows no "
    "total it covers only the fill: payment_controls' next then says how to go on). If the page shows an order "
    "confirmation, call payment_done instead; a fill this page cannot take says how to go on.")
RETURNED_NEW = (  # D-2320 c: a new checkout whose lock carries the earlier payment's return until his tap on its card
    "This is a new checkout after an earlier payment of this task came back to Hermes. Until the owner approves this "
    "checkout's own card no press goes out (owner_go does not count): fill the card with the current cart (on a page "
    "past the card step the same call asks him only to approve the Pay press). Its card says what the page shows and "
    "asks him to confirm he has not already paid; his Approve makes this an ordinary purchase (steps and Pay as on any "
    "other; a go he gives in chat for Pay counts only when given after that card). If the page shows an order "
    "confirmation, call payment_done instead.")
# D-2320 c: the way on from a checkout that came back and cannot go on: a new checkout, whose card his tap answers
_NEW_CHECKOUT = ("call browser_vault payment_close (it closes the payment tab and ends the lock), open the checkout "
                 "again, go on to the step where the card form shows (no lock is held then: take the steps with the "
                 "browser tools as usual) and only then fill: on that new checkout his Approve on the card makes it an "
                 "ordinary purchase (steps and Pay as on any other).")
RETURNED_FILL_ONLY = (  # D-2156 b: after a fresh card that covered only the fill on the checkout taken back
    "This payment came back after a return, and the owner's fresh approval on this checkout covered only the card "
    "fill, not Pay. On the checkout that came back nothing goes out on owner_go (his go for this purchase in chat): "
    "no step, checkbox, link, Pay or confirm dialog; every press needs a card that covers Pay. If this page shows the "
    "order total and a Pay-like control, fill the card again with the current cart: past the card step the fill asks "
    "him only to approve the Pay press against that total (press_only true); after his Approve press what the "
    "checkout needs. Otherwise press nothing more on this checkout: " + _NEW_CHECKOUT)
RETURNED_ASKED = (  # D-0984 a: an order was detected or Pay was pressed since the take back: the owner decides
    "An order may already have gone through in this payment (one was detected, or you pressed Pay on this checkout, "
    "before or after it came back). Press nothing on this checkout (owner_go too), do not fill the card again here and do not buy again: ask "
    "the owner (Danil) in chat whether the order went through. If he says it went through, call browser_vault "
    "payment_close (it closes the payment tab and ends the lock) and do not buy it again: tell him it is done. "
    "Only if he says it did not, " + _NEW_CHECKOUT)
RETURNED_REFILL = (  # the one way out of a returned lock on a page that takes no fill and shows no order
    "call browser_vault payment_close (it closes the payment tab and ends the lock), open the checkout again, go on "
    "to the step where the card form shows (no lock is held then: take the steps with the browser tools as usual) "
    "and only then fill: that approval card still says the payment came back and how often you pressed Pay, and his "
    "Approve on it makes the new checkout an ordinary purchase (steps and Pay as on any other).")
RETURNED_CLOSED = ("The payment tab was closed without a confirmation. Open the checkout again and fill: its approval "
                   "card tells the owner that this payment came back and how often you pressed Pay, and he decides.")
RETURNED_CLOSED_ASKED = (  # D-0984 a: closed after an order was detected or Pay was pressed: the owner's answer decides
    "The payment tab was closed without a confirmation, but an order may already have gone through in this payment. "
    "Do not buy again until the owner (Danil) has said in chat that it did not (ask him if you have not). Then open "
    "the checkout again and fill: its approval card names your Pay presses and he decides.")
LOCK_MOVING = (
    "Nothing was read, written or pressed: the owner has this payment's tab, or it is moving to a new browser "
    "connection of this task (he returned it, or the connection was replaced). Retry this call: once the tab is back, "
    "the next payment call takes the payment back.")
PRESS_APPROVED = ("The owner approved pressing Pay on this page as it is (nothing was filled: the card is already "
                  "entered). Call payment_controls and press what the checkout needs.")


async def _ticket(sup: Any) -> Optional[str]:
    """Control's adoption ticket for the lock this socket is native to, or None (an older control, no answer,
    another shape): a take of the tab then ends in ``payment_native_lost``, as before."""
    try:
        reply = await sup._cdp(TICKET_METHOD, {}, timeout=_CALL_TIMEOUT_S)
        result = reply.get("result") if isinstance(reply, dict) else None
        if isinstance(result, dict) and set(result) == {"ticket"} and isinstance(result["ticket"], str) \
                and _TICKET_RE.fullmatch(result["ticket"]):
            return result["ticket"]
    except Exception as exc:  # health: allow BLE001 -- no ticket: nothing adopts this lock later (fail closed)
        logger.info("payment lock has no adoption ticket (%s)", type(exc).__name__)
    return None


def keep_ticket(supervisor: Any, loop: Any, ws: Any) -> None:
    """After a confirmed claim on ``ws`` (tool thread): the lock's ticket, kept with the record the claim started."""
    try:
        ticket = surface._wait(_ticket(supervisor), loop, timeout=_CALL_TIMEOUT_S + 2)
    except Exception as exc:  # health: allow BLE001 -- the loop did not answer: no ticket
        logger.info("payment lock has no adoption ticket (%s)", type(exc).__name__)
        ticket = None
    with surface._LOCK:
        gen = surface._GENS.get(supervisor) if supervisor in surface._HELD else None
        if gen is not None and gen.ws is ws:
            gen.ticket = ticket


def park(supervisor: Any, taken: bool = False) -> None:
    """``supervisor``'s thread ended. A lock record it holds (a confirmed claim not proven released) and its payments
    leave it and wait for the task's next supervisor; an older parked record of the task is replaced. ``taken``: it
    ended because its lease ended while the lock held (the owner took the tab): its claim's file says so first, so a
    restart before the take back still asks the owner and names it on the next card."""
    from tools import browser_payment_done as done

    with surface._LOCK:
        gen = surface._GENS.get(supervisor) if supervisor in surface._HELD else None
        if gen is None or gen.owned is None:
            return
        if taken:
            _claim_write(supervisor, gen, owner_had=True)
        surface._GENS.pop(supervisor, None)
        surface._HELD.discard(supervisor)
    with done._LOCK:
        payments = done._PAYMENTS.pop(supervisor, None) or {}
    with surface._LOCK:
        _PARKED.pop(supervisor.task_id, None)
        _PARKED[supervisor.task_id] = (gen, payments)
        while len(_PARKED) > _MAX_PARKED:
            _PARKED.pop(next(iter(_PARKED)))
    logger.info("payment lock record %d left to its task (its supervisor ended)", gen.serial)


def stranded(sup: Any) -> bool:
    """A lock record of ``sup``'s task was parked after ``sup`` dialled (it lost a start race to the supervisor that
    took the record back, or a stop parked it late): ``sup`` holds no record and serves the lock as another
    connection's. ``get_or_start`` replaces it; the replacement takes the record back on its first dial."""
    with surface._LOCK:
        if getattr(sup, "task_id", None) not in _PARKED or sup in surface._HELD:
            return False
    with sup._state_lock:
        return not sup._active


def came_back(task_id: str) -> str:
    """What a stop that wrote nothing says: ``RETURNED_NEXT`` when a lock record of ``task_id`` came back (held, not
    lost; after a fill-only tap :func:`fill_only_next`), ``LOCK_MOVING`` while one waits to be taken back (the owner
    may still have the tab), else ``""``."""
    with surface._LOCK:
        parked = _PARKED.get(task_id)
        if parked is not None:
            return "" if parked[0].native_lost else LOCK_MOVING
        held = next((g for s, g in list(surface._GENS.items()) if s in surface._HELD
                     and getattr(s, "task_id", None) == task_id and g.returned and not g.native_lost), None)
        if held is None:
            return ""
        return "Nothing was written or pressed. " + (fill_only_next(held) if held.approved is surface.FILL_ONLY
                                                     else _next(held))


def _adopted(result: Any, tab: str) -> Optional[frozenset]:
    """Control confirmed the adoption: exactly ``{adopted: true, locked: true, tabs}`` with the payment tab among the
    lock's owning tabs. Returns them, else None."""
    if not (isinstance(result, dict) and set(result) == {"adopted", "locked", "tabs"} and result["adopted"] is True
            and result["locked"] is True and isinstance(result["tabs"], list)
            and len(result["tabs"]) <= surface._MAX_STATUS_TABS and all(surface._valid_id(t) for t in result["tabs"])
            and tab in result["tabs"]):
        return None
    return frozenset(result["tabs"])


async def take_back(sup: Any) -> bool:
    """On ``sup``'s fresh socket, before anything is attached. False: the task's parked lock record moved to ``sup``
    and could not be adopted, so it is lost (status only; ``payment_native_lost``). True: nothing was parked, or
    control made this socket the lock's native connection, the payment tab is attached (``sup._page_session_id``)
    and control gave the next ticket (it spent the old one): the record is ``returned``, without its approval; its
    presses stay counted (all of them were booked in it). Raises only when cancelled (the record stays with ``sup``,
    on another socket's claim: lost unless a later supervisor's adoption is confirmed)."""
    from tools import browser_payment_done as done
    from tools.browser_supervisor import PAGE_ATTACH_TIMEOUT_S

    with surface._LOCK:
        gen, payments = _PARKED.pop(sup.task_id, (None, None))
    if gen is None or not surface._managed():  # a browser without browser-control holds no lock to take back
        return True
    with surface._LOCK:
        surface._HELD.add(sup)  # from here ``sup`` is the record's one owner; its claim socket is not this one
        surface._GENS[sup] = gen
    with done._LOCK:
        done._PAYMENTS[sup] = payments
    ws = sup._ws
    try:
        if gen.native_lost or not gen.ticket or len(payments) != 1:
            raise surface.SurfaceRefused("nothing to adopt with")
        tab = next(iter(payments))
        reply = await sup._cdp(ADOPT_METHOD, {"ticket": gen.ticket}, timeout=_CALL_TIMEOUT_S)
        owned = _adopted(reply.get("result") if isinstance(reply, dict) else None, tab)
        if owned is None:
            raise surface.SurfaceRefused("adoption not confirmed")
        sid = await sup._attach_page(tab, timeout=PAGE_ATTACH_TIMEOUT_S,  # locked: no dialog bridge is installed
                                     deadline=time.monotonic() + PAGE_ATTACH_TIMEOUT_S)
        ticket = await _ticket(sup)
        if ticket is None:
            raise surface.SurfaceRefused("no ticket after the adoption")
    except Exception as exc:  # health: allow BLE001 -- control's state is unknown or says no: lost, never retried
        with surface._LOCK:
            gen.native_lost = True
        logger.warning("payment lock record %d not taken back (%s)", gen.serial, type(exc).__name__)
        return False
    with surface._LOCK:
        gen.ws, gen.owned, gen.returned, gen.carried, gen.ticket = ws, owned, True, False, ticket
        gen.approved, gen.admitted, gen.pay_at = None, False, None
        _tasks(sup.home)[sup.task_id] = gen
        _save(sup.home)
    sup._page_session_id = sid
    logger.warning("payment lock record %d taken back after a return (owning ids %d); its approval is void",
                   gen.serial, len(owned))
    return True


def _record(sup: Any) -> Any:
    """``sup``'s current lock record when it came back after a return, else None. Must hold ``surface._LOCK``."""
    gen = surface._GENS.get(sup) if sup in surface._HELD else None
    return gen if gen is not None and gen.returned else None


def _store(home: str) -> Path:
    return Path(home) / "browser" / "payment-returned.json"


def _facts(known: Any, pay_presses: Any, ordered: Any) -> Any:
    """A stored carry as a record :func:`resume` and :func:`observe` read (its presses, an order detected)."""
    if not (type(known) is bool and type(pay_presses) is int and pay_presses >= 0 and type(ordered) is bool):
        raise ValueError("not a stored carry")
    gen = surface._LockGen(known=known)
    gen.returned, gen.pay_presses, gen.ordered = True, pay_presses, ordered
    return gen


def _tasks(home: str) -> dict:
    """Must hold ``surface._LOCK``. ``home``'s carries (task id -> record); the first call per home in this process
    reads its store. No store: no carry. One that cannot be read fails closed (``_UNREAD``, :func:`_carry`) and is
    kept aside by a hard link (a replacement that cannot be written leaves the original, which fails closed again),
    the replacement store saying so (``unread``, and the tasks whose carry ended since)."""
    tasks = _RETURNED.get(home)
    if tasks is None:
        tasks = _RETURNED[home] = {}
        try:
            stored = json.loads(_store(home).read_text(encoding="utf-8-sig"))
            loaded = {task: _facts(**facts) for task, facts in stored["tasks"].items()}
            unread, ended = stored.get("unread", False), stored.get("ended", [])
            if type(unread) is not bool or not (type(ended) is list and all(type(task) is str for task in ended)):
                raise ValueError("not a stored carry")
            tasks.update(loaded)
            if unread:
                _UNREAD[home] = dict.fromkeys(ended)
        except FileNotFoundError:
            pass
        except Exception as exc:  # health: allow BLE001 -- unreadable or not a store: fail closed, never open
            _UNREAD[home] = {}
            logger.warning("payment return: carry store not read (%s); every task's next lock carries a return",
                           type(exc).__name__)
            try:  # a second name for the original, so a failed save below leaves it in place (it fails closed again)
                aside = _store(home).with_suffix(f".unread-{time.time_ns()}")
                os.link(_store(home), aside)
                aside.chmod(0o600)
            except OSError:
                pass
            _save(home)
    return tasks


def _trim(items: dict) -> None:
    while len(items) > _MAX_PARKED:
        items.pop(next(iter(items)))


def _save(home: str) -> bool:
    """Must hold ``surface._LOCK``: ``home``'s facts (its newest ``_MAX_PARKED`` tasks, each with the Pay press it has
    reserved and not yet booked counted), and while its store was not read the tasks whose carry ended since,
    replace its store. A failed write is logged, the carry stays in memory, and False is returned."""
    carries = _tasks(home)
    _trim(carries)
    stored = {"tasks": {task: {"known": gen.known, "pay_presses": gen.pay_presses + gen.pay_reserved,
                               "ordered": bool(gen.ordered or gen.paid)} for task, gen in carries.items()}}
    if home in _UNREAD:
        _trim(_UNREAD[home])
        stored.update(unread=True, ended=list(_UNREAD[home]))
    try:
        claims.write_json(_store(home), stored)
    except OSError as exc:
        logger.warning("payment return: carry store not written (%s)", type(exc).__name__)
        return False
    return True


def _carry(sup: Any) -> Any:
    """Must hold ``surface._LOCK``. The record ``sup``'s task's returned payment carries on in (after a restart its
    home's store's); while that store could not be read and the task's carry did not end in this process, a return
    with unknown presses (fail closed); else None (also for a supervisor with no task: it never takes a lock back)."""
    if getattr(sup, "task_id", None) is None:
        return None
    gen = _tasks(sup.home).get(sup.task_id)
    ended = _UNREAD.get(sup.home)
    if gen is None and ended is not None and sup.task_id not in ended:
        gen = _facts(False, 0, False)
    return gen


def _end(sup: Any) -> None:
    """Must hold ``surface._LOCK``: ``sup``'s task's returned payment is answered or finished; its next lock is
    ordinary."""
    tasks = _tasks(sup.home)
    if sup.home in _UNREAD:
        _UNREAD[sup.home][sup.task_id] = None
    if tasks.pop(sup.task_id, None) is not None or sup.home in _UNREAD:
        _save(sup.home)


def _claim_write(sup: Any, gen: Any, presses: int = 0, **flags: bool) -> bool:
    """``gen``'s claim file takes ``presses`` and ``flags`` (``browser_payment_claims.update``); True when ``gen`` has
    none (no confirmed claim with a slot)."""
    return not gen.claim or claims.update(sup.home, gen.claim, sup.task_id, gen.owned, gen.known, presses, **flags)


def booked(sup: Any, gen: Any) -> None:
    """Must hold ``surface._LOCK``: an order was detected in ``gen``'s lock; its claim's file says so, and the store
    follows when ``gen`` is the record ``sup``'s task carries (a returned one: an ordinary lock carries nothing)."""
    _claim_write(sup, gen, ordered=True)
    if gen.returned and _tasks(sup.home).get(sup.task_id) is gen:
        _save(sup.home)


def before_press(sup: Any, gen: Any) -> Optional[dict]:
    """A Pay press is about to be checked one last time and dispatched (``surface._press_now``). The file of ``gen``'s
    claim, and the store when ``gen`` is the record ``sup``'s task carries, take the press first, so the last check
    before the press is the page and deadline check, not a write that may stall past it; one that cannot be written
    refuses the press (nothing pressed) rather than press unrecorded. A refusal that is then not followed by a press
    leaves the count one too high (more, never fewer): the reservation stays on the record until a press books it,
    so another task's write in between keeps it too, and the claim's file is not counted again for it."""
    with surface._LOCK:
        if gen is None:
            return None
        if not gen.pay_reserved:
            if not _claim_write(sup, gen, presses=1):
                return surface._refusal(PRESS_UNRECORDED, _PRESS_UNRECORDED_TEXT)
            gen.pay_reserved = 1
        if gen.returned and _tasks(sup.home).get(sup.task_id) is gen and not _save(sup.home):
            return surface._refusal(PRESS_UNRECORDED, _PRESS_UNRECORDED_TEXT)
    return None


def resume(sup: Any, rec: Any) -> None:
    """Must hold ``surface._LOCK``. ``rec``: the record ``sup``'s confirmed claim just started. While the task's
    returned payment has not reached payment_done, ``rec`` is returned too and counts its Pay presses on (unknown stays
    unknown), also after that lock ended (payment_close, the checkout again) and after a restart (:func:`_carry`):
    ``carried`` (D-2320 c) until the owner's tap on a new checkout's card (:func:`answered`). A detected order's
    refusal of Pay ends with its lock; that one was detected (``ordered``) does not. On a managed slot the file of
    ``rec``'s claim is written first (``browser_payment_claims``: a new one; a re-fill in the same lock keeps its
    file, ``surface._start_record``)."""
    from tools.browser_payment_card_values import slot_of

    slot = slot_of(sup)
    if getattr(sup, "task_id", None) is not None and rec.owned and (rec.claim or claims.valid_slot(slot)):
        rec.claim = rec.claim or claims.new_name(slot)
        _claim_write(sup, rec)
    old = _carry(sup)
    if old is not None:
        if not rec.returned:  # not that lock's own re-fill, which ``_start_record`` carried
            rec.returned, rec.carried = True, True
            rec.known, rec.pay_presses = rec.known and old.known, rec.pay_presses + old.pay_presses
            rec.pay_before = old.pay_presses
        rec.ordered = rec.ordered or old.ordered or old.paid
        _tasks(sup.home)[sup.task_id] = rec
        _save(sup.home)


def settle(sup: Any) -> None:
    """payment_done read the order confirmation: the task's next lock starts as any other, and the file of the lock's
    claim says it is settled (it asks nothing more, until a later Pay press or order in it)."""
    with surface._LOCK:
        gen = surface._GENS.get(sup) if sup in surface._HELD else None
        _end(sup)
        if gen is not None:
            _claim_write(sup, gen, settled=True)


def answered(sup: Any, new_checkout: bool, named: tuple = ()) -> None:
    """D-2320 c: the owner's tap bound an approval (fill-only too) to ``sup``'s lock. When its card was a new
    checkout's (``new_checkout``, from :func:`observe`: it named the return, Sera's Pay presses and a detected order,
    and his tap confirms he has not already paid) and the lock only carries the task's returned payment
    (``carried``), the lock becomes an ordinary one and the task's next lock starts as any other: owner_go, steps,
    Pay, the total check and the payment detection as on a lock that never came back. Its own detection (``paid``)
    stays. Its Pay-press count stays too: a later take back's card names it (more, never fewer), and only the presses
    on this checkout (past ``pay_before``) make Sera ask the owner (:func:`_asked`). The lock taken back stays
    strict. The slot's earlier payments that card named (``named``, the file names :func:`observe` read) are
    answered too: those files go (``browser_payment_claims.drop``), no other."""
    from tools.browser_payment_card_values import slot_of

    if new_checkout and named:
        claims.drop(sup.home, slot_of(sup), named)
    with surface._LOCK:
        gen = _record(sup)
        if not (new_checkout and gen is not None and gen.carried):
            return
        gen.returned = gen.carried = gen.ordered = False
        if _tasks(sup.home).get(sup.task_id) is gen:
            _end(sup)
    logger.info("payment lock record %d: the owner's tap on a new checkout's card answered the return", gen.serial)


def _asked(gen: Any) -> bool:
    """An order was detected in this payment, or Sera pressed Pay in this lock (before the take back too: it clears
    ``pay_at``, never the count): the owner is asked (D-0984 a). The Pay presses a new checkout's lock carried in from
    earlier locks (``pay_before``) do not ask: its card names them, and his tap answers them."""
    return bool(gen.paid or gen.ordered or gen.pay_at is not None or gen.pay_presses > gen.pay_before)


def fill_only_next(gen: Any) -> str:
    """What a returned record whose approval covers only the fill tells Sera: ``RETURNED_FILL_ONLY``, or
    ``RETURNED_ASKED`` once the owner is asked (D-0984 a: she never fills or buys again)."""
    return RETURNED_ASKED if _asked(gen) else RETURNED_FILL_ONLY


def way_on(sup: Any) -> str:
    """How Sera goes on when ``sup``'s lock came back: once the owner is asked, she asks him and presses and fills
    nothing more there (``RETURNED_ASKED``, D-0984 a); else after a fill-only tap a press-only card or a new checkout
    (``RETURNED_FILL_ONLY``, D-2156 b, D-2320 c), else she closes and fills again (``RETURNED_REFILL``). "" for a lock
    that never came back (the base text holds)."""
    with surface._LOCK:
        gen = _record(sup)
        if gen is None:
            return ""
        return RETURNED_ASKED if _asked(gen) else RETURNED_FILL_ONLY if gen.approved is surface.FILL_ONLY \
            else RETURNED_REFILL


def close_note(sup: Any) -> str:
    """payment_close's note when ``sup``'s lock came back or carries the return: ``RETURNED_CLOSED``, or
    ``RETURNED_CLOSED_ASKED`` once the owner is asked (D-0984 a); "" for a lock that never came back."""
    with surface._LOCK:
        gen = _record(sup)
        return "" if gen is None else RETURNED_CLOSED_ASKED if _asked(gen) else RETURNED_CLOSED


def way_out(sup: Any, stop: str) -> str:
    """``stop``, payment_done for an order confirmation or a bank step, and :func:`way_on`; "" when that is ""."""
    nxt = way_on(sup)
    if not nxt:
        return ""
    return stop + ("If the page shows an order confirmation or a bank or 3-D Secure step, call browser_vault "
                   "payment_done. " + ("Otherwise " + nxt if nxt is RETURNED_REFILL else nxt))


def void(sup: Any) -> None:
    """A card on ``sup``'s returned record was not approved (declined, unanswered, expired, not shown): a fill-only
    tap's approval is void and the record waits for a fresh one. A bound total stays (every press is checked against
    the page), and a never-returned lock keeps its approval."""
    with surface._LOCK:
        gen = _record(sup)
        if gen is not None and gen.approved is surface.FILL_ONLY:
            gen.approved = None


def _next(gen: Any) -> str:
    """What a returned record with no approval bound tells Sera: ``RETURNED_NEW`` on a new checkout's lock (it only
    carries the return, D-2320 c), else ``RETURNED_ASKED`` once the owner is asked (D-0984 a), else ``RETURNED_NEXT``
    (the lock came back)."""
    return RETURNED_NEW if gen.carried else RETURNED_ASKED if _asked(gen) else RETURNED_NEXT


def pending(gen: Any, approved: Any) -> str:
    """What a returned record ``gen`` still needs before any press, as text, given the approval a press was admitted
    with: ``_next`` while none is bound, ``fill_only_next`` after a fill-only one (owner_go counts for neither), else
    "" (also a record never returned)."""
    if not gen.returned:
        return ""
    return _next(gen) if approved is None else fill_only_next(gen) if approved is surface.FILL_ONLY else ""


def report(sup: Any) -> dict:
    """What payment_controls adds for a returned record (nothing otherwise): ``returned``, and what to do next
    while no fresh approval that covers Pay is bound (``next``; payment_dialog then accepts no shop confirm: it may
    place the order)."""
    with surface._LOCK:
        gen = _record(sup)
        if gen is None:
            return {}
        return {"returned": True, **({"next": nxt} if (nxt := pending(gen, gen.approved)) else {})}


async def _wording(sup: Any) -> Optional[dict]:
    from tools.browser_payment_order_evidence import scan_document

    with sup._state_lock:
        sid = sup._page_session_id if sup._active else None
    return await scan_document(sup, sid, await surface._top_frame(sup, sid)) if sid else None


def observe(sup: Any) -> dict:
    """Before a card fill's approval card is built (tool thread): the card's facts of a return
    (``PaymentPromptFacts.returned`` and ``pay_presses``), ``{}`` when neither ``sup`` nor its task has a returned one
    and the slot has no earlier payment to name.
    ``returned``: the one bounded, value-free read of the payment tab's top document (only booleans leave the page):
    ``"seen"`` (order wording), ``"not_seen"``, or ``"unread"`` (failed or timed out; not read again); ``"ordered"``,
    unread, once an order was detected in this payment (a fresh checkout would read as none).
    ``pay_presses``: Sera's Pay-like presses in this lock (None: unknown). ``new_checkout`` (D-2320 c): the fill is not
    on the lock taken back (none is held, or the held one only carries the return), so his tap on its card makes the
    lock an ordinary one (:func:`answered`). A new checkout's card also names the slot's earlier payments whose locks
    ended and that ask (``browser_payment_claims``: a Pay press, an order, the owner had the tab, unknown presses;
    another task's too, the task's own when it carries no return: that carry counts its own): their facts are added,
    and ``other_task`` says when all of them are another task's. For the card only."""
    from tools.browser_payment_card_values import slot_of

    task = getattr(sup, "task_id", None)
    with surface._LOCK:
        gen = _record(sup)
        # a new checkout after payment_close (its page is not the one Sera pressed Pay on): the card says so
        fresh = gen is None or gen.carried
        gen = gen or _carry(sup)
        held = surface._GENS.get(sup) if sup in surface._HELD else None
        own = held.claim if held is not None else ""
    files = claims.read(sup.home, slot_of(sup)) if fresh and task is not None else ()
    named = {name: rec for name, rec in files
             if name != own and claims.asks(rec) and (gen is None or rec["task"] != task)}
    earlier = list(named.values())
    if gen is None and not earlier:
        return {}
    known = (gen is None or gen.known) and all(rec["known"] for rec in earlier)
    presses = (gen.pay_presses if gen else 0) + sum(rec["pay_presses"] for rec in earlier) if known else None
    facts = {"pay_presses": presses, "new_checkout": fresh,
             **({"named": tuple(named)} if named else {}),
             **({"other_task": True} if gen is None and all(rec["task"] != task for rec in earlier) else {})}
    if (gen is not None and (gen.paid or gen.ordered)) or any(rec["ordered"] for rec in earlier):
        return {"returned": "ordered", **facts}
    try:
        scan = surface._wait(_wording(sup), sup._loop, timeout=_OBSERVE_TIMEOUT_S)
    except Exception as exc:  # health: allow BLE001 -- unread: the card says it could not check (the type only)
        logger.info("payment return: page not read for the approval card (%s)", type(exc).__name__)
        scan = None
    state = "unread" if scan is None else "seen" if scan["order"] else "not_seen"
    return {"returned": state, **facts}


async def _press_page(sup: Any, cents: int, currency: str, merchant: str) -> Optional[tuple]:
    page_sid, _tree, child_sessions, listed, checkout = await surface._list_all(sup)
    try:
        top = await surface._top_frame(sup, page_sid)
        # the Pay control and the total are on the merchant page or in a reviewed checkout frame (as on the fill)
        pay_frames = {top[0], *(c[0] for c in checkout)}
        pay = any(fid in pay_frames and not c["disabled"] and surface._pay_press(c["role"], c["text"])
                  for fid, _sid, _arr, controls, _loader in listed for c in controls)
        good = pay and surface._origin_of(top[2]) == merchant and await surface.shows_total(
            sup, page_sid, top, cents, currency, checkout)
        where = "the merchant page and the checkout frame" if checkout else "the merchant page"  # where the total was read
        return (tuple(top[:2]), where) if good else None
    finally:
        await surface._release(sup, child_sessions, listed)


def press_page(sup: Any, cents: int, currency: str) -> Optional[tuple]:
    """D-0961 (tool thread): the fill found no card fields. ``(record, top document, merchant, where the total
    was read)`` when ``sup``'s returned record admitted no press under its current approval (none yet, or its bound page loaded again before the first
    press) and the payment tab's top document is on the record's merchant, shows the total (the first press's own
    check) and an enabled Pay-like control; else None (also when the read fails)."""
    with surface._LOCK:
        gen = _record(sup)
        if gen is None or gen.admitted or gen.native_lost or gen.paid or not gen.merchant:
            return None  # a detected order: no press-only card, the fill's refusal stands
        merchant = gen.merchant[2]
    try:
        read = surface._wait(_press_page(sup, cents, currency, merchant), sup._loop, timeout=surface._ACTION_TIMEOUT_S)
    except Exception as exc:  # health: allow BLE001 -- unread: no press-only card (the fill's refusal stands)
        logger.info("payment return: page past the card step not read (%s)", type(exc).__name__)
        return None
    return (gen, read[0], merchant, read[1]) if read else None


def bind_press(sup: Any, gen: Any, cents: int, currency: str, top: tuple, merchant: str) -> bool:
    """The owner's tap on the press-only card: the total and top document bound to ``gen`` as a fill's tap binds them
    (replacing an approval that admitted no press), while ``gen`` is still ``sup``'s returned record (else nothing: a
    second return) and no press was admitted since the card was offered."""
    with surface._LOCK:
        if _record(sup) is not gen or gen.admitted or gen.native_lost \
                or not surface._valid_checkout(top, merchant):
            return False
        gen.approved = (cents, currency, *top, merchant)
        return True
