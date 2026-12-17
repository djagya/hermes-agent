"""A card-payment lock whose Hermes connection is gone (a restart) is decided by browser control's record of it, the
one record (approach review 2): Hermes notes every press there before it goes out, a detected order and the
confirmation. A lock whose record shows no press, no order and no human take is closed by Sera's own payment calls
with no owner step; a settled one is closed and said to be done; anything else asks the owner whether the order went
through (D-0984 a). Never an adoption without a ticket, never "ask a person to look". Ended rows that ask are named on
the slot's next card until his tap on it.

The integration tests run at the controller/native boundary: the real CDPSupervisor, the vault tool's entries and
the real ``fill_payment`` (its inspection and commit faked, as in test_browser_payment_return) on a fake browser
control that keeps control-v1's contract (``test_browser_payment_return.Control``): the claim's socket is native;
``Hermes.notePayment`` only from it; ``Hermes.paymentSurfaceOwner`` answers the record on every connection;
``Hermes.closePaymentSurface`` is refused while the native connection is open and otherwise closes exactly the owning
tabs, and its watcher's release moves the lock into an ended row. A restart is the process's
memory gone (lock records, payments, carries, the adoption ticket); control's record stays. No real Chrome, no card,
no merchant."""

from __future__ import annotations

import json

import pytest

from tests.tools import test_browser_payment_return as rt
from tests.waiting import wait_until
from tools import browser_payment_done as done
from tools import browser_payment_orphan as orphan
from tools import browser_payment_return as ret
from tools import browser_payment_surface as surface
from tools import browser_supervisor as bs
from tools import browser_vault_tool as vault_tool
from tools import payment_consent_prompt as prompt

env = rt.env  # the fixture: the fake route, lease and fill steps


@pytest.fixture(autouse=True)
def _one_slot(monkeypatch):
    """The fake browser is one slot: a supervisor made after a restart is the same slot's (with no slot route a
    supervisor is its own window, so the slot a question was put for is its own)."""
    monkeypatch.setattr(orphan, "window_key", lambda sup: "s1")
OTHERS_PRESS = rt.PRESSED.replace("this", "that earlier") % "1 time"


def _flow(env, ctl=None):
    flow = rt.Flow(env)
    flow.ctl = env.ctl = ctl or rt.Control()
    return flow


def _restart(env, *flows):
    """The gateway restarts: its sockets end with it (control keeps the lock, its record and its owning tabs; the
    native connection is gone) and so does its memory."""
    for flow in flows:
        sup = bs.SUPERVISOR_REGISTRY.get(flow.task)
        if sup is None:
            continue
        with surface._LOCK:
            surface._HELD.discard(sup)
            surface._GENS.pop(sup, None)
        with done._LOCK:
            done._PAYMENTS.pop(sup, None)
        bs.SUPERVISOR_REGISTRY.stop(flow.task)
    for name in ("_RETURNED", "_PARKED"):
        env.monkeypatch.setattr(ret, name, {})
    assert env.ctl.lock and (env.ctl.native is None or env.ctl.native.closed), "the lock outlives the process"


def _freed(flow):
    """The browser is free again: the supervisor's status-only socket saw the release and attached."""
    wait_until(lambda: flow.sup().snapshot().active, what="attached after the release")


def _pressed(env, ctl=None, caption="JETZT KAUFEN"):
    """A fill, then one press: Pay, or (``caption`` "Weiter") a step button that is not Pay-like."""
    flow = _flow(env, ctl)
    flow.fill()
    if caption != "JETZT KAUFEN":
        flow.ctl.page.rows = [rt._row(caption)]
    assert flow.press(caption).get("success") is True
    return flow


def _answers(ctl):
    return [c[2]["claimed_at"] for c in ctl.calls if c[1] == orphan.ANSWER_METHOD]


CLEAN = {"own": True, "presses": 0, "known": True, "ordered": False, "settled": False, "human_had": False,
         "asks": False, "closes": 0}


@pytest.mark.parametrize("change, found", [
    ({}, "clean"),
    ({"presses": 1}, "ask"),  # control's own ``asks`` false: the runtime still asks (either one asking asks)
    ({"known": False}, "ask"),
    ({"ordered": True}, "ask"),
    ({"human_had": True}, "ask"),
    ({"asks": True}, "ask"),
    ({"closes": 3, "own": False}, "clean"),  # who closed it and whose it was ask nothing
    ({"settled": True, "presses": 2, "ordered": True, "asks": True}, "settled"),
])
def test_the_verdict_over_a_locks_facts(change, found):
    assert orphan.verdict({**CLEAN, **change}) == found


LOCKED = {**CLEAN, "locked": True, "native_connected": False, "claimed_at": 1.8e9, "ended": []}
ROW = {**CLEAN, "claimed_at": 1.7e9, "ended_by": "human", "ended_at": 1.9e9}


@pytest.mark.parametrize("change, read", [
    ({}, True),
    ({"ended": [ROW]}, True),
    ({"locked": False, "claimed_at": 0}, True),
    ({"locked": False}, False),  # an unlocked slot names no lock
    ({"claimed_at": 0}, False),  # a lock without its key
    ({"claimed_at": float("inf")}, False),
    ({"presses": True}, False),  # a flag where a count belongs
    ({"presses": -1}, False),
    ({"known": 1}, False),
    ({"ended": None}, False),
])
def test_control_s_record_is_read_only_in_the_contracts_shape(change, read):
    record = {**LOCKED, **change}
    assert (orphan.parse(record) == record) is read


def test_a_key_the_contract_has_and_the_record_lacks_is_no_record():
    """An older control: a missing key is no record (the owner is asked)."""
    assert orphan.parse({k: v for k, v in LOCKED.items() if k != "asks"}) is None
    assert orphan.parse({**LOCKED, "ended": [{k: v for k, v in ROW.items() if k != "asks"}]})["ended"][0]["asks"] is True


def test_a_key_control_adds_later_is_left_out_and_does_not_make_the_record_an_old_control():
    """J-4136: a newer control's extra key, on the record or on a row, is not the contract's: it is left out and the
    rest is read (before, the whole record read as an older control and the owner was asked on every card)."""
    record = {**LOCKED, "task": "t", "answered": False, "ended": [{**ROW, "future": 1}]}
    assert orphan.parse(record) == {**LOCKED, "ended": [ROW]}


@pytest.mark.parametrize("bad, key", [
    ({"ended_at": "late"}, ROW["claimed_at"]),
    ({"claimed_at": 0.0}, 0.0),  # control's key for a row that did not read back
    ({"claimed_at": -3.0}, 0.0),
    ({"claimed_at": "x"}, 0.0),
    ({"claimed_at": float("nan")}, 0.0),
    ({"presses": True}, ROW["claimed_at"]),
    ({"ended_by": None}, ROW["claimed_at"]),
])
def test_a_row_hermes_cannot_read_asks_while_the_others_are_read_one_by_one(bad, key):
    """J-4136: one unreadable ended row no longer makes the whole record unreadable (a slot blocked for good): that
    row asks (fail closed for it), keeping its key when it is a number so his tap can answer it, and the rest reads."""
    other = {**ROW, "claimed_at": 1.6e9}
    rec = orphan.parse({**LOCKED, "ended": [other, {**ROW, **bad}, "not a row", {**ROW, "asks": None}]})
    assert rec["ended"][0] == other
    assert [orphan.verdict(row) for row in rec["ended"]] == ["clean", "ask", "ask", "ask"]
    assert rec["ended"][1]["claimed_at"] == key and rec["ended"][2]["claimed_at"] == 0.0


@pytest.mark.parametrize("same_task", [True, False])
def test_a_clean_orphaned_lock_is_closed_with_no_owner_step_and_the_fill_goes_on(env, same_task):
    """Control's record shows no press and no order: the next payment call (the same task after the restart, or
    another task) closes the lock's tabs through control (no adoption: the ticket died with the process), control
    releases on its watcher's proof, the ended row is answered, and the fill goes on as a fresh one."""
    first = _flow(env)
    first.fill()
    _restart(env, first)
    flow = first if same_task else _flow(env, first.ctl)
    flow.ctl.own = same_task
    out = flow.act()
    assert out["error_type"] == orphan.CLOSED and "Open the checkout again" in out["error"], out
    assert len(flow.ctl.closes()) == 1 and flow.ctl.lock == set() and flow.ctl.adoptions() == []
    assert flow.ctl.ended == [], "its row (it asks nothing) was answered"
    _freed(flow)
    out, card = flow.card_fill()
    assert out["success"] is True and "came back" not in card and "earlier payment" not in card, (out, card)


@pytest.mark.parametrize("caption", ["JETZT KAUFEN", "Weiter"])
@pytest.mark.parametrize("same_task", [True, False])
def test_any_press_before_a_restart_asks_the_owner_never_nothing_was_pressed(env, caption, same_task):
    """Approach review 2: a press of any button (Pay, or a "Continue" step that may place the order) is in control's
    record before it goes out. After the restart nothing is closed and no card is filled until she asked the owner;
    payment_close (after his answer) closes it the same way, and the next checkout's card names the press until his
    tap on it."""
    first = _pressed(env, caption=caption)
    _restart(env, first)
    flow = first if same_task else _flow(env, first.ctl)
    flow.ctl.own = same_task
    out = flow.act()
    assert out["error_type"] == orphan.ORPHANED and "ask the owner" in out["error"], out
    assert "Nothing was pressed" not in out["error"] and "nothing was pressed" not in out["error"]
    out, card = flow.card_fill()
    assert out["error_type"] == orphan.ORPHANED and card is None, "no fill, no card before his answer"
    assert flow.ctl.closes() == [] and flow.ctl.lock == {"TAB"}
    closed = flow.close()
    assert closed["success"] is True and closed["lock_released"] is True, closed
    assert closed["note"] == orphan._ANSWERED_NOTE and len(flow.ctl.closes()) == 1
    (row,) = flow.ctl.ended
    rt._reopen(flow)
    out, card = flow.card_fill()
    pressed = rt.PRESSED % "1 time" if same_task else OTHERS_PRESS
    assert out["success"] is True and pressed in card and prompt.RETURNED_CONFIRMS in card, card
    assert flow.ctl.ended == [] and _answers(flow.ctl) == [row["claimed_at"]], "his tap answered it"


def test_accepting_a_shops_confirm_is_noted_first_so_a_restart_after_it_asks_the_owner(env):
    """Final review 3 (Codex): the shop's own "Place order?" confirm may place the order. Its accept is noted in
    control's record like a press before it goes out, so Hermes restarting right after it never leaves "no press":
    the next call asks the owner and closes nothing. Dismissing places nothing and notes nothing."""
    flow = _flow(env)
    flow.fill()
    assert rt._answer(flow, rt._confirm(flow), False)["answered"] == "dismiss" and flow.ctl.facts["presses"] == 0
    assert rt._answer(flow, rt._confirm(flow), True)["answered"] == "accept"
    assert rt._answered(flow) == [{"accept": False}, {"accept": True}] and flow.ctl.facts["presses"] == 1
    notes = [c[2] for c in flow.ctl.calls if c[1] == orphan.NOTE_METHOD]
    assert notes == [{"kind": "press", "claimed_at": flow.ctl.claimed_at}], notes
    _restart(env, flow)
    flow.ctl.own = True
    out = flow.act()
    assert out["error_type"] == orphan.ORPHANED and "ask the owner" in out["error"], out
    assert "othing was pressed" not in out["error"] and flow.ctl.closes() == [] and flow.ctl.lock == {"TAB"}


def test_an_accepted_confirm_counts_as_a_press_when_sera_closes_the_lock(env):
    """r17 fix check (GLM): the accept is booked like a press in this process too, so payment_close with no order
    read says a payment control was pressed (Sera asks the owner, D-0984 a), never "Hermes pressed nothing"."""
    from tools import browser_payment_done as done

    flow = _flow(env)
    flow.fill()
    assert rt._answer(flow, rt._confirm(flow), True)["answered"] == "accept"
    closed = flow.close()
    assert closed["success"] is True and closed["note"] == done._CLOSE_DONE[True], closed
    assert "pressed nothing" not in closed["note"]


@pytest.mark.parametrize("control", ["refuse", "silent"])  # control's fake: an older control / no answer
def test_a_confirm_is_not_accepted_when_control_does_not_confirm_its_note(env, monkeypatch, control):
    """No acknowledgement, no accept: refused like an unrecorded press, the dialog stays pending (it can still be
    dismissed), and control's record shows no press."""
    monkeypatch.setattr(orphan, "_NOTE_TIMEOUT_S", 0.2)
    flow = _flow(env)
    flow.fill()
    dialog_id = rt._confirm(flow)
    setattr(flow.ctl, control, {orphan.NOTE_METHOD})
    out = rt._answer(flow, dialog_id, True)
    assert out.get("error_type") == ret.PRESS_UNRECORDED, out
    assert rt._answered(flow) == [] and flow.ctl.facts["presses"] == 0
    assert rt._answer(flow, dialog_id, False)["answered"] == "dismiss"


def test_a_press_on_the_wire_when_hermes_died_still_asks_the_owner(env, monkeypatch):
    """Control recorded the press before it went out; the process ended before it was booked."""
    flow = _flow(env)
    flow.fill()

    async def died(*_a, **_k):
        raise ConnectionError("the process ended with the press on the wire")

    monkeypatch.setattr(surface, "_press_now", died)
    flow.press("JETZT KAUFEN")
    assert flow.ctl.facts["presses"] == 1
    _restart(env, flow)
    flow.ctl.own = True
    assert flow.act()["error_type"] == orphan.ORPHANED and flow.ctl.closes() == []


def test_the_owners_take_recorded_by_control_while_hermes_was_down_asks(env):
    """The owner took the slot (control mints his lease and records it in the lock's record) after Hermes went down:
    Hermes never saw it, control's record says it, so the orphaned lock asks him and is never closed silently."""
    flow = _flow(env)
    flow.fill()
    _restart(env, flow)
    flow.ctl.human_take()
    flow.ctl.own = True
    out = flow.act()
    assert out["error_type"] == orphan.ORPHANED and flow.ctl.closes() == [], out
    assert flow.close()["note"] == orphan._ANSWERED_NOTE
    rt._reopen(flow)
    out, card = flow.card_fill()
    assert out["success"] is True and prompt.EARLIER_LINE in card and prompt.RETURNED_CONFIRMS in card, card


def test_a_lease_control_recycled_is_no_take_a_clean_lock_closes_with_no_owner_step(env):
    """A control restart or a lease recycle ends the lease with a 403 on the redial, and no human lease was minted:
    nothing records a take, so after a restart the clean lock closes with no owner step (the runtime no longer
    guesses a take from the 403)."""
    flow = _flow(env)
    flow.fill()
    first = bs.SUPERVISOR_REGISTRY.get(flow.task)
    flow.ctl.lease, flow.ctl.native = 0, None  # the lease is recycled; no human_take
    for ws in flow.ctl.sockets:
        if not ws.closed:
            ws.drop()
    wait_until(lambda: not first._thread.is_alive(), what="the fenced supervisor ended")
    flow.give_back()  # a new agent lease of the task
    _restart(env)
    flow.ctl.own = True
    out = flow.act()
    assert out["error_type"] == orphan.CLOSED and flow.ctl.facts["human_had"] is False, out


@pytest.mark.parametrize("reply", ["silent", "refused"])
def test_an_unanswered_control_keeps_the_orphaned_lock_and_says_retry_with_no_owner_step(env, monkeypatch, reply):
    monkeypatch.setattr(orphan, "_CALL_TIMEOUT_S", 0.05)
    flow = _flow(env)
    flow.fill()
    _restart(env, flow)
    flow.ctl.own = True
    if reply == "silent":
        flow.ctl.silent = {orphan.OWNER_METHOD}
        out = flow.act()
        assert out["error_type"] == orphan.UNANSWERED and "Retry" in out["error"] and "owner" not in out["error"], out
    else:  # an older control: the record cannot be read, so the owner is asked (fail closed), nothing is closed
        flow.ctl.refuse = {orphan.OWNER_METHOD}
        out = flow.act()
        assert out["error_type"] == orphan.ORPHANED and out["error"] == orphan._OLD_TEXT, out
    assert flow.ctl.closes() == [] and flow.ctl.lock == {"TAB"}
    flow.ctl.silent = flow.ctl.refuse = set()
    assert flow.act()["error_type"] == orphan.CLOSED


def test_an_unreadable_owner_record_on_an_unlocked_slot_stops_the_card_fill_and_no_other_action(env, monkeypatch):
    """Final review 3 (Opus-b): control proves the slot unlocked and this process holds no lock record. A payment
    call that is no fill goes on as it would without a payment (here: no payment is open) even when the owner record
    cannot be read; the card fill stays fail closed (no card without a readable record: retry, no owner step)."""
    monkeypatch.setattr(orphan, "_CALL_TIMEOUT_S", 0.05)
    flow = _flow(env)
    flow.ctl.silent = {orphan.OWNER_METHOD}
    out = flow.act()
    assert out["error_type"] == "payment_surface_none", out
    out, card = flow.card_fill()
    assert out["error_type"] == orphan.UNANSWERED and card is None, out
    assert flow.ctl.closes() == [] and _answers(flow.ctl) == []
    flow.ctl.silent = set()
    assert flow.act()["error_type"] == "payment_surface_none"


def test_an_older_control_or_an_unreadable_record_asks_on_a_card_fill_too(env):
    """No record (an older control refuses the method, or a reply Hermes cannot read): the card fill does not go on
    as before, it asks the owner; and an older control's refusal of the claim's notes refuses the fill."""
    flow = _flow(env)
    flow.ctl.refuse = {orphan.OWNER_METHOD}
    out, card = flow.card_fill()
    assert out["error_type"] == orphan.ORPHANED and card is None, out
    for record in ({"locked": False}, {**flow.ctl.owner(), "own": "yes"}, {**flow.ctl.owner(), "presses": -1}):
        assert orphan.parse(record) is None, record


def test_a_live_native_connection_is_never_closed(env):
    """Another task's payment still running (its native socket open): its lock is not orphaned."""
    first = _flow(env)
    first.fill()
    other = _flow(env, first.ctl)
    out = other.act()
    assert out["error_type"] == surface.LOCK_FOREIGN and other.ctl.closes() == [] and other.ctl.lock == {"TAB"}, out


@pytest.mark.parametrize("same_task", [True, False])
def test_after_control_closed_a_lock_with_a_press_every_tasks_card_names_it_until_his_tap(env, same_task):
    """Sera pressed Pay, Hermes restarted and control closed the orphaned lock itself (its clear after the payment
    hold, an operator, the board). The row never blocks the slot: every task's next card names the press and asks him
    to confirm he has not already paid; a card he declines leaves it for the next one; only his tap on such a card
    answers it. The slot's first payment call after the clear is the owner question (D-0984 a, J-4154), once."""
    first = _pressed(env)
    _restart(env, first)
    first.ctl.close_owning()
    out, card = first.card_fill()
    assert out["error_type"] == orphan.ORPHANED and out["error"] == orphan._ENDED_ASK_TEXT and card is None, out
    assert len(first.ctl.ended) == 1 and first.ctl.lock == set(), "nothing was filled, the row stays until his tap"
    for caller, answer in ((first if same_task else _flow(env, first.ctl), "decline"), (_flow(env, first.ctl),
                                                                                         "decline"),
                           (first if same_task else _flow(env, first.ctl), "accept")):
        caller.ctl.own = caller.task == first.task
        out, card = caller.card_fill(answer=answer)
        pressed = rt.PRESSED % "1 time" if caller.task == first.task else OTHERS_PRESS
        assert pressed in card and prompt.RETURNED_CONFIRMS in card, card
        assert out["success"] is (answer == "accept"), out
        assert len(caller.ctl.ended) == (answer == "decline"), "it stays until his tap"


def test_his_tap_answers_only_the_rows_its_card_named(env):
    """A lock that ended after the card was built (another payment on the slot, with a press) is not on the card he
    tapped: his tap leaves its row (still asking, so the slot's next card names it); the row the card named is
    answered."""
    first = _pressed(env)
    _restart(env, first)
    first.ctl.close_owning()
    (named,) = first.ctl.ended
    late = {**named, "claimed_at": named["claimed_at"] + 5, "presses": 2}
    other = _flow(env, first.ctl)
    other.ctl.own = False  # control: the asking lease runs another task
    _freed(other)
    assert other.card_fill()[0]["error_type"] == orphan.ORPHANED  # the owner question, once
    out, card = other.card_fill(during=lambda _i: first.ctl.ended.append(late))
    assert out["success"] is True and OTHERS_PRESS in card and "2 times" not in card, (out, card)
    assert first.ctl.ended == [late] and _answers(first.ctl) == [named["claimed_at"]]


def test_a_clean_lock_control_closed_is_answered_and_the_fill_goes_on(env):
    first = _flow(env)
    first.fill()
    _restart(env, first)
    first.ctl.close_owning()
    other = _flow(env, first.ctl)
    out, card = other.card_fill()
    assert out["success"] is True and "came back" not in card and "earlier payment" not in card, (out, card)
    assert first.ctl.ended == []


def test_when_the_owner_says_it_went_through_nothing_is_bought_and_the_next_unrelated_card_names_it(env):
    """D-0984 a: after either answer Sera calls payment_close; when it went through she buys nothing again. The row
    stays, so the slot's next unrelated purchase goes on and its card names the earlier payment (another task's) and
    asks him to confirm he has not already paid; his tap on it answers the row."""
    first = _pressed(env)
    _restart(env, first)
    other = _flow(env, first.ctl)
    other.ctl.own = False  # control: the asking leases run other tasks
    out = other.act()
    assert out["error_type"] == orphan.ORPHANED and out["error"] == orphan._ASK_TEXT, out
    went_through = "If he says it went through, do not buy it again: tell him it is done."
    for text in (orphan._ASK_TEXT, orphan._ANSWERED_NOTE):
        assert went_through in text and "Only if he says it did not" not in text, text
    assert "after either answer payment_close; if it went through do not buy it again" in " ".join(
        vault_tool.BROWSER_VAULT_SCHEMA["description"].split())
    closed = other.close()
    assert closed["success"] is True and closed["closed_tabs"] == 1 and closed["note"] == orphan._ANSWERED_NOTE
    assert other.ctl.lock == set() and len(other.ctl.ended) == 1
    rt._reopen(other)
    later = _flow(env, first.ctl)  # another purchase on this browser, days later
    out, card = later.card_fill()
    assert out["success"] is True and prompt.EARLIER_LINE in card and OTHERS_PRESS in card, (out, card)
    assert prompt.RETURNED_CONFIRMS in card and "came back" not in card, card
    # final review 3 (Opus, Opus-b): an ended row after his chat answer and an ordinary close is no lost connection
    # and no "did that order go through?": the neutral wording, with the row's own facts
    assert "lost its connection" not in card and "did that order go through" not in card, card
    assert later.ctl.ended == [], "his tap answered the earlier payment"


def test_a_close_whose_release_comes_after_the_wait_never_asks(env, monkeypatch):
    """Control's watcher releases later than the bounded wait: a call in between is never an owner question (it says
    retry), and once released the row (it asks nothing) is answered and the fill goes on with an ordinary card."""
    monkeypatch.setattr(orphan, "_RELEASE_WAIT_S", 0.0)
    flow = _flow(env)
    flow.fill()
    _restart(env, flow)
    flow.ctl.own, flow.ctl.slow = True, True
    assert flow.act()["error_type"] == orphan.CLOSED and flow.ctl.lock == {"TAB"}
    out = flow.act()
    assert out["error_type"] == orphan.UNANSWERED and "owner" not in out["error"], out
    flow.ctl.release()
    _freed(flow)
    out, card = flow.card_fill()
    assert out["success"] is True and "came back" not in card and "earlier payment" not in card, (out, card)
    assert flow.ctl.ended == []


def test_one_task_on_two_slots_and_a_restart_mid_claim_lose_no_press(env, monkeypatch):
    """The same task pressed Pay on one browser, Hermes restarted, and the task (the session's id stays) went on on a
    second browser, where Hermes restarted again mid-claim (control recorded the claim, its reply never came back).
    Each browser's record is its own, keyed by its lock: the first still asks (its press is not lost), the second's
    lock (nothing pressed in it) closes with no owner step."""
    first = _pressed(env)
    _restart(env, first)
    second = _flow(env)  # another browser: its own control
    second.task = first.task
    monkeypatch.setattr(surface, "_CLAIM_TIMEOUT_S", 0.1)
    second.ctl.silent = {surface.CLAIM_METHOD}
    real = second.ctl.handle

    def claimed_then_silent(ws, msg):  # control records the claim; its reply is lost with the process
        if msg.get("method") == surface.CLAIM_METHOD:
            second.ctl.answer(ws, msg["method"], msg.get("params") or {}, None)
        return real(ws, msg)

    second.ctl.handle = claimed_then_silent
    assert surface.claim_payment_surface(second.sup(), rt.INSPECTED)["error_type"] == surface.UNAVAILABLE
    _restart(env, second)
    second.ctl.silent, second.ctl.own = set(), True
    assert second.act()["error_type"] == orphan.CLOSED and second.ctl.ended == []
    bs.SUPERVISOR_REGISTRY.stop(first.task)
    env.ctl, first.ctl.own = first.ctl, True  # the task is back on the first browser
    assert first.act()["error_type"] == orphan.ORPHANED and first.ctl.facts["presses"] == 1


def _settled(env, monkeypatch):
    """The confirmation was read (control's record says settled) but no new tab could be opened, so the payment tab
    stayed open and locked, and Hermes restarted before payment_close."""
    flow = _flow(env)
    flow.fill()
    flow.ctl.page.after = dict(rt.PAID)
    assert flow.press("JETZT KAUFEN")["payment_detected"] is True

    async def no_tab(*_a, **_k):
        raise ConnectionError("the new tab could not be opened")

    monkeypatch.setattr(done, "_open_tab", no_tab)
    out = json.loads(vault_tool._payment_done_action(flow.task, ""))
    assert out["success"] is True and out["note"] == done._NO_NEW_TAB and flow.ctl.lock == {"TAB"}, out
    assert flow.ctl.facts["settled"] is True and flow.ctl.facts["ordered"] is True
    _restart(env, flow)
    return flow


@pytest.mark.parametrize("same_task", [True, False])
@pytest.mark.parametrize("via", ["call", "payment_close"])
def test_a_settled_orphaned_lock_is_closed_and_says_the_purchase_is_done_never_fill_again(env, monkeypatch,
                                                                                         same_task, via):
    """The lock closes with no owner step, and the answer says the purchase is done: never "nothing was pressed, fill
    again" (a second purchase), for the same task or another, on a payment call or on payment_close."""
    flow = _settled(env, monkeypatch)
    caller = flow if same_task else _flow(env, flow.ctl)
    caller.ctl.own = same_task
    if via == "call":
        out = caller.act()
        want = orphan._SETTLED if same_task else orphan._SETTLED_OTHER
        assert out["error_type"] == orphan.SETTLED and out["error"] == want + orphan._RETRY_NOW, out
        text = out["error"]
    else:
        out = caller.close()
        want = orphan._SETTLED_NOTE if same_task else orphan._SETTLED_OTHER_NOTE
        assert out["success"] is True and out["closed_tabs"] == 1 and out["note"] == want, out
        text = out["note"]
    if same_task:
        assert "purchase is done" in text and "Do not buy it again" in text, text
    else:  # another session's: it may be the same purchase asked again, so it never says whose it is (review r12)
        assert "another of Sera's sessions" in text and "that purchase is done" in text, text
        assert "If the owner's request may be that same purchase" in text and "do not buy it again" in text, text
        assert "ask him before any new purchase" in text and "retry the call you wanted" in text, text
    assert "Nothing was pressed" not in text and "nothing was pressed" not in text and "fill" not in text, text
    assert len(caller.ctl.closes()) == 1 and caller.ctl.lock == set() and caller.ctl.adoptions() == []
    assert caller.ctl.ended == [], "answered once it was said"


@pytest.mark.parametrize("text", [orphan._SETTLED, orphan._SETTLED_OTHER, orphan._SETTLED_NOTE,
                                  orphan._SETTLED_OTHER_NOTE])
def test_a_settled_texts_say_the_confirmation_was_read_and_never_claim_a_restart(text):
    """A settled row also stays when payment_done's release proof timed out (no restart at all): the texts name what
    the record shows (the order confirmation was read, that purchase is done), not why the row is still there."""
    assert "restart" not in text.lower() and "confirmation was already read" in text, text
    assert "purchase is done" in text and ("buy it again" in text), text


def test_a_lost_close_reply_on_a_settled_lock_still_says_the_purchase_is_done_on_the_retry(env, monkeypatch):
    """Control closed the tabs but its reply never came back (nothing answered, the row survives in control): the
    call says retry, and the retry, on the slot control released meanwhile, still says that purchase is done."""
    monkeypatch.setattr(orphan, "_CALL_TIMEOUT_S", 0.05)
    flow = _settled(env, monkeypatch)
    flow.ctl.own = True
    real = flow.ctl.handle

    def closed_reply_lost(ws, msg):
        out = real(ws, msg)
        return None if msg.get("method") == orphan.CLOSE_METHOD else out

    flow.ctl.handle = closed_reply_lost
    out = flow.act()
    assert out["error_type"] == orphan.UNANSWERED and flow.ctl.lock == set() and len(flow.ctl.ended) == 1, out
    flow.ctl.handle = real
    monkeypatch.setattr(orphan, "_CALL_TIMEOUT_S", 5.0)
    _freed(flow)  # "retry in a moment": the browser is attached again
    out = flow.act()
    assert out["error_type"] == orphan.SETTLED and out["error"] == orphan._SETTLED + orphan._RETRY_NOW, out
    assert flow.ctl.ended == []


def test_a_settled_orphaned_lock_whose_release_comes_later_still_says_it_is_done(env, monkeypatch):
    """The close went out but control's watcher has not released yet: the answer keeps the settled outcome and adds
    the retry, never the clean-lock text; the row stays for the retry."""
    monkeypatch.setattr(orphan, "_RELEASE_WAIT_S", 0.0)
    flow = _settled(env, monkeypatch)
    flow.ctl.own, flow.ctl.slow = True, True
    out = flow.act()
    assert out["error_type"] == orphan.SETTLED and out["error"] == orphan._SETTLED + orphan._RETRY_SOON, out
    assert "retry" in out["error"] and "fill" not in out["error"]


@pytest.mark.parametrize("race", [rt.test_concurrent_get_or_start_loser_park_is_adopted_on_next_payment_action,
                                  rt.test_park_after_registry_stop_is_adopted_on_next_payment_action])
def test_a_record_on_its_way_to_the_tasks_next_supervisor_is_adopted_never_closed(env, monkeypatch, race):
    """While the owner's Return hands the lock to the task's next supervisor (its native socket already
    gone, the record not yet parked or parked and not yet taken back), the lock looks orphaned to control; the record
    is adopted with its ticket, never closed."""
    race(env, monkeypatch)
    assert env.ctl.closes() == []


def test_the_slots_first_payment_call_after_control_cleared_a_lock_with_a_press_is_the_owner_question_once(env):
    """J-4154 (D-0984 a): Hermes' connection to a pressed-in lock was gone (a restart, a lost socket) and control
    cleared it itself (its auto-clear after the payment hold). The claiming session's next payment call, a fill or
    not, is refused with the question and fills nothing; a row that ends later asks once more. After that the calls go
    on: the card names the presses and asks him to confirm he has not paid, a declined card leaves the rows, only his
    tap answers them."""
    first = _pressed(env)
    _restart(env, first)
    first.ctl.close_owning()
    (row,) = first.ctl.ended
    out = first.act()
    assert out["error_type"] == orphan.ORPHANED and out["error"] == orphan._ENDED_ASK_TEXT, out
    assert "went through" in out["error"] and "did not" in out["error"]
    assert first.ctl.ended == [row] and _answers(first.ctl) == []
    late = {**row, "claimed_at": row["claimed_at"] + 5}
    first.ctl.ended.append(late)  # another lock of the slot ended meanwhile, with a press
    assert first.act()["error_type"] == orphan.ORPHANED, "a row not asked yet asks"
    assert first.act().get("error_type") != orphan.ORPHANED, "once per row"
    out, card = first.card_fill(answer="decline")
    assert out["success"] is False and out["error_type"] != orphan.ORPHANED and card is not None, (out, card)
    assert rt.PRESSED % "2 times" in card and prompt.RETURNED_CONFIRMS in card and first.ctl.ended == [row, late]
    out, card = first.card_fill()
    assert out["success"] is True and first.ctl.ended == []
    assert _answers(first.ctl) == [row["claimed_at"], late["claimed_at"]]


def test_a_row_that_does_not_read_back_never_blocks_the_slot_and_the_others_are_read(env):
    """J-4136: control wrote ``claimed_at`` 0 for an ended row that did not read back from its state file (its facts
    unknown). Before, Hermes read the whole record as an older control and every card fill asked the owner for good.
    Now that row asks (the question once, then his card names it and his tap answers it by that key) and a clean row
    beside it is answered and read as usual."""
    flow = _flow(env)
    flow.fill()
    _restart(env, flow)
    flow.ctl.close_owning()
    (clean,) = flow.ctl.ended
    broken = {"claimed_at": 0.0, "presses": 0, "known": False, "ordered": False, "settled": False,
              "human_had": False, "ended_by": "", "closes": 0}
    flow.ctl.ended.append(broken)
    out = flow.act()
    assert out["error_type"] == orphan.ORPHANED and out["error"] == orphan._ENDED_ASK_TEXT, out
    assert flow.ctl.ended == [broken] and _answers(flow.ctl) == [clean["claimed_at"]], "the clean row was answered"
    out, card = flow.card_fill()
    assert out["success"] is True and prompt.EARLIER_LINE in card and prompt.RETURNED_CONFIRMS in card, (out, card)
    assert flow.ctl.ended == [] and _answers(flow.ctl) == [clean["claimed_at"], 0.0], "his tap answered it"


def test_a_key_control_adds_later_does_not_make_every_card_fill_ask_the_owner(env):
    """J-4136: control's reply with a key this Hermes does not know (on the record and on a row) is read as the
    record it is: the clean ended row is answered and the fill goes on, never the older-control question."""
    flow = _flow(env)
    flow.fill()
    _restart(env, flow)
    flow.ctl.close_owning()
    real = flow.ctl.owner
    flow.ctl.owner = lambda: {**real(), "future": 1, "ended": [{**row, "future": 2} for row in real()["ended"]]}
    out, card = flow.card_fill()
    assert out["success"] is True and "earlier payment" not in card, (out, card)
    assert flow.ctl.ended == [], "the clean row was answered"


def test_no_text_says_hermes_restarted_where_a_lost_socket_is_also_possible():
    """J-4139: an orphaned lock also comes from a lost socket, so no text Sera reads blames a restart; the two that
    said so name only that Hermes' connection was gone."""
    texts = {name: text for name, text in vars(orphan).items() if name.startswith("_") and not name.startswith("__")
             and isinstance(text, str)
             and len(text) > 60}
    assert len(texts) >= 12, sorted(texts)
    assert [name for name, text in texts.items() if "restart" in text.lower()] == []
    assert "Hermes connection was gone" in orphan._CLOSED_TEXT and "Hermes connection is gone" in orphan._ASK_TEXT


@pytest.mark.parametrize("control, via, error_type, text_name", [
    ("refuse", "call", orphan.UNANSWERED, "_REFUSED_CLEAN_TEXT"),  # J-4225: a clean lock has no order to ask about
    ("refuse", "payment_close", orphan.ORPHANED, "_REFUSED_TEXT"),  # a press: the owner is asked
    ("silent", "call", orphan.UNANSWERED, "_UNANSWERED_TEXT"),
    ("silent", "payment_close", orphan.UNANSWERED, "_UNANSWERED_TEXT")])
def test_a_refused_close_asks_the_owner_only_when_an_order_may_exist_and_a_close_with_no_answer_says_retry(
        env, monkeypatch, control, via, error_type, text_name):
    """J-4155, J-4225: control refusing to close the lock (a person has the browser, it is changing hands) is not the
    same as control not answering. After a press (payment_close is the owner's answer) a refusal is the owner question
    (nothing is closed from here); on a clean lock there is no order to ask about, so it says retry like no answer; the
    lock stays in all of them, and the retry closes it."""
    flow = _pressed(env) if via == "payment_close" else _flow(env)  # a press: payment_close is the owner's answer
    if via == "call":
        flow.fill()
    monkeypatch.setattr(orphan, "_CALL_TIMEOUT_S", 0.2)
    _restart(env, flow)
    flow.ctl.own = True
    setattr(flow.ctl, control, {orphan.CLOSE_METHOD})
    out = flow.act() if via == "call" else flow.close()
    if via == "call":
        assert out["error_type"] == error_type and out["error"] == getattr(orphan, text_name), out
    else:
        assert out["success"] is False and out["closed_tabs"] == 0 and out["lock_released"] is False, out
        assert out["error"] == getattr(orphan, text_name) and out["error_type"] == error_type
    assert flow.ctl.lock == {"TAB"} and flow.ctl.gone == set()
    assert ("went through" in out["error"]) is (text_name == "_REFUSED_TEXT")
    setattr(flow.ctl, control, set())
    after = flow.act() if via == "call" else flow.close()
    assert (after["error_type"] == orphan.CLOSED) if via == "call" else (after["success"] is True), after
    assert flow.ctl.lock == set()


def test_a_row_of_a_lock_sera_closed_herself_is_not_put_to_the_owner_again(env):
    """J-4154: payment_close's own note already tells Sera to ask the owner about a lock she pressed in; the row it
    leaves is named on the next card and answered by his tap, not asked a second time by the next payment call."""
    flow = _pressed(env)
    assert flow.close()["success"] is True and len(flow.ctl.ended) == 1
    rt._reopen(flow)
    out, card = flow.card_fill()
    assert out["success"] is True and rt.PRESSED % "1 time" in card and flow.ctl.ended == [], (out, card)


def _rec(**facts):
    return {"locked": True, "native_connected": False, "claimed_at": 5.0, "ended": [], "own": True, "presses": 0,
            "known": True, "ordered": False, "settled": False, "human_had": False, "asks": False, "closes": 0, **facts}


@pytest.mark.parametrize("reply, facts, closed", [
    ({"closed": []}, {}, 0),  # nothing closed, none closed before: control refused (a person has the browser)
    ({"closed": []}, {"closes": 1}, None),  # its tabs were closed before: it only waits for its release
    ({"closed": []}, {"closes": 1, "human_had": True}, 0),  # J-4225: a human-held slot closed before: still a refusal
    ("old", {"closes": 1}, 0),  # an error reply is control's refusal whatever was closed before
    (None, {}, None),  # no answer: retry
])
def test_a_close_that_closed_nothing_is_a_refusal_or_a_retry_by_what_control_said(monkeypatch, reply, facts, closed):
    monkeypatch.setattr(orphan, "_call", lambda sup, method, params=None: reply)
    assert orphan._close(object(), _rec(**facts)) == (closed, False)


@pytest.mark.parametrize("found, error_type, asks", [("ask", orphan.ORPHANED, True), ("clean", orphan.UNANSWERED, False),
                                                    ("settled", orphan.UNANSWERED, False)])
def test_a_refused_close_asks_the_owner_about_an_order_only_when_one_may_exist(found, error_type, asks):
    out = orphan._not_closed(0, found)
    assert out["error_type"] == error_type and ("went through" in out["error"]) is asks, out


@pytest.mark.parametrize("pressed, known, marked", [(True, True, True), (None, False, True), (False, True, False)])
def test_payment_close_marks_a_lock_asked_only_when_its_note_asks_the_owner(monkeypatch, pressed, known, marked):
    """J-4225: the note after a close names the owner question when something was pressed or it is unknown; "Hermes
    pressed nothing in this lock" asks nothing, so its row is still put to him if control's record asks."""
    class Sup:
        """A supervisor, weakly referenced by the lock records."""

    sup = Sup()
    gen = surface._LockGen(known=known)
    gen.pressed, gen.claimed_at = bool(pressed), 5.0
    monkeypatch.setattr(orphan, "_ASKED", set())
    with surface._LOCK:
        surface._HELD.add(sup)
        surface._GENS[sup] = gen
    try:
        assert surface.admit_close(sup) == (True, pressed)
    finally:
        surface.end_close()
        with surface._LOCK:
            surface._HELD.discard(sup)
            surface._GENS.pop(sup, None)
    assert (("s1", 5.0) in orphan._ASKED) is marked


def test_an_ended_row_asked_on_one_slot_is_still_asked_on_another_with_the_same_lock_key(monkeypatch):
    """J-4225: the lock key (``claimed_at``) is control's per slot; two slots (or two unreadable rows, key 0) can hold the same
    number. The question put for one slot's row is not taken as put for another's."""
    slots = {}
    monkeypatch.setattr(orphan, "window_key", lambda sup: slots[sup])
    monkeypatch.setattr(orphan, "_ASKED", set())
    monkeypatch.setattr(orphan, "answer", lambda sup, claimed_at: True)
    a, b = object(), object()
    slots.update({a: "slot-a", b: "slot-b"})
    rec = _rec(ended=[{**_rec(asks=True), "claimed_at": 7.0, "ended_by": "watcher", "ended_at": 8.0}])
    assert orphan._ended(a, rec, ask=True)["error_type"] == orphan.ORPHANED
    assert orphan._ended(a, rec, ask=True) is None  # asked once
    assert orphan._ended(b, rec, ask=True)["error_type"] == orphan.ORPHANED  # the other slot's row is its own question
