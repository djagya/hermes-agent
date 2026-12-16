"""A card-payment lock whose Hermes connection is gone after a restart is closed by Sera's own
payment calls when Hermes' stored record of it shows no Pay press and no order, else the owner is asked whether the
order went through; never an adoption without a ticket, never "ask a person to look".

The integration tests run at the controller/native boundary: the real CDPSupervisor, the vault tool's entries and
the real ``fill_payment`` (its inspection and commit faked, as in test_browser_payment_return) on a fake browser
control that keeps browser control's control-v1 contract: the claim's socket is
native; ``Hermes.paymentSurfaceOwner`` answers booleans on every connection; ``Hermes.closePaymentSurface`` is refused
while the native connection is open and otherwise closes exactly the owning tabs, and its watcher releases the lock on
that proof (control's close rows are not read: the store is the evidence). A restart is the process's memory gone (lock records, payments,
carries, the adoption ticket) with the store under HERMES_HOME left. No real Chrome, no card, no merchant."""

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

env = rt.env  # the fixture: the fake route, lease and fill steps


class Control(rt.Control):
    """test_browser_payment_return's control plus the orphaned-lock contract. ``task_match``: whether the asking
    lease runs the claiming task (control computes it from its leases; the runtime only reads the boolean)."""

    def __init__(self):
        super().__init__()
        self.task_match, self.silent = False, set()

    def handle(self, ws, msg):
        if msg.get("method") in self.silent:  # control does not answer (unreachable): nothing changes
            self.calls.append((ws, msg.get("method"), msg.get("params") or {}))
            return None
        return super().handle(ws, msg)

    def answer(self, ws, method, params, sid):
        if self.native is not None and self.native.closed:
            self.native = None
        if method == orphan.OWNER_METHOD:
            locked = bool(self.lock)
            return {"locked": locked, "native_connected": self.native is not None,
                    "task_match": locked and self.task_match}
        if method == orphan.CLOSE_METHOD:
            if not self.lock or self.native is not None:
                raise RuntimeError("payment_surface_unavailable: a native connection is open")
            return {"slot_id": "s1", "closed": self.close_owning()}
        return super().answer(ws, method, params, sid)

    def close_owning(self):
        """control's close (its auto-clear after the payment hold, an operator, the board, a task): the owning tabs
        closed, its watcher sees them destroyed and releases the lock."""
        targets = sorted(self.lock)
        self.lock, self.native, self.ticket = set(), None, None
        return targets

    def closes(self):
        return [c for c in self.calls if c[1] == orphan.CLOSE_METHOD]

    def adoptions(self):
        return [c for c in self.calls if c[1] == rt.ADOPT]


def _flow(env, ctl=None):
    flow = rt.Flow(env)
    flow.ctl = env.ctl = ctl or Control()
    return flow


@pytest.fixture
def home(env, tmp_path):
    env.monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    _forget(env)
    env.monkeypatch.setattr("tools.browser_payment_card_values.slot_of", lambda sup, route=None: "s1")
    return tmp_path / "browser" / "payment-returned.json"


def _forget(env):
    for name in ("_RETURNED", "_UNREAD", "_LOCKS", "_PARKED"):
        env.monkeypatch.setattr(ret, name, {})


def _restart(env, *flows):
    """The gateway restarts: its sockets end with it (control keeps the lock and its owning tabs, the native
    connection is gone) and so does its memory; the store stays."""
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
    _forget(env)
    assert env.ctl.lock and (env.ctl.native is None or env.ctl.native.closed), "the lock outlives the process"


def _freed(flow):
    """The browser is free again: the supervisor's status-only socket saw the release and attached."""
    wait_until(lambda: flow.sup().snapshot().active, what="attached after the release")


def _stored(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_the_same_task_after_a_restart_closes_its_own_orphaned_lock_and_fills_again(env, home):
    """Its stored lock shows no Pay press and no order: its next payment call closes the lock's tabs through control
    (no adoption: the ticket died with the process), control releases on its watcher's proof, and the fill goes on as
    a fresh one."""
    flow = _flow(env)
    flow.fill()
    assert _stored(home)["locks"][flow.task] == {"tabs": ["TAB"], "known": True, "pay_presses": 0, "ordered": False,
                                                 "slot": "s1"}
    _restart(env, flow)
    flow.ctl.task_match = True
    out = flow.act()
    assert out["error_type"] == orphan.CLOSED and "Open the checkout again" in out["error"], out
    assert len(flow.ctl.closes()) == 1 and flow.ctl.lock == set() and flow.ctl.adoptions() == []
    assert flow.task not in _stored(home)["locks"]
    _freed(flow)
    out, card = flow.card_fill()
    assert out["success"] is True and "came back" not in card, (out, card)


def test_another_task_closes_an_orphaned_lock_whose_stored_record_shows_no_pay_press(env, home):
    first = _flow(env)
    first.fill()
    _restart(env, first)
    other = _flow(env, first.ctl)
    out = other.act()
    assert out["error_type"] == orphan.CLOSED and len(other.ctl.closes()) == 1, out
    _freed(other)
    assert other.card_fill()[0]["success"] is True


@pytest.mark.parametrize("same_task", [True, False])
def test_an_orphaned_lock_with_a_pay_press_asks_the_owner_and_is_closed_only_by_payment_close(env, home, same_task):
    """Sera pressed Pay before the restart. Nothing is closed and no card is filled until she has asked the
    owner; payment_close (after his answer) closes it the same way, and the next checkout's card names the press."""
    first = _flow(env)
    first.fill()
    assert first.press("JETZT KAUFEN")["pay_pressed"] is True
    assert _stored(home)["locks"][first.task]["pay_presses"] == 1
    _restart(env, first)
    flow = first if same_task else _flow(env, first.ctl)
    flow.ctl.task_match = same_task
    out = flow.act()
    assert out["error_type"] == orphan.ORPHANED and "ask the owner" in out["error"], out
    out, card = flow.card_fill()
    assert out["error_type"] == orphan.ORPHANED and card is None, "no fill, no card before his answer"
    assert flow.ctl.closes() == [] and flow.ctl.lock == {"TAB"}
    closed = flow.close()
    assert closed["success"] is True and closed["lock_released"] is True, closed
    assert closed["note"] == orphan._ANSWERED_NOTE and len(flow.ctl.closes()) == 1
    rt._reopen(flow)
    out, card = flow.card_fill()
    pressed = rt.PRESSED % "1 time" if same_task else rt.PRESSED.replace("this", "that earlier") % "1 time"
    assert out["success"] is True and pressed in card, card


def test_another_tasks_next_card_names_an_earlier_payment_by_another_task_not_one_that_came_back(env, home):
    """D-0984 a: the asking task carries another task's orphaned lock with its Pay press. After the owner's answer and
    payment_close, its new checkout's card says an earlier payment on this browser by another task may have pressed
    Pay or placed an order and asks whether that order went through; it never says this payment came back. The fact
    survives a restart (the store keeps it)."""
    first = _flow(env)
    first.fill()
    assert first.press("JETZT KAUFEN")["pay_pressed"] is True
    _restart(env, first)
    other = _flow(env, first.ctl)
    assert other.act()["error_type"] == orphan.ORPHANED
    assert _stored(home)["tasks"][other.task]["other_task"] is True
    assert other.close()["success"] is True
    _forget(env)  # this process's memory of the carry gone: the store keeps it
    rt._reopen(other)
    out, card = other.card_fill()
    assert out["success"] is True, out
    assert ("<b>An earlier payment on this browser, by another of Sera's tasks, may have pressed Pay or placed an "
            "order (Hermes lost its connection to it): did that order go through?</b>") in card, card
    assert "<b>Sera already pressed Pay 1 time in that earlier payment;" in card and "came back" not in card, card


def test_a_pay_press_on_the_wire_when_hermes_died_still_asks_the_owner(env, home, monkeypatch):
    """The press was recorded in the store before it went out; the process ended before it was booked."""
    flow = _flow(env)
    flow.fill()

    async def died(*_a, **_k):
        raise ConnectionError("the process ended with the press on the wire")

    monkeypatch.setattr(surface, "_press_now", died)
    flow.press("JETZT KAUFEN")
    assert _stored(home)["locks"][flow.task]["pay_presses"] == 1
    _restart(env, flow)
    flow.ctl.task_match = True
    assert flow.act()["error_type"] == orphan.ORPHANED and flow.ctl.closes() == []


@pytest.mark.parametrize("store", ["two", "none", "unreadable"])
def test_an_orphaned_lock_the_store_cannot_tie_to_one_clean_record_is_asked_about_never_closed(env, home, store):
    """Two stored locks holding its tabs (ambiguous), none (another profile's, a lost write) or a store that cannot be
    read: unknown presses, so the owner is asked and nothing is closed."""
    first = _flow(env)
    first.fill()
    _restart(env, first)
    stored = _stored(home)
    if store == "two":
        stored["locks"]["t-other"] = dict(stored["locks"][first.task])
        home.write_text(json.dumps(stored), encoding="utf-8")
    else:
        home.write_text("{" if store == "unreadable" else json.dumps({"tasks": {}}), encoding="utf-8")
    other = _flow(env, first.ctl)
    assert other.act()["error_type"] == orphan.ORPHANED and other.ctl.closes() == []
    assert other.ctl.lock == {"TAB"}


def test_an_unanswered_control_keeps_the_orphaned_lock_and_says_retry_with_no_owner_step(env, home, monkeypatch):
    monkeypatch.setattr(orphan, "_CALL_TIMEOUT_S", 0.05)
    flow = _flow(env)
    flow.fill()
    _restart(env, flow)
    flow.ctl.task_match, flow.ctl.silent = True, {orphan.OWNER_METHOD}
    out = flow.act()
    assert out["error_type"] == orphan.UNANSWERED and "Retry" in out["error"] and "owner" not in out["error"], out
    assert flow.ctl.closes() == [] and flow.ctl.lock == {"TAB"} and _stored(home)["tasks"] == {}
    flow.ctl.silent = set()
    assert flow.act()["error_type"] == orphan.CLOSED


def test_a_live_native_connection_is_never_closed(env, home):
    """Another task's payment still running (its native socket open): its lock is not orphaned."""
    first = _flow(env)
    first.fill()
    other = _flow(env, first.ctl)
    out = other.act()
    assert out["error_type"] == surface.LOCK_FOREIGN and other.ctl.closes() == [] and other.ctl.lock == {"TAB"}, out


def _pressed_then_closed_by_control(env):
    """Sera pressed Pay (no confirmation), Hermes restarted, and control closed the orphaned lock itself (its
    auto-clear after the payment hold, an operator, the board): the slot is free and only the store remembers it."""
    first = _flow(env)
    first.fill()
    assert first.press("JETZT KAUFEN")["pay_pressed"] is True
    _restart(env, first)
    first.ctl.close_owning()
    return first


@pytest.mark.parametrize("same_task", [True, False])
def test_after_control_closed_a_lock_with_a_pay_press_every_task_asks_until_payment_close(env, home, same_task):
    """The reviewer probes: control closed the lock and no close row is read. The same task and another one (a new
    session after the restart) alike: no fill until the owner is asked; the stored lock keeps asking, any task of the
    profile, until payment_close after his answer ends it; the next checkout's card names the press."""
    first = _pressed_then_closed_by_control(env)
    flow = first if same_task else _flow(env, first.ctl)
    for caller in (flow, flow, _flow(env, first.ctl)):
        out, card = caller.card_fill()
        assert out["error_type"] == orphan.ORPHANED and out["error"] == orphan._ENDED_ASK_TEXT and card is None, out
    assert first.task in _stored(home)["locks"], "the stored lock is the evidence until his answer"
    closed = flow.close()
    assert closed == {"success": True, "closed_tabs": 0, "lock_released": True, "note": orphan._ANSWERED_NOTE,
                      "pressed_in_lock": None}, closed
    assert _stored(home)["locks"] == {}
    out, card = flow.card_fill()
    pressed = rt.PRESSED % "1 time" if same_task else rt.PRESSED.replace("this", "that earlier") % "1 time"
    assert out["success"] is True and pressed in card, (out, card)


def test_another_tasks_stored_lock_with_no_pay_press_that_control_closed_is_forgotten_and_the_fill_goes_on(env, home):
    first = _flow(env)
    first.fill()
    _restart(env, first)
    first.ctl.close_owning()
    other = _flow(env, first.ctl)
    out, card = other.card_fill()
    assert out["success"] is True and "came back" not in card and "earlier payment" not in card, (out, card)
    assert first.task not in _stored(home)["locks"] and other.task not in _stored(home)["tasks"]


def test_when_the_owner_says_the_order_went_through_payment_close_ends_it_and_nothing_is_bought_again(env, home):
    """D-0984 a, either answer: every text tells Sera to call payment_close after his answer and, when it went through,
    not to buy it again; that close ends the orphaned lock and its stored record."""
    first = _flow(env)
    first.fill()
    assert first.press("JETZT KAUFEN")["pay_pressed"] is True
    _restart(env, first)
    other = _flow(env, first.ctl)
    out = other.act()
    assert out["error_type"] == orphan.ORPHANED and out["error"] == orphan._ASK_TEXT, out
    went_through = "If he says it went through, do not buy it again: tell him it is done."
    for text in (orphan._ASK_TEXT, orphan._ENDED_ASK_TEXT, orphan._ANSWERED_NOTE):
        assert went_through in text and "Only if he says it did not" not in text, text
    assert "after either answer payment_close; if it went through do not buy it again" in " ".join(
        vault_tool.BROWSER_VAULT_SCHEMA["description"].split())
    closed = other.close()
    assert closed["success"] is True and closed["closed_tabs"] == 1 and closed["note"] == orphan._ANSWERED_NOTE
    assert other.ctl.lock == set() and first.task not in _stored(home)["locks"]


def test_payment_done_after_control_closed_a_lock_with_no_pay_press_says_fill_again(env, home):
    flow = _flow(env)
    flow.fill()
    _restart(env, flow)
    flow.ctl.close_owning()
    out = json.loads(vault_tool._payment_done_action(flow.task, ""))
    assert out["error_type"] == orphan.CLOSED and "closed by browser control" in out["error"], out


def test_a_lock_this_process_ended_itself_leaves_no_stored_lock(env, home):
    """payment_close (and payment_done) end the task's stored lock: a later lock of the slot is never read as it."""
    flow = _flow(env)
    flow.fill()
    assert flow.close()["lock_released"] is True
    assert flow.task not in _stored(home)["locks"]


def test_payment_done_keeps_the_stored_lock_until_it_saw_the_payment_tab_closed(env, home, monkeypatch):
    """The confirmation read, but no new tab could be opened: the payment tab stays open and locked, so its stored
    lock stays (a restart then finds it, never an unknown lock). Once the tab is closed it is gone."""
    flow = _flow(env)
    flow.fill()
    flow.ctl.page.after = dict(rt.PAID)
    assert flow.press("JETZT KAUFEN")["payment_detected"] is True

    async def no_tab(*_a, **_k):
        raise ConnectionError("the new tab could not be opened")

    real = done._open_tab
    monkeypatch.setattr(done, "_open_tab", no_tab)
    out = json.loads(vault_tool._payment_done_action(flow.task, ""))
    assert out["success"] is True and out["note"] == done._NO_NEW_TAB and flow.ctl.lock == {"TAB"}, out
    assert flow.task in _stored(home)["locks"]
    monkeypatch.setattr(done, "_open_tab", real)
    out = json.loads(vault_tool._payment_done_action(flow.task, ""))
    assert out["payment_tab_closed"] is True and flow.task not in _stored(home)["locks"], out


@pytest.mark.parametrize("race", [rt.test_concurrent_get_or_start_loser_park_is_adopted_on_next_payment_action,
                                  rt.test_park_after_registry_stop_is_adopted_on_next_payment_action])
def test_a_record_on_its_way_to_the_tasks_next_supervisor_is_adopted_never_closed(env, home, monkeypatch, race):
    """While the owner's Return hands the lock to the task's next supervisor (its native socket already
    gone, the record not yet parked or parked and not yet taken back), the lock looks orphaned to control; the record
    is adopted with its ticket, never closed."""
    monkeypatch.setattr(rt, "Control", Control)
    race(env, monkeypatch)
    assert env.ctl.closes() == []
