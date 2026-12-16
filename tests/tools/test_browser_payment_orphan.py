"""A card-payment lock whose Hermes connection is gone (a restart, the owner's take) is closed by Sera's own payment
calls when the file of its claim shows no Pay press, no order and that the owner never had the tab, else the owner
is asked whether the order went through; never an adoption without a ticket, never "ask a person to look". Once
such a lock ended, the slot's next card names it until his tap on that card.

The integration tests run at the controller/native boundary: the real CDPSupervisor, the vault tool's entries and
the real ``fill_payment`` (its inspection and commit faked, as in test_browser_payment_return) on a fake browser
control that keeps browser control's control-v1 contract: the claim's socket is native;
``Hermes.paymentSurfaceOwner`` answers booleans on every connection; ``Hermes.closePaymentSurface`` is refused while
the native connection is open and otherwise closes exactly the owning tabs, and its watcher releases the lock on
that proof. A restart is the process's memory gone (lock records, payments, carries, the adoption ticket) with the
files under HERMES_HOME left. No real Chrome, no card, no merchant."""

from __future__ import annotations

import errno
import json

import pytest

from hermes_constants import hermes_home_key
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
OTHERS_PRESS = rt.PRESSED.replace("this", "that earlier") % "1 time"
OTHER_TASK = f"<b>{prompt.OTHER_TASK_LINE}</b>"


class Control(rt.Control):
    """test_browser_payment_return's control plus the orphaned-lock contract. ``task_match``: whether the asking
    lease runs the claiming task (control computes it from its leases; the runtime only reads the boolean).
    ``slow``: its watcher has not yet seen the closed tabs destroyed (the lock stays until :meth:`release`)."""

    def __init__(self):
        super().__init__()
        self.task_match, self.silent, self.slow, self.gone = False, set(), False, set()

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
        that are still open closed; its watcher sees them destroyed and releases the lock (later when ``slow``)."""
        targets = sorted(self.lock - self.gone)
        self.gone |= set(targets)
        if not self.slow:
            self.release()
        return targets

    def release(self):
        self.lock, self.native, self.ticket, self.gone = set(), None, None, set()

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
    env.slot = "s1"
    env.monkeypatch.setattr("tools.browser_payment_card_values.slot_of", lambda sup, route=None: env.slot)
    return tmp_path


def _forget(env):
    for name in ("_RETURNED", "_UNREAD", "_PARKED"):
        env.monkeypatch.setattr(ret, name, {})


def _restart(env, *flows):
    """The gateway restarts: its sockets end with it (control keeps the lock and its owning tabs, the native
    connection is gone) and so does its memory; the files stay."""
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


def _files(slot="s1"):
    """The slot's claim files (``browser_payment_claims``) of this profile, oldest first."""
    from tools import browser_payment_claims as claims

    return [rec for _name, rec in claims.read(hermes_home_key(), slot)]


def _pressed(env, ctl=None):
    flow = _flow(env, ctl)
    flow.fill()
    assert flow.press("JETZT KAUFEN")["pay_pressed"] is True
    return flow


def test_the_same_task_after_a_restart_closes_its_own_orphaned_lock_and_fills_again(env, home):
    """Its claim's file shows no Pay press and no order: its next payment call closes the lock's tabs through control
    (no adoption: the ticket died with the process), control releases on its watcher's proof, and the fill goes on as
    a fresh one; the clean file goes once a call sees the slot unlocked."""
    flow = _flow(env)
    flow.fill()
    assert _files() == [{"slot": "s1", "task": flow.task, "tabs": ["TAB"], "known": True, "pay_presses": 0,
                         "ordered": False, "owner_had": False, "settled": False}]
    _restart(env, flow)
    flow.ctl.task_match = True
    out = flow.act()
    assert out["error_type"] == orphan.CLOSED and "Open the checkout again" in out["error"], out
    assert len(flow.ctl.closes()) == 1 and flow.ctl.lock == set() and flow.ctl.adoptions() == []
    _freed(flow)
    out, card = flow.card_fill()
    assert out["success"] is True and "came back" not in card and "earlier payment" not in card, (out, card)
    assert [f["pay_presses"] for f in _files()] == [0], "only the new claim's file"


def test_another_task_closes_an_orphaned_lock_whose_file_shows_no_pay_press(env, home):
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
    """Sera pressed Pay before the restart. Nothing is closed and no card is filled until she has asked the owner;
    payment_close (after his answer) closes it the same way, and the next checkout's card names the press until his
    tap on it."""
    first = _pressed(env)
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
    pressed = rt.PRESSED % "1 time" if same_task else OTHERS_PRESS
    assert out["success"] is True and pressed in card and prompt.RETURNED_CONFIRMS in card, card
    assert [f["task"] for f in _files()] == [flow.task] and _files()[0]["pay_presses"] == 0, "his tap answered it"


def test_a_pay_press_on_the_wire_when_hermes_died_still_asks_the_owner(env, home, monkeypatch):
    """The press was written to the claim's file before it went out; the process ended before it was booked."""
    flow = _flow(env)
    flow.fill()

    async def died(*_a, **_k):
        raise ConnectionError("the process ended with the press on the wire")

    monkeypatch.setattr(surface, "_press_now", died)
    flow.press("JETZT KAUFEN")
    assert _files()[0]["pay_presses"] == 1
    _restart(env, flow)
    flow.ctl.task_match = True
    assert flow.act()["error_type"] == orphan.ORPHANED and flow.ctl.closes() == []


@pytest.mark.parametrize("files", ["two", "none", "unreadable"])
def test_an_orphaned_lock_no_single_clean_file_holds_is_asked_about_never_closed(env, home, files):
    """Two files holding its tabs (ambiguous), none (another profile's, an older runtime's) or one that cannot be
    read: unknown presses, so the owner is asked and nothing is closed."""
    first = _flow(env)
    first.fill()
    _restart(env, first)
    (path,) = (home / "browser" / "payment-locks").glob("s1.*.json")
    if files == "two":
        path.with_name("s1.1.1.json").write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    elif files == "none":
        path.unlink()
    else:
        path.write_text("{", encoding="utf-8")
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
    assert flow.ctl.closes() == [] and flow.ctl.lock == {"TAB"} and len(_files()) == 1
    flow.ctl.silent = set()
    assert flow.act()["error_type"] == orphan.CLOSED


def test_a_live_native_connection_is_never_closed(env, home):
    """Another task's payment still running (its native socket open): its lock is not orphaned."""
    first = _flow(env)
    first.fill()
    other = _flow(env, first.ctl)
    out = other.act()
    assert out["error_type"] == surface.LOCK_FOREIGN and other.ctl.closes() == [] and other.ctl.lock == {"TAB"}, out


@pytest.mark.parametrize("same_task", [True, False])
def test_after_control_closed_a_lock_with_a_pay_press_every_tasks_card_names_it_until_his_tap(env, home, same_task):
    """The reviewer probes: Sera pressed Pay, Hermes restarted and control closed the orphaned lock itself (its clear
    after the payment hold, an operator, the board). The file never blocks the slot: every task's next card, the same
    task's and another's alike, names the press and asks him to confirm he has not already paid; a card he declines
    leaves it for the next one; only his tap on such a card ends it."""
    first = _pressed(env)
    _restart(env, first)
    first.ctl.close_owning()
    flow = first if same_task else _flow(env, first.ctl)
    for caller, answer in ((flow, "decline"), (_flow(env, first.ctl), "decline"), (flow, "accept")):
        out, card = caller.card_fill(answer=answer)
        pressed = rt.PRESSED % "1 time" if caller.task == first.task else OTHERS_PRESS
        assert pressed in card and prompt.RETURNED_CONFIRMS in card, card
        assert out["success"] is (answer == "accept"), out
        if answer == "decline":
            assert [(f["task"], f["pay_presses"]) for f in _files()] == [(first.task, 1)], "it stays until his tap"
    assert [(f["task"], f["pay_presses"]) for f in _files()] == [(flow.task, 0)], "his tap answered it"


def test_his_tap_answers_only_the_files_its_card_named(env, home):
    """A claim written after the card was built (another process's payment on the slot, here one with a Pay press) is
    not on the card he tapped: his tap leaves it (still asking, so the slot's next
    card names it); the file the card named is gone."""
    from tools import browser_payment_claims as claims

    first = _pressed(env)
    _restart(env, first)
    first.ctl.close_owning()
    other = _flow(env, first.ctl)
    _freed(other)
    late = "s1.1.1.json"
    out, card = other.card_fill(during=lambda _i: claims.update(hermes_home_key(), late, "t-late", ["TAB-late"], True,
                                                                presses=2))
    assert out["success"] is True and OTHERS_PRESS in card and "2 times" not in card, (out, card)
    assert sorted((f["task"], f["pay_presses"]) for f in _files()) == [("t-late", 2), (other.task, 0)]


def test_a_clean_lock_control_closed_goes_and_the_fill_goes_on(env, home):
    first = _flow(env)
    first.fill()
    _restart(env, first)
    first.ctl.close_owning()
    other = _flow(env, first.ctl)
    out, card = other.card_fill()
    assert out["success"] is True and "came back" not in card and "earlier payment" not in card, (out, card)
    assert [f["task"] for f in _files()] == [other.task]


def test_when_the_owner_says_it_went_through_nothing_is_bought_and_the_next_unrelated_card_names_it(env, home):
    """D-0984 a: after either answer Sera calls payment_close; when it went through she buys nothing again. The file
    stays, so the slot's next unrelated purchase goes on and its card names the earlier payment (another task's) and
    asks him to confirm he has not already paid; his tap on it removes the file."""
    first = _pressed(env)
    _restart(env, first)
    other = _flow(env, first.ctl)
    out = other.act()
    assert out["error_type"] == orphan.ORPHANED and out["error"] == orphan._ASK_TEXT, out
    went_through = "If he says it went through, do not buy it again: tell him it is done."
    for text in (orphan._ASK_TEXT, orphan._ANSWERED_NOTE):
        assert went_through in text and "Only if he says it did not" not in text, text
    assert "after either answer payment_close; if it went through do not buy it again" in " ".join(
        vault_tool.BROWSER_VAULT_SCHEMA["description"].split())
    closed = other.close()
    assert closed["success"] is True and closed["closed_tabs"] == 1 and closed["note"] == orphan._ANSWERED_NOTE
    assert other.ctl.lock == set()
    rt._reopen(other)
    later = _flow(env, first.ctl)  # another purchase on this browser, days later
    out, card = later.card_fill()
    assert out["success"] is True and OTHER_TASK in card and OTHERS_PRESS in card, (out, card)
    assert prompt.RETURNED_CONFIRMS in card and "came back" not in card, card
    assert [f["task"] for f in _files()] == [later.task], "his tap answered the earlier payment"


def test_after_the_owners_take_and_a_restart_the_lock_asks_and_the_next_card_says_he_had_it(env, home):
    """Finding 3: the owner took the tab (the lease ended while the lock held) and Hermes restarted before the
    take back. The claim's file says the owner had the tab: the orphaned lock asks him, and after payment_close the
    next card says the payment came back and that his Approve confirms he has not already paid."""
    flow = _flow(env)
    flow.fill()
    flow.take()
    _forget(env)  # the restart: the parked record and its ticket are gone
    flow.give_back()
    flow.ctl.task_match = True
    out = flow.act()
    assert out["error_type"] == orphan.ORPHANED and flow.ctl.closes() == [], out
    assert flow.close()["note"] == orphan._ANSWERED_NOTE
    rt._reopen(flow)
    out, card = flow.card_fill()
    assert out["success"] is True and "came back to Sera" in card and prompt.RETURNED_CONFIRMS in card, card
    assert [f["owner_had"] for f in _files()] == [False]


def test_a_close_whose_release_comes_after_the_wait_keeps_the_file_and_never_asks(env, home, monkeypatch):
    """Finding 4: control's watcher releases later than the bounded wait. The clean file stays, so a call in between
    is never an owner question (it says retry), and once released the fill goes on with an ordinary card."""
    monkeypatch.setattr(orphan, "_RELEASE_WAIT_S", 0.0)
    flow = _flow(env)
    flow.fill()
    _restart(env, flow)
    flow.ctl.task_match, flow.ctl.slow = True, True
    assert flow.act()["error_type"] == orphan.CLOSED and flow.ctl.lock == {"TAB"}
    out = flow.act()
    assert out["error_type"] == orphan.UNANSWERED and "owner" not in out["error"], out
    flow.ctl.release()
    _freed(flow)
    out, card = flow.card_fill()
    assert out["success"] is True and "came back" not in card and "earlier payment" not in card, (out, card)
    assert [f["pay_presses"] for f in _files()] == [0]


def test_one_task_on_two_slots_keeps_a_file_for_each(env, home):
    """Finding 2: the same task's lock on a second browser never replaces the first one's record: the first slot's
    later card (another task's) still names the press."""
    first = _pressed(env)
    _restart(env, first)
    first.ctl.close_owning()
    env.slot = "s2"
    second = _flow(env)
    second.task = first.task  # the same task, on another browser
    second.fill()
    env.slot = "s1"
    other = _flow(env, first.ctl)
    out, card = other.card_fill()
    assert out["success"] is True and OTHERS_PRESS in card, (out, card)
    assert [f["task"] for f in _files("s2")] == [first.task]


def test_another_slots_file_never_reaches_this_slot(env, home):
    first = _pressed(env)
    _restart(env, first)
    env.slot = "s2"
    flow = _flow(env)
    out, card = flow.card_fill()
    assert out["success"] is True and "earlier payment" not in card and "came back" not in card, (out, card)
    assert [c for c in flow.ctl.calls if c[1] == orphan.OWNER_METHOD] == []


@pytest.mark.parametrize("same_task", [True, False])
@pytest.mark.parametrize("via", ["call", "payment_close"])
def test_a_settled_orphaned_lock_is_closed_and_says_the_purchase_is_done_never_fill_again(env, home, monkeypatch,
                                                                                         same_task, via):
    """The confirmation was read (the file says settled) but no new tab could be opened, so the payment tab stayed
    open and locked, and Hermes restarted before payment_close. The lock closes with no owner step, and the answer says
    the purchase is done: never "nothing was pressed, fill again" (a second purchase), for the same task or another,
    on a payment call or on payment_close."""
    flow = _flow(env)
    flow.fill()
    flow.ctl.page.after = dict(rt.PAID)
    assert flow.press("JETZT KAUFEN")["payment_detected"] is True

    async def no_tab(*_a, **_k):
        raise ConnectionError("the new tab could not be opened")

    monkeypatch.setattr(done, "_open_tab", no_tab)
    out = json.loads(vault_tool._payment_done_action(flow.task, ""))
    assert out["success"] is True and out["note"] == done._NO_NEW_TAB and flow.ctl.lock == {"TAB"}, out
    _restart(env, flow)
    caller = flow if same_task else _flow(env, flow.ctl)
    caller.ctl.task_match = same_task
    if via == "call":
        out = caller.act()
        want = orphan._SETTLED_TEXT if same_task else orphan._SETTLED_OTHER_TEXT
        assert out["error_type"] == orphan.SETTLED and out["error"] == want, out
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
        assert "not the purchase you are working on" not in text and "nothing of yours was bought" not in text, text
    assert "Nothing was pressed" not in text and "nothing was pressed" not in text and "fill" not in text, text
    assert len(caller.ctl.closes()) == 1 and caller.ctl.lock == set() and caller.ctl.adoptions() == []
    assert _files()[0]["settled"] is True and _files()[0]["ordered"] is True


def test_a_settled_orphaned_lock_whose_release_comes_later_still_says_it_is_done(env, home, monkeypatch):
    """The close went out but control's watcher has not released yet: the answer keeps the settled outcome and adds
    the retry, never the clean-lock text."""
    monkeypatch.setattr(orphan, "_RELEASE_WAIT_S", 0.0)
    flow = _flow(env)
    flow.fill()
    flow.ctl.page.after = dict(rt.PAID)
    assert flow.press("JETZT KAUFEN")["payment_detected"] is True

    async def no_tab(*_a, **_k):
        raise ConnectionError("the new tab could not be opened")

    monkeypatch.setattr(done, "_open_tab", no_tab)
    json.loads(vault_tool._payment_done_action(flow.task, ""))
    _restart(env, flow)
    flow.ctl.task_match, flow.ctl.slow = True, True
    out = flow.act()
    assert out["error_type"] == orphan.SETTLED and out["error"] == orphan._SETTLED_CLOSING_TEXT, out
    assert "retry" in out["error"] and "fill" not in out["error"]


def test_a_lock_this_process_closed_goes_once_a_call_sees_the_slot_unlocked(env, home):
    flow = _flow(env)
    flow.fill()
    assert flow.close()["lock_released"] is True
    flow.act()
    assert _files() == []


def test_a_file_that_cannot_be_written_refuses_pay_on_an_ordinary_lock_and_says_to_tell_the_owner(env, home):
    """Every lock's Pay press is in its claim's file before it goes out (after a restart an orphan of the lock is
    decided by it), so a disk that cannot take the write refuses Pay (fail closed): nothing is pressed, and Sera is
    told to tell the owner Hermes cannot record Pay presses and to press nothing."""
    from tools import browser_payment_claims as claims

    flow = _flow(env)
    flow.fill()
    before = len(flow.presses())

    def full(*args, **kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    env.monkeypatch.setattr(claims.tempfile, "mkstemp", full)
    out = flow.press("JETZT KAUFEN")
    assert len(flow.presses()) == before and out["error_type"] == ret.PRESS_UNRECORDED, out
    assert "tell the owner Hermes cannot record Pay presses (its disk may be full) and press nothing" in out["error"]


@pytest.mark.parametrize("race", [rt.test_concurrent_get_or_start_loser_park_is_adopted_on_next_payment_action,
                                  rt.test_park_after_registry_stop_is_adopted_on_next_payment_action])
def test_a_record_on_its_way_to_the_tasks_next_supervisor_is_adopted_never_closed(env, home, monkeypatch, race):
    """While the owner's Return hands the lock to the task's next supervisor (its native socket already
    gone, the record not yet parked or parked and not yet taken back), the lock looks orphaned to control; the record
    is adopted with its ticket, never closed."""
    monkeypatch.setattr(rt, "Control", Control)
    race(env, monkeypatch)
    assert env.ctl.closes() == []
