"""pay-press-receipt: the answer of a Pay press from its receipt (``browser_payment_receipt``), on a stubbed clock."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import threading

import pytest

from tools import browser_payment_receipt as rcpt

PRESSED = {"success": True, "role": "button", "text": "Pay", "pay_pressed": True, "payment_detected": False}
UNCLEAR = {"success": False, "error_type": "payment_click_uncertain", "payment_detected": False,
           "error": "unclear whether Pay was pressed: do not press again, check the order and tell Danil; once it is "
                    "checked, call browser_vault payment_done to see where the payment tab ended up"}
REFUSED = {"success": False, "error_type": "payment_control_changed", "error": "nothing was pressed"}


@pytest.mark.parametrize("receipt, expected", [
    ("seen", PRESSED),
    ("not_seen", UNCLEAR),  # a page that stops the click's propagation reads the same
    ("not_armed", UNCLEAR),
    ("read_failed", UNCLEAR),
    ("timed_out", UNCLEAR),
])
def test_only_a_seen_receipt_keeps_pay_pressed(receipt, expected):
    assert rcpt.answer(dict(PRESSED), receipt) == expected


@pytest.mark.parametrize("receipt", ["seen", "not_seen", "not_armed", "read_failed", "timed_out"])
def test_the_receipt_never_upgrades_a_refusal(receipt):
    assert rcpt.answer(dict(REFUSED), receipt) == REFUSED


def test_the_unclear_answer_never_says_missed_or_invites_a_retry():
    text = UNCLEAR["error"].lower()
    assert "missed" not in text and "retry" not in text and "again" in text and "do not press" in text
    assert "payment_done" in text and "check the order" in text  # the next step the uncertain answer gives


@pytest.mark.parametrize("receipt", ["not_armed", "read_failed", "timed_out"])  # not_seen: the page answered
def test_a_confirm_held_after_the_press_keeps_the_pressed_answer(receipt):
    # a confirm in the Pay handler blocks the page's script, so the read cannot run while it is open
    assert rcpt.answer(dict(PRESSED), receipt, dialog=True) == PRESSED


@pytest.mark.parametrize("receipt", ["not_seen", "timed_out"])
def test_a_detected_payment_keeps_the_pressed_answer(receipt):
    detected = {**PRESSED, "payment_detected": True, "next": "call payment_done now"}
    assert rcpt.answer(dict(detected), receipt) == detected


@pytest.mark.parametrize("dialog", [False, True])
def test_a_dialog_never_upgrades_a_refusal(dialog):
    assert rcpt.answer(dict(REFUSED), "timed_out", dialog=dialog) == REFUSED


def test_the_unclear_answer_keeps_what_the_press_found():
    found = {**PRESSED, "opened_windows": ["https://pay.test"], "effect": {"changed": True, "unchanged": None}}
    assert rcpt.answer(found, "not_seen") == {
        **UNCLEAR, "opened_windows": ["https://pay.test"], "effect": {"changed": True, "unchanged": None}}


class Dialog:
    def __init__(self, session, opened_at, kind="confirm"):
        self.type, self.cdp_session_id, self.opened_at = kind, session, opened_at


class DialogSup:
    def __init__(self, *dialogs):
        self.dialogs = dialogs
        self._state_lock = threading.Lock()
        self._frames = {"F": type("F", (), {"cdp_session_id": "S-card"})()}  # the supervisor's session of a frame

    def snapshot(self):
        return type("S", (), {"pending_dialogs": list(self.dialogs)})()


@pytest.mark.parametrize("dialogs, expected", [
    ([Dialog("S-page", 101.0)], True),  # held on the press's page session, opened after the dispatch
    ([Dialog("S-card", 100.0)], True),  # on a frame's session of the same tab
    ([Dialog("S-page", 99.0)], False),  # already open before the press
    ([Dialog("S-other", 101.0)], False),  # another tab's session
    ([Dialog("S-page", 101.0, kind="alert")], False),  # an alert is never held
    ([], False),
])
def test_dialog_since_is_a_held_dialog_on_the_press_sessions_opened_after_it(dialogs, expected):
    assert rcpt.dialog_since(DialogSup(*dialogs), "S-page", 100.0) is expected


class Clock:
    """A stubbed clock: ``sleep`` moves ``now`` on; no real time passes."""

    def __init__(self):
        self.t = 100.0

    def now(self):
        return self.t

    async def sleep(self, s):
        self.t += s


class Sup:
    """CDP answered from ``answers`` (one per receipt read; the last repeats, an exception is raised)."""

    def __init__(self, answers, arm=None, thrown=None):
        self.answers, self.arm_answer, self.thrown, self.calls, self.released = list(answers), arm, thrown, [], []

    async def _cdp(self, method, params=None, *, session_id=None, timeout=10.0):
        self.calls.append((params["functionDeclaration"], session_id, timeout))
        if params["functionDeclaration"] == rcpt._ARM:
            if isinstance(self.arm_answer, Exception):
                raise self.arm_answer
            return {"result": {"result": self.arm_answer or {"objectId": "R"},
                               **({"exceptionDetails": self.thrown} if self.thrown else {})}}
        if params["functionDeclaration"] == rcpt._OFF:
            raise RuntimeError("Cannot find context with specified id")  # the world went with a navigation
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, BaseException):
            raise answer
        return {"result": {"result": {"type": "boolean", "value": answer}}}

    async def _release_payment_object(self, sid, obj):
        self.released.append((sid, obj))


def _read(sup, clock, receipt="R"):
    return asyncio.run(rcpt.read(sup, "S-card", receipt, now=clock.now, sleep=clock.sleep))


def test_a_click_seen_on_a_later_read_is_seen():
    clock = Clock()
    assert _read(Sup([False, False, True]), clock) == "seen"
    assert clock.t == pytest.approx(100.0 + 2 * rcpt._POLL_S)


def test_no_click_within_the_wait_is_not_seen():
    clock, sup = Clock(), Sup([False])
    assert _read(sup, clock) == "not_seen"
    assert clock.t == pytest.approx(100.0 + rcpt._WAIT_S)
    assert all(c[1] == "S-card" and 0 < c[2] <= rcpt._WAIT_S for c in sup.calls)  # each read bounded by what is left


def test_a_read_that_runs_out_is_timed_out():
    assert _read(Sup([TimeoutError()]), Clock()) == "timed_out"


def test_a_read_that_fails_is_read_failed():
    assert _read(Sup([RuntimeError("Cannot find context with specified id")]), Clock()) == "read_failed"


def test_no_receipt_is_not_armed_and_nothing_is_read():
    sup = Sup([True])
    assert _read(sup, Clock(), receipt=None) == "not_armed" and sup.calls == []


@pytest.mark.parametrize("arm_answer, expected", [
    ({"objectId": "R"}, "R"),
    ({"type": "object", "subtype": "null", "value": None}, None),  # no point of the control to aim at
    (RuntimeError("Could not find object with given id"), None),
])
def test_arm_answers_the_receipt_or_none(arm_answer, expected):
    assert asyncio.run(rcpt.arm(Sup([True], arm=arm_answer), "S-card", "el")) == expected


@pytest.mark.parametrize("arm_answer, thrown", [
    ({"type": "object", "subtype": "error", "objectId": "E"}, {"text": "Uncaught", "exceptionId": 1}),  # a thrown Error
    ("not an object", None),
])
def test_arm_reply_with_an_in_page_exception_or_no_object_is_not_armed(arm_answer, thrown):
    assert asyncio.run(rcpt.arm(Sup([True], arm=arm_answer, thrown=thrown), "S-card", "el")) is None


def test_disarm_releases_the_receipt_even_when_its_world_is_gone():
    sup = Sup([True])
    asyncio.run(rcpt.disarm(sup, "S-card", "R"))
    assert sup.released == [("S-card", "R")]


# The listener itself, in node with a minimal DOM: what it records as the click on the control.
_DOM = r"""
const listeners = [];
const root = {addEventListener: (t, f, c) => listeners.push([t, f, c]),
              removeEventListener: (t, f, c) => { const i = listeners.findIndex(l => l[1] === f); listeners.splice(i, 1); }};
const inner = {}; const other = {};
const el = {getRootNode: () => root, ownerDocument: {defaultView: {}, elementFromPoint: () => inner},
            getBoundingClientRect: () => ({left: 10, top: 20, width: 100, height: 40}),
            contains: n => n === el || n === inner};
el.ownerDocument.defaultView.parent = el.ownerDocument.defaultView;
inner.closest = () => null;
__PAGE__
const r = (__ARM__).call(el);
const fire = e => { let stopped = false; e.stopImmediatePropagation = () => { stopped = true; };
  for (const l of listeners.filter(l => l[0] === 'click' && l[2] === true)) { if (stopped) break; l[1](e); } };
fire(__EVENT__);
const seen = (__READ__).call(r);
(__OFF__).call(r);
process.stdout.write(JSON.stringify({seen, left: listeners.length}));
"""


def _listener(event, page=""):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is required for the listener check")
    script = (_DOM.replace("__ARM__", rcpt._ARM).replace("__READ__", rcpt._READ).replace("__OFF__", rcpt._OFF)
              .replace("__EVENT__", event).replace("__PAGE__", page))
    run = subprocess.run([node], input=script, text=True, capture_output=True, timeout=10, check=False)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


@pytest.mark.parametrize("event, seen", [
    ("{isTrusted: true, target: inner, clientX: 60, clientY: 40}", True),  # the aimed centre, on a child
    ("{isTrusted: true, target: el, clientX: 63, clientY: 37}", True),  # within the tolerance
    ("{isTrusted: false, target: el, clientX: 60, clientY: 40}", False),  # a script's click
    ("{isTrusted: true, target: other, clientX: 60, clientY: 40}", False),  # another element
    ("{isTrusted: true, target: el, clientX: 80, clientY: 40}", False),  # far from the aimed point
])
def test_the_listener_records_only_a_trusted_click_at_the_aimed_point_on_the_control(event, seen):
    assert _listener(event) == {"seen": seen, "left": 0}  # and it is removed afterwards


def test_a_page_that_stops_the_click_before_the_control_reads_unclear():
    # the page's own capture listener, registered first, stops the click: the receipt never sees it
    stopper = "root.addEventListener('click', e => e.stopImmediatePropagation(), true);"
    out = _listener("{isTrusted: true, target: inner, clientX: 60, clientY: 40}", page=stopper)
    assert out == {"seen": False, "left": 1}  # only the page's listener is left
    assert rcpt.answer(dict(PRESSED), rcpt.NOT_SEEN) == UNCLEAR


def test_a_dialog_does_not_prove_a_press_the_page_answered_it_never_saw():
    # the page ran the read for the whole wait and saw no matching click: a confirm opening later proves nothing
    out = rcpt.answer(dict(PRESSED), rcpt.NOT_SEEN, dialog=True)
    assert out["error_type"] == rcpt.UNCLEAR and out["success"] is False
