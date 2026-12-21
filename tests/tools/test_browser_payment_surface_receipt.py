"""pay-press-receipt: payment_click arms the receipt on the pressed control before the press, reads it after the
release, and answers Pay pressed only when the control saw the click (the answer's own table:
test_browser_payment_receipt)."""

from __future__ import annotations

import asyncio
import logging
import time
from types import SimpleNamespace

import pytest

from tests.tools.test_browser_payment_surface import _claimed
from tools import browser_payment_receipt as receipt
from tools import browser_payment_surface as surface


@pytest.fixture(autouse=True)
def _unmanaged(monkeypatch):  # as in test_browser_payment_surface: a browser without control, a short settle
    monkeypatch.setattr(surface, "_managed", lambda: False)
    monkeypatch.setattr(surface, "_SETTLE_S", 0.02)


def _fns(sup):
    """The receipt's calls and the press's, in order: ``(what, session)``."""
    names = {receipt._ARM: "arm", receipt._READ: "read", receipt._OFF: "off"}
    out = []
    for method, params, session in sup.calls:
        if method == "Runtime.callFunctionOn" and params.get("functionDeclaration") in names:
            out.append((names[params["functionDeclaration"]], session))
        elif method == "Input.dispatchMouseEvent" and params["type"] != "mouseMoved":
            out.append((params["type"], session))
    return out


def test_a_pay_press_is_armed_on_its_control_before_the_press_and_read_after_it():
    sup = _claimed()
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    assert surface.payment_click(sup, ref)["pay_pressed"] is True
    assert _fns(sup) == [("arm", "S-card"), ("mousePressed", "S-page"), ("mouseReleased", "S-page"),
                         ("read", "S-card"), ("off", "S-card")]


def test_a_pay_press_its_control_did_not_confirm_is_unclear_and_never_pressed_again():
    # pay-press-receipt: the read fails (the world went with a navigation, or the page never let the click reach it)
    sup = _claimed()
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    base = sup.on

    def on(method, params, session):
        if method == "Runtime.callFunctionOn" and params.get("functionDeclaration") == receipt._READ:
            raise RuntimeError("Cannot find context with specified id")
        return base(method, params, session)

    sup.on = on
    out = surface.payment_click(sup, ref)
    effect = out.pop("effect")  # what the press found is kept: the page's effect, nothing detected
    assert effect["navigated"] is False
    assert out == {"success": False, "error_type": "payment_click_uncertain", "payment_detected": False,
                   "error": receipt.UNCLEAR_TEXT}
    assert "payment_done" in out["error"] and "missed" not in out["error"]
    assert [c[0] for c in _fns(sup)].count("mousePressed") == 1
    assert surface.presses_in_lock(sup) == 1  # the press stays booked
    assert surface.payment_click(sup, ref)["error_type"] == "payment_control_unknown"  # its ref is dead


def test_a_press_refused_after_the_arm_stays_refused_with_a_seen_receipt():
    sup = _claimed()
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    base = sup.on

    def on(method, params, session):
        if method == "Runtime.callFunctionOn" and params.get("functionDeclaration") == receipt._ARM:
            sup.quad_shift = 40  # the control moves between the arm and the press
        return base(method, params, session)

    sup.on = on
    out = surface.payment_click(sup, ref)
    assert out["error_type"] == "payment_control_changed" and sup.seen is True
    assert _fns(sup) == [("arm", "S-card"), ("off", "S-card")]  # nothing pressed, nothing read, disarmed


def test_a_press_the_page_answered_with_a_confirm_stays_pressed_though_the_read_cannot_run(caplog):
    # the handler's confirm() blocks the page's script: the receipt read times out, the press still landed
    sup = _claimed()
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    base, now = sup.on, time.time()

    def on(method, params, session):
        if method == "Runtime.callFunctionOn" and params.get("functionDeclaration") == receipt._READ:
            raise TimeoutError
        return base(method, params, session)

    sup.on = on
    sup.snapshot = lambda: SimpleNamespace(pending_dialogs=[SimpleNamespace(
        id="d-1", type="confirm", message="Place order for 22.66 EUR?", opened_at=now + 5, cdp_session_id="S-page",
        frame_id="TOP", url="https://shop.test/checkout")])
    with caplog.at_level(logging.INFO, logger=surface.logger.name):
        out = surface.payment_click(sup, ref)
    assert out["success"] is True and out["pay_pressed"] is True and out["role"] == "button"
    assert "dialog_pending" in out or "other_dialogs_pending" in out  # the held confirm is reported with the answer
    assert [c[0] for c in _fns(sup)].count("mousePressed") == 1
    assert "payment_click: press receipt timed_out" in caplog.text  # one line per press, state only


def test_a_dialog_that_was_open_before_the_press_does_not_keep_an_unconfirmed_press_pressed():
    sup = _claimed()
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    base = sup.on
    sup.seen = False
    sup.snapshot = lambda: SimpleNamespace(pending_dialogs=[SimpleNamespace(
        id="d-1", type="confirm", message="Leave?", opened_at=1.0, cdp_session_id="S-page", frame_id="TOP", url="")])
    out = surface.payment_click(sup, ref)
    assert out["error_type"] == "payment_click_uncertain" and out["payment_detected"] is False


def test_a_cancellation_while_the_receipt_is_disarmed_still_releases_the_control_and_its_sessions(monkeypatch):
    sup = _claimed()
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    released = []

    async def obj(sid, o):
        released.append(("object", o))

    async def sessions(s):
        released.append(("sessions", s))

    async def cancelled(*_a):
        raise asyncio.CancelledError

    sup._release_payment_object, sup._release_payment_sessions = obj, sessions
    monkeypatch.setattr(receipt, "disarm", cancelled)
    surface.payment_click(sup, ref)  # the cancelled disarm ends the press path; the releases still ran after it
    assert ("object", "el") in released and [r[0] for r in released][-1] == "sessions"
