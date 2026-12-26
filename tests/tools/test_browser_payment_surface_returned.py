"""D-0878 a, D-2156 b, D-2320 c: a returned payment lock (the one taken back) after the owner's fresh card covered only the fill (``FILL_ONLY``):
owner_go presses nothing (no step, link, checkbox, radio, Pay), a bound press-only total is checked as ever, and a
card not approved voids the tap."""

import time
from types import SimpleNamespace

import pytest

from tests.tools.test_browser_payment_surface import APPROVED, _claimed, _presses, _total_reads
from tests.tools.test_browser_payment_surface_honesty import _RowsSup, _row
from tools import browser_payment_return as ret
from tools import browser_payment_surface as surface
from tools import browser_vault_payment as bvp


@pytest.fixture(autouse=True)
def _unmanaged(monkeypatch):  # as in test_browser_payment_surface: a browser without control, a short settle
    monkeypatch.setattr(surface, "_managed", lambda: False)
    monkeypatch.setattr(surface, "_SETTLE_S", 0.02)


def _fill_only_returned(sup, **seen):
    """A returned record after a fill-only tap, with ``seen`` set on it (``paid``, ``ordered``, ``pay_at``)."""
    with surface._LOCK:
        surface._GENS[sup].returned = True  # as ``take_back`` leaves it
    surface.record_fill_only(sup)
    with surface._LOCK:
        for name, value in seen.items():
            setattr(surface._GENS[sup], name, value)


@pytest.mark.parametrize("role, caption", [
    ("button", "Weiter"), ("link", "Weiter"), ("checkbox", "AGB gelesen"), ("radio", "Versand: Standard"),
    ("button", "Jetzt kaufen"), ("link", "")])
def test_after_a_returned_fill_only_tap_owner_go_presses_nothing(role, caption):
    """D-2156 b: a step button on the card page, a "Weiter" link, a checkbox, a radio, a Pay button and a link with no
    caption are each refused with the fill-only text, owner_go or not, before anything is read on the page: no CDP
    call, no press, no total read."""
    sup = _claimed(_RowsSup([_row(caption, role=role), _row("Back", role="link", i=1)]), approved=None)
    _fill_only_returned(sup)
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    calls = len(sup.calls)
    for go in (True, False):
        out = surface.payment_click(sup, ref, owner_go=go)
        assert out["error_type"] == surface.GO_REQUIRED, out
        assert out["error"] == "Nothing was pressed. " + ret.RETURNED_FILL_ONLY
    assert len(sup.calls) == calls and not _presses(sup) and not _total_reads(sup)


def test_a_returned_record_with_a_bound_press_only_total_presses_through_the_total_check():
    """D-0961, B1 (unchanged): the press-only card's tap binds the total the page shows; after it every press, a step
    too, is read against it and goes out without owner_go."""
    sup = _claimed(_RowsSup([_row("Weiter")]), approved=None)
    _fill_only_returned(sup)
    assert surface.record_approved_total(sup, *APPROVED[:4]) is not None  # the second tap (record_approved_total)
    out = surface.payment_click(sup, surface.payment_controls(sup)["controls"][0]["ref"])
    assert out.get("success") is True and len(_presses(sup)) == 1 and len(_total_reads(sup)) == 1, out


@pytest.mark.parametrize("caption", ["Weiter", "Jetzt kaufen"])
def test_a_lock_never_returned_keeps_its_fill_only_rule_owner_go_presses(caption):
    """D-0878 a, unchanged on base: a lock that was never returned whose card covered only the fill presses a step
    and Pay on owner_go (no total read), and nothing without it."""
    sup = _claimed(_RowsSup([_row(caption)]), approved=None)
    surface.record_fill_only(sup)
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    assert surface.payment_click(sup, ref)["error_type"] == surface.GO_REQUIRED and not _presses(sup)
    out = surface.payment_click(sup, ref, owner_go=True)
    assert out.get("success") is True and len(_presses(sup)) == 1 and not _total_reads(sup), out


@pytest.mark.parametrize("returned, approved, seen, text", [
    (False, None, {}, ""), (False, surface.FILL_ONLY, {}, ""), (True, None, {}, ret.RETURNED_NEXT),
    (True, surface.FILL_ONLY, {}, ret.RETURNED_FILL_ONLY), (True, APPROVED, {}, ""),
    (True, surface.FILL_ONLY, {"paid": True}, ret.RETURNED_ASKED),
    (True, surface.FILL_ONLY, {"pay_at": ("frame", 1.0)}, ret.RETURNED_ASKED),
    (True, None, {"carried": True}, ret.RETURNED_NEW), (True, surface.FILL_ONLY, {"carried": True}, ret.RETURNED_FILL_ONLY),
    (False, None, {"carried": True}, ""),
    # a Pay press before the take back (it cleared pay_at, never the count) asks the owner; a new checkout's
    # lock carries the count to its card instead
    (True, None, {"pay_presses": 1}, ret.RETURNED_ASKED), (True, surface.FILL_ONLY, {"pay_presses": 1}, ret.RETURNED_ASKED),
    (True, None, {"pay_presses": 1, "pay_before": 1, "carried": True}, ret.RETURNED_NEW),
    (True, surface.FILL_ONLY, {"pay_presses": 1, "pay_before": 1, "carried": True}, ret.RETURNED_FILL_ONLY),
    # a new checkout he answered, taken back: only a Pay press on it (past the carried ones) asks the owner
    (True, None, {"pay_presses": 1, "pay_before": 1}, ret.RETURNED_NEXT),
    (True, None, {"pay_presses": 2, "pay_before": 1}, ret.RETURNED_ASKED)])
def test_what_a_press_needs_on_a_record_is_its_approval_after_a_return(returned, approved, seen, text):
    """D-2156 b, the rule's owner (``ret.pending``): owner_go counts for none of the texts it names; a record never
    returned or one with a bound total needs nothing; an order detected or a Pay press in the lock taken back (before
    the take back too) is the ask-the-owner text."""
    gen = SimpleNamespace(returned=returned, approved=approved, **{"paid": False, "ordered": False, "pay_at": None,
                                                                  "carried": False, "pay_presses": 0, "pay_before": 0,
                                                                  **seen})
    assert ret.pending(gen, approved) == text


@pytest.mark.parametrize("filled", [True, False])
def test_a_fill_that_was_not_written_leaves_the_returned_lock_waiting_for_a_card(filled):
    """D-0878 a: after a return the written fill-only card answers the return (``next`` is the fill-only text); a
    fill that was not written binds nothing and the record still waits for a fresh card."""
    sup = _claimed(_RowsSup([_row("Weiter")]), approved=None)
    with surface._LOCK:
        surface._GENS[sup].returned = True
    facts = SimpleNamespace(cart=None, page_match=SimpleNamespace(state="not_checked"), pay_once_on=True,
                            new_checkout=False, named=())
    assert bvp._bind_approved_total(sup, SimpleNamespace(), None, facts, {"success": filled}) is False
    assert ret.report(sup) == {"returned": True, "next": ret.RETURNED_FILL_ONLY if filled else ret.RETURNED_NEXT}
    out = surface.payment_click(sup, surface.payment_controls(sup)["controls"][0]["ref"], owner_go=True)
    assert out["error"] == "Nothing was pressed. " + (ret.RETURNED_FILL_ONLY if filled else ret.RETURNED_NEXT)


@pytest.mark.parametrize("approval", ["fill_only", "total"])
@pytest.mark.parametrize("returned", [True, False])
@pytest.mark.parametrize("answer", ["declined", "unanswered", "late", "approved"])
def test_a_card_not_approved_voids_a_returned_locks_approval(answer, returned, approval):
    """r1 review Low 2 (D-0878 a): after a return, a later card the owner declines, leaves unanswered or approves after
    its window voids a fill-only tap's approval: the record waits for a fresh one again. An approval in time voids
    nothing; a bound total stays (every press is checked against the page), and a lock never returned keeps its
    approval (today's rule)."""
    sup = _claimed(approved=APPROVED if approval == "total" else None)
    with surface._LOCK:
        surface._GENS[sup].returned = returned
    if approval == "fill_only":
        surface.record_fill_only(sup)
    before = surface._GENS[sup].approved
    consent = SimpleNamespace(accepted=answer in ("late", "approved"), reason=None, detail="",
                              verdict="cancel" if answer == "unanswered" else "deny")
    out = bvp._not_approved(sup, consent, time.monotonic() + (-1 if answer == "late" else 60))
    assert (out or {}).get("error_type") == {"declined": "payment_declined", "unanswered": "payment_consent_missing",
                                            "late": "payment_consent_expired"}.get(answer), out
    voided = returned and answer != "approved" and approval == "fill_only"
    assert surface._GENS[sup].approved is (None if voided else before)
    fill_only = returned and approval == "fill_only" and not voided
    assert ret.report(sup).get("next") == (ret.RETURNED_NEXT if voided else ret.RETURNED_FILL_ONLY if fill_only else None)


@pytest.mark.parametrize("seen", [{"paid": True}, {"ordered": True}, {"pay_at": ("frame", 1.0)}])
@pytest.mark.parametrize("caption", ["Weiter", "Jetzt kaufen"])
def test_after_an_order_or_a_pay_press_a_fill_only_returned_lock_tells_sera_to_ask_the_owner(seen, caption):
    """D-0984 a, D-2156 b: once an order was detected, or Sera pressed Pay since the take back, every press (a Pay-like
    one before ``payment_already_made``) is refused with the ask-the-owner text, owner_go too; ``report``'s ``next``
    (what the dialog refuses on) and a stop that wrote nothing give it too, never fill again. Without them the same
    press is refused with the fill-only text."""
    for state, text in (({}, ret.RETURNED_FILL_ONLY), (seen, ret.RETURNED_ASKED)):
        sup = _claimed(_RowsSup([_row(caption), _row("Back", role="link", i=1)]), approved=None)
        sup.task_id = f"t-asked-{bool(state)}"
        _fill_only_returned(sup, **state)
        assert ret.report(sup) == {"returned": True, "next": text}
        assert ret.came_back(sup.task_id) == "Nothing was written or pressed. " + text
        ref = surface.payment_controls(sup)["controls"][0]["ref"]
        for go in (True, False):
            out = surface.payment_click(sup, ref, owner_go=go)
            assert out["error_type"] == surface.GO_REQUIRED and out["error"] == "Nothing was pressed. " + text, out
        assert not _presses(sup) and not _total_reads(sup)
    assert "do not fill the card again" in ret.RETURNED_ASKED and "ask the owner (Danil)" in ret.RETURNED_ASKED


@pytest.mark.parametrize("seen", [{"pay_presses": 1}, {"paid": True}, {"ordered": True}, {"pay_at": ("frame", 1.0)}])
@pytest.mark.parametrize("approval", ["none", "fill_only"])
def test_a_returned_page_that_takes_no_fill_asks_the_owner_once_pay_was_pressed_in_the_lock(approval, seen):
    """(D-0984 a, D-0961): once an order was detected or Sera pressed Pay in the lock taken back (before the
    take back too: it keeps only the count), the way out of a page that takes no fill is the ask-the-owner text and
    so is ``next``, never empty (the fill's base refusal: "the card has to be entered by hand")."""
    sup = _claimed(approved=None)
    with surface._LOCK:
        surface._GENS[sup].returned = True
    if approval == "fill_only":
        surface.record_fill_only(sup)
    with surface._LOCK:
        for name, value in seen.items():
            setattr(surface._GENS[sup], name, value)
    out = ret.way_out(sup, "Stop. ")
    assert out == ("Stop. If the page shows an order confirmation or a bank or 3-D Secure step, call browser_vault "
                   "payment_done. " + ret.RETURNED_ASKED), out
    assert ret.report(sup) == {"returned": True, "next": ret.RETURNED_ASKED}


@pytest.mark.parametrize("approval", ["none", "fill_only"])
def test_a_returned_page_that_takes_no_fill_goes_to_a_new_checkout_after_a_fill_only_tap(approval):
    """D-2156 b, D-2320 c: a page that takes no fill after the fill-only tap gets the fill-only text (nothing more is
    pressed on it: payment_close and a new checkout); without that tap the way out stays close and fill again. Either
    way an order confirmation goes to payment_done."""
    sup = _claimed(approved=None)
    with surface._LOCK:
        surface._GENS[sup].returned = True
    if approval == "fill_only":
        surface.record_fill_only(sup)
    out = ret.way_out(sup, "Stop. ")
    assert out.startswith("Stop. ") and "payment_done" in out
    assert out.endswith(ret.RETURNED_FILL_ONLY if approval == "fill_only" else ret.RETURNED_REFILL)
