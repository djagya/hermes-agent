"""D-0878 a, D-2131 b: a returned payment lock after the owner's fresh card covered only the fill (``FILL_ONLY``):
steps go out on owner_go, a Pay-like press needs the press-only card, and a later card not approved voids the tap."""

import time
from types import SimpleNamespace

import pytest

from tests.tools.test_browser_payment_surface import APPROVED, _claimed, _inspected, _presses, _total_reads
from tools import browser_payment_surface as surface
from tools import browser_vault_payment as bvp


@pytest.fixture(autouse=True)
def _unmanaged(monkeypatch):  # as in test_browser_payment_surface: a browser without control, a short settle
    monkeypatch.setattr(surface, "_managed", lambda: False)
    monkeypatch.setattr(surface, "_SETTLE_S", 0.02)


@pytest.mark.parametrize("state", ["not_found", None])
@pytest.mark.parametrize("filled", [True, False])
def test_a_returned_lock_after_a_fill_only_tap_presses_a_step_on_owner_go(filled, state):
    """D-0878 a, D-2131 b: the lock came back after a return; the fresh card covered only the fill (the card page shows
    no total, or none was stated: ``state`` None). The owner's tap answers the return: the written fill binds no total
    (``FILL_ONLY``) and a step is pressed with owner_go (no total read), never without. A fill that was not written binds nothing: the returned lock still
    waits for a fresh card, owner_go too."""
    from tests.tools.test_browser_payment_surface_honesty import _RowsSup, _row
    from tools import browser_payment_return as ret

    sup = _claimed(_RowsSup([_row("Weiter"), _row("Back", role="link", i=1)]), approved=None)
    with surface._LOCK:
        surface._GENS[sup].returned = True  # as ``take_back`` leaves it, then the fresh fill's claim carried it
    stated = bvp._stated_cart({"items": [{"description": "Ticket", "quantity": 1}], "total": "100.00",
                               "currency": "EUR"}) if state else None
    facts = SimpleNamespace(cart=stated, page_match=SimpleNamespace(state=state or "not_checked"), pay_once_on=True)
    assert bvp._bind_approved_total(sup, _inspected(), stated, facts, {"success": filled}) is False
    assert surface.approved_total(sup) is None  # ``next``: a shop confirm is refused too (payment_dialog)
    assert ret.report(sup) == {"returned": True, "next": ret.RETURNED_FILL_ONLY if filled else ret.RETURNED_NEXT}
    ref = next(c["ref"] for c in surface.payment_controls(sup)["controls"] if c["text"] == "Weiter")
    out = surface.payment_click(sup, ref)
    assert out["error_type"] == "payment_go_required" and not _presses(sup)
    assert out["error"] == "Nothing was pressed. " + (ret.RETURNED_FILL_ONLY if filled else ret.RETURNED_NEXT)
    out = surface.payment_click(sup, ref, owner_go=True)
    assert (out.get("success") is True) is filled and len(_presses(sup)) == int(filled), out
    assert not _total_reads(sup)


@pytest.mark.parametrize("returned", [True, False])
@pytest.mark.parametrize("role, caption, pay", [
    ("link", "Zahlungspflichtig bestellen", True), ("button", "Complete", True), ("button", "Confirm", True),
    ("button", "Submit", True), ("button", "", True), ("button", surface.CAPTION_WITHHELD, True),
    ("button", "Jetzt kaufen", True), ("link", "", True), ("link", surface.CAPTION_WITHHELD, True),
    ("button", "Weiter", False), ("button", "Continue to review", False),
    ("link", "Order", False), ("link", "Bestellung abschicken", False)])  # accepted residue: no pay word in the caption
def test_after_a_returned_fill_only_tap_a_pay_like_press_needs_the_amount_card(role, caption, pay, returned):
    """D-2131 b (approach r2: one rule, at the press): after a return a fill-only tap never covers Pay. A Pay-like
    press (``_pay_press``, the rule the press-only card's page uses: a link with order wording, a bare confirm word,
    an empty or withheld caption) is refused, owner_go or not, before its target is read or pressed, with the text
    that sends Sera to the press-only card (whose tap binds the total the page shows); the page lists no other
    purchase button. A step goes out on his go, though the page also lists the shop's purchase button (the press
    is judged, not the page). A lock never returned keeps today's rule: owner_go presses."""
    from tests.tools.test_browser_payment_surface_honesty import _RowsSup, _row
    from tools import browser_payment_return as ret

    other = _row("Back", role="link", i=1) if pay else _row("Jetzt kaufen", i=1)
    sup = _claimed(_RowsSup([_row(caption, role=role), other]), approved=None)
    with surface._LOCK:
        surface._GENS[sup].returned = returned  # as ``take_back`` leaves it
    surface.record_fill_only(sup)  # the fresh card covered only the fill
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    if returned and pay:
        for go in (True, False):
            out = surface.payment_click(sup, ref, owner_go=go)
            assert out["error_type"] == surface.GO_REQUIRED and not _presses(sup), out
            assert out["error"] == "Nothing was pressed. " + ret.RETURNED_FILL_ONLY
        assert "fill the card again" in out["error"] and "press_only true" in out["error"]
    else:
        out = surface.payment_click(sup, ref, owner_go=True)
        assert out.get("success") is True and len(_presses(sup)) == 1, out
    assert not _total_reads(sup)


@pytest.mark.parametrize("approval", ["fill_only", "total"])
@pytest.mark.parametrize("returned", [True, False])
@pytest.mark.parametrize("answer", ["declined", "unanswered", "late", "approved"])
def test_a_card_not_approved_voids_a_returned_locks_approval(answer, returned, approval):
    """r1 review Low 2 (D-0878 a): after a return, a later card the owner declines, leaves unanswered or approves after
    its window voids a fill-only tap's approval: the record waits for a fresh one again. An approval in time voids
    nothing; a bound total stays (every press is checked against the page), and a lock never returned keeps its
    approval (today's rule)."""
    from tools import browser_payment_return as ret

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


def _fill_only_returned(sup, **seen):
    """A returned record after a fill-only tap, with ``seen`` set on it (``paid``, ``ordered``, ``pay_at``)."""
    with surface._LOCK:
        surface._GENS[sup].returned = True  # as ``take_back`` leaves it
    surface.record_fill_only(sup)
    with surface._LOCK:
        for name, value in seen.items():
            setattr(surface._GENS[sup], name, value)


@pytest.mark.parametrize("seen", [{"paid": True}, {"ordered": True}, {"pay_at": ("frame", 1.0)}])
def test_after_an_order_or_a_pay_press_a_fill_only_returned_lock_tells_sera_to_ask_the_owner(seen):
    """D-0984 a (review r3 L1): once an order was detected, or Sera pressed Pay since the take back, the refusal
    without owner_go and the ``next`` the dialog refuses on give the ask-the-owner text, never fill again; a lock
    with none of them gives the fill-again text (the base rule)."""
    from tests.tools.test_browser_payment_surface_honesty import _RowsSup, _row
    from tools import browser_payment_return as ret

    for state, text in (({}, ret.RETURNED_FILL_ONLY), (seen, ret.RETURNED_ASKED)):
        sup = _claimed(_RowsSup([_row("Weiter"), _row("Back", role="link", i=1)]), approved=None)
        _fill_only_returned(sup, **state)
        assert ret.report(sup) == {"returned": True, "next": text}
        ref = surface.payment_controls(sup)["controls"][0]["ref"]
        out = surface.payment_click(sup, ref)
        assert out["error_type"] == surface.GO_REQUIRED and out["error"] == "Nothing was pressed. " + text
        assert not _presses(sup)
    assert "do not fill the card again" in ret.RETURNED_ASKED and "ask the owner (Danil)" in ret.RETURNED_ASKED


def test_a_detected_order_answers_before_the_fill_only_refusal_on_owner_go():
    """Review r3 L2 (D-0984 a): paid, returned, fill-only, a Pay-like press with owner_go: ``payment_already_made``
    (``spent_refusal`` first), not the fill-again text; nothing is pressed or read."""
    from tests.tools.test_browser_payment_surface_honesty import _RowsSup, _row

    sup = _claimed(_RowsSup([_row("Jetzt kaufen"), _row("Back", role="link", i=1)]), approved=None)
    _fill_only_returned(sup, paid=True)
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    out = surface.payment_click(sup, ref, owner_go=True)
    assert out["error_type"] == "payment_already_made" and not _presses(sup) and not _total_reads(sup), out
