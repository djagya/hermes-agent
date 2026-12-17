"""A cashier whose CVC input the page draws itself (dlz, 12-16), in real Chromium. Synthetic card values only.

HERMES_E2E_BROWSER=1 scripts/run_tests.sh -m integration this file.

Seen live on a travel cashier: its public stylesheet sets the CVC input to opacity:0 and a layer of the page shows the
typed digits masked, so the fill's field rule read the CVC as hidden and both passes refused with number, expiry and
holder only. The page: ``tests/tools/payment_drawn_cvc_pages.py``.
"""

from __future__ import annotations

import json
import os
from unittest.mock import patch

import pytest

from agent.vault_payment_policy import PaymentPolicyError
from tests.tools import payment_drawn_cvc_pages as pages
from tests.tools import test_browser_vault_payment_live as live
from tests.tools.browser_control_record_fake import managed_seams
from tests.tools.test_browser_vault_payment_live import CARD, navigate
from tools.browser_payment_orphan import NOTE_METHOD

CLAIMED_AT = 1765000000.0  # the lock's key, as control sends it

payment_browser = live.payment_browser  # the fixture: one isolated Chromium and two synthetic HTTPS origins

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("HERMES_E2E_BROWSER") != "1", reason="explicit isolated browser opt-in required"),
]


# dlz (12-16): the cashier with a CVC the page draws itself (``_drawn_page``).
def _drawn_inspect(sup, origins, variant="drawn", unreviewed=False):
    navigate(sup, origins["merchant"] + "/drawn-cvc" + ("" if variant == "drawn" else "?v=" + variant))
    return sup.inspect_payment(origins["merchant"], unreviewed=unreviewed)


def _drawn_values(sup):
    return json.loads(sup.evaluate_runtime(
        "JSON.stringify([...document.querySelectorAll('input')].map(e=>[e.id,e.value]))")["result"])


@pytest.mark.parametrize("unreviewed", [False, True], ids=["reviewed", "discovery"])
def test_a_cashier_cvc_the_page_draws_is_found_with_the_other_card_fields(payment_browser, unreviewed):
    """The CVC input is transparent by its own opacity, labelled, the element hit at its centre: the reviewed pass
    and the discovery both find one document on the merchant's origin with each card field once. Before the fix both
    dropped it before classification (tokens cc-exp, cc-name, cc-number; nothing unrecognised)."""
    sup, origins = payment_browser
    inspected = _drawn_inspect(sup, origins, unreviewed=unreviewed)
    try:
        assert [(d.origin, sorted(c.token for c in d.controls)) for d in inspected.documents] == [
            (origins["merchant"], ["cc-csc", "cc-exp", "cc-name", "cc-number"])]
        assert inspected.unreviewed_origins == ()
    finally:
        sup.discard_payment(inspected)


@pytest.mark.parametrize("variant", ["missing", "display_none", "visibility", "zero", "offscreen", "covered",
                                     "unlabelled", "empty_label", "hidden_label", "transparent_parent",
                                     "transparent_box", "label_clipped", "label_in_clipped_box", "label_offpage",
                                     "label_covered", "label_text_hidden", "prefilled_label_clipped"])
@pytest.mark.parametrize("unreviewed", [False, True], ids=["reviewed", "discovery"])
def test_a_cashier_cvc_that_is_missing_hidden_or_covered_refuses(payment_browser, variant, unreviewed):
    """Missing, display:none, visibility:hidden, zero-size, off the page, covered at its centre by another element,
    transparent without a shown label with text (a label clipped, in a clipping box, off the page, covered, or with its
    text only in a hidden child is not shown; a value the page put in the field changes nothing), or inside a
    transparent box (with its label, or without it): no
    complete card form, on both passes;
    the summary lists the three other fields only."""
    sup, origins = payment_browser
    with pytest.raises(PaymentPolicyError) as refused:
        sup.discard_payment(_drawn_inspect(sup, origins, variant, unreviewed))
    if unreviewed:
        assert refused.value.error_type == "payment_fields_unsupported", refused.value
        summary = refused.value.detail["inspection"]
    else:
        assert str(refused.value) == "Incomplete or ambiguous card fields"
        summary = refused.value.summary
    assert summary["tokens"] == ["cc-exp", "cc-name", "cc-number"] and summary["documents"] == 1, summary


@pytest.mark.parametrize("unreviewed", [False, True], ids=["reviewed", "discovery"])
def test_a_second_cvc_beside_the_drawn_one_is_ambiguous(payment_browser, unreviewed):
    sup, origins = payment_browser
    with pytest.raises(PaymentPolicyError) as refused:
        sup.discard_payment(_drawn_inspect(sup, origins, "two", unreviewed))
    if unreviewed:
        assert refused.value.error_type == "payment_fields_ambiguous", refused.value
    else:
        assert str(refused.value) == "Incomplete or ambiguous card fields"
        assert refused.value.summary["tokens_duplicated"] == 1, refused.value.summary


def _drawn_fill(payment_browser, tmp_path, monkeypatch, variant="drawn", on_consent=None, claim=False):
    """One fill call that states the cart (:func:`managed_seams`): (result, consent kwargs, supervisor).
    ``claim``: the real claim runs; plain Chrome lacks control's claim method, so only that one call is answered."""
    from agent.vault_store import VaultStore
    from tools.browser_vault_tool import browser_vault_fill

    sup, origins = payment_browser
    store = VaultStore(base_dir=tmp_path / "vault")
    card = store.add_item("payment", "Synthetic card", {**CARD, "cardholder_name": "Ada Lovelace"},
                          origin=origins["merchant"])
    monkeypatch.setattr("agent.vault_store.get_vault_store", lambda: store)
    from tools import browser_payment_surface as surface

    real_claim = surface.claim_payment_surface
    managed_seams(sup, monkeypatch)
    if claim:  # plain Chrome lacks control's claim and note methods, so only those two are answered
        monkeypatch.setattr(surface, "claim_payment_surface", real_claim)
        cdp = sup._cdp

        async def claim_only(method, params=None, *args, **kwargs):
            if method == surface.CLAIM_METHOD:
                return {"result": {"claimed": True, "locked": True, "tabs": params["tabs"], "claimed_at": CLAIMED_AT}}
            if method == NOTE_METHOD:
                return {"result": {"noted": params["kind"], "claimed_at": params["claimed_at"]}}
            return await cdp(method, params, *args, **kwargs)

        monkeypatch.setattr(sup, "_cdp", claim_only)
    monkeypatch.setattr("tools.browser_vault_payment.destination_policy", lambda: (True, "live", False))
    asked = []

    def consent(message, description, **kwargs):
        asked.append(kwargs)
        if on_consent:
            on_consent(sup, origins)
        return "accept"

    navigate(sup, origins["merchant"] + "/drawn-cvc" + ("" if variant == "drawn" else "?v=" + variant))
    with patch("tools.approval_prompt.request_elicitation_consent", side_effect=consent):
        raw = browser_vault_fill(card.id, task_id="payment-live", merchant_origin=origins["merchant"],
                                 cart={"items": [{"description": "Adult ticket", "quantity": 2}],
                                       "total": "22.66", "currency": "EUR"})
    return json.loads(raw), asked, sup


def test_a_drawn_cvc_in_another_origin_than_the_merchant_is_never_filled_unapproved(payment_browser, tmp_path,
                                                                                   monkeypatch):
    """The drawn CVC in a frame of another origin: the fill names that origin and writes nothing until the owner
    approves it."""
    out, asked, sup = _drawn_fill(payment_browser, tmp_path, monkeypatch, "other_origin")
    _sup, origins = payment_browser
    assert out["success"] is False and out["error_type"] == "payment_destination_approval_required", out
    assert out["approval_origins"] == [origins["merchant"], origins["psp"]], out
    assert out["receiving"][-1] == {"origin": origins["psp"], "reviewed": False, "fields": ["cc-csc"]}, out
    assert not asked and not any(v for _id, v in _drawn_values(sup)), _drawn_values(sup)


def test_the_drawn_cvc_cashier_fills_all_four_fields_once_after_the_owner_approves_the_exact_total(
        payment_browser, tmp_path, monkeypatch, caplog):
    """The supported flow up to the Pay press: one owner card with the stated total, then the number, holder, expiry
    and the drawn CVC are written and kept; nothing is submitted and no card value reaches the result or the log."""
    out, asked, sup = _drawn_fill(payment_browser, tmp_path, monkeypatch)
    assert out["success"] and out["retention_verified"] is True and out["submitted"] is False, out
    assert sorted(out["fields"]) == ["cc-csc", "cc-exp", "cc-name", "cc-number"], out
    assert len(asked) == 1 and asked[0]["payment"]["page_match"]["state"] == "matched", asked
    values = dict(_drawn_values(sup))
    assert values["cardNum"].replace(" ", "") == CARD["card_number"] and values["verify_no"] == CARD["cvc"], values
    assert values["card_holder"] == "Ada Lovelace" and values["validity"].replace(" ", "") in ("07/35", "0735"), values
    assert sup.evaluate_runtime("document.querySelector('.cvv .dots').textContent")["result"] == "***"
    # the written CVC's floated label is painted over by the digit layer at its centre, and the fill still held
    assert sup.evaluate_runtime("(r => document.elementFromPoint((r.left + r.right) / 2, (r.top + r.bottom) / 2)"
                                ".className)(document.querySelector('.cvv label').getBoundingClientRect())")[
        "result"] == "dots"
    assert sup.evaluate_runtime("!!window.submitted")["result"] is False
    for secret in (CARD["card_number"], CARD["cvc"]):
        assert secret not in json.dumps(out) and secret not in caplog.text


def test_a_drawn_cvc_cashier_whose_total_changed_after_the_approval_writes_nothing(payment_browser, tmp_path,
                                                                                    monkeypatch):
    def raise_total(sup, _origins):
        sup.evaluate_runtime("document.querySelectorAll('p')[1].textContent = 'Gesamtbetrag 32,66 €'")

    out, asked, sup = _drawn_fill(payment_browser, tmp_path, monkeypatch, on_consent=raise_total)
    assert out["success"] is False and not out.get("filled_fields"), out
    assert out["error_type"] == "payment_cart_changed", out
    assert len(asked) == 1 and not any(v for _id, v in _drawn_values(sup)), _drawn_values(sup)


def test_a_drawn_cvc_covered_after_the_approval_writes_nothing(payment_browser, tmp_path, monkeypatch):
    """The form changes while the owner decides: an opaque element now covers the CVC at its centre. Refused, and no
    field holds a value."""
    def cover_cvc(sup, _origins):
        sup.evaluate_runtime(
            "const r = document.getElementById('verify_no').getBoundingClientRect(), d = document.createElement('div');"
            "d.style.cssText = `position:fixed;background:#fff;left:${r.left}px;top:${r.top}px;width:${r.width}px;"
            "height:${r.height}px`; document.body.appendChild(d)")

    out, asked, sup = _drawn_fill(payment_browser, tmp_path, monkeypatch, on_consent=cover_cvc)
    assert out["success"] is False and not out.get("filled_fields"), out
    assert out["error_type"] == "payment_page_changed", out
    assert len(asked) == 1 and not any(v for _id, v in _drawn_values(sup)), (out, _drawn_values(sup))


def _press_pay(sup, origins):
    """payment_controls, then one payment_click on the Pay control: (the click's answer, the controls' answer)."""
    from tools import browser_payment_surface as surface

    listing = surface.payment_controls(sup)
    pay = [c for c in listing["controls"] if c["text"].startswith("Pay")]
    assert len(pay) == 1, listing
    return surface.payment_click(sup, pay[0]["ref"]), listing


def test_the_drawn_cvc_cashier_is_paid_with_one_press_and_its_confirmation_is_read(payment_browser, tmp_path,
                                                                                 monkeypatch, caplog):
    """The whole supported flow with synthetic card data: one approval of the exact total, all four fields written,
    one Pay press through payment_controls and payment_click, and payment_done reads the order confirmation. The
    page records exactly one press; no card value reaches a result or the log."""
    from tools.browser_payment_done import payment_done

    pages.PAYS.clear()
    out, asked, sup = _drawn_fill(payment_browser, tmp_path, monkeypatch, claim=True)
    _sup, origins = payment_browser
    assert out["success"] and out["submitted"] is False and len(asked) == 1, out
    pressed, listing = _press_pay(sup, origins)
    assert pressed["success"] is True and pressed["pay_pressed"] is True and pressed["payment_detected"], pressed
    done = payment_done(sup, "")
    assert done["success"] is True and done["order_evidence"] == "new_document", done
    assert done["url"] == origins["merchant"] + "/shop-thanks" and "Bestellnummer" in done["text"], done
    assert pages.PAYS == ["/drawn-pay"], pages.PAYS
    for secret in (CARD["card_number"], CARD["cvc"]):
        for seen in (out, listing, pressed, done):
            assert secret not in json.dumps(seen)
        assert secret not in caplog.text


def test_a_total_that_changes_after_the_fill_refuses_the_pay_press(payment_browser, tmp_path, monkeypatch):
    """The fill went through at 22.66; before the press the page says 32.66: the press is refused as the changed
    total and the page records no press."""
    pages.PAYS.clear()
    out, _asked, sup = _drawn_fill(payment_browser, tmp_path, monkeypatch, claim=True)
    _sup, origins = payment_browser
    assert out["success"], out
    sup.evaluate_runtime("document.querySelectorAll('p')[1].textContent = 'Gesamtbetrag 32,66 €'")
    pressed, _listing = _press_pay(sup, origins)
    assert pressed["success"] is False and pressed["error_type"] == "payment_total_changed", pressed
    assert pages.PAYS == [], pages.PAYS


def _receipt(out):
    return json.dumps({k: out.get(k) for k in ("success", "error_type", "filled_fields", "field_retention",
                                               "field_lengths", "fill_reinspect")}, sort_keys=True)


def test_a_cashier_that_re_renders_its_card_form_twice_after_the_number_ends_with_all_four_fields(
        payment_browser, tmp_path, monkeypatch, caplog):
    """dlz (12-17): once the number is in, the cashier re-renders its card form on the brand and again on the card
    lookup's answer, clearing expiry, CVC and holder each time. Before the fix the lookup's re-render cleared the one
    repair (``payment_fields_not_retained``: number held, the three others empty, ``refused: budget``). The first
    re-render is the page's reaction to the number, part of the fill: one generation writes the three again, the one
    repair follows the lookup's re-render, and all four hold. Nothing is submitted, and no value leaves the page."""
    out, asked, sup = _drawn_fill(payment_browser, tmp_path, monkeypatch, "lookup")
    print("RECEIPT lookup", _receipt(out))
    assert out["success"] and out["retention_verified"] is True and out["submitted"] is False, out
    assert out["fill_reinspect"] == {"count": 2, "repairs": 1}, out
    assert len(asked) == 1 and asked[0]["payment"]["page_match"]["state"] == "matched", asked
    values = dict(_drawn_values(sup))
    assert values["cardNum"].replace(" ", "") == CARD["card_number"] and values["verify_no"] == CARD["cvc"], values
    assert values["card_holder"] == "Ada Lovelace" and values["validity"].replace(" ", "") in ("07/35", "0735"), values
    assert sup.evaluate_runtime("document.body.dataset.brand")["result"] == "visa3400"  # both re-renders ran
    assert sup.evaluate_runtime("!!window.submitted")["result"] is False
    for secret in (CARD["card_number"], CARD["cvc"]):
        assert secret not in json.dumps(out) and secret not in caplog.text


def test_a_cashier_form_that_keeps_only_typed_input_still_fails_closed(payment_browser, tmp_path, monkeypatch):
    """dlz (12-17): a framework-controlled form whose model takes only typed input puts an empty model back on every
    blur: the native fill cannot make it keep expiry, CVC or holder. The fill writes them three times (the fill, the
    page's reaction to the number, the one repair) and stops typed, nothing submitted."""
    out, _asked, sup = _drawn_fill(payment_browser, tmp_path, monkeypatch, "model")
    print("RECEIPT model", _receipt(out))
    assert out["success"] is False and out["error_type"] == "payment_fields_not_retained", out
    assert out["field_retention"] == {"cc-csc": "empty", "cc-exp": "empty", "cc-name": "empty",
                                      "cc-number": "held"}, out
    assert out["fill_reinspect"] == {"count": 2, "repairs": 1, "refused": "budget"}, out
    assert out["submitted"] is False and sup.evaluate_runtime("!!window.submitted")["result"] is False


@pytest.mark.parametrize("variant", ["total_beside", "total_beside_en"])
def test_a_cashier_total_labelled_in_its_own_box_binds_the_approved_total(payment_browser, tmp_path, monkeypatch,
                                                                         variant):
    """dlz (12-17): the cashier shows its total as a row of two boxes (the label, then the amount; innerText puts them
    on two lines) and the amount again on the Pay button. Before the fix the check found the amount twice and no
    label (``ambiguous``, ``unlabelled``, one tap not covered); the label now names the amount alone on the next line:
    matched, and the one Pay press is covered."""
    out, asked, _sup = _drawn_fill(payment_browser, tmp_path, monkeypatch, variant, claim=True)
    assert out["success"] and out["page_match"] == "matched", out
    assert out["one_tap"]["covered"] is True and out["one_tap"]["why"] == ["matched"], out["one_tap"]
    assert out["one_tap"]["labelled"] == 1 and out["one_tap"]["stated"] == 2, out["one_tap"]
    assert len(asked) == 1 and asked[0]["payment"]["page_match"]["state"] == "matched", asked


def test_a_cashier_with_a_second_differing_labelled_total_stays_ambiguous(payment_browser, tmp_path, monkeypatch):
    out, _asked, _sup = _drawn_fill(payment_browser, tmp_path, monkeypatch, "total_other", claim=True)
    assert out["page_match"] == "ambiguous", out
    assert out["one_tap"]["covered"] is False and out["one_tap"]["why"] == ["other_total"], out["one_tap"]


def test_a_cashier_total_in_its_own_box_that_changed_after_the_approval_writes_nothing(payment_browser, tmp_path,
                                                                                      monkeypatch):
    def raise_total(sup, _origins):
        sup.evaluate_runtime("document.querySelector('.total span:last-child').textContent = 'EUR 32,66'")

    out, asked, sup = _drawn_fill(payment_browser, tmp_path, monkeypatch, "total_beside", on_consent=raise_total)
    assert out["success"] is False and out["error_type"] == "payment_cart_changed" and not out.get("filled_fields"), out
    assert len(asked) == 1 and not any(v for _id, v in _drawn_values(sup)), _drawn_values(sup)


def test_a_wallet_button_that_opens_its_checkout_in_a_popup_names_the_window(payment_browser, tmp_path, monkeypatch):
    """dlz (12-17): a PayPal-style button opens its checkout with window.open from the trusted click. Before the fix
    the press answered only "read the page" (pay_pressed, nothing detected), and the page had not changed: the popup
    was never named. The answer now lists the window's origin and says the next step is there; the Pay button was
    never pressed, and the wallet press is one press."""
    from tools import browser_payment_surface as surface

    pages.PAYS.clear()
    out, _asked, sup = _drawn_fill(payment_browser, tmp_path, monkeypatch, "wallet_popup", claim=True)
    _sup, origins = payment_browser
    assert out["success"], out
    listing = surface.payment_controls(sup)
    wallet = [c for c in listing["controls"] if c["text"] == "PayPal"]
    assert len(wallet) == 1, listing
    pressed = surface.payment_click(sup, wallet[0]["ref"])
    assert pressed["success"] is True and pressed["opened_windows"] == [origins["psp"].replace("127", "•••")], pressed  # digits shown masked
    assert "opened a new window" in pressed["next"] and pressed["payment_detected"] is False, pressed
    assert pages.PAYS == [], pages.PAYS
