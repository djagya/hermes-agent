"""D-2371 a (checkout-consent r2): on a Buy the owner's card approved, Hermes ticks the shop's terms box on the
merchant's own review (one trusted click, read back ticked) and then presses Buy once; never another box (a consent,
a waiver, a second terms box), never a box in a card frame or off the merchant's site, never without that card (test_browser_payment_detect: an owner_go press is refused, nothing ticked).
The page scripts' captions for a label-less or hidden box run here in node; real Chromium:
test_browser_payment_checkbox_live."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

# _fast: that file's autouse fixture (short settle and waits), in force here too
from tests.tools.test_browser_payment_detect import AGB, BOX, BUY, PaySup, _fast, _on_review, _review
from tests.tools.test_browser_payment_done import CHECKOUT, LOCKED_TAB
from tests.tools.test_browser_payment_surface_honesty import _row
from tools import browser_payment_checkboxes as boxes
from tools import browser_payment_surface as surface

_PICK = "function(i){return this[i]}"  # surface._element: the listed control a click goes to


class TickSup(PaySup):
    """A trusted click on a listed box ticks it (``sticks`` False: the page unticks it again at once). ``pressed``: the
    ``(listing, index)`` each mousePressed went to, ``"arr"`` the top document's listing, ``"arr-card"`` the card
    frame's; ``frame_rows``: what the card frame lists (None: the top's rows)."""

    sticks, frame_rows = True, None
    aim = True  # what the aim script answers: True (the centre is clear), {"x", "y"} (another point) or None (none)

    def __init__(self):
        super().__init__([CHECKOUT], status=dict(LOCKED_TAB))
        self.pressed, self.picked, self.points = [], None, []

    def answer(self, method, params, session_id=None):
        fn = params.get("functionDeclaration")
        card = self.frame_rows is not None
        if method == "Page.createIsolatedWorld" and card and params.get("frameId") == "CARD":
            return {"executionContextId": 8}
        if method == "Runtime.evaluate" and params.get("contextId") == 8 and "querySelectorAll" in params["expression"]:
            return {"result": {"objectId": "arr-card"}}
        if method == "Runtime.callFunctionOn" and fn == surface._DESCRIBE and params.get("objectId") == "arr-card":
            return {"result": {"value": self.frame_rows}}
        if method == "Runtime.callFunctionOn" and fn == _PICK:
            self.picked = (params["objectId"], params["arguments"][0]["value"])
        if method == "Runtime.callFunctionOn" and fn == boxes._AIM and self.picked == ("arr", BOX):
            return {"result": {"value": self.aim}}
        if method == "Input.dispatchMouseEvent" and params["type"] == "mousePressed":
            self.pressed.append(self.picked)
            self.points.append((params["x"], params["y"]))
        if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased" and self.sticks:
            self.rows = [{**r, "checked": True} if ("arr", r["i"]) == self.picked and r["role"] == "checkbox" else r
                         for r in self.rows]
        return super().answer(method, params, session_id)


def _box(text, i, checked=False, required=False):
    return {**_row(text, role="checkbox", i=i), "checked": checked, "required": required}


ROW_AGB = "Ich habe die AGB und die Widerrufsbelehrung gelesen und akzeptiere sie."  # a label-less box's row text


@pytest.mark.parametrize("caption, required", [
    (AGB, True),  # its wrapping label, required
    (ROW_AGB, False),  # the live review's box: no label, no required mark, its row's text
    ("I agree to the Terms and Conditions", True),
])
def test_on_an_approved_buy_the_terms_box_is_ticked_then_buy_is_pressed_once(caption, required):
    sup, refs, _controls = _on_review((caption, False, required), sup=TickSup())
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["pay_pressed"] is True and out["ticked_terms"] == [caption[:60]], out
    assert sup.pressed == [("arr", BOX), ("arr", BUY)] and surface.presses_in_lock(sup) == 2


def test_only_the_terms_box_is_ticked_never_a_newsletter_or_a_combined_box():
    sup = TickSup()
    rows = _review((AGB, False, True)) + [_box("Newsletter abonnieren", 4), _box("AGB und Newsletter", 5),
                                         _box("Angebote unserer Partner per E-Mail", 6)]
    sup, refs, _controls = _on_review(None, sup=sup, rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["ticked_terms"] == [AGB] and sup.pressed == [("arr", BOX), ("arr", BUY)]
    assert [r["checked"] for r in sup.rows if r["role"] == "checkbox"] == [True, False, False, False]


def test_a_required_box_that_also_names_a_newsletter_refuses_before_anything_is_ticked():
    combined = "Ich akzeptiere die AGB und abonniere den Newsletter."
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=_review((AGB, False, True)) + [_box(combined, 4,
                                                                                                    required=True)])
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.REQUIRED_UNCHECKED and [b["text"] for b in out["required_unchecked"]] == [
        combined], out
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


def test_a_tick_that_does_not_stick_refuses_buy():
    sup = TickSup()
    sup.sticks = False
    sup, refs, _controls = _on_review((AGB, False, True), sup=sup)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.TERMS_NOT_TICKED and "Pay was not pressed" in out["error"], out
    assert out["terms_not_ticked"] == [{"ref": refs[BOX], "text": AGB}] and "ticked_terms" not in out
    assert sup.pressed == [("arr", BOX)]  # the tick went out; Buy never did


def test_a_tick_that_fails_after_its_click_went_out_says_so_and_buy_is_not_pressed():
    """Not "a press may have landed": only the tick may have; Pay was not pressed."""
    sup = TickSup()
    base = sup.answer

    def answer(method, params, session_id=None):
        if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased":
            raise RuntimeError("CDP error: target closed")
        return base(method, params, session_id)

    sup.answer = answer
    sup, refs, _controls = _on_review((AGB, False, True), sup=sup)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.TERMS_NOT_TICKED and "Pay was not pressed" in out["error"], out
    assert "may be ticked or not" in out["error"] and out["terms_not_ticked"] == [{"ref": refs[BOX], "text": AGB}]
    assert sup.pressed == [("arr", BOX)] and surface.presses_in_lock(sup) == 1


def test_two_unticked_terms_boxes_tick_none_and_buy_is_not_pressed():
    """The card names the shop's terms box and no other: with two, which one is the owner's call."""
    other = "I agree to the Terms and Conditions"
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=_review((AGB, False, True)) + [_box(other, 4)])
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.TERMS_NOT_TICKED and "more than one box" in out["error"], out
    assert out["terms_not_ticked"] == [{"ref": refs[BOX], "text": AGB}, {"ref": refs[4], "text": other}]
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


BANK = (("TOP", "L0", "https://bank.test/3ds/challenge", "https://bank.test", ""),)


def test_on_a_page_off_the_merchants_site_no_box_is_ticked():
    """A bank's 3-D Secure page (or any other site the tab moved to) showing a terms box: never ticked; a required one
    refuses the press as any required box does."""
    sup = TickSup()
    sup.trees = [BANK]
    sup, refs, _controls = _fill_only(sup=sup, box=(AGB, False, True))
    out = surface.payment_click(sup, refs[BUY], owner_go=True)
    assert out["error_type"] == boxes.REQUIRED_UNCHECKED and "ticked_terms" not in out, out
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


def test_a_tick_the_click_path_refuses_answers_that_refusal_and_buy_is_not_pressed():
    """The tick is an ordinary click of the listed box (every check of a press applies): its refusal is the answer,
    naming the box; nothing was pressed."""
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=_review(None) + [{**_box(AGB, 4), "disabled": True}])
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == "payment_control_disabled" and out["terms_not_ticked"] == [
        {"ref": refs[4], "text": AGB}], out
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


def _fill_only(sup, **kwargs):
    """The review of a lock whose card-fill approval was a fill-only card (no total bound; the card named the tick)."""
    sup, refs, controls = _on_review(sup=sup, approved=False, **kwargs)
    surface.record_fill_only(sup)
    return sup, refs, controls


def test_with_the_owners_go_after_a_fill_only_card_the_terms_box_is_ticked_then_buy_is_pressed_once():
    """The incident's own path: the card page showed no total, the owner tapped a fill-only card (which names the
    tick) and gave the Buy go in chat."""
    sup, refs, _controls = _fill_only(sup=TickSup(), box=(AGB, False, True))
    out = surface.payment_click(sup, refs[BUY], owner_go=True)
    assert out["success"] is True and out["pay_pressed"] is True and out["ticked_terms"] == [AGB], out
    assert sup.pressed == [("arr", BOX), ("arr", BUY)]


def test_a_fill_only_card_without_the_owners_go_ticks_nothing():
    sup, refs, _controls = _fill_only(sup=TickSup(), box=(AGB, False, True))
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == "payment_go_required" and "ticked_terms" not in out, out
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


def test_a_label_whose_centre_is_a_link_is_clicked_at_another_point():
    sup = TickSup()
    sup.aim = {"x": 123.5, "y": 44.0}
    sup, refs, _controls = _on_review((AGB, False, True), sup=sup)
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["ticked_terms"] == [AGB], out
    assert sup.points[0] == (123.5, 44.0) and sup.points[1] == (20.0, 20.0)  # the box off the link; Buy at its centre


def test_a_box_with_no_point_clear_of_a_link_is_never_clicked_and_buy_is_not_pressed():
    sup = TickSup()
    sup.aim = None
    sup, refs, _controls = _on_review((AGB, False, True), sup=sup)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.TERMS_NOT_TICKED and "Pay was not pressed" in out["error"], out
    assert out["terms_not_ticked"] == [{"ref": refs[BOX], "text": AGB}]
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


def test_a_box_in_a_card_frame_is_never_ticked():
    """The card frame lists a terms box of its own: its state never leaves the frame, so it is never ticked; the
    merchant review's own terms box is."""
    sup = TickSup()
    sup.frame_rows = [_box("Ich akzeptiere die AGB des Zahlungsdienstes.", 0, required=True)]
    sup, refs, _controls = _on_review((AGB, False, True), sup=sup)
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["ticked_terms"] == [AGB] and sup.pressed == [("arr", BOX), ("arr", BUY)]


@pytest.mark.parametrize("caption, terms", [
    ("Ich akzeptiere die AGB.", True), ("Die AGBs habe ich gelesen", True),
    ("Ich habe die Allgemeinen Geschäftsbedingungen gelesen", True), ("Geschäftsbedingungen akzeptieren", True),
    ("Ich stimme den AGB und der Datenschutzerklärung zu", True),
    ("I agree to the Terms and Conditions", True), ("I accept the conditions of sale", True),
    ("Widerrufsbelehrung zur Kenntnis genommen", False),  # Widerruf alone never names the terms
    ("Datenschutzerklärung gelesen", False), ("Newsletter abonnieren", False), ("AGB und Newsletter", False),
    ("AGB akzeptieren und Werbung per E-Mail erhalten", False), ("AGB und Angebote per E-Mail", False),
    ("Terms and marketing e-mails", False), ("I accept the terms and want special offers", False),
    ("AGB akzeptieren, Daten an Dritte weitergeben", False), ("Terms; share my data with partners", False),
    ("AGB akzeptieren und Kundenkonto anlegen", False), ("Accept the terms and create an account", False),
    ("Als Geschenk verpacken", False), ("", False),
])
def test_which_captions_name_the_shops_terms(caption, terms):
    assert boxes.terms_box(caption) is terms


# Full review, 2026-12-17: consent boxes say their consent is "jederzeit widerrufbar"; a "Terms apply" names no terms.
@pytest.mark.parametrize("caption", [
    pytest.param("Ich willige ein, dass meine E-Mail-Adresse an DHL zur Ankündigung der Zustellung übermittelt wird. "
                 "Die Einwilligung kann ich jederzeit widerrufen.", id="carrier-email-consent"),
    pytest.param("Ja, ich möchte eine Bewertungserinnerung von Trusted Shops per E-Mail erhalten. Meine Einwilligung "
                 "kann ich jederzeit widerrufen.", id="review-reminder"),
    pytest.param("Ich möchte über Produktneuheiten per E-Mail informiert werden (jederzeit widerrufbar)",
                 id="product-news"),
    pytest.param("Produktempfehlungen per E-Mail (Widerruf jederzeit möglich)", id="recommendations"),
    pytest.param("Ich stimme ausdrücklich zu, dass mit der Ausführung des Vertrags vor Ablauf der Widerrufsfrist "
                 "begonnen wird, und weiß, dass ich mein Widerrufsrecht damit verliere.", id="withdrawal-waiver"),
    pytest.param("Ich akzeptiere die AGB und weiß, dass mein Widerrufsrecht mit dem Download erlischt.",
                 id="withdrawal-waiver-beside-agb"),
    pytest.param("Send me SMS updates about my order. Terms apply.", id="sms-updates"),
    pytest.param("Text me shipping updates. See terms.", id="text-me"),
    pytest.param("Save my information for a faster checkout with Shop Pay. Shop Pay terms apply. Remember me.",
                 id="shop-pay-remember-me"),
    pytest.param("Join our loyalty programme and accept its terms and conditions.", id="loyalty-opt-in"),
    pytest.param("Ich akzeptiere die AGB und Gutscheine per Post (jederzeit widerrufbar).", id="revocable-beside-agb"),
])
def test_a_consent_or_waiver_box_is_never_the_shops_terms(caption):
    assert boxes.terms_box(caption) is False


@pytest.mark.parametrize("caption", [
    "Ich akzeptiere die AGB",
    "Ich habe die Allgemeinen Geschäftsbedingungen und die Widerrufsbelehrung gelesen und akzeptiere sie.",
    "I agree to the Terms and Conditions", "I agree to the Terms & Conditions", "I accept the terms of sale",
    "I accept the Terms of Service", "Ich habe die Datenschutzerklärung und die AGB zur Kenntnis genommen",
])
def test_a_box_naming_the_shops_terms_is_the_terms_box(caption):
    assert boxes.terms_box(caption) is True


_HARNESS = r"""
const EDIT_FIELD = {};
const node = (innerText, parentElement = null, holdsEdit = false) => ({innerText, parentElement,
  matches: () => false, querySelector: () => (holdsEdit ? EDIT_FIELD : null)});
const document = {getElementById: () => null};
const E = o => Object.assign({tagName: 'INPUT', type: 'checkbox', checked: false, required: false, disabled: false,
  value: 'on', innerText: '', title: '', attrs: {}, labels: [], closest: () => null, getRootNode: () => document,
  parentElement: null, getAttribute(n) { return this.attrs[n] ?? null; }}, o);
const row = node('Ich habe die AGB und die Widerrufsbelehrung gelesen.', node('Bestellung ' + 'x'.repeat(400)));
const hidden = E({required: true});
const forLabel = Object.assign(node('Ich akzeptiere die AGB.'), {tagName: 'LABEL', control: hidden});
hidden.labels = [forLabel];
const long = 'y'.repeat(301);
const els = [
  E({parentElement: node('', row)}),  // no label: its wrapper is empty, the row above holds the sentence
  E({parentElement: node(long, node(long + ' z'))}),  // the nearest text is too long, and so is every one above
  E({parentElement: node('Gutschein SECRET-CODE', null, true)}),  // the row holds an editable field: none
  E({parentElement: node('', node('', node('', node('four levels up'))))}),  // more than 3 levels up: none
  forLabel,  // a hidden box listed by its label: the label's text, the input's state
];
process.stdout.write(JSON.stringify((DESCRIBE).call(els)));
"""


def test_a_label_less_box_reads_its_rows_text_and_a_hidden_box_reads_through_its_label():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for the synthetic describer")
    run = subprocess.run([node], input=_HARNESS.replace("DESCRIBE", surface._DESCRIBE), text=True, capture_output=True,
                         timeout=10, check=False)
    assert run.returncode == 0, run.stderr
    rows = json.loads(run.stdout)
    assert [(r["role"], r["text"], r["checked"], r["required"]) for r in rows] == [
        ("checkbox", "Ich habe die AGB und die Widerrufsbelehrung gelesen.", False, False),
        ("checkbox", "", False, False), ("checkbox", "", False, False), ("checkbox", "", False, False),
        ("checkbox", "Ich akzeptiere die AGB.", False, True)]
    assert "SECRET-CODE" not in run.stdout
