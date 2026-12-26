"""D-2371 a (checkout-consent r2): on a Buy the owner's card approved, Hermes ticks the shop's terms box on the
merchant's own review (one trusted click, read back ticked) and then presses Buy once; never another box (a consent,
a waiver, a second terms box), never a box in a card frame or off the merchant's site, never without that card (test_browser_payment_detect: an owner_go press is refused, nothing ticked).
The page scripts' captions for a label-less or hidden box run here in node; real Chromium:
test_browser_payment_checkbox_live."""

from __future__ import annotations

import json
import shutil
import subprocess
from types import SimpleNamespace

import pytest

# _fast: that file's autouse fixture (short settle and waits), in force here too
from tests.tools.test_browser_payment_detect import (
    AGB,
    BOX,
    BUY,
    PaySup,
    _on_review,
    _review,
)
from tests.tools.test_browser_payment_done import CARD_URL, CHECKOUT, LOCKED_TAB, STRIPE
from tests.tools.test_browser_payment_surface_honesty import _row
from tools import browser_payment_checkboxes as boxes
from tools import browser_payment_done as done
from tools import browser_payment_point as point
from tools import browser_payment_surface as surface

_PICK = "function(i){return this[i]}"  # surface._element: the listed control a click goes to


class TickSup(PaySup):
    """A trusted click on a listed box ticks it (``sticks`` False: the page unticks it again at once). ``pressed``: the
    ``(listing, index)`` each mousePressed went to, ``"arr"`` the top document's listing, ``"arr-card"`` the card
    frame's; ``frame_rows``: what the card frame lists (None: the top's rows)."""

    sticks, frame_rows, buy_blocked = True, None, False
    aim = {"x": 20.0, "y": 20.0, "left": 10, "top": 10, "width": 20, "height": 20}  # what the aim script answers for the terms box: the point it tested, or None (none)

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
        if method == "Runtime.callFunctionOn" and fn == point._AIM and self.picked == ("arr", BOX):
            return {"result": {"value": self.aim}}
        if method == "Runtime.callFunctionOn" and fn == point._AIM and self.picked == ("arr", BUY) and self.buy_blocked:
            return {"result": {"value": None}}  # no point of Buy is clear of a link: its click is refused unsent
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
    assert out["success"] is True and out["pay_pressed"] is True and out["ticked_terms"] == [caption], out
    assert sup.pressed == [("arr", BOX), ("arr", BUY)] and surface.presses_in_lock(sup) == 2


def test_only_the_terms_box_is_ticked_never_a_newsletter_or_a_combined_box():
    sup = TickSup()
    rows = _review((AGB, False, True)) + [_box("Newsletter abonnieren", 4), _box("AGB und Newsletter", 5),
                                         _box("Angebote unserer Partner per E-Mail", 6)]
    sup, refs, _controls = _on_review(None, sup=sup, rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["ticked_terms"] == [AGB] and sup.pressed == [("arr", BOX), ("arr", BUY)]
    assert [r["checked"] for r in sup.rows if r["role"] == "checkbox"] == [True, False, False, False]


def test_a_lone_combined_terms_and_newsletter_box_stops_buy_and_ticks_nothing():
    """It names the shop's terms but is no box Hermes ticks, and no plain terms box is ticked or tickable."""
    sup = TickSup()
    rows = _review(None) + [_box("AGB und Newsletter", 4)]
    sup, refs, _controls = _on_review(None, sup=sup, rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.TERMS_NOT_TICKED, out
    assert out["terms_not_ticked"] == [{"ref": refs[4], "text": "AGB und Newsletter"}]
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


@pytest.mark.parametrize("others", [
    [_box("Join our loyalty programme and accept its terms and conditions.", 4)],  # a plan's own terms
    [{**_box("Ich akzeptiere die AGB des Garantiepakets.", 4), "disabled": True}],  # not clickable: no stop
], ids=["an optional club terms box", "a disabled terms-naming box"])
def test_a_ticked_terms_box_lets_buy_press_past_another_terms_naming_box(others):
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=_review((AGB, True, True)) + others)
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["pay_pressed"] is True and "ticked_terms" not in out, out
    assert sup.pressed == [("arr", BUY)] and surface.presses_in_lock(sup) == 1


def test_a_tickable_terms_box_is_ticked_and_an_optional_combined_box_is_left_alone():
    """r1 refused here: the combined box stopped Buy though the plain AGB box was about to be ticked."""
    rows = _review((AGB, False, False)) + [_box("AGB und Newsletter", 4)]
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["pay_pressed"] is True and out["ticked_terms"] == [AGB], out
    assert sup.pressed == [("arr", BOX), ("arr", BUY)]
    assert [r["checked"] for r in sup.rows if r["role"] == "checkbox"] == [True, False]


def test_a_box_the_tick_reveals_does_not_stop_buy_beside_the_ticked_terms_box():
    revealed = "Ich akzeptiere die AGB des Garantiepakets."

    class Reveals(TickSup):
        def answer(self, method, params, session_id=None):
            out = super().answer(method, params, session_id)
            if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased":
                self.rows = self.rows + [_box(revealed, 4)]
            return out

    sup, refs, _controls = _on_review(None, sup=Reveals(), rows=_review((AGB, False, False)))
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["pay_pressed"] is True and out["ticked_terms"] == [AGB], out
    assert sup.pressed == [("arr", BOX), ("arr", BUY)]


def test_a_tick_that_unticks_the_terms_box_and_shows_a_combined_one_stops_buy():
    class Swaps(TickSup):
        def answer(self, method, params, session_id=None):
            out = super().answer(method, params, session_id)
            if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased":
                self.rows = [{**r, "checked": False} if r["i"] == BOX else r for r in self.rows] + [
                    _box("AGB und Newsletter", 4)]
            return out

    sup, refs, _controls = _on_review(None, sup=Swaps(), rows=_review((AGB, False, False)))
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.TERMS_NOT_TICKED and out["terms_not_ticked"][0]["text"] == AGB, out
    assert sup.pressed == [("arr", BOX)] and surface.presses_in_lock(sup) == 1  # the tick only: Buy never went out


def test_a_required_box_that_also_names_a_newsletter_refuses_before_anything_is_ticked():
    combined = "Ich akzeptiere die AGB und abonniere den Newsletter."
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=_review((AGB, False, True)) + [_box(combined, 4,
                                                                                                    required=True)])
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.REQUIRED_UNCHECKED and [b["text"] for b in out["required_unchecked"]] == [
        combined], out
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


# The checkout review of 2026-12-21: the box names the AGB, one word of it ("Hinweisen") is outside _TERMS_WORDS, and the
# page does not mark it required: Hermes ticks nothing and Buy must not go past it.
LONG_AGB = ("Mit der Bestellung erkläre ich mich mit den Datenschutzbestimmungen, der Widerrufsbelehrung, den "
            "Hinweisen zu Gewährleistungsrechten und den Allgemeinen Geschäftsbedingungen einverstanden.")


def test_a_terms_box_with_an_unknown_word_stops_buy_unrequired():
    assert not boxes.terms_box(LONG_AGB)  # the shape: it names the terms, one word is outside the table
    sup, refs, _controls = _on_review((LONG_AGB, False, False), sup=TickSup())
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.TERMS_NOT_TICKED and "Pay was not pressed" in out["error"], out
    assert out["terms_not_ticked"] == [{"ref": refs[BOX], "text": LONG_AGB}], out
    assert "payment_click" in out["error"] and "asks you to in chat" in out["error"]
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


def test_sera_ticks_it_on_the_owners_word_then_buy_presses():
    sup, refs, _controls = _on_review((LONG_AGB, False, False), sup=TickSup())
    assert surface.payment_click(sup, refs[BUY])["error_type"] == boxes.TERMS_NOT_TICKED
    ticked = surface.payment_click(sup, refs[BOX])  # Sera, on the owner's word in chat: an ordinary click
    assert ticked["success"] is True and sup.pressed == [("arr", BOX)], ticked
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["pay_pressed"] is True and "ticked_terms" not in out, out
    assert sup.pressed == [("arr", BOX), ("arr", BUY)] and surface.presses_in_lock(sup) == 2


CLUB = "Join our loyalty programme and accept its terms and conditions."  # an optional offer's own terms


def _ticks(sup):
    return [r["checked"] for r in sup.rows if r["role"] == "checkbox"]


def test_a_lone_optional_terms_box_the_owner_declines_lets_buy_press_once_and_ticks_nothing():
    sup, refs, _controls = _on_review((CLUB, False, False), sup=TickSup())
    first = surface.payment_click(sup, refs[BUY])
    assert first["error_type"] == boxes.TERMS_NOT_TICKED and "leave_unticked" in first["error"], first
    assert first["terms_not_ticked"] == [{"ref": refs[BOX], "text": CLUB}] and sup.pressed == []
    out = surface.payment_click(sup, refs[BUY], leave=[first["terms_not_ticked"][0]["ref"]])
    assert out["success"] is True and out["pay_pressed"] is True and "ticked_terms" not in out, out
    assert sup.pressed == [("arr", BUY)] and _ticks(sup) == [False] and surface.presses_in_lock(sup) == 1


def test_a_ticked_club_terms_box_does_not_hide_the_unticked_long_terms_box():
    rows = _review((LONG_AGB, False, False)) + [_box(CLUB, 4, checked=True)]
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.TERMS_NOT_TICKED, out
    assert out["terms_not_ticked"] == [{"ref": refs[BOX], "text": LONG_AGB}] and sup.pressed == []


def test_the_owner_says_tick_the_long_terms_box_and_leave_the_club_box_then_buy_presses():
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=_review((LONG_AGB, False, False)) + [_box(CLUB, 4)])
    first = surface.payment_click(sup, refs[BUY])
    assert first["error_type"] == boxes.TERMS_NOT_TICKED, first
    assert first["terms_not_ticked"] == [{"ref": refs[BOX], "text": LONG_AGB}, {"ref": refs[4], "text": CLUB}]
    assert surface.payment_click(sup, refs[BOX])["success"] is True  # Sera, on the owner's word: the AGB only
    out = surface.payment_click(sup, refs[BUY], leave=[refs[4]])
    assert out["success"] is True and out["pay_pressed"] is True and "ticked_terms" not in out, out
    assert sup.pressed == [("arr", BOX), ("arr", BUY)] and _ticks(sup) == [True, False]


def test_of_two_plain_terms_boxes_the_one_the_owner_leaves_is_never_ticked():
    other = "I agree to the Terms and Conditions"
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=_review((AGB, False, False)) + [_box(other, 4)])
    out = surface.payment_click(sup, refs[BUY], leave=[refs[4]])
    assert out["success"] is True and out["pay_pressed"] is True and out["ticked_terms"] == [AGB], out
    assert sup.pressed == [("arr", BOX), ("arr", BUY)] and _ticks(sup) == [True, False]


@pytest.mark.parametrize("caption", [AGB, LONG_AGB], ids=["a plain terms box", "the long terms box"])
def test_a_required_box_left_unticked_still_refuses_buy(caption):
    sup, refs, _controls = _on_review((caption, False, True), sup=TickSup())
    out = surface.payment_click(sup, refs[BUY], leave=[refs[BOX]])
    assert out["error_type"] == boxes.REQUIRED_UNCHECKED, out
    assert out["required_unchecked"] == [{"ref": refs[BOX], "text": caption}]
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


@pytest.mark.parametrize(("leave", "change"), [
    (None, {"text": "I agree to the Terms and Conditions Please accept"}),
    (None, {"i": 5}),
    ("c4-0123456789", {}),
    ({"ref": "c4-0123456789"}, {}),
], ids=["its caption changed", "it moved", "an unknown ref", "not a ref"])
def test_a_box_to_leave_that_is_not_listed_now_stops_buy_and_nothing_is_ticked(leave, change):
    """Two plain terms boxes, the owner leaves the second: a ref that no longer finds it must not let the tool tick it."""
    other = _box("I agree to the Terms and Conditions", 4)
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=_review((AGB, True, False)) + [other])
    sup.rows = [{**r, **change} if r["i"] == 4 else r for r in sup.rows]
    _refused_unlisted(sup, surface.payment_click(sup, refs[BUY], leave=[leave or refs[4]]))


def test_a_ref_to_leave_from_the_listing_before_stops_buy_and_nothing_is_ticked():
    other = _box("I agree to the Terms and Conditions", 4)
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=_review((AGB, True, False)) + [other])
    surface.payment_controls(sup)
    with surface._LOCK:
        buy = next(ref for ref, spec in surface._ISSUED[sup].items() if spec[:2] == ("TOP|L0", BUY))
    _refused_unlisted(sup, surface.payment_click(sup, buy, leave=[refs[4]]))


def _refused_unlisted(sup, out):
    assert out["error_type"] == "payment_control_unknown" and "leave_unticked" in out["error"], out
    assert sup.pressed == [] and _ticks(sup) == [True, False] and surface.presses_in_lock(sup) == 0


def test_leaving_a_box_does_not_leave_another_whose_caption_starts_with_the_same_60_characters():
    start = "Ich stimme den Allgemeinen Geschäftsbedingungen der Beispielhandel GmbH "
    club, shop = start + "für den Vorteilsclub zu.", start + "für diese Bestellung zu."
    assert club[:surface._MAX_TEXT] == shop[:surface._MAX_TEXT]
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=_review((club, False, False)) + [_box(shop, 4)])
    out = surface.payment_click(sup, refs[BUY], leave=[refs[BOX]])
    assert out["error_type"] == boxes.TERMS_NOT_TICKED, out
    assert out["terms_not_ticked"] == [{"ref": refs[4], "text": shop}] and sup.pressed == []


def test_a_description_past_60_characters_that_clears_on_the_tick_still_reads_back_as_ticked():
    """An ``aria-describedby`` error message leaves the caption once the box is ticked: it is the same box."""
    label = "Ich habe die Allgemeinen Geschäftsbedingungen und die Widerrufsbelehrung gelesen und akzeptiere sie."

    class Clears(TickSup):
        def answer(self, method, params, session_id=None):
            out = super().answer(method, params, session_id)
            if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased":
                self.rows = [{**r, "text": r["label"]} for r in self.rows]
            return out

    shown = label + " Bitte akzeptieren."
    rows = [{**r, "label": label} if r["i"] == BOX else r for r in _review((shown, False, False))]
    sup, refs, _controls = _on_review(None, sup=Clears(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["pay_pressed"] is True and out["ticked_terms"] == [shown], out
    assert sup.pressed == [("arr", BOX), ("arr", BUY)]


def test_the_browser_vault_tool_passes_leave_unticked_to_the_press(monkeypatch):
    from tools import browser_vault_tool as vault

    sup, refs, _controls = _on_review((CLUB, False, False), sup=TickSup())
    monkeypatch.setattr(vault, "_is_managed", lambda: True)
    monkeypatch.setattr(vault, "_managed_supervisor", lambda task, admit=False: sup)
    buy = {"action": "payment_click", "ref": refs[BUY]}
    first = json.loads(vault._handle_vault(buy, task_id="t"))
    assert first["error_type"] == boxes.TERMS_NOT_TICKED and sup.pressed == [], first
    out = json.loads(vault._handle_vault({**buy, "leave_unticked": [refs[BOX]]}, task_id="t"))
    assert out["success"] is True and out["pay_pressed"] is True and sup.pressed == [("arr", BUY)], out
    assert vault.BROWSER_VAULT_SCHEMA["parameters"]["properties"]["leave_unticked"]["type"] == "array"


def test_an_unrequired_newsletter_box_does_not_stop_buy():
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=_review((AGB, True, True)) + [
        _box("Newsletter abonnieren und Angebote erhalten", 4)])
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["pay_pressed"] is True and "ticked_terms" not in out, out
    assert sup.pressed == [("arr", BUY)]


def test_checkbox_captions_show_300_characters():
    filler = "Hinweis zur Datenverarbeitung " * 14  # 420 characters before the terms, which the 300 bound cuts off
    caption = filler + "und die AGB"
    button = "Jetzt verbindlich bestellen " * 5  # a button keeps 60
    rows = _review((caption, False, False)) + [_row(button, i=4)]
    sup, refs, controls = _on_review(None, sup=TickSup(), rows=rows)
    shown = {c["role"]: c["text"] for c in controls.values() if c["role"] in ("checkbox", "radio")}
    assert shown["checkbox"] == caption[:300] and len(shown["checkbox"]) == 300
    assert controls[refs[4]]["text"] == button[:60] and len(controls[refs[4]]["text"]) == 60
    out = surface.payment_click(sup, refs[BUY])  # the terms are named past the bound: still a box Hermes does not tick
    assert out["error_type"] == boxes.TERMS_NOT_TICKED, out
    assert out["terms_not_ticked"] == [{"ref": refs[BOX], "text": caption[:300]}], out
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


_HOSTED = "https://js.live.kustom.co"  # a provider's reviewed wrapper: here the checkout's own top page
_OTHER = "https://checkout.kustom.co"  # another provider page of that site: it held the card frame


@pytest.mark.parametrize("moved", [False, True], ids=["the approved checkout's own page", "another provider page"])
def test_on_a_checkout_on_a_providers_own_page_the_terms_box_is_ticked_only_there(moved):
    tree = (("TOP", "L0", _HOSTED + "/order/1", _HOSTED, ""), ("WRAP", "LW", _OTHER + "/w", _OTHER, "TOP"),
            ("CARD", "LC", CARD_URL, STRIPE, "WRAP"))
    inspected = SimpleNamespace(page_id="TAB", merchant_origin=_HOSTED, tree=tree, unreviewed_origins=(),
                                documents=(SimpleNamespace(frame_id="CARD", origin=STRIPE),))
    sup = TickSup()
    sup.trees = [tree]
    assert surface.claim_payment_surface(sup, inspected) is None
    done.record_payment(sup, inspected)
    surface.record_fill_only(sup)
    sup.rows = _review((AGB, False, True))
    top = ("TOP", "L0")
    if moved:
        top = ("TOP", "L9")
        sup.trees = [((*top, _OTHER + "/confirm", _OTHER, ""),)]
    surface.payment_controls(sup)
    with surface._LOCK:
        refs = {spec[1]: ref for ref, spec in surface._ISSUED[sup].items() if spec[0] == "|".join(top)}
    out = surface.payment_click(sup, refs[BUY], owner_go=True)
    if moved:
        assert out["error_type"] == boxes.REQUIRED_UNCHECKED and sup.pressed == [], out
    else:
        assert out["success"] is True and out["ticked_terms"] == [AGB], out
        assert sup.pressed == [("arr", BOX), ("arr", BUY)]


def test_a_tick_the_click_path_refuses_answers_that_refusal_and_buy_is_not_pressed():
    """The tick is an ordinary click of the listed box (every check of a press applies): its refusal is the answer,
    naming the box; nothing was pressed."""
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=_review(None) + [{**_box(AGB, 4), "disabled": True}])
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == "payment_control_disabled" and out["terms_not_ticked"] == [
        {"ref": refs[4], "text": AGB}], out
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


def _in_forms(rows, **forms):
    """``rows`` with the form index each listed row (by ``i<index>``) sits in (the others in none)."""
    return [{**r, "form": forms.get(f"i{r['i']}")} for r in rows]


BUY_FORM = 0  # the checkout's own form; the footer's newsletter form is 1
PRIVACY = "Ich akzeptiere die Datenschutzerklärung des Newsletters."


@pytest.mark.parametrize("form, pressed", [
    (1, True),  # another form: its required box does not stop Buy (browser validation is per form)
    (BUY_FORM, False),  # Buy's own form
    (None, False),  # no form (a script-validated checkout): still blocks, as before
])
def test_a_required_box_blocks_buy_only_when_it_is_in_buys_form_or_in_none(form, pressed):
    rows = _in_forms(_review(None) + [_box(PRIVACY, 4, required=True)], **{f"i{BUY}": BUY_FORM, "i4": form})
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    if pressed:
        assert out["success"] is True and out["pay_pressed"] is True and sup.pressed == [("arr", BUY)], out
    else:
        assert out["error_type"] == boxes.REQUIRED_UNCHECKED and out["required_unchecked"] == [
            {"ref": refs[4], "text": PRIVACY}], out
        assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


def test_a_terms_box_in_another_form_is_not_ticked_and_the_one_in_buys_form_is():
    rows = _in_forms(_review((AGB, False, True)) + [_box("Ich akzeptiere die AGB.", 4)],
                     **{f"i{BUY}": BUY_FORM, f"i{BOX}": BUY_FORM, "i4": 1})
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["ticked_terms"] == [AGB] and sup.pressed == [("arr", BOX), ("arr", BUY)], out


def test_a_box_the_tick_makes_required_refuses_buy_and_says_the_terms_box_was_ticked():
    """The AGB box's change handler marks a waiver box required: read back after the tick, it refuses Buy."""
    waiver = "Ich stimme zu, dass mein Widerrufsrecht erlischt."

    class Late(TickSup):
        def answer(self, method, params, session_id=None):
            out = super().answer(method, params, session_id)
            if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased":
                self.rows = [{**r, "required": True} if r["i"] == 4 else r for r in self.rows]
            return out

    sup, refs, _controls = _on_review(None, sup=Late(), rows=_review((AGB, False, True)) + [_box(waiver, 4)])
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.REQUIRED_UNCHECKED and out["ticked_terms"] == [AGB], out
    assert out["required_unchecked"] == [{"ref": refs[4], "text": waiver}], out
    assert "ticked the shop's terms checkbox" in out["error"] and "Pay was not pressed" in out["error"]
    assert sup.pressed == [("arr", BOX)] and surface.presses_in_lock(sup) == 1  # the tick only: Buy never went out


def test_after_the_tick_buys_form_is_read_again_when_the_handler_shifts_the_forms():
    """The tick's handler inserts a form before the checkout (every index moves up by one) and marks a waiver box of
    Buy's form required: the read-back finds Buy's form again by Buy, so the waiver box refuses Buy."""
    waiver = "Ich stimme zu, dass mein Widerrufsrecht erlischt."

    class Shift(TickSup):
        def answer(self, method, params, session_id=None):
            out = super().answer(method, params, session_id)
            if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased":
                self.rows = [{**r, "form": None if r.get("form") is None else r["form"] + 1,
                              "required": r.get("required") or r["i"] == 4} for r in self.rows]
            return out

    rows = _in_forms(_review((AGB, False, True)) + [_box(waiver, 4)],
                     **{f"i{BUY}": BUY_FORM, f"i{BOX}": BUY_FORM, "i4": BUY_FORM})
    sup, refs, _controls = _on_review(None, sup=Shift(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.REQUIRED_UNCHECKED and out["ticked_terms"] == [AGB], out
    assert out["required_unchecked"] == [{"ref": refs[4], "text": waiver}], out
    assert sup.pressed == [("arr", BOX)]


def test_a_buy_that_is_no_longer_listed_ticks_nothing():
    sup, refs, _controls = _on_review((AGB, False, True), sup=TickSup())
    sup.rows = [r for r in sup.rows if r["i"] != BUY]  # the page changed after the listing
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is False and "ticked_terms" not in out and "terms_not_ticked" not in out, out
    assert sup.pressed == [] and [r["checked"] for r in sup.rows if r["role"] == "checkbox"] == [False]


def test_a_buy_refused_before_its_dispatch_after_the_tick_is_no_uncertain_press_and_names_the_tick():
    sup = TickSup()
    sup.buy_blocked = True
    sup, refs, _controls = _on_review((AGB, False, True), sup=sup)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == surface.UNAVAILABLE and out["ticked_terms"] == [AGB], out
    assert "Pay was not pressed" in out["error"] and "ticked" in out["error"]
    assert sup.pressed == [("arr", BOX)] and surface.presses_in_lock(sup) == 1
    sup.buy_blocked = False  # nothing of Buy was booked: its ref is still good, and the box stays ticked
    again = surface.payment_click(sup, refs[BUY])
    assert again["success"] is True and again["pay_pressed"] is True and "ticked_terms" not in again, again
    assert sup.pressed == [("arr", BOX), ("arr", BUY)]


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
    sup.aim = {"x": 123.5, "y": 44.0, "left": 10, "top": 10, "width": 20, "height": 20}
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
    sup.frame_rows = [_box("Ich akzeptiere die AGB.", 0, required=True)]
    sup, refs, _controls = _on_review((AGB, False, True), sup=sup)
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["ticked_terms"] == [AGB] and sup.pressed == [("arr", BOX), ("arr", BUY)]


# The terms box is a caption of the shop's legal documents and reading or accepting them, nothing else (D-2371 a).
# The False captions are the ones both full reviews of 2026-12-17 read as terms: a consent, an upsell, a subscription,
# a waiver or a payment provider beside the AGB. None of them may be ticked.
@pytest.mark.parametrize("caption, terms", [
    ("Ich akzeptiere die AGB", True), ("Ich akzeptiere die AGB.", True), ("Die AGBs habe ich gelesen", True),
    ("Ich habe die AGB gelesen und akzeptiere sie.", True), (AGB, True), (ROW_AGB, True),
    ("Ich habe die Allgemeinen Geschäftsbedingungen gelesen", True), ("Geschäftsbedingungen akzeptieren", True),
    ("Ich habe die Allgemeinen Geschäftsbedingungen und die Widerrufsbelehrung gelesen und akzeptiere sie.", True),
    ("Ich habe die Datenschutzbestimmungen, die Widerrufsbelehrung, die Hinweise zu Gewährleistungsrechten und die "
     "Allgemeinen Geschäftsbedingungen gelesen und akzeptiere diese", True),
    ("Mit den AGB bin ich einverstanden", True), ("Ich stimme den AGB zu", True),
    ("Ich stimme den AGB und der Datenschutzerklärung zu", True),
    ("Ich habe die Datenschutzerklärung und die AGB zur Kenntnis genommen", True),
    ("I agree to the Terms and Conditions", True), ("I agree to the Terms & Conditions", True),
    ("I have read and accept the Terms and Conditions", True), ("I accept the terms of sale", True),
    ("I accept the Terms of Service", True), ("I accept the conditions of sale", True),
    ("I agree to the Terms of Service and the Privacy Policy", True),
    # no terms document named
    ("Widerrufsbelehrung zur Kenntnis genommen", False), ("Datenschutzerklärung gelesen", False),
    ("I accept the terms", False), ("Als Geschenk verpacken", False), ("", False),
    # newsletter, offers, partners, data sharing, an account beside the terms
    ("Newsletter abonnieren", False), ("AGB und Newsletter", False),
    ("AGB akzeptieren und Werbung per E-Mail erhalten", False), ("AGB und Angebote per E-Mail", False), ("Terms and marketing e-mails", False),
    ("I accept the terms and want special offers", False), ("AGB akzeptieren, Daten an Dritte weitergeben", False),
    ("Terms; share my data with partners", False), ("AGB akzeptieren und Kundenkonto anlegen", False),
    ("Accept the terms and create an account", False),
    # consent, contact and reviews
    ("Ich willige ein, dass meine E-Mail-Adresse an DHL zur Ankündigung der Zustellung übermittelt wird. Die "
     "Einwilligung kann ich jederzeit widerrufen.", False),
    ("Ja, ich möchte eine Bewertungserinnerung von Trusted Shops per E-Mail erhalten. Meine Einwilligung kann ich "
     "jederzeit widerrufen.", False),
    ("Ich möchte über Produktneuheiten per E-Mail informiert werden (jederzeit widerrufbar)", False),
    ("Produktempfehlungen per E-Mail (Widerruf jederzeit möglich)", False),
    ("Send me SMS updates about my order. Terms apply.", False), ("Text me shipping updates. See terms.", False),
    ("Save my information for a faster checkout with Shop Pay. Shop Pay terms apply. Remember me.", False),
    ("Join our loyalty programme and accept its terms and conditions.", False),
    ("Ich akzeptiere die AGB und Gutscheine per Post (jederzeit widerrufbar).", False),
    ("Ich habe die AGB gelesen und willige in die Kontaktaufnahme per WhatsApp ein.", False),
    ("Ich akzeptiere die AGB und willige ein, dass Sie mich zu Zufriedenheitsumfragen kontaktieren.", False),
    ("Ich akzeptiere die AGB und bin einverstanden, dass meine Adresse an den Paketdienst weitergeleitet wird.", False),
    ("Ich akzeptiere die AGB sowie die Nutzung meiner Daten für personalisierte Empfehlungen.", False),
    ("I agree to the Terms & Conditions and to receive news and promotions", False),
    ("I agree to the Terms and Conditions and to receive promotional texts", False),
    ("Ich akzeptiere die AGB und möchte Gutscheine und den Katalog per Post erhalten.", False),
    # a waiver of the withdrawal right
    ("Ich stimme ausdrücklich zu, dass mit der Ausführung des Vertrags vor Ablauf der Widerrufsfrist begonnen wird, "
     "und weiß, dass ich mein Widerrufsrecht damit verliere.", False),
    ("Ich akzeptiere die AGB und weiß, dass mein Widerrufsrecht mit dem Download erlischt.", False),
    ("Ich akzeptiere die AGB und bestätige meine Kenntnis vom Verlust des Widerrufsrechts.", False),
    ("Ich akzeptiere die AGB; mein Widerrufsrecht entfällt.", False),
    ("I accept the Terms and Conditions; my right of withdrawal expires once the download starts.", False),
    # an upsell, a subscription, a membership, an insurance, a payment provider
    ("Start my free 30-day trial of Plus. I agree to the Plus Terms and Conditions; it renews at 9.99/month.", False),
    ("Yes, add the 2-year protection plan. I agree to the Terms and Conditions of the plan.", False),
    ("I accept the Terms and Conditions and agree to the automatic renewal of my subscription.", False),
    ("Ja, ich möchte Mitglied im Club werden und akzeptiere die AGB der Mitgliedschaft.", False),
    ("Yes, insure my parcel. I accept the Terms and Conditions of the insurance.", False),
    ("Ich stimme den AGB zu und möchte zusätzlich die Versandversicherung für 2,99 EUR", False),
    ("Ich akzeptiere die AGB und bestelle das Abo", False),
    ("I accept the Terms of Service and authorise recurring charges", False),
    ("Ich akzeptiere die AGB von Klarna Ratenkauf", False),
    ("Ich akzeptiere die AGB des Zahlungsdienstes.", False),
    # a number in the caption
    ("Ich akzeptiere die AGB 2", False),
    # common acceptance wordings (r5 middle review): an unmarked box that does not match is left unticked
    ("Ich habe die AGB gelesen und akzeptiert.", True),
    ("Ich habe die AGB gelesen und bin mit ihnen einverstanden.", True),
    ("Ich erkläre mich mit den AGB einverstanden.", True),
    ("Ich bestätige, dass ich die AGB gelesen habe.", True),
    ("I have read and accepted the general terms and conditions", True),
    ("I agree with the terms and conditions", True),
    # "service" and "sale" count only inside "terms of service" / "conditions of sale"
    ("I accept the Terms and Conditions of the service", False),
    ("I agree to the Terms and Conditions and to the service", False),
    ("I agree to the Terms of Service and to the sale", False),
    ("Ich bestätige, dass Sie mich zu den AGB kontaktieren dürfen.", False),
    # shop-template wordings (final review): words that only point at the shop or join phrases
    ("I have read and agree to the website terms and conditions", True),
    ("Ich habe die AGB Ihres Shops gelesen und bin mit deren Geltung einverstanden.", True),
    ("Ich habe die Datenschutzerklärung sowie die AGB gelesen und akzeptiere diese.", True),
    ("Ich habe die AGB und die Widerrufsbestimmungen gelesen.", True),
    ("I have read and agree to our terms and conditions", True),
    ("I agree to the website terms and conditions and to receive our newsletter", False),
    ("Ich akzeptiere die AGB und möchte unseren Newsletter", False),
    # "cancellation" and "withdrawal" only as the policy's or the right's name (final3, Codex): as nouns of their own
    # they are waivers
    ("I agree to the Terms and Conditions and the cancellation of my right of withdrawal", False),
    ("I agree to the Terms and Conditions and the withdrawal of my rights", False),
    ("I accept the Terms and Conditions; my withdrawal period ends with the download", False),
    ("I agree to the Terms and Conditions and the Cancellation Policy", True),
    ("I accept the Terms and Conditions and the withdrawal policy", True),
    # J-4300: the policy names go out first, so a terms phrase between a policy word and its noun is no policy name
    ("I agree to the withdrawal Terms and Conditions rights", False),
    ("I agree to the Terms and Conditions and the cancellation Terms of Sale policy", False),
    ("I agree to the Terms and Conditions and have read my rights of withdrawal", True),
])
def test_which_captions_are_the_shops_terms_box(caption, terms):
    assert boxes.terms_box(caption) is terms


# The shop systems' own default checkbox captions (each row: the system's source or translation file, read 2026-12-17;
# the label's link texts filled in as the shop shows them). All of them are the shop's own terms (privacy and withdrawal
# acknowledgements included): Hermes ticks them after the owner's card.
SHOP_DEFAULTS = [
    # WooCommerce, woocommerce/woocommerce trunk bf8c3df1654b: plugins/woocommerce/includes/wc-template-functions.php
    # (wc_get_terms_and_conditions_checkbox_text, [terms] = "terms and conditions"); de: translate.wordpress.org
    # wp-plugins/woocommerce/stable/de (PO of 2026-12-15): "I have read and agree to the website %s", "terms and conditions"
    "I have read and agree to the website terms and conditions",
    "Ich habe die Allgemeine Geschäftsbedingungen gelesen und stimme ihnen zu.",
    # WooCommerce Blocks, same commit: plugins/woocommerce/client/blocks/assets/js/blocks/checkout/inner-blocks/
    # checkout-terms-block/constants.js (termsCheckboxDefaultText); de: the same PO file
    "You must accept our Terms and Conditions and Privacy Policy to continue with your purchase.",
    "Du musst unseren Allgemeine Geschäftsbedingungen und unserer Datenschutzerklärung zustimmen, um mit dem Einkauf "
    "fortzufahren.",
    # Shopware 6, shopware/shopware trunk 16cd342caeeb: src/Storefront/Resources/snippet/storefront.{de,en}.json
    # (checkout.confirmTermsText)
    "Ich habe die AGB gelesen und bin mit ihnen einverstanden.",
    "I have read and accepted the general terms and conditions.",
    # Shopware 5, shopware5/shopware 5.7 63ff03085ce8: snippets/frontend/checkout/confirm.ini (ConfirmTerms)
    "Ich habe die AGB Ihres Shops gelesen und bin mit deren Geltung einverstanden.",
    "I have read and accepted the General terms and conditions of your shop.",
    # PrestaShop 1.7 / 8, PrestaShop/PrestaShop develop 5c8ce1fbe184: classes/checkout/ConditionsToApproveFinder.php:33
    # ("[terms of service]" is the link); de: i18n.prestashop.com translations/1.7.8.0/de-DE (ShopThemeCheckout.de-DE.xlf;
    # 8.1.0 the same)
    "I agree to the terms of service and will adhere to them unconditionally.",
    "Ich habe die Allgemeinen Geschäftsbedingungen gelesen und stimme ihnen uneingeschränkt zu.",
    # OXID eShop, OXID-eSales/oxideshop_ce b-7.1.x eb8d76a8a135: source/Setup/Sql/initial_data.sql (CMS snippet
    # oxrighttocancellegend, in the checkbox label of OXID-eSales/wave-theme b-7.0.x 2fe2b87cea3b: tpl/page/checkout/inc/agb.tpl)
    "Ich habe die AGB gelesen und erkläre mich mit ihnen einverstanden. Ich wurde über mein Widerrufsrecht informiert.",
    "I agree to the Terms and Conditions. I have been informed about my Right of Withdrawal.",
    # plentyShop, plentymarkets/plugin-ceres stable 01c70d011a8f: resources/views/Checkout/Components/AcceptGtcCheck.twig
    # (the input's aria-label, then its label, "*" for required; "&shy;" soft hyphens) with resources/lang/{de,en}/
    # Template.properties (checkoutGtcAgree, checkoutChooseOur, checkoutGtc, checkoutCancellationRight, checkoutPrivacyPolicy)
    "Checkbox zur Bestätigung der Annahme der Geschäftsbedingungen, des Widerrufsrechts und der Datenschutzbestimmungen. "
    "Es gelten unsere AGB. Bitte nehmen Sie unser Widerrufs\u00adrecht und unsere Daten\u00adschutz\u00aderklärung zur "
    "Kenntnis. *",
    "Checkbox to acknowledge acceptance of terms, conditions, cancellation rights, and privacy policy. Our Terms and "
    "conditions, Cancellation rights and Privacy policy apply. *",
    # Germanized for WooCommerce, vendidero/woocommerce-germanized master 3e5b2ae35d42:
    # includes/class-wc-gzd-legal-checkbox-manager.php:213; de: translate.wordpress.org wp-plugins/woocommerce-germanized/
    # stable/de (PO of 2026-12-15), which also holds the older three-document default
    "With your order, you agree to have read and understood our Terms and Conditions and Cancellation Policy.",
    "Mit deiner Bestellung erklärst du dich mit unseren Allgemeinen Geschäftsbedingungen und Widerrufsbestimmungen "
    "einverstanden.",
    "Mit deiner Bestellung erklärst du dich mit unseren Allgemeinen Geschäftsbedingungen, Widerrufsbestimmungen und "
    "Datenschutzbestimmungen einverstanden.",
]
# Sources read that ship no terms checkbox text to pin: Magento 2 (magento/magento2 2.4-develop 8313beb85027,
# Magento_CheckoutAgreements: the label is the merchant's own "Checkbox Text"), JTL-Shop 5 (jtl-software/jtl-shop/core
# master ff1a06808c79: templates/NOVA/checkout/step5_confirmation.tpl shows a notice paragraph and shop-defined
# checkboxes), Shopify (Shopify/dawn ff017e5e8e62: none). Not public, so no row: Gambio, German Market.


@pytest.mark.parametrize("caption", SHOP_DEFAULTS)
def test_the_default_terms_checkbox_of_each_major_shop_system_is_the_shops_terms_box(caption):
    assert boxes.terms_box(caption) is True


# Real defaults of the same systems that are NOT the shop's terms: a waiver of the withdrawal right, a shortened
# warranty, a consent, a provider's mandate (beside the same sources as above; Germanized: the same PO file and manager).
SHOP_DEFAULT_CONSENTS = [
    "Ja, ich möchte sofort Zugang zu dem digitalen Inhalt und weiß, dass mein Widerrufsrecht mit dem Zugang erlischt.",
    "I want immediate access to the digital content and I acknowledge that thereby I waive my right to cancel once the "
    "service has begun.",
    "I agree to the starting of the service and I acknowledge that I waive my right to cancel once the service has been "
    "fully performed.",
    "Ich verzichte auf mein Widerrufsrecht für Artikel, die mit der ausgewählten Eigenschaft verknüpft sind.",  # ceres
    "For digital products: I strongly agree that the execution of the agreement starts before the revocation period has "
    "expired. I am aware that my right of withdrawal ceases with the beginning of the agreement.",
    "For used goods: I have taken note that my warranty period is shortened to 12 months.",
    "Ja, ich möchte ein Kundenkonto eröffnen und akzeptiere die Datenschutzerklärung.",
    "Ich bin damit einverstanden, dass meine E-Mail-Adresse bzw. meine Telefonnummer an den Paketdienstleister "
    "weitergegeben wird.",
    "Hiermit erteile ich das SEPA Lastschriftmandat.",
]


@pytest.mark.parametrize("caption", SHOP_DEFAULT_CONSENTS)
def test_the_default_consent_and_waiver_checkboxes_of_the_same_systems_are_no_terms_box(caption):
    assert boxes.terms_box(caption) is False


# Every word beyond the legal documents that the table above needed, with a consent caption that uses it and still
# reads False (each has the terms phrase, so only the consent words keep it from reading as the shop's terms).
NEW_WORD_CONSENT = {
    "you": "You must accept our Terms and Conditions and want special offers",
    "your": "I accept the Terms and Conditions and your newsletter",
    "must": "You must accept our Terms and Conditions and receive the newsletter",
    "continue": "I accept the Terms and Conditions and continue my subscription",
    "purchase": "I accept the Terms and Conditions and purchase the extended warranty",
    "order": "I accept the Terms and Conditions and order the insurance",
    "understood": "I have understood the Terms and Conditions and consent to promotional emails",
    "acceptance": "Acceptance of the Terms and Conditions and of data sharing with partners",
    "rights": "I accept the Terms and Conditions and give up my rights",
    "apply": "I accept the Terms and Conditions and Plus membership terms apply",
    "checkbox": "Checkbox to accept the Terms and Conditions and the newsletter",
    "du": "Du akzeptierst die AGB und willst den Newsletter",
    "deiner": "Ich akzeptiere die AGB und die Weitergabe deiner Daten an Partner",
    "dich": "Ich akzeptiere die AGB und ihr dürft dich per E-Mail bewerben",
    "musst": "Du musst die AGB akzeptieren und den Newsletter abonnieren",
    "zustimmen": "AGB zustimmen und Datenweitergabe zustimmen",
    "um": "Ich akzeptiere die AGB, um Werbung zu erhalten",
    "dem": "Ich akzeptiere die AGB und stimme dem Newsletter zu",
    "einkauf": "Ich akzeptiere die AGB und buche den Einkauf per Abo",
    "fortzufahren": "Ich akzeptiere die AGB und die Datenweitergabe, um fortzufahren",
    "bestellung": "Ich akzeptiere die AGB und die Bestellung der Garantieverlängerung",
    "erklärst": "Du erklärst dich mit den AGB und mit Werbung per Post einverstanden",
    "uneingeschränkt": "Ich akzeptiere die AGB und verzichte uneingeschränkt auf mein Widerrufsrecht",
    "bestätigung": "Bestätigung der AGB und Anmeldung zum Newsletter",
    "annahme": "Annahme der AGB und der Kundenclub-Mitgliedschaft",
    "bitte": "Bitte AGB akzeptieren und Newsletter abonnieren",
    "nehmen": "Wir nehmen die AGB und die Weitergabe der Adresse an Dritte an",
    "unser": "Ich akzeptiere die AGB und unser Newsletter-Abo",
    "des": "Ich akzeptiere die AGB und des Weiteren das Abo",
    "es": "Es gelten die AGB, ich abonniere den Newsletter",
    "gelten": "Es gelten die AGB und ich willige in Telefonwerbung ein",
    "will": "I accept the Terms and Conditions and will subscribe to the newsletter",
    "adhere": "I adhere to the Terms and Conditions and share my data with partners",
    "them": "I accept the Terms and Conditions and agree that partners may contact them",
    "unconditionally": "I accept the Terms and Conditions and authorise recurring charges unconditionally",
    "been": "I accept the Terms and Conditions and have been enrolled in the loyalty club",
    "informed": "I accept the Terms and Conditions and want to be informed about offers",
    "about": "I accept the Terms and Conditions and want news about offers",
    "my": "I accept the Terms and Conditions and share my email with partners",
    "right": "I accept the Terms and Conditions and waive my right of withdrawal",
    "wurde": "Ich akzeptiere die AGB und wurde für den Newsletter angemeldet",
    "über": "Ich akzeptiere die AGB und möchte über Angebote berichtet bekommen",
    "mein": "Ich akzeptiere die AGB und mein Widerrufsrecht erlischt mit dem Download",
    "widerrufsrecht": "Ich akzeptiere die AGB und verzichte auf mein Widerrufsrecht",
    "widerrufsrechts": "Ich akzeptiere die AGB und stimme dem Verlust des Widerrufsrechts zu",
    "informiert": "Ich akzeptiere die AGB und möchte per E-Mail informiert werden",
}


@pytest.mark.parametrize("word, caption", sorted(NEW_WORD_CONSENT.items()))
def test_each_neutral_word_added_for_the_shop_defaults_still_leaves_a_consent_caption_no_terms_box(word, caption):
    assert word in boxes._TERMS_WORDS and word in caption.lower().replace(",", " ").replace(";", " ").split()
    assert boxes._TERMS.search(caption) and boxes.terms_box(caption) is False


_HARNESS = r"""
const EDIT_FIELD = {};
const node = (innerText, parentElement = null, holdsEdit = false) => ({innerText, parentElement,
  matches: () => false, querySelector: () => (holdsEdit ? EDIT_FIELD : null)});
const byName = {legal: node('I agree to the Terms and Conditions'), promo: node('and to receive promotional emails'),
  field: node('Gutschein SECRET-CODE', null, true)};
const document = {forms: [], getElementById: id => byName[id] ?? null};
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
  E({attrs: {'aria-labelledby': 'legal promo'}}),  // two naming fragments: both are the caption
  E({attrs: {'aria-label': 'AGB akzeptieren'}, labels: [node('AGB akzeptieren und Newsletter erhalten')]}),  // both
  E({attrs: {'aria-label': 'AGB akzeptieren'}, labels: [node('AGB akzeptieren')], closest: () => node('AGB akzeptieren')}),
  E({attrs: {'aria-labelledby': 'legal field'}}),  // J-4251: a naming source holding a field is dropped: dropped
  E({attrs: {'aria-labelledby': 'legal', 'aria-describedby': 'promo'}}),  // a description is part of the caption
  E({labels: [node('AGB akzeptieren', null, true)]}),  // its only label holds a field: no caption, dropped
  E({attrs: {'aria-label': 'Ich akzeptiere', 'aria-describedby': 'legal'}}),  // the terms are only its description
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
        ("checkbox", "Ich akzeptiere die AGB.", False, True),
        ("checkbox", "I agree to the Terms and Conditions and to receive promotional emails", False, False),
        ("checkbox", "AGB akzeptieren AGB akzeptieren und Newsletter erhalten", False, False),
        ("checkbox", "AGB akzeptieren", False, False),  # the same text from three sources: once
        ("checkbox", "I agree to the Terms and Conditions", False, False),
        ("checkbox", "I agree to the Terms and Conditions and to receive promotional emails", False, False),
        ("checkbox", "", False, False),
        ("checkbox", "Ich akzeptiere I agree to the Terms and Conditions", False, False)]
    assert [r["dropped"] for r in rows] == [False] * 8 + [True, False, True, False]  # J-4251: the listing says no terms box
    # a description joins the caption (it may refuse a box) and is no part of the box's own label (it never makes one)
    assert [rows[i]["label"] for i in (9, 11)] == ["I agree to the Terms and Conditions", "Ich akzeptiere"]
    assert [boxes.terms_row(rows[i]) for i in (9, 11)] == [False, False]
    assert "SECRET-CODE" not in run.stdout


@pytest.mark.parametrize("buy_form, forms, kept", [
    (None, [None, 0, 1], [None, 0, 1]),  # a Buy in no form is a script that submits every form: all of them (#241)
    (0, [None, 0, 1], [None, 0]),  # a Buy in form 0: the boxes of no form and of form 0
    (1, [None, 0, 1], [None, 1]),
])
def test_the_boxes_of_buys_press_are_those_in_no_form_and_in_its_own(buy_form, forms, kept):
    controls = [{"_form": f} for f in forms]
    assert [c["_form"] for c in boxes.scoped(controls, {"_form": buy_form})] == kept


def test_a_formless_buy_is_stopped_by_a_required_box_in_another_form():
    """#241's one scope: a Buy in no form is a script that submits every form, so a footer form's required box blocks it
    (Sera asks the owner); it accepts less than r1's narrow scope, which let such a Buy through."""
    rows = _in_forms(_review(None) + [_box(PRIVACY, 4, required=True)], i4=1)  # Buy in no form, the box in form 1
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.REQUIRED_UNCHECKED and out["required_unchecked"] == [
        {"ref": refs[4], "text": PRIVACY}], out
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


def test_buy_is_found_again_after_the_tick_when_a_handler_lists_a_control_before_it():
    """J-4294b: the tick's handler inserts a link before Buy (Buy's list index moves up by one). Buy is found again only by
    its own listing: the first call ticks the box and answers it ticked, Pay not pressed; Sera lists the page again and
    presses the new Buy under the same approval, once (the box is ticked now: nothing is ticked again)."""

    class Insert(TickSup):
        def answer(self, method, params, session_id=None):
            out = super().answer(method, params, session_id)
            if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased" and len(self.rows) == 4:
                self.rows = [*self.rows[:BUY], _row("Gutschein einlösen", role="link", i=BUY),
                             {**self.rows[BUY], "i": BUY + 1}]
            return out

    sup, refs, _controls = _on_review((AGB, False, True), sup=Insert())
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == surface.UNAVAILABLE and out["ticked_terms"] == [AGB], out
    assert "press Pay with its new ref once" in out["error"] and "approval still covers" in out["error"], out
    assert sup.pressed == [("arr", BOX)]
    surface.payment_controls(sup)
    with surface._LOCK:
        ref = next(r for r, spec in surface._ISSUED[sup].items() if spec[:2] == ("TOP|L0", BUY + 1))
    out = surface.payment_click(sup, ref)
    assert out["success"] is True and out["pay_pressed"] is True and "ticked_terms" not in out, out
    assert sup.pressed == [("arr", BOX), ("arr", BUY + 1)]


def test_a_buy_that_two_controls_read_as_after_the_tick_is_not_pressed_and_the_answer_says_the_box_is_ticked():
    """Fail closed: the tick's handler moves Buy (its list index is taken by a link) and two buttons with Buy's caption
    show up in other forms: which one is Buy is not known. The box did read back ticked: the answer says so."""

    class Twin(TickSup):
        def answer(self, method, params, session_id=None):
            out = super().answer(method, params, session_id)
            if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased" and len(self.rows) == 4:
                self.rows = [*self.rows[:BUY], _row("Gutschein einlösen", role="link", i=BUY),
                             {**self.rows[BUY], "i": BUY + 1, "form": 5}, {**self.rows[BUY], "i": BUY + 2, "form": 6}]
            return out

    sup, refs, _controls = _on_review((AGB, False, True), sup=Twin(), rows=None)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == surface.UNAVAILABLE and out["ticked_terms"] == [AGB], out
    assert "ticked the shop's terms checkbox" in out["error"] and "Pay was not pressed" in out["error"], out
    assert sup.pressed == [("arr", BOX)]


def test_a_tick_that_renumbers_the_forms_still_reads_the_box_back_ticked_when_buy_is_gone():
    """L2: the box and Buy sit in form 0; the tick's handler moves the box to another form and shows two Buy-like buttons.
    The box is read back ticked by its own spec (not by Buy's old form): the answer says it is ticked, Pay not pressed."""

    class Renumber(TickSup):
        def answer(self, method, params, session_id=None):
            out = super().answer(method, params, session_id)
            if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased" and len(self.rows) == 4:
                moved = [{**r, "form": 7} if r["i"] == BOX else r for r in self.rows[:BUY]]
                self.rows = [*moved, _row("Gutschein einlösen", role="link", i=BUY),
                             {**self.rows[BUY], "i": BUY + 1, "form": 5}, {**self.rows[BUY], "i": BUY + 2, "form": 6}]
            return out

    rows = _in_forms(_review((AGB, False, True)), **{f"i{BOX}": BUY_FORM, f"i{BUY}": BUY_FORM})
    sup, refs, _controls = _on_review(None, sup=Renumber(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == surface.UNAVAILABLE and out["ticked_terms"] == [AGB], out
    assert "Pay was not pressed" in out["error"] and sup.pressed == [("arr", BOX)], out


@pytest.mark.parametrize("form", [None, BUY_FORM], ids=["no_form", "one_form"])
def test_a_page_with_the_same_buy_caption_twice_presses_the_listed_one_after_the_tick(form):
    """Main matched Buy by its exact spec: a top and a bottom Buy with one caption (in one form, or in none) are not
    ambiguous while Buy has not moved; the one the owner's call named is pressed, once."""
    rows = _in_forms(_review((AGB, False, True)) + [_row("JETZT KAUFEN", i=4)], **{f"i{BOX}": form, f"i{BUY}": form,
                                                                                    "i4": form})
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["ticked_terms"] == [AGB], out
    assert sup.pressed == [("arr", BOX), ("arr", BUY)]


def test_a_terms_box_in_a_form_is_ticked_when_buy_is_a_script_button_in_no_form():
    """#241 kept every listed box when Buy sat in no form: a review whose AGB box is in a form and whose Buy button (a
    script submits it) is in none ticks the box, then presses Buy."""
    rows = _in_forms(_review((AGB, False, True)), **{f"i{BOX}": 0})
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is True and out["ticked_terms"] == [AGB], out
    assert sup.pressed == [("arr", BOX), ("arr", BUY)]


def test_a_second_required_box_in_the_terms_boxs_form_stops_a_formless_buy_and_nothing_is_ticked():
    """M1: AGB and a required privacy box in form 0, Buy in no form: #241 refused naming the privacy box; one scope for
    the candidates and the blocking list keeps it so (the terms box was ticked while that box blocked nobody)."""
    rows = _in_forms(_review((AGB, False, True)) + [_box(PRIVACY, 4, required=True)], **{f"i{BOX}": 0, "i4": 0})
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.REQUIRED_UNCHECKED and out["required_unchecked"] == [
        {"ref": refs[4], "text": PRIVACY}], out
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


def test_a_box_that_only_its_description_names_as_the_shops_terms_is_not_ticked():
    """"Ich akzeptiere" described by "die AGB": the label alone names no terms (#241 read the label only), so the box is
    a required unticked box that blocks Buy, and nothing is ticked."""
    rows = _review(None) + [{**_box("Ich akzeptiere die AGB", 4, required=True), "label": "Ich akzeptiere"}]
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.REQUIRED_UNCHECKED and out["required_unchecked"] == [
        {"ref": refs[4], "text": "Ich akzeptiere die AGB"}], out
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


def test_a_tick_cut_short_by_the_callers_timeout_says_the_box_may_be_ticked_and_pay_was_not_pressed(monkeypatch):
    """J-4284: the timeout of payment_click's wait came after the tick went out (while the page was read again): the
    answer is not "nothing was clicked"; the stubbed wait gives up at that moment, with no real timer."""
    import asyncio
    import threading

    reached = threading.Event()
    listed = boxes._listed
    calls = []

    async def listed_then_hang(sup):
        calls.append(1)
        if len(calls) < 2:  # the listing before the tick, then the read-back after it
            return await listed(sup)
        reached.set()
        await asyncio.Event().wait()  # the read-back never answers

    def give_up(coro, loop, *, timeout):
        future = asyncio.run_coroutine_threadsafe(coro, loop)
        assert reached.wait(10)
        future.cancel()
        raise TimeoutError

    sup, refs, _controls = _on_review((AGB, False, True), sup=TickSup())
    calls.clear()
    monkeypatch.setattr(boxes, "_listed", listed_then_hang)
    monkeypatch.setattr(surface, "_wait", give_up)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == surface.UNAVAILABLE and "may be ticked" in out["error"], out
    assert "Pay was not pressed" in out["error"] and "nothing was clicked" not in out["error"]
    assert sup.pressed == [("arr", BOX)] and surface.presses_in_lock(sup) == 1


def test_a_box_whose_naming_source_held_a_field_is_no_terms_box_and_nothing_is_ticked():
    """J-4251: the listing drops a label that holds a text field and says so (``dropped``): the box is never read as the
    shop's terms from the other sources, so it is required and unticked: Buy is refused."""
    rows = _review(None) + [{**_box(AGB, 4, required=True), "dropped": True}]
    sup, refs, _controls = _on_review(None, sup=TickSup(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.REQUIRED_UNCHECKED and out["required_unchecked"] == [
        {"ref": refs[4], "text": AGB}], out
    assert sup.pressed == [] and surface.presses_in_lock(sup) == 0


def _buy(i, form):
    return {**_row("JETZT KAUFEN", i=i), "_spec": ("TOP|L0", i, "button", "JETZT KAUFEN"), "_form": form}


@pytest.mark.parametrize("listed, found", [
    # the selected Buy is gone and a same-caption Buy is left in another form: none
    ([_buy(4, 1)], None),
    # the selected Buy is gone and a same-caption Buy took its form's number (an earlier form was removed): none
    ([_buy(4, 0)], None),
    # re-rendered as a new node (its index moved) in its own form: none (Sera lists the page again)
    ([_buy(5, 0)], None),
    # the very one (its spec) is found whatever else reads alike
    ([_buy(3, None), _buy(4, None)], 3),
    # gone altogether
    ([], None),
])
def test_buy_is_found_again_only_by_its_own_spec(listed, found):
    got = boxes._again(listed, _buy(3, 0))
    assert (got["_spec"][1] if got else None) == found


def test_a_buy_the_handler_removes_is_not_replaced_by_a_same_caption_buy_in_another_form():
    """The terms box's handler removes Buy and another form's Buy of the same caption stays: the box is ticked, Pay is
    not pressed (the other form's Buy is not the one the owner's card named)."""

    class Drop(TickSup):
        def answer(self, method, params, session_id=None):
            out = super().answer(method, params, session_id)
            if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased":
                self.rows = [r for r in self.rows if r["i"] != BUY]
            return out

    rows = _in_forms(_review((AGB, False, True)) + [_row("JETZT KAUFEN", i=4)],
                     **{f"i{BUY}": BUY_FORM, f"i{BOX}": BUY_FORM, "i4": 1})
    sup, refs, _controls = _on_review(None, sup=Drop(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["success"] is False and out["ticked_terms"] == [AGB], out
    assert sup.pressed == [("arr", BOX)] and surface.presses_in_lock(sup) == 1  # the tick only: no Buy went out


def test_a_handler_that_removes_buy_and_an_earlier_form_does_not_press_the_buy_that_takes_its_forms_number():
    """The terms box's handler removes an earlier form and Buy: the forms renumber and another form's Buy of the same
    caption now reads as Buy's role, caption and form. The box is ticked, Pay is not pressed (only Buy's own listing
    is Buy)."""

    class Renumber(TickSup):
        def answer(self, method, params, session_id=None):
            out = super().answer(method, params, session_id)
            if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased" and len(self.rows) == 5:
                self.rows = [{**r, "form": r["form"] - 1} for r in self.rows if r["i"] not in (0, BUY)]
            return out

    rows = _in_forms(_review((AGB, False, True)) + [_row("JETZT KAUFEN", i=4)],
                     i0=0, **{f"i{BOX}": 1, "i2": 1, f"i{BUY}": 1, "i4": 2})
    sup, refs, _controls = _on_review(None, sup=Renumber(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == surface.UNAVAILABLE and out["ticked_terms"] == [AGB], out
    assert sup.pressed == [("arr", BOX)] and surface.presses_in_lock(sup) == 1  # the tick only: no Buy went out


def test_a_box_the_handler_moves_into_another_form_is_not_read_as_ticked_for_buy():
    """#241 read the ticked box back inside Buy's form: a handler that moves the box into another form (both keep
    their list places) leaves Buy's form without its terms box ticked, so Buy is not pressed."""

    class Move(TickSup):
        def answer(self, method, params, session_id=None):
            out = super().answer(method, params, session_id)
            if method == "Input.dispatchMouseEvent" and params["type"] == "mouseReleased" and self.rows[BOX]["form"] == 1:
                self.rows = [{**r, "form": 2} if r["i"] == BOX else r for r in self.rows]
            return out

    rows = _in_forms(_review((AGB, False, True)), i0=0, **{f"i{BOX}": 1, "i2": 1, f"i{BUY}": 1})
    sup, refs, _controls = _on_review(None, sup=Move(), rows=rows)
    out = surface.payment_click(sup, refs[BUY])
    assert out["error_type"] == boxes.TERMS_NOT_TICKED and "Pay was not pressed" in out["error"], out
    assert sup.pressed == [("arr", BOX)] and surface.presses_in_lock(sup) == 1  # the tick only: no Buy went out


def test_a_box_that_takes_the_place_of_the_left_one_is_not_left_when_only_its_ending_differs():
    """The page swaps the club box for the shop's in place after the listing: the owner was never asked about it."""
    start = "Ich stimme den Allgemeinen Geschäftsbedingungen der Beispielhandel GmbH "
    club, shop = start + "für den Vorteilsclub zu.", start + "für diese Bestellung zu."
    sup, refs, _controls = _on_review((club, False, False), sup=TickSup())
    sup.rows = _review((shop, False, False))
    out = surface.payment_click(sup, refs[BUY], leave=[refs[BOX]])
    assert out["error_type"] == "payment_control_unknown" and sup.pressed == [], out
