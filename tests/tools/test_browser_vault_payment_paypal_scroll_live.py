"""A PayPal checkout in real Chromium: Pay in a nested provider frame far below the merchant's fold.

HERMES_E2E_BROWSER=1 scripts/run_tests.sh -m integration this file. Synthetic card values only; the page:
``tests/tools/payment_paypal_scroll_pages.py`` (merchant page -> provider buttons frame in its own process -> the card
form nested in it, ``€7.78 zahlen`` at its bottom). The pre-press hit check sent viewport coordinates where Chromium reads
document ones: below the fold the point missed the frame (payment_surface_unavailable, nothing pressed), and with another
scroll a fixed banner over the real point went unseen.
"""

from __future__ import annotations

import json
import os
from dataclasses import replace
from unittest.mock import patch

import pytest

from tests.tools import payment_paypal_scroll_pages as pages
from tests.tools import test_browser_vault_payment_live as live
from tests.tools.browser_control_record_fake import managed_seams
from tests.tools.test_browser_vault_payment_live import CARD, navigate
from tools import browser_payment_surface as surface
from tools.browser_payment_orphan import NOTE_METHOD

CLAIMED_AT = 1765000000.0  # the lock's key, as control sends it

payment_browser = live.payment_browser  # the fixture: one isolated Chromium and two synthetic HTTPS origins

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("HERMES_E2E_BROWSER") != "1", reason="explicit isolated browser opt-in required"),
]


class _Control:
    """Browser control's lock for the page's tab (claim, note, status) over a plain Chromium; its close lifts the lock."""

    def __init__(self, sup):
        self.tabs, self.cdp = [], sup._cdp

    async def __call__(self, method, params=None, *args, **kwargs):
        if method == surface.CLAIM_METHOD:
            self.tabs = list(params["tabs"])
            return {"result": {"claimed": True, "locked": True, "tabs": self.tabs, "claimed_at": CLAIMED_AT}}
        if method == NOTE_METHOD:
            return {"result": {"noted": params["kind"], "claimed_at": params["claimed_at"]}}
        if method == surface.STATUS_METHOD:
            return {"result": {"locked": bool(self.tabs), "native": bool(self.tabs), "tabs": self.tabs, "unverified": False}}
        reply = await self.cdp(method, params, *args, **kwargs)
        if method == "Target.closeTarget":
            self.tabs = []
        return reply


def _filled(payment_browser, tmp_path, monkeypatch, variant="ok", cart=None):
    """The merchant page open at ``variant`` and the card filled in its nested frame after the owner approved:
    ``(supervisor, origins)``."""
    from agent import vault_payment_policy as policy
    from agent.vault_store import VaultStore
    from tools.browser_vault_tool import browser_vault_fill

    sup, origins = payment_browser
    store = VaultStore(base_dir=tmp_path / "vault")
    card = store.add_item("payment", "Synthetic card", dict(CARD), origin=origins["merchant"])
    monkeypatch.setattr("agent.vault_store.get_vault_store", lambda: store)
    monkeypatch.setattr(policy, "PAYMENT_PSP_ORIGINS", (origins["psp"],))
    row = replace(policy.OPT_IN_PROVIDERS[0], name="synthetic-paypal-scroll", origins=(origins["psp"],), max_documents=4,
                  paths=("/pps-card",), ancestor_paths=("/pps-buttons",))
    monkeypatch.setattr(policy, "PAYMENT_PROVIDERS", policy.DEFAULT_PROVIDERS + (row,))
    real_claim = surface.claim_payment_surface  # managed_seams fakes it; the real claim runs against _Control
    managed_seams(sup, monkeypatch)
    monkeypatch.setattr(surface, "claim_payment_surface", real_claim)
    control = _Control(sup)
    monkeypatch.setattr(sup, "_cdp", control)
    monkeypatch.setattr("tools.browser_vault_payment.destination_policy", lambda: (True, "live", False))
    navigate(sup, origins["merchant"] + "/pps-merchant" + ("" if variant == "ok" else "?v=" + variant))
    with patch("tools.approval_prompt.request_elicitation_consent", return_value="accept"):
        out = json.loads(browser_vault_fill(card.id, task_id="payment-live", merchant_origin=origins["merchant"],
                                            **({"cart": cart} if cart else {})))
    assert out["success"] is True and out["submitted"] is False, out
    return sup, origins


def _press(sup, **arguments):
    """payment_controls, then one payment_click on the ``zahlen`` control: ``(the click's answer, pays that reached the page)``."""
    listing = surface.payment_controls(sup)
    pay = [c for c in listing.get("controls", []) if "zahlen" in c["text"]]
    assert len(pay) == 1, listing
    return surface.payment_click(sup, pay[0]["ref"], **arguments), list(pages.PAYS)


def _close(sup):
    from tools.browser_payment_done import payment_close

    return payment_close(sup)


CART = {"items": [{"description": "Reise", "quantity": 1}], "total": "7.78", "currency": "EUR"}


@pytest.mark.parametrize("scroll", [None, 0, 3200])
@pytest.mark.parametrize("cart, arguments", [(None, {"owner_go": True}), (CART, {})])
def test_pay_in_a_provider_frame_below_the_fold_is_pressed_once_and_booked(payment_browser, tmp_path, monkeypatch, cart,
                                                                         arguments, scroll):
    """The shape: the provider frame far below the merchant's fold, Pay at the nested frame's bottom, the page
    at any scroll (``None``: where the fill left it). One owner_go press (or one press checked against the approved
    7.78 EUR) reaches the page and is booked."""
    pages.PAYS.clear()
    sup, _origins = _filled(payment_browser, tmp_path, monkeypatch, cart=cart)
    if scroll is not None:
        sup.evaluate_runtime(f"scrollTo(0, {scroll})")
    pressed, pays = _press(sup, **arguments)
    assert pressed["success"] is True and pressed["pay_pressed"] is True, pressed
    assert pays == ["/pps-pay"], pays
    closed = _close(sup)
    assert closed["success"] is True and closed["lock_released"] is True and closed["pressed_in_lock"] is True, closed


def test_pay_whose_handler_opens_a_confirm_is_reported_uncertain_with_the_dialog_and_never_pressed_again(
        payment_browser, tmp_path, monkeypatch):
    """pay-press-receipt: a confirm in the Pay handler blocks the page's script, so every read after the press runs out.
    The answer is the same on the base without the receipt: uncertain (do not click again), with the held confirm
    reported for the owner's matching answer; the press reached the page once and its ref is spent."""
    pages.PAYS.clear()
    sup, _origins = _filled(payment_browser, tmp_path, monkeypatch, variant="confirm")
    listing = surface.payment_controls(sup)
    ref = next(c["ref"] for c in listing["controls"] if "zahlen" in c["text"])
    pressed = surface.payment_click(sup, ref, owner_go=True)
    held = pressed.get("dialog_pending") or {}
    assert pressed["error_type"] == "payment_click_uncertain" and "Do NOT click again" in pressed["error"], pressed
    assert held.get("type") == "confirm" and held.get("text", "").startswith("Place order for"), pressed
    assert surface.payment_click(sup, ref, owner_go=True)["error_type"] == "payment_control_unknown"  # no second press
    assert held["on_payment_tab_top"] is False  # a provider frame's confirm: reported, never answered by Hermes


def _cover(sup):
    sup.evaluate_runtime("document.body.insertAdjacentHTML('beforeend', '<div id=\"banner\" style=\"position:fixed;"
                         "left:0;top:0;width:100%;height:100%;background:#fc0\">Cookies</div>')")


def _retotal(sup):
    sup.evaluate_runtime("frames[0].postMessage('€8.78 zahlen', '*')")


@pytest.mark.parametrize("variant", ["after", "ripple"])
def test_pay_under_its_own_pseudo_element_or_a_click_through_overlay_is_pressed_once(payment_browser, tmp_path,
                                                                                    monkeypatch, variant):
    """The frame's Pay with a full-cover ``::after``, or with a ``pointer-events:none`` sibling over it (a ripple
    layer): a click hits the button, so the press goes out once."""
    pages.PAYS.clear()
    sup, _origins = _filled(payment_browser, tmp_path, monkeypatch, variant, cart=CART)
    pressed, pays = _press(sup)
    assert pressed["success"] is True and pressed["pay_pressed"] is True, pressed
    assert pays == ["/pps-pay"], pays


@pytest.mark.parametrize("variant, change, error_type", [
    ("ok", _cover, "payment_control_covered"),
    ("clip", None, "payment_control_covered"),  # the clipping box is what a click there would hit
    ("smooth", _cover, "payment_control_covered"),  # a banner over Pay on a smooth-scrolling page
    ("ok", _retotal, "payment_total_changed"),
])
def test_pay_that_is_covered_clipped_or_changed_is_refused_and_nothing_is_pressed(payment_browser, tmp_path, monkeypatch,
                                                                                variant, change, error_type):
    """A fixed banner over Pay, Pay in a box that clips and cannot be scrolled, a caption whose total is not the
    approved one: nothing reaches the page and nothing is booked."""
    pages.PAYS.clear()
    sup, _origins = _filled(payment_browser, tmp_path, monkeypatch, variant, cart=CART)
    if change:
        change(sup)
    pressed, pays = _press(sup)
    assert pressed["success"] is False and pressed["error_type"] == error_type, pressed
    assert pays == [], pays
    closed = _close(sup)
    assert closed["success"] is True and closed["lock_released"] is True and closed["pressed_in_lock"] is False, closed


@pytest.mark.parametrize("scroll", [0, 3200])
def test_pay_on_a_smooth_scrolling_shop_is_pressed_once(payment_browser, tmp_path, monkeypatch, scroll):
    """A shop theme's ``html{scroll-behavior:smooth}`` (and the same in the provider's frames), the page scrolled away
    from Pay: the pre-press scroll to Pay is instant, so the point is measured where Pay now is and the press goes
    out once. A smooth scroll was still running when the point was read: off screen, refused as "not in view"."""
    pages.PAYS.clear()
    sup, _origins = _filled(payment_browser, tmp_path, monkeypatch, "smooth", cart=CART)
    sup.evaluate_runtime(f"scrollTo({{top: {scroll}, behavior: 'instant'}})")
    pressed, pays = _press(sup)
    assert pressed["success"] is True and pressed["pay_pressed"] is True, pressed
    assert pays == ["/pps-pay"], pays
    closed = _close(sup)
    assert closed["success"] is True and closed["lock_released"] is True and closed["pressed_in_lock"] is True, closed



@pytest.mark.parametrize("scroll", [0, 3200])
@pytest.mark.parametrize("variant", ["zoom", "scale"])
def test_pay_in_a_provider_frame_the_page_draws_scaled_is_pressed_once(payment_browser, tmp_path, monkeypatch, variant,
                                                                      scroll):
    """The merchant page draws the provider frame at 0.9 (CSS zoom on its root, or a scaled container): the press
    lands on Pay and is booked once. Mapping the frame's point by the owner's corner alone put the press beside Pay
    (the tool answered Pay pressed, and nothing reached the page)."""
    pages.PAYS.clear()
    sup, _origins = _filled(payment_browser, tmp_path, monkeypatch, variant, cart=CART)
    sup.evaluate_runtime(f"scrollTo({{top: {scroll}, behavior: 'instant'}})")
    pressed, pays = _press(sup)
    assert pressed["success"] is True and pressed["pay_pressed"] is True, pressed
    assert pays == ["/pps-pay"], pays
    closed = _close(sup)
    assert closed["success"] is True and closed["lock_released"] is True and closed["pressed_in_lock"] is True, closed
