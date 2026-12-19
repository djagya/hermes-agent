"""J-4297 / D-2381 a on the payment surface: a click in a child frame is made only where the page hits the control, and
the tool text lets Sera tick only the box the owner asks for (tests moved out of test_browser_payment_surface to keep that
file under its line cap)."""

from __future__ import annotations

import pytest

from tests.tools.test_browser_payment_surface import _claimed, _presses
from tools import browser_payment_point as point
from tools import browser_payment_surface as surface


@pytest.mark.parametrize("hit, error_type", [(5, None), (6, None), (99, "payment_control_covered")])
def test_a_control_in_a_child_frame_is_pressed_only_where_the_page_hits_it_or_a_node_in_it(hit, error_type):
    """J-4297: the frame's own hit test passed; the page-level node at the mapped point must be the control or inside it
    (a descendant, 6), else another element of the page covers it (99): nothing is pressed."""
    sup = _claimed()
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    base = sup.on

    def on(method, params, session):
        if method == "Runtime.callFunctionOn" and params["functionDeclaration"] == point._AIM:
            value = base(method, params, session)["result"]["value"]
            return {"result": {"value": {**value, "nested": True}}}
        if method == "DOM.describeNode":
            return {"node": {"backendNodeId": 5, "children": [{"backendNodeId": 6}]}}
        if method == "DOM.getNodeForLocation" and session == "S-card":  # the frame's own session, not the page's
            return {"backendNodeId": hit}
        return base(method, params, session)

    sup.on = on
    out = surface.payment_click(sup, ref)
    assert out.get("error_type") == error_type
    assert bool(_presses(sup)) is (error_type is None)


def test_the_tool_text_lets_sera_tick_a_box_the_owner_asks_for_and_never_one_of_her_own():
    """D-2381 a: the tool ticks the shop's terms box itself; any other box she ticks with payment_click only when the owner
    asks her in chat. A text only: no code gates a checkbox click."""
    from tools.browser_vault_tool import BROWSER_VAULT_SCHEMA
    from tools import browser_payment_checkboxes as boxes

    text = " ".join(BROWSER_VAULT_SCHEMA["description"].split())
    assert "Never tick a box yourself" not in text
    assert "tick any other box with payment_click only if he asks you to in chat" in text
    assert "a lock whose Hermes connection is gone (a restart or a lost socket)" in text.replace("A lock", "a lock")
    for refusal in (boxes._REQUIRED_UNCHECKED_TEXT, boxes._REQUIRED_AFTER_TICK_TEXT, boxes._TERMS_NOT_TICKED_TEXT):
        assert "only if he asks you to in chat" in refusal and "yourself" not in refusal


def test_the_schema_says_what_payment_surface_unavailable_means_in_a_fill_and_in_a_click():
    """The code answers it from payment_click too (the page could not be read, the control not in view): the text no
    longer says it always means that browser control could not lock the browser."""
    from tools.browser_vault_tool import BROWSER_VAULT_SCHEMA

    text = " ".join(BROWSER_VAULT_SCHEMA["description"].split())
    assert "payment_surface_unavailable: from a fill, browser control could not lock the browser" in text
    assert "from payment_controls or payment_click, the page could not be read or the control was not in view" in text
