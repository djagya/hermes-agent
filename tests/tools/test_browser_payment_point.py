"""The pre-press hit check reads the point a press hits (a PayPal checkout): ``DOM.getNodeForLocation`` takes
document coordinates, a press takes viewport coordinates, so the page's scroll is added at every check."""

from __future__ import annotations

import asyncio

import pytest

from tests.tools.test_browser_payment_surface import FakeSup, _claimed, _presses
from tools import browser_payment_point as point
from tools import browser_payment_surface as surface

NO_NODE = RuntimeError("CDP error on id=9: {'code': -32000, 'message': 'No node found at given location'}")


def _hits(sup, session):
    return [c[1] for c in sup.sent("DOM.getNodeForLocation") if c[2] == session]


def _sup(scrolls=(0,), miss=None):
    """A supervisor whose page scrolls as ``scrolls`` (one answer per layout read) and whose node lookup raises ``miss``."""
    sup = FakeSup()
    sup.scrolls = list(scrolls)
    base = sup.on

    def on(method, params, session):
        if method == "DOM.getNodeForLocation" and miss is not None:
            raise miss
        return base(method, params, session)

    sup.on = on
    return sup


def _node_at(sup, x=120, y=220):
    return asyncio.run_coroutine_threadsafe(point.node_at(sup, "S-page", x, y), sup._loop).result(5)


@pytest.mark.parametrize("scroll, asked_y", [(0, 220), (1000, 1220), (211.4, 431)])
def test_the_hit_check_asks_at_the_scrolled_document_point(scroll, asked_y):
    sup = _sup([scroll])
    assert _node_at(sup) == 77
    assert [(p["x"], p["y"]) for p in _hits(sup, "S-page")] == [(120, asked_y)]


@pytest.mark.parametrize("miss, outcome", [
    (NO_NODE, "the control is not in view"),
    (RuntimeError("CDP error on id=9: {'code': -32000, 'message': 'Session with given id not found'}"), "RuntimeError"),
])
def test_the_hit_check_refuses_a_point_with_no_node_and_raises_any_other_error(miss, outcome):
    with pytest.raises(RuntimeError) as seen:
        _node_at(_sup([0], miss))
    assert (str(seen.value) if isinstance(seen.value, surface.SurfaceRefused) else type(seen.value).__name__) == outcome


def test_the_hit_check_refuses_when_the_scroll_moved_while_it_ran():
    with pytest.raises(surface.SurfaceRefused, match="the control changed"):
        _node_at(_sup([0, 40]))


def _raising(base):
    def on(method, params, session):
        if method == "DOM.getNodeForLocation":
            raise NO_NODE
        return base(method, params, session)

    return on


def _click(sup):
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    return surface.payment_click(sup, ref)


def test_the_hit_check_of_a_control_in_a_provider_frame_adds_the_page_scroll():
    """The owner check on the page session (``_target_point``): a Pay in an OOPIF owner below the fold."""
    sup = _claimed()
    sup.scrolls = [1000]
    assert "error_type" not in _click(sup) and len(_presses(sup)) == 1
    assert {p["y"] for p in _hits(sup, "S-page")} == {1220}


def test_the_hit_check_of_a_control_in_a_child_frame_adds_its_own_scroll():
    """The frame check (``aim_point``): a nested document's control, tested on the frame's own session."""
    sup = _claimed()
    sup.scrolls = [1000]
    base = sup.on

    def on(method, params, session):
        if method == "Runtime.callFunctionOn" and params["functionDeclaration"] == point._AIM:
            return {"result": {"value": {**base(method, params, session)["result"]["value"], "nested": True}}}
        if method == "DOM.describeNode":
            return {"node": {"backendNodeId": 5}}
        if method == "DOM.getNodeForLocation" and session == "S-card":
            return {"backendNodeId": 5}
        return base(method, params, session)

    sup.on = on
    assert "error_type" not in _click(sup) and len(_presses(sup)) == 1
    assert {p["y"] for p in _hits(sup, "S-card")} == {1020}


def test_a_press_whose_point_has_no_node_is_refused_and_nothing_is_pressed():
    sup = _claimed()
    sup.on = _raising(sup.on)
    out = _click(sup)
    assert out["error_type"] == "payment_surface_unavailable" and "not in view" in out["error"], out
    assert not _presses(sup) and not sup.sent("Input.dispatchMouseEvent")


def test_a_press_whose_page_scrolled_during_the_hit_check_is_refused_and_nothing_is_pressed():
    sup = _claimed()
    sup.scrolls = [0, 30]
    out = _click(sup)
    assert out["error_type"] == "payment_surface_unavailable" and "the control changed" in out["error"], out
    assert not _presses(sup)


@pytest.mark.parametrize("error, reason", [
    (NO_NODE, "No node found at given location"),
    (RuntimeError("CDP error on id=9: {'code': -32000, 'message': 'Card 4242424242424242 not found'}"), "Card # not found"),
    (RuntimeError("CDP error on id=9: {'code': -32000, 'message': '" + "x" * 300 + "'}"), "x" * 100),
    (RuntimeError("the 'message': 'quoted page text' is no CDP reply"), ""),
    (KeyError("cssVisualViewport"), ""),
])
def test_the_log_names_the_cdp_message_of_a_failed_action_and_nothing_else(error, reason):
    assert surface._cdp_reason(error) == reason


def test_a_failed_payment_action_logs_why_next_to_the_exception_type(caplog):
    sup = _claimed()
    base = sup.on

    def on(method, params, session):
        if method == "DOM.getNodeForLocation":
            raise RuntimeError("CDP error on id=9: {'code': -32000, 'message': 'Session with given id not found'}")
        return base(method, params, session)

    sup.on = on
    with caplog.at_level("INFO"):
        out = _click(sup)
    assert out["error_type"] == "payment_surface_unavailable" and not _presses(sup), out
    assert "payment surface action failed: RuntimeError: Session with given id not found" in caplog.text


def _through(sup, box, x, y):
    return asyncio.run_coroutine_threadsafe(point._through_owner(sup, "S-card", "CARD", box, x, y), sup._loop).result(5)


@pytest.mark.parametrize("box, size, at, expected", [
    ([100, 200, 400, 200, 400, 300, 100, 300], [300, 100], (20, 20), (120, 220)),  # drawn 1:1: the corner is added
    ([8, 126, 458, 126, 458, 936, 8, 936], [500, 900], (250, 700), (233, 756)),  # scale(0.9) / zoom:0.9 on the owner
    ([0, 0, 0, 100, -200, 100, -200, 0], [100, 200], (50, 100), (-100, 50)),  # turned 90 degrees
])
def test_a_point_in_a_provider_frame_is_mapped_through_its_owners_drawn_box(box, size, at, expected):
    """The frame's whole viewport (``size``, read in an isolated world) is drawn in the owner's content quad, so a
    zoomed, scaled or turned owner moves the point with it; adding only the quad's corner (1:1) put a press beside
    Pay in a 0.9-scaled page. Expected points computed by hand."""
    sup = FakeSup()
    sup.frame_size = size
    x, y = _through(sup, box, *at)
    assert (round(x, 3), round(y, 3)) == expected


@pytest.mark.parametrize("size", [None, [0, 900], [500], ["500", 900]])
def test_a_provider_frame_whose_size_cannot_be_read_is_refused(size):
    sup = FakeSup()
    sup.frame_size = size
    with pytest.raises(surface.SurfaceRefused, match="payment frame size unknown"):
        _through(sup, [8, 126, 458, 126, 458, 936, 8, 936], 250, 700)


def test_a_provider_frame_drawn_in_perspective_is_refused():
    """A perspective transform on the owner draws the frame as a quad that is no parallelogram (TL + BR != TR + BL):
    the three-corner map would put the press off the control, so nothing is pressed."""
    sup = FakeSup()
    sup.frame_size = [500, 900]
    with pytest.raises(surface.SurfaceRefused, match="perspective"):
        _through(sup, [8, 126, 458, 140, 440, 900, 20, 936], 250, 700)
