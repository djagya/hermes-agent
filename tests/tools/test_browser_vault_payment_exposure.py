"""The visibility rule for the frames of an owner-approved (unreviewed) card destination (dlz, 11-15, D-0094 "b").

Two FlixBus / Payrails fills on 11-14 stopped about a second after the card read, nothing written: the guess is the
first focus scrolls the card frame under the merchant's sticky bottom bar, and the strict exposure rule then calls it
covered. By default such frames are now judged as a reviewed provider's are (``_OWNER_VISIBLE``: connected, laid out,
larger than 2x2 px, not hidden, not transparent); ``vault.payment_consent_strict_exposure`` restores the strict rule.

Fake CDP for the Python path (discovery, the post-approval freshness check, the per-setter check, the commit), Node
for the page-side predicates. Synthetic card values only.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from agent.vault_payment_policy import PaymentDestinationError
from tests.tools.test_browser_payment_surface import FakeSup
from tests.tools.test_browser_vault_payment_destination import (_CARD_FORM, _DOM, _KPS_SET, _KPS_URL, _LIVE,
                                                                _LIVE_CARD, CART, KPS, MERCHANT, STRIPE, WORLDPAY,
                                                                _DiscoveryPage, _node, flow)
from tools import browser_supervisor_payment as sp
from tools import browser_supervisor_payment_stop as stop
from tools import browser_payment_surface as surface

OTHER = "https://other-psp.example"
_CLAIM, _RECORD = surface.claim_payment_surface, surface.record_approved_total  # before ``flow`` replaces them
_FRAMES = (("top", "L0", MERCHANT + "/checkout", MERCHANT, ""),
           ("observer", "L1", KPS + "/observability/index.html", KPS, "top"),  # Payrails' 1px telemetry frame
           ("card", "L2", _KPS_URL, KPS, "top"))


def _v(value):
    return {"result": {"result": {"value": value}}}


class _Checkout(_DiscoveryPage):
    """A tap-approved card frame behind a sticky bar. ``owners``: per frame "ok", "covered" (laid out and visible, but
    a merchant element lies over its centre, or r8 an ancestor clips it away, as a collapsed accordion does: only the
    strict rule sees that) or "hidden" (zero-size, display:none, visibility:hidden or opacity:0: each is a case of the
    Node table below). ``on_focus``: the owner state the card frame takes at the first focus (the focus scroll). The
    closure pauses after each focus (paced)."""

    def __init__(self, owners, on_focus=None, frames=_FRAMES, controls=None):
        super().__init__(frames, exposed=(), controls=controls or {"card": _CARD_FORM})
        self.owners, self.on_focus, self.writes, self.queue, self.done = dict(owners), on_focus, [], [], 0

    def _shown(self, obj, fn):
        state = self.owners.get(obj[len("owner-"):], "ok")
        return state == "ok" or (state == "covered" and "elementFromPoint" not in fn)

    def _next(self):
        if not self.queue:
            return _v({"success": True, "filled_fields": self.done})
        if self.on_focus:
            self.owners["card"], self.on_focus = self.on_focus, None
        return _v({"pending": True, "filled_fields": self.done, "x": 20, "y": 12})

    async def _cdp(self, method, params=None, session_id=None, timeout=None):
        params = params or {}
        if method != "Runtime.callFunctionOn":
            return await super()._cdp(method, params, session_id, timeout)
        obj, fn = params["objectId"], params["functionDeclaration"]
        args = [a.get("value", a.get("objectId")) for a in params.get("arguments", [])]
        if obj.startswith("owner-"):
            if fn in (sp._OWNER_HIT, sp._OWNER_AT):
                return _v([args[2] + 10, args[3] + 10] if self._shown(obj, fn) else None)
            owners = [a for a in args if isinstance(a, str) and a.startswith("owner-")]
            return _v([self._shown(o, fn) for o in owners] if owners else self._shown(obj, fn))
        if "this.commit(" in fn:
            assert args[2] is True and args[3] is True  # strict in its own document, paced
            self.queue, self.done = list(args[0]), 0
            return self._next()
        if "resume()" in fn:
            self.writes.append(self.queue.pop(0)["token"])
            self.done += 1
            return self._next()
        if "retained()" in fn:
            return _v([{"token": t, "state": "held", "length": 1} for t in self.writes])
        if "valid()" in fn:
            return _v(True)
        if "scan()" in fn:
            return _v([])
        return await super()._cdp(method, params, session_id, timeout)


def _inspect(page, strict):
    return asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True, cart=(2266, "EUR"),
                                             strict_exposure=strict))


def _fill(page, i):
    fills = [{"index": n, "token": t, "value": "x"} for n, t in enumerate(_KPS_SET)]
    return asyncio.run(page._commit_payment(i, fills, None, strict=True))


@pytest.fixture(autouse=True)
def _no_settle(monkeypatch):
    monkeypatch.setattr(sp, "_SETTLE_SECONDS", 0)


@pytest.mark.parametrize("on_focus", [None, "covered"])
def test_a_covered_card_frame_fills_under_the_default_rule(on_focus):
    """Covered from the start (discovery: the strict pass finds no card form, the shown rule then chooses) or from the
    first focus on (the freshness and per-setter checks): the approved frame is still the one the user sees, so every
    field is written. The observer frame stays out."""
    page = _Checkout({"observer": "hidden", "card": "ok" if on_focus else "covered"}, on_focus=on_focus)
    i = _inspect(page, strict=False)
    assert [d.frame_id for d in i.documents] == ["card"] and i.unreviewed_origins == (KPS,)
    assert stop.exposure_rule(i) == "shown"
    assert stop.admission_rule(i) == ("strict" if on_focus else "shown_fallback")
    out = _fill(page, i)
    assert out == {"success": True, "filled_fields": len(_KPS_SET), "retention_verified": True}, out
    assert page.writes == list(_KPS_SET)


class _Browser(sp.PaymentSupervisionMixin, FakeSup):
    """One browser for the whole flow: ``page`` (the checkout's documents) answers inspection and fill, the payment
    surface's fake answers the claim and, once the fill is over (``paying``), the calls under the payment lock."""

    def __init__(self, page):
        FakeSup.__init__(self)
        self.page, self.paying = page, False
        self.tree = self.listed = page.frames
        self.pin = {"state": "matched", "labelled": [2266], "stated": 1, "unclear": False}

    def default(self, method, params, session):
        if method == "Runtime.callFunctionOn" and params["functionDeclaration"] == surface._DESCRIBE:
            return {"result": {"value": [{"i": 0, "role": "button", "text": "Pay now", "disabled": False}]}}
        return super().default(method, params, session)

    async def _cdp(self, method, params=None, session_id=None, timeout=10.0):
        if method == "Target.getTargetInfo":
            return {"result": {"targetInfo": {"targetId": "PAGE"}}}
        if self.paying or method.startswith("Hermes."):
            return await FakeSup._cdp(self, method, params, session_id=session_id, timeout=timeout)
        return await self.page._cdp(method, params, session_id)

    async def _payment_tree(self, sid, child_sessions):
        if self.paying:
            return self.tree
        return await sp.PaymentSupervisionMixin._payment_tree(self, sid, child_sessions)


def test_the_card_form_on_a_reviewed_origin_off_its_path_fills_and_is_paid(request, monkeypatch):
    """The live shape of 2026-12-25 in one flow: the provider's own top page, a wallet frame and the card form on one
    origin that is reviewed on another path. The approval names that origin as not reviewed, the card frame alone is
    written and reads back every value, and Pay is pressed on the approved total."""
    run, _events = request.getfixturevalue("flow")
    sup = _Browser(_Checkout({}, frames=_LIVE, controls={"card": _LIVE_CARD}))

    def claim_surface(s, i):
        s.paying = True
        try:
            return _CLAIM(s, i)
        finally:
            s.paying = False

    monkeypatch.setattr("tools.browser_vault_tool._ensure_supervisor", lambda task_id: sup)
    monkeypatch.setattr("tools.browser_vault_tool._managed_supervisor", lambda task_id, admit=False: sup)
    monkeypatch.setattr(surface, "claim_payment_surface", claim_surface)
    monkeypatch.setattr(surface, "record_approved_total", _RECORD)
    monkeypatch.setattr(surface, "_managed", lambda: False)
    monkeypatch.setattr(surface, "_SETTLE_S", 0.02)

    asked = run(cart=CART)
    assert asked["error_type"] == "payment_destination_approval_required" and not run.consent_calls
    assert asked["approval_origins"] == [WORLDPAY]
    out = run(cart=CART, approve_origins=[WORLDPAY])
    assert out["success"] is True and out["destination_reviewed"] is False and out["retention_verified"] is True, out
    assert run.consent_calls[0]["payment"]["receiving"][0]["status"] == "UNREVIEWED"
    assert sorted(sup.page.writes) == ["cc-csc", "cc-exp", "cc-name", "cc-number"]

    sup.paying = True
    ref = next(c["ref"] for c in surface.payment_controls(sup)["controls"] if c["text"] == "Pay now")
    pressed = surface.payment_click(sup, ref)
    assert pressed["success"] is True and pressed["pay_pressed"] is True, pressed
    assert len([c for c in sup.sent("Input.dispatchMouseEvent") if c[1]["type"] == "mousePressed"]) == 1


@pytest.mark.parametrize("change", ["wrapper replaced", "form replaced in the wrapper", "form moved out of the wrapper"])
def test_a_form_in_an_unknown_wrapper_fills_only_where_it_was_approved(change):
    """What an unknown wrapper could do after the approval: load itself again, or put another document in the form's
    frame. Neither gets a value, and nothing is written."""
    wrapper = "https://wrapper.example"
    frames = (_FRAMES[0], ("wrap", "LW", wrapper + "/checkout", wrapper, "top"), ("card", "L2", _KPS_URL, KPS, "wrap"))
    page = _Checkout({}, frames=frames)
    i = _inspect(page, strict=False)
    assert i.approval_origins == (KPS, wrapper) and _fill(page, i)["success"] is True
    page = _Checkout({}, frames=frames)
    i = _inspect(page, strict=False)
    page.frames = {
        "wrapper replaced": (frames[0], ("wrap", "LX", wrapper + "/other", wrapper, "top"), frames[2]),
        "form replaced in the wrapper": (*frames[:2], ("card", "LX", _KPS_URL, KPS, "wrap")),
        "form moved out of the wrapper": (*frames[:2], ("card", "L2", _KPS_URL, KPS, "top")),
    }[change]
    out = _fill(page, i)
    assert out == {"success": False, "error_type": "payment_page_changed"} and page.writes == [], out


def test_with_the_strict_switch_a_covered_card_frame_is_refused_as_before():
    """vault.payment_consent_strict_exposure: covered at discovery, only the observer is judged (and it is hidden), so
    the form is not found; covered at the first focus, the fill stops before that field's setter, nothing written,
    and the stop record says which rule ran."""
    page = _Checkout({"observer": "hidden", "card": "covered"})
    with pytest.raises(PaymentDestinationError) as caught:
        _inspect(page, strict=True)
    assert caught.value.error_type == "payment_fields_unsupported"
    # 11-18: the refusal also carries what the inspection saw (counts and card field tokens only)
    detail = dict(caught.value.detail)
    assert detail.pop("inspection")["documents"] == 0 and detail == {"unreviewed_frames_inspected": 0}
    page = _Checkout({"observer": "hidden", "card": "ok"}, on_focus="covered")
    i = _inspect(page, strict=True)
    assert stop.exposure_rule(i) == "strict"
    out = _fill(page, i)
    assert out == {"success": False, "error_type": "payment_page_changed", "filled_fields": 0,
                   "partially_filled": False}, out
    assert page.writes == [] and i.stale == "focus_shown"
    assert stop._stopped(out, i, {}) == {"stage": "after_focus", "reason": "shown", "exposure": "strict",
                                         "admission": "strict"}


@pytest.mark.parametrize("at_focus", [False, True])
def test_a_hidden_card_frame_is_still_refused_under_the_default_rule(at_focus):
    """Zero-size, display:none, visibility:hidden or opacity:0 (the Node table): not shown, at discovery or after the
    first focus (nothing written)."""
    if not at_focus:
        with pytest.raises(PaymentDestinationError) as caught:
            _inspect(_Checkout({"observer": "hidden", "card": "hidden"}), strict=False)
        assert caught.value.error_type == "payment_fields_unsupported"
        return
    page = _Checkout({"observer": "hidden"}, on_focus="hidden")
    i = _inspect(page, strict=False)
    out = _fill(page, i)
    assert out["error_type"] == "payment_page_changed" and out["filled_fields"] == 0 and page.writes == [], out
    assert stop._stopped(out, i, {}) == {"stage": "after_focus", "reason": "shown", "exposure": "shown",
                                         "admission": "strict"}


def test_a_card_frame_moved_to_another_origin_after_the_approval_writes_nothing():
    """The approval binds the card frame's origin: a frame that navigated elsewhere fails the commit's first check."""
    page = _Checkout({"observer": "hidden", "card": "covered"})
    i = _inspect(page, strict=False)
    page.frames = tuple(("card", "L9", OTHER + "/card", OTHER, "top") if f[0] == "card" else f for f in page.frames)
    out = _fill(page, i)
    assert out == {"success": False, "error_type": "payment_page_changed"} and page.writes == [], out


class _Probed(_Checkout):
    """``_Checkout`` with one page-side function answered by hand: ``fn`` -> ``answer(call params)``."""

    def __init__(self, *args, fn, answer, **kwargs):
        super().__init__(*args, **kwargs)
        self.fn, self.answer = fn, answer

    async def _cdp(self, method, params=None, session_id=None, timeout=None):
        if method == "Runtime.callFunctionOn" and (params or {}).get("functionDeclaration") == self.fn:
            return _v(self.answer(params))
        return await super()._cdp(method, params, session_id, timeout)


def test_a_card_field_covered_at_its_centre_stops_a_strict_fill_but_not_the_default_one():
    """r11 (Opus final review): the frame's centre is clear (shown and exposed), but a merchant bar lies over the focused
    field's own centre. The per-setter check's hit test (``_OWNER_HIT``) refuses it under the strict switch, before any
    write; the default rule maps the point without a hit test (``_OWNER_AT``) and fills."""
    def covered(params):
        return None

    page = _Probed({"observer": "hidden", "card": "ok"}, fn=sp._OWNER_HIT, answer=covered)
    i = _inspect(page, strict=True)
    out = _fill(page, i)
    assert out == {"success": False, "error_type": "payment_page_changed", "filled_fields": 0,
                   "partially_filled": False}, out
    assert page.writes == [] and i.stale == "focus_owner_hit"
    page = _Probed({"observer": "hidden", "card": "ok"}, fn=sp._OWNER_HIT, answer=covered)
    out = _fill(page, _inspect(page, strict=False))
    assert out == {"success": True, "filled_fields": len(_KPS_SET), "retention_verified": True}, out
    assert page.writes == list(_KPS_SET)


@pytest.mark.parametrize("on_focus", [None, "covered"])
def test_a_visible_form_beside_a_clipped_same_origin_copy_fills_the_visible_one(on_focus):
    """r8 (Opus P2-1, the KPS shape): a copy of the approved form on the same origin that the user cannot see (a
    collapsed accordion keeps its iframe laid out at 300x150; or under an overlay) passes the shown rule but not the
    strict one. The strict pass finds the visible form, so the copy is no candidate (not ambiguous) and is never a new
    frame later, also when the focus scroll covers the approved frame."""
    frames = _FRAMES + (("copy", "L3", _KPS_URL + "?copy", KPS, "top"),)
    page = _Checkout({"observer": "hidden", "copy": "covered"}, on_focus=on_focus, frames=frames,
                     controls={"card": _CARD_FORM, "copy": _CARD_FORM})
    i = _inspect(page, strict=False)
    assert [d.frame_id for d in i.documents] == ["card"] and stop.admission_rule(i) == "strict"
    out = _fill(page, i)
    assert out == {"success": True, "filled_fields": len(_KPS_SET), "retention_verified": True}, out
    assert page.writes == list(_KPS_SET)


def test_a_covered_form_beside_a_clipped_copy_is_ambiguous():
    """r8: when the strict pass finds no form, the shown rule sees the covered form and the clipped copy: two candidates,
    so the fill refuses rather than picking one."""
    frames = _FRAMES + (("copy", "L3", _KPS_URL + "?copy", KPS, "top"),)
    page = _Checkout({"observer": "hidden", "card": "covered", "copy": "covered"}, frames=frames,
                     controls={"card": _CARD_FORM, "copy": _CARD_FORM})
    with pytest.raises(PaymentDestinationError) as caught:
        _inspect(page, strict=False)
    assert caught.value.error_type == "payment_fields_ambiguous"


def test_a_second_unreviewed_origin_is_refused_unless_the_strict_pass_skips_it():
    """One unreviewed origin per fill: a shown card form on a second one is ambiguous, under either rule. A covered one
    the strict pass skips (r8, as before 11-15), unless the approved form is covered too and the shown rule chooses."""
    frames = _FRAMES + (("decoy", "L4", OTHER + "/customer/wallet/pc/WalletInput.jsp", OTHER, "top"),)
    controls = {"card": _CARD_FORM, "decoy": _CARD_FORM}
    for owners, strict in (({"decoy": "ok"}, False), ({"decoy": "ok"}, True),
                           ({"decoy": "covered", "card": "covered"}, False)):
        with pytest.raises(PaymentDestinationError) as caught:
            _inspect(_Checkout({"observer": "hidden", **owners}, frames=frames, controls=controls), strict)
        assert caught.value.error_type == "payment_fields_ambiguous", (owners, strict)
    for strict in (False, True):
        page = _Checkout({"observer": "hidden", "decoy": "covered"}, frames=frames, controls=controls)
        assert [d.origin for d in _inspect(page, strict=strict).documents] == [KPS]


def test_a_re_inspection_chooses_its_frames_strict_first_and_keeps_the_switch():
    """r8: a re-inspection chooses its frames as the discovery did (strict first, the shown rule only when that finds
    no form), so an approved frame covered by now is read again; vault.payment_consent_strict_exposure stays as the
    approval had it."""
    page = _Checkout({"observer": "hidden", "card": "ok"})
    prior = _inspect(page, strict=False)
    assert prior.admission == "strict"
    page.owners["card"] = "covered"
    again = asyncio.run(page._inspect_payment("", (), (STRIPE,), True, (2266, "EUR"), prior=prior))
    assert again.strict_exposure is False and [d.frame_id for d in again.documents] == ["card"]
    assert again.admission == "shown_fallback"
    prior.strict_exposure = True
    with pytest.raises(PaymentDestinationError):
        asyncio.run(page._inspect_payment("", (), (STRIPE,), True, (2266, "EUR"), prior=prior))


# ---------------------------------------------------------------------------- page-side predicates under Node

_OWNER_HARNESS = _DOM + r"""
const location = {href: 'https://shop.example/checkout', origin: 'https://shop.example'};
const spec = __CASE__;
const el = node(R(...spec.rect), spec.css, body, {clientLeft: 0, clientTop: 0});
hit = spec.covered ? body : el;
const VISIBLE = __VISIBLE__, AT = __AT__;
process.stdout.write(JSON.stringify({visible: VISIBLE(el), at: AT.call(el, spec.href || location.href,
  location.origin, 5, 5)}));
"""


@pytest.mark.parametrize("case, shown", [
    ({"rect": [100, 100, 300, 120]}, True),
    ({"rect": [100, 100, 300, 120], "covered": True}, True),  # a sticky bar over its centre: still shown
    ({"rect": [100, 100, 300, 120], "css": {"pointerEvents": "none"}}, True),  # no hit test at all
    ({"rect": [100, 100, 0, 0]}, False),  # display:none (no box, no client rects) or zero-size
    ({"rect": [100, 100, 2, 2]}, False),  # 2x2 px or smaller (the SDK observer is 1x1)
    ({"rect": [100, 100, 300, 120], "css": {"visibility": "hidden"}}, False),
    ({"rect": [100, 100, 300, 120], "css": {"opacity": "0"}}, False),
    ({"rect": [100, 100, 300, 120], "href": "https://shop.example/elsewhere"}, None),  # the parent navigated
])
def test_the_default_owner_predicates(case, shown):
    case = {"css": {}, "covered": False, **case}
    script = (_OWNER_HARNESS.replace("__VISIBLE__", sp._OWNER_VISIBLE).replace("__AT__", "(" + sp._OWNER_AT + ")")
              .replace("__CASE__", json.dumps(case)))
    out = _node(script)
    assert out["at"] == ([105, 105] if shown else None), out
    if shown is not None:
        assert out["visible"] is shown, out
