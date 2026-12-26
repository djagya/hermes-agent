"""Reviewed checkout wrappers (Kustom Checkout around Stripe's card elements): frame admission, the fill's
inspection and total witness, and the Pay press inside the checkout frame under the payment lock. Fake CDP only,
synthetic data; the frame tree as captured 2026-12-14 on a live merchant checkout."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from agent.vault_payment_policy import PaymentPolicyError
from tests.tools.test_browser_payment_surface import APPROVED, MATCHED_PIN, ROWS, FakeSup
from tests.tools.test_browser_vault_payment_destination import _desc, _DiscoveryPage
from tools import browser_payment_surface as surface
from tools import browser_supervisor_payment as sp

MERCHANT = "https://shop.example"
STRIPE = "https://js.stripe.com"
DATATRANS = "https://pay.datatrans.com"
KUSTOM = "https://js.live.kustom.co"
WRAPPER = "https://wrapper.example"


def _rows(*frames):
    """(id, loader, url, origin, parent) rows under a merchant page "m"."""
    return {r[0]: r for r in (("m", "", MERCHANT + "/checkout", MERCHANT, ""), *frames)}


@pytest.fixture(autouse=True)
def _unmanaged(monkeypatch):
    monkeypatch.setattr(surface, "_managed", lambda: False)  # as test_browser_payment_surface's fakes run
    monkeypatch.setattr(surface, "_SETTLE_S", 0.02)


def _presses(sup):
    return [c for c in sup.sent("Input.dispatchMouseEvent") if c[1]["type"] == "mousePressed"]


def _total_reads(sup):
    return [c for c in sup.sent("Page.createIsolatedWorld") if c[1]["worldName"] == "hermes-payment-total"]


# ---------------------------------------------- admission

# Captured 2026-12-14 on a live merchant checkout: the merchant page holds the Kustom Checkout frame
# (id klarna-checkout-iframe) and a sibling klarna-fullscreen-iframe on the same origin; the Stripe frames sit
# inside the checkout frame. Paths are synthetic.
KUSTOM_TREE = (("k", "", KUSTOM + "/kco/checkout?klarna-checkout-iframe", KUSTOM, "m"),
                ("kf", "", KUSTOM + "/kco/fullscreen?klarna-fullscreen-iframe", KUSTOM, "m"),
                ("s", "", STRIPE + "/v3/elements-inner-card.html", STRIPE, "k"))


@pytest.mark.parametrize("frames,target,expected", [
    # The reviewed Stripe card frame inside the reviewed Kustom checkout frame is a fill candidate.
    (KUSTOM_TREE, "s", True),
    (KUSTOM_TREE + (("a", "", "about:blank", KUSTOM, "k"), ("s2", "", STRIPE + "/v3/x", STRIPE, "a")), "s2", True),
    # The Kustom frames themselves are never fill targets.
    (KUSTOM_TREE, "k", False),
    (KUSTOM_TREE, "kf", False),
    # The same Stripe frame under any other wrapper is not admitted.
    ((("w", "", WRAPPER + "/checkout", WRAPPER, "m"), ("s", "", STRIPE + "/v3/x", STRIPE, "w")), "s", False),
    # Nor a Kustom frame's Stripe frame under a third unreviewed origin.
    ((("w", "", WRAPPER + "/checkout", WRAPPER, "m"), ("k", "", KUSTOM + "/kco", KUSTOM, "w"),
      ("s", "", STRIPE + "/v3/x", STRIPE, "k")), "s", False),
    # Kustom wraps Stripe only: another reviewed provider's frame under it refuses.
    ((("k", "", KUSTOM + "/kco", KUSTOM, "m"), ("d", "", DATATRANS + "/upp/x", DATATRANS, "k")), "d", False),
])
def test_frame_admission_through_a_reviewed_wrapper(frames, target, expected):
    rows = _rows(*frames)
    assert sp._frame_admitted(rows[target], rows, MERCHANT, (STRIPE, DATATRANS)) is expected


def test_a_reviewed_wrapper_frame_is_judged_like_any_other_page_in_discovery():
    """The Kustom frame is never a reviewed fill target; a card form of its own needs the owner's approval."""
    rows = _rows(*KUSTOM_TREE)
    assert sp.frame_review(rows["k"], rows, MERCHANT, (STRIPE,)) == "unreviewed"
    assert sp.frame_review(rows["s"], rows, MERCHANT, (STRIPE,)) == "reviewed"


def test_wrapper_frames_are_the_third_origin_frames_holding_the_card_frames():
    rows = _rows(*KUSTOM_TREE, ("w", "", WRAPPER + "/x", WRAPPER, "m"), ("s3", "", STRIPE + "/v3/y", STRIPE, "w"))
    tree = tuple(rows.values())
    assert [r[0] for r in sp.wrapper_frames(tree, {"s"})] == ["k"]  # not the sibling fullscreen frame
    assert [r[0] for r in sp.wrapper_frames(tree, {"s3"})] == ["w"]  # any origin: the fill needed his approval of it
    nested = _rows(("s", "", STRIPE + "/v3/a", STRIPE, "m"), ("s2", "", STRIPE + "/v3/b", STRIPE, "s"))
    assert sp.wrapper_frames(tuple(nested.values()), {"s2"}) == []  # the form's own origin around it
    assert sp.wrapper_frames(tree, {"m"}) == []
    hosted = (("k", "", KUSTOM + "/hpp", KUSTOM, ""), ("s", "", STRIPE + "/v3/x", STRIPE, "k"))
    assert sp.wrapper_frames(hosted, {"s"}) == []  # a checkout on the wrapper's own top page: the top, not a frame


# ---------------------------------------------- the fill's inspection over a fake CDP

# Captured 2026-12-14 on a live merchant checkout (paths synthetic): the Kustom Checkout frame and its fullscreen
# sibling on the merchant page, Stripe's card element inside the checkout frame. The checkout frame shows the total.
_KUSTOM_PAGE = (("top", "L0", MERCHANT + "/checkout", MERCHANT, ""),
                ("k", "L1", KUSTOM + "/kco/checkout", KUSTOM, "top"),
                ("kf", "L2", KUSTOM + "/kco/fullscreen", KUSTOM, "top"),
                ("s", "L3", STRIPE + "/v3/elements-inner-card.html", STRIPE, "k"))
_STRIPE_CARD = [_desc(0, "cc-number"), _desc(1, "cc-exp"), _desc(2, "cc-csc")]


class _WrappedPage(_DiscoveryPage):
    """``_DiscoveryPage`` whose amount witnesses read ``pins`` per frame (none: nothing on the page)."""

    def __init__(self, *args, pins, **kwargs):
        super().__init__(*args, **kwargs)
        self.pins = pins

    async def _cdp(self, method, params=None, session_id=None, timeout=None):
        if method == "Runtime.callFunctionOn" and "pin()" in params["functionDeclaration"]:
            labelled = self.pins.get(params["objectId"][2:], [])
            return {"result": {"result": {"value": {"state": "matched" if labelled == [2266] else "not_found",
                                                    "labelled": labelled, "stated": len(labelled),
                                                    "unclear": False}}}}
        return await super()._cdp(method, params, session_id, timeout)


@pytest.mark.parametrize("pins, match", [
    ({"k": [2266]}, ("matched", "the merchant page and the checkout frame")),  # the total only in the Kustom frame
    ({"top": [2266], "k": [2266]}, ("matched", "the merchant page and the checkout frame")),
    ({"top": [2266], "k": [2500]}, ("ambiguous", "the merchant page and the checkout frame")),  # disagree: no Pay
])
def test_a_wrapped_stripe_card_fills_in_stripe_and_the_total_is_read_in_the_checkout_frame(pins, match):
    """The reviewed pass admits Stripe's card frame inside the Kustom frame and fills it there. The Kustom frames
    get no inspect closure (their card-like inputs are never read), and the Kustom frame holding the card frame is
    an amount witness beside the merchant page: its total is what Pay is gated on."""
    page = _WrappedPage(_KUSTOM_PAGE, exposed={"k", "kf", "s"}, pins=pins,
                        controls={"s": _STRIPE_CARD, "k": _STRIPE_CARD, "kf": _STRIPE_CARD})
    i = asyncio.run(page._inspect_payment("", (), (STRIPE,), cart=(2266, "EUR")))
    assert [(d.frame_id, d.origin) for d in i.documents] == [("s", STRIPE)]
    assert [fid for kind, fid, _ in page.evaluated if kind == "doc"] == ["top", "s"]
    assert [fid for kind, fid, _ in page.evaluated if kind == "w"] == ["top", "k"]
    assert i.page_match == match and i.merchant_match == match[0]
    assert "k" in i.frame_owners["top"][1][0] and "s" in i.frame_owners["k"][1][0]  # the chain stays pinned


def test_stripe_under_an_unreviewed_wrapper_still_refuses_the_reviewed_inspection():
    tree = tuple((f, l, u.replace(KUSTOM, WRAPPER), o.replace(KUSTOM, WRAPPER), p)
                 for f, l, u, o, p in _KUSTOM_PAGE)
    page = _WrappedPage(tree, exposed={"k", "kf", "s"}, pins={}, controls={"s": _STRIPE_CARD})
    with pytest.raises(PaymentPolicyError, match="Missing, ambiguous or split payment documents"):
        asyncio.run(page._inspect_payment("", (), (STRIPE,), cart=(2266, "EUR")))
    assert not [fid for kind, fid, _ in page.evaluated if fid == "s"]


# ---------------------------------------------- under the payment lock: the checkout frame's controls and its total

NOT_FOUND_PIN = {"state": "not_found", "labelled": [], "stated": 0, "unclear": False}
WRAP_ROWS = [{"i": 0, "role": "checkbox", "text": "I accept the terms", "disabled": False},
             {"i": 1, "role": "button", "text": "Pay order", "disabled": False}]


def _pay_check(params):
    """The checkout frame's pay check (its total read), not another value read there (the frame's size)."""
    return bool(params.get("returnByValue")) and params["expression"].startswith("(" + surface._pay_js("page"))


def _wrapped(wrapper=KUSTOM, pins=None, checks=None, modal=False, holder=False):
    """A claimed Stripe card fill inside a checkout frame on ``wrapper`` (captured 2026-12-14 on a live merchant
    checkout: merchant page -> Kustom Checkout frame -> Stripe card frame); ``pins``: the amount reading per session,
    ``checks``: the Pay check's answer per session (default: passes); ``modal``: the checkout's fullscreen sibling
    frame on the same origin is on the page too (it holds no card frame); ``holder``: the checkout frame took the
    holder name, so it is one of the card documents too."""
    tree = (("PAGE", "LP", "https://shop.test/", "https://shop.test", ""),
            ("WRAP", "LW", wrapper + "/kco", wrapper, "PAGE"),
            ("CARD", "L1", STRIPE + "/v3/elements-inner-card.html", STRIPE, "WRAP"))
    tree += (("MODAL", "LM", wrapper + "/kco/fullscreen", wrapper, "PAGE"),) if modal else ()
    sup = FakeSup()
    sup.tree = sup.listed = tree
    pins = {"S-page": NOT_FOUND_PIN, "S-wrap": MATCHED_PIN} if pins is None else pins

    async def payment_tree(sid, child_sessions):
        child_sessions.update(WRAP="S-wrap", CARD="S-card")
        return tree

    def on(method, params, session):
        if method == "Target.getTargets":
            return {"targetInfos": [{"targetId": "PAGE", "type": "page"}, {"targetId": "WRAP", "type": "iframe"},
                                    {"targetId": "CARD", "type": "iframe"}]}
        if method == "Runtime.evaluate" and params.get("returnByValue") and params["expression"].endswith(".pin()"):
            return {"result": {"type": "object", "value": pins.get(session)}}
        if method == "Runtime.evaluate" and _pay_check(params) and checks and session in checks:
            return {"result": {"type": "object", "value": checks[session]}}
        if method == "Runtime.callFunctionOn" and params["functionDeclaration"] == surface._DESCRIBE:
            return {"result": {"value": WRAP_ROWS if session == "S-wrap" else ROWS}}
        return sup.default(method, params, session)

    sup._payment_tree, sup.on = payment_tree, on
    docs = (SimpleNamespace(frame_id="CARD", frame_session="S-card", origin=STRIPE),)
    if holder:
        docs += (SimpleNamespace(frame_id="WRAP", frame_session="S-wrap", origin=wrapper),)
    inspected = SimpleNamespace(documents=docs, page_session="S-page", page_id="PAGE", tree=tree,
                                merchant_origin="https://shop.test",
                                child_sessions={"WRAP": "S-wrap", "CARD": "S-card"})
    assert surface.claim_payment_surface(sup, inspected) is None
    surface.record_approved_total(sup, *APPROVED)
    return sup


def _pay_order(sup):
    return next(c["ref"] for c in surface.payment_controls(sup)["controls"] if c["text"] == "Pay order")


def test_the_controls_of_a_reviewed_checkout_frame_holding_the_card_are_listed():
    sup = _wrapped()
    out = surface.payment_controls(sup)
    assert out["documents"] == 2 and {"I accept the terms", "Pay order"} <= {c["text"] for c in out["controls"]}
    assert ("WRAP", "S-wrap") in [(c[1]["frameId"], c[2]) for c in sup.sent("Page.createIsolatedWorld")]
    # An unknown wrapper, approved with the fill, is the same: its Pay is listed and pressed on its total.
    sup = _wrapped(WRAPPER)
    assert surface.payment_controls(sup)["documents"] == 2
    assert surface.payment_click(sup, _pay_order(sup))["success"] is True and len(_presses(sup)) == 1


def test_pay_in_a_checkout_frame_that_took_the_holder_name_is_listed_once_and_pressed():
    sup = _wrapped(WRAPPER, holder=True)
    assert [c["text"] for c in surface.payment_controls(sup)["controls"]].count("Pay order") == 1
    assert surface.payment_click(sup, _pay_order(sup))["success"] is True and len(_presses(sup)) == 1


@pytest.mark.parametrize("pins, admitted", [
    ({"S-page": NOT_FOUND_PIN, "S-wrap": MATCHED_PIN}, True),  # the total only in the checkout frame
    ({"S-page": MATCHED_PIN, "S-wrap": MATCHED_PIN}, True),
    ({"S-page": NOT_FOUND_PIN, "S-wrap": NOT_FOUND_PIN}, False),  # no total anywhere
    ({"S-page": MATCHED_PIN, "S-wrap": {**MATCHED_PIN, "state": "ambiguous", "labelled": [12000]}}, False),
    ({"S-page": MATCHED_PIN, "S-wrap": None}, False),  # the checkout frame unreadable
    ({"S-page": {**MATCHED_PIN, "unclear": True}, "S-wrap": MATCHED_PIN}, False),
])
def test_pay_in_a_reviewed_checkout_frame_is_gated_on_its_total(pins, admitted):
    sup = _wrapped(pins=pins)
    out = surface.payment_click(sup, _pay_order(sup))
    assert {(c[1]["frameId"], c[2]) for c in _total_reads(sup)} == {("PAGE", "S-page"), ("WRAP", "S-wrap")}
    if admitted:
        assert out["success"] is True and len(_presses(sup)) == 1
        return
    assert out["error_type"] == "payment_total_changed" and not _presses(sup)


def test_a_checkout_frame_failing_the_pay_check_presses_nothing():
    """Both documents show the approved total, but the checkout frame shows an amount in another currency."""
    sup = _wrapped(pins={"S-page": MATCHED_PIN, "S-wrap": MATCHED_PIN},
                   checks={"S-wrap": {"ok": False, "why": "currency"}})
    assert surface.payment_click(sup, _pay_order(sup))["error_type"] == "payment_total_changed" and not _presses(sup)


def test_a_checkout_frame_that_changed_during_the_total_read_presses_nothing():
    sup = _wrapped()
    ref = _pay_order(sup)
    base = sup.on

    def on(method, params, session):
        out = base(method, params, session)
        if method == "Runtime.evaluate" and _pay_check(params) and session == "S-wrap":
            sup.tree = (sup.tree[0], ("WRAP", "LW2", *sup.tree[1][2:]), sup.tree[2])  # the frame loaded again
        return out

    sup.on = on
    assert surface.payment_click(sup, ref)["error_type"] == "payment_total_changed" and not _presses(sup)


def _top_pay(sup):
    """The merchant page itself lists a Pay control (the checkout frame lists its own, ``WRAP_ROWS``)."""
    base = sup.on

    def on(method, params, session):
        if method == "Target.getTargetInfo":  # the payment tab's top document is listed too
            return {"targetInfo": {"targetId": "PAGE"}}
        if method == "Runtime.callFunctionOn" and params["functionDeclaration"] == surface._DESCRIBE \
                and session == "S-page":
            return {"result": {"value": [{"i": 0, "role": "button", "text": "Pay now", "disabled": False}]}}
        return base(method, params, session)

    sup.on = on
    return next(c["ref"] for c in surface.payment_controls(sup)["controls"] if c["text"] == "Pay now")


def test_a_top_page_pay_is_not_pressed_once_the_checked_checkout_frame_was_replaced():
    """Kimi r1: the total gate read the merchant page and the checkout frame; the frame loaded again after that read
    and before the press, so the total that was checked is no longer on the page: nothing is dispatched."""
    sup = _wrapped(pins={"S-page": MATCHED_PIN, "S-wrap": MATCHED_PIN})
    ref = _top_pay(sup)
    base = sup.on

    def on(method, params, session):
        if method == "DOM.describeNode":  # the press is prepared, the total is already read
            sup.tree = (sup.tree[0], ("WRAP", "LW2", *sup.tree[1][2:]), sup.tree[2])
        return base(method, params, session)

    sup.on = on
    out = surface.payment_click(sup, ref)
    assert out["success"] is False and not _presses(sup)
    assert len(_total_reads(sup)) == 2  # it was read (and passed) before the frame changed


def test_a_top_page_pay_goes_when_the_checked_checkout_frame_is_unchanged():
    sup = _wrapped(pins={"S-page": MATCHED_PIN, "S-wrap": MATCHED_PIN})
    assert surface.payment_click(sup, _top_pay(sup))["success"] is True and len(_presses(sup)) == 1


# ---------------------------------------------- the return path (D-0961): a returned Kustom checkout

def _past_the_card_step(sup):
    """What a returned checkout shows: no card form, the top page only a terms link, and the Pay button in the
    checkout frame."""
    base = sup.on

    def on(method, params, session):
        if method == "Runtime.callFunctionOn" and params["functionDeclaration"] == surface._DESCRIBE \
                and session == "S-page":
            return {"result": {"value": [{"i": 0, "role": "link", "text": "Terms", "disabled": False}]}}
        return base(method, params, session)

    sup.on = on
    return sup


def _press_page(sup):
    from tools import browser_payment_return as ret

    return asyncio.run(ret._press_page(sup, APPROVED[0], APPROVED[1], "https://shop.test"))


@pytest.mark.parametrize("pins, offered", [
    ({"S-page": NOT_FOUND_PIN, "S-wrap": MATCHED_PIN}, True),  # Pay and the total only in the checkout frame
    ({"S-page": MATCHED_PIN, "S-wrap": MATCHED_PIN}, True),
    ({"S-page": NOT_FOUND_PIN, "S-wrap": NOT_FOUND_PIN}, False),  # no total anywhere: no card
    ({"S-page": MATCHED_PIN, "S-wrap": {**MATCHED_PIN, "state": "ambiguous", "labelled": [12000]}}, False),
    ({"S-page": MATCHED_PIN, "S-wrap": None}, False),  # the checkout frame unreadable
])
def test_a_returned_checkout_frame_with_pay_offers_the_press_only_card_on_its_total(pins, offered):
    """D-0961: past the card step, Pay in the reviewed checkout frame counts as the merchant page's Pay does, and
    the total is read in the top page and the checkout frame together (the fill's and the press's rule)."""
    sup = _past_the_card_step(_wrapped(pins=pins))
    got = _press_page(sup)
    assert (got is not None) is offered
    assert {(c[1]["frameId"], c[2]) for c in _total_reads(sup)} >= {("PAGE", "S-page")} if offered else True
    assert not _presses(sup)  # offering the card presses nothing


def test_a_returned_checkout_frame_on_an_approved_unknown_wrapper_is_offered_like_a_reviewed_one():
    assert _press_page(_past_the_card_step(_wrapped(WRAPPER))) is not None
    unread = {"S-page": NOT_FOUND_PIN, "S-wrap": NOT_FOUND_PIN}
    assert _press_page(_past_the_card_step(_wrapped(WRAPPER, pins=unread))) is None  # no total: no card


def test_a_wrapper_frame_that_moved_to_another_wrappers_origin_is_new_and_presses_nothing():
    """Its document is not the one the owner approved there, so its total was never recorded."""
    import dataclasses

    from tools import browser_payment_done as done

    sup = _wrapped(WRAPPER)
    with done._LOCK:
        payment = done._PAYMENTS[sup]["PAGE"]
        moved = frozenset({("WRAP", KUSTOM), ("OUTER", WRAPPER)})
        done._PAYMENTS[sup]["PAGE"] = dataclasses.replace(payment, wrappers=moved, seen_wrappers=moved)
    checkout = asyncio.run(surface._documents(sup))[4]
    assert [(fid, loader) for fid, _sid, loader in checkout] == [("WRAP", None)]


def test_a_returned_page_with_no_pay_anywhere_offers_nothing():
    sup = _past_the_card_step(_wrapped())
    base = sup.on

    def on(method, params, session):
        if method == "Runtime.callFunctionOn" and params["functionDeclaration"] == surface._DESCRIBE:
            return {"result": {"value": [{"i": 0, "role": "button", "text": "Pay order", "disabled": True}]}}
        return base(method, params, session)

    sup.on = on
    assert _press_page(sup) is None


# ---------------------------------------------- the refusal before the checkout's card form is open

@pytest.mark.parametrize("frames, allowed, hinted", [
    (KUSTOM_TREE[:1] + (("s", "", STRIPE + "/v3/elements-inner-controller.html", STRIPE, "k"),), (STRIPE,), True),
    (KUSTOM_TREE[:1], (STRIPE,), True),  # not even Stripe's frames yet
    (KUSTOM_TREE[:1] + KUSTOM_TREE[2:], (DATATRANS,), False),  # the provider the wrapper wraps is not enabled
    (KUSTOM_TREE[:1], (), False),
    ((("w", "", WRAPPER + "/checkout", WRAPPER, "m"),), (STRIPE,), False),  # an unreviewed wrapper: no such advice
    ((("k", "", KUSTOM + "/hpp", KUSTOM, ""),), (STRIPE,), False),  # the wrapper's own top page is no frame
    ((), (STRIPE,), False),
])
def test_a_fill_before_the_checkout_frames_card_form_is_open_says_to_open_it(frames, allowed, hinted):
    """The Kustom frame shows its card form only after its add-card button; the refusal names that cause from the
    registry origin alone (fixed text; no page text, no path), also in the typed result's path-free form."""
    rows = tuple(_rows(*frames).values())
    note = f"card form inside the checkout frame of {KUSTOM} is not open yet: press its add-card button first"
    for paths in (True, False):
        assert (note in sp.coverage_hint(rows, MERCHANT, allowed, paths=paths)) is hinted
    with pytest.raises(PaymentPolicyError) as raised:
        sp._explained_card_documents([], MERCHANT, rows, allowed)
    assert (note in str(raised.value)) is hinted


# ---------------------------------------------- after an admitted press: the checkout wrapper's own top page

def _after_the_terms_press(pin):
    """A claimed wrapped fill whose terms checkbox was pressed (an admitted press), then the merchant tab navigated
    to a full-page checkout on the wrapper's origin whose only control is Pay; ``pin``: what that page shows."""
    pins = {"S-page": NOT_FOUND_PIN, "S-wrap": MATCHED_PIN}
    sup = _wrapped(pins=pins)
    terms = next(c["ref"] for c in surface.payment_controls(sup)["controls"] if c["text"] == "I accept the terms")
    assert surface.payment_click(sup, terms)["success"] is True
    page = ("PAGE", "LP2", KUSTOM + "/hpp", KUSTOM, "")
    sup.tree = sup.listed = (page,)

    async def payment_tree(sid, child_sessions):
        return sup.tree

    sup._payment_tree = payment_tree
    pins["S-page"] = pin
    base = sup.on

    def on(method, params, session):
        if method == "Target.getTargetInfo":  # the payment tab's top document is listed too
            return {"targetInfo": {"targetId": "PAGE"}}
        if method == "Runtime.callFunctionOn" and params["functionDeclaration"] == surface._DESCRIBE:
            return {"result": {"value": WRAP_ROWS[1:]}}
        return base(method, params, session)

    sup.on = on
    return sup


@pytest.mark.parametrize("pin, pressed", [
    ({**MATCHED_PIN, "labelled": [12000]}, False),  # another total: nothing goes
    (MATCHED_PIN, True),  # the approved total: the press goes as on any returned page
])
def test_a_full_page_checkout_wrapper_after_an_admitted_press_is_held_to_the_total(pin, pressed):
    """Kimi r1: a wrapper of the payment's provider is no bank's page, so its own top page keeps the total check."""
    sup = _after_the_terms_press(pin)
    before, out = len(_presses(sup)), surface.payment_click(sup, _pay_order(sup))
    assert (out["success"] is True) is pressed and len(_presses(sup)) == before + pressed
    if not pressed:
        assert out["error_type"] == "payment_total_changed"


def test_a_wrapper_of_another_provider_is_no_provider_site_of_the_payment():
    import dataclasses

    from tools import browser_payment_done as done
    from tools.browser_payment_surface_after_pay import _provider_site

    sup = _wrapped()
    assert _provider_site(sup, KUSTOM + "/hpp") is True and _provider_site(sup, WRAPPER + "/hpp") is False
    with done._LOCK:
        payment = done._PAYMENTS[sup]["PAGE"]
        done._PAYMENTS[sup]["PAGE"] = dataclasses.replace(payment, receiving=frozenset({DATATRANS}))
    assert _provider_site(sup, KUSTOM + "/hpp") is True  # still the wrapper recorded with this payment
    with done._LOCK:
        done._PAYMENTS[sup]["PAGE"] = dataclasses.replace(payment, receiving=frozenset({DATATRANS}),
                                                          wrappers=frozenset())
    assert _provider_site(sup, KUSTOM + "/hpp") is False  # Kustom wraps Stripe, which this payment did not use
    assert _provider_site(_wrapped(WRAPPER), WRAPPER + "/hpp") is True  # an unknown one the owner approved


# ---------------------------------------------- the checkout script removes its card frames after the card was taken

def _card_frames_gone(sup):
    """The checkout script removed its card iframes after tokenization: the tree holds the page and the wrapper only."""
    sup.tree = sup.listed = sup.tree[:2]

    async def payment_tree(sid, child_sessions):
        child_sessions.update(WRAP="S-wrap")
        return sup.tree

    sup._payment_tree = payment_tree
    return sup


def test_pay_in_the_checkout_frame_stays_listed_and_pressable_once_the_card_frames_are_gone():
    sup = _card_frames_gone(_wrapped())
    assert "Pay order" in {c["text"] for c in surface.payment_controls(sup)["controls"]}
    assert surface.payment_click(sup, _pay_order(sup))["success"] is True and len(_presses(sup)) == 1


def test_a_top_page_pay_is_refused_when_the_checkout_frame_shows_another_total_after_the_card_frames_are_gone():
    sup = _wrapped(pins={"S-page": MATCHED_PIN, "S-wrap": MATCHED_PIN})
    ref = _top_pay(sup)
    _card_frames_gone(sup)
    other = {**MATCHED_PIN, "state": "ambiguous", "labelled": [12000]}
    base = sup.on
    sup.on = lambda m, p, s: ({"result": {"type": "object", "value": other}}
                              if m == "Runtime.evaluate" and p.get("returnByValue")
                              and p["expression"].endswith(".pin()") and s == "S-wrap" else base(m, p, s))
    out = surface.payment_click(sup, ref)
    assert out["error_type"] == "payment_total_changed" and not _presses(sup)
    assert ("WRAP", "S-wrap") in {(c[1]["frameId"], c[2]) for c in _total_reads(sup)}


def test_a_returned_checkout_with_the_card_frames_gone_still_offers_the_press_only_card():
    sup = _card_frames_gone(_past_the_card_step(_wrapped()))
    assert _press_page(sup) is not None and not _presses(sup)


# Fix check r4: a harmless reload of the checkout frame after the claim must not stop the payment and hand it to the
# owner; its total is read again in the new document, and the press fence pins that document.
def test_a_checkout_frame_that_loaded_again_since_the_claim_is_read_again_once_the_card_frames_are_gone():
    sup = _card_frames_gone(_wrapped())
    sup.tree = sup.listed = (sup.tree[0], ("WRAP", "LW2", *sup.tree[1][2:]))  # a new document since the claim
    ref = _pay_order(sup)
    assert surface.payment_click(sup, ref)["success"] is True and len(_presses(sup)) == 1


# ---------------------------------------------- the checkout script recreates its iframe after the card was taken

def _recreated(pins, new_pin, modal=False):
    """A claimed wrapped fill whose checkout script removed the card frames and recreated the wrapper iframe under a
    new frame id (``WRAP2``, same origin) that shows ``new_pin``; the merchant page lists a Pay control."""
    sup = _wrapped(pins=pins, modal=modal)
    ref = _top_pay(sup)
    tree = (sup.tree[0], ("WRAP2", "LW2", *sup.tree[1][2:])) + sup.tree[3:]
    sup.tree = sup.listed = tree

    async def payment_tree(sid, child_sessions):
        child_sessions.update(WRAP2="S-wrap2")
        return tree

    sup._payment_tree = payment_tree
    pins["S-wrap2"] = new_pin
    return sup, ref


def test_a_top_page_pay_is_refused_when_the_checkout_frame_was_recreated_showing_another_total():
    pins = {"S-page": MATCHED_PIN, "S-wrap": MATCHED_PIN}
    sup, ref = _recreated(pins, {**MATCHED_PIN, "state": "ambiguous", "labelled": [12000]})
    out = surface.payment_click(sup, ref)
    assert out["error_type"] == "payment_total_changed" and not _presses(sup)


def test_a_recreated_checkout_frame_refuses_every_press_even_at_the_approved_total_until_a_fill_records_it():
    """Fail closed on purpose: the new frame is not the document that was recorded, so even its approved total is not
    enough; the way on is the ordinary re-fill, which records it."""
    pins = {"S-page": MATCHED_PIN, "S-wrap": MATCHED_PIN}
    sup, ref = _recreated(pins, MATCHED_PIN)
    out = surface.payment_click(sup, ref)
    assert out["error_type"] == "payment_total_changed" and not _presses(sup)
    # the re-fill: the card form is open again in the new frame, the owner approves, the claim records the frame
    tree = sup.tree + (("CARD2", "L2", STRIPE + "/v3/elements-inner-card.html", STRIPE, "WRAP2"),)
    sup.tree = sup.listed = tree
    inspected = SimpleNamespace(documents=(SimpleNamespace(frame_id="CARD2", frame_session="S-card", origin=STRIPE),),
                                page_session="S-page", page_id="PAGE", tree=tree, merchant_origin="https://shop.test",
                                child_sessions={"WRAP2": "S-wrap2", "CARD2": "S-card"})
    assert surface.claim_payment_surface(sup, inspected) is None
    surface.record_approved_total(sup, *APPROVED)
    ref = next(c["ref"] for c in surface.payment_controls(sup)["controls"] if c["text"] == "Pay now")
    assert surface.payment_click(sup, ref)["success"] is True and len(_presses(sup)) == 1


def test_a_wrapper_origin_frame_seen_at_the_claim_does_not_stop_the_press():
    """The checkout's fullscreen sibling is on the page at the claim: it was recorded as seen (no card frame in it,
    never read), so the payment goes on. Guards the refusal above against firing on every Kustom checkout."""
    sup = _wrapped(pins={"S-page": MATCHED_PIN, "S-wrap": MATCHED_PIN}, modal=True)
    assert surface.payment_click(sup, _top_pay(sup))["success"] is True and len(_presses(sup)) == 1
    assert ("MODAL", "S-page") not in {(c[1]["frameId"], c[2]) for c in _total_reads(sup)}


def test_a_second_fill_in_another_checkout_frame_has_seen_the_first_ones_origin_too():
    """A frame on the first fill's checkout origin that is on the page at the second claim was seen by that claim."""
    sup = _wrapped(pins={"S-page": MATCHED_PIN, "S-wrap": MATCHED_PIN})
    tree = (sup.tree[0], ("WRAP2", "LW2", WRAPPER + "/co", WRAPPER, "PAGE"),
            ("CARD2", "L2", STRIPE + "/v3/elements-inner-card.html", STRIPE, "WRAP2"),
            ("MODAL", "LM", KUSTOM + "/kco/fullscreen", KUSTOM, "PAGE"))
    sup.tree = sup.listed = tree

    async def payment_tree(sid, child_sessions):
        child_sessions.update(WRAP2="S-wrap", CARD2="S-card")
        return tree

    sup._payment_tree = payment_tree
    inspected = SimpleNamespace(documents=(SimpleNamespace(frame_id="CARD2", frame_session="S-card", origin=STRIPE),),
                                page_session="S-page", page_id="PAGE", tree=tree, merchant_origin="https://shop.test",
                                child_sessions={"WRAP2": "S-wrap", "CARD2": "S-card"})
    assert surface.claim_payment_surface(sup, inspected) is None
    surface.record_approved_total(sup, *APPROVED)
    assert surface.payment_click(sup, _top_pay(sup))["success"] is True and len(_presses(sup)) == 1


def test_a_shop_card_frame_inside_a_checkout_frame_does_not_make_the_shop_a_card_provider():
    from tools.browser_payment_surface_after_pay import _provider_site

    sup = FakeSup()
    tree = (("PAGE", "LP", "https://shop.test/", "https://shop.test", ""),
            ("WRAP", "LW", WRAPPER + "/kco", WRAPPER, "PAGE"),
            ("CARD", "L1", "https://shop.test/card", "https://shop.test", "WRAP"))
    inspected = SimpleNamespace(documents=(SimpleNamespace(frame_id="CARD", frame_session="S-card",
                                                           origin="https://shop.test"),),
                                page_session="S-page", page_id="PAGE", tree=tree, merchant_origin="https://shop.test",
                                unreviewed_origins=("https://shop.test",), child_sessions={})
    assert surface.claim_payment_surface(sup, inspected) is None
    assert not _provider_site(sup, "https://shop.test/order/1") and _provider_site(sup, WRAPPER + "/kco")


def test_a_recorded_frame_id_now_on_another_origin_is_neither_listed_nor_read():
    """The recorded id is no checkout frame once its document is on an origin that is no reviewed wrapper's."""
    sup = _wrapped(pins={"S-page": MATCHED_PIN, "S-wrap": MATCHED_PIN})
    _top_pay(sup)
    tree = (sup.tree[0], ("WRAP", "LW", WRAPPER + "/kco", WRAPPER, "PAGE"))
    sup.tree = sup.listed = tree

    async def payment_tree(sid, child_sessions):
        child_sessions.update(WRAP="S-wrap")
        return tree

    sup._payment_tree = payment_tree
    listing = surface.payment_controls(sup)
    assert listing["documents"] == 1  # the merchant page only
    assert "WRAP" not in {fid for fid, _sid, _loader in asyncio.run(surface._documents(sup))[4]}
    ref = next(c["ref"] for c in listing["controls"] if c["text"] == "Pay now")
    assert surface.payment_click(sup, ref)["success"] is True
    assert {(c[1]["frameId"], c[2]) for c in _total_reads(sup)} == {("PAGE", "S-page")}


# ---------------------------------------------- the press-only card says where the total was read

def test_the_press_only_page_says_where_its_total_was_read():
    ret = __import__("tools.browser_payment_return", fromlist=["_press_page"])
    wrapped = _past_the_card_step(_wrapped())
    got = asyncio.run(ret._press_page(wrapped, APPROVED[0], APPROVED[1], "https://shop.test"))
    assert got[1] == "the merchant page and the checkout frame"
    plain = _wrapped("https://shop.test", pins={"S-page": MATCHED_PIN})  # the shop's own frame: no checkout frame: the merchant page's own Pay
    _top_pay(plain)
    got = asyncio.run(ret._press_page(plain, APPROVED[0], APPROVED[1], "https://shop.test"))
    assert got[1] == "the merchant page"


def test_the_press_only_card_names_the_documents_the_total_was_read_in(monkeypatch):
    from tools import browser_payment_return as ret
    from tools import browser_vault_payment as vault
    from tools import payment_consent_prompt as prompt

    asked = []
    monkeypatch.setattr(ret, "press_page", lambda sup, cents, currency: (
        object(), ("PAGE", "LP"), "https://shop.test", "the merchant page and the checkout frame"))
    monkeypatch.setattr(ret, "observe", lambda sup: {"returned": "not_seen"})
    monkeypatch.setattr(prompt, "pays_once", lambda facts: True)
    monkeypatch.setattr(prompt, "request_payment_approval", lambda facts, timeout_seconds: asked.append(facts))
    monkeypatch.setattr(vault, "_not_approved", lambda sup, consent, expires_at: {"stop": True})
    stated = prompt.StatedCart((prompt.CartItem("Ticket", 1),), "22.66", "EUR")
    assert vault._press_only(object(), SimpleNamespace(label="Visa"), stated) == {"stop": True}
    assert asked[0].page_match.where == "the merchant page and the checkout frame"
