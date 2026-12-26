"""One frame never takes a good card form down with it: a provider's card page in a wrong place, a frame that cannot
be read, and the holder name on the checkout page around the form. Fake CDP, synthetic data."""

from __future__ import annotations

import asyncio

import pytest

from agent.vault_payment_policy import PaymentDestinationError, PaymentPolicyError
from tests.tools.test_browser_vault_payment_destination import (_CARD_FORM, _KPS_URL, _PAGE, AD, KPS, MERCHANT,
                                                                STRIPE, WRAPPER, _desc, _DiscoveryPage)
from tools import browser_supervisor_payment as sp
from tools import browser_vault_payment as bvp

_STRIPE_PAGE = STRIPE + "/v3/elements-inner-card.html"
# a third party's widget with a frame of the card provider inside it: a card page in a wrong place
_WIDGET = (("widget", "LW", AD + "/widget", AD, "top"), ("helper", "LH", _STRIPE_PAGE, STRIPE, "widget"))


@pytest.mark.parametrize("card", ["card", "top"], ids=["the provider's form", "the shop's own form"])
def test_a_misplaced_provider_helper_frame_does_not_refuse_the_good_form(card):
    provider = (("card", "L2", _STRIPE_PAGE, STRIPE, "top"),) if card == "card" else ()
    page = _DiscoveryPage((_PAGE[0], *provider, *_WIDGET), exposed={"card", "widget"}, controls={card: _CARD_FORM})
    i = asyncio.run(page._inspect_payment("", (), (STRIPE,)))
    assert [d.frame_id for d in i.documents] == [card] and i.unreviewed_origins == ()


@pytest.mark.parametrize("card", ["card", "top"], ids=["beside the provider's form", "beside the shop's own form"])
def test_a_second_shown_card_form_in_a_misplaced_frame_still_refuses(card):
    provider = (("card", "L2", _STRIPE_PAGE, STRIPE, "top"),) if card == "card" else ()
    controls = {card: _CARD_FORM, "helper": _CARD_FORM}
    page = _DiscoveryPage((_PAGE[0], *provider, *_WIDGET), exposed={"card", "widget", "helper"}, controls=controls)
    with pytest.raises(PaymentPolicyError) as refused:
        asyncio.run(page._inspect_payment("", (), (STRIPE,)))
    assert bvp._is_coverage_refusal(refused.value)
    with pytest.raises(PaymentDestinationError) as caught:
        asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True))
    assert caught.value.error_type == "payment_fields_ambiguous"


_NUMBER_FORM = [_desc(n, t) for n, t in enumerate(("cc-number", "cc-exp", "cc-csc"))]
_HOLDER = [_desc(0, "cc-name")]
_WRAPPED = (_PAGE[0], ("wrap", "LW", WRAPPER + "/checkout", WRAPPER, "top"), ("card", "L2", _KPS_URL, KPS, "wrap"))


def test_the_holder_field_on_the_wrapper_page_goes_with_the_form_inside_it():
    """The approval names the wrapper as receiving the holder name, and nothing else."""
    from tools.payment_consent_prompt import CartItem, StatedCart, facts_for_inspection, render_html

    page = _DiscoveryPage(_WRAPPED, exposed={"wrap", "card"}, controls={"wrap": _HOLDER, "card": _NUMBER_FORM})
    i = asyncio.run(page._inspect_payment("", (), (), unreviewed=True, cart=(2266, "EUR")))
    assert {d.frame_id: [c.token for c in d.controls] for d in i.documents} == {
        "wrap": ["cc-name"], "card": ["cc-number", "cc-exp", "cc-csc"]}
    assert set(i.approval_origins) == {WRAPPER, KPS} and i.wrapper_origins == () and i.frame_origin == KPS
    facts = facts_for_inspection(i, card_label="Synthetic Card",
                                 cart=StatedCart((CartItem("Adult ticket", 1),), "22.66", "EUR"))
    assert {(r.origin, r.status, r.fields) for r in facts.receiving} == {
        (WRAPPER, "UNREVIEWED", ("cc-name",)), (KPS, "UNREVIEWED", ("cc-number", "cc-exp", "cc-csc"))}
    assert any(WRAPPER in line and "cc-name" in line for line in render_html(facts, budget_utf16=4096).splitlines())


@pytest.mark.parametrize("parent, wrapper_fields, form_fields", [
    # number, expiry and CVC stay in one hosted origin: an expiry on the wrapper is a second one
    ("wrap", [*_HOLDER, _desc(1, "cc-exp")], [_desc(0, "cc-number"), _desc(1, "cc-csc")]),
    ("top", _HOLDER, _NUMBER_FORM),  # a holder field in a frame beside the form, not around it
], ids=["the wrapper asks for more than the holder", "a holder frame that is no wrapper"])
def test_only_the_holder_field_of_a_wrapper_around_the_form_is_no_second_origin(parent, wrapper_fields, form_fields):
    frames = (*_WRAPPED[:2], ("card", "L2", _KPS_URL, KPS, parent))
    page = _DiscoveryPage(frames, exposed={"wrap", "card"}, controls={"wrap": wrapper_fields, "card": form_fields})
    with pytest.raises(PaymentDestinationError) as caught:
        asyncio.run(page._inspect_payment("", (), (), unreviewed=True))
    assert caught.value.error_type == "payment_fields_ambiguous"


class _BadFrame(_DiscoveryPage):
    """One frame (``bad``) that cannot be read ("unreadable"), describes too many fields ("oversized") or has an owner
    that cannot be judged ("unjudgeable"); the other documents' pinned state holds."""

    def __init__(self, frames, controls, how, bad="other"):
        super().__init__(frames, exposed={"wrap", "other", "card"}, controls=controls)
        self.how, self.bad = how, bad

    async def _cdp(self, method, params=None, session_id=None, timeout=None):
        fn, obj = (params or {}).get("functionDeclaration", ""), (params or {}).get("objectId")
        if self.how == "unjudgeable" and method == "DOM.getFrameOwner" and params["frameId"] == self.bad:
            return {"result": {}}
        if "describe()" in fn and obj == "doc-" + self.bad:
            if self.how == "unreadable":
                return {"result": {"exceptionDetails": {"text": "page threw"}}}
            if self.how == "oversized":
                return {"result": {"result": {"value": [_desc(n, "") for n in range(301)]}}}
        if "valid()" in fn:
            return {"result": {"result": {"value": True}}}
        if "scan()" in fn:
            return {"result": {"result": {"value": []}}}
        return await super()._cdp(method, params, session_id, timeout)


_BESIDE = (_PAGE[0], ("other", "L1", KPS + "/wallet/express", KPS, "top"), ("card", "L2", _KPS_URL, KPS, "top"))
_UNREAD = {"unreadable": "Payment document unavailable", "oversized": sp.PAGE_TOO_LARGE,
           "unjudgeable": sp.PAGE_UNVERIFIABLE}


@pytest.mark.parametrize("how", _UNREAD)
def test_an_unrelated_frame_that_cannot_be_read_does_not_stop_the_good_form(how):
    """On the form's own origin, so the freshness check after the approval judges it too."""
    page = _BadFrame(_BESIDE, {"card": _CARD_FORM}, how)
    i = asyncio.run(page._inspect_payment("", (), (), unreviewed=True))
    assert [d.frame_id for d in i.documents] == ["card"]
    i.owner = page
    assert asyncio.run(page._payment_is_current(i)) is True, i.stale


@pytest.mark.parametrize("how", _UNREAD)
@pytest.mark.parametrize("frames, bad, controls", [
    (_BESIDE, "other", {}),  # no complete form: what could not be read is said
    (_WRAPPED, "wrap", {"card": _CARD_FORM}),  # the form's own wrapper
], ids=["no form elsewhere", "the wrapper of the form"])
def test_a_frame_that_matters_and_cannot_be_read_still_ends_the_inspection(how, frames, bad, controls):
    page = _BadFrame(frames, controls, how, bad)
    with pytest.raises(PaymentPolicyError) as caught:
        asyncio.run(page._inspect_payment("", (), (), unreviewed=True))
    assert str(caught.value) == _UNREAD[how]
