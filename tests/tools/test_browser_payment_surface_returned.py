"""D-0878 a, D-2131 b: a returned payment lock after the owner's fresh card covered only the fill (``FILL_ONLY``):
on the card form's page a press that does not look like Pay goes out on owner_go; every other press needs the
press-only card, and a later card not approved voids the tap."""

import functools
import json
import time
from types import SimpleNamespace

import pytest

from tests.tools.test_browser_payment_surface import APPROVED, TREE, _claimed, _inspected, _presses, _total_reads
from tests.tools.test_browser_payment_surface_honesty import _RowsSup, _row
from tests.tools.test_browser_vault_payment_destination import _DOM, _node
from tools import browser_payment_done as done
from tools import browser_payment_return as ret
from tools import browser_payment_surface as surface
from tools import browser_supervisor_payment as sp
from tools import browser_vault_payment as bvp

# What the fill's inspection closure describes in a card document: one exposed card number field.
CARD_FIELDS = [{"index": 0, "autocomplete": "cc-number", "name": " ", "label": " ", "hint": " ", "type": "text",
                "formIndex": 0, "maxLength": None}]
# the owner chain rule, as _chain_judged sends it, and the inspection script of the rule that admitted the card document
OWNER_RULE = {"strict": "function(){return (" + sp._EXPOSED + ")(this)}",
              "reviewed": "function(){return (" + sp._OWNER_VISIBLE + ")(this)}"}
SCRIPT = {"strict": sp._INSPECT_DISCOVERY, "reviewed": sp._INSPECT}
DESCRIBED = "function(){return this.describe()}"

# The card number field in a minimal DOM (the destination tests' ``_DOM``), read by the real inspection closure: the
# field's own box, the box of the element that holds it, and whether an overlay sits at its centre.
_PAGE_HARNESS = _DOM + r"""
let mono = 1000;
const performance = {now: () => mono};
class HTMLInputElement { get value() { return ''; } set value(v) {} }
class HTMLSelectElement { get value() { return ''; } set value(v) {} }
class Event {} class InputEvent extends Event {} class FocusEvent extends Event {}
const location = {href: 'https://psp.test/card'};
const spec = __CASE__;
const wrap = node(R(...spec.wrap), spec.wrapCss, body);
const field = node(R(...spec.rect), {}, wrap, {tagName: 'INPUT', autocomplete: 'cc-number', name: 'pan', id: 'pan',
  labels: null, placeholder: '', type: 'text', form: null, maxLength: 0, disabled: false, readOnly: false,
  tabIndex: 0, shadowRoot: null, getAttribute: () => null, hasAttribute: () => false, style: {setProperty() {}}});
Object.setPrototypeOf(field, HTMLInputElement.prototype);
document.querySelectorAll = () => [field];
document.elementFromPoint = () => spec.covered ? body : field;
const api = __INSPECT__;
process.stdout.write(JSON.stringify(api.describe()));
"""
_SHOWN = {"rect": [100, 100, 200, 30], "wrap": [0, 0, 1000, 600]}
PAGES = {  # the card field as the page renders it -> whether the card form is shown
    "shown": (_SHOWN, True),
    "collapsed": ({**_SHOWN, "wrap": [0, 0, 1000, 0], "wrapCss": {"overflowX": "hidden", "overflowY": "hidden"}},
                  False),  # an accordion at max-height 0 with overflow hidden
    "covered": ({**_SHOWN, "covered": True}, False),  # a full-screen fixed overlay (a review modal)
    "off_screen": ({**_SHOWN, "rect": [-9999, 100, 200, 30]}, False),  # at left -9999px
}


@functools.cache
def page_form(name):
    """The card-form read of one rendered page: the rows the fill's reviewed closure (``_INSPECT``: its visibility
    test alone) and the discovery closure (``_INSPECT_DISCOVERY``: the strict exposure rule) describe in it, by node."""
    case = {"wrapCss": {}, "covered": False, **PAGES[name][0]}
    rows = {key: _node(_PAGE_HARNESS.replace("__INSPECT__", script).replace("__CASE__", json.dumps(case)))
            for key, script in (("loose", sp._INSPECT), ("strict", sp._INSPECT_DISCOVERY))}
    return {"form": name, **rows}


def card_form_reply(method, params, form=True, rule="reviewed"):
    """How the browser answers the card-form read (``ret.card_form_shown``) on a card document: its owner <iframe>
    shown and a card field in it (``form`` True); "hidden": the <iframe> not shown (a single-page checkout's review
    step); "unknown_owner": the rule cannot judge it; "no_fields", "unknown_fields", "overflow": what the reading
    answers; "error": the read fails; a ``page_form`` dict: the rows each closure describes in that page. ``rule``:
    the one the card document was admitted by ("strict" or "reviewed"): only its owner function and its inspection
    script are answered (the other one gets no answer, so a read by the wrong rule fails). None: not that read."""
    fn = params.get("functionDeclaration")
    if method == "DOM.getFrameOwner":
        return {"backendNodeId": 77}
    if method == "DOM.resolveNode" and params.get("backendNodeId") == 77 and "executionContextId" in params:
        return {"object": {"objectId": "owner"}}
    if method == "Runtime.callFunctionOn" and fn == OWNER_RULE[rule]:
        return {"result": {"value": None if form == "unknown_owner" else form != "hidden"}}
    if method == "Runtime.evaluate" and params.get("expression") == SCRIPT[rule]:
        if form == "error":
            raise RuntimeError("CDP error: Execution context was destroyed.")
        return {"result": {"objectId": "card-form:" + ("strict" if rule == "strict" else "loose")}}
    if method == "Runtime.callFunctionOn" and fn == DESCRIBED:
        if isinstance(form, dict):
            return {"result": {"value": form[params["objectId"].split(":")[1]]}}
        value = {"no_fields": [], "unknown_fields": {"unknown": True}, "overflow": {"overflow": True}}.get(
            form, CARD_FIELDS)
        return {"result": {"value": value}}
    return None


class _CardPageSup(_RowsSup):
    """A ``_RowsSup`` whose card document (the hosted ``CARD`` frame the claim recorded) answers the card-form read
    as ``form`` says, through the supervisor's own owner-chain check, by the ``rule`` that admitted it (``_claimed_as``)."""

    _chain_judged = sp.PaymentSupervisionMixin._chain_judged
    _owner_check = sp.PaymentSupervisionMixin._owner_check

    def __init__(self, rows, form=True, rule="reviewed"):
        super().__init__(rows)
        self.form = form
        self.rule = rule

    def default(self, method, params, session):
        reply = card_form_reply(method, params, self.form, self.rule)
        return reply if reply is not None else super().default(method, params, session)


def _read(sup, rule=None):
    """Whether payment_click read the card form (the fill's inspection closure ran in a card document): by ``rule``'s
    script, or (None) by either; never by the other one."""
    ran = {c[1].get("expression") for c in sup.sent("Runtime.evaluate")} & set(SCRIPT.values())
    assert ran <= ({SCRIPT[rule]} if rule else set(SCRIPT.values())), "the card form was read by the wrong rule"
    return bool(ran)


def _claimed_as(sup, rule, approved=None):
    """``_claimed`` for a fill that admitted its card documents by ``rule``: "strict" (a discovery fill with an unreviewed
    hosted frame, strict pass), "shown_fallback" (the same, by the visibility rule), "reviewed" (a reviewed provider)."""
    inspected = _inspected()
    if rule != "reviewed":
        inspected.unreviewed_origins = ("https://psp.test",)
        inspected.admission = "strict" if rule == "strict" else "shown_fallback"
    assert surface.claim_payment_surface(sup, inspected) is None
    if approved:
        surface.record_approved_total(sup, *approved)
    return sup


@pytest.fixture(autouse=True)
def _unmanaged(monkeypatch):  # as in test_browser_payment_surface: a browser without control, a short settle
    monkeypatch.setattr(surface, "_managed", lambda: False)
    monkeypatch.setattr(surface, "_SETTLE_S", 0.02)


@pytest.mark.parametrize("state", ["not_found", None])
@pytest.mark.parametrize("filled", [True, False])
def test_a_returned_lock_after_a_fill_only_tap_presses_a_step_on_owner_go(filled, state):
    """D-0878 a, D-2131 b: the lock came back after a return; the fresh card covered only the fill (the card page shows
    no total, or none was stated: ``state`` None). The owner's tap answers the return: the written fill binds no total
    (``FILL_ONLY``) and a step on the card form's page is pressed with owner_go (no total read), never without. A
    fill that was not written binds nothing: the returned lock still waits for a fresh card, owner_go too (the card
    form is not read)."""
    sup = _claimed(_CardPageSup([_row("Weiter"), _row("Back", role="link", i=1)]), approved=None)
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
    assert not _total_reads(sup) and _read(sup) is filled


@pytest.mark.parametrize("returned", [True, False])
@pytest.mark.parametrize("role, caption, pay", [
    ("link", "Zahlungspflichtig bestellen", True), ("button", "Complete", True), ("button", "Confirm", True),
    ("button", "Submit", True), ("button", "", True), ("button", surface.CAPTION_WITHHELD, True),
    ("button", "Jetzt kaufen", True), ("link", "", True), ("link", surface.CAPTION_WITHHELD, True),
    ("link", "Order", True), ("link", "Bestellung abschicken", True),  # final review 2: a link needs a step word too
    ("button", "Weiter", False), ("button", "Continue to review", False),
    ("link", "Weiter", False), ("link", "Continue", False)])  # on the card form's page only (next test)
def test_after_a_returned_fill_only_tap_a_pay_like_press_needs_the_amount_card(role, caption, pay, returned):
    """D-2131 b (approach r2: one rule, at the press): after a return a fill-only tap never covers Pay. A press that
    ``_pay_press`` calls Pay-like when read as a button (a pay word, a bare confirm word, an empty or withheld caption,
    a button caption with no step word, and for a link no step word either: final review 2, Codex High) is refused,
    owner_go or not, before its target or the card form is read, with the text that sends Sera to the press-only card
    (whose tap binds the total the page shows); the page lists no other purchase button. On the card form's page a
    button or link with a step word and no pay word goes out on his go, though the page also lists the shop's
    purchase button. A lock never returned keeps today's rule (a link with a caption and no pay word is no Pay):
    owner_go presses, the card form unread (here hidden)."""
    other = _row("Back", role="link", i=1) if pay else _row("Jetzt kaufen", i=1)
    sup = _claimed(_CardPageSup([_row(caption, role=role), other], form=True if returned else "hidden"), approved=None)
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
    assert not _total_reads(sup) and _read(sup) is (returned and not pay)


MOVED = (TREE[0], ("CARD", "L2", "https://psp.test/next", "https://psp.test", "PAGE"))  # the card frame's next document


# How the card page reads at a press, and whether its form is shown by the strict rule / by the reviewed visibility rule
# (the reads that fail or cannot judge refuse on both: fail closed); ``PAGES``: the real closures in a minimal DOM (the
# reviewed one lists the field in all of them: a review step that only clips, covers or moves it is not caught there).
FORMS = {"shown": (True, True, True), "hidden": ("hidden", False, False),
         "unknown_owner": ("unknown_owner", False, False), "no_fields": ("no_fields", False, False),
         "unknown_fields": ("unknown_fields", False, False), "overflow": ("overflow", False, False),
         "error": ("error", False, False), "moved": ("moved", False, False),
         **{f"page_{name}": (name, strict, True) for name, (_, strict) in PAGES.items()}}
ADMITTED = ["strict", "reviewed", "shown_fallback"]  # how the fill admitted its card document


def _rule(admitted):
    """The rule the card form is read by for a fill that admitted it as ``admitted``: strict only for "strict"."""
    return "strict" if admitted == "strict" else "reviewed"


def _form(name):
    form = FORMS[name][0]
    return page_form(form) if form in PAGES else form


@pytest.mark.parametrize("admitted", ADMITTED)
@pytest.mark.parametrize("name", FORMS)
@pytest.mark.parametrize("role, caption", [("button", "Weiter"), ("link", "Continue")])
def test_after_a_returned_fill_only_tap_owner_go_presses_only_while_the_card_form_is_shown(role, caption, name, admitted):
    """D-2131 b (final review High 1, r5 review M1, r6 review M1): after the fill-only tap a press that does not look
    like Pay goes out on owner_go only while the payment tab still shows the card form the fill wrote: the hosted card
    frame its claim recorded (the same document), every <iframe> above it shown and a card field in it, by the rule
    that admitted the document to the fill. Strict (a discovery fill's strict pass): its <iframe> hidden or
    unjudgeable (a single-page checkout's review step), its fields hidden, clipped by an ancestor, covered by an
    overlay or at left -9999px, a reading the rule cannot judge or that overflowed. Reviewed visibility (a reviewed
    provider, or discovery's shown fallback): its <iframe> hidden or unjudgeable, no field, a reading that is no list
    (a clipped, covered or off-screen form is not caught: residue). Either: another document in that frame (the next
    page) or a failed read: refused on owner_go with the fill-again text, nothing pressed, no total read. A link
    with a step word is judged as a button is (a link with no step word: the next test)."""
    rule = _rule(admitted)
    form, strict_shown, reviewed_shown = FORMS[name]
    shown = strict_shown if rule == "strict" else reviewed_shown
    sup = _claimed_as(_CardPageSup([_row(caption, role=role), _row("Back", role="link", i=1)], form=_form(name),
                                   rule=rule), admitted)
    _fill_only_returned(sup)
    if form == "moved":
        sup.tree = sup.listed = MOVED
    out = surface.payment_click(sup, surface.payment_controls(sup)["controls"][0]["ref"], owner_go=True)
    if shown:
        assert out.get("success") is True and len(_presses(sup)) == 1, out
    else:
        assert out["error_type"] == surface.GO_REQUIRED and not _presses(sup), out
        assert out["error"] == "Nothing was pressed. " + ret.RETURNED_FILL_ONLY
    assert not _total_reads(sup) and _read(sup, rule) is (form not in ("hidden", "unknown_owner", "moved"))
    assert bool(sup.sent("DOM.getFrameOwner")) is (form != "moved"), "the owner chain is checked first"


@pytest.mark.parametrize("admitted", ADMITTED)
@pytest.mark.parametrize("name", ["shown", "hidden", "error", "moved", "page_collapsed", "page_covered"])
@pytest.mark.parametrize("caption", ["Order", "Bestellung abschicken", "", surface.CAPTION_WITHHELD])
def test_after_a_returned_fill_only_tap_a_link_with_no_step_word_is_refused_on_owner_go_on_every_page(
        caption, name, admitted):
    """Final review 2 (Codex High, Opus A L1, Opus B L1): after the fill-only tap a link goes out on owner_go only with a
    step word and no pay word, as a button does; "Order", "Bestellung abschicken", an empty or a withheld caption is
    refused on every page and every form state (the card form shown or not, whatever rule admitted it), before the
    card form or its target is read, nothing pressed, no total read."""
    rule = _rule(admitted)
    sup = _claimed_as(_CardPageSup([_row(caption, role="link"), _row("Weiter", i=1)], form=_form(name), rule=rule),
                      admitted)
    _fill_only_returned(sup)
    if name == "moved":
        sup.tree = sup.listed = MOVED
    out = surface.payment_click(sup, surface.payment_controls(sup)["controls"][0]["ref"], owner_go=True)
    assert out["error_type"] == surface.GO_REQUIRED and out["error"] == "Nothing was pressed. " + ret.RETURNED_FILL_ONLY
    assert not _presses(sup) and not _total_reads(sup) and not _read(sup) and not sup.sent("DOM.getFrameOwner")


def test_a_review_step_that_covers_the_reviewed_card_form_does_not_let_the_order_link_out():
    """Final review 2 (Codex High), the scenario: the checkout opens its review step over a reviewed provider's card
    form, which the reviewed visibility rule still reads as shown (a covering overlay is not caught: the residue), and
    offers a final link "Bestellung abschicken". owner_go after the fill-only tap: refused, nothing pressed, no total
    check skipped (none read either: the press-only card is what binds the total). The same page's step button goes
    out, so the form does read as shown and the refusal is the link rule's."""
    page = page_form("covered")
    sup = _claimed_as(_CardPageSup([_row("Bestellung abschicken", role="link"), _row("Weiter", i=1)], form=page),
                      "reviewed")
    _fill_only_returned(sup)
    link, step = (c["ref"] for c in surface.payment_controls(sup)["controls"])
    out = surface.payment_click(sup, link, owner_go=True)
    assert out["error_type"] == surface.GO_REQUIRED and out["error"] == "Nothing was pressed. " + ret.RETURNED_FILL_ONLY
    assert not _presses(sup) and not _total_reads(sup) and not _read(sup)
    assert surface.payment_click(sup, step, owner_go=True).get("success") is True and len(_presses(sup)) == 1
    assert _read(sup, "reviewed") and not _total_reads(sup)


@pytest.mark.parametrize("seen", [{}, {"paid": True}, {"ordered": True}])
@pytest.mark.parametrize("name", ["shown", "hidden", "no_fields", "error", "moved", "page_collapsed"])
@pytest.mark.parametrize("role", ["checkbox", "radio"])
def test_after_a_returned_fill_only_tap_a_checkbox_or_radio_goes_out_on_owner_go_on_any_page(role, name, seen):
    """r5 review L1: a checkbox or radio never submits, so on a returned fill-only lock it goes out on owner_go whether
    or not the card form is shown (the card form is not read): "AGB gelesen" on the review page, where the order
    button stays disabled until it is ticked and no press-only card can come before. Never without owner_go, and not
    once an order was detected or Pay was pressed since the take back (the owner is asked: owner_go too)."""
    sup = _claimed(_CardPageSup([_row("AGB gelesen", role=role), _row("Back", role="link", i=1)], form=_form(name)),
                   approved=None)
    _fill_only_returned(sup, **seen)
    if name == "moved":
        sup.tree = sup.listed = MOVED
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    assert surface.payment_click(sup, ref)["error_type"] == surface.GO_REQUIRED and not _presses(sup)
    out = surface.payment_click(sup, ref, owner_go=True)
    if seen:
        assert out["error"] == "Nothing was pressed. " + ret.RETURNED_ASKED and not _presses(sup), out
    else:
        assert out.get("success") is True and len(_presses(sup)) == 1, out
    assert not _read(sup) and not _total_reads(sup)  # (the press's own aim checks the owner chain, not the form)


def _card_page_sup(admitted, hosted, form):
    """A supervisor whose payment was claimed with the card document admitted as ``admitted`` ("strict", "reviewed",
    "shown_fallback"): the hosted ``CARD`` frame, or (not ``hosted``) the shop's own top document, as ``form`` reads."""
    sup = _CardPageSup([], form=form, rule=_rule(admitted))
    if hosted:
        return _claimed_as(sup, admitted)
    inspected = SimpleNamespace(tree=TREE, merchant_origin="https://shop.test", page_id="PAGE",
                                documents=(SimpleNamespace(frame_id="PAGE", origin="https://shop.test"),))
    if admitted != "reviewed":
        inspected.unreviewed_origins = ("https://psp.test",)
        inspected.admission = "strict" if admitted == "strict" else "shown_fallback"
    done.record_payment(sup, inspected)
    return sup


@pytest.mark.parametrize("admitted", ADMITTED)
@pytest.mark.parametrize("hosted", [True, False])
@pytest.mark.parametrize("page", list(PAGES))
def test_the_card_form_is_shown_by_the_rule_that_admitted_it_to_the_fill(page, hosted, admitted):
    """r5 review M1, r6 review M1: a document the fill admitted by the strict exposure rule reads its field with the
    discovery closure's strict rule, so a field clipped by an ancestor (an accordion at max-height 0), covered by an
    overlay or at left -9999px is not shown, though the reviewed closure lists it; one admitted by the reviewed
    visibility rule (a reviewed provider's frame, or discovery's shown fallback) reads it with the reviewed closure,
    which lists the field in every page (the residue a review step that only clips, covers or moves it leaves). The
    rows are what each closure describes in that page under Node."""
    sup = _card_page_sup(admitted, hosted, page_form(page))
    form = page_form(page)
    strict = admitted == "strict"
    assert bool(form["loose"]) and bool(form["strict"]) is PAGES[page][1]  # the reviewed closure lists all of them
    assert surface._wait(ret.card_form_shown(sup, "S-page", TREE, {}), sup._loop, timeout=5) is (PAGES[page][1] or not strict)
    assert _read(sup, _rule(admitted)) is True and bool(sup.sent("DOM.getFrameOwner")) is hosted


@pytest.mark.parametrize("admitted, hosted", [("reviewed", True), ("strict", True), ("shown_fallback", True),
                                              ("reviewed", False), ("strict", False), ("shown_fallback", False)])
def test_a_card_page_the_fill_just_wrote_to_reads_as_shown(admitted, hosted):
    """r6 review M1 (invariant): whichever rule admitted a card document to the fill (a reviewed hosted frame, an
    unreviewed hosted frame, a shop's own card form), the page the fill just wrote to, as the fill saw it, reads as
    shown: the checkout this lane exists for must go on after the fresh tap. A document admitted as ``admitted`` is
    never read by the other rule (the fake answers only its own)."""
    sup = _card_page_sup(admitted, hosted, True)
    assert surface._wait(ret.card_form_shown(sup, "S-page", TREE, {}), sup._loop, timeout=5) is True


@pytest.mark.parametrize("admitted", ADMITTED)
@pytest.mark.parametrize("form", [True, "no_fields", "unknown_fields", "overflow"])
def test_a_card_form_in_the_shops_own_document_is_judged_by_its_fields(form, admitted):
    """D-2131 b: a single-page checkout whose card fields are in the shop's own (top) document: no <iframe> to judge;
    the fill's reading of that document decides, so its review step that hides the fields, or whose reading is no
    list (the strict rule cannot judge it, or it overflowed its limits), is not the card page."""
    sup = _card_page_sup(admitted, False, form)
    assert surface._wait(ret.card_form_shown(sup, "S-page", TREE, {}), sup._loop, timeout=5) is (form is True)
    assert [c[1]["frameId"] for c in sup.sent("Page.createIsolatedWorld")] == ["PAGE"] and _read(sup, _rule(admitted))
    assert not sup.sent("DOM.getFrameOwner")


@pytest.mark.parametrize("approval", ["fill_only", "total"])
@pytest.mark.parametrize("returned", [True, False])
@pytest.mark.parametrize("answer", ["declined", "unanswered", "late", "approved"])
def test_a_card_not_approved_voids_a_returned_locks_approval(answer, returned, approval):
    """r1 review Low 2 (D-0878 a): after a return, a later card the owner declines, leaves unanswered or approves after
    its window voids a fill-only tap's approval: the record waits for a fresh one again. An approval in time voids
    nothing; a bound total stays (every press is checked against the page), and a lock never returned keeps its
    approval (today's rule)."""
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
    """D-0984 a (review r3 L1, final review Opus A L4): once an order was detected, or Sera pressed Pay since the take
    back, every press is refused, owner_go too and on the card form's page ("Press nothing" holds), and the refusal,
    the ``next`` the dialog refuses on and a stop that wrote nothing (Opus B L3) give the ask-the-owner text, never
    fill again; a lock with none of them gives the fill-again text and its step goes out on owner_go."""
    for state, text in (({}, ret.RETURNED_FILL_ONLY), (seen, ret.RETURNED_ASKED)):
        sup = _claimed(_CardPageSup([_row("Weiter"), _row("Back", role="link", i=1)]), approved=None)
        sup.task_id = f"t-asked-{bool(state)}"
        _fill_only_returned(sup, **state)
        assert ret.report(sup) == {"returned": True, "next": text}
        assert ret.came_back(sup.task_id) == "Nothing was written or pressed. " + text
        ref = surface.payment_controls(sup)["controls"][0]["ref"]
        out = surface.payment_click(sup, ref)
        assert out["error_type"] == surface.GO_REQUIRED and out["error"] == "Nothing was pressed. " + text
        assert not _presses(sup)
        out = surface.payment_click(sup, ref, owner_go=True)
        if state:
            assert out["error"] == "Nothing was pressed. " + text and not _presses(sup) and not _read(sup), out
        else:
            assert out.get("success") is True and len(_presses(sup)) == 1, out
    assert "do not fill the card again" in ret.RETURNED_ASKED and "ask the owner (Danil)" in ret.RETURNED_ASKED


def test_a_detected_order_answers_before_the_fill_only_refusal_on_owner_go():
    """Review r3 L2 (D-0984 a): paid, returned, fill-only, a Pay-like press with owner_go: ``payment_already_made``
    (``spent_refusal`` first), not the fill-again text; nothing is pressed or read."""
    sup = _claimed(_RowsSup([_row("Jetzt kaufen"), _row("Back", role="link", i=1)]), approved=None)
    _fill_only_returned(sup, paid=True)
    ref = surface.payment_controls(sup)["controls"][0]["ref"]
    out = surface.payment_click(sup, ref, owner_go=True)
    assert out["error_type"] == "payment_already_made" and not _presses(sup) and not _total_reads(sup), out


@pytest.mark.parametrize("approval", ["none", "fill_only"])
def test_a_returned_page_that_takes_no_fill_after_a_fill_only_tap_stops(approval):
    """D-2131 b: after the fill-only tap a page past the card form that offers no press-only card (no total, no Pay-like
    control) tells Sera to press nothing more and tell the owner, not to close and fill again (another fill-only card
    there); without that tap the way out stays close and fill again. Either way an order confirmation goes to
    payment_done."""
    sup = _claimed(approved=None)
    with surface._LOCK:
        surface._GENS[sup].returned = True
    if approval == "fill_only":
        surface.record_fill_only(sup)
    out = ret.way_out(sup, "Stop. ")
    assert out.startswith("Stop. ") and "payment_done" in out
    assert out.endswith(ret.RETURNED_STUCK if approval == "fill_only" else ret.RETURNED_REFILL)
