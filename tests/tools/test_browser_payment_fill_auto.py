"""The armed card fill (vault.payment_fill_auto, 11-13): one approval, several inspections. Without a browser: the
real commit closure in Node driven by the real supervisor (label-only changes, the role record, kept fields, the
repair pass), the approval binding, the re-inspection loop and the vault's refusal before any card read. Chromium
receipts for the three real stops (SBB/Datatrans, Eurowings, FlixBus/Payrails): test_browser_vault_payment_live.py
(test_fill_auto_*)."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest

from agent.vault_payment_policy import PaymentDestinationError, PaymentPolicyError
from tests.tools.test_browser_payment_repin import _SCENARIOS as _REPIN_SCENARIOS
from tests.tools.test_browser_payment_repin import (MERCHANT, PSP, _SYNTHETIC, _ClosureSupervisor, _controls,
                                                    _NodeClosure)
from tools import browser_supervisor_payment as sp
from tools import browser_supervisor_payment_auto as spa
from tools.browser_supervisor_payment import PaymentDocument, PaymentInspection

_FIELDS = """
const exp = input({id: 'exp', autocomplete: 'cc-exp', aria: 'Expiry'}), csc = input({id: 'csc', autocomplete: 'cc-csc', aria: 'CVC'});
const num = input({id: 'num', autocomplete: 'cc-number', aria: 'Card number'});
els = [exp, csc, num];
// a second write of one field shows as 'TWICE' (events without a write, from the kept-field no-ops, do not count); a
// value cleared by page code starts the count again
const track = e => { let h = '', n = 0; Object.defineProperty(e, 'held', {get: () => h, set: v => {
  if (v === '') { h = ''; n = 0; } else { n++; h = n > 1 ? 'TWICE' : v; } }}); };
for (const e of els) track(e);
const twice = () => {};"""
_AUTO_SCENARIOS = {
    # SBB / pay.datatrans.com: every focus and every write re-labels the other fields, and the approval wait one
    "auto_relabel": _FIELDS + """
let n = 0;
const relabel = (e, why) => { n++; for (const o of els) if (o !== e) o.aria = o.aria.split(' - ')[0] + ' - ' + why + n; };
for (const e of els) { e.oninput = () => { twice(e); relabel(e, 'required '); }; e.onfocus = () => relabel(e, 'check '); }
approve = () => { num.aria = 'Card number - please check'; };""",
    # a label-only change that moves a role: after the expiry write the CVC's and a promo field's labels swap
    "auto_role_swap": """
const promo = input({id: 'a', aria: 'Promo code'}), csc = input({id: 'b', aria: 'Security code', maxLength: 4});
const exp = input({id: 'exp', autocomplete: 'cc-exp'}), num = input({id: 'num', autocomplete: 'cc-number'});
els = [promo, exp, csc, num];
exp.oninput = () => { promo.aria = 'Security code'; csc.aria = 'Promo code'; };""",
    # Eurowings: the first card number write clears the CVC
    "auto_cvc_cleared": _FIELDS + """
for (const e of els) e.oninput = () => twice(e);
num.oninput = () => { csc.held = ''; };""",
    # a CVC that never keeps its value
    "auto_cvc_never": _FIELDS + """
csc.oninput = () => { csc.held = ''; };""",
    # the form re-renders twice after the number (its brand, then the card lookup's answer); the second
    # re-render clears the CVC written after the first
    "auto_cvc_cleared_twice": _FIELDS + """
let lookup = false;
num.oninput = () => { csc.held = ''; lookup = true; };
csc.oninput = () => { if (lookup) { lookup = false; csc.held = ''; } };""",
    # the number's first write clears the number itself and the CVC: a lost number is never the page's reaction to it
    "auto_number_cleared": _FIELDS + """
let done = false;
num.oninput = () => { if (!done) { done = true; num.held = ''; csc.held = ''; } };""",
    # FlixBus / Payrails: while the approval is open the whole form is built again from fresh elements
    "auto_remounted": _FIELDS + """
for (const e of els) e.oninput = () => twice(e);
approve = () => { for (const e of [exp, csc, num]) { const n = replace(e); n.aria = e.aria; track(n); } };""",
    # r1 F3: the first focus re-labels the other fields once (a label-only change, accepted in the focused phase)
    "auto_focus_relabel": _FIELDS + """
let first = true;
for (const e of els) e.onfocus = () => { if (first) { first = false; for (const o of els) if (o !== e) o.aria = o.aria + ' - check'; } };""",
    # r1 F4: the form is built again while the approval is open, and a merchant overlay covers the new expiry field
    "auto_remounted_covered": _FIELDS + """
approve = () => { for (const e of [exp, csc, num]) { const n = replace(e); n.aria = e.aria; if (e === exp) covers.push({top: n.top}); } };""",
    # a re-mounted expiry input that appears once, after the CVC's write (the repin test's "replacement" re-does it on each CVC event)
    "auto_replacement": """
const exp = input({id: 'exp', autocomplete: 'cc-exp'}), csc = input({id: 'csc', autocomplete: 'cc-csc'});
const num = input({id: 'num', autocomplete: 'cc-number'});
els = [exp, csc, num];
let done = false;
csc.oninput = () => { if (!done) { done = true; replace(exp); } };""",
    # r1 F14: the CVC is cleared by the card number's write; every event each field gets is logged
    "auto_kept_events": """
const exp = input({id: 'exp', autocomplete: 'cc-exp', aria: 'Expiry'}), csc = input({id: 'csc', autocomplete: 'cc-csc', aria: 'CVC'});
const num = input({id: 'num', autocomplete: 'cc-number', aria: 'Card number'}), log = input({id: 'log'});
log.held = '';
els = [exp, csc, num];
for (const e of els) e.dispatchEvent = function (ev) { log.held += this.id + ':' + ev.type + ' '; if (ev.type === 'input' && this.oninput) this.oninput(); return true; };
num.oninput = () => { csc.held = ''; };""",
    # r1 F14, a select: the year select is cleared by the number's write
    "auto_kept_select": """
const month = select({id: 'month', autocomplete: 'cc-exp-month', options: months(1), aria: 'Month'});
const year = select({id: 'year', autocomplete: 'cc-exp-year', options: [{value: '2035', text: '2035', disabled: false}], aria: 'Year'});
const csc = input({id: 'csc', autocomplete: 'cc-csc', aria: 'CVC'}), num = input({id: 'num', autocomplete: 'cc-number', aria: 'Card number'});
const log = input({id: 'log'}); log.held = '';
els = [month, year, csc, num];
for (const e of els) e.dispatchEvent = function (ev) { log.held += this.id + ':' + ev.type + ' '; if (ev.type === 'input' && this.oninput) this.oninput(); return true; };
num.oninput = () => { csc.held = ''; };""",
    # r2 G3 (Eurowings-like, delayed): every card number `input` schedules a clear of the CVC (30 ms / 300 ms later)
    "auto_cvc_timer_30": """
const exp = input({id: 'exp', autocomplete: 'cc-exp'}), csc = input({id: 'csc', autocomplete: 'cc-csc'});
const num = input({id: 'num', autocomplete: 'cc-number'});
els = [exp, csc, num];
num.oninput = () => { setTimeout(() => { csc.held = ''; }, 30); };""",
    "auto_cvc_timer_300": """
const exp = input({id: 'exp', autocomplete: 'cc-exp'}), csc = input({id: 'csc', autocomplete: 'cc-csc'});
const num = input({id: 'num', autocomplete: 'cc-number'});
els = [exp, csc, num];
num.oninput = () => { setTimeout(() => { csc.held = ''; }, 300); };""",
    # r1 F14 kept: the number's write re-mounts the form; the clones carry the values, the CVC's comes back empty
    "auto_kept_clone": """
const exp = input({id: 'exp', autocomplete: 'cc-exp'}), csc = input({id: 'csc', autocomplete: 'cc-csc'});
const num = input({id: 'num', autocomplete: 'cc-number'}), log = input({id: 'log'});
log.held = '';
const logged = e => { e.dispatchEvent = function (ev) { log.held += this.id + ':' + ev.type + ' '; if (ev.type === 'input' && this.oninput) this.oninput(); return true; }; return e; };
els = [exp, csc, num].map(logged);
num.oninput = () => { for (const e of [exp, csc, num]) { const n = logged(replace(e)); if (e !== csc) n.held = e.held; } };""",
    # a field that changes type (not a label): never accepted in place, inspected again
    "auto_retyped": _FIELDS + """
csc.oninput = () => { exp.type = 'tel'; };""",
}
# the repin test's own table is never touched (both files run in one pytest process)
_SCENARIOS = {**_REPIN_SCENARIOS, **_AUTO_SCENARIOS}
_FILLED = {"exp": "07/35", "csc": "123", "num": "4111111111111111"}


class _AutoSupervisor(_ClosureSupervisor):
    """The real armed commit, label acceptance and role record over the Node closure; a re-inspection is a fresh
    closure over the document as it is now, judged by the real binding and role rules (the frame walk is Chromium's)."""

    async def _reinspect(self, prior, stop, wait):
        self.events.append("reinspect")
        self.js.call("inspect")
        d = prior.documents[0]
        document = PaymentDocument(d.frame_id, d.frame_session, d.object_id, d.origin,
                                   sp._card_controls(self.js.call("describe")), clock_anchor=time.monotonic())
        fresh = replace(prior, documents=(document,), consumed=False, release_task=None)
        refused = spa._approval_mismatch(prior.approval, fresh) \
            or await self._remember_roles(fresh, frozenset(prior.approval["documents"]))
        if refused:
            return None, refused
        fresh.adopted = True  # as the real _reinspect marks a reading it continues on
        return fresh, ""


def _auto_commit(scenario, tmp_path, monkeypatch, strict=False, parent=False, ownership=None, settle=0, **checks):
    """``parent``: the card document sits in an iframe of the merchant page (its owner chain is checked: ``owner``).
    ``settle``: the wait before the retention check (0; the page's own timers need a real one)."""
    from tools.browser_vault_payment import _document_fills

    js = _NodeClosure(scenario, tmp_path, _SCENARIOS)
    try:
        sup = _AutoSupervisor(js, **checks)
        doc = PaymentDocument("card", "s", "o-card", PSP, sp._card_controls(js.call("describe")),
                              clock_anchor=time.monotonic())
        tree = (("card", "L", PSP + "/card", PSP, "top"),) if parent else (("card", "L", PSP + "/card", PSP, ""),)
        i = PaymentInspection("op", "s", "tab", MERCHANT, (doc,), tree,
                              time.monotonic() + 60, owner=sup, approval_id="op")
        assert asyncio.run(sup._arm_payment_auto(i)) is True and i.auto is True
        js.call("approve")
        monkeypatch.setattr(sp, "_SETTLE_SECONDS", settle)
        out = asyncio.run(sup._commit_payment_auto(i, _document_fills(i, _SYNTHETIC), None, strict,
                                                   lambda fresh: _document_fills(fresh, _SYNTHETIC), None, ownership))
        return out, js.call("values"), sup.events
    finally:
        js.close()


def test_label_only_changes_are_classified_again_in_place_and_use_no_re_inspection(tmp_path, monkeypatch):
    """11-13 SBB: each focus and each write re-labels the other fields. Every field is written once; each change is
    read (relabeled), classified and accepted; no re-inspection, whatever their number."""
    out, values, events = _auto_commit("auto_relabel", tmp_path, monkeypatch)
    assert out == {"success": True, "filled_fields": 3, "retention_verified": True}, out
    assert values == _FILLED and "reinspect" not in events
    assert events.count("relabeled") == events.count("accept") >= 5, events  # more than any re-inspection budget


def test_a_label_change_that_moves_a_role_is_not_accepted_and_the_re_inspection_refuses_it(tmp_path, monkeypatch):
    out, values, events = _auto_commit("auto_role_swap", tmp_path, monkeypatch)
    assert out["error_type"] == "payment_fields_changed" and out["partially_filled"] is True, out
    assert out["fill_check"]["reason"] == "fields_relabeled" and out["fill_check"]["keys"] == ["label"]
    assert out["fill_reinspect"] == {"count": 0, "repairs": 0, "refused": "role_changed"}, out
    assert "accept" not in events and values["a"] == "" and values["num"] == "", (events, sorted(values))


@pytest.mark.parametrize("scenario, refused", [
    ("auto_replacement", None),               # a re-mounted expiry input: inspected again, written
    ("auto_retyped", None),                   # a changed input type is no label change: inspected again, same role
    ("promo_becomes_expiry", "role_changed"),  # same token set, but the promo field took the expiry's role
    ("holder_becomes_number", "fields_changed"),
    ("gift_card", "fields_changed"),          # the document replaced by a gift-card form during the approval
])
def test_a_changed_field_set_goes_on_only_on_a_matching_re_inspection(scenario, refused, tmp_path, monkeypatch):
    out, values, events = _auto_commit(scenario, tmp_path, monkeypatch)
    assert events.count("reinspect") == 1, events
    if refused is None:
        assert out["success"] and out["fill_reinspect"] == {"count": 1, "repairs": 0}, out
        assert {k: v for k, v in values.items() if v} == {("exp2" if scenario == "auto_replacement" else "exp"): "07/35",
                                                          "csc": "123", "num": "4111111111111111"}
        return
    assert out["error_type"] == "payment_fields_changed" and out["fill_reinspect"]["refused"] == refused, out
    assert out["fill_reinspect"]["count"] == 0 and values.get("gift", "") == "" and values.get("promo", "") == ""
    assert values.get("name", "") == "" and len([v for v in values.values() if v]) == out["filled_fields"], out


def test_a_form_re_mounted_before_any_write_is_retried_once_under_the_same_approval(tmp_path, monkeypatch):
    """11-13 FlixBus (owner: "auto-retry inside approval"): the fill stops on a changed page before any field was
    written (the commit's own start check: fields_replaced, filled 0); the page is inspected again and the fill runs
    once on that reading, each field written once, no second approval."""
    out, values, events = _auto_commit("auto_remounted", tmp_path, monkeypatch)
    assert out == {"success": True, "filled_fields": 3, "retention_verified": True,
                   "fill_reinspect": {"count": 1, "repairs": 0}}, out
    assert {k: v for k, v in values.items() if v} == {"exp2": "07/35", "csc2": "123", "num2": "4111111111111111"}
    assert events.count("commit") == 2 and events.count("reinspect") == 1, events


def test_a_cleared_cvc_gets_one_repair_pass_and_held_fields_are_not_written_again(tmp_path, monkeypatch):
    """11-13 Eurowings: retention finds the CVC empty; one re-inspection, then only the CVC is written again.
    Here the number held, so that pass is the page's reaction to the number, not the repair."""
    out, values, events = _auto_commit("auto_cvc_cleared", tmp_path, monkeypatch)
    assert out["success"] and out["retention_verified"] is True, out
    assert out["fill_reinspect"] == {"count": 1, "repairs": 0, "settled": 1} and values == _FILLED, (out, sorted(values))
    assert events.count("reinspect") == 1 and events.count("commit") == 2


def test_a_cvc_that_never_keeps_its_value_stops_after_the_one_repair(tmp_path, monkeypatch):
    out, values, events = _auto_commit("auto_cvc_never", tmp_path, monkeypatch)
    assert out["error_type"] == "payment_fields_not_retained" and out["partially_filled"] is True, out
    assert out["field_retention"] == {"cc-csc": "empty", "cc-exp": "held", "cc-number": "held"}
    assert out["fill_reinspect"] == {"count": 2, "repairs": 1, "settled": 1, "refused": "budget"}, out
    assert events.count("reinspect") == 2 and values["csc"] == ""


def test_the_pages_reaction_to_the_card_number_does_not_spend_the_repair(tmp_path, monkeypatch):
    """A cashier re-renders its form on the number's brand and again on the card lookup's answer: the first
    clear follows the generation that first wrote, with the number held: written again without spending the repair;
    the second clear gets the one repair, and every field holds."""
    out, values, events = _auto_commit("auto_cvc_cleared_twice", tmp_path, monkeypatch)
    assert out["success"] and out["fill_reinspect"] == {"count": 2, "repairs": 1, "settled": 1}, out
    assert values == _FILLED and events.count("commit") == 3, (values, events)


def test_a_lost_card_number_is_a_repair_not_the_pages_reaction_to_it(tmp_path, monkeypatch):
    out, values, events = _auto_commit("auto_number_cleared", tmp_path, monkeypatch)
    assert out["success"] and out["fill_reinspect"] == {"count": 1, "repairs": 1}, out
    assert values == _FILLED and events.count("commit") == 2, (values, events)


def test_the_unarmed_commit_never_takes_the_armed_path(tmp_path, monkeypatch):
    """vault.payment_fill_auto off (or a supervisor that could not arm): refill is ignored, the base commit runs."""
    js = _NodeClosure("auto_relabel", tmp_path, _SCENARIOS)
    try:
        from tools.browser_vault_payment import _document_fills

        sup = _ClosureSupervisor(js)
        doc = PaymentDocument("card", "s", "o-card", PSP, sp._card_controls(js.call("describe")),
                              clock_anchor=time.monotonic())
        i = PaymentInspection("op", "s", "tab", MERCHANT, (doc,), (("card", "L", PSP + "/card", PSP, ""),),
                              time.monotonic() + 60, owner=sup)
        monkeypatch.setattr(sp, "_SETTLE_SECONDS", 0)
        out = asyncio.run(sup._commit_payment(i, _document_fills(i, _SYNTHETIC), None, False, False,
                                              lambda fresh: pytest.fail("refill"), None))
        # the first focus re-labels the other fields: the base commit stops there, before any write
        assert out["error_type"] == "payment_fields_changed" and out["filled_fields"] == 0, out
        assert out["fill_check"]["reason"] == "fields_relabeled" and not any(js.call("values").values())
        assert sup.events == ["commit"] and sup.calls[0][1] == 4 and "fill_reinspect" not in out
    finally:
        js.close()


# -- What the approval binds --

def _reading(fields, *, top=("top", "L", MERCHANT + "/pay", MERCHANT, ""), page="tab", unreviewed=(), cart=(),
             free=(), **more):
    """``fields``: ``(origin, tokens)`` or ``(origin, tokens, frame id)``; ``free``: ``(origin, frame id)`` of card-free
    admissible documents."""
    docs = tuple(PaymentDocument(f[2] if len(f) > 2 else f"f{n}", "s", f"o{n}", f[0], _controls(*f[1]))
                 for n, f in enumerate(fields))
    tree = (top, *((d.frame_id, "L" + d.frame_id, d.origin + "/card", d.origin, "top") for d in docs),
            *((fid, "L" + fid, origin + "/promo", origin, "top") for origin, fid in free))
    return PaymentInspection(more.pop("operation", "op"), "s", page, MERCHANT, docs, tree, time.monotonic() + 60,
                             unreviewed_origins=tuple(unreviewed), cart_pins=tuple(cart), auto=True,
                             approval_id="op", free_frames=tuple(fid for _o, fid in free), **more)


_APPROVED = [(MERCHANT, ("cc-exp",)), (PSP, ("cc-number", "cc-csc"))]


def _pin(labelled=(2266,), stated=1, unclear=False, state="matched"):
    """One witnessed document's pin, as the supervisor stores it (``cart_pins``)."""
    return json.dumps({"state": state, "labelled": list(labelled), "stated": stated, "unclear": unclear}, sort_keys=True)


@pytest.mark.parametrize("change, refused", [
    ({}, None),
    ({"fields": [(MERCHANT, ("cc-exp",)), (PSP, ("cc-number",)), (PSP, ("cc-csc",))]}, "documents_changed"),  # 1 -> 2 frames
    ({"top": ("top", "L2", MERCHANT + "/pay", MERCHANT, "")}, "navigated"),                    # reloaded
    ({"top": ("top", "L", MERCHANT + "/pay?step=2", MERCHANT, "")}, "navigated"),
    ({"page": "tab2"}, "navigated"),
    ({"fields": [(MERCHANT, ("cc-exp",)), ("https://evil.example", ("cc-number", "cc-csc"))]}, "origin_changed"),
    ({"fields": _APPROVED, "unreviewed": (PSP,)}, "origin_changed"),
    ({"fields": [(MERCHANT, ("cc-exp", "cc-csc")), (PSP, ("cc-number",))]}, "fields_changed"),  # a token moved origin
    ({"fields": [(PSP, ("cc-number", "cc-csc"))]}, "fields_changed"),                           # fewer: still rendering
    ({"fields": [(MERCHANT, ("cc-exp", "cc-name")), (PSP, ("cc-number", "cc-csc"))]}, "fields_changed"),
    ({"cart": (("merchant page", _pin(labelled=[])),)}, "cart_changed"),
    ({"cart": (("merchant page", _pin(labelled=[2266, 5])),)}, "cart_changed"),
])
def test_a_re_inspection_must_show_the_checkout_the_owner_approved(change, refused):
    approval = spa._approval_facts(_reading(_APPROVED, cart=(("merchant page", _pin()),)))
    fresh = _reading(**{"fields": _APPROVED, "cart": (("merchant page", _pin()),), **change})
    assert spa._approval_mismatch(approval, fresh) == refused


class _Loop(sp.PaymentSupervisionMixin):
    """``_reinspect`` over scripted readings: an exception, or a callable ``prior -> PaymentInspection``; the last
    one repeats."""

    def __init__(self, readings, current=True, roles=None):
        self.readings, self.current, self.roles, self.released = list(readings), current, roles, []

    async def _inspect_payment(self, origin, bound, allowed, unreviewed=False, cart=None, prior=None):
        assert origin == "" and prior is not None
        reading = self.readings.pop(0) if len(self.readings) > 1 else self.readings[0]
        if isinstance(reading, Exception):
            raise reading
        return reading(prior)

    async def _payment_is_current(self, i, during_fill=False):
        return self.current

    async def _remember_roles(self, i, earlier):
        return self.roles

    async def _release_payment_documents(self, i):
        self.released.append((i.operation_id, dict(i.child_sessions)))


def _loop(readings, monkeypatch, wait=5.0, prior_more=None, **answers):
    monkeypatch.setattr(spa, "_REINSPECT_POLL_SECONDS", 0)
    monkeypatch.setattr(spa, "_REINSPECT_SETTLE_SECONDS", 0)
    sup = _Loop(readings, **answers)
    prior = _reading(_APPROVED, operation="prior", child_sessions={"f1": "shared"}, **(prior_more or {}))
    prior.approval = spa._approval_facts(prior)
    fresh, refused = asyncio.run(sup._reinspect(prior, time.monotonic() + wait, wait))
    return sup, prior, fresh, refused


def _fresh(fields, operation, **more):
    return lambda prior: _reading(fields, operation=operation, approval=prior.approval,
                                  child_sessions={**prior.child_sessions, "new": operation}, **more)


def test_a_re_inspection_waits_for_a_complete_form_and_takes_over_the_shared_frame_sessions(monkeypatch):
    """A form still rendering (nothing complete, then fewer fields than approved) is read again; the matching reading
    continues the approval: same window, the earlier inspection released without its frame sessions, and a rejected
    reading released with only the sessions it attached itself."""
    sup, prior, fresh, refused = _loop([
        PaymentPolicyError("Incomplete or ambiguous card fields (no reviewed provider frame)"),
        PaymentDestinationError("payment_fields_unsupported", "x"),
        _fresh([(PSP, ("cc-number", "cc-csc"))], "partial"),
        _fresh(_APPROVED, "match"),
    ], monkeypatch)
    assert refused == "" and fresh.operation_id == "match" and fresh.expires_at == pytest.approx(prior.expires_at, abs=1)
    assert sup.released == [("partial", {"new": "partial"}), ("prior", {})]
    assert fresh.child_sessions == {"f1": "shared", "new": "match"} and prior.consumed and not fresh.consumed
    assert fresh.adopted is True and prior.adopted is False  # r3 G2: the provenance travels on the reading


@pytest.mark.parametrize("readings, answers, refused, left", [
    ([_fresh([(MERCHANT, ("cc-exp",)), ("https://evil.example", ("cc-number", "cc-csc"))], "x"), None], {}, "origin_changed", 1),
    ([_fresh(_APPROVED, "x", page="other"), None], {}, "navigated", 1),
    ([PaymentPolicyError("Merchant origin mismatch"), None], {}, "navigated", 1),
    ([_fresh(_APPROVED, "x"), None], {"roles": "role_changed"}, "role_changed", 1),
    ([_fresh(_APPROVED, "x"), None], {"roles": "role_unproven"}, "role_unproven", 1),
    ([PaymentPolicyError("Missing card expiry fields")], {"wait": 0.05}, "incomplete", None),
    ([_fresh(_APPROVED, "x")], {"wait": 0.05, "current": False}, "unsettled", None),
    ([RuntimeError("ws closed")], {"wait": 0.05}, "unavailable", None),
    ([], {"wait": 0}, "too_late", 0),
])
def test_a_re_inspection_that_does_not_match_never_continues_the_fill(readings, answers, refused, left, monkeypatch):
    """Another origin, another page, a moved role: refused at once. An incomplete, unsettled or unreadable form:
    read again until the wait is over, then refused. The earlier inspection is left for its caller either way."""
    wait = answers.pop("wait", 5.0)
    sup, prior, fresh, code = _loop(readings, monkeypatch, wait=wait, **answers)
    assert fresh is None and code == refused and not prior.consumed
    assert left is None or len(sup.readings) == left
    assert all(operation != "prior" for operation, _sessions in sup.released)
    assert prior.child_sessions == {"f1": "shared"}


def test_the_armed_result_counts_writes_and_names_the_refusal():
    st = {"reinspections": 1, "repairs": 0, "refused": "incomplete", "wrote": 2}
    out = spa._auto_result({"success": False, "error_type": "payment_page_changed", "filled_fields": 0}, st)
    assert out == {"success": False, "error_type": "payment_page_changed", "filled_fields": 2, "partially_filled": True,
                   "fill_reinspect": {"count": 1, "repairs": 0, "refused": "incomplete"}}
    assert spa._auto_result({"success": True, "filled_fields": 3}, {**st, "reinspections": 0, "refused": ""}) == {
        "success": True, "filled_fields": 3}
    assert "refused" not in spa._auto_result({"success": True}, {**st, "refused": "<b>"})["fill_reinspect"]


# -- The vault: a checkout that changed during the approval is re-inspected before any card byte is read --

@pytest.mark.parametrize("switch, armed, code, expected", [
    (True, True, "origin_changed", "payment_page_changed"),
    (True, True, "cart_changed", "payment_cart_changed"),
    (False, True, None, "payment_page_changed"),   # switched off: never armed, never re-inspected
    (True, False, None, "payment_page_changed"),   # the supervisor could not arm: the fill before 11-13
])
def test_fill_payment_re_inspects_before_the_card_is_read_or_refuses(switch, armed, code, expected, monkeypatch):
    from tests.tools.test_browser_vault_payment_split import CARD, _candidate, _card_documents, _inspection
    from tools import browser_vault_payment as bvp

    inspection = _inspection(*_card_documents([_candidate(MERCHANT, "cc-number", "cc-exp", "cc-csc")], MERCHANT))
    calls = []

    class Supervisor:
        def inspect_payment(self, *a, **k):
            return inspection

        def arm_payment_auto(self, i):
            calls.append("arm")
            return armed

        def payment_is_current(self, i):
            return False

        def reinspect_payment(self, i):
            calls.append("reinspect")
            return None, code

        def commit_payment(self, *a, **k):
            pytest.fail("no commit")

        def discard_payment(self, i):
            calls.append("discard")

    monkeypatch.setattr("tools.browser_vault_tool._ensure_supervisor", lambda task_id: Supervisor())
    monkeypatch.setattr("tools.browser_vault_tool._bot_desktop_browser_session", lambda task_id: False)
    monkeypatch.setattr("tools.browser_vault_payment.payment_fill_auto_enabled", lambda: switch)
    monkeypatch.setattr("tools.approval_prompt.request_elicitation_consent", lambda *a, **k: "accept")
    meta = SimpleNamespace(id="h", kind="payment", label="Card", allowed_origins=(), origin=None,
                           payment_scope="confirmed_page", payment_frame_origins=())
    backend = SimpleNamespace(name="local", resolve_secret=lambda handle: pytest.fail("card read"),
                              get_meta=lambda handle: meta)
    out = json.loads(bvp.fill_payment(backend, meta, "task"))
    assert out["error_type"] == expected and out["success"] is False and CARD["card_number"] not in json.dumps(out)
    assert calls == (["arm"] if switch else []) + (["reinspect"] if code else []) + ["discard"], calls
    # dlz (11-14): the stop names its stage; this stub supervisor reports no reason for it
    assert out.get("fill_reinspect") == ({"count": 0, "repairs": 0, "refused": code, "stopped": {
        "stage": "after_approval", "reason": "unknown"}} if code else None)


# -- Round 2 (r1 review findings F1-F9) --

_HOLDER = "https://john-q-public-4111.evil.example"  # a page-chosen origin that carries a (synthetic) holder name


def test_a_refused_re_inspection_never_copies_a_page_chosen_origin_into_the_result_or_the_log(monkeypatch, caplog):
    """F1 (Codex P1-1, peer P2-1): values are in the page when a repair re-inspects; the page chooses its origins."""
    import logging

    from tools import browser_vault_payment as bvp

    _sup, prior, fresh, refused = _loop([_fresh([(MERCHANT, ("cc-exp",)), (_HOLDER, ("cc-number", "cc-csc"))], "x"), None],
                                        monkeypatch)
    assert fresh is None and refused == "origin_changed"
    assert prior.approval["seen"] == {MERCHANT: ["cc-exp"], "other": 1}
    # the discovery pass reports its origins in the error's detail: same rule
    detail = {"receiving_origins": [{"origin": PSP, "fields": ["cc-number"]}, {"origin": _HOLDER, "fields": ["cc-csc"]}]}
    _sup, prior, _fresh_reading, _refused = _loop([PaymentDestinationError("payment_fields_ambiguous", "x", detail)],
                                                  monkeypatch, wait=0.05)
    assert prior.approval["seen"] == {PSP: ["cc-number"], "other": 1}
    st = {"reinspections": 0, "repairs": 0, "refused": "origin_changed", "wrote": 3, "seen": prior.approval["seen"]}
    out = spa._auto_result({"success": False, "error_type": "payment_page_changed"}, st)
    with caplog.at_level(logging.INFO, logger="tools.browser_vault_payment"):
        bvp._log_commit(out)
    assert "evil" not in json.dumps(out) + caplog.text and "john" not in json.dumps(out) + caplog.text
    assert "other 1" in caplog.text and PSP in caplog.text


def test_a_rejected_re_inspection_releases_only_the_sessions_it_attached_by_session_not_by_frame(monkeypatch):
    """F6 (Codex P2-6, peer P2-4, GLM P3-1): a new child frame shares its parent's session; the frame key is new, the
    session is the earlier inspection's and must stay attached."""
    def shared(prior):
        return _reading(_APPROVED, operation="x", approval=prior.approval, page="other",
                        child_sessions={"f1": "shared", "child": "shared", "mine": "own"})

    sup, prior, fresh, refused = _loop([shared, None], monkeypatch)
    assert fresh is None and refused == "navigated"
    assert sup.released == [("x", {"mine": "own"})] and prior.child_sessions == {"f1": "shared"}


def test_inspect_payment_cleanup_keeps_the_sessions_the_earlier_inspection_uses(monkeypatch):
    """F6, the other place: ``_inspect_payment(prior=)`` failing midway detaches only sessions it attached itself."""
    import threading

    detached = []

    class Supervisor(sp.PaymentSupervisionMixin):
        _state_lock, _page_session_id, _active = threading.Lock(), "page", True

        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            return {"result": {"targetInfo": {}}}

        async def _payment_tree(self, sid, child_sessions):
            child_sessions["child"] = "shared"  # a same-process child frame maps to its parent's session
            child_sessions["mine"] = "own"
            return (("top", "L", MERCHANT + "/pay", MERCHANT, ""),)

        async def _inspect_frames(self, *args):
            raise PaymentPolicyError("Missing card expiry fields")

        async def _release_all(self, objects, sessions):
            detached.extend(sessions.values())

    prior = _reading(_APPROVED, child_sessions={"f1": "shared"}, owner=None)
    sup = Supervisor()
    prior.owner, prior.page_session = sup, "page"
    with pytest.raises(PaymentPolicyError):
        asyncio.run(sup._inspect_payment("", (), (), False, None, prior=prior))
    assert detached == ["own"]


def test_a_cancelled_re_inspection_releases_the_fresh_reading(monkeypatch):
    """F5 (Codex P2-5, peer P3-1, GLM P3-2): a reading that was read but not yet handed over is not leaked when the
    commit is cancelled (its timeout) while it is checked for settling."""
    monkeypatch.setattr(spa, "_REINSPECT_POLL_SECONDS", 0)
    monkeypatch.setattr(spa, "_REINSPECT_SETTLE_SECONDS", 0)
    sup = _Loop([_fresh(_APPROVED, "x")])
    prior = _reading(_APPROVED, operation="prior", child_sessions={"f1": "shared"})
    prior.approval = spa._approval_facts(prior)

    async def main():
        entered = asyncio.Event()

        async def current(i, during_fill=False):  # the settle check hangs: the commit is cancelled in it
            entered.set()
            await asyncio.Event().wait()

        sup._payment_is_current = current
        task = asyncio.ensure_future(sup._reinspect(prior, time.monotonic() + 60, 60))
        await asyncio.wait_for(entered.wait(), 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    assert sup.released == [("x", {"new": "x"})] and not prior.consumed and prior.child_sessions == {"f1": "shared"}


def test_a_commit_cancelled_while_the_earlier_reading_is_released_still_releases_the_fresh_one(monkeypatch):
    """F5: the hand-over of the shared sessions is one step; a cancellation in the earlier reading's release leaves
    the fresh reading released (all its sessions: the earlier one no longer uses any)."""
    monkeypatch.setattr(spa, "_REINSPECT_POLL_SECONDS", 0)
    monkeypatch.setattr(spa, "_REINSPECT_SETTLE_SECONDS", 0)
    sup = _Loop([_fresh(_APPROVED, "x")])
    prior = _reading(_APPROVED, operation="prior", child_sessions={"f1": "shared"})
    prior.approval = spa._approval_facts(prior)
    recorded = sup._release_payment_documents

    async def main():
        entered = asyncio.Event()

        async def release(i):
            if i.operation_id == "prior":  # the earlier reading's release is slow
                entered.set()
                await asyncio.Event().wait()
            await recorded(i)

        sup._release_payment_documents = release
        task = asyncio.ensure_future(sup._reinspect(prior, time.monotonic() + 60, 60))
        await asyncio.wait_for(entered.wait(), 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    assert sup.released == [("x", {"f1": "shared", "new": "x"})]


def test_cart_changed_mid_render_is_read_again_and_adopted_only_on_an_equal_cart(monkeypatch):
    """F9 (peer P3-3): a Payrails reading caught mid-render lacks its amount text; it is read again."""
    pins = (("merchant page", _pin()), ("payment form", _pin()))
    mid_render = _fresh(_APPROVED, "mid", cart=(("merchant page", _pin()), ("payment form", _pin(labelled=[]))))
    _sup, prior, fresh, refused = _loop([mid_render, _fresh(_APPROVED, "ok", cart=pins)], monkeypatch,
                                        prior_more={"cart": pins})
    assert refused == "" and fresh.operation_id == "ok"
    _sup, prior, fresh, refused = _loop([mid_render], monkeypatch, wait=0.05, prior_more={"cart": pins})
    assert fresh is None and refused == "cart_changed" and not prior.consumed  # still not the approved cart: no adoption


def test_two_same_origin_documents_re_shaped_into_one_are_the_same_cart_reading():
    """F9 (GLM P3-3): the witnessed place is the same; only the number of documents under it changed."""
    two = _reading([(MERCHANT, ("cc-exp",)), (PSP, ("cc-number",)), (PSP, ("cc-csc",))],
                   cart=(("merchant page", _pin()), ("payment form", _pin()), ("payment form", _pin(labelled=[], stated=0))))
    one = _reading([(MERCHANT, ("cc-exp",)), (PSP, ("cc-number", "cc-csc"))],
                   cart=(("merchant page", _pin()), ("payment form", _pin())))
    assert spa._cart_reading(two) == spa._cart_reading(one)
    assert spa._cart_reading(one) != spa._cart_reading(_reading(_APPROVED, cart=(("merchant page", _pin(labelled=[])),)))


@pytest.mark.parametrize("fresh_url, refused", [
    (PSP + "/card?mid=ATTACKER&txn=B#frag", None),             # query and fragment are re-minted on each render
    (PSP + "/other", "documents_changed"),                      # another path on an approved origin
    (PSP + "/card/../checkout", "documents_changed"),
])
def test_a_card_document_must_be_at_a_path_the_approval_showed(fresh_url, refused):
    """F8 (peer P2-2): the approval binds origin and path of each card document, not its session query."""
    approval = spa._approval_facts(_reading(_APPROVED))
    fresh = _reading(_APPROVED)
    tree = tuple((f[0], f[1], fresh_url, *f[3:]) if f[3] == PSP else f for f in fresh.tree)
    assert spa._approval_mismatch(approval, replace(fresh, tree=tree)) == refused


def test_a_re_inspection_may_not_have_more_card_documents_than_approved_on_an_origin():
    approval = spa._approval_facts(_reading([(MERCHANT, ("cc-exp",)), (PSP, ("cc-number",), "a"), (PSP, ("cc-csc",), "b")]))
    same_count = _reading([(MERCHANT, ("cc-exp",)), (PSP, ("cc-number",), "c"), (PSP, ("cc-csc",), "d")])
    fewer = _reading([(MERCHANT, ("cc-exp",)), (PSP, ("cc-number", "cc-csc"), "c")])
    assert [spa._approval_mismatch(approval, r) for r in (same_count, fewer)] == [None, None]
    three = _reading([(MERCHANT, ("cc-exp",)), (PSP, ("cc-number",), "c"), (PSP, ("cc-csc",), "d"), (PSP, ("cc-csc",), "e")])
    assert spa._approval_mismatch(approval, three) == "documents_changed"


def test_a_document_that_held_no_card_field_may_not_become_card_bearing():
    """F2 (Codex P1-2, peer P3-4): the card form's frame goes away and a sibling's promo/address controls are
    re-labelled as the card fields; the sibling never had a role record as a card document."""
    approved = _reading([(MERCHANT, ("cc-exp",)), (PSP, ("cc-number", "cc-csc"), "a")], free=[(PSP, "b")])
    approval = spa._approval_facts(approved)
    assert approval["free"] == {("b", "Lb")} and approval["documents"] == {("a", "La"), ("f0", "Lf0")}
    reclassified = _reading([(MERCHANT, ("cc-exp",)), (PSP, ("cc-number", "cc-csc"), "b")])
    assert spa._approval_mismatch(approval, reclassified) == "role_changed"
    brand_new = _reading([(MERCHANT, ("cc-exp",)), (PSP, ("cc-number", "cc-csc"), "c")])
    assert spa._approval_mismatch(approval, brand_new) is None  # a new document inside the same binding
    still = _reading([(MERCHANT, ("cc-exp",)), (PSP, ("cc-number", "cc-csc"), "a")], free=[(PSP, "b")])
    assert spa._approval_mismatch(approval, still) is None


def test_an_adopted_reading_extends_the_free_documents(monkeypatch):
    """A document that was free in an adopted reading may not become card-bearing in the next one either."""
    _sup, prior, _fresh_reading, refused = _loop([lambda p: _reading(_APPROVED, operation="ok", approval=p.approval,
                                                                     free=[(PSP, "fX")])], monkeypatch)
    assert refused == "" and prior.approval["free"] == {("fX", "LfX")}


def test_the_reviewed_and_the_discovery_pass_both_name_the_card_free_documents():
    """F2: the inspection records the frame of every admissible document it found without a card field."""
    rows = {"o-a": [{"index": 0, "autocomplete": "cc-number", "name": "", "label": "", "type": "text", "formIndex": None,
                     "maxLength": None}], "o-b": [], "o-c": [], "o-top": []}

    class Supervisor(sp.PaymentSupervisionMixin):
        async def _frame_inspectable(self, record, *args):
            return "reviewed" if record[0] != "skipped" else ""

        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            if method == "Page.createIsolatedWorld":
                return {"result": {"executionContextId": params["frameId"]}}
            if method == "Runtime.evaluate":
                return {"result": {"result": {"objectId": "o-" + params["contextId"]}}}
            return {"result": {"result": {"value": rows[params["objectId"]]}}}

        async def _release_payment_object(self, sid, obj):
            pass

    tree = tuple((fid, "L" + fid, MERCHANT + "/x", MERCHANT, "" if fid == "top" else "top")
                 for fid in ("top", "a", "b", "skipped", "c"))
    found = {"candidates": [], "anchors": {}, "absence": [], "witnesses": [], "owners": {}, "pending": [], "free": []}
    asyncio.run(Supervisor()._inspect_frames(tree, MERCHANT, (), False, "s", {}, "op", found))
    assert [c[0] for c in found["candidates"]] == ["a"] and found["free"] == ["top", "b", "c"]  # not the skipped one


def test_an_accepted_relabel_goes_through_the_owner_chain_check_again_before_the_setter(tmp_path, monkeypatch):
    """F3 (Codex P1-3, peer P2-3): the relabel pause is asynchronous; the cross-origin owner chain (or the cart) can
    change in it. After the acceptance the focused, paced field is checked again before anything is written."""
    out, values, events = _auto_commit("auto_focus_relabel", tmp_path, monkeypatch, strict=True, parent=True,
                                       owner=lambda n: n < 2)  # the check after the focus passes, the next one fails
    assert out["success"] is False and out["error_type"] == "payment_page_changed", out
    # focus, check (passes), relabel pause, accepted, check again (fails): nothing written; the re-inspections that
    # follow (a changed page is read again) stop the same way at their first check
    assert events[:9] == ["remember", "commit", "owner_check", "resume", "relabeled", "accept", "resume", "owner_check",
                          "reinspect"], events
    assert not any(values.values()) and out.get("filled_fields", 0) == 0, (values, out)
    # the same page with a check that holds: written, one more check than fields' own focus checks
    out, values, events = _auto_commit("auto_focus_relabel", tmp_path, monkeypatch, strict=True, parent=True)
    assert out["success"] is True and values == _FILLED and events.count("owner_check") == 4, (out, events)


def test_a_relabel_accepted_silently_inside_the_scope_check_is_followed_by_the_owner_chain_check(tmp_path, monkeypatch):
    """r4 F3 (Codex P1): the REAL ``_paced_check`` of an unreviewed strict fill. The focus handler relabels the form;
    ``_fill_scope_verdict`` -> ``_payment_is_current`` -> ``_document_valid`` accepts it asynchronously (the closure's
    signature is then current, so it makes no relabel pause of its own), and the top URL changes (history.pushState)
    in that pause. The parent-chain check has to run after the acceptance: nothing is written."""
    import threading

    from tools.browser_vault_payment import _document_fills

    top = ("top", "LT", MERCHANT + "/pay", MERCHANT, "")
    card = ("card", "L", PSP + "/card", PSP, "top")

    class Real(_AutoSupervisor):
        _payment_is_current = sp.PaymentSupervisionMixin._payment_is_current  # the real ones, over the fake CDP
        _paced_check = sp.PaymentSupervisionMixin._paced_check
        _state_lock, _page_session_id, _active = threading.Lock(), "s", True
        changed = False

        async def _payment_tree(self, sid, child_sessions=None):
            return (top[:2] + (top[2] + ("/other" if self.changed else ""),) + top[3:], card)  # a path change (fragments are ignored)

        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            if params and params.get("objectId") == "o-owner":  # the owner <iframe> hit test in the parent
                self.events.append("owner_hit")
                point = params["arguments"][2:]
                return {"result": {"result": {"value": [] if self.changed else [point[0]["value"], point[1]["value"]]}}}
            out = await super()._cdp(method, params, session_id, timeout)
            if "this.accept()" in params["functionDeclaration"]:
                self.changed = True  # the merchant's pushState lands while the acceptance is in flight
            return out

    js = _NodeClosure("auto_focus_relabel", tmp_path, _SCENARIOS)
    try:
        sup = Real(js)
        doc = PaymentDocument("card", "s", "o-card", PSP, sp._card_controls(js.call("describe")),
                              clock_anchor=time.monotonic())
        i = PaymentInspection("op", "s", "tab", MERCHANT, (doc,), (top, card), time.monotonic() + 60, owner=sup,
                              approval_id="op", unreviewed_origins=(PSP,), frame_owners={"top": ("ps", (("card", "o-owner"),))})
        assert asyncio.run(sup._arm_payment_auto(i)) is True and i.auto is True
        js.call("approve")
        monkeypatch.setattr(sp, "_SETTLE_SECONDS", 0)
        out = asyncio.run(sup._commit_payment_auto(i, _document_fills(i, _SYNTHETIC), None, True,
                                                   lambda fresh: _document_fills(fresh, _SYNTHETIC), None, None))
        values = js.call("values")
    finally:
        js.close()
    assert sup.changed and "accept" in sup.events, sup.events  # the silent acceptance did run, and the URL changed in it
    assert out["success"] is False and out["error_type"] == "payment_page_changed", out
    assert not any(values.values()) and out.get("filled_fields", 0) == 0, (values, out)


def test_a_field_adopted_through_a_re_inspection_must_be_exposed_even_on_a_reviewed_destination(tmp_path, monkeypatch):
    """F4 (Codex P2-4, peer P3-5): the first inspection of a reviewed form stays as it was (no overlay test); a field
    the first inspection never saw (the form re-mounted during the approval) is hit-tested, locally and, in a frame,
    from the parents."""
    out, values, events = _auto_commit("auto_remounted_covered", tmp_path, monkeypatch)
    assert out["success"] is False and out["error_type"] == "payment_fields_changed", out
    assert out["fill_check"]["reason"] == "hit_test" and out["fill_check"]["token"] == "cc-exp", out
    assert values["exp2"] == "" and values["num2"] == "" and out["fill_reinspect"]["count"] >= 1  # never written
    # uncovered, in a frame: written, and every write of the adopted generation had its owner-chain check
    out, values, events = _auto_commit("auto_remounted", tmp_path, monkeypatch, parent=True)
    assert out["success"] is True and events.count("owner_check") == 3 and values["exp2"] == "07/35", (out, events)


def test_a_first_generation_reviewed_fill_has_no_owner_chain_check_as_before(tmp_path, monkeypatch):
    out, _values, events = _auto_commit("auto_relabel", tmp_path, monkeypatch, parent=True)
    assert out["success"] is True and "owner_check" not in events


@pytest.mark.parametrize("scenario, kept", [("auto_kept_events", {"exp", "num"}), ("auto_kept_select", {"month", "year", "num"})])
def test_a_kept_field_gets_no_second_events_where_its_element_already_had_them(scenario, kept, tmp_path, monkeypatch):
    """F14 (GLM P3-4) as r3 G3 keeps it: a field that already holds its value is not written again; the element that
    got the events of its write in an earlier generation gets none again (they are what made the page clear the CVC),
    selects included."""
    out, values, _events = _auto_commit(scenario, tmp_path, monkeypatch)
    assert out["success"] is True and out["fill_reinspect"] == {"count": 1, "repairs": 0, "settled": 1}, out
    log = values["log"].split()
    for field in kept:  # once, for its write in the first generation
        assert log.count(field + ":change") == 1 and log.count(field + ":input") == 1, (field, log)
    assert log.count("csc:change") == 2 and log.count("csc:input") == 2, log  # the cleared one: written again


def test_a_re_mounted_clone_that_holds_its_value_still_gets_the_events_of_a_write(tmp_path, monkeypatch):
    """F14 (GLM P3-4): a controlled field re-mounted with the value holds it in the DOM but maybe not in the page's own
    state: the new element, which never got the events for its token, gets input and change once."""
    out, values, _events = _auto_commit("auto_kept_clone", tmp_path, monkeypatch)
    assert out["success"] is True and out["fill_reinspect"] == {"count": 1, "repairs": 1}, out
    assert values["exp2"] == "07/35" and values["num2"] == "4111111111111111" and values["csc2"] == "123", values
    log = values["log"].split()
    for field in ("exp2", "num2", "csc2"):
        assert log.count(field + ":change") == 1 and log.count(field + ":input") == 1, (field, log)


@pytest.mark.parametrize("delay", ["30", "300"])
def test_a_cvc_cleared_by_a_timer_on_every_number_input_is_repaired_once(delay, tmp_path, monkeypatch):
    """G3 (Codex P3, peer P2-1, F14 regression): the page clears the CVC a moment after each card number ``input``. The
    repair writes the CVC again and must not fire the number's ``input`` again (it already holds its value and got its
    events): filled after one repair, never ``payment_fields_not_retained``."""
    out, values, _events = _auto_commit("auto_cvc_timer_" + delay, tmp_path, monkeypatch, settle=0.6)
    assert out["success"] is True and out["fill_reinspect"] == {"count": 1, "repairs": 0, "settled": 1}, out
    assert values == _FILLED, values


@pytest.mark.parametrize("refusal", ["human_has_control", "payment_browser_changed"])
def test_ownership_is_asked_again_at_the_start_of_each_later_generation(refusal, tmp_path, monkeypatch):
    """F11 (peer P3-7): a commit of up to 58 s must not go on writing after a human took control or the lease ended;
    the first generation follows the vault's commit fence, every later one asks again."""
    asked = []

    def ownership(current):
        asked.append(current)
        return refusal

    out, values, events = _auto_commit("auto_cvc_cleared", tmp_path, monkeypatch, ownership=ownership)
    assert out["success"] is False and out["error_type"] == refusal and out["partially_filled"] is True, out
    assert len(asked) == 1 and asked[0].consumed and events.count("commit") == 1, events  # asked once, before generation 2
    assert out["filled_fields"] == 3 and out["fill_reinspect"] == {"count": 1, "repairs": 0, "settled": 1}, out
    asked.clear()
    out, values, events = _auto_commit("auto_cvc_cleared", tmp_path, monkeypatch, ownership=lambda current: None)
    assert out["success"] is True and values == _FILLED and events.count("commit") == 2
    out, values, events = _auto_commit("auto_cvc_cleared", tmp_path, monkeypatch,
                                       ownership=lambda current: (_ for _ in ()).throw(RuntimeError("control down")))
    assert out["error_type"] == "payment_browser_changed" and events.count("commit") == 1  # cannot answer: a stop


def test_the_vaults_ownership_check_is_the_live_one_and_its_stop_has_a_fixed_text(monkeypatch):
    from types import SimpleNamespace

    from tools import browser_vault_payment as bvp

    seen = {}

    class Supervisor:
        def commit_payment(self, inspected, fills, **kw):
            seen.update(kw)
            return {"success": True}

    refusals = [{"success": False, "error_type": "human_has_control", "error": "x"}, None]
    monkeypatch.setattr(bvp, "_ownership_refusal", lambda vault, task_id, supervisor, current, lease:
                        (seen.update(args=(task_id, lease, current)) or refusals.pop(0)))
    bvp._auto_commit(SimpleNamespace(), Supervisor(), "inspection", [], False, {}, "task-1", "lease-1")
    assert seen["ownership"]("fresh") == "human_has_control" and seen["args"] == ("task-1", "lease-1", "fresh")
    assert seen["ownership"]("fresh") is None
    for error_type in ("human_has_control", "payment_browser_changed"):
        out = {"success": False, "error_type": error_type, "partially_filled": True}
        bvp._commit_text(out)
        assert out["error"] == bvp._PARTIAL_STOPPED
        out = {"success": False, "error_type": error_type}
        bvp._commit_text(out)
        assert out["error"] == bvp._BROWSER_CHANGED


def test_an_arming_that_timed_out_leaves_the_inspection_unarmed(monkeypatch):
    """F12 (peer P3-8): the caller's view is authoritative; a timeout after the flag was set disarms."""
    class Supervisor(sp.PaymentSupervisionMixin):
        _loop = None

        async def _remember_roles(self, i, earlier):
            return None

        async def _release_payment_documents(self, i):
            pass

    sup = Supervisor()
    i = _reading(_APPROVED, owner=sup)
    i.auto = False

    def schedule(coro, loop, timeout):  # the arming got through, then the wait timed out
        asyncio.run(coro)
        assert i.auto is True
        raise TimeoutError("arming timed out")

    monkeypatch.setattr("tools.browser_supervisor._schedule", schedule)
    assert sup.arm_payment_auto(i) is False
    assert i.auto is False and i.approval is None


# -- Round 3 (r2 final review: G1-G6) --

def test_only_the_armed_fills_adoption_keeps_the_approved_total(monkeypatch):
    """G5 (peer P3-3): the vault's ``adopted`` hook records a continued reading as an adoption (the total stays); the
    vault's own record after a claim is the base one."""
    from tools import browser_vault_payment as bvp

    seen, recorded = {}, []

    class Supervisor:
        def commit_payment(self, inspected, fills, **kw):
            seen.update(kw)
            return {"success": True}

    monkeypatch.setattr("tools.browser_payment_done.record_payment",
                        lambda supervisor, inspected, **kw: recorded.append((inspected, kw)))
    bvp._auto_commit(SimpleNamespace(_is_managed=lambda: True), Supervisor(), "inspection", [], False, {}, "t", "l")
    seen["adopted"]("fresh")
    assert recorded == [("fresh", {"adopted": True})]


def test_an_arming_that_finishes_after_the_caller_gave_up_never_arms(monkeypatch):
    """G6 (peer P3-4): the caller timed out and runs the base fill; the arming coroutine, still on the supervisor's
    loop, finishes later. It must not set the flag the caller already cleared."""
    class Supervisor(sp.PaymentSupervisionMixin):
        _loop = None

        async def _remember_roles(self, i, earlier):
            return None

    sup = Supervisor()
    i = _reading(_APPROVED, owner=sup)
    i.auto = False
    pending = []

    def schedule(coro, loop, timeout):  # the wait times out before the arming ran at all
        pending.append(coro)
        raise TimeoutError("arming timed out")

    monkeypatch.setattr("tools.browser_supervisor._schedule", schedule)
    assert sup.arm_payment_auto(i) is False and i.auto is False
    assert asyncio.run(pending[0]) is False  # the late finish
    assert i.auto is False and i.approval is None


def test_a_card_document_once_seen_card_free_may_not_become_card_bearing_again(monkeypatch):
    """G1 (Codex P1, F2 partial): approved card document A; the card form moves to B (same path) and A, now holding
    promo/address controls, is read card-free; then those controls are re-described as the card fields and the form
    moves back to A. A's card-free reading is part of the approval's history: refused, nothing continues on it."""
    monkeypatch.setattr(spa, "_REINSPECT_POLL_SECONDS", 0)
    monkeypatch.setattr(spa, "_REINSPECT_SETTLE_SECONDS", 0)
    on_a = [(MERCHANT, ("cc-exp",)), (PSP, ("cc-number", "cc-csc"), "a")]
    on_b = [(MERCHANT, ("cc-exp",)), (PSP, ("cc-number", "cc-csc"), "b")]
    sup = _Loop([lambda p: _reading(on_b, operation="on-b", approval=p.approval, free=[(PSP, "a")])])
    prior = _reading(on_a, operation="prior")
    prior.approval = spa._approval_facts(prior)
    moved, refused = asyncio.run(sup._reinspect(prior, time.monotonic() + 5, 5))
    assert refused == "" and moved.operation_id == "on-b"  # a re-render onto a sibling at the approved path: continued
    sup.readings = [lambda p: _reading(on_a, operation="back-on-a", approval=p.approval, free=[(PSP, "b")])]
    back, refused = asyncio.run(sup._reinspect(moved, time.monotonic() + 5, 5))
    assert back is None and refused == "role_changed"
    assert ("a", "La") in prior.approval["free"] and ("a", "La") in prior.approval["documents"]
    # a reloaded A (another loader: a new document, no element of the old one in it) is inside the binding
    def reloaded(p):
        fresh = _reading(on_a, operation="reloaded-a", approval=p.approval)
        return replace(fresh, tree=tuple((r[0], r[1] + "-2", *r[2:]) if r[0] == "a" else r for r in fresh.tree))

    sup.readings = [reloaded]
    again, refused = asyncio.run(sup._reinspect(moved, time.monotonic() + 5, 5))
    assert refused == "" and again.operation_id == "reloaded-a"


def test_a_card_free_absence_witness_records_empty_roles_and_a_moved_one_is_refused():
    """G1: the discovery pass keeps card-free documents as absence witnesses; their exposed controls get the empty
    role, and one that held a card role before is a changed role. A witness that cannot answer: the free set holds."""
    calls = []

    class Supervisor(sp.PaymentSupervisionMixin):
        def __init__(self, witness):
            self.witness = witness

        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            calls.append((params["objectId"], params["arguments"][1]["value"]))
            if params["objectId"] == "o-free":
                if isinstance(self.witness, Exception):
                    raise self.witness
                return {"result": {"result": {"value": self.witness}}}
            return {"result": {"result": {"value": {"known": False, "moved": False}}}}

    i = _reading(_APPROVED, absence=(("s-free", "o-free"),))
    assert asyncio.run(Supervisor({"known": False, "moved": False})._remember_roles(i, frozenset())) is None
    assert ("o-free", {}) in calls
    assert asyncio.run(Supervisor({"known": True, "moved": True})._remember_roles(i, frozenset())) == "role_changed"
    assert asyncio.run(Supervisor(RuntimeError("frame gone"))._remember_roles(i, frozenset())) is None


@pytest.mark.parametrize("scenario, parent", [("auto_remounted_covered", False), ("auto_remounted", True)])
def test_a_reading_adopted_before_the_card_read_is_checked_like_a_later_generation(scenario, parent, tmp_path,
                                                                                    monkeypatch):
    """G2 (Codex P2, peer P3-1, F4 partial): the form re-mounted while the approval was open; the vault's
    ``_approved_page`` re-inspects and adopts the new reading before the card read, so the commit's first generation
    writes fields no inspection shown to the owner saw. They get the exposure/hit test and, in a frame, the paced
    owner-chain check, as a generation after a re-inspection does."""
    from tools import browser_vault_payment as bvp
    from tools.browser_vault_payment import _document_fills

    js = _NodeClosure(scenario, tmp_path, _SCENARIOS)

    class Sync(_AutoSupervisor):
        def payment_is_current(self, i):
            return False  # the pinned elements are gone

        def reinspect_payment(self, i):
            return asyncio.run(self._reinspect(i, time.monotonic() + 5, 5))

        def commit_payment(self, inspected, fills, strict=False, refill=None, adopted=None, ownership=None):
            return asyncio.run(self._commit_payment(inspected, fills, None, strict, False, refill, adopted, ownership))

    try:
        sup = Sync(js)
        doc = PaymentDocument("card", "s", "o-card", PSP, sp._card_controls(js.call("describe")),
                              clock_anchor=time.monotonic())
        tree = (("card", "L", PSP + "/card", PSP, "top" if parent else ""),)
        i = PaymentInspection("op", "s", "tab", MERCHANT, (doc,), tree, time.monotonic() + 60, owner=sup,
                              approval_id="op")
        assert asyncio.run(sup._arm_payment_auto(i)) is True
        js.call("approve")
        monkeypatch.setattr(sp, "_SETTLE_SECONDS", 0)
        monkeypatch.setattr(bvp, "_ownership_refusal", lambda *a: None)
        monkeypatch.setattr(bvp, "_page_refusal", lambda *a: None)
        vault = SimpleNamespace(_is_managed=lambda: False)
        inspected, refreshed, refusal = bvp._approved_page(vault, "t", sup, i, "l", False, None, True)
        assert refusal is None and refreshed == 1 and inspected is not i
        out = bvp._commit(vault, sup, inspected, _document_fills(inspected, _SYNTHETIC), False, _SYNTHETIC, False,
                          True, refreshed, "t", "l")
        values = js.call("values")
    finally:
        js.close()
    if parent:  # uncovered, in a frame: written, each field after its owner-chain check from the parents
        assert out["success"] is True and values["exp2"] == "07/35", out
        assert sup.events.count("owner_check") == 3, sup.events
    else:  # the covered replacement is never written
        assert out["success"] is False and out["error_type"] == "payment_fields_changed", out
        assert out["fill_check"]["reason"] == "hit_test" and out["fill_check"]["token"] == "cc-exp", out
        assert values["exp2"] == "" and values["num2"] == "", values  # the covered field, and the number after it
