"""Track B: owner-approved card fill on unreviewed hosted payment forms (design v2 §4, v1 §3/§9).

No browser and no real card: fake supervisors and fake CDP for the Python checks, Node for the page-side
closures (_EXPOSED, the discovery _INSPECT, _AMOUNT_WITNESS). Synthetic card values only.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest

from agent.vault_login_classifier import LoginControl, classify_checkout_control
from agent.vault_payment_policy import PaymentDestinationError, PaymentPolicyError
from tools import browser_payment_orphan as orphan
from tools import browser_supervisor_payment as sp
from tools import browser_supervisor_payment_closure as closure
from tools import browser_use_cli
from tools import browser_vault_payment as bvp
from tools.browser_supervisor_payment import PaymentDocument, PaymentInspection
from tools.browser_supervisor_payment_stop import strict_then_shown

MERCHANT = "https://shop.example"
KPS = "https://kps.example"  # synthetic unreviewed hosted form (secure.kps-payment.de shape)
AD = "https://ads.example"
WRAPPER = "https://wrapper.example"  # an unknown checkout page around the form
STRIPE = "https://js.stripe.com"
WORLDPAY = "https://payments.worldpay.com"  # reviewed on /app/hpp/ only
CARD = {"card_number": "4242424242424242", "exp_month": "07", "exp_year": "2035", "cvc": "837",
        "cardholder_name": "Ada Lovelace"}
MARKERS = ("4242424242424242", "4242 4242 4242 4242", "837")
# browser control's lock record of a slot with no lock and no ended row (control-v1 Hermes.paymentSurfaceOwner)
UNLOCKED = {"locked": False, "native_connected": False, "claimed_at": 0, "ended": [], "own": False,
            "presses": 0, "known": True, "ordered": False, "settled": False, "human_had": False, "asks": False,
            "closes": 0}
CART = {"items": [{"description": "Adult ticket, row 6", "quantity": 2}], "total": "22.66", "currency": "EUR"}


def _controls(*tokens):
    return tuple(classify_checkout_control(LoginControl.from_dict({"index": n, "autocomplete": t}))
                 for n, t in enumerate(tokens))


def _candidate(origin, *tokens, frame="f"):
    return (f"{frame}-{origin}", f"s-{frame}", f"o-{frame}", origin, _controls(*tokens))


def _desc(index, autocomplete, **extra):
    """A complete discovery descriptor (describeOne's exact shape)."""
    return {"index": index, "autocomplete": autocomplete, "name": f"f{index} ", "label": " ", "type": "text",
            "formIndex": None, "maxLength": None, **extra}


def _rows(*frames):
    return {r[0]: r for r in (("m", "", MERCHANT + "/checkout", MERCHANT, ""), *frames)}


# ---------------------------------------------------------------------------------------------- B1 admission

_KPS_URL = KPS + "/customer/wallet/pc/WalletInput.jsp?t=x"


@pytest.mark.parametrize("frames, target, review", [
    ((("k", "", _KPS_URL, KPS, "m"),), "k", "unreviewed"),
    ((("k", "", KPS + "/outer", KPS, "m"), ("i", "", _KPS_URL, KPS, "k")), "i", "unreviewed"),  # nested once
    ((("k", "", "http://kps.example/x", "http://kps.example", "m"),), "k", ""),
    ((("k", "", "https://kps.example/x", "null", "m"),), "k", ""),
    ((("k", "", "about:blank", KPS, "m"),), "k", ""),
    ((("k", "", "about:srcdoc", KPS, "m"),), "k", ""),
    ((("a", "", AD + "/slot", AD, "m"), ("k", "", _KPS_URL, KPS, "a")), "k", "unreviewed"),  # inside an unknown page
    ((("a", "", "http://ads.example/slot", "http://ads.example", "m"), ("k", "", _KPS_URL, KPS, "a")), "k", ""),
    ((("a", "", "about:blank", AD, "m"), ("k", "", _KPS_URL, KPS, "a")), "k", ""),  # above it: no HTTPS page
    ((("b", "", "about:blank", MERCHANT, "m"), ("k", "", _KPS_URL, KPS, "b")), "k", "unreviewed"),  # the shop's own
    ((("p", "", "https://www.paypal.com/smart/buttons", "https://www.paypal.com", "m"),), "p", "unreviewed"),  # off
    ((("p", "", "https://secure.pay1.de/x", "https://secure.pay1.de", "m"),), "p", "unreviewed"),
    ((("c", "", "https://www.computop-paygate.com/x", "https://www.computop-paygate.com", "m"),), "c",
     "unreviewed"),
    ((("k", "", "https://kps.example:443/x", "https://kps.example:443", "m"),), "k", ""),
    ((("k", "", "https://KPS.example/x", "https://KPS.example", "m"),), "k", ""),
    ((("k1", "", KPS + "/1", KPS, "m"), ("k2", "", KPS + "/2", KPS, "k1"), ("k3", "", KPS + "/3", KPS, "k2"),
      ("k4", "", KPS + "/4", KPS, "k3")), "k4", ""),  # depth 4
    ((("k1", "", KPS + "/1", KPS, "m"), ("k2", "", KPS + "/2", KPS, "k1"), ("k3", "", KPS + "/3", KPS, "k2")),
     "k3", "unreviewed"),  # depth 3
    ((), "m", "reviewed"),  # the shop's own page
    ((("s", "", STRIPE + "/v3/x", STRIPE, "m"),), "s", "reviewed"),
    ((("w", "", WORLDPAY + "/app/hpp/1", WORLDPAY, "m"),), "w", "reviewed"),
    ((("w", "", WORLDPAY + "/other", WORLDPAY, "m"),), "w", "unreviewed"),  # the same origin, off its reviewed path
    ((("a", "", AD + "/slot", AD, "m"), ("s", "", STRIPE + "/v3/x", STRIPE, "a")), "s", "unreviewed"),  # misplaced
])
def test_frame_review_judges_each_document_and_never_raises(frames, target, review):
    rows = _rows(*frames)
    assert sp.frame_review(rows[target], rows, MERCHANT, (STRIPE, WORLDPAY)) == review


def test_a_top_page_on_a_providers_origin_is_judged_by_its_path_like_a_frame():
    for path, review in (("/app/hpp/1", "reviewed"), ("/pay/x", "unreviewed")):
        top = ("m", "", WORLDPAY + path, WORLDPAY, "")
        assert sp.frame_review(top, {"m": top}, WORLDPAY, (WORLDPAY,)) == review


# ---------------------------------------------------------------------- one-origin rule and typed ambiguity

_KPS_SET = ("cc-name", "cc-number", "cc-csc", "cc-exp-month", "cc-exp-year")


def test_one_unreviewed_document_or_five_split_documents_are_accepted():
    assert len(sp._discovery_documents([_candidate(KPS, *_KPS_SET)], MERCHANT, frozenset({KPS}), 1)) == 1
    split = [_candidate(KPS, t, frame=t) for t in _KPS_SET]
    assert len(sp._discovery_documents(split, MERCHANT, frozenset({KPS}), 5)) == 5


@pytest.mark.parametrize("candidates, error_type", [
    ([_candidate(KPS, t, frame=t) for t in _KPS_SET] + [_candidate(KPS, "postal-code", frame="zip")],
     "payment_fields_ambiguous"),  # 6 documents
    ([_candidate(KPS, "cc-number", "cc-csc", frame="a"), _candidate("https://other.example", "cc-exp", frame="b")],
     "payment_fields_ambiguous"),  # two unreviewed origins
    ([_candidate(KPS, "cc-number", "cc-csc", frame="a"), _candidate(STRIPE, "cc-exp", frame="b")],
     "payment_fields_ambiguous"),  # unreviewed plus a reviewed provider
    ([_candidate(MERCHANT, "cc-number", frame="m"), _candidate(KPS, "cc-number", "cc-csc", "cc-exp", frame="k")],
     "payment_fields_ambiguous"),  # cc-number twice
    ([_candidate(KPS, "cc-number", "cc-csc", "cc-exp", "cc-exp-month")], "payment_fields_ambiguous"),
    ([], "payment_fields_unsupported"),
    ([_candidate(KPS, "cc-number", "cc-exp")], "payment_fields_unsupported"),  # no CVC
])
def test_discovery_refusals_are_typed_and_carry_origins_and_tokens_only(candidates, error_type):
    with pytest.raises(PaymentDestinationError) as caught:
        sp._discovery_documents(candidates, MERCHANT, frozenset({KPS, "https://other.example"}), 3)
    exc = caught.value
    assert exc.error_type == error_type
    if error_type == "payment_fields_unsupported":
        assert exc.detail == {"unreviewed_frames_inspected": 3}  # a count: ad origins are never implied
    else:
        assert {r["origin"] for r in exc.detail["receiving_origins"]} == {c[3] for c in candidates}
        assert all(set(r) == {"origin", "reviewed", "fields"} for r in exc.detail["receiving_origins"])


# ------------------------------------------------------------------------------------- B3 traversal bounds

class _TreePage(sp.PaymentSupervisionMixin):
    def __init__(self, tree, targets=0):
        self.tree, self.targets, self.owner_probes = tree, targets, 0

    async def _cdp(self, method, params=None, session_id=None, timeout=None):
        if method == "Page.getFrameTree":
            return {"result": {"frameTree": self.tree}}
        if method == "Target.getTargets":
            return {"result": {"targetInfos": [{"type": "iframe", "targetId": f"t{n}"} for n in range(self.targets)]}}
        if method == "DOM.getFrameOwner":  # an unrelated target (another tab): no owner in this page
            self.owner_probes += 1
            return {"error": {"message": "Frame with the given id was not found."}}
        raise AssertionError(method)


def _frame(fid, children=()):
    return {"frame": {"id": fid, "url": MERCHANT + "/" + fid, "securityOrigin": MERCHANT},
            "childFrames": list(children)}


def _chain(depth):
    node = _frame(f"d{depth}")
    for n in range(depth - 1, -1, -1):
        node = _frame(f"d{n}", [node])
    return node


@pytest.mark.parametrize("tree, too_large", [
    (_frame("top", [_frame(f"c{n}") for n in range(63)]), False),  # 64 frames
    (_frame("top", [_frame(f"c{n}") for n in range(70)]), True),  # 71 same-process frames
    (_chain(8), False),
    (_chain(9), True),
])
def test_the_frame_walk_is_bounded_while_it_walks(tree, too_large):
    page = _TreePage(tree)
    if too_large:
        with pytest.raises(PaymentDestinationError) as caught:
            asyncio.run(page._payment_tree("page"))
        assert caught.value.error_type == "payment_page_too_large"
    else:
        assert asyncio.run(page._payment_tree("page"))[0][0] in ("top", "d0")


def test_the_oopif_owner_search_is_bounded_before_it_walks():
    """Codex B r1 #9: too many iframe targets refuse before any probe; unrelated targets cost one probe per
    (target, session), not one per frame and round."""
    with pytest.raises(PaymentDestinationError) as caught:
        asyncio.run(_TreePage(_frame("top"), targets=sp._MAX_IFRAME_TARGETS + 1)._payment_tree("page"))
    assert caught.value.error_type == "payment_page_too_large"
    page = _TreePage(_frame("top", [_frame(f"c{n}") for n in range(20)]), targets=100)
    assert len(asyncio.run(page._payment_tree("page"))) == 21
    assert page.owner_probes == 100


def test_an_overflowing_or_oversized_description_is_page_too_large():
    for raw in ({"overflow": True}, [{"index": n, "label": "x" * 200} for n in range(2000)]):
        with pytest.raises(PaymentDestinationError) as caught:
            sp._bounded_description(raw)
        assert caught.value.error_type == "payment_page_too_large"
    assert sp._bounded_description([_desc(0, "cc-number")]) == [_desc(0, "cc-number")]


_MONTHS = {"type": "select", "options": [["07", "07", False]]}


@pytest.mark.parametrize("raw, error_type", [
    ([{}], "payment_page_unverifiable"),  # an empty row is no card-free document
    ([{k: v for k, v in _desc(0, "cc-number").items() if k != "index"}], "payment_page_unverifiable"),
    ([_desc(True, "cc-number")], "payment_page_unverifiable"),  # a bool is not an index
    ([_desc(3, "email"), _desc(3, "cc-number")], "payment_page_unverifiable"),  # duplicate index
    ([_desc(4, "email"), _desc(2, "cc-number")], "payment_page_unverifiable"),  # out of document order
    ([_desc(300, "cc-number")], "payment_page_unverifiable"),  # outside the element limit
    ([_desc(0, "cc-number", rendered=True)], "payment_page_unverifiable"),  # an extra key
    ([_desc(0, "cc-number", options=[])], "payment_page_unverifiable"),  # options on a text input
    ([_desc(0, "cc-exp-month", type="select")], "payment_page_unverifiable"),  # a select without its options
    ([_desc(0, "cc-number", maxLength="19")], "payment_page_unverifiable"),
    ({"unknown": True}, "payment_page_unverifiable"),  # a field whose exposure the closure cannot judge
    (None, "payment_page_unverifiable"),
    ([_desc(n, "off") for n in range(301)], "payment_page_too_large"),  # more rows than the closure may return
])
def test_a_malformed_discovery_description_is_refused_typed(raw, error_type):
    """Codex B r1 #5: validated before classification, absence scans included."""
    with pytest.raises(PaymentDestinationError) as caught:
        sp._bounded_description(raw)
    assert caught.value.error_type == error_type
    assert sp._bounded_description([_desc(0, "cc-exp-month", **_MONTHS)])  # a complete select row passes


# ---------------------------------------------------------------------------- page-side closures under Node

def _node(script: str) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for the page-side closures")
    run = subprocess.run([node], input=script, text=True, capture_output=True, timeout=10, check=False)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


# A minimal DOM: each element has a rect, computed-style overrides and a parent; html/body span the page.
_DOM = r"""
const STYLE = {visibility: 'visible', clip: 'auto', opacity: '1', overflowX: 'visible', overflowY: 'visible',
               clipPath: 'none', pointerEvents: 'auto'};
const win = {scrollX: 0, scrollY: 0, innerWidth: 1000, innerHeight: 800,
             getComputedStyle: n => Object.assign({}, STYLE, n.css || {})};
const getComputedStyle = win.getComputedStyle;
const document = {defaultView: win, forms: []};
const R = (l, t, w, h) => ({left: l, top: t, right: l + w, bottom: t + h, width: w, height: h});
const node = (rect, css, parent, extra) => Object.assign({isConnected: true, assignedSlot: null, parentNode: null,
  namespaceURI: 'http://www.w3.org/1999/xhtml', ownerDocument: document, css: css || {}, parentElement: parent || null, getBoundingClientRect: () => rect,
  getClientRects: () => rect.width > 0 ? [rect] : [], getRootNode: () => document}, extra || {});
const html = node(R(0, 0, 1000, 9000), {}, null, {scrollWidth: 1000, scrollHeight: 9000});
const body = node(R(0, 0, 1000, 9000), {}, html, {scrollWidth: 1000, scrollHeight: 9000});
document.documentElement = html; document.body = body;
let hit = null;
document.elementFromPoint = () => hit;
"""

_EXPOSED_HARNESS = _DOM + r"""
const EXPOSED = __EXPOSED__;
const spec = __CASE__;
const wrap = node(R(...spec.wrap), spec.wrapCss, body);
const el = node(R(...spec.rect), spec.css, wrap);
let lab = null, child = null;
if (spec.label) {
  const L = spec.label, box = L.box ? node(R(...L.box.rect), L.box.css, wrap) : wrap;
  lab = node(R(...L.rect), L.css, box, {textContent: L.text, innerText: 'inner' in L ? L.inner : L.text,
    contains: n => n === lab || n === child});
  child = node(R(...L.rect), {}, lab);
  el.labels = [lab];
}
const within = (r, x, y) => x >= r.left && x < r.right && y >= r.top && y < r.bottom;
// The label is drawn over the field (it is later and positioned): its own rectangle is hit first.
document.elementFromPoint = (x, y) => lab && within(lab.getBoundingClientRect(), x, y) ?
  (spec.label.covered ? body : spec.label.hitChild ? child : lab) : spec.covered ? body : el;
process.stdout.write(JSON.stringify({exposed: EXPOSED(el), drawn: (__DRAWN__)(el, EXPOSED, spec.ours)}));
"""


_DRAWN_LABEL = {"rect": [108, 105, 60, 20], "css": {}, "text": "CVV/CVC"}
_DRAWN_CASE = {"rect": [100, 100, 200, 30], "wrap": [0, 0, 1000, 600], "css": {"opacity": "0"}, "label": _DRAWN_LABEL}


@pytest.mark.parametrize("case, exposed", [
    ({"rect": [100, 100, 200, 30], "wrap": [0, 0, 1000, 600]}, True),
    ({"rect": [100, 100, 200, 30], "wrap": [0, 0, 50, 50], "wrapCss": {"overflowX": "hidden", "overflowY": "hidden"}},
     False),  # clipped away by an ancestor
    ({"rect": [100, 100, 200, 30], "wrap": [0, 0, 1000, 600], "covered": True}, False),  # an overlay at its centre
    ({"rect": [-9999, 100, 200, 30], "wrap": [0, 0, 1000, 600]}, False),  # fixed offscreen
    ({"rect": [100, 100, 200, 30], "wrap": [0, 0, 1000, 600], "wrapCss": {"opacity": "0"}}, False),  # transparent
    ({"rect": [100, 100, 1, 1], "wrap": [0, 0, 1000, 600]}, False),  # 1 px honeypot
    ({"rect": [100, 100, 200, 30], "wrap": [0, 0, 1000, 600], "css": {"clip": "rect(0px, 0px, 0px, 0px)"}}, False),
    ({"rect": [100, 1500, 200, 30], "wrap": [0, 0, 1000, 2000], "covered": True}, True),  # below the fold: deferred
    ({"rect": [100, 9500, 200, 30], "wrap": [0, 0, 1000, 9900]}, False),  # below the end of the page
    # Codex B r1 #7: clip paths. A fully inset copy below the fold is hidden; a shape Hermes cannot judge is
    # unknown (null) there, and in the viewport the hit test (which honours clipping) decides.
    ({"rect": [100, 1500, 200, 30], "wrap": [0, 0, 1000, 2000], "css": {"clipPath": "inset(100%)"}}, False),
    ({"rect": [100, 1500, 200, 30], "wrap": [0, 0, 1000, 2000], "wrapCss": {"clipPath": "inset(0px 0px 100% 0px)"}},
     False),
    ({"rect": [100, 1500, 200, 30], "wrap": [0, 0, 1000, 2000], "css": {"clipPath": "polygon(0 0, 0 0, 0 0)"}},
     None),
    ({"rect": [100, 1500, 200, 30], "wrap": [0, 0, 1000, 2000], "wrapCss": {"clip": "rect(0px, 0px, 0px, 0px)"}},
     None),
    ({"rect": [100, 100, 200, 30], "wrap": [0, 0, 1000, 600], "css": {"clipPath": "polygon(0 0, 0 0, 0 0)"},
      "covered": True}, False),
    ({"rect": [100, 100, 200, 30], "wrap": [0, 0, 1000, 600], "css": {"clipPath": "inset(0px round 8px)"}}, True),
    # Codex B r2 #4: below the fold, a 10x10 copy inside the corner a rounded inset cuts away: unknown, not exposed.
    ({"rect": [2, 1502, 10, 10], "wrap": [0, 1500, 200, 200], "wrapCss": {"clipPath": "inset(0px round 100px)"}},
     None),
    # 12-05 Adyen: an absolute input escapes a static clipping parent only when the parent's every containing-block
    # property is known inert (test_strict_exposure_follows_containing_block_clipping_in_a_real_layout); a style
    # that does not report them (here: none of them) keeps the clip.
    ({"rect": [100, 100, 200, 30], "wrap": [100, 100, 200, 0], "css": {"position": "absolute"},
      "wrapCss": {"position": "static", "overflowX": "hidden", "overflowY": "hidden"}}, False),
    # dlz (12-16): a field the page draws itself (``_DRAWN``): transparent by its own opacity, named by a shown label
    # with text. Shown; covered, in a transparent box, off the page, unlabelled or with a hidden or empty label: not.
    ({**_DRAWN_CASE}, True),
    ({**_DRAWN_CASE, "covered": True}, False),
    ({**_DRAWN_CASE, "wrapCss": {"opacity": "0"}}, False),
    ({**_DRAWN_CASE, "rect": [-9999, 100, 200, 30]}, False),
    ({**_DRAWN_CASE, "rect": [100, 9500, 200, 30], "wrap": [0, 0, 1000, 9900]}, False),
    ({**_DRAWN_CASE, "label": None}, False),
    ({**_DRAWN_CASE, "label": {**_DRAWN_LABEL, "css": {"visibility": "hidden"}}}, False),
    ({**_DRAWN_CASE, "label": {**_DRAWN_LABEL, "css": {"opacity": "0"}}}, False),
    ({**_DRAWN_CASE, "label": {**_DRAWN_LABEL, "rect": [100, 80, 0, 0]}}, False),
    ({**_DRAWN_CASE, "label": {**_DRAWN_LABEL, "text": " "}}, False),
    # the label must be shown as the field is, and its text must be what is rendered (``innerText``)
    ({**_DRAWN_CASE, "label": {**_DRAWN_LABEL, "css": {"clipPath": "inset(100%)"}}}, False),
    ({**_DRAWN_CASE, "label": {**_DRAWN_LABEL, "box": {"rect": [108, 105, 0, 0],
                                                        "css": {"overflowX": "hidden", "overflowY": "hidden"}}}}, False),
    ({**_DRAWN_CASE, "label": {**_DRAWN_LABEL, "rect": [-9999, 105, 60, 20]}}, False),
    ({**_DRAWN_CASE, "label": {**_DRAWN_LABEL, "covered": True}}, False),  # another element at the label's centre
    ({**_DRAWN_CASE, "label": {**_DRAWN_LABEL, "inner": ""}}, False),  # text only in a display:none child
    ({**_DRAWN_CASE, "label": {**_DRAWN_LABEL, "hitChild": True}}, True),  # a descendant of the label takes the hit
    # below the fold its hit test is left to the per-setter check, as for any field
    ({**_DRAWN_CASE, "rect": [100, 1500, 200, 30], "wrap": [0, 0, 1000, 2000], "covered": True}, True),
])
def test_exposure_predicate_table(case, exposed):
    assert _exposure(case)["exposed"] is exposed


def _exposure(case):
    case = {"wrapCss": {}, "css": {}, "covered": False, **case}
    script = (_EXPOSED_HARNESS.replace("__EXPOSED__", sp._EXPOSED).replace("__DRAWN__", closure._DRAWN)
              .replace("__CASE__", json.dumps(case)))
    return _node(script)


@pytest.mark.parametrize("case, drawn", [
    (_DRAWN_CASE, True),
    ({**_DRAWN_CASE, "covered": True}, False),  # the reviewed path's only hit test of the field
    ({**_DRAWN_CASE, "label": {**_DRAWN_LABEL, "covered": True}}, False),
    ({**_DRAWN_CASE, "label": {**_DRAWN_LABEL, "inner": ""}}, False),
    ({**_DRAWN_CASE, "css": {}}, False),  # an opaque field is no drawn field
    # dlz (12-16): written by the commit and still holding that value (``ours``): the page's digit layer may paint
    # over the floated label; the label needs its text, the field every check of its own.
    ({**_DRAWN_CASE, "ours": True, "label": {**_DRAWN_LABEL, "covered": True}}, True),
    ({**_DRAWN_CASE, "ours": 1, "label": {**_DRAWN_LABEL, "covered": True}}, False),  # the literal true only
    ({**_DRAWN_CASE, "ours": True, "label": {**_DRAWN_LABEL, "inner": ""}}, False),
    ({**_DRAWN_CASE, "ours": True, "label": None}, False),
    ({**_DRAWN_CASE, "ours": True, "covered": True}, False),
    ({**_DRAWN_CASE, "ours": True, "wrapCss": {"opacity": "0"}}, False),
    ({**_DRAWN_CASE, "ours": True, "rect": [-9999, 100, 200, 30]}, False),
])
def test_the_drawn_predicate_alone_checks_the_hit_at_the_centre_and_the_label(case, drawn):
    """``_DRAWN`` on its own, as the reviewed pass calls it (``__EXPOSED__`` is null there): its own hit test and its
    label's exposure decide, not ``_EXPOSED``'s test of the field. A field the commit wrote keeps its own checks and a
    label with text, without the label's hit test."""
    assert _exposure(case)["drawn"] is drawn


_INSPECT_HARNESS = _DOM + r"""
let mono = 1000;
const performance = {now: () => mono};
class HTMLInputElement { get value() { return this._v; } set value(v) { this._v = v; } }
class HTMLSelectElement { get value() { return ''; } set value(v) {} }
class Event {} class InputEvent extends Event {} class FocusEvent extends Event {}
const location = {href: 'https://kps.example/customer/wallet/pc/WalletInput.jsp'};
const spec = __CASE__;
const shown = node(R(0, 0, 1000, 9000), {}, body);
const transparent = node(R(0, 0, 1000, 9000), spec.altCss || {opacity: '0'}, body);
const inputs = [], labs = [];
spec.inputs.forEach(([token, alternate, extra], n) => {
  const x = extra || {}, rect = R(10, (alternate && spec.altTop || 10) + n * 25, 300, 20);
  const L = x.label, box = L && L.box ? node(R(...L.box), {overflowX: 'hidden', overflowY: 'hidden'}, shown) : shown;
  const lab = L ? node(R(...(L.rect || [320, rect.top, 60, 18])), L.css, box, {textContent: L.text,
    innerText: 'inner' in L ? L.inner : L.text, contains: n => n === lab}) : null;
  if (lab) { lab.covered = L.covered; labs.push(lab); }
  const labels = lab ? [lab] : null;
  const el = node(rect, x.css, alternate ? transparent : shown, {tagName: 'INPUT', autocomplete: token, name: 'f' + n,
    id: 'f' + n, labels, _v: x.value || '', placeholder: '', type: 'text', form: null, maxLength: 0, disabled: false,
    readOnly: false, tabIndex: 0, shadowRoot: null, getAttribute: () => null, hasAttribute: () => false,
    style: {setProperty() {}}, focus() {}, blur() {},
    // the page's layer of typed digits: a written CVC's label is painted over ('cover'), or its value replaced too
    dispatchEvent(ev) { if (lab && ev instanceof InputEvent && spec.layer && token === 'cc-csc') {
      lab.covered = true; if (spec.layer === 'replace') this._v = '999'; } }});
  Object.setPrototypeOf(el, HTMLInputElement.prototype);
  inputs.push(el);
});
document.querySelectorAll = () => inputs;
// The hit test answers with the label or the input under the point (the visible form's inputs; the alternate form is below).
const within = (r, x, y) => r.left <= x && x < r.right && r.top <= y && y <= r.bottom;
document.elementFromPoint = (x, y) => (lab => lab ? (lab.covered ? body : lab) : null)(
  labs.find(l => within(l.getBoundingClientRect(), x, y))) || inputs.find(e => (!spec.inputs[inputs.indexOf(e)][1] ||
  (spec.inputs[inputs.indexOf(e)][2] || {}).hittable) &&
  !(spec.inputs[inputs.indexOf(e)][2] || {}).covered &&
  e.getBoundingClientRect().top <= y && y <= e.getBoundingClientRect().bottom) || body;
const api = __INSPECT__;
const d = api.describe();
const before = api.valid();
if (spec.reveal) transparent.css = {};  // page code shows the alternate form after inspection
const commit = spec.fills ? api.commit(spec.fills, 60000) : null;
process.stdout.write(JSON.stringify({describe: Array.isArray(d) ? d.map(x => x.index) : d, before,
                                     valid: api.valid(), commit, retained: commit && api.retained()}));
"""


def _inspect(script_src, inputs, full=False, **spec):
    script = _INSPECT_HARNESS.replace("__INSPECT__", script_src).replace(
        "__CASE__", json.dumps({"inputs": inputs, **spec}))
    out = _node(script)
    return out if full else out["describe"]


def test_a_transparent_alternate_form_is_no_candidate_in_discovery():
    """B2: an opacity:0 copy of the card form is skipped before candidate counting, so the real form is the only
    candidate; the reviewed closure keeps today's behaviour."""
    inputs = [["cc-number", False], ["cc-csc", False], ["cc-exp", False],
              ["cc-number", True], ["cc-csc", True], ["cc-exp", True]]
    assert _inspect(sp._INSPECT_DISCOVERY, inputs) == [0, 1, 2]
    assert _inspect(sp._INSPECT, inputs) == [0, 1, 2, 3, 4, 5]


_DRAWN_CVC = {"css": {"opacity": "0"}, "label": {"css": {}, "text": "CVV/CVC"}}


def test_a_cvc_the_page_draws_under_its_shown_label_is_described_on_both_passes():
    """dlz (12-16): a CVC input transparent by its own opacity (the page shows the typed digits in a layer of its
    own) and named by a shown label: both closures describe it with the other card fields."""
    inputs = [["cc-number", False], ["cc-exp", False], ["cc-csc", False, _DRAWN_CVC]]
    assert _inspect(sp._INSPECT, inputs) == [0, 1, 2]
    assert _inspect(sp._INSPECT_DISCOVERY, inputs) == [0, 1, 2]


@pytest.mark.parametrize("cvc, alternate", [
    ({"css": {"opacity": "0"}}, False),  # no label
    ({**_DRAWN_CVC, "label": {"css": {"visibility": "hidden"}, "text": "CVV/CVC"}}, False),
    ({**_DRAWN_CVC, "label": {"css": {"opacity": "0"}, "text": "CVV/CVC"}}, False),
    ({**_DRAWN_CVC, "label": {"css": {}, "text": ""}}, False),
    # the label is shown the way the field is, and its text is what is rendered
    ({**_DRAWN_CVC, "label": {**_DRAWN_CVC["label"], "css": {"clipPath": "inset(100%)"}}}, False),
    ({**_DRAWN_CVC, "label": {**_DRAWN_CVC["label"], "box": [320, 10, 0, 0]}}, False),  # in a zero-size clipping box
    ({**_DRAWN_CVC, "label": {**_DRAWN_CVC["label"], "rect": [-9999, 10, 60, 18]}}, False),  # off the page
    ({**_DRAWN_CVC, "label": {**_DRAWN_CVC["label"], "covered": True}}, False),
    ({**_DRAWN_CVC, "label": {**_DRAWN_CVC["label"], "inner": ""}}, False),  # text only in a display:none child
    ({**_DRAWN_CVC, "covered": True}, False),  # another element at its centre
    # a value already in the field at inspection is the page's, never the commit's: the label is checked
    ({**_DRAWN_CVC, "value": "123", "label": {**_DRAWN_CVC["label"], "css": {"clipPath": "inset(100%)"}}}, False),
    (_DRAWN_CVC, True),  # inside a transparent box
    ({**_DRAWN_CVC, "hittable": True}, True),  # in a transparent box its shown label is outside of
])
def test_a_transparent_cvc_without_a_shown_label_or_reachable_centre_is_dropped(cvc, alternate):
    """Every other transparent CVC stays hidden on both passes, so the form has no CVC."""
    inputs = [["cc-number", False], ["cc-exp", False], ["cc-csc", alternate, cvc]]
    assert _inspect(sp._INSPECT, inputs) == [0, 1]
    assert _inspect(sp._INSPECT_DISCOVERY, inputs) == [0, 1]


@pytest.mark.parametrize("layer, success", [("cover", True), ("replace", False)])
def test_a_drawn_cvc_the_commit_wrote_is_not_judged_by_its_covered_label(layer, success):
    """dlz (12-16): the CVC is written before the card number; the page's digit layer then covers its label at the
    label's centre. The checks before the number's write and the retention check keep the CVC: the commit wrote it
    and it holds that value. A page that also replaced the value gets the label's hit test again: refused."""
    inputs = [["cc-number", False], ["cc-exp", False], ["cc-csc", False, _DRAWN_CVC]]
    fills = [{"index": n, "token": t, "value": v} for n, (t, v) in enumerate(
        [("cc-number", "4111111111111111"), ("cc-exp", "0735"), ("cc-csc", "123")])]
    out = _inspect(sp._INSPECT, inputs, full=True, fills=fills, layer=layer)
    assert out["commit"]["success"] is success, out
    if success:
        assert out["commit"]["filled_fields"] == 3 and out["retained"][2]["state"] == "held", out
    else:
        assert out["commit"]["error_type"] == "payment_fields_changed" and out["commit"]["filled_fields"] == 2, out


def test_revealing_a_hidden_duplicate_in_a_receiving_document_changes_it():
    """Codex B r1 #2: discovery binds the exposed set; the reviewed closure keeps today's valid()."""
    inputs = [["cc-number", False], ["cc-csc", False], ["cc-exp", False], ["cc-number", True]]
    out = _inspect(sp._INSPECT_DISCOVERY, inputs, full=True, reveal=True, altTop=1500)  # shown below the fold
    assert out["describe"] == [0, 1, 2] and out["before"] is True and out["valid"] is False
    assert _inspect(sp._INSPECT, inputs, full=True, reveal=True, altTop=1500)["valid"] is True


def test_a_field_with_an_unjudgeable_clip_makes_the_description_unknown():
    """Codex B r1 #7: a polygon-clipped copy below the fold is neither a candidate nor proven hidden."""
    inputs = [["cc-number", False], ["cc-csc", False], ["cc-exp", False], ["cc-number", True]]
    out = _inspect(sp._INSPECT_DISCOVERY, inputs, altCss={"clipPath": "polygon(0 0, 0 0, 0 0)"}, altTop=1500)
    assert out == {"unknown": True}
    assert _inspect(sp._INSPECT_DISCOVERY, inputs, altCss={"clipPath": "inset(100%)"}, altTop=1500) == [0, 1, 2]


def test_discovery_stops_at_300_fields():
    inputs = [["off", False]] * 301
    assert _inspect(sp._INSPECT_DISCOVERY, inputs) == {"overflow": True}
    assert len(_inspect(sp._INSPECT_DISCOVERY, inputs[:300])) == 300
    assert len(_inspect(sp._INSPECT, inputs)) == 301  # the reviewed path is unchanged


_WITNESS_HARNESS = r"""
const document = {body: {innerText: __TEXT__}};
const location = {href: 'https://shop.example/checkout'};
const w = (__WITNESS__)(__CENTS__, __CURRENCY__);
const before = w.valid();
const pin = w.pin();
document.body.innerText = __LATER__;
process.stdout.write(JSON.stringify({pin, before, after: w.valid()}));
"""


@pytest.mark.parametrize("text, cents, currency, state", [
    ("Total EUR 222.66; saving EUR 22.66", 2266, "EUR", "ambiguous"),
    ("-22,66 €", 2266, "EUR", "not_found"),
    ("CA$22.66", 2266, "USD", "not_found"),
    ("Gesamtbetrag 22,66 €", 2266, "EUR", "matched"),
    ("Zwischensumme 20,00 €\nGesamt 22,66 €", 2266, "EUR", "matched"),  # a subtotal is not a total keyword
    ("Order total: US$22.66", 2266, "USD", "matched"),
    ("2 Tickets 22,66\nSumme 23,00 €", 2266, "EUR", "not_found"),  # no currency next to the stated total
    ("122,66 €", 2266, "EUR", "not_found"),
    ("Gesamt 1.022,66 EUR", 102266, "EUR", "matched"),
    # Codex B r1 #6: the whole expression, sign and every unit, is read.
    ("Total -EUR 22.66", 2266, "EUR", "not_found"),
    ("Total € -22,66", 2266, "EUR", "not_found"),
    ("Total $22.66 CAD", 2266, "USD", "ambiguous"),
    ("VAT 22,66 €\nTotal 22,66 €", 2266, "EUR", "matched"),  # a word that is no currency code
    # Codex B r2 #3: no grammar. One unit per side, then 8 characters free of any other currency, sign, digit or
    # negative-marking bracket; anything else beside a total is unclear, never matched (a second amount right
    # after the total too, by its digits).
    ("Total 22,66 € (25,00 CHF)", 2266, "EUR", "not_found"),  # any bracket right of it (r4: no grammar)
    ("Total CAD $22.66", 2266, "USD", "ambiguous"),
    ("Total -EUR $22.66", 2266, "USD", "not_found"),
    ("Total 22.66 USD CAD", 2266, "USD", "ambiguous"),
    ("Total (EUR 22.66)", 2266, "EUR", "not_found"),
    ("Total (€22.66)", 2266, "EUR", "not_found"),
    ("Total 22.66\nTotal EUR 22.66", 2266, "EUR", "ambiguous"),  # a total without a unit is unclear
    ("Total: EUR 22.66 inkl. MwSt.", 2266, "EUR", "matched"),
    ("Gesamt (inkl. MwSt.) 22,66 €", 2266, "EUR", "matched"),  # a bracket that cannot mark a negative
    # Codex B r3 #3: a later total in a format not read, and a bracket opened far from the amount.
    ("Total EUR 22.66\nTotal EUR 100", 2266, "EUR", "ambiguous"),
    ("Total EUR 22.66\nTotal EUR 100.000", 2266, "EUR", "ambiguous"),
    ("Total (amount payable in EUR 22.66 including all applicable taxes)", 2266, "EUR", "not_found"),
    # Codex B r4 #2: only balanced ASCII '(...)' left of the amount is allowed; a mismatch or another bracket is not.
    ("Total (includes taxes] EUR 22.66", 2266, "EUR", "not_found"),
    ("Total 【EUR 22.66】", 2266, "EUR", "not_found"),
    ("Total [incl. VAT] EUR 22.66", 2266, "EUR", "not_found"),
    # dlz: a cashier's label in its own element (innerText: its own line), the amount alone on the next one;
    # the amount shown a second time (the Pay button) is no other total.
    ("Gesamtpreis\nEUR 1.234,56", 123456, "EUR", "matched"),
    ("Gesamtpreis\n\nEUR 1.234,56\nJetzt bezahlen EUR 1.234,56", 123456, "EUR", "matched"),
    ("Total:\n€22.66", 2266, "EUR", "matched"),
    ("Amount due\n22,66 €", 2266, "EUR", "matched"),
    ("You pay\nUS$22.66", 2266, "USD", "matched"),
    ("You pay EUR 22.66", 2266, "EUR", "matched"),
    # ... still fails closed: a changed total, a second differing labelled total, a total in an unrelated block (not
    # the next line with text, or not alone on it), a label line with digits, an amount without a unit
    ("Gesamtpreis\nEUR 1.234,57\nJetzt bezahlen EUR 1.234,56", 123456, "EUR", "ambiguous"),
    ("Gesamtpreis\nEUR 1.234,57", 123456, "EUR", "not_found"),
    ("Gesamtpreis\nEUR 22,66\nTotal\nEUR 24,66", 2266, "EUR", "ambiguous"),
    ("Total\nSee the details below\nEUR 22.66", 2266, "EUR", "ambiguous"),
    ("Total\nEUR 22.66 plus fees", 2266, "EUR", "ambiguous"),
    ("Total for 2 adults\nEUR 22.66", 2266, "EUR", "ambiguous"),
    ("Total\n22,66\nPay 22,66 €", 2266, "EUR", "ambiguous"),
    ("Total price of everything you have chosen so far\nEUR 22.66", 2266, "EUR", "ambiguous"),
])
def test_amount_witness_states(text, cents, currency, state):
    values = {"__TEXT__": json.dumps(text), "__LATER__": json.dumps(text), "__WITNESS__": sp._AMOUNT_WITNESS,
              "__CENTS__": str(cents), "__CURRENCY__": json.dumps(currency)}
    out = _node(re.sub("|".join(values), lambda m: values[m.group(0)], _WITNESS_HARNESS))
    assert out["pin"]["state"] == state and out["before"] is True and out["after"] is True


def test_an_unclear_labelled_total_on_any_document_blocks_matched():
    pins = [("merchant page", {"state": "matched", "labelled": [2266], "stated": 1, "unclear": False}),
            ("payment form", {"state": "ambiguous", "labelled": [], "stated": 1, "unclear": True})]
    assert sp._page_match(pins, 2266)[0] == "ambiguous"
    assert not sp._valid_pin({"state": "matched", "labelled": [2266], "stated": 1})  # unclear is required


def test_a_total_changed_after_inspection_invalidates_the_witness():
    values = {"__TEXT__": json.dumps("Gesamtbetrag 22,66 €"), "__LATER__": json.dumps("Gesamtbetrag 24,66 €"),
              "__WITNESS__": sp._AMOUNT_WITNESS, "__CENTS__": "2266", "__CURRENCY__": json.dumps("EUR")}
    out = _node(re.sub("|".join(values), lambda m: values[m.group(0)], _WITNESS_HARNESS))
    assert out["pin"]["state"] == "matched" and out["after"] is False


# ------------------------------------------------------------------------------------- B4 topology binding

_TREE = (("top", "L0", MERCHANT + "/checkout", MERCHANT, ""),
         ("ad", "L1", AD + "/slot?1", AD, "top"),
         ("kps", "L2", _KPS_URL, KPS, "top"))


class _Fresh(sp.PaymentSupervisionMixin):
    """The real _payment_is_current over a stubbed tree walk, exposure test and CDP answers. ``exposed``: frames that
    pass either visibility rule; ``shown`` (r8): frames only the shown rule passes (clipped away or covered)."""

    def __init__(self, current, exposed=(), scan=(), shown=()):
        self.current, self.exposed, self.scan, self.calls = current, set(exposed), list(scan), []
        self.shown = set(shown)
        self._state_lock, self._active, self._page_session_id = threading.Lock(), True, "page"

    async def _payment_tree(self, sid, child_sessions=None):
        return self.current

    async def _chain_judged(self, fid, by_id, child_sessions, page_sid, cache, rule):
        return fid in self.exposed or (rule != sp._EXPOSED and fid in self.shown)

    async def _cdp(self, method, params=None, session_id=None, timeout=None):
        fn = (params or {}).get("functionDeclaration", "")
        self.calls.append(fn[:40])
        if "this.valid()" in fn:
            return {"result": {"result": {"value": True}}}
        if "this.scan()" in fn:
            return {"result": {"result": {"value": self.scan}}}
        if fn in (sp._OWNERS_EXPOSED, sp._OWNERS_SHOWN):
            return {"result": {"result": {"value": [True] * (len(params["arguments"]))}}}
        raise AssertionError(method)


def _unreviewed_inspection(tree=_TREE, unreviewed=(KPS,)):
    doc = PaymentDocument("kps", "s-kps", "o-kps", KPS, _controls(*_KPS_SET))
    return PaymentInspection("f" * 32, "page", "target", MERCHANT, (doc,), tree, time.monotonic() + 60,
                             frame_owners={"top": ("page", [("kps", "owner-kps")])}, unreviewed_origins=unreviewed,
                             absence=(("page", "absent-top"),))


def _with(tree, fid, **change):
    keys = ("id", "loader", "url", "origin", "parent")
    return tuple(tuple(change.get(k, v) for k, v in zip(keys, r)) if r[0] == fid else r for r in tree)


def _fresh(sup, **kwargs):
    i = _unreviewed_inspection(**kwargs)
    i.owner = sup
    return asyncio.run(sup._payment_is_current(i))


@pytest.mark.parametrize("current, exposed, scan, fresh", [
    (_with(_TREE, "ad", loader="L9", url=AD + "/slot?2"), (), (), True),  # the ad navigates: the fill proceeds
    (_TREE + (("ad2", "L5", AD + "/x", AD, "top"),), {"ad2"}, (), True),  # a new ad frame
    (_TREE + (("k2", "L5", KPS + "/again", KPS, "top"),), {"k2"}, (), False),  # a new shown frame on the approved origin
    (_TREE + (("k2", "L5", KPS + "/again", KPS, "top"),), (), (), True),  # ... hidden: not a frame the user sees
    (_TREE + (("m2", "L5", "about:blank", MERCHANT, "top"),), {"m2"}, (), False),  # a new merchant frame, shown
    (_with(_TREE, "kps", loader="L7"), (), (), False),  # the card iframe swapped
    (_with(_TREE, "top", url=MERCHANT + "/other"), (), (), False),  # the top document navigated
    (_TREE, (), [_desc(3, "cc-number")], False),  # cc-number injected into the top document
    (_TREE, (), [_desc(3, "email")], True),  # an unrelated field: still card-free
    (_TREE, (), [{}], False),  # Codex B r1 #5: a malformed scan is not a card-free document
])
def test_unreviewed_freshness_binds_the_relevant_topology_only(current, exposed, scan, fresh):
    assert _fresh(_Fresh(current, exposed, scan)) is fresh


def test_a_new_shown_frame_of_the_approved_wrapper_withdraws_the_approval():
    tree = (_TREE[0], ("wrap", "LW", WRAPPER + "/checkout", WRAPPER, "top"), ("kps", "L2", _KPS_URL, KPS, "wrap"))
    more = (("modal", "L5", WRAPPER + "/modal", WRAPPER, "top"),)
    for exposed, fresh in ((set(), True), ({"modal"}, False)):
        i = _unreviewed_inspection(tree=tree)
        i.owner, i.absence_frames = _Fresh(tree + more, exposed=exposed), ("wrap",)
        i.frame_owners = {"top": ("page", [("wrap", "owner-wrap")]), "wrap": ("s-wrap", [("kps", "owner-kps")])}
        assert asyncio.run(i.owner._payment_is_current(i)) is fresh


def test_a_reviewed_inspection_keeps_exact_tree_equality_and_no_extra_calls():
    assert _fresh(_Fresh(_with(_TREE, "ad", loader="L9")), unreviewed=()) is False
    sup = _Fresh(_TREE)
    assert _fresh(sup, unreviewed=()) is True
    assert len(sup.calls) == 1  # one valid() per document; no scan, no owner pass


# ------------------------------------------------------------------------------- fill_payment, B5-B8 flows

def _kps_inspection(merchant_holder=False, page_match=("matched", "the merchant page and the payment form")):
    docs = [PaymentDocument("kps", "s-kps", "o-kps", KPS,
                            _controls(*(t for t in _KPS_SET if not (merchant_holder and t == "cc-name"))))]
    if merchant_holder:
        docs.insert(0, PaymentDocument("top", "page", "o-top", MERCHANT, _controls("cc-name")))
    return PaymentInspection("a" * 32, "page", "target", MERCHANT, tuple(docs), _TREE, time.monotonic() + 120,
                             unreviewed_origins=(KPS,), witnesses=(("page", "w-top"),), page_match=page_match,
                             merchant_match=page_match[0],  # approval-qol r4 C6: the merchant page's own check
                             cart=(2266, "EUR"), cart_pins=(("merchant page", json.dumps(
                                 {"labelled": [2266], "stated": 1, "state": "matched", "unclear": False})),))


@pytest.fixture
def flow(monkeypatch):
    """fill_payment on a managed lease: the reviewed pass refuses for coverage, the discovery pass returns a
    KPS-like inspection. Records every step; the switch is read through ``policy`` in order."""
    events, state = [], {"policy": [], "consent": "accept", "reason": "accepted", "cart_current": True,
                         "guard": (True, ""), "inspection": _kps_inspection(), "reviewed": None,
                         "bind": True}

    class Supervisor:
        def inspect_payment(self, merchant, *, bound_origins=(), frame_origins=(), unreviewed=False, cart=None,
                            **extra):
            events.append(("inspect", "discovery" if unreviewed else "reviewed", cart))
            state.setdefault("extra", []).append(extra)
            if not unreviewed:
                if state["reviewed"] is not None:
                    raise state["reviewed"]
                raise PaymentPolicyError("Missing, ambiguous or split payment documents")
            if state.get("discovery") is not None:
                raise state["discovery"]
            state["inspection"].owner = self
            return state["inspection"]

        def payment_is_current(self, i):
            events.append("current")
            return True

        def payment_cart_current(self, i):
            events.append("cart_current")
            return state["cart_current"]

        def commit_payment(self, i, fills, strict=False):
            events.append(("commit", strict, sorted((f["document"], f["token"]) for f in fills)))
            i.consumed = True
            return {"success": True, "filled_fields": len(fills), "retention_verified": True}

        def discard_payment(self, i):
            events.append("discard")

    sup = Supervisor()
    consent_calls = []

    def consent(message, description, **kwargs):
        consent_calls.append(kwargs)
        events.append("consent")
        kwargs["outcome"]["reason"] = state["reason"]
        return state["consent"]

    def policy():
        events.append("policy")
        return state["policy"].pop(0) if state["policy"] else (True, "g1", state.get("strict", False))

    def resolve(handle):
        events.append("resolve")
        return dict(CARD)

    monkeypatch.setattr("tools.browser_vault_tool._ensure_supervisor", lambda task_id: sup)
    monkeypatch.setattr("tools.browser_vault_tool._managed_supervisor", lambda task_id, admit=False: sup)
    monkeypatch.setattr("tools.browser_vault_tool._is_managed", lambda: True)
    monkeypatch.setattr(orphan, "read", lambda s: orphan.parse(dict(UNLOCKED)))  # no earlier payment on the slot
    monkeypatch.setattr("tools.browser_vault_tool._bot_desktop_browser_session", lambda task_id: False)
    monkeypatch.setattr(browser_use_cli, "vault_route", lambda task_id: {"lease": "l1", "token": "t1"})
    monkeypatch.setattr("tools.browser_control_route.set_capture_guard", lambda l, t: state["guard"])
    monkeypatch.setattr("tools.browser_payment_privacy.mark_payment_session", lambda *a, **k: events.append("mark"))
    monkeypatch.setattr("tools.browser_payment_surface.claim_payment_surface", lambda s, i: events.append("claim"))
    monkeypatch.setattr("tools.approval_prompt.request_elicitation_consent", consent)
    monkeypatch.setattr(bvp, "destination_policy", policy)
    monkeypatch.setattr("tools.browser_payment_surface.record_approved_total", lambda *a: state["bind"])
    monkeypatch.setattr("agent.redact.register_vault_redaction_value", lambda v: None)
    meta = SimpleNamespace(id="h", kind="payment", label="Synthetic Card", allowed_origins=(), origin=None,
                           payment_scope="confirmed_page", payment_frame_origins=())
    backend = SimpleNamespace(name="local", get_meta=lambda h: meta, resolve_secret=resolve)

    def run(**kwargs):
        raw = bvp.fill_payment(backend, meta, "task", **kwargs)
        assert not any(m in raw for m in MARKERS)
        return json.loads(raw)

    run.state, run.consent_calls = state, consent_calls
    return run, events


def _inspects(events):
    return [e[1] for e in events if isinstance(e, tuple) and e[0] == "inspect"]


def test_switch_off_keeps_the_reviewed_refusal_with_a_hint_and_no_discovery(flow):
    run, events = flow
    run.state["policy"] = [(False, "g0", False)]
    out = run(cart=CART, approve_origins=[KPS])
    assert out["error_type"] == "payment_policy_refused" and "vault.payment_destination_consent" in out["error"]
    assert _inspects(events) == ["reviewed"] and "consent" not in events and "resolve" not in events


def test_without_cart_and_origins_discovery_reports_destinations_and_reads_nothing(flow):
    run, events = flow
    raw_out = run()
    assert raw_out["error_type"] == "payment_destination_approval_required"
    assert raw_out["needs"] == ["cart", "approve_origins"] and raw_out["approval_origins"] == [KPS]
    assert raw_out["receiving"] == [{"origin": KPS, "reviewed": False, "fields": sorted(_KPS_SET)}]
    text = json.dumps(raw_out)
    assert "/customer" not in text and "?" not in text.replace(raw_out["error"], "") and "jsp" not in text
    assert _inspects(events) == ["reviewed", "discovery"] and "consent" not in events and "resolve" not in events
    assert events[-1] == "discard"


def test_an_invalid_cart_is_a_need_not_a_guess(flow):
    run, events = flow
    bad = dict(CART, total="22,66")
    out = run(cart=bad, approve_origins=[KPS])
    assert out["error_type"] == "payment_destination_approval_required" and out["needs"] == ["cart"]
    assert ("inspect", "discovery", None) in events  # no witness for a cart that is not valid
    assert "consent" not in events


@pytest.mark.parametrize("holder, approve, error_type", [
    (False, ["https://kps-paymnet.example"], "payment_destination_changed"),  # origin B for page A
    (True, [KPS], "payment_destination_changed"),  # B7: the merchant holder field is a receiving origin too
    (True, [MERCHANT, KPS], None),
    (False, [KPS, KPS], "payment_destination_approval_required"),  # duplicates are malformed
])
def test_approve_origins_must_equal_the_one_approval_origin_set(flow, holder, approve, error_type):
    run, events = flow
    run.state["inspection"] = _kps_inspection(merchant_holder=holder)
    out = run(cart=CART, approve_origins=approve)
    if error_type is None:
        assert out["success"] is True and out["approval_origins"] == [MERCHANT, KPS]
        receiving = run.consent_calls[0]["payment"]["receiving"]
        assert [(r["origin"], r["status"]) for r in receiving] == [(MERCHANT, "merchant"), (KPS, "UNREVIEWED")]
    else:
        assert out["error_type"] == error_type and "consent" not in events and "resolve" not in events


def test_the_owner_card_names_the_unreviewed_destination_and_the_fill_runs_strict(flow):
    from tools.payment_consent_prompt import PaymentPromptFacts, render_html

    run, events = flow
    out = run(cart=CART, approve_origins=[KPS])
    assert out["success"] is True and out["destination_reviewed"] is False and out["submitted"] is False
    assert out["page_match"] == "matched" and out["cart_stated_by"] == "sera"
    assert out["one_tap"] == _CARD_ONE_TAP  # D-1825 a: recorded on the fill result
    kwargs = run.consent_calls[0]
    assert kwargs["surface"] == "vault-payment" and 1 <= kwargs["timeout_seconds"] <= 120
    facts = kwargs["payment"]
    assert facts["unreviewed"] is True and facts["ref"] == "a" * 32
    assert facts["receiving"] == [{"origin": KPS, "status": "UNREVIEWED", "fields": list(_KPS_SET)}]
    assert facts["cart"] == {"items": CART["items"], "total": "22.66", "currency": "EUR"}
    assert facts["page_match"]["state"] == "matched"
    card = render_html(PaymentPromptFacts.from_dict(facts), budget_utf16=4096)
    assert "UNREVIEWED" in card and "stated by Sera" in card and KPS in card
    assert ("inspect", "discovery", (2266, "EUR")) in events
    order = [e if isinstance(e, str) else e[0] for e in events if e != "policy"]
    assert order == ["inspect", "inspect", "consent", "current", "cart_current", "mark", "claim", "resolve",
                     "commit"]
    commit = next(e for e in events if isinstance(e, tuple) and e[0] == "commit")
    assert commit[1] is True  # strict in the card's own document, guard without the rollout exception
    assert run.state["extra"] == [{}, {}]  # 11-15: the discovery call of before, its frames judged as reviewed ones
    # captured at inspection, after accept, in context, after the page checks, at the commit fence
    assert events.count("policy") == 5


def test_the_strict_exposure_switch_reaches_the_discovery_inspection_only(flow, monkeypatch):
    """vault.payment_consent_strict_exposure (11-15, D-0094 "b"): the discovery pass is asked for the strict rule."""
    run, _events = flow
    run.state["strict"] = True  # read with the policy (r8: one config read)
    assert run(cart=CART, approve_origins=[KPS])["success"] is True
    assert run.state["extra"] == [{}, {"strict_exposure": True}]


def test_amount_not_found_still_prompts_with_the_warning(flow):
    """D2: no total found on the page is shown to the owner, not refused."""
    from tools.payment_consent_prompt import PaymentPromptFacts, render_html

    run, events = flow
    run.state["inspection"] = _kps_inspection(page_match=("not_found", "the merchant page and the payment form"))
    run.state["consent"], run.state["reason"] = "decline", "refused"
    out = run(cart=CART, approve_origins=[KPS])
    assert out["error_type"] == "payment_declined" and "resolve" not in events
    card = render_html(PaymentPromptFacts.from_dict(run.consent_calls[0]["payment"]), budget_utf16=4096)
    assert "NOT FOUND" in card and "3-D Secure" not in card


@pytest.mark.parametrize("verdict, reason, error_type", [
    ("decline", "refused", "payment_declined"), ("cancel", "timeout", "payment_consent_missing"),
    ("decline", "unavailable", "payment_consent_missing"),
])
def test_no_approval_means_no_read_and_no_write(flow, verdict, reason, error_type):
    run, events = flow
    run.state["consent"], run.state["reason"] = verdict, reason
    out = run(cart=CART, approve_origins=[KPS])
    assert out["error_type"] == error_type
    assert "resolve" not in events and not any(isinstance(e, tuple) and e[0] == "commit" for e in events)


_CARD_ONE_TAP = {"covered": True, "why": ["matched"], "labelled": 1, "other": 0, "stated": 1, "documents": 1}


@pytest.mark.parametrize("verdict, reason", [("decline", "refused"), ("cancel", "timeout")])
def test_a_declined_or_unanswered_card_still_records_what_it_offered(flow, verdict, reason):
    """D-1825 a (r2): the reason is on every result from the approval card on, the owner's Deny included."""
    run, _ = flow
    run.state["consent"], run.state["reason"] = verdict, reason
    assert run(cart=CART, approve_origins=[KPS])["one_tap"] == _CARD_ONE_TAP


def test_one_tap_counts_are_the_cards_reading_not_the_re_inspections(flow, monkeypatch):
    """r2: a re-render after the approval is accepted on the cart, the labelled amounts and ``unclear`` only, so its
    occurrence and document counts can differ: the record keeps the reading the owner's card was built from."""
    run, events = flow
    from tools import browser_vault_tool

    fresh = _kps_inspection()
    fresh.cart_pins = (("merchant page", json.dumps({"labelled": [2266], "stated": 2, "state": "matched",
                                                     "unclear": False})),
                       ("payment form", json.dumps({"labelled": [2266], "stated": 1, "state": "matched",
                                                    "unclear": False})))
    sup = browser_vault_tool._ensure_supervisor("task")
    fresh.owner = sup
    sup.payment_is_current = lambda i: i is fresh  # the card's inspection is stale, its replacement current
    sup.reinspect_payment = lambda prior: events.append("reinspect") or (fresh, "")
    sup.arm_payment_auto = lambda i: True
    out = run(cart=CART, approve_origins=[KPS])
    assert out["success"] is True, out
    assert "reinspect" in events  # the fill went on with the replacement reading
    assert out["one_tap"] == _CARD_ONE_TAP


@pytest.mark.parametrize("bind, flips, why", [(False, False, "not_bound"), (True, True, "not_bound"),
                                              (True, False, "matched")])
def test_the_record_follows_the_one_read_that_binds_the_total(flow, monkeypatch, bind, flips, why):
    """r2: after the commit ``pays_once`` is read once, by the binding, and ``covered`` follows what it bound: a
    switch turned off between the card and the binding, or a total that could not be bound, is not ``covered``."""
    import tools.payment_consent_prompt as pcp

    run, events = flow
    run.state["bind"] = bind
    real = pcp.pays_once

    def pays_once(facts):
        committed = any(isinstance(e, tuple) and e[0] == "commit" for e in events)
        events.append("pays_once_after_commit" if committed else "pays_once_before_commit")
        return False if committed and flips else real(facts)

    monkeypatch.setattr(pcp, "pays_once", pays_once)
    out = run(cart=CART, approve_origins=[KPS])
    assert events.count("pays_once_after_commit") == 1
    assert out["one_tap"]["covered"] is (why == "matched") and out["one_tap"]["why"] == [why]


def test_a_bound_total_is_recorded_covered_even_if_the_cards_read_said_off(flow, monkeypatch):
    """Final review (Codex, Kimi): the card's own ``pays_once`` read failed or said off, the binding's read bound the
    total anyway: the record follows the binding, ``covered: true``."""
    import tools.payment_consent_prompt as pcp

    run, _ = flow
    run.state["bind"] = True
    real = pcp.pays_once
    reads = []

    def pays_once(facts):
        reads.append(1)
        return False if len(reads) == 1 else real(facts)

    monkeypatch.setattr(pcp, "pays_once", pays_once)
    out = run(cart=CART, approve_origins=[KPS])
    assert out["one_tap"]["covered"] is True and out["one_tap"]["why"] == ["matched"]


@pytest.mark.parametrize("off_at, read", [(1, False), (2, False), (3, False), (4, True)])
def test_switching_off_withdraws_a_fill_in_progress(flow, off_at, read):
    """B6: off (or a changed policy generation) after the accept, in context, after the page checks (Codex B r1:
    those are asynchronous), or at the commit fence."""
    run, events = flow
    run.state["policy"] = [(True, "g1", False)] * off_at + [(False, "g2", False)]
    out = run(cart=CART, approve_origins=[KPS])
    assert out["error_type"] == "payment_destination_disabled"
    assert ("resolve" in events) is read
    assert not any(isinstance(e, tuple) and e[0] == "commit" for e in events)
    assert ("no field received it" in out["error"]) is read


def test_a_changed_policy_generation_also_withdraws(flow):
    run, events = flow
    run.state["policy"] = [(True, "g1", False), (True, "g2", False)]
    assert run(cart=CART, approve_origins=[KPS])["error_type"] == "payment_destination_disabled"
    assert "resolve" not in events


def test_a_changed_total_stops_before_the_card_is_read(flow):
    run, events = flow
    run.state["cart_current"] = False
    out = run(cart=CART, approve_origins=[KPS])
    assert out["error_type"] == "payment_cart_changed" and "resolve" not in events


def test_unreviewed_fills_ignore_the_capture_guard_rollout_exception(flow, monkeypatch):
    from tools import browser_control_route as route

    run, events = flow
    monkeypatch.setenv(route.CAPTURE_GUARD_OPTIONAL_ENV, "1")
    run.state["guard"] = (False, "control_without_capture_guard")
    out = run(cart=CART, approve_origins=[KPS])
    assert out["error_type"] == "payment_capture_guard_unavailable" and "resolve" not in events


def test_an_unmanaged_browser_is_refused_before_discovery(flow, monkeypatch):
    run, events = flow
    monkeypatch.setattr("tools.browser_vault_tool._is_managed", lambda: False)
    out = run(cart=CART, approve_origins=[KPS])
    assert out["error_type"] == "payment_destination_requires_managed_browser"
    assert _inspects(events) == ["reviewed"]


def test_discovery_without_an_unreviewed_destination_returns_the_reviewed_refusal(flow):
    run, events = flow
    reviewed_only = _kps_inspection()
    reviewed_only.unreviewed_origins = ()
    run.state["inspection"] = reviewed_only
    out = run()
    assert out["error_type"] == "payment_policy_refused" and "consent" not in events and events[-1] == "discard"


@pytest.mark.parametrize("reviewed, error_type", [
    (PaymentDestinationError("payment_page_too_large", "fixed text"), "payment_page_too_large"),
    (PaymentPolicyError("Merchant origin mismatch"), "payment_policy_refused"),
])
def test_only_a_coverage_refusal_leads_to_discovery(flow, reviewed, error_type):
    run, events = flow
    run.state["reviewed"] = reviewed
    assert run(cart=CART, approve_origins=[KPS])["error_type"] == error_type
    assert _inspects(events) == ["reviewed"]


def test_no_card_value_reaches_a_result_or_the_log(flow, caplog):
    run, _events = flow
    caplog.set_level(logging.DEBUG)
    outs = [run(cart=CART, approve_origins=[KPS])]
    run.state["policy"] = [(True, "g1", False)] * 4 + [(False, "g2", False)]  # read, then withdrawn at the commit fence
    outs.append(run(cart=CART, approve_origins=[KPS]))
    assert outs[0]["success"] is True and outs[1]["error_type"] == "payment_destination_disabled"
    blob = json.dumps(outs) + caplog.text
    assert not any(m in blob for m in MARKERS)


def test_list_reports_the_destination_switch(monkeypatch):
    from tools import browser_vault_tool as vault

    monkeypatch.setattr(vault, "destination_consent_enabled", lambda: True)
    meta = SimpleNamespace(id="h", kind="payment", label="Synthetic Card", origin=None, allowed_origins=(),
                           payment_scope="confirmed_page", payment_frame_origins=(), has_otp=False, identifier="")
    backend = SimpleNamespace(name="local", display_name="Local", needs_unlock=False, list_items=lambda: [meta])
    monkeypatch.setattr("agent.vault_backends.enabled_backends", lambda: [backend])
    entry = json.loads(vault.browser_vault_list())["items"][0]
    assert entry["destination_consent"] == "per_fill_owner_approval"
    assert KPS not in entry["hosted_origins"]  # the reviewed set stays truthful


# ------------------------------------------------------------------ the discovery inspection over a fake CDP

class _DiscoveryPage(sp.PaymentSupervisionMixin):
    """A KPS-like checkout: frames, which owner <iframe>s are exposed (pass either rule), which are only shown (r8:
    clipped away or covered, so only ``_OWNER_VISIBLE`` passes them, ``_EXPOSED`` does not), and what each document
    describes."""

    def __init__(self, frames, exposed, controls, shown=()):
        self.frames, self.exposed, self.controls, self.evaluated = frames, set(exposed), controls, []
        self.shown = set(shown)
        self._state_lock, self._active, self._page_session_id = threading.Lock(), True, "page"

    def _passes(self, fid, fn):
        return fid in self.exposed or (sp._EXPOSED not in fn and fid in self.shown)

    async def _cdp(self, method, params=None, session_id=None, timeout=None):
        params = params or {}
        if method == "Target.getTargetInfo":
            return {"result": {"targetInfo": {"targetId": "target"}}}
        if method == "Target.getTargets":
            return {"result": {"targetInfos": []}}
        if method == "Page.getFrameTree":
            def node(fid):
                rec = next(r for r in self.frames if r[0] == fid)
                return {"frame": {"id": fid, "loaderId": rec[1], "url": rec[2], "securityOrigin": rec[3]},
                        "childFrames": [node(r[0]) for r in self.frames if r[4] == fid]}
            return {"result": {"frameTree": node(self.frames[0][0])}}
        if method == "Page.createIsolatedWorld":
            return {"result": {"executionContextId": "ctx-" + params["frameId"]}}
        if method == "DOM.getFrameOwner":
            return {"result": {"backendNodeId": params["frameId"]}}
        if method == "DOM.resolveNode":
            return {"result": {"object": {"objectId": "owner-" + params["backendNodeId"]}}}
        if method == "Runtime.evaluate":
            fid = params["contextId"][4:]
            kind = "w" if "(cents, currency) =>" in params["expression"] else "doc"
            self.evaluated.append((kind, fid, params["expression"] is sp._INSPECT_DISCOVERY))
            return {"result": {"result": {"objectId": f"{kind}-{fid}"}}}
        if method == "Runtime.callFunctionOn":
            obj, fn = params["objectId"], params["functionDeclaration"]
            if fn in (sp._OWNERS_EXPOSED, sp._OWNERS_SHOWN):
                return {"result": {"result": {"value": [self._passes(a["objectId"][6:], fn)
                                                        for a in params["arguments"]]}}}
            if obj.startswith("owner-"):
                return {"result": {"result": {"value": self._passes(obj[6:], fn)}}}
            if "describe()" in fn:
                return {"result": {"result": {"value": self.controls.get(obj[4:], [])}}}
            if "pin()" in fn:
                return {"result": {"result": {"value": {"state": "matched", "labelled": [2266], "stated": 1,
                                                        "unclear": False}}}}
        if method in ("Runtime.releaseObject", "Target.detachFromTarget"):
            self.released = getattr(self, "released", []) + [params.get("objectId")]
            return {"result": {}}
        raise AssertionError((method, params))


_CARD_FORM = [_desc(n, t) for n, t in enumerate(_KPS_SET)]
_PAGE = (("top", "L0", MERCHANT + "/checkout", MERCHANT, ""),
         ("ad", "L1", AD + "/slot", AD, "top"),
         ("kps", "L2", _KPS_URL, KPS, "top"),
         ("copy", "L3", KPS + "/customer/wallet/pc/WalletInput.jsp?copy", KPS, "top"))


def test_discovery_admits_the_exposed_unreviewed_form_and_pins_the_rest():
    page = _DiscoveryPage(_PAGE, exposed={"kps", "ad"}, controls={"kps": _CARD_FORM, "copy": _CARD_FORM})
    i = asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True, cart=(2266, "EUR")))
    assert [d.frame_id for d in i.documents] == ["kps"] and i.unreviewed_origins == (KPS,)
    assert i.absence == (("page", "doc-top"),)  # the card-free merchant document stays pinned
    assert [fid for kind, fid, _ in page.evaluated if kind == "w"] == ["top", "kps"]
    assert i.page_match == ("matched", "the merchant page and the payment form")
    # The hidden copy was never inspected; the ad frame was (structure only, v1 §3.2), then released: frames on
    # other origins never become witnesses. Every inspected document got the bounded discovery closure.
    assert [(fid, discovery) for kind, fid, discovery in page.evaluated if kind == "doc"] == [
        ("top", True), ("ad", True), ("kps", True)]
    assert "doc-ad" in page.released and "doc-top" not in page.released


def test_discovery_chooses_by_the_strict_rule_first_so_a_clipped_copy_stays_out():
    """r8 (Opus P2-1): a same-origin copy the strict rule skips but the shown rule passes (clipped away in a collapsed
    accordion, or under an overlay). The strict pass finds the form, so the copy is no candidate, as before 11-15. Only
    a strict pass without a complete card form falls back to the shown rule, which then sees every copy."""
    both = {"kps": _CARD_FORM, "copy": _CARD_FORM}
    page = _DiscoveryPage(_PAGE, exposed={"kps", "ad"}, shown={"copy"}, controls=both)
    i = asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True, cart=(2266, "EUR")))
    assert [d.frame_id for d in i.documents] == ["kps"] and i.admission == "strict"
    assert "copy" not in [fid for _kind, fid, _ in page.evaluated]
    page = _DiscoveryPage(_PAGE, exposed={"ad"}, shown={"kps"}, controls=both)  # the form covered, the copy hidden
    i = asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True, cart=(2266, "EUR")))
    assert [d.frame_id for d in i.documents] == ["kps"] and i.admission == "shown_fallback"
    page = _DiscoveryPage(_PAGE, exposed={"ad"}, shown={"kps", "copy"}, controls=both)  # both only shown: no pick
    with pytest.raises(PaymentDestinationError) as caught:
        asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True))
    assert caught.value.error_type == "payment_fields_ambiguous"


def test_a_frame_covered_after_scanning_is_refused_at_the_end_check_under_strict_admission():
    """r9 (Codex r8 P3): the strict pass admits the form by the strict rule, then the page covers it before the owner
    end check (only the shown rule still passes it). The end check judges by the rule that chose the frames, so the
    covered form refuses ``payment_fields_ambiguous``; a pass that used the shown rule there would accept it."""
    class Covered(_DiscoveryPage):
        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            if method == "Runtime.callFunctionOn" and params["functionDeclaration"] in (sp._OWNERS_EXPOSED,
                                                                                        sp._OWNERS_SHOWN):
                self.exposed.discard("kps")
                self.shown.add("kps")
            return await super()._cdp(method, params, session_id, timeout)

    page = Covered(_PAGE, exposed={"kps", "ad"}, controls={"kps": _CARD_FORM})
    with pytest.raises(PaymentDestinationError) as caught:
        asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True, cart=(2266, "EUR")))
    assert caught.value.error_type == "payment_fields_ambiguous"


def _two_slow_passes(monkeypatch, strict_s, shown_s, calls):
    """``_inspect_pass`` stubbed: the strict pass refuses ``payment_fields_unsupported`` after ``strict_s`` seconds, the
    shown fallback returns ``"shown"`` after ``shown_s``."""
    async def run(self, origin, bound, allowed, unreviewed, cart, prior, strict, admission, end=None):
        calls.append(admission)
        try:
            await asyncio.sleep(strict_s if admission == "strict" else shown_s)  # health: allow HX013 -- the pass duration against the budget is the behaviour under test
        except asyncio.CancelledError:
            calls.append("cancelled")
            raise
        if admission == "strict":
            raise PaymentDestinationError("payment_fields_unsupported", sp.FIELDS_UNSUPPORTED, {})
        return "shown"
    monkeypatch.setattr(sp.PaymentSupervisionMixin, "_inspect_pass", run)


def test_the_two_discovery_passes_share_one_deadline_and_end_in_the_typed_refusal(monkeypatch):
    """r9 (Codex r8 P2): two 13 s passes in the 25 s wrapper used to end in a bare TimeoutError at 25 s. Scaled 1:8.3
    here (wrapper 3.0 s, cleanup reserve 1.0 s, so the fallback may start until 2.0 s; windows and margins >= 0.5 s,
    tests/AGENTS.md): a strict pass that ends after that leaves the fallback nothing to start with, one that outlasts
    what is left is cancelled, and the strict pass's typed refusal comes back before the wrapper; a fast fallback
    still succeeds."""
    monkeypatch.setattr(sp, "_INSPECT_CLEANUP_RESERVE_S", 1.0)
    page = _DiscoveryPage(_PAGE, exposed=(), controls={})
    for strict_s, shown_s, outcome in ((2.5, 2.5, "typed"), (2.5, 0.01, "typed"), (0.5, 0.5, "shown")):
        calls: list = []
        _two_slow_passes(monkeypatch, strict_s, shown_s, calls)
        start = time.monotonic()

        async def go():
            return await asyncio.wait_for(page._inspect_payment("", (), (STRIPE,), unreviewed=True, budget=3.0), 3.0)

        if outcome == "shown":
            assert asyncio.run(go()) == "shown" and calls == ["strict", "shown_fallback"]
            continue
        with pytest.raises(PaymentDestinationError) as caught:
            asyncio.run(go())
        assert caught.value.error_type == "payment_fields_unsupported" and time.monotonic() - start < 3.0
        # a strict pass that ends 0.5 s past the 2.0 s mark leaves the fallback no time: it never starts, however fast.
        assert calls == ["strict"], calls
    # a fallback that starts but outlasts what is left is cancelled, and the strict refusal stands
    calls = []
    _two_slow_passes(monkeypatch, 0.5, 8.0, calls)
    start = time.monotonic()
    with pytest.raises(PaymentDestinationError) as caught:
        asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True, budget=3.0))
    assert caught.value.error_type == "payment_fields_unsupported" and calls == ["strict", "shown_fallback", "cancelled"]
    assert time.monotonic() - start < 3.0
    # a timeout of the fallback's own (a CDP call) is not the budget running out: it propagates
    async def own_timeout(self, origin, bound, allowed, unreviewed, cart, prior, strict, admission, end=None):
        if admission == "strict":
            raise PaymentDestinationError("payment_fields_unsupported", sp.FIELDS_UNSUPPORTED, {})
        raise TimeoutError("cdp")
    monkeypatch.setattr(sp.PaymentSupervisionMixin, "_inspect_pass", own_timeout)
    with pytest.raises(TimeoutError, match="cdp"):
        asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True, budget=3.0))


@pytest.mark.parametrize("code", ["payment_page_unverifiable", "payment_fields_ambiguous"])
def test_only_unsupported_fields_start_the_shown_fallback(code):
    """r11 (Opus final review): the strict pass's refusal other than ``payment_fields_unsupported`` is final: a page that
    cannot be verified or whose fields are ambiguous is not retried under the weaker shown rule. The refusal comes back
    unchanged after exactly one pass."""
    calls: list = []

    async def run(admission):
        calls.append(admission)
        raise PaymentDestinationError(code, "x", {"n": 1})

    with pytest.raises(PaymentDestinationError) as caught:
        asyncio.run(strict_then_shown(run, 25, 12))
    assert caught.value.error_type == code and caught.value.detail == {"n": 1} and calls == ["strict"], calls


class _StalledFallback(_DiscoveryPage):
    """r10: the strict pass refuses (the form only shown), the shown fallback stalls at ``stall`` (the card document's
    describe() or its owner check) until the fallback deadline cancels it; from then on each release takes 1.5 s."""

    def __init__(self, stall):
        super().__init__(_PAGE, exposed={"ad"}, shown={"kps"}, controls={"kps": _CARD_FORM})
        self.stall, self.slow, self.done = stall, False, []

    async def _cdp(self, method, params=None, session_id=None, timeout=None):
        fn, obj = (params or {}).get("functionDeclaration", ""), (params or {}).get("objectId")
        on_card = obj == "doc-kps" and "describe()" in fn if self.stall == "describe" else \
            obj == "owner-kps" and sp._EXPOSED not in fn  # the shown rule's owner check: the fallback's only
        if method == "Runtime.callFunctionOn" and on_card:
            self.slow = True
            await asyncio.sleep(10)  # health: allow HX013 -- a stalled CDP call the fallback deadline cancels
        if method == "Runtime.releaseObject" and self.slow:
            await asyncio.sleep(1.5)  # health: allow HX013 -- a stalled release: the cleanup's length is under test
            self.done.append(obj)
        return await super()._cdp(method, params, session_id, timeout)

    async def refused(self):
        start = time.monotonic()
        with pytest.raises(PaymentDestinationError) as caught:
            await asyncio.wait_for(self._inspect_payment("", (), (STRIPE,), unreviewed=True, budget=2.5), 2.5)
        assert caught.value.error_type == "payment_fields_unsupported" and time.monotonic() - start < 2.5
        return set(self._payment_cleanups)


@pytest.mark.parametrize("stall", ["describe", "owner"])
def test_a_cancelled_fallback_cleanup_is_bounded_and_finishes_in_the_background(monkeypatch, stall):
    """r10 (Codex, Kimi r9 P2): the fallback deadline cancels the shown pass; its real cleanup then releases three
    pinned documents one after another (or, cancelled inside an owner check, that owner's release first), each stalled
    past the reserve. Scaled 1:10 (wrapper 2.5 s, reserve 1.2 s, margin 0.5 s; tests/AGENTS.md wants >= 2 s windows): the strict refusal comes back before
    the wrapper, the releases go on in the background (tracked on the supervisor) and all finish; supervisor shutdown
    cancels a cleanup still running."""
    from tools.browser_supervisor import CDPSupervisor

    monkeypatch.setattr(sp, "_INSPECT_CLEANUP_RESERVE_S", 1.2)
    monkeypatch.setattr(sp, "_INSPECT_MARGIN_S", 0.5)
    page = _StalledFallback(stall)

    async def go():
        tracked = await page.refused()
        assert tracked and not any(t.done() for t in tracked) and len(page.done) < 3
        await asyncio.wait(tracked, timeout=12)
        assert page._payment_cleanups == set()

    asyncio.run(go())
    pinned = {"doc-top", "doc-ad"} | ({"doc-kps"} if stall == "describe" else {"owner-kps"})
    assert pinned <= set(page.done), page.done
    if stall == "owner":
        return
    # shutdown (CDPSupervisor._thread_main's teardown) cancels the cleanup the refusal left running
    page, left = _StalledFallback(stall), []

    async def run():
        left.extend(await page.refused())

    page._run, page._set_active = run, lambda active: None
    CDPSupervisor._thread_main(page)
    assert left and all(t.cancelled() for t in left) and page._payment_cleanups == set()


def test_a_new_frame_after_the_approval_is_judged_by_the_rule_that_chose_the_frames():
    """r8: a frame the strict pass would have skipped is no new frame for a strict-chosen fill; for a fill the shown
    rule chose, a newly shown frame on the approved origin withdraws the approval."""
    tree = _TREE + (("k2", "L5", KPS + "/again", KPS, "top"),)
    for admission, current in (("strict", True), ("shown_fallback", False)):
        i = _unreviewed_inspection()
        i.owner, i.admission = _Fresh(tree, shown={"k2"}), admission
        assert asyncio.run(i.owner._payment_is_current(i)) is current, admission


def test_the_reviewed_pass_never_inspects_an_unreviewed_frame():
    page = _DiscoveryPage(_PAGE, exposed={"kps", "ad", "copy"}, controls={"kps": _CARD_FORM})
    with pytest.raises(PaymentPolicyError, match="Missing, ambiguous or split payment documents"):
        asyncio.run(page._inspect_payment("", (), (STRIPE,)))
    assert [fid for _kind, fid, _ in page.evaluated] == ["top"]


def test_two_exposed_copies_are_ambiguous_and_seventeen_unreviewed_frames_exceed_the_bound():
    page = _DiscoveryPage(_PAGE, exposed={"kps", "copy"}, controls={"kps": _CARD_FORM, "copy": _CARD_FORM})
    with pytest.raises(PaymentDestinationError) as caught:
        asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True))
    assert caught.value.error_type == "payment_fields_ambiguous"
    many = _PAGE[:1] + tuple((f"k{n}", "", f"{KPS}/f{n}", KPS, "top") for n in range(17))
    page = _DiscoveryPage(many, exposed={f"k{n}" for n in range(17)}, controls={})
    with pytest.raises(PaymentDestinationError) as caught:
        asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True))
    assert caught.value.error_type == "payment_fields_ambiguous"


# ------------------------------------------------- whatever the registry says of the origin, and an unknown wrapper

PAY1, COMPUTOP = "https://secure.pay1.de", "https://www.computop-paygate.com"


def _card_page(url, origin, wrapper=False):
    parent = (("wrap", "LW", WRAPPER + "/checkout", WRAPPER, "top"),) if wrapper else ()
    return (_PAGE[0], *parent, ("card", "L1", url, origin, "wrap" if wrapper else "top"))


@pytest.mark.parametrize("url, origin, wrapper", [
    (_KPS_URL, KPS, False),
    (WORLDPAY + "/pay/card", WORLDPAY, False),
    (PAY1 + "/hosted/card", PAY1, False),
    (COMPUTOP + "/payssl.aspx", COMPUTOP, False),
    (_KPS_URL, KPS, True),
    (STRIPE + "/v3/elements-inner-card.html", STRIPE, True),
], ids=["unknown", "off the reviewed path", "reviewed, not enabled", "listed as unsupported",
        "unknown form in an unknown wrapper", "reviewed form in an unknown wrapper"])
def test_a_complete_card_form_is_offered_whatever_the_registry_says(url, origin, wrapper):
    """The reviewed pass leaves the form to the owner-approved discovery, which finds it and names every origin: the
    form's, and the unknown wrapper's around it."""
    page = _DiscoveryPage(_card_page(url, origin, wrapper), exposed={"card", "wrap"}, controls={"card": _CARD_FORM})
    with pytest.raises(PaymentPolicyError) as refused:
        asyncio.run(page._inspect_payment("", (), (STRIPE, WORLDPAY)))
    assert bvp._is_coverage_refusal(refused.value) and not [f for _k, f, _d in page.evaluated if f == "card"]
    i = asyncio.run(page._inspect_payment("", (), (STRIPE, WORLDPAY), unreviewed=True,
                                          cart=(2266, "EUR")))
    assert [d.frame_id for d in i.documents] == ["card"] and i.unreviewed_origins == (origin,)
    assert i.wrapper_origins == ((WRAPPER,) if wrapper else ())
    assert i.approval_origins == ((origin, WRAPPER) if wrapper else (origin,))


# A live checkout's shape (2026-12-25): the provider's own page shows the order and the total; two frames on another
# origin of that provider, both off its reviewed path: an express-wallet frame, and the card form with network radios.
HOSTED = "https://pay.provider.example"
_LIVE = (("top", "L0", HOSTED + "/order/1", HOSTED, ""),
         ("wallet", "L1", WORLDPAY + "/hosted/express", WORLDPAY, "top"),
         ("card", "L2", WORLDPAY + "/hosted/card", WORLDPAY, "top"))
_LIVE_CARD = [*(_desc(n, t) for n, t in enumerate(("cc-number", "cc-exp", "cc-csc", "cc-name"))),
              *(_desc(n, "", type="radio", name="network ", label=f"{brand} ")
                for n, brand in ((4, "Visa"), (5, "Mastercard")))]


def test_the_card_form_beside_a_wallet_frame_of_the_same_origin_is_the_only_target():
    page = _DiscoveryPage(_LIVE, exposed={"wallet", "card"}, controls={"card": _LIVE_CARD})
    i = asyncio.run(page._inspect_payment("", (), (WORLDPAY,), unreviewed=True, cart=(2266, "EUR")))
    assert [(d.frame_id, d.origin) for d in i.documents] == [("card", WORLDPAY)]
    assert {c.token for c in i.documents[0].controls if c.token} == {"cc-number", "cc-exp", "cc-csc", "cc-name"}
    assert i.unreviewed_origins == i.approval_origins == (WORLDPAY,) and i.merchant_origin == HOSTED
    assert i.page_match == ("matched", "the merchant page and the payment form") and i.merchant_match == "matched"


def test_a_reviewed_document_stays_reviewed_beside_an_unreviewed_one_of_its_origin():
    """The reviewed card page fills on the reviewed pass, and the off-path page on the same origin is never read there;
    when that one also holds a card form, discovery refuses to choose."""
    frames = (*_LIVE[:2], ("card", "L2", WORLDPAY + "/app/hpp/card", WORLDPAY, "top"))
    page = _DiscoveryPage(frames, exposed={"wallet", "card"}, controls={"card": _LIVE_CARD, "wallet": _LIVE_CARD})
    i = asyncio.run(page._inspect_payment("", (), (WORLDPAY,)))
    assert [d.frame_id for d in i.documents] == ["card"] and i.unreviewed_origins == () == i.wrapper_origins
    assert "wallet" not in [fid for _kind, fid, _d in page.evaluated]
    with pytest.raises(PaymentDestinationError) as caught:
        asyncio.run(page._inspect_payment("", (), (WORLDPAY,), unreviewed=True))
    assert caught.value.error_type == "payment_fields_ambiguous"


def test_a_card_form_on_a_providers_own_top_page_off_its_path_needs_the_approval():
    """The tab itself is a reviewed provider's page off its card-field path: never filled as "the merchant's own", but
    offered with the origin named as not reviewed."""
    page = _DiscoveryPage((("top", "L0", WORLDPAY + "/pay/1", WORLDPAY, ""),), exposed=(), controls={"top": _CARD_FORM})
    with pytest.raises(PaymentPolicyError) as refused:
        asyncio.run(page._inspect_payment("", (), (WORLDPAY,)))
    assert bvp._is_coverage_refusal(refused.value) and page.evaluated == []
    i = asyncio.run(page._inspect_payment("", (), (WORLDPAY,), unreviewed=True, cart=(2266, "EUR")))
    assert i.merchant_origin == WORLDPAY and i.unreviewed_origins == i.approval_origins == (WORLDPAY,)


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


def test_the_approval_names_the_unknown_wrapper_and_binds_it(flow):
    """approve_origins needs the wrapper too; the owner's card says it holds the form and gets no field."""
    from tools.payment_consent_prompt import PaymentPromptFacts, render_html

    run, _events = flow
    tree = (_TREE[0], ("wrap", "LW", WRAPPER + "/checkout", WRAPPER, "top"), ("kps", "L2", _KPS_URL, KPS, "wrap"))
    inspected = run.state["inspection"] = _kps_inspection()
    inspected.tree = tree
    out = run(cart=CART, approve_origins=[KPS])
    assert out["error_type"] == "payment_destination_changed" and out["approval_origins"] == [KPS, WRAPPER]
    assert out["receiving"][1:] == [{"origin": WRAPPER, "reviewed": False, "fields": []}] and not run.consent_calls
    assert run(cart=CART, approve_origins=[KPS, WRAPPER])["success"] is True
    facts = PaymentPromptFacts.from_dict(run.consent_calls[0]["payment"])
    assert facts.wrappers == (WRAPPER,) and [r.origin for r in facts.receiving] == [KPS]
    line = next(x for x in render_html(facts, budget_utf16=4096).splitlines() if WRAPPER in x)
    assert "UNREVIEWED" in line and "no card field" in line


def test_the_owners_card_calls_a_known_provider_unreviewed_when_its_document_is():
    from tools.payment_consent_prompt import CartItem, StatedCart, facts_for_inspection

    inspected = _kps_inspection()
    inspected.documents = (PaymentDocument("card", "s", "o", STRIPE, _controls(*_KPS_SET)),)
    inspected.unreviewed_origins = (STRIPE,)
    cart = StatedCart((CartItem("Adult ticket", 1),), "22.66", "EUR")
    facts = facts_for_inspection(inspected, card_label="Synthetic Card", cart=cart)
    assert [(r.origin, r.status) for r in facts.receiving] == [(STRIPE, "UNREVIEWED")] and facts.unreviewed


@pytest.mark.parametrize("text", [sp.PAGE_TOO_LARGE, sp.FIELDS_UNSUPPORTED, sp.FIELDS_AMBIGUOUS, sp.PAGE_UNVERIFIABLE,
                                  bvp._EXPIRY_UNMATCHED, bvp._EXPIRY_UNMATCHED_LOCKED, bvp._SUPERVISOR_REQUIRED])
def test_a_refusal_never_sends_the_owner_to_type_the_card(text):
    assert "by hand" not in text


def test_a_hidden_frame_revealed_after_inspection_withdraws_the_approval():
    """Codex B r1 #2: a frame present but hidden at inspection is not exempt from the exposure check; a bound
    absence witness (unchanged) is."""
    tree = _TREE + (("copy", "L3", KPS + "/copy", KPS, "top"), ("m1", "L4", MERCHANT + "/m1", MERCHANT, "top"))
    sup = _Fresh(tree, exposed={"copy"})
    assert _fresh(sup, tree=tree) is False
    i = _unreviewed_inspection(tree=tree)
    i.owner, i.absence_frames = _Fresh(tree, exposed={"m1"}), ("m1",)
    assert asyncio.run(i.owner._payment_is_current(i)) is True


def test_discovery_with_an_unknown_owner_exposure_refuses_typed():
    """Codex B r1 #4: a malformed DOM.getFrameOwner answer is unknown, never hidden: discovery refuses."""
    class Unknown(_DiscoveryPage):
        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            if method == "DOM.getFrameOwner" and params["frameId"] == self.owner_unknown:
                return {"result": {}}
            return await super()._cdp(method, params, session_id, timeout)

    page = Unknown(_PAGE, exposed={"kps", "ad"}, controls={"kps": _CARD_FORM, "copy": _CARD_FORM})
    page.owner_unknown = "kps"  # the form's own frame: an unrelated one is left out
    with pytest.raises(PaymentDestinationError) as caught:
        asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True))
    assert caught.value.error_type == "payment_page_unverifiable"


@pytest.mark.parametrize("answer, outcome", [(True, True), (False, False), (None, "raises"), ("yes", "raises")])
def test_strict_owner_check_reads_only_a_literal_boolean(answer, outcome):
    class Owner(sp.PaymentSupervisionMixin):
        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            return {"DOM.getFrameOwner": {"result": {"backendNodeId": 1}},
                    "Page.createIsolatedWorld": {"result": {"executionContextId": 2}},
                    "DOM.resolveNode": {"result": {"object": {"objectId": "o"}}},
                    "Runtime.callFunctionOn": {"result": {"result": {"value": answer}}},
                    "Runtime.releaseObject": {"result": {}}}[method]

    check = Owner()._owner_check("f", "top", "page", "function(){}", strict=True)
    if outcome == "raises":
        with pytest.raises(PaymentDestinationError):
            asyncio.run(check)
    else:
        assert asyncio.run(check) is outcome
    assert asyncio.run(Owner()._owner_check("f", "top", "page", "function(){}")) is (answer is True)  # reviewed


# ------------------------------------------------------------------- Codex B r1 #1: bindings during the fill

class _Filling(sp.PaymentSupervisionMixin):
    """The real _commit_payment_once over stubbed bindings and a closure that pauses after each focus."""

    def __init__(self, cart_after, policy_after=None):
        self.cart_calls, self.writes, self.cart_after, self.policy_after = 0, [], cart_after, policy_after
        self.pending: dict = {}

    async def _payment_is_current(self, i, during_fill=False):
        return True

    async def _cart_current(self, i):
        self.cart_calls += 1
        return self.cart_calls <= self.cart_after  # the first call is the commit's own freshness pass

    async def _payment_scope_current(self, i, receiving):
        return True

    async def _owner_chain_current(self, i, d, point):
        return True

    async def _shown_documents(self, i):
        return {d.frame_id for d in i.documents}

    async def _payment_retention(self, i, d):
        return [{"token": f["token"], "state": "held", "length": 1} for f in self.pending.pop(d.object_id)]

    async def _top_navigated(self, i):
        return False

    async def _cdp(self, method, params=None, session_id=None, timeout=None):
        obj, fn = params["objectId"], params["functionDeclaration"]
        if "this.commit(" in fn:
            self.pending[obj] = list(params["arguments"][0]["value"])
            self.queue = list(self.pending[obj])
            self.done = 0
        elif self.queue:  # resume(): the setter of the field focused before the pause
            self.writes.append(self.queue.pop(0)["token"])
            self.done += 1
        if self.queue:
            return {"result": {"result": {"value": {"pending": True, "filled_fields": self.done, "x": 1, "y": 1}}}}
        return {"result": {"result": {"value": {"success": True, "filled_fields": self.done}}}}


def _two_document_fill(sup, policy=None):
    docs = (PaymentDocument("top", "page", "o-top", MERCHANT, _controls("cc-name"), clock_anchor=time.monotonic()),
            PaymentDocument("kps", "s-kps", "o-kps", KPS, _controls("cc-number", "cc-csc", "cc-exp"),
                            clock_anchor=time.monotonic()))
    i = PaymentInspection("b" * 32, "page", "target", MERCHANT, docs, _TREE, time.monotonic() + 60, owner=sup,
                          unreviewed_origins=(KPS,), witnesses=(("page", "w-top"),), policy_check=policy)
    fills = [{"document": 0, "index": 0, "token": "cc-name", "value": "x"}] + [
        {"document": 1, "index": n, "token": t, "value": "x"} for n, t in enumerate(("cc-csc", "cc-exp", "cc-number"))]
    return asyncio.run(sup._commit_payment_once(i, fills, None, strict=True))


@pytest.mark.parametrize("cart_after, writes, filled", [
    (99, ["cc-name", "cc-csc", "cc-exp", "cc-number"], 4),  # the cart holds: every field is written
    (1, [], 0),  # the total changes on the first focus (merchant holder field): nothing written
    (2, ["cc-name"], 1),  # ... after the merchant document, before the hosted form: partial, reported
    (4, ["cc-name", "cc-csc"], 2),  # ... on a later focus inside the hosted form
])
def test_an_unreviewed_fill_rebinds_the_cart_between_documents_and_after_each_focus(cart_after, writes, filled):
    sup = _Filling(cart_after)
    out = _two_document_fill(sup)
    assert sup.writes == writes
    if filled == 4:
        assert out["success"] is True
    else:
        assert out["error_type"] == "payment_cart_changed" and out.get("filled_fields", 0) == filled
        assert out.get("partially_filled", False) is (filled > 0)


def test_switching_off_part_way_stops_the_fill_and_says_what_was_written():
    reads = iter([True, True, True, False])  # the commit's pass, the first focus, between documents, then off
    sup = _Filling(99)
    out = _two_document_fill(sup, policy=lambda: next(reads))
    assert out["error_type"] == "payment_destination_disabled" and out["filled_fields"] == 1
    assert sup.writes == ["cc-name"]
    bvp._commit_text(out)
    assert "some card fields were written" in out["error"]
    cart = {"success": False, "error_type": "payment_cart_changed", "filled_fields": 1, "partially_filled": True}
    bvp._commit_text(cart)
    assert "some card fields were written" in cart["error"]


def test_switching_off_before_the_first_setter_names_the_lock_and_payment_close():
    """r8 (Codex P2, Kimi P2): flipped after the commit fence, at the first paced check: nothing written, the lock held
    (a managed browser claimed it before the card read), so the text names the lock and payment_close."""
    reads = iter([True, False])  # the commit's pass, then off at the first focus
    sup = _Filling(99)
    out = _two_document_fill(sup, policy=lambda: next(reads))
    assert out["error_type"] == "payment_destination_disabled" and out.get("filled_fields", 0) == 0, out
    assert sup.writes == []
    locked, plain = dict(out), dict(out)
    bvp._commit_text(locked, locked=True)
    bvp._commit_text(plain)
    assert locked["error"] == bvp._DESTINATION_DISABLED_LOCKED and "payment_close" in locked["error"]
    assert plain["error"] == bvp._DESTINATION_DISABLED + bvp._READ_NOT_WRITTEN


def test_typed_unsupported_result_carries_no_page_path(flow):
    """Codex B r1 #8: the reviewed pass's hint keeps registry origins and fixed text in a typed result."""
    paypal = "https://www.paypal.com"
    tree = (("top", "", MERCHANT + "/checkout", MERCHANT, ""),
            ("p", "", paypal + "/payment-ref-ABCsecret", paypal, "top"))
    with pytest.raises(PaymentPolicyError) as reviewed:
        sp._explained_card_documents([], MERCHANT, tree, (paypal,))
    assert "ABCsecret" in str(reviewed.value)  # the untyped reviewed refusal is unchanged
    run, _events = flow
    run.state["reviewed"] = reviewed.value
    run.state["discovery"] = PaymentDestinationError("payment_fields_unsupported", sp.FIELDS_UNSUPPORTED,
                                                     {"unreviewed_frames_inspected": 0})
    out = run(cart=CART, approve_origins=[KPS])
    assert out["error_type"] == "payment_fields_unsupported"
    assert paypal in out["reviewed_refusal"] and "ABCsecret" not in json.dumps(out)


# ----------------------------------------------------------------------------------------------- Codex B r2

class _WrittenDocumentChanges(_Filling):
    """The real during-fill freshness over the stubbed tree: the merchant document's input handler injects a card
    field into it once its holder field is written (its valid() turns false)."""

    _payment_is_current = sp.PaymentSupervisionMixin._payment_is_current

    def __init__(self):
        super().__init__(cart_after=99)
        self._state_lock, self._active, self._page_session_id = threading.Lock(), True, "page"

    async def _payment_tree(self, sid, child_sessions=None):
        return _TREE

    async def _cdp(self, method, params=None, session_id=None, timeout=None):
        if "this.valid()" in params["functionDeclaration"]:
            changed = params["objectId"] == "o-top" and "cc-name" in self.writes
            return {"result": {"result": {"value": not changed}}}
        return await super()._cdp(method, params, session_id, timeout)


def test_an_already_written_document_that_changes_stops_the_fill():
    """Codex B r2 #1: every receiving document's valid() runs during the fill, those already written included."""
    sup = _WrittenDocumentChanges()
    out = _two_document_fill(sup)
    assert sup.writes == ["cc-name"]
    assert out == {"success": False, "error_type": "payment_page_changed", "filled_fields": 1, "partially_filled": True}


class _Replies(sp.PaymentSupervisionMixin):
    """One document's commit over scripted closure replies; an exception is a lost reply."""

    def __init__(self, replies):
        self.replies = list(replies)

    async def _cdp(self, method, params=None, session_id=None, timeout=None):
        reply = self.replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return {"result": {"result": {"value": reply}}}


def _pending(n):
    return {"pending": True, "filled_fields": n, "x": 1, "y": 1}


@pytest.mark.parametrize("replies, paced, error_type, filled", [
    ([_pending(0), _pending(1), RuntimeError("lost")], True, "payment_transport_uncertain", 1),
    ([_pending(0), _pending(1), {"pending": True, "filled_fields": 1}], True, "payment_result_invalid", 1),  # no x/y
    ([_pending(0), _pending(1), _pending(0)], True, "payment_result_invalid", 1),  # the count went backwards
    ([_pending(0), _pending(1), _pending(2), {"success": True, "filled_fields": "3"}], True,
     "payment_result_invalid", 2),  # a malformed final answer is no success
    ([RuntimeError("lost")], False, "payment_transport_uncertain", 0),  # unpaced: the commit call ran the setters
])
def test_a_lost_or_malformed_reply_after_a_write_reports_what_may_have_been_written(replies, paced, error_type, filled):
    """Codex B r2 #2: the last acknowledged count survives, and a write whose outcome is unknown is never reported
    as nothing written."""
    tokens = ("cc-csc", "cc-exp", "cc-number")
    doc = PaymentDocument("kps", "s-kps", "o-kps", KPS, _controls(*tokens))
    fills = [{"index": n, "token": t, "value": "x"} for n, t in enumerate(tokens)]

    async def check(point):
        return True

    out = asyncio.run(_Replies(replies)._commit_payment_document(doc, fills, 1000.0, strict=True,
                                                                 paced=check if paced else None))
    assert out == {"success": False, "error_type": error_type, "filled_fields": filled, "partially_filled": True,
                   "write_uncertain": True}
    bvp._commit_text(out)
    assert "may hold values" in out["error"]


@pytest.mark.parametrize("failure", [RuntimeError("target detached"), TimeoutError(),
                                     asyncio.CancelledError()])
def test_a_strict_owner_check_that_fails_in_transport_is_unverifiable(failure):
    """Codex B r2 #5: a CDP error or timeout is unknown, typed; cancellation propagates; the owner is released."""
    released = []

    class Owner(sp.PaymentSupervisionMixin):
        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            if method == "Runtime.callFunctionOn":
                raise failure
            if method == "Runtime.releaseObject":
                released.append(params["objectId"])
            return {"DOM.getFrameOwner": {"result": {"backendNodeId": 1}},
                    "Page.createIsolatedWorld": {"result": {"executionContextId": 2}},
                    "DOM.resolveNode": {"result": {"object": {"objectId": "o"}}},
                    "Runtime.releaseObject": {"result": {}}}[method]

    cancelled = isinstance(failure, asyncio.CancelledError)
    with pytest.raises(asyncio.CancelledError if cancelled else PaymentDestinationError) as caught:
        asyncio.run(Owner()._owner_check("f", "top", "page", "function(){}", strict=True))
    assert cancelled or caught.value.error_type == "payment_page_unverifiable"
    assert released == ["o"]


def test_a_failed_describe_releases_the_object_it_pinned():
    """Codex B r2 #6: the closure is released even when its first describe() throws."""
    class Failing(_DiscoveryPage):
        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            if method == "Runtime.callFunctionOn" and params["objectId"] == "doc-kps" \
                    and "describe()" in params["functionDeclaration"]:
                return {"result": {"exceptionDetails": {"text": "page threw"}}}
            return await super()._cdp(method, params, session_id, timeout)

    page = Failing(_PAGE, exposed={"kps", "ad"}, controls={"kps": _CARD_FORM})
    with pytest.raises(PaymentPolicyError):
        asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True))
    assert "doc-kps" in page.released


def test_clock_anchors_are_kept_per_frame_session(monkeypatch):
    """Codex B r2 #7: object ids are session-scoped; two card documents whose sessions hand out the same id keep
    their own clock anchors (a later anchor would shorten the earlier document's renderer deadline)."""
    tree = (("top", "L0", MERCHANT + "/checkout", MERCHANT, ""), ("kps", "L2", _KPS_URL, KPS, "top"))

    class SameIds(_DiscoveryPage):
        async def _payment_tree(self, sid, child_sessions=None):
            out = await super()._payment_tree(sid, child_sessions)
            child_sessions["kps"] = "s-kps"  # an out-of-process card frame
            return out

        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            if method == "Runtime.evaluate":
                return {"result": {"result": {"objectId": "1"}}}
            if method == "Runtime.callFunctionOn" and "describe()" in params["functionDeclaration"]:
                tokens = ("cc-name",) if session_id == "page" else _KPS_SET[1:]
                return {"result": {"result": {"value": [_desc(n, t) for n, t in enumerate(tokens)]}}}
            return await super()._cdp(method, params, session_id, timeout)

    clock = iter(range(1000))  # every monotonic read is a later tick
    monkeypatch.setattr(sp, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    i = asyncio.run(SameIds(tree, exposed={"kps"}, controls={})._inspect_payment("", (), (STRIPE,), unreviewed=True))
    top, kps = i.documents
    assert (top.frame_session, kps.frame_session) == ("page", "s-kps") and top.object_id == kps.object_id
    assert top.clock_anchor < kps.clock_anchor


# ----------------------------------------------------------------------------------------------- Codex B r3

_UNCERTAIN = {"success": False, "partially_filled": True, "write_uncertain": True}


@pytest.mark.parametrize("replies, paced, expected", [
    # An answer that counts a write but does not flag it partial is normalised: never "no card field was written".
    ([{"success": False, "error_type": "payment_fields_changed", "filled_fields": 1}], False,
     {"success": False, "error_type": "payment_fields_changed", "filled_fields": 1, "partially_filled": True}),
    ([{"success": False, "error_type": "payment_fields_changed", "filled_fields": 1, "partially_filled": False}], False,
     {"success": False, "error_type": "payment_fields_changed", "filled_fields": 1, "partially_filled": True}),
    # A success that does not count every field, a count past the fills, a failure without its type, a count that
    # went backwards: invalid, with what may have been written.
    ([_pending(0), _pending(1), {"success": True, "filled_fields": 0}], True,
     {**_UNCERTAIN, "error_type": "payment_result_invalid", "filled_fields": 1}),
    ([{"success": True}], False, {**_UNCERTAIN, "error_type": "payment_result_invalid", "filled_fields": 0}),
    ([{"success": False, "filled_fields": 9}], False,
     {**_UNCERTAIN, "error_type": "payment_result_invalid", "filled_fields": 0}),
    ([{"success": False, "filled_fields": 0}], False,
     {**_UNCERTAIN, "error_type": "payment_result_invalid", "filled_fields": 0}),
    ([_pending(0), _pending(2), {"success": False, "error_type": "payment_fields_changed", "filled_fields": 1}], True,
     {**_UNCERTAIN, "error_type": "payment_result_invalid", "filled_fields": 2}),
    # Codex B r5 #2: an error type that is no string (unhashable) keeps the acknowledged count.
    ([_pending(0), _pending(1), {"success": False, "error_type": [], "filled_fields": 1}], True,
     {**_UNCERTAIN, "error_type": "payment_result_invalid", "filled_fields": 1}),
    # Codex B r3 #2: a focus point that is not two finite numbers stops before any setter, in every document.
    ([{"pending": True, "filled_fields": 0, "x": None, "y": "unknown"}, {"success": True, "filled_fields": 3}], True,
     {**_UNCERTAIN, "error_type": "payment_result_invalid", "filled_fields": 0}),
    ([{"pending": True, "filled_fields": 0, "x": True, "y": 1}, {"success": True, "filled_fields": 3}], True,
     {**_UNCERTAIN, "error_type": "payment_result_invalid", "filled_fields": 0}),
])
def test_final_answers_are_checked_strictly_and_never_report_a_write_away(replies, paced, expected):
    """Codex B r3 #1/#2."""
    tokens = ("cc-csc", "cc-exp", "cc-number")
    doc = PaymentDocument("top", "page", "o-top", MERCHANT, _controls(*tokens))
    fills = [{"index": n, "token": t, "value": "x"} for n, t in enumerate(tokens)]

    async def check(point):
        return True

    out = asyncio.run(_Replies(replies)._commit_payment_document(doc, fills, 1000.0, strict=True,
                                                                 paced=check if paced else None))
    assert out == expected
    bvp._commit_text(out)
    assert "no card field was written" not in out["error"]


def test_a_cancelled_inspection_releases_every_closure_it_pinned():
    """Codex B r3 #4: cancelled while a document's describe() is in flight, the inspection releases that closure and
    the earlier ones, then propagates the cancellation."""
    class Cancelled(_DiscoveryPage):
        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            if method == "Runtime.callFunctionOn" and params["objectId"] == "doc-kps" \
                    and "describe()" in params["functionDeclaration"]:
                raise asyncio.CancelledError
            return await super()._cdp(method, params, session_id, timeout)

    page = Cancelled(_PAGE, exposed={"kps", "ad"}, controls={"kps": _CARD_FORM})
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True))
    assert {"doc-top", "doc-ad", "doc-kps"} <= set(page.released)


# ----------------------------------------------------------------------------------------------- Codex B r4

@pytest.mark.parametrize("text", [
    "x\n" * 99985 + "Total EUR 22.66" + " " * 30 + ")",  # r4 #3: the bracket after the cut is unseen
    # r5 #1: a conflicting total whose digits fall after the cut
    "Total EUR 22.66\n" + "x" * (200000 - len("Total EUR 22.66\n") - len("\nTotal EUR ")) + "\nTotal EUR 100.00",
], ids=["bracket-after-cut", "total-digits-after-cut"])
def test_a_text_cut_at_its_size_limit_is_never_matched(text):
    """Codex B r4 #3, r5 #1: whatever lies past the cut is unseen, so a truncated reading is never matched."""
    values = {"__TEXT__": json.dumps(text), "__LATER__": json.dumps(text), "__WITNESS__": sp._AMOUNT_WITNESS,
              "__CENTS__": "2266", "__CURRENCY__": json.dumps("EUR")}
    out = _node(re.sub("|".join(values), lambda m: values[m.group(0)], _WITNESS_HARNESS))
    assert out["pin"]["state"] != "matched" and out["pin"]["unclear"] is True


@pytest.mark.parametrize("replies, paced", [
    ([_pending(0), {"success": False, "error_type": "payment_fields_changed"}], True),  # a failure without its count
    ([{"success": False, "error_type": "payment_unexpected", "filled_fields": 0}], False),  # not the closure's type
])
def test_a_failure_needs_its_count_and_one_of_the_closures_error_types(replies, paced):
    """Codex B r4 #1: anything else may have followed a write: invalid, with write uncertainty."""
    doc = PaymentDocument("top", "page", "o-top", MERCHANT, _controls("cc-name"))

    async def check(point):
        return True

    out = asyncio.run(_Replies(replies)._commit_payment_document(
        doc, [{"index": 0, "token": "cc-name", "value": "x"}], 1000.0, strict=True, paced=check if paced else None))
    assert out == {**_UNCERTAIN, "error_type": "payment_result_invalid", "filled_fields": 0}


def test_every_pre_write_refusal_of_the_closure_counts_zero_and_every_stop_has_text():
    """Codex B r4 #1: the closure sends an explicit zero before any write, and each stop commit_payment can return
    has fixed text, in both its nothing-written and its partial form."""
    harness = _INSPECT_HARNESS.split("const d = api.describe();")[0] + (
        "process.stdout.write(JSON.stringify([api.commit([], 1e9, false, false), api.commit([], 1e9, false, false)]));")
    script = harness.replace("__INSPECT__", sp._INSPECT_DISCOVERY).replace(
        "__CASE__", json.dumps({"inputs": [["cc-number", False]]}))
    invalid, used = _node(script)
    assert invalid == {"success": False, "error_type": "payment_fields_invalid", "filled_fields": 0}
    assert used == {"success": False, "error_type": "payment_fields_changed", "filled_fields": 0}
    assert sp._valid_document_result(invalid, 1) and sp._valid_document_result(used, 1)
    stops = sp._DOCUMENT_ERRORS | sp._PACED_STOPS | {"payment_transport_uncertain", "payment_result_invalid",
                                                     "payment_consent_consumed", "payment_fields_not_retained"}
    for error_type in stops:
        for filled in (0, 1):
            out = {"success": False, "error_type": error_type, "filled_fields": filled, "partially_filled": filled > 0}
            bvp._commit_text(out)
            assert out.get("error"), error_type
            assert not (filled and "no card field was written" in out["error"]), error_type


def test_a_cancelled_release_still_attempts_every_release_and_keeps_the_original_error():
    """Codex B r4 #4: the release pass goes on past a cancelled release; the inspection's own refusal is raised."""
    class CancelledRelease(_DiscoveryPage):
        attempts = None  # the cleanup's release calls, once the refusal happened

        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            if method == "Runtime.callFunctionOn" and params["objectId"] == "doc-last" \
                    and "describe()" in params["functionDeclaration"]:
                self.attempts = []
                return {"result": {"exceptionDetails": {"text": "page threw"}}}
            if self.attempts is not None and method in ("Runtime.releaseObject", "Target.detachFromTarget"):
                self.attempts.append(params.get("objectId") or params.get("sessionId"))
                if len(self.attempts) == 1:
                    raise asyncio.CancelledError  # the first release of the cleanup pass is cancelled
            return await super()._cdp(method, params, session_id, timeout)

    # a merchant-origin frame, read last: its failure ends the inspection (an unrelated frame's is left out)
    frames = (*_PAGE, ("last", "L9", MERCHANT + "/frame", MERCHANT, "top"))
    page = CancelledRelease(frames, exposed={"kps", "ad", "last"}, controls={"kps": _CARD_FORM})
    with pytest.raises(PaymentPolicyError):
        asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=True))
    assert {"doc-top", "doc-ad", "doc-kps", "doc-last"} <= set(page.attempts)


# ----------------------------------------------------------------------------------------------- Codex B r5

def test_a_cancelled_release_after_a_commit_still_attempts_every_release_once():
    """Codex B r5 #3: the completed inspection's release pass goes on past a cancelled release, never surfaces that
    cancellation to the commit, and a second release does not wait on or re-run the finished pass."""
    class Releasing(sp.PaymentSupervisionMixin):
        def __init__(self):
            self.attempts = []

        async def _cdp(self, method, params=None, session_id=None, timeout=None):
            self.attempts.append(params.get("objectId") or params.get("sessionId"))
            if len(self.attempts) == 1:
                raise asyncio.CancelledError
            return {"result": {}}

    sup = Releasing()
    i = PaymentInspection(
        "c" * 32, "page", "target", MERCHANT,
        (PaymentDocument("top", "page", "o-top", MERCHANT, _controls("cc-name")),
         PaymentDocument("kps", "s-kps", "o-kps", KPS, _controls("cc-number", "cc-csc", "cc-exp"))),
        _TREE, time.monotonic() + 60, owner=sup, child_sessions={"kps": "s-kps"},
        frame_owners={"top": ("page", [("kps", "owner-kps")])}, absence=(("page", "absent-top"),),
        witnesses=(("page", "w-top"),))

    async def twice():
        await sup._release_once(i)
        await sup._release_once(i)

    asyncio.run(twice())
    assert sup.attempts == ["owner-kps", "o-top", "o-kps", "absent-top", "w-top", "s-kps"]


@pytest.mark.parametrize("total,cents", [("22.60", 2260), ("0.05", 5), ("100.00", 10000)])
def test_cents_reads_two_decimal_totals(total, cents):
    assert bvp._cents(SimpleNamespace(total=total, currency="EUR")) == (cents, "EUR")


@pytest.mark.parametrize("total", ["22.6", "22", "22.660", "022.60"])
def test_cents_refuses_other_shapes_instead_of_misreading_them(total):
    # J-0659: "22.6" used to read as 226 cents, "22" as 22, "22.660" as 22660.
    with pytest.raises(ValueError):
        bvp._cents(SimpleNamespace(total=total, currency="EUR"))
