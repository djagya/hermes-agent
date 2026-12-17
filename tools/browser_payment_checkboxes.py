"""A checkout's checkboxes in the payment lock (checkout-consent): whose checked / required state may leave the
payment tab, the Pay press refused while Pay's page has a required box that is not ticked, the shop's terms box Hermes
ticks before a Pay press the owner's card approved (D-2371 a), and a review the shop shows again after Pay (the order
status is unknown then). The page scripts that read the boxes are ``browser_payment_surface._DESCRIBE``."""

from __future__ import annotations

import re
from typing import Any, Optional

from tools import browser_payment_surface as surface
from tools.browser_payment_press_kind import _pay_press

REQUIRED_UNCHECKED = "payment_required_unchecked"
_REQUIRED_UNCHECKED_TEXT = (
    "The page marks a checkbox as required and it is not ticked (required_unchecked: its ref and caption), so nothing "
    "was pressed. Do not tick it yourself: tell the owner (Danil) which box blocks and what its caption says; whether "
    "it may be ticked is his decision.")
_REQUIRED_AFTER_TICK_TEXT = (
    "Hermes ticked the shop's terms checkbox (ticked_terms), and the page then marks another checkbox as required that "
    "is not ticked (required_unchecked: its ref and caption), so Pay was not pressed. Do not tick it yourself: tell the "
    "owner (Danil) which box blocks and what its caption says; whether it may be ticked is his decision.")
_PAY_NOT_PRESSED_TEXT = (
    "Hermes ticked the shop's terms checkbox (ticked_terms) and then could not press Pay{why}; Pay was not pressed. "
    "Call payment_controls again; do not tick a box yourself.")
TERMS_NOT_TICKED = "payment_terms_not_ticked"
_TERMS_NOT_TICKED_TEXT = (
    "Hermes did not tick the shop's terms checkbox (terms_not_ticked: its ref and caption): more than one box reads as "
    "the shop's terms, the box could not be clicked, its click failed after it was sent (it may be ticked or not), or "
    "it does not read as ticked after the click. Pay was not pressed. Do not tick a box or press Pay yourself: tell "
    "the owner (Danil) which box it is.")

# D-2371 a: the shop's terms box is a box whose whole caption is the shop's terms and nothing else. Every word of it
# is one of these (the shop's legal documents, reading or accepting them, the words that join them; no number), and
# it names the shop's terms (_TERMS; "terms of service" and "conditions of sale" count only as that whole phrase, so
# "the Terms and Conditions of the service" is an add-on's terms). Any other word (a consent, a contact, an upsell, a subscription, a waiver, a
# payment provider) or a number: no terms box, Hermes ticks nothing and Sera asks the owner. No word of it names a
# consent, a contact, marketing, data sharing, a subscription, a waiver, a paid add-on or a provider on its own; a
# caption that is one needs a word outside the table. Add a word only for a shop system's own default caption, pinned
# with its source in test_browser_payment_checkboxes (its consent row shows the topic word still refuses; it cannot
# prove the new word harmless, so read each addition against real consent wordings).
_TERMS_WORDS = frozenset("""
    agb agbs allgemeine allgemeinen geschäftsbedingungen widerrufsbelehrung datenschutzerklärung
    datenschutzbestimmungen datenschutzhinweise hinweise gewährleistungsrechte gewährleistungsrechten
    terms conditions privacy policy general
    gelesen akzeptiere akzeptieren akzeptiert stimme einverstanden erkläre bestätige kenntnis genommen
    read agree accept accepted acknowledge
    ich habe die den der und sie diese ihnen mich damit hiermit dass mit bin zu zur i have to the and of with
    website shop shops store our unsere unseren unserer ihres deren geltung sowie diesen widerrufsbestimmungen
    kundeninformationen
    you your must continue purchase order understood acceptance cancellation rights apply checkbox
    du deiner dich musst zustimmen um dem einkauf fortzufahren bestellung erklärst uneingeschränkt bestätigung annahme
    bitte nehmen unser des es gelten
    will adhere them unconditionally been informed about my right withdrawal wurde über mein widerrufsrecht
    widerrufsrechts informiert
""".split())
_TERMS = re.compile(r"\bAGBs?\b|Geschäftsbedingungen|\bterms\s*(?:and|&)\s*conditions\b"
                    r"|\bterms\s+of\s+(?:sale|service)\b|\bconditions\s+of\s+sale\b", re.IGNORECASE)


# The point a click on an element lands on, the very point it tested: ``{x, y}`` (in its document's viewport) of the
# element or something in it that is no link nested in it (the centre first, else a grid of points of it), ``null``
# (none), with ``left, top``: its document's root box in that viewport (aim_point maps the point to the session's).
# A link nested in a wrapping label (the AGB link) would open, not tick.
_AIM = r"""function(){ const doc = this.ownerDocument, r = this.getBoundingClientRect();
  const d = doc.documentElement.getBoundingClientRect();
  const free = (x, y) => { const h = doc.elementFromPoint(x, y);
    if (!h || !(h === this || this.contains(h))) return false;
    const a = h.closest('a, [role=link]'); return !(a && a !== this && this.contains(a)); };
  const at = (x, y) => ({x, y, left: d.left, top: d.top});
  if (free(r.left + r.width / 2, r.top + r.height / 2)) return at(r.left + r.width / 2, r.top + r.height / 2);
  for (const fy of [0.5, 0.2, 0.8, 0.35, 0.65]) for (const fx of [0.05, 0.15, 0.3, 0.5, 0.7, 0.85, 0.95]) {
    const x = r.left + r.width * fx, y = r.top + r.height * fy; if (free(x, y)) return at(x, y); }
  return null; }"""


async def aim_point(sup: Any, sid: str, element: str) -> tuple:
    """Where a click on ``element`` lands, in the viewport of ``sid``'s frame (the local root; a document in a child
    frame of the same process sits at an offset in it): the point the page script tested (the centre of the element's
    box, or, when a link nested in it sits there, a point of it that is no link), moved by the offset of its
    document's root box between the two viewports. ``SurfaceRefused``: the element is not rendered, or no point of it
    is clear of a link in it (a click there would open the link)."""
    quads = (await sup._cdp("DOM.getContentQuads", {"objectId": element}, session_id=sid))["result"]["quads"]
    if not quads:
        raise surface.SurfaceRefused("control not rendered")
    aim = (await sup._cdp("Runtime.callFunctionOn", {"objectId": element, "functionDeclaration": _AIM,
                                                     "returnByValue": True}, session_id=sid))["result"]["result"]
    if not isinstance(aim.get("value"), dict):
        raise surface.SurfaceRefused("no point of the control is clear of a link in it")
    root = (await sup._cdp("Runtime.callFunctionOn", {"objectId": element, "functionDeclaration":
                                                      "function(){return this.ownerDocument.documentElement}"},
                           session_id=sid))["result"]["result"]["objectId"]
    try:
        border = (await sup._cdp("DOM.getBoxModel", {"objectId": root}, session_id=sid))["result"]["model"]["border"]
    finally:
        try:
            await sup._cdp("Runtime.releaseObject", {"objectId": root}, session_id=sid)
        except Exception as exc:  # health: allow BLE001 -- a navigation already destroyed it; the point is still read
            surface.logger.debug("payment aim: root handle not released: %s", exc)
    a = aim["value"]
    return a["x"] + border[0] - a["left"], a["y"] + border[1] - a["top"]


def terms_box(caption: str) -> bool:
    """Whether a checkbox's caption names the shop's terms and every word (or number) of it is in ``_TERMS_WORDS``."""
    caption = caption.replace("\u00ad", "")  # a soft hyphen a template sets inside a word (plentyShop) is no word break
    words = re.findall(r"[^\W_]+", _TERMS.sub(" ", caption).lower())
    return bool(_TERMS.search(caption)) and all(w in _TERMS_WORDS for w in words)


def state_readable(sup: Any, tree: tuple, fid: str) -> bool:
    """Whether the checked / required state of document ``fid``'s boxes may leave the payment tab (``tree``: its
    ``(frame id, loader, url, origin, parent)`` rows, the top first): only on its top document and only when no
    document in the lock can read the filled card (``surface.detail_safe``). Elsewhere a page that can read the card
    could encode it in which boxes it ticks or marks required."""
    return bool(tree) and fid == tree[0][0] and surface.detail_safe(sup, [(r[0], r[2], r[3]) for r in tree])


def scoped(controls: list, buy: dict) -> list:
    """The listed ``controls`` that belong to ``buy``'s press: those not in another form than Buy's (a footer newsletter
    form's required box does not stop Buy's own form; a box in no form, as in a script-validated checkout, stays)."""
    return [c for c in controls if c["_form"] is None or buy["_form"] is None or c["_form"] == buy["_form"]]


def unticked(controls: list) -> list:
    """The listed checkboxes the page marks required that are not ticked (only where their state was read)."""
    return [c for c in controls if c["role"] == "checkbox" and c.get("required") is True and c.get("checked") is False]


def _named(sup: Any, boxes: list) -> list:
    """Each box's ref in the latest listing (None: not in it) and caption."""
    with surface._LOCK:
        refs = {spec: ref for ref, spec in (surface._ISSUED.get(sup) or {}).items()}
    return [{"ref": refs.get(c["_spec"]), "text": c["text"]} for c in boxes]


def unticked_refusal(sup: Any, boxes: list, ticked: Optional[list] = None) -> dict:
    """``payment_required_unchecked``: Pay was not pressed (``ticked``: the terms box Hermes ticked before)."""
    out = {**surface._refusal(REQUIRED_UNCHECKED, _REQUIRED_UNCHECKED_TEXT), "required_unchecked": _named(sup, boxes)}
    if ticked:
        out.update(error=_REQUIRED_AFTER_TICK_TEXT, ticked_terms=ticked)
    return out


async def _listed(sup: Any) -> tuple:
    """The payment tab's top document URL now and every listed control (their page objects released)."""
    _page_sid, tree, child_sessions, listed, _checkout = await surface._list_all(sup)
    await surface._release(sup, child_sessions, listed)
    return tree[0][2], [c for _f, _s, _a, cs, _l in listed for c in cs]


def _not_ticked(sup: Any, boxes: list, out: Optional[dict] = None) -> dict:
    """``payment_terms_not_ticked`` naming ``boxes``, or the tick click's own refusal ``out``: Pay was not pressed."""
    return {**surface._refusal(TERMS_NOT_TICKED, _TERMS_NOT_TICKED_TEXT), **(out or {}),
            "terms_not_ticked": _named(sup, boxes)}


async def press(sup: Any, spec: tuple, progress: list, deadline: float, gate: Any) -> dict:
    """payment_click's click of the listed control ``spec``. Before a Pay-like press ``surface._click`` would admit,
    Pay's own document is read: a box it marks required and that is not ticked refuses the press
    (``payment_required_unchecked``), except, on a press the owner's card covered (D-2371 a: an approved total, or a
    fill-only card's approval with the owner's go; every card names the tick) while the top document is on the
    merchant's own site (never a bank's or provider's page), the one box whose caption names the shop's terms. That box,
    when not ticked, is ticked first by one trusted click through the same click path and must read back ticked; then
    Pay is pressed once and the answer names it (``ticked_terms``). ``payment_terms_not_ticked`` (Pay not pressed,
    ``terms_not_ticked`` names the boxes): more than one such box, or the tick refused, failed or not read back."""
    from tools.browser_payment_detect import _shop_page, spent_refusal

    if not _pay_press(spec[2], spec[3]) or surface.admission_refusal(gate) or spent_refusal(gate.gen):
        return await surface._click(sup, spec, progress, deadline, gate)  # it answers the refusal itself
    top_url, listed = await _listed(sup)
    doc = [c for c in listed if c["_spec"][0] == spec[0]]
    buy = next((c for c in doc if c["_spec"] == spec), None)
    if buy is None:  # not listed in its document: its own click refuses it, nothing is ticked for it
        return await surface._click(sup, spec, progress, deadline, gate)
    doc = scoped(doc, buy)
    # an approved total, or (the owner's go in chat) a fill-only card's approval (every card names the tick), on the
    # merchant's own page
    approved = isinstance(gate.approved, tuple) or gate.approved is surface.FILL_ONLY
    approved = approved and _shop_page(sup, gate, top_url)
    terms = [c for c in doc if approved and c["role"] == "checkbox" and c["checked"] is False and c["_terms"]]
    if blocking := [c for c in unticked(doc) if c not in terms]:
        return unticked_refusal(sup, blocking)
    if len(terms) > 1:  # the card names one box: which one is the owner's call
        return _not_ticked(sup, terms)
    ticked = [c["text"] for c in terms]
    if terms:  # a refused tick answers its own refusal (nothing was pressed for it)
        try:  # the tick has its own booking: only a Pay press booked in ``progress`` is an uncertain press
            out = await surface._click(sup, terms[0]["_spec"], [], deadline, gate)
            if out.get("success"):
                after = [c for c in (await _listed(sup))[1] if c["_spec"][0] == spec[0]]
                again = next((c for c in after if c["_spec"] == spec), None)  # its form read again: the tick's
                after = scoped(after, again) if again else []  # handler may add or drop a form; Buy gone: not ticked
                if not any(c["_spec"] == terms[0]["_spec"] and c["checked"] is True for c in after):
                    out = {}  # not read back ticked
                elif later := unticked(after):  # the tick made the page require another box
                    return unticked_refusal(sup, later, ticked)
        except Exception:  # health: allow BLE001 -- the tick failed (it may have landed); Pay is not pressed
            out = {}
        if not out.get("success"):
            return _not_ticked(sup, terms, out)
    try:
        out = await surface._click(sup, spec, progress, deadline, gate)
    except Exception as exc:  # health: allow BLE001 -- Pay was refused before its dispatch: say the tick landed
        if progress or not terms:
            raise
        why = f" ({exc})" if isinstance(exc, surface.SurfaceRefused) else ""
        return {**surface._refusal(surface.UNAVAILABLE, _PAY_NOT_PRESSED_TEXT.format(why=why)), "ticked_terms": ticked}
    return {**out, "ticked_terms": ticked} if terms else out


async def review_back(sup: Any, sid: str, tree: tuple, pay: Optional[dict]) -> Optional[dict]:
    """After a Pay press on the payment tab's top document that navigated (the top document is another one now), a
    document that lists an enabled purchase button again (the shop showed its review once more):
    ``{"required_unchecked": [captions]}``, the boxes it marks required and not ticked (None: their state may not be
    read there). None otherwise. The caller judged the document checkout-like, with no order evidence, no failure
    wording and no detected payment."""
    from tools.browser_payment_press_kind import purchase_button

    row = tree[0]
    if pay is None or pay.get("frame") != row[0] or pay.get("loader") == row[1]:
        return None
    state = state_readable(sup, tree, row[0])
    arr, controls = await surface._listing(sup, row[0], sid, f"{row[0]}|{row[1]}", row[1], True, "", state)
    await sup._release_payment_object(sid, arr)
    buy = next((c for c in controls if purchase_button(c)), None)
    if buy is None:
        return None
    return {"required_unchecked": [c["text"] for c in unticked(scoped(controls, buy))] if state else None}
