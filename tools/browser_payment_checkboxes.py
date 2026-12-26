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
    "was pressed. Tell the owner (Danil) which box blocks and what its caption says; tick it with payment_click only "
    "if he asks you to in chat.")
_REQUIRED_AFTER_TICK_TEXT = (
    "Hermes ticked the shop's terms checkbox (ticked_terms), and the page then marks another checkbox as required that "
    "is not ticked (required_unchecked: its ref and caption), so Pay was not pressed. Tell the owner (Danil) which "
    "box blocks and what its caption says; tick it with payment_click only if he asks you to in chat.")
_PAY_NOT_PRESSED_TEXT = (
    "Hermes ticked the shop's terms checkbox (ticked_terms) and then could not press Pay{why}; Pay was not pressed. "
    "Call payment_controls again; leave_unticked needs the new refs too.")
_LEFT_NOT_LISTED_TEXT = (
    "A ref in leave_unticked is not a control the page shows now (an older listing, or the page changed), so nothing "
    "was ticked or pressed. Call payment_controls again and press Pay with its new refs, leave_unticked included.")
_PAY_MOVED_TEXT = (
    "Hermes ticked the shop's terms checkbox (ticked_terms); the page then changed and Pay is no longer at its place, "
    "so Pay was not pressed. Call payment_controls again and press Pay with its new ref once (leave_unticked needs "
    "the new refs too): the box stays ticked and the owner's approval still covers that one press.")
TERMS_NOT_TICKED = "payment_terms_not_ticked"
_TERMS_NOT_TICKED_TEXT = (
    "Hermes did not tick a checkbox that names the shop's terms (terms_not_ticked: its ref and caption), so Pay was not "
    "pressed. Hermes ticks only a box that is nothing but the shop's terms, on a press the owner's card covered: this "
    "box holds other words, more than one box reads as the shop's terms, the card does not cover this press, the box "
    "could not be clicked, its click failed after it was sent (it may be ticked or not), or it does not read as ticked "
    "after the click. Tell the owner (Danil) each box's caption and ask. Tick a box with payment_click only if he asks "
    "you to in chat. Then press Pay again, with the refs of the boxes he said to leave unticked in leave_unticked (a "
    "null ref: call payment_controls again first).")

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
    you your must continue purchase order understood acceptance rights apply checkbox
    du deiner dich musst zustimmen um dem einkauf fortzufahren bestellung erklärst uneingeschränkt bestätigung annahme
    bitte nehmen unser des es gelten
    will adhere them unconditionally been informed about my right wurde über mein widerrufsrecht
    widerrufsrechts informiert
""".split())
# "cancellation" and "withdrawal" count only as the name of the shop's policy or the shopper's right, never on their
# own ("the cancellation of my right of withdrawal", "the withdrawal of my rights" are waivers).
_POLICY = re.compile(r"\b(?:cancellation|withdrawal)\s+(?:policy|rights?)\b|\brights?\s+of\s+withdrawal\b",
                     re.IGNORECASE)
_TERMS = re.compile(r"\bAGBs?\b|Geschäftsbedingungen|\bterms\s*(?:and|&)\s*conditions\b"
                    r"|\bterms\s+of\s+(?:sale|service)\b|\bconditions\s+of\s+sale\b", re.IGNORECASE)


def terms_box(caption: str) -> bool:
    """Whether a checkbox's caption names the shop's terms and every word (or number) of it is in ``_TERMS_WORDS``,
    once the policy and right names (``_POLICY``) and then the terms names (``_TERMS``) are taken out of it, in that
    order: "the withdrawal Terms and Conditions rights" leaves "withdrawal" and "rights" apart, no policy name."""
    caption = caption.replace("\u00ad", "")  # a soft hyphen a template sets inside a word (plentyShop) is no word break
    words = re.findall(r"[^\W_]+", _TERMS.sub(" ", _POLICY.sub(" ", caption)).lower())
    return bool(_TERMS.search(caption)) and all(w in _TERMS_WORDS for w in words)


def terms_row(row: dict) -> bool:
    """Whether a described checkbox row is the shop's terms box: no naming source dropped for its field, and both its
    ``label`` (what names it on its own) and its whole ``text`` (the descriptions too) read as terms. A description may
    refuse a box ("and the newsletter"), never make one ("I accept" described by "the AGB")."""
    return row.get("dropped") is not True and terms_box(str(row.get("label") or "")) and terms_box(str(row.get("text") or ""))


def names_terms(row: dict) -> bool:
    """Whether a described checkbox row names the shop's terms at all (``_TERMS`` in its ``label`` or its whole
    ``text``), whatever else it says: a box Hermes may not tick still stops the press (``press``)."""
    return any(_TERMS.search(str(row.get(k) or "").replace("\u00ad", "")) for k in ("label", "text"))


def state_readable(sup: Any, tree: tuple, fid: str) -> bool:
    """Whether the checked / required state of document ``fid``'s boxes may leave the payment tab (``tree``: its
    ``(frame id, loader, url, origin, parent)`` rows, the top first): only on its top document and only when no
    document in the lock can read the filled card (``surface.detail_safe``). Elsewhere a page that can read the card
    could encode it in which boxes it ticks or marks required."""
    return bool(tree) and fid == tree[0][0] and surface.detail_safe(sup, [(r[0], r[2], r[3]) for r in tree])


def scoped(controls: list, buy: dict) -> list:
    """The listed ``controls`` that belong to ``buy``'s press: those in no form (as in a script-validated checkout), those
    in Buy's own form, and all of them when Buy is in no form (a script submits every form). A footer newsletter form's
    required box does not stop a Buy in another form."""
    return [c for c in controls if c["_form"] is None or buy["_form"] is None or c["_form"] == buy["_form"]]


def unticked(controls: list) -> list:
    """The listed checkboxes the page marks required that are not ticked (only where their state was read)."""
    return [c for c in controls if c["role"] == "checkbox" and c.get("required") is True and c.get("checked") is False]


def stray_terms(doc: list, terms: list) -> list:
    """The unticked, enabled boxes of ``doc`` that name the shop's terms and Hermes may not tick (another word, a dropped
    source, no card of the owner's), when no plain terms box (``_terms``) is ticked and none is about to be (``terms``:
    the ones Hermes ticks). With one, an optional mixed box (newsletter, plan, club terms) is left alone; without, the
    owner decides: Sera ticks it on his word (D-2381 a) or names it in ``leave_unticked`` (then it is not in ``doc``)."""
    boxes = [c for c in doc if c["role"] == "checkbox"]
    if terms or any(c["checked"] is True and c["_terms"] for c in boxes):
        return []
    return [c for c in boxes if c["checked"] is False and c["disabled"] is not True and c["_names_terms"]]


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


def _again(listed: list, control: dict) -> Optional[dict]:
    """``control`` again in ``listed`` after the tick, else None: its ``_spec`` with the caption's first ``_MAX_TEXT``
    characters, since an error message described after the label goes away once the box is ticked."""
    def place(c: dict) -> tuple:
        return (*c["_spec"][:3], c["_spec"][3][:surface._MAX_TEXT])
    return next((c for c in listed if place(c) == place(control)), None)


async def _listed(sup: Any) -> tuple:
    """The payment tab's top document URL now and every listed control (their page objects released)."""
    _page_sid, tree, child_sessions, listed, _checkout = await surface._list_all(sup)
    await surface._release(sup, child_sessions, listed)
    return tree[0][2], [c for _f, _s, _a, cs, _l in listed for c in cs]


def _not_ticked(sup: Any, boxes: list, out: Optional[dict] = None) -> dict:
    """``payment_terms_not_ticked`` naming ``boxes``, or the tick click's own refusal ``out``: Pay was not pressed."""
    return {**surface._refusal(TERMS_NOT_TICKED, _TERMS_NOT_TICKED_TEXT), **(out or {}),
            "terms_not_ticked": _named(sup, boxes)}


def _pay_not_pressed(ticked: list, why: str) -> dict:
    """The terms box is ticked and Pay was not pressed (``why``: the reason, or none)."""
    return {**surface._refusal(surface.UNAVAILABLE, _PAY_NOT_PRESSED_TEXT.format(why=why)), "ticked_terms": ticked}


async def press(sup: Any, spec: tuple, progress: list, deadline: float, gate: Any, ticking: list,
                left: Any = ()) -> dict:
    """payment_click's click of the listed control ``spec``. Before a Pay-like press ``surface._click`` would admit,
    Pay's own document is read: a box it marks required and that is not ticked refuses the press
    (``payment_required_unchecked``), except, on a press the owner's card covered (D-2371 a: an approved total, or a
    fill-only card's approval with the owner's go; every card names the tick) while the top document is on the
    merchant's own site or the approved checkout's own page, a provider's too when the checkout runs there (never a
    bank's or another provider page: ``_shop_page``), the one box whose caption names the shop's terms (its state is
    read only where ``state_readable`` allows: not on a card origin's page). That box,
    when not ticked, is ticked first by one trusted click through the same click path and must read back ticked; then
    Pay is pressed once and the answer names it (``ticked_terms``). ``payment_terms_not_ticked`` (Pay not pressed,
    ``terms_not_ticked`` names the boxes): when no plain terms box is ticked or about to be, a box that names the shop's
    terms and Hermes may not tick (``stray_terms``); more than one plain terms box; or the tick refused, failed or not
    read back (that read-back also catches a handler that un-ticks the box). ``left``: the listed boxes (``_spec``) the
    owner said in chat to leave unticked: never ticked here and no stop, unless the page marks one required; one the page
    does not list now refuses the press.
    ``ticking`` gets an item once a tick may be on the wire: the caller's own timeout then says so (not "nothing was
    clicked"). After the tick, the box and Buy are found again only by their own listing (``_spec``): Buy not found
    there (a handler moved it): Pay is not pressed and the answer says the box is ticked."""
    from tools.browser_payment_detect import _shop_page, spent_refusal

    if not _pay_press(spec[2], spec[3]) or surface.admission_refusal(gate) or spent_refusal(gate.gen):
        return await surface._click(sup, spec, progress, deadline, gate)  # it answers the refusal itself
    top_url, listed = await _listed(sup)
    doc = [c for c in listed if c["_spec"][0] == spec[0]]
    buy = next((c for c in doc if c["_spec"] == spec), None)
    if buy is None:  # not listed in its document: its own click refuses it, nothing is ticked for it
        return await surface._click(sup, spec, progress, deadline, gate)
    if any(all(c["_spec"] != box for c in listed) for box in left):  # else the tool could tick the very box he left
        return surface._refusal("payment_control_unknown", _LEFT_NOT_LISTED_TEXT)
    doc = scoped(doc, buy)
    # an approved total, or (the owner's go in chat) a fill-only card's approval (every card names the tick), on the
    # merchant's own page
    approved = isinstance(gate.approved, tuple) or gate.approved is surface.FILL_ONLY
    approved = approved and _shop_page(sup, gate, top_url)
    asked = [c for c in doc if c["_spec"] not in left]
    terms = [c for c in asked if approved and c["role"] == "checkbox" and c["checked"] is False and c["_terms"]]
    if blocking := [c for c in unticked(doc) if c not in terms]:
        return unticked_refusal(sup, blocking)
    if stray := stray_terms(asked, terms):
        return _not_ticked(sup, stray)
    if len(terms) > 1:  # the card names one box: which one is the owner's call
        return _not_ticked(sup, terms)
    ticked = [c["text"] for c in terms]
    if terms:  # a refused tick answers its own refusal (nothing was pressed for it)
        try:  # the tick has its own booking: only a Pay press booked in ``progress`` is an uncertain press
            ticking.append(terms[0]["_spec"])
            out = await surface._click(sup, terms[0]["_spec"], [], deadline, gate)
            if out.get("success"):
                after = [c for c in (await _listed(sup))[1] if c["_spec"][0] == spec[0]]
                again = _again(after, buy)  # the tick's handler may add or drop a form
                box = _again(scoped(after, again) if again else after, terms[0])  # in Buy's form, as #241 read it
                if box is None or box["checked"] is not True:
                    out = {}  # not read back ticked
                elif again is None:  # ticked, but Buy is not at its own place: it is not pressed
                    return {**surface._refusal(surface.UNAVAILABLE, _PAY_MOVED_TEXT), "ticked_terms": ticked}
                elif later := unticked(scoped(after, again)):  # the tick made the page require another box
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
        return _pay_not_pressed(ticked, f" ({exc})" if isinstance(exc, surface.SurfaceRefused) else "")
    return {**out, "ticked_terms": ticked} if terms else out


async def review_back(sup: Any, sid: str, tree: tuple, pay: Optional[dict]) -> Optional[dict]:
    """After a Pay press on the payment tab's top document (it navigated, or an AJAX checkout answered in place with no
    other site's frame open), a document that lists an enabled purchase button again (the shop showed its review once
    more): ``{"required_unchecked": [captions]}``, the boxes of the form of the button that reads as the one pressed
    (else the first) that it marks required and not ticked (None: their state may not be read there). None otherwise.
    The caller judged the document checkout-like, with no order evidence, no failure wording and no detected payment."""
    from tools.browser_payment_press_kind import purchase_button

    row = tree[0]
    if pay is None or pay.get("frame") != row[0]:
        return None
    if pay.get("loader") == row[1] and any(r[3] != row[3] for r in tree[1:]):
        return None  # answered in place with another site's frame open (a bank's 3-D Secure): its approval is awaited
    state = state_readable(sup, tree, row[0])
    arr, controls = await surface._listing(sup, row[0], sid, f"{row[0]}|{row[1]}", row[1], True, "", state)
    await sup._release_payment_object(sid, arr)
    buys = [c for c in controls if purchase_button(c)]
    buy = next((c for c in buys if c["text"] == pay.get("caption")), buys[0] if buys else None)  # the pressed one
    if buy is None:
        return None
    return {"required_unchecked": [c["text"] for c in unticked(scoped(controls, buy))] if state else None}
