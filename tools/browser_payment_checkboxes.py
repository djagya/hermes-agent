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
TERMS_NOT_TICKED = "payment_terms_not_ticked"
_TERMS_NOT_TICKED_TEXT = (
    "Hermes could not tick the shop's terms checkbox (terms_not_ticked: its ref and caption; its click was refused or "
    "it does not read as ticked after it), so Pay was not pressed. Do not tick it or press Pay yourself: tell the "
    "owner (Danil) which box it is.")

# D-2371 a: a box whose caption names the shop's terms (AGB, withdrawal, conditions of sale) and nothing else the owner
# would agree to with it. Datenschutz needs no entry: it counts only beside terms wording, which matches by itself.
_TERMS = re.compile(r"\b(?:AGBs?|(?:Allgemeinen? )?Geschäftsbedingungen|Widerruf\w*|terms|conditions of sale)\b",
                    re.IGNORECASE)
_NOT_TERMS = re.compile(r"newsletter|\bwerb|marketing|\boffers?\b|\bangebot|partner|\bdritt|third[- ]part|\bshar(?:e|ing)\b"
                        r"|weitergabe|kundenkonto|\bkonto\b|\baccount\b", re.IGNORECASE)


def terms_box(caption: str) -> bool:
    """Whether a checkbox's whole caption names the shop's terms and no newsletter, advertising, offers, partners or
    third parties, data sharing or an account."""
    return bool(_TERMS.search(caption)) and not _NOT_TERMS.search(caption)


def state_readable(sup: Any, tree: tuple, fid: str) -> bool:
    """Whether the checked / required state of document ``fid``'s boxes may leave the payment tab (``tree``: its
    ``(frame id, loader, url, origin, parent)`` rows, the top first): only on its top document and only when no
    document in the lock can read the filled card (``surface.detail_safe``). Elsewhere a page that can read the card
    could encode it in which boxes it ticks or marks required."""
    return bool(tree) and fid == tree[0][0] and surface.detail_safe(sup, [(r[0], r[2], r[3]) for r in tree])


def unticked(controls: list) -> list:
    """The listed checkboxes the page marks required that are not ticked (only where their state was read)."""
    return [c for c in controls if c["role"] == "checkbox" and c.get("required") is True and c.get("checked") is False]


def _boxes_refusal(sup: Any, error_type: str, text: str, key: str, boxes: list) -> dict:
    """A refusal naming each box (``key``): its ref in the latest listing (None: not in it) and caption."""
    with surface._LOCK:
        refs = {spec: ref for ref, spec in (surface._ISSUED.get(sup) or {}).items()}
    return {**surface._refusal(error_type, text), key: [{"ref": refs.get(c["_spec"]), "text": c["text"]} for c in boxes]}


def unticked_refusal(sup: Any, boxes: list) -> dict:
    """``payment_required_unchecked``: nothing was pressed."""
    return _boxes_refusal(sup, REQUIRED_UNCHECKED, _REQUIRED_UNCHECKED_TEXT, "required_unchecked", boxes)


async def _listed(sup: Any) -> list:
    """Every listed control of the payment tab now (its page objects released)."""
    _page_sid, _tree, child_sessions, listed, _checkout = await surface._list_all(sup)
    await surface._release(sup, child_sessions, listed)
    return [c for _f, _s, _a, cs, _l in listed for c in cs]


async def press(sup: Any, spec: tuple, progress: list, deadline: float, gate: Any) -> dict:
    """payment_click's click of the listed control ``spec``. Before a Pay-like press ``surface._click`` would admit,
    Pay's own document is read: a box it marks required and that is not ticked refuses the press
    (``payment_required_unchecked``), except, on a press the owner's card approved (an approved total: the card said
    so, D-2371 a), a box whose caption names the shop's terms. Each such box that is not ticked is ticked first, by
    one trusted click through the same click path, and must read back ticked (else ``payment_terms_not_ticked``);
    then Pay is pressed once. The answer lists the ticked boxes' captions (``ticked_terms``)."""
    from tools.browser_payment_detect import spent_refusal

    if not _pay_press(spec[2], spec[3]) or surface.admission_refusal(gate) or spent_refusal(gate.gen):
        return await surface._click(sup, spec, progress, deadline, gate)  # it answers the refusal itself
    doc = [c for c in await _listed(sup) if c["_spec"][0] == spec[0]]
    approved = isinstance(gate.approved, tuple)
    terms = [c for c in doc if approved and c["role"] == "checkbox" and c["checked"] is False and c["_terms"]]
    if any(c["_spec"] == spec for c in doc) and (blocking := [c for c in unticked(doc) if c not in terms]):
        return unticked_refusal(sup, blocking)
    for box in terms:
        if not (await surface._click(sup, box["_spec"], progress, deadline, gate)).get("success"):
            return _boxes_refusal(sup, TERMS_NOT_TICKED, _TERMS_NOT_TICKED_TEXT, "terms_not_ticked", [box])
    now = {c["_spec"]: c for c in (await _listed(sup) if terms else [])}
    if missed := [c for c in terms if (now.get(c["_spec"]) or {}).get("checked") is not True]:
        return {**_boxes_refusal(sup, TERMS_NOT_TICKED, _TERMS_NOT_TICKED_TEXT, "terms_not_ticked", missed),
                "ticked_terms": [c["text"] for c in terms if c not in missed]}
    out = await surface._click(sup, spec, progress, deadline, gate)
    return {**out, "ticked_terms": [c["text"] for c in terms]} if terms else out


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
    if not any(purchase_button(c) for c in controls):
        return None
    return {"required_unchecked": [c["text"] for c in unticked(controls)] if state else None}
