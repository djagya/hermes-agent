"""A checkout's checkboxes in the payment lock (checkout-consent): whose checked / required state may leave the
payment tab, the Pay press refused while Pay's page has a required box that is not ticked, and a review the shop shows
again after Pay (the order status is unknown then). The page scripts that read the boxes are
``browser_payment_surface._DESCRIBE``; Hermes never ticks a box itself."""

from __future__ import annotations

from typing import Any, Optional

from tools import browser_payment_surface as surface

REQUIRED_UNCHECKED = "payment_required_unchecked"
_REQUIRED_UNCHECKED_TEXT = (
    "The page marks a checkbox as required and it is not ticked (required_unchecked: its ref and caption), so nothing "
    "was pressed. Do not tick it yourself: tell the owner (Danil) which box blocks and what its caption says; whether "
    "it may be ticked is his decision.")


def state_readable(sup: Any, tree: tuple, fid: str) -> bool:
    """Whether the checked / required state of document ``fid``'s boxes may leave the payment tab (``tree``: its
    ``(frame id, loader, url, origin, parent)`` rows, the top first): only on its top document and only when no
    document in the lock can read the filled card (``surface.detail_safe``). Elsewhere a page that can read the card
    could encode it in which boxes it ticks or marks required."""
    return bool(tree) and fid == tree[0][0] and surface.detail_safe(sup, [(r[0], r[2], r[3]) for r in tree])


def unticked(controls: list) -> list:
    """The listed checkboxes the page marks required that are not ticked (only where their state was read)."""
    return [c for c in controls if c["role"] == "checkbox" and c.get("required") is True and c.get("checked") is False]


def unticked_refusal(sup: Any, boxes: list) -> dict:
    """``payment_required_unchecked``: each blocking box's ref in the latest listing (None: not in it) and caption."""
    with surface._LOCK:
        refs = {spec: ref for ref, spec in (surface._ISSUED.get(sup) or {}).items()}
    return {**surface._refusal(REQUIRED_UNCHECKED, _REQUIRED_UNCHECKED_TEXT),
            "required_unchecked": [{"ref": refs.get(c["_spec"]), "text": c["text"]} for c in boxes]}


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
