"""Which frames of a checkout's frame tree may hold card fields (moved from ``browser_supervisor_payment``, which
re-exports them): the reviewed admission, the discovery's structural candidates, and the reviewed wrappers' checkout
frames. Rows are ``(id, loader, url, origin, parent)``; pure functions of the tree and the registry."""

from __future__ import annotations

from agent.vault_payment_policy import (
    UNSUPPORTED_PROVIDERS,
    WRAPPER_ORIGINS,
    PaymentPolicyError,
    https_origin,
    provider_for_origin,
)

# dlz (design v2 B3): nesting depth below the top document (both paths).
_MAX_FRAME_DEPTH = 8
# dlz (v1 §3.3, v2 B1-B4): nesting below the top for an unreviewed frame.
_MAX_UNREVIEWED_DEPTH = 3


def _frame_admitted(record: tuple, by_id: dict, merchant: str, allowed: tuple) -> bool:
    """Whether a frame ``(id, loader, url, origin, parent)`` may hold card fields: the merchant or a
    reviewed provider origin, on that provider's card-field path, under an ancestry of the same or of a
    reviewed wrapper of that provider (``PaymentProvider.wrappers``). False = not a candidate (ads, a
    provider's wallet/login page, a wrapper frame); raises on a reviewed frame placed under an unapproved
    ancestor."""
    def on_card_path(r: tuple) -> bool:
        provider = provider_for_origin(r[3]) if r[3] != merchant else None
        return provider is None or provider.admits(r[2])

    def may_contain(r: tuple) -> bool:
        provider = provider_for_origin(r[3]) if r[3] != merchant else None
        return provider is None or provider.admits_ancestor(r[2])

    # Ignore unrelated ads, but never inspect/inject into an arbitrary PSP.
    if record[3] not in (merchant, *allowed) or not on_card_path(record):
        return False
    https_origin(record[3])
    provider = provider_for_origin(record[3]) if record[3] != merchant else None
    wrappers = provider.wrappers if provider else ()
    ancestor = record[4]
    while ancestor:
        above = by_id.get(ancestor)
        if above is None or not (above[3] in wrappers
                                 or (above[3] in (merchant, *allowed) and may_contain(above))):
            raise PaymentPolicyError("Unapproved payment frame ancestry")  # e.g. inside a wallet page
        ancestor = above[4]
    return True


def wrapper_frames(tree: tuple, card_frames) -> list:
    """The rows of ``tree`` that are reviewed wrapper documents (``PaymentProvider.wrappers``) above one of the
    ``card_frames`` on that frame's provider: the checkout frames that hold the order total and the Pay button
    (Kustom Checkout). Never card documents; their own ancestors are not judged here (``_frame_admitted`` is)."""
    by_id = {f[0]: f for f in tree}
    out: dict = {}
    for fid in card_frames:
        row = by_id.get(fid)
        provider = provider_for_origin(row[3]) if row else None
        hops = 0
        while provider is not None and row is not None and row[4] and hops <= _MAX_FRAME_DEPTH:
            row, hops = by_id.get(row[4]), hops + 1
            if row is not None and row[4] and row[3] in provider.wrappers:  # the top document is read as such
                out[row[0]] = row
    return list(out.values())


def wrapper_origin_frames(tree: tuple) -> list:
    """The rows of ``tree`` that are not the top document and sit on a reviewed wrapper origin."""
    return [r for r in tree if r[4] and r[3] in WRAPPER_ORIGINS]


def _unreviewed_admitted(record: tuple, by_id: dict, merchant: str, allowed: tuple) -> bool:
    """dlz (v1 §3.2, v2 B1): whether a frame ``(id, loader, url, origin, parent)`` on an origin outside the reviewed
    set is a STRUCTURAL candidate for the discovery inspection. Never raises: an ad frame never breaks a checkout.
    - not the top document, not the merchant, not an allowed origin;
    - no registry row (enabled or not: a reviewed provider that is off stays refused, D5), not a reviewed
      unsupported product and not a reviewed wrapper (a checkout frame, never a card form);
    - a canonical HTTPS origin, with a document URL on it (no about:blank, srcdoc, data: or blob:);
    - every ancestor up to the top is the merchant or this same origin (on an https URL of it), at most
      ``_MAX_UNREVIEWED_DEPTH`` levels below the top: a third origin anywhere in the chain (a wrapper) is refused."""
    _fid, _loader, url, origin, parent = record
    if not parent or origin == merchant or origin in allowed:
        return False
    if provider_for_origin(origin) is not None or origin in UNSUPPORTED_PROVIDERS or origin in WRAPPER_ORIGINS:
        return False
    try:
        https_origin(origin)
    except PaymentPolicyError:
        return False
    if not isinstance(url, str) or not url.startswith(origin + "/"):
        return False
    depth, ancestor = 1, parent
    while True:
        above = by_id.get(ancestor)
        if above is None:
            return False
        if not above[4]:
            return above[3] == merchant
        if above[3] == origin:
            if not str(above[2]).startswith(origin + "/"):
                return False
        elif above[3] != merchant:
            return False
        depth += 1
        if depth > _MAX_UNREVIEWED_DEPTH:
            return False
        ancestor = above[4]
