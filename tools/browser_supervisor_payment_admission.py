"""Which frames of a checkout's frame tree may hold card fields (moved from ``browser_supervisor_payment``, which
re-exports them): the one judgement of a document (``frame_review``: reviewed, not reviewed, no candidate) and the
checkout frames around a card form. Rows are ``(id, loader, url, origin, parent)``; pure functions of the tree and
the registry."""

from __future__ import annotations

from agent.vault_payment_policy import (
    PAYMENT_PROVIDERS,
    UNSUPPORTED_PROVIDERS,
    PaymentPolicyError,
    https_origin,
    provider_for_origin,
)

# dlz (design v2 B3): nesting depth below the top document (both paths).
_MAX_FRAME_DEPTH = 8
# dlz (v1 §3.3, v2 B1-B4): nesting below the top for an unreviewed frame.
_MAX_UNREVIEWED_DEPTH = 3


def frame_review(record: tuple, by_id: dict, merchant: str, allowed: tuple) -> str:
    """The one judgement of a document in the owner-approved discovery, by document and never by origin alone:
    "reviewed" (``_frame_admitted``: the merchant's own, or an enabled provider's card-field page under a reviewed
    ancestry), "unreviewed" (anything else the structure allows: an unknown origin, a known provider that is off,
    unsupported or on another path, a reviewed card page inside an unknown checkout's frame; filled only with the
    owner's approval naming it) or "" (no candidate). Never raises: an ad frame never breaks a checkout."""
    if _frame_admitted(record, by_id, merchant, allowed):
        return "reviewed"
    return "unreviewed" if _unreviewed_admitted(record, by_id) else ""


def _frame_admitted(record: tuple, by_id: dict, merchant: str, allowed: tuple) -> bool:
    """Whether a frame ``(id, loader, url, origin, parent)`` may hold card fields: the merchant or a
    reviewed provider origin, on that provider's card-field path, under an ancestry of the same or of a
    reviewed wrapper of that provider (``PaymentProvider.wrappers``). False = not a candidate (ads, a
    provider's wallet/login page, a wrapper frame, a card page placed under any other ancestor, e.g. inside a
    wallet page: ``misplaced``). A document on a provider's origin, the merchant's own page too, needs that origin in
    ``allowed`` and its card-field path, and above a card document one of the provider's paths."""
    def may_contain(r: tuple) -> bool:
        above = provider_for_origin(r[3])
        return above is None or above.admits_ancestor(r[2])

    provider = provider_for_origin(record[3])
    if record[3] not in (allowed if provider else (merchant, *allowed)) \
            or not (provider is None or provider.admits(record[2])):
        return False
    https_origin(record[3])
    wrappers = provider.wrappers if provider else ()
    ancestor = record[4]
    while ancestor:
        above = by_id.get(ancestor)
        if above is None or not (above[3] in wrappers
                                 or (above[3] in (merchant, *allowed) and may_contain(above))):
            return False
        ancestor = above[4]
    return True


def misplaced(record: tuple, by_id: dict, merchant: str, allowed: tuple) -> bool:
    """A card page the reviewed rules would admit but for what is above it (``_frame_admitted``). The reviewed pass
    never fills it; a complete card form in it still makes the page ambiguous."""
    return not _frame_admitted(record, by_id, merchant, allowed) and \
        _frame_admitted((*record[:4], ""), by_id, merchant, allowed)


def known_beside(tree: tuple, merchant: str, allowed: tuple) -> frozenset:
    """The ids of the frames of a listed product (a provider, one of its wrappers, an unsupported one) that are no
    enabled provider's card page, wherever they sit: wallet buttons, a checkout frame, a provider that is off. Beside a
    payment that is past its card step they are no evidence of a card form."""
    listed = {*UNSUPPORTED_PROVIDERS, *(o for p in PAYMENT_PROVIDERS for o in (*p.origins, *p.wrappers))} - {merchant}
    return frozenset(r[0] for r in tree if r[3] in listed
                     and not _frame_admitted((*r[:4], ""), {}, merchant, allowed))


def wrapper_frames(tree: tuple, card_frames) -> list:
    """The rows of ``tree`` that hold one of the ``card_frames`` in a frame of a third origin (neither the top page's
    nor the card document's own): the checkout frames that hold the order total and the Pay button. For a reviewed
    fill they are reviewed wrappers (``PaymentProvider.wrappers``: Kustom Checkout) or card-field pages of another
    enabled provider; an unreviewed fill's approval names them (``PaymentInspection.wrapper_origins``)."""
    by_id = {f[0]: f for f in tree}
    out: dict = {}
    for fid in card_frames:
        card = row = by_id.get(fid)
        hops = 0
        while row is not None and row[4] and hops <= _MAX_FRAME_DEPTH:
            row, hops = by_id.get(row[4]), hops + 1
            if row is not None and row[4] and row[3] not in (tree[0][3], card[3]):  # the top is read as such
                out[row[0]] = row
    return list(out.values())


def frames_on(tree: tuple, origins) -> list:
    """The rows of ``tree`` that are not the top document and sit on one of ``origins``."""
    return [r for r in tree if r[4] and r[3] in origins]


def _https_origin_of(row: tuple) -> str:
    """The row's security origin when it is a canonical HTTPS one, else "" (opaque: sandbox, data:; http)."""
    try:
        return https_origin(row[3])
    except PaymentPolicyError:
        return ""


def _unreviewed_admitted(record: tuple, by_id: dict) -> bool:
    """dlz (v1 §3.2, v2 B1): whether a document that is not reviewed is a STRUCTURAL candidate for the discovery: it
    is an HTTPS page (no about:blank, srcdoc, data: or blob:), every document above it has a canonical HTTPS security
    origin (blank or not; an opaque one refuses), at most ``_MAX_UNREVIEWED_DEPTH`` levels below the top. Which origins
    are above it does not matter here: an unknown checkout's frame around the form can do no more to it than the
    merchant page can, and the approval names it."""
    origin = _https_origin_of(record)
    if not origin or not str(record[2]).startswith(origin + "/"):
        return False
    row, depth = record, 0
    while row is not None and depth <= _MAX_UNREVIEWED_DEPTH:
        if not _https_origin_of(row):
            return False
        if not row[4]:
            return True
        row, depth = by_id.get(row[4]), depth + 1
    return False
