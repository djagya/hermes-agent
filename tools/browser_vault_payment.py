"""Human-confirmed native card fill; no values cross the model-facing API."""

from __future__ import annotations

import contextvars
import json
import logging
import re
import secrets
import time

from agent.vault_backends import BackendError
from agent.vault_login_classifier import match_expiry_option, select_checkout_fills
from agent.vault_payment_card import CardInvalid, validate_card
from agent.vault_payment_policy import (
    DESTINATION_OFF_HINT,
    PaymentDestinationError,
    PaymentPolicyError,
    destination_policy,
    effective_frame_origins,
    payment_fill_auto_enabled,
    payment_repin_enabled,
)
from agent.vault_store import PAYMENT_FIELDS, revision_binding
from tools.browser_supervisor_payment import _COVERAGE_REFUSALS, _receiving, OPTIONAL_CARD_TOKENS
from tools.browser_supervisor_payment_auto import clean_found
from tools.browser_supervisor_payment_stop import admission_rule, clean_window, exposure_rule, stopped_record

logger = logging.getLogger(__name__)


def _register_card_redaction(secret: dict, supervisor=None) -> tuple:
    """Open the card's payment window for redaction (tools.browser_payment_card_values): every digit run as
    long as the number or the CVC is masked in every later model-facing output (spaced or dashed groups of
    the number too), and the holder name is scrubbed as a whole word in browser and log output, until the lock
    release is confirmed. The expiry and billing postcode are not secrets on their own and stay out of it. Returns the open's
    ``(window key, open identity, supervisor, recorded)``."""
    from tools.browser_payment_card_values import open_payment_window

    return open_payment_window(secret, supervisor)


class _UnwrittenWindow:
    """dlz: the payment window of a card that was read but not yet written. Opened on entry (before anything
    else can see the card); a fill that leaves before :meth:`committing` (a refusal, an expiry, an exception)
    wrote no card value, so its open is taken back and no output of the profile stays masked for a card that
    never reached the page. Once the commit starts the window stays until control confirms the unlock.
    The withdraw and the seal name the ``(window key, open identity)`` the open returned, never the supervisor's
    current route: a route moved to another slot meanwhile cannot make it take back that slot's window."""

    def __init__(self, secret: dict, supervisor) -> None:
        self._secret, self._supervisor, self._opened = secret, supervisor, None

    def __enter__(self) -> _UnwrittenWindow:
        self._opened = _register_card_redaction(self._secret, self._supervisor)
        return self

    def committing(self) -> None:
        if self._opened is None:
            return
        from tools.browser_payment_card_values import seal_payment_window

        seal_payment_window(*self._opened)  # if this raises there is no commit, and the exit takes the open back
        self._opened = None

    def __exit__(self, *_exc) -> None:
        if self._opened is None:
            return
        try:
            from tools.browser_payment_card_values import withdraw_payment_window

            withdraw_payment_window(*self._opened)
        except Exception as exc:  # health: allow BLE001 -- window kept: more masking, never less
            logger.info("payment window not withdrawn (%s)", type(exc).__name__)


# dlz (D-0360 a, 11-18): the non-secret card fields the agent may supply: argument -> (card payload key, token).
_SUPPLIABLE = {"holder_name": ("cardholder_name", "cc-name"),
               "billing_postal_code": ("billing_postal_code", "postal-code")}
_POSTCODE_SHAPE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9 -]*[A-Za-z0-9])?")


def _clean_holder(value) -> str | None:
    """A holder name the agent supplies: 2-60 characters, letters, spaces and ``'`` ``-`` ``.`` ``/`` only (a typographic
    apostrophe counts as ``'``), at least one letter. ``""`` = none given; ``None`` = not usable. Never echoes it."""
    if value is None or value == "":
        return ""
    if not isinstance(value, str):
        return None
    text = " ".join(value.replace("\u2019", "'").split())
    if not text:
        return ""
    if not 2 <= len(text) <= 60 or not any(ch.isalpha() for ch in text):
        return None
    return text if all(ch.isalpha() or ch in " '-./" for ch in text) else None


def _clean_postcode(value) -> str | None:
    """A billing postcode the agent supplies: 3-10 characters, ASCII letters, digits, spaces and ``-`` only. ``""`` =
    none given; ``None`` = not usable."""
    if value is None or value == "":
        return ""
    if not isinstance(value, str):
        return None
    text = " ".join(value.split())
    if not text:
        return ""
    return text if 3 <= len(text) <= 10 and _POSTCODE_SHAPE.fullmatch(text) else None


def _supplied_values(holder_name, billing_postal_code) -> tuple[dict, dict | None]:
    """``({argument: clean value}, refusal)``: only the arguments given. A value that is not usable refuses the fill
    before anything is read or shown (``payment_field_value_invalid``: the argument's name, never the value)."""
    out = {}
    for name, value, clean in (("holder_name", holder_name, _clean_holder),
                               ("billing_postal_code", billing_postal_code, _clean_postcode)):
        text = clean(value)
        if text is None:
            return {}, {"success": False, "error_type": "payment_field_value_invalid", "field": name,
                        "error": _SUPPLIED_INVALID[name]}
        if text:
            out[name] = text
    return out, None


def _apply_supplied(secret: dict, supplied: dict) -> frozenset:
    """Fold the agent's values into the card payload where the saved card has none (the item wins). Returns the tokens
    that now come from the agent. The holder joins the card's own payment window like a saved one."""
    from_agent = set()
    for name, value in supplied.items():
        key, token = _SUPPLIABLE[name]
        if not secret.get(key):
            secret[key] = value
            from_agent.add(token)
    return frozenset(from_agent)


def _field_sources(fills: list, from_agent: frozenset) -> dict:
    """Per written token, where its value came from: ``vault`` (the saved card) or ``agent`` (a supplied argument)."""
    return {t: "agent" if t in from_agent else "vault" for t in sorted({f["token"] for f in fills})}


class ExpiryOptionUnmatched(Exception):
    """An expiry ``<select>`` has no single option for the card's month or year. Carries no value."""


def _document_fills(inspected, secret: dict) -> list | None:
    """Fills tagged with their card document, or None when a required field cannot be filled. An
    optional field (holder name, billing postcode) the saved card has no value for is skipped, and so is a
    postcode field on the merchant's own page that was not blank at inspection. An
    expiry ``<select>`` takes the value of its one matching option; zero or several matching options
    in ANY document raise ExpiryOptionUnmatched before anything is written anywhere."""
    fills = []
    for k, document in enumerate(inspected.documents):
        document_fills = select_checkout_fills(list(document.controls), secret, PAYMENT_FIELDS)
        if document.origin == inspected.merchant_origin:
            # The merchant's own page may already hold a postcode (the user's, or a shipping one): written only into
            # one that was blank at inspection; a reading that cannot say is not a blank.
            blank = getattr(document, "blank", None)
            document_fills = [f for f in document_fills
                              if f["token"] != "postal-code" or (blank is not None and f["index"] in blank)]
        filled = {f["index"] for f in document_fills}
        if any(c.control.index not in filled and c.token not in OPTIONAL_CARD_TOKENS for c in document.controls):
            return None
        controls = {c.control.index: c.control for c in document.controls}
        for f in document_fills:
            control = controls[f["index"]]
            if control.type == "select":
                option = match_expiry_option(f["token"], f["value"], control.options)
                if option is None:
                    raise ExpiryOptionUnmatched()
                f["value"] = option
        fills += [dict(f, document=k) for f in document_fills]
    return fills


def _set_control_capture_guard(route: dict, strict: bool = False) -> dict | None:
    """Ask browser-control to refuse capture on this lease's slot; a refusal result when it did not.

    Fail closed: any failure refuses the fill. Only a control without the route (404) may be let
    through, and only when the operator set ``HERMES_BROWSER_CAPTURE_GUARD_OPTIONAL`` for a rollout.
    dlz: ``strict`` (unreviewed destinations) ignores that rollout exception: the guard holds or no fill.
    """
    from tools.browser_control_route import capture_guard_optional, set_capture_guard

    ok, reason = set_capture_guard(str(route.get("lease") or ""), str(route.get("token") or ""))
    if ok:
        return None
    if reason == "control_without_capture_guard" and not strict and capture_guard_optional():
        logger.warning("card fill: browser-control has no capture guard route; local mark only (rollout)")
        return None
    logger.warning("card fill refused: browser-control capture guard not set (%s%s)", reason,
                   ", strict" if strict else "")
    return {
        "success": False,
        "error_type": "payment_capture_guard_unavailable",
        "error": "Browser control could not lock screen capture on this browser, so no card field was "
        "written. Nothing was submitted. Report this to Danil; do not retry on another route.",
    }


_EXPIRY_UNMATCHED = (
    "The expiry month or year list on this checkout has no single option matching the saved card, so no "
    "card field was written and nothing was submitted. Do not retry; ask the user to check the saved expiry, or "
    "choose another payment method."
)
_CONSENT_OUTCOMES = frozenset({"refused", "timeout", "unavailable"})
_CONSENT_MESSAGES = {
    "refused": "The user did not approve the card fill.",
    "timeout": "Nobody answered the card-fill approval in time.",
    "unavailable": "The card-fill approval did not reach the user, or their answer could not reach Hermes.",
}
# dlz: once a field was written, "nothing was submitted" is not something Hermes can promise for the page.
_SUBMITTED_NOTHING = ("Hermes submitted nothing; page scripts may have acted on the filled fields. Check the page "
                      "before anything else.")
# dlz (11-14): the same under the payment lock (a managed browser: claimed before the card was read, held after any
# stop). The page cannot be read then, and payment_close ends the lock by closing the tab: it reads and clicks
# nothing and cannot tell whether Pay was pressed, so after a write it waits for the user's look.
_SUBMITTED_NOTHING_LOCKED = (
    "Hermes submitted nothing, but page scripts may have acted on the filled fields, so an order may exist. The "
    "browser is now locked for this payment, so the page cannot be read or checked from here. Ask the user to look at "
    "the payment tab themselves (a handoff) and to check the merchant's order status, the confirmation email and the "
    "bank for any order or charge, before anything else. Call browser_vault payment_close (it closes the payment tab "
    "and ends the lock) only after the user has looked."
)
# r6 P2: the same after a write when the browser is no longer Hermes's (lease ended, human took over): no payment_close.
_SUBMITTED_NOTHING_LOCKED_LOST = (
    "Hermes submitted nothing, but page scripts may have acted on the filled fields, so an order may exist. This "
    "browser is no longer the one Hermes controls, so it cannot be read, checked or closed from here: do not call "
    "payment_close on it. Ask the user to look at the payment tab themselves and to check the merchant's order status, "
    "the confirmation email and the bank for any order or charge, before anything else."
)
_NOT_RETAINED = (
    "Card fields were written, but after the page settled at least one no longer held its value "
    "(field_retention names which; states and lengths only). This is not a bank or issuer response. "
    + _SUBMITTED_NOTHING + " Do not submit the checkout and do not retry the fill; report it to the user. "
    "Another fill needs fresh consent."
)


def _consent_not_given(verdict: str, reason: str | None) -> dict:
    """The stop result when card-fill consent was not given; ``consent_outcome`` says whether the user
    refused, nobody answered in time, or the prompt could not be shown. None of these is an issuer or
    bank decline. dlz: only an explicit refusal is ``payment_declined`` (stop, never retry); a missing
    answer is ``payment_consent_missing``, which also stops, but a new fill (with its own new prompt)
    may follow once the user is asked."""
    if reason not in _CONSENT_OUTCOMES:  # a stubbed consent without a reason: infer from the verdict
        reason = "timeout" if verdict == "cancel" else "refused"
    if reason == "refused":
        return {
            "success": False,
            "error_type": "payment_declined",
            "consent_outcome": reason,
            "issuer_response": False,
            "error": _CONSENT_MESSAGES[reason] + " This is not a bank or issuer decline. No card value was read "
            "and no field was written. Stop; do not retry the fill.",
        }
    return {
        "success": False,
        "error_type": "payment_consent_missing",
        "consent_outcome": reason,
        "issuer_response": False,
        "error": _CONSENT_MESSAGES[reason] + " No card-fill approval was received; this is not a bank or issuer "
        "decline. No card value was read and no field was written. Stop here. A new fill needs a new consent "
        "prompt; ask the user once whether to try again.",
    }


# dlz: a next step for every typed refusal the model can get from fill_payment (B19).
_SUPERVISOR_REQUIRED = (
    "The card fill needs the supervised browser for this task, and it is not attached. Nothing was read or "
    "written. Open the checkout in the browser tools first, then call fill once more; if this repeats, report "
    "it to the user."
)
_NO_ORIGIN = (
    "This saved card is not bound to any merchant site, so it cannot be filled anywhere. Nothing was read or "
    "written. Ask the user to save the card with this merchant's site; never type card values yourself."
)
_PAGE_CHANGED = (
    "The checkout changed after it was inspected (navigation, re-render or a different frame), so no card "
    "field was written and nothing was submitted. Check the page, then call fill once more; it shows a new "
    "approval prompt."
)
# dlz (11-14): the same stop from inside the commit on a managed browser. The payment lock was claimed before the card
# was read and stays (zero writes do not release it), so "check the page" is not something the agent can do there.
_LOCKED_NEXT = (
    "The browser is now locked for this payment, so the page cannot be read or checked: call browser_vault "
    "payment_close (it closes the payment tab and ends the lock), open the checkout again, then call fill once more; "
    "it shows a new approval prompt. If the fill stops like this a second time, stop and tell the user."
)
# D-0878: the inspection refused a fill in a lock that came back after a return, and no press-only card applies
_RETURNED_STOP = ("This page takes no card fill now, and the owner cannot be asked to approve only the Pay press: that "
                  "needs a page Hermes could read in every shown frame, with no card field left, the stated total and a "
                  "Pay button. No card was read and nothing was written. ")
_PAGE_CHANGED_LOCKED = (
    "The checkout changed after it was inspected (navigation, re-render or a different frame), so no card "
    "field was written and nothing was submitted. " + _LOCKED_NEXT
)
_CONSENT_EXPIRED = (
    "The approval arrived (or the fill reached the page) after the 5-minute inspection window closed, so no "
    "card field was written and nothing was submitted. Ask the user again: call fill once more for a new "
    "prompt and approve it in time."
)


# dlz (11-14 r2): the same expiry with the payment lock held (claimed before the card was read; zero writes keep it).
_CONSENT_EXPIRED_LOCKED = (
    "The 5-minute inspection window closed before any card field could be written (the fill may have reached the "
    "page and focused a field, but wrote nothing), so no card field was written and nothing was submitted. The browser is now locked for this payment, so the page cannot be read or checked: call "
    "browser_vault payment_close (it closes the payment tab and ends the lock), open the checkout again, then call "
    "fill once more for a new approval prompt and ask the user to approve it in time."
)


_CONSENT_EXPIRED_PARTIAL = (
    "The 5-minute inspection window closed part-way through the fill: some card fields were written, the rest "
    "were not. " + _SUBMITTED_NOTHING + " Do not submit the checkout and do not retry; tell the user. Another "
    "fill needs a new approval."
)


_TRANSPORT_UNCERTAIN = (
    "The card fill did not finish cleanly (browser transport failed, the page answered in an unexpected shape, "
    "or the fill ran out of time), so some card fields may hold values and others not. " + _SUBMITTED_NOTHING
    + " Do not submit the checkout and do not retry; tell the user. Another fill needs a new approval."
)


_PAGE_CHANGED_PARTIAL = (
    "The checkout changed part-way through the fill (a field was hidden, replaced, relabelled or covered, a frame "
    "changed, or the page navigated), so the fill stopped: some card fields were written, the rest were not. "
    + _SUBMITTED_NOTHING + " Do not submit the checkout and do not retry; tell the user. Another fill needs a "
    "new approval."
)


_PARTIAL_STOPPED = (
    "The card fill stopped part-way: some card fields were written, the rest were not. " + _SUBMITTED_NOTHING
    + " Do not submit the checkout and do not retry; tell the user. Another fill needs a new approval."
)


_BROWSER_CHANGED = (
    "The browser this approval was for is no longer the one Hermes controls for this task (the lease ended, a "
    "human took over, or the browser connection was replaced), so no card field was written and nothing was "
    "submitted. Do not retry on your own; tell the user. Another fill needs a new approval."
)


# dlz (11-14): the zero-write stops after the claim (the lock is held) have no page to check either.
_LOCKED_STOP = (
    " The browser is now locked for this payment, so the page cannot be read or checked. Tell the user; do not retry "
    "on your own. Once the user has been told, browser_vault payment_close closes the payment tab and ends the lock."
)
_EXPIRY_UNMATCHED_LOCKED = (
    "The expiry month or year list on this checkout has no single option matching the saved card, so no card "
    "field was written and nothing was submitted." + _LOCKED_STOP + " Ask the user to check the saved "
    "expiry, or choose another payment method."
)
_FIELDS_INCOMPLETE = (
    "The saved card has no value for a card field this checkout requires (only the holder name and the billing "
    "postcode are optional), so no card field was written and nothing was submitted. Do not retry; tell the user."
)
_FIELDS_INCOMPLETE_LOCKED = (
    "The saved card has no value for a card field this checkout requires (only the holder name and the billing "
    "postcode are optional), so no card field was written and nothing was submitted." + _LOCKED_STOP
)
_ITEM_CHANGED = (
    "The saved card changed before the fill. Nothing was resolved or written; list the vault and request "
    "fresh consent."
)


_ITEM_CHANGED_ON_READ = (
    "The saved card read for this fill is not the revision the approval was shown for (it was edited "
    "meanwhile), so it was dropped and no card field was written. Nothing was submitted. List the vault and "
    "request fresh consent."
)


_ITEM_CHANGED_ON_READ_LOCKED = (
    "The saved card read for this fill is not the revision the approval was shown for (it was edited meanwhile), so "
    "it was dropped and no card field was written. Nothing was submitted. List the vault to see the card as it is "
    "now. " + _LOCKED_NEXT
)
_REVISION_UNAVAILABLE_ON_READ_LOCKED = (
    "The saved card read for this fill carried no revision comparable with the one the approval was shown for, so it "
    "was dropped and no card field was written. Nothing was submitted." + _LOCKED_STOP
)
_REVISION_UNAVAILABLE = (
    "The password manager did not report a revision for this saved card (no version or update time), so an "
    "edit between the approval and the fill could not be detected. Nothing was read or written. Tell the "
    "user; do not retry until the card item is fixed or re-saved."
)


_REVISION_UNAVAILABLE_ON_READ = (
    "The saved card read for this fill carried no revision comparable with the one the approval was shown for, "
    "so it was dropped and no card field was written. Nothing was submitted. Tell the user; do not retry on "
    "your own."
)


def _browser_changed(task_id: str) -> dict:
    """The approval's browser is no longer this task's: after a return (D-0961, ``came_back``) Sera fills again for a
    new card, or retries while the payment is still on its way back; otherwise she tells the user."""
    from tools.browser_payment_return import came_back

    returned = came_back(task_id)
    return {"success": False, "error_type": "payment_browser_changed", **({"returned": True} if returned else {}),
            "error": returned or _BROWSER_CHANGED}


_BROWSER_CHANGED_LOCKED = (
    "The browser this approval was for is no longer the one Hermes controls for this task (the lease ended, a "
    "human took over, or the browser connection was replaced), so no card field was written and nothing was "
    "submitted. If it is still locked for this payment, it cannot be read or changed from here: do not retry and do "
    "not call payment_close on it, tell the user. Another fill needs a new approval."
)
_REQUIRES_MANAGED = (
    "A card fill on an unreviewed payment destination needs the managed browser, where browser-control locks "
    "capture; this browser is not managed. Nothing was read or written. Tell the user; do not retry on another "
    "browser."
)


# Appended when a check after the card was read stops the fill: the value never reached the page.
_READ_NOT_WRITTEN = " The card was read inside Hermes for this fill and dropped; no field received it."


# dlz (Track B): owner-approved fills on unreviewed hosted payment forms. Fixed texts, each naming the next step.
_APPROVAL_REQUIRED = (
    "Card fields on this checkout go to a payment form Hermes has not reviewed (receiving lists each origin and the "
    "fields it would get; one with no fields is a checkout page whose frame holds the form). Nothing was read or written. Tell the user which origins would receive the card. Then call "
    "fill again with cart (the items, quantities, total and currency exactly as the checkout shows them; the user sees "
    "them marked as stated by you, next to Hermes' page check) and approve_origins set to exactly approval_origins. "
    "That shows the user one approval card naming these origins; only the user's own button approves it."
)
_DESTINATION_CHANGED = (
    "approve_origins does not match the origins that would receive the card on the page now (approval_origins). "
    "Nothing was read or written and no approval was shown. Check the checkout, tell the user the current origins, "
    "then call fill again with approve_origins equal to approval_origins."
)
_DESTINATION_DISABLED = (
    "Owner-approved card fills on unreviewed payment forms were switched off, or their policy changed, while this "
    "fill was in progress, so no card field was written and nothing was submitted. Do not retry; tell the user."
)
# dlz (11-14): the same stop after the card was read (the commit fence), with the lock held.
_DESTINATION_DISABLED_LOCKED = (
    _DESTINATION_DISABLED + _READ_NOT_WRITTEN + " The browser is now locked for this payment, so the page cannot be read "
    "or checked. Do not retry; tell the user. Once the user has been told, browser_vault payment_close closes the "
    "payment tab and ends the lock."
)
_CART_CHANGED = (
    "The checkout's total text changed after the approval card was built (Hermes' page check no longer reads the "
    "same), so no card field was written and nothing was submitted. Check the cart, then call fill again with the "
    "current cart; it shows a new approval."
)
_CART_CHANGED_LOCKED = (
    "The checkout's total text changed after the approval card was built (Hermes' page check no longer reads the "
    "same), so no card field was written and nothing was submitted. The browser is now locked for this payment, so "
    "the page cannot be read or checked: call browser_vault payment_close (it closes the payment tab and ends the "
    "lock), open the checkout again, then call fill once more with the cart as the page shows it now; it shows a new "
    "approval prompt. If the fill stops like this a second time, stop and tell the user."
)
_CART_INVALID = (
    "cart must be {items: [{description: 1-80 characters, quantity: 1-99}] (1-8 items), total: a decimal with two "
    "places such as \"22.66\", currency: a three-letter code such as \"EUR\"}. Nothing was read or written. Call fill "
    "again with a valid cart, or without one."
)
_CART_TOTAL = re.compile(r"(0|[1-9][0-9]{0,6})\.[0-9]{2}")
_CART_CURRENCY = re.compile(r"[A-Z]{3}")


def _stated_cart(cart):
    """dlz (B5): the cart exactly as Sera stated it, as a ``StatedCart``, or None when it is missing or invalid.
    Nothing here is checked against the page except the total, separately, as a transcription sanity check."""
    from tools.payment_consent_prompt import CartItem, FactsInvalid, StatedCart

    if isinstance(cart, str):  # some model clients send a nested object as JSON text
        try:
            cart = json.loads(cart)
        except ValueError:
            return None
    if not isinstance(cart, dict) or set(cart) != {"items", "total", "currency"}:
        return None
    items, total, currency = cart["items"], cart["total"], cart["currency"]
    if not (isinstance(total, str) and _CART_TOTAL.fullmatch(total)
            and isinstance(currency, str) and _CART_CURRENCY.fullmatch(currency)):
        return None
    if not isinstance(items, list) or not 1 <= len(items) <= 8 or any(
            not isinstance(i, dict) or set(i) != {"description", "quantity"} or type(i["quantity"]) is not int
            or not isinstance(i["description"], str) or not 1 <= len(i["description"]) <= 80 for i in items):
        return None
    try:
        return StatedCart(items=tuple(CartItem(i["description"], i["quantity"]) for i in items), total=total,
                          currency=currency)
    except FactsInvalid:
        return None


def _cents(stated) -> tuple:
    """The stated total in minor units. Only ``_CART_TOTAL`` shapes (exactly two decimals) convert; any other shape
    raises instead of becoming a different amount ("22.6" would read as 226 cents)."""
    if not _CART_TOTAL.fullmatch(stated.total):
        raise ValueError("the stated total must have exactly two decimals")
    return int(stated.total.replace(".", "")), stated.currency


def _origin_set(value) -> list | None:
    """``approve_origins`` as a list of distinct strings, or None when missing or malformed."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return None
    if not isinstance(value, list) or not value or len(value) > 8 or any(not isinstance(o, str) for o in value):
        return None
    return value if len(set(value)) == len(value) else None


def _is_coverage_refusal(exc: PaymentPolicyError) -> bool:
    """The reviewed pass found no complete reviewed card document (coverage), as opposed to a merchant mismatch,
    a changed page or a typed refusal: only coverage may lead to the discovery pass."""
    return type(exc) is PaymentPolicyError and str(exc).split(" (", 1)[0] in _COVERAGE_REFUSALS


def _destination_gate(inspected, stated, approve_origins) -> dict | None:
    """dlz (B7, B8 steps 5-6): None when the stated cart is valid and ``approve_origins`` equals the one approval-origin
    set; else the typed result (no prompt, nothing read). ``approval_origins`` is EVERY origin that receives a card
    field, the merchant included when its document holds fields, in document order, then each wrapper around the form."""
    merchant = inspected.merchant_origin
    approval_origins = list(inspected.approval_origins)
    candidates = [(d.frame_id, d.frame_session, d.object_id, d.origin, d.controls) for d in inspected.documents]
    receiving = _receiving(candidates, merchant, frozenset(inspected.unreviewed_origins)) + [
        {"origin": origin, "reviewed": False, "fields": []} for origin in inspected.wrapper_origins]
    base = {"success": False, "merchant_origin": merchant, "approval_origins": approval_origins,
            "receiving": receiving, "documents": len(inspected.documents)}
    approve = _origin_set(approve_origins)
    needs = (["cart"] if stated is None else []) + (["approve_origins"] if approve is None else [])
    if needs:
        return {**base, "error_type": "payment_destination_approval_required", "needs": needs,
                "error": _APPROVAL_REQUIRED}
    if set(approve) != set(approval_origins):
        return {**base, "error_type": "payment_destination_changed", "error": _DESTINATION_CHANGED}
    return None


_CART_CHANGED_PARTIAL = (
    "The checkout's total text changed part-way through the fill (Hermes' page check no longer reads the same), so "
    "the fill stopped: some card fields were written, the rest were not. " + _SUBMITTED_NOTHING + " Do not submit the "
    "checkout and do not retry; tell the user. Another fill needs a new approval."
)
_DESTINATION_DISABLED_PARTIAL = (
    "Owner-approved card fills on unreviewed payment forms were switched off, or their policy changed, part-way "
    "through the fill, so it stopped: some card fields were written, the rest were not. " + _SUBMITTED_NOTHING
    + " Do not submit the checkout and do not retry; tell the user."
)


def _disabled(after_read: bool = False) -> dict:
    return {"success": False, "error_type": "payment_destination_disabled",
            "error": _DESTINATION_DISABLED + (_READ_NOT_WRITTEN if after_read else "")}


def _remaining_seconds(inspected) -> int:
    """Whole seconds left in the inspection window: the consent prompt's own deadline (at least 1)."""
    return max(1, int(inspected.expires_at - time.monotonic()))


def _binds_revisions(backend) -> bool:
    return getattr(backend, "payment_revisions", False) is True


def _bound_revision(backend, meta) -> str:
    """dlz (A8): the revision a fill binds, from metadata only: ``backend.payment_revision`` (1Password looks the
    item's ``version`` up when its listing has none), else the listed ``meta.revision``."""
    lookup = getattr(backend, "payment_revision", None)
    return str((lookup(meta) if callable(lookup) else getattr(meta, "revision", "")) or "")


def _payment_item_current(backend, meta, bound: str) -> bool:
    """Inside ``fill_context``: the card still binds what consent was given for. dlz: every backend is
    re-read (metadata only, never a value); a backend with revisions must report the revision ``bound`` the
    prompt was shown for, through the same lookup. The revision op reports with the revealed card is checked
    again in ``_resolve_card``."""
    from agent.vault_store import revision_verdict
    from tools.browser_vault_context import saved_origins

    fresh = backend.get_meta(meta.id)
    return (fresh is not None and fresh.kind == "payment" and fresh.label == meta.label
            and saved_origins(fresh) == saved_origins(meta)
            and tuple(fresh.payment_frame_origins) == tuple(meta.payment_frame_origins)
            and fresh.payment_scope == meta.payment_scope
            and (not _binds_revisions(backend)
                 or revision_verdict(bound, _bound_revision(backend, fresh)) == "match"))


def _resolve_card(backend, meta, bound: str) -> tuple[dict | None, str]:
    """The card's raw payload and ``match``, or ``(None, "changed"|"unavailable")`` when the revision read is
    not provably the one the prompt was shown for (the value is dropped here, unwritten). A backend without
    revisions (plugins) relies on its own fill_context and the in-context metadata re-read."""
    from agent.vault_store import revision_verdict

    resolve = getattr(backend, "resolve_payment_secret", None)
    if callable(resolve):
        secret, revision = resolve(meta.id)
    else:  # duck-typed backends (tests, old plugins) without the revision-aware call
        secret, revision = backend.resolve_secret(meta.id), None
    if not _binds_revisions(backend):
        return secret, "match"
    verdict = revision_verdict(bound, revision)
    return (secret, verdict) if verdict == "match" else (None, verdict)


def _route_lease(task_id: str) -> str:
    from tools.browser_use_cli import vault_route

    return str((vault_route(task_id) or {}).get("lease") or "")


def _ownership_refusal(vault, task_id: str, supervisor, inspected, lease: str) -> dict | None:
    """dlz: live ownership, asked of control (not the cached route copy): the lease snapshotted before the
    prompt is still this task's lease, control confirms the agent holds it, and the supervisor that inspected
    the page is the live one. A Bot Desktop human takeover refuses too. None = may proceed."""
    if vault._is_managed():
        changed = _browser_changed(task_id)
        # The route first: a new lease must not even get a supervisor attached on this path.
        if not lease or _route_lease(task_id) != lease or inspected.owner is not supervisor:
            return changed
        try:
            live = vault._managed_supervisor(task_id, admit=True)
        except vault._PageUnavailable:
            return changed
        if live is not supervisor:
            return changed
    if vault._bot_desktop_browser_session(task_id):
        from tools.bot_desktop import lease as desktop

        try:
            desktop.assert_agent_may_act()
        except desktop.HumanHasControl:
            return {"success": False, "error_type": "human_has_control", "error": _BROWSER_CHANGED}
    return None


def _expired() -> dict:
    return {"success": False, "error_type": "payment_consent_expired", "error": _CONSENT_EXPIRED}


def _discover(supervisor, vault, reviewed: PaymentPolicyError, merchant_origin: str, bound: tuple,
              frame_origins: tuple, witness: dict):
    """dlz (Track B, B8 steps 1-4): after the reviewed pass refused with ``reviewed``: ``(inspection, policy)`` from
    the discovery pass, or a typed result dict. Raises the reviewed refusal again when it was not about coverage,
    when the switch is off (with its hint) or when discovery found no unreviewed receiving origin."""
    if not _is_coverage_refusal(reviewed):
        raise reviewed
    policy = destination_policy()
    if not policy[0]:
        off = PaymentPolicyError(f"{reviewed}; {DESTINATION_OFF_HINT}")
        off.no_card_controls = reviewed.no_card_controls  # the reviewed pass was the last one
        raise off from None
    if not vault._is_managed():
        return {"success": False, "error_type": "payment_destination_requires_managed_browser",
                "error": _REQUIRES_MANAGED}
    try:
        # dlz (11-15, D-0094 "b"): vault.payment_consent_strict_exposure (read with the policy: r8, one config read)
        # restores the strict exposure rule for every frame; the call is then today's plus it.
        strict = {"strict_exposure": True} if policy[2] is True else {}
        inspected = supervisor.inspect_payment(merchant_origin, bound_origins=bound, frame_origins=frame_origins,
                                               unreviewed=True, **witness, **strict)
    except PaymentDestinationError as found:
        coverage = getattr(reviewed, "coverage", "")
        if found.error_type == "payment_fields_unsupported" and coverage:
            # The reviewed pass's provider-level hint: registry origins and fixed text, never a page path (#8).
            found.detail["reviewed_refusal"] = coverage
        raise
    if not inspected.unreviewed_origins:
        # Discovery found no unreviewed receiving origin: the reviewed refusal stands, but the page does hold a card
        # form (a reviewed one, complete only since the reviewed pass).
        supervisor.discard_payment(inspected)
        reviewed.no_card_controls = False
        raise reviewed from None
    return inspected, policy


# dlz (Codex B r4 #1): every stop commit_payment can answer has fixed text.
_FIELDS_INVALID = (
    "The checkout refused the card fill before any write (the fields Hermes was to fill no longer matched the "
    "approved form), so no card field was written and nothing was submitted. Do not retry; tell the user. Another "
    "fill needs a new approval."
)
_CONSENT_CONSUMED = (
    "This approval was already used for one fill, so nothing was written now and nothing was submitted. Do not "
    "retry; another fill needs a new approval."
)
_VALIDATION_FAILED = (
    "Card fields were written, but right after the writes not every field held its value or the page moved. "
    + _SUBMITTED_NOTHING + " Do not submit the checkout and do not retry the fill; tell the user. Another fill "
    "needs a new approval."
)


# dlz: the model-facing text for each commit stop: (nothing written, something written).
_COMMIT_TEXTS = {
    "payment_fields_invalid": (_FIELDS_INVALID, _PARTIAL_STOPPED),
    "payment_expiry_option_unmatched": (_EXPIRY_UNMATCHED, _PARTIAL_STOPPED),
    "payment_consent_consumed": (_CONSENT_CONSUMED, _CONSENT_CONSUMED),
    "payment_validation_failed": (_VALIDATION_FAILED, _VALIDATION_FAILED),
    "payment_page_changed": (_PAGE_CHANGED, _PAGE_CHANGED_PARTIAL),
    "payment_fields_changed": (_PAGE_CHANGED, _PAGE_CHANGED_PARTIAL),
    "payment_consent_expired": (_CONSENT_EXPIRED, _CONSENT_EXPIRED_PARTIAL),
    "payment_transport_uncertain": (_TRANSPORT_UNCERTAIN, _TRANSPORT_UNCERTAIN),
    "payment_result_invalid": (_TRANSPORT_UNCERTAIN, _TRANSPORT_UNCERTAIN),
    "payment_cart_changed": (_CART_CHANGED, _CART_CHANGED_PARTIAL),
    "payment_destination_disabled": (_DESTINATION_DISABLED + _READ_NOT_WRITTEN, _DESTINATION_DISABLED_PARTIAL),
    # dlz (fill-auto): ownership lost between the generations of an armed commit; earlier generations may have written
    "payment_browser_changed": (_BROWSER_CHANGED, _PARTIAL_STOPPED),
    "human_has_control": (_BROWSER_CHANGED, _PARTIAL_STOPPED),
}


# dlz (11-14): the nothing-written stops whose usual text says "check the page" or "check the cart", under the lock.
_LOCKED_TEXTS = {"payment_page_changed": _PAGE_CHANGED_LOCKED, "payment_fields_changed": _PAGE_CHANGED_LOCKED,
                 "payment_cart_changed": _CART_CHANGED_LOCKED, "payment_consent_expired": _CONSENT_EXPIRED_LOCKED,
                 "payment_expiry_option_unmatched": _EXPIRY_UNMATCHED_LOCKED,
                 "payment_fields_incomplete": _FIELDS_INCOMPLETE_LOCKED,
                 "payment_browser_changed": _BROWSER_CHANGED_LOCKED, "human_has_control": _BROWSER_CHANGED_LOCKED,
                 # r8 (Codex P2): the switch or the policy changed mid-fill, before the first setter
                 "payment_destination_disabled": _DESTINATION_DISABLED_LOCKED}


def _locally_locked(supervisor) -> bool:
    """dlz (11-14 r2): whether this slot's payment lock is held or being claimed, by the process' own record
    (``browser_payment_surface.locally_locked``: no status read, no wait). False when it cannot say."""
    try:
        from tools.browser_payment_surface import locally_locked

        return bool(locally_locked(supervisor))
    except Exception:  # health: allow BLE001 -- an unhashable test double or a torn-down slot: not locked
        return False


def _lock_aware(result: dict, locked: bool, text: str = "") -> dict:
    """A zero-write stop with the lock-aware text when ``locked`` (nothing else changes): ``text``, else the one for its
    error type."""
    text = text or _LOCKED_TEXTS.get(result.get("error_type"), "")
    if locked and text and not _wrote(result) and not result.get("returned"):  # returned: the next call takes it back
        result["error"] = text
    return result


def _post_claim_locked(vault, supervisor) -> bool:
    """Whether the payment lock is held at a stop after the claim (a managed browser claims it before the card is
    read), or by the process' own record."""
    return bool(vault._is_managed() or _locally_locked(supervisor))


def _wrote(result: dict) -> bool:
    """dlz (Codex B r3 #1): whether a stopped commit wrote anything: its partial flag or any counted field."""
    count = result.get("filled_fields")
    return bool(result.get("partially_filled")) or (type(count) is int and count > 0)


def _code(value) -> str:
    """A fixed-vocabulary code or count for the log line (the supervisor validated it; this only bounds it)."""
    return re.sub(r"[^A-Za-z0-9_,-]", "", ",".join(map(str, value)) if isinstance(value, list) else str(value))[:80]


def _log_commit(result: dict) -> None:
    """dlz (11-12): one content-free line per commit that stopped or needed a re-pin: the error type, counts, and
    which check failed where (fill_check: document k of n, field token, write step, reason, changed keys)."""
    repins = result.get("fill_repins", 0)
    again = result.get("fill_reinspect")
    if isinstance(again, dict):  # dlz (fill-auto): counts and a fixed code
        logger.log(logging.INFO if result.get("success") else logging.WARNING,
                   "card fill %s: %s re-inspection(s), %s for lost values, %s settled, refused %s; it saw %s; found %s",
                   "written" if result.get("success") else "re-inspection", _code(again.get("count", 0)),
                   _code(again.get("repairs", 0)), _code(again.get("settled", 0)), _code(again.get("refused", "-")),
                   _seen_text(again.get("seen")), _found_text(clean_found(again.get("found"))))
    if result.get("success"):
        if repins:
            logger.info("card fill written after %s re-pin(s) of re-rendered fields", _code(repins))
        return
    check = result.get("fill_check")
    if isinstance(check, dict):
        logger.warning("card fill stopped: %s at document %s/%s, field %s, write %s: %s (fields %s, keys %s, "
                       "re-pin refused %s); filled %s, re-pins %s", _code(result.get("error_type")),
                       _code(check.get("document")), _code(check.get("documents")), _code(check.get("token")),
                       _code(check.get("step")), _code(check.get("reason")), _code(check.get("fields", [])),
                       _code(check.get("keys", [])), _code(check.get("repin_refused", "-")),
                       _code(result.get("filled_fields", 0)), _code(repins))
    else:
        logger.warning("card fill stopped: %s; filled %s, re-pins %s", _code(result.get("error_type")),
                       _code(result.get("filled_fields", 0)), _code(repins))


def _arm_auto(supervisor, inspected) -> bool:
    """dlz (fill-auto): whether this fill may be continued on a re-inspection of the checkout inside the one approval
    (``vault.payment_fill_auto``, on by default): the supervisor recorded what the approval binds and every field's
    role. False: the fill is the stop-on-any-change fill."""
    arm = getattr(supervisor, "arm_payment_auto", None)
    return callable(arm) and payment_fill_auto_enabled() and arm(inspected) is True


def _reinspect_stop(code: str, inspected=None, locked: bool = False) -> dict:
    """The stop when the checkout changed after the inspection and a re-inspection (``code``: its fixed reason) found
    no complete card form matching the approval. Nothing was read or written. ``seen``: what its last reading held
    (card field tokens per origin, or a count of frames), when it got that far."""
    approval = getattr(inspected, "approval", None) or {}
    seen, window = approval.get("seen"), clean_window(approval.get("window"))
    found = clean_found(approval.get("found"))
    # dlz (11-14): where it stopped and how the re-inspection window was spent (both from what the fill path holds).
    stopped = stopped_record("after_approval", getattr(inspected, "stale", ""), exposure_rule(inspected),
                             admission_rule(inspected))
    logger.warning("card fill stopped before any write: the checkout changed after it was inspected; "
                   "re-inspection refused (%s); it saw %s; found %s", _code(code), _seen_text(seen), _found_text(found))
    cart = code == "cart_changed"
    return _lock_aware({"success": False, "error_type": "payment_cart_changed" if cart else "payment_page_changed",
                        "error": _CART_CHANGED if cart else _PAGE_CHANGED,
                        "fill_reinspect": {"count": 0, "repairs": 0, "refused": _code(code),
                                           **({"seen": seen} if seen else {}), "stopped": stopped,
                                           **({"found": found} if found else {}),
                                           **({"window": window} if window else {})}}, locked)


def _found_text(found) -> str:
    """``fill_reinspect.found`` for the log line: tokens and counts (already validated, ``clean_found``)."""
    if not found:
        return "-"
    counts = " ".join(f"{k}={_code(v)}" for k, v in found.items() if k != "tokens")
    return f"tokens {_code(found['tokens']) or '-'} {counts}"


def _seen_text(seen) -> str:
    """``fill_reinspect.seen`` for the log line: origins with their field tokens, or a count; bounded."""
    if not isinstance(seen, dict) or not seen:
        return "-"
    return "; ".join(f"{re.sub(r'[^A-Za-z0-9:/._-]', '', str(k))[:80]} {_code(v)}" for k, v in list(seen.items())[:8])


def _approved_page(vault, task_id: str, supervisor, inspected, lease: str, unreviewed: bool, policy,
                   auto: bool) -> tuple:
    """Inside the fill context, before the card is read: ``(inspection, re-inspections, refusal)``. Live ownership,
    then the page: the inspection the approval was shown for is still current, or (dlz, fill-auto: an armed fill
    only) the form re-rendered while the approval was open and is inspected again in full; the fill goes on with that
    reading only when it matches what the approval binds (``reinspect_payment``; the earlier inspection is released
    by it). Then the cart witnesses and the destination policy, on the inspection the fill will use."""
    refused = _ownership_refusal(vault, task_id, supervisor, inspected, lease)
    if refused:
        return inspected, 0, refused
    refreshed = 0
    if auto and not supervisor.payment_is_current(inspected):
        fresh, code = supervisor.reinspect_payment(inspected)
        if fresh is None:
            return inspected, 0, _reinspect_stop(code, inspected, _locally_locked(supervisor))
        inspected, refreshed = fresh, 1
        logger.info("card fill: the checkout was re-inspected after the approval (form re-rendered)")
    return inspected, refreshed, _page_refusal(supervisor, inspected, unreviewed, policy)


def _commit(vault, supervisor, inspected, fills: list, strict: bool, secret: dict, unreviewed: bool, auto: bool,
            refreshed: int, task_id: str = "", lease: str = "") -> dict:
    """The commit: the armed one (``_auto_commit``) when this fill was armed, else the one it always was (with the
    re-pin argument when ``vault.payment_repin`` is on; an armed fill never re-pins)."""
    if not (auto and getattr(inspected, "auto", False) is True):
        return supervisor.commit_payment(inspected, fills, strict=strict, **_repin_argument(unreviewed))
    result = _auto_commit(vault, supervisor, inspected, fills, strict, secret, task_id, lease)
    if refreshed:  # the re-inspection after the approval counts with those under the fill
        again = result.setdefault("fill_reinspect", {"count": 0, "repairs": 0})
        again["count"] = again.get("count", 0) + refreshed
    return result


def _auto_commit(vault, supervisor, inspected, fills: list, strict: bool, secret: dict, task_id: str = "",
                 lease: str = "") -> dict:
    """dlz (fill-auto): the commit of an armed fill: the supervisor may continue it on re-inspections of this
    approval. ``refill`` computes the fills for such a reading from the card already read for this fill (same rules
    as the first plan; no plan, no further write); each reading it continues on is recorded for payment_done."""
    def refill(fresh):
        return _document_fills(fresh, secret)

    def adopted(fresh):
        if vault._is_managed():
            from tools.browser_payment_done import record_payment

            record_payment(supervisor, fresh, adopted=True)  # the approved total stays (fill-auto r3 G5)

    context = contextvars.copy_context()  # the check runs on a worker thread of the supervisor's loop

    def ownership(current):
        """The error type of a live-ownership refusal (the lease, the live supervisor, a Bot Desktop human), or None."""
        refused = context.run(_ownership_refusal, vault, task_id, supervisor, current, lease)
        return None if refused is None else str(refused.get("error_type") or "payment_browser_changed")

    return supervisor.commit_payment(inspected, fills, strict=strict, refill=refill, adopted=adopted,
                                     ownership=ownership)


def _repin_argument(unreviewed: bool) -> dict:
    """dlz: the commit's ``repin`` argument: only with ``vault.payment_repin`` switched on (off by default), and
    never for an unreviewed destination. Off, the commit call is the one it always was."""
    return {"repin": True} if not unreviewed and payment_repin_enabled() else {}


def _commit_text(result: dict, locked: bool = False) -> None:
    """Set the fixed text for a stopped commit; a partial stop always says that fields were written. dlz (Codex B r2
    #2): a write whose outcome is unknown (lost, failed or malformed answer) always says fields may hold values.
    dlz (11-14): ``locked`` (a managed browser: the payment lock was claimed before the card was read): a stop with
    nothing written that would send the agent to look at the page names the lock and ``payment_close`` instead."""
    error_type = result.get("error_type")
    if not result.get("success") and result.get("write_uncertain"):
        result["error"] = _TRANSPORT_UNCERTAIN
    elif error_type == "payment_fields_not_retained":
        result["error"] = _NOT_RETAINED
    elif locked and error_type in _LOCKED_TEXTS and not result.get("success") and not _wrote(result):
        result["error"] = _LOCKED_TEXTS[error_type]  # r2: an expiry too (call payment_close, then a new approval)
    elif error_type in _COMMIT_TEXTS:
        result["error"] = _COMMIT_TEXTS[error_type][1 if _wrote(result) else 0]
    elif not result.get("success") and _wrote(result):
        result["error"] = _PARTIAL_STOPPED
    if locked and not result.get("success") and isinstance(result.get("error"), str):
        # Fields may hold values and the page cannot be read under the lock: the check goes to the user (r6 P2).
        lost = error_type in ("payment_browser_changed", "human_has_control")
        result["error"] = result["error"].replace(
            _SUBMITTED_NOTHING, _SUBMITTED_NOTHING_LOCKED_LOST if lost else _SUBMITTED_NOTHING_LOCKED)


_FILL_REFUSED = ("Card resolution or page checks failed; nothing was submitted. Inspect the page and request fresh "
                 "consent.")


def _unreadable_card(verdict: str, locked: bool) -> dict:
    """The stop when the card could not be read for the approved revision: the item changed meanwhile, or the backend
    cannot name its revision on the read."""
    if verdict == "changed":
        return _lock_aware({"success": False, "error_type": "payment_item_changed", "error": _ITEM_CHANGED_ON_READ},
                           locked, _ITEM_CHANGED_ON_READ_LOCKED)
    return _lock_aware({"success": False, "error_type": "payment_item_revision_unavailable",
                        "error": _REVISION_UNAVAILABLE_ON_READ}, locked, _REVISION_UNAVAILABLE_ON_READ_LOCKED)


def _fill_refused(step: str, code: str = "") -> dict:
    """dlz (11-18): the opaque refusal, naming the step it stopped at and (a saved card the fill cannot use) the card
    check's fixed code. Never exception text."""
    return {"success": False, "error_type": "payment_fill_refused", "error": _FILL_REFUSED,
            "failed_check": _code(step), **({"card_check": _code(code)} if code else {})}


# dlz (D-0358 a, D-0360 a, 11-18): a fill that wrote every card field it found but left fields of the card form empty,
# or that the payment provider flagged (aria-invalid or its error styling; D-1152 a). Fixed texts.
_FORM_INCOMPLETE_NEXT = (
    "The form may need more fields: fill the missing non-card fields (holder name, postcode) yourself, check the "
    "page, then continue; do not press Pay until the form is complete. Never type the card number, CVC or expiry."
)
_FORM_INCOMPLETE_LOCKED_NEXT = (
    "The form may need more fields (holder name, postcode), and the browser is locked for this payment, so nothing "
    "can be typed into it now: do not press Pay while a field the form needs is empty. If it needs them, call "
    "browser_vault payment_close, open the checkout again, type the missing non-card fields yourself, then call fill "
    "once more (a new approval prompt); a field you typed before the fill is not reported again. Never type the card "
    "number, CVC or expiry."
)
_SUPPLIED_INVALID = {
    "holder_name": "holder_name must be 2-60 characters: letters, spaces and ' - . / only. Nothing was read or "
                   "written; fill again with a corrected name or without it.",
    "billing_postal_code": "billing_postal_code must be 3-10 characters: letters, digits, spaces and - only. Nothing "
                           "was read or written; fill again with a corrected postcode or without it.",
}
_FILL_AGAIN_NEXT = (
    "The form has {fields} empty, and the saved card has no value for {it}. The browser is locked for this payment, "
    "so nothing can be typed into it now: call browser_vault fill again with {arguments} (the user's own details; "
    "ask the user if you do not know {it}; a new approval prompt). Do not press Pay while a field the form needs is "
    "empty. Never type the card number, CVC or expiry."
)
_FORM_OTHER_LOCKED_NEXT = (
    " Other fields of the form are empty too: they cannot be typed into while the browser is locked. If the form "
    "needs them, call browser_vault payment_close, open the checkout again, type those non-card fields yourself, "
    "then call fill once more."
)
_FILL_AGAIN_ARGUMENT = {"cc-name": "holder_name (the name on the card)",
                        "postal-code": "billing_postal_code (the billing postcode)"}
_FIELDS_INVALID_NEXT = (
    "The payment provider flagged the fields in fields_invalid on the page after the fill (aria: the field's own "
    "error flag; class: the provider's error styling): tell the user which fields (by their names here). If he says "
    "to pay anyway and no field is left empty, press Pay with payment_click: the flag does not block it and the "
    "card's approval still covers it (a fill-only card needs owner_go true)."
)


def _form_report(result: dict, inspected, fills: list, locked: bool) -> dict:
    """dlz (D-0358 a): for a successful fill, whether the card form looks complete: no card document field left
    empty (an optional card field the saved card has no value for, or a field the fill does not recognise), no frame
    of the card's origin with an empty field and no card field, and no field the payment provider flags. Counts and
    card field tokens only. An unknown blank state counts as empty."""
    if not result.get("success"):
        return {}
    written = {(int(f.get("document", 0)), f.get("index")) for f in fills}
    by_document, card_fields = [], set()
    for k, d in enumerate(getattr(inspected, "documents", ())):
        blank = getattr(d, "blank", None)

        def empty(index, blank=blank):
            return blank is None or index in blank

        by_document.append(sum(1 for n in getattr(d, "left_for_user", ()) if empty(n))
                           + int(getattr(d, "revealed", 0) or 0))
        for c in d.controls:
            if c.token not in OPTIONAL_CARD_TOKENS:
                continue
            index = getattr(getattr(c, "control", None), "index", None)
            if (k, index) not in written and empty(index):
                card_fields.add(c.token)
    frames = int(getattr(inspected, "cardless_frames", 0) or 0)
    invalid = result.get("fields_invalid") or {}
    complete = not (sum(by_document) or card_fields or frames or invalid)
    out: dict = {"form_complete": complete}
    if sum(by_document) or card_fields or frames:
        out["fields_left_empty"] = {"card_fields": sorted(card_fields), "other_fields": sum(by_document),
                                    "by_document": by_document, "frames_without_card_fields": frames}
        named = [t for t in sorted(card_fields) if t in _FILL_AGAIN_ARGUMENT]
        if locked and named:  # first preference: the fill takes the two non-secret fields itself
            out["next"] = _FILL_AGAIN_NEXT.format(
                fields=" and ".join(named), it="it" if len(named) == 1 else "them",
                arguments=" and ".join(_FILL_AGAIN_ARGUMENT[t] for t in named))
            if sum(by_document) or frames:
                out["next"] += _FORM_OTHER_LOCKED_NEXT
        else:
            out["next"] = _FORM_INCOMPLETE_LOCKED_NEXT if locked else _FORM_INCOMPLETE_NEXT
    if invalid:
        out["next"] = _FIELDS_INVALID_NEXT + (" " + out["next"] if "next" in out else "")
    return out


def _settled(inspected, fills: list) -> tuple:
    """The inspection and fills of the commit generation that finished: an armed fill that continued on a
    re-inspection (the form re-rendered) leaves them on the inspection it was given; otherwise the ones it got."""
    settled = getattr(inspected, "settled", None)
    if isinstance(settled, tuple) and len(settled) == 2 and isinstance(settled[1], list):
        return settled
    return inspected, fills


def _describe_result(result: dict, backend, inspected, fills: list, prompt: dict, bound_revision: str,
                     unreviewed: bool, stated, locked: bool = False, from_agent: frozenset = frozenset()) -> dict:
    # An armed fill that continued on a re-inspection: the form report and origins are the finishing generation's;
    # the fields are those of every generation (a field an earlier one wrote is kept, not planned again).
    inspected, final = _settled(inspected, fills)
    fills = final + [f for f in fills if f["token"] not in {g["token"] for g in final}]
    try:
        report = _form_report(result, inspected, final, locked)
    except Exception:  # health: allow BLE001 -- nothing after the commit may raise; an unreadable report is incomplete
        report = {"form_complete": False, "next": _FORM_INCOMPLETE_LOCKED_NEXT if locked else _FORM_INCOMPLETE_NEXT} \
            if result.get("success") else {}
    result.update(report)
    result.update(
        kind="payment",
        backend=backend.name,
        origin=inspected.merchant_origin,
        target_origin=inspected.frame_origin,
        target_origins=list(inspected.target_origins),
        fields=sorted(f["token"] for f in fills),
        skipped_optional=sorted(set(prompt["fields"]) - {f["token"] for f in fills}),
        field_sources=_field_sources(fills, from_agent),
        submitted=False,
        page_checks=prompt["checks"],
        merchant_reputation="human_review_required",
        # dlz: how strongly the card read was tied to the approved item (never a value): "version",
        # "record" (local digest), "updated_at_only" (1Password reported no version: weaker), "none".
        revision_binding=revision_binding(bound_revision),
    )
    if unreviewed:
        result.update(destination_reviewed=False, approval_origins=list(inspected.approval_origins))
    if stated is not None:  # nothing after the commit may raise: the result must say what was written
        result.update(cart_stated_by="sera",
                      page_match=str((getattr(inspected, "page_match", None) or ("not_checked",))[0]))
    return result


def _page_refusal(supervisor, inspected, unreviewed: bool, policy) -> dict | None:
    """Inside the fill context, right before the capture guard: the page, the cart witnesses and (dlz, after
    those asynchronous checks) the destination policy still hold. None = may proceed."""
    # dlz (11-14 r2): before the claim the slot is normally unlocked ("check the page" holds); a lock still held from
    # an earlier fill (no payment_close since) gets the lock-aware text.
    if not supervisor.payment_is_current(inspected):
        return _lock_aware({"success": False, "error_type": "payment_page_changed", "error": _PAGE_CHANGED},
                           _locally_locked(supervisor))
    # dlz (B5): the page check's pinned reading (total-labelled amounts, occurrences) is unchanged.
    if getattr(inspected, "witnesses", ()) and not supervisor.payment_cart_current(inspected):
        return _lock_aware({"success": False, "error_type": "payment_cart_changed", "error": _CART_CHANGED},
                           _locally_locked(supervisor))
    if unreviewed and destination_policy() != policy:
        return _disabled()
    return None


def _guard_capture(vault, task_id: str, lease: str, strict: bool) -> tuple:
    """Capture lock (control's CDP guard for the approved lease only) on a managed browser: ``(refusal, surface)``."""
    if not vault._is_managed():
        return None, None
    from tools.browser_use_cli import vault_route

    route = vault_route(task_id) or {}
    # dlz: the guard protects the approved lease only: a route replaced meanwhile (another browser
    # operation during the freshness pass) is not the browser this approval was for.
    if str(route.get("lease") or "") != lease:
        return _browser_changed(task_id), None
    refused = _set_control_capture_guard(route, strict=strict)
    if refused:
        return refused, None
    return None, {"slot_id": route.get("slot_id", ""), "browser_generation": route.get("browser_generation", ""),
                  "wipe_count": route.get("wipe_count", ""), "profile_kind": route.get("profile_kind", "")}


def _record_approved_amount(supervisor, inspected, stated) -> None:
    """dlz: the cart total and currency the owner approved: the one amount payment dialogs may show unmasked."""
    if stated is None:
        return
    from tools.browser_payment_done import record_approved_amount

    record_approved_amount(supervisor, getattr(inspected, "page_id", None), stated.total, stated.currency)


def _bind_approved_total(supervisor, inspected, stated, facts, result: dict) -> bool:
    """B1: a successful fill (``result``) whose card covered one Pay (``pays_once``: a stated total the page check matched)
    binds that total and the merchant top document to the payment lock; payment_click re-reads it before every
    press. Never raises (the result must still say what was written). r4 C8: a covered card whose total could not be
    bound marks the lock unbound (every press refused, owner_go too); a fill-only card binds its approval without a
    total (``FILL_ONLY``: presses need the owner's go; after a return his tap was the fresh approval, D-0878 a, but
    no press goes out on his go on the checkout taken back: D-2156 b). D-2320 c: a bound approval on a new checkout's
    card makes its lock an ordinary one (``browser_payment_return.answered``).
    True only when the total was bound: the fill result's ``one_tap.covered`` follows it (:func:`_bound_tap`)."""
    if not result.get("success") or facts is None:
        return False
    try:
        from tools import browser_payment_surface as surface
        from tools.browser_payment_return import answered
        from tools.payment_consent_prompt import pays_once

        if stated is None or not pays_once(facts):
            surface.record_fill_only(supervisor)
            bound = False
        elif surface.record_approved_total(supervisor, *_cents(stated), tuple(inspected.tree[0][:2]),
                                           inspected.merchant_origin):
            bound = True
        else:
            surface.mark_unbound(supervisor)
            return False
        answered(supervisor, facts.new_checkout, facts.named)
        return bound
    except Exception as exc:  # health: allow BLE001 -- r4 C8: unbound, so every press of this lock is refused
        logger.info("approved total not bound to the payment lock (%s)", type(exc).__name__)
        _mark_unbound(supervisor)
    return False


def _tap(facts, inspected) -> dict:
    """D-1825 a: the fill result's ``one_tap`` as the approval card offered it, read from the inspection the card was
    built from (before any re-inspection); ``{}`` when the card could not be built."""
    from tools.payment_consent_prompt import one_tap

    return {} if facts is None else {"one_tap": one_tap(facts, inspected)}


def _bound_tap(card: dict, bound: bool) -> dict:
    """On a fill that was written, ``covered`` is whether the Approve bound one Pay press to the lock (the one
    ``pays_once`` read of the binding): a bound total is ``covered: true, why: ["matched"]`` (the card's counts
    kept), and a card that offered Pay but whose fill failed or whose total was not bound is
    ``covered: false, why: ["not_bound"]``."""
    if bound:
        return {**card, "covered": True, "why": ["matched"]}
    return {**card, "covered": False, "why": ["not_bound"]} if card["covered"] else card


def _dumps(out: dict, tap: dict) -> str:
    """A fill result as JSON with the card's ``one_tap`` (``tap``, empty before the card was built)."""
    return json.dumps({**out, **tap})


def _mark_unbound(supervisor) -> None:
    try:
        from tools.browser_payment_surface import mark_unbound

        mark_unbound(supervisor)
    except Exception as exc:  # health: allow BLE001 -- no lock state to mark: presses then need the owner's go
        logger.info("payment lock not marked unbound (%s)", type(exc).__name__)


def _claim_and_readmit(vault, task_id: str, supervisor, inspected, lease: str) -> dict | None:
    """The last steps before the card is read. None = may proceed."""
    # dlz: A9: browser-control must confirm this supervisor's claim on the card documents before
    # any value exists in the page; another connection holding them refuses the fill.
    if vault._is_managed():
        from tools.browser_payment_surface import claim_payment_surface

        refused = claim_payment_surface(supervisor, inspected)
        if refused:
            return refused
        # dlz (Codex A3 r1 #7): the claim's verification can take seconds; the approval window is
        # checked again right after it, before the re-admission and any secret is resolved.
        # dlz (11-14 r2): the lock is held from here: an expiry names payment_close.
        if time.monotonic() >= inspected.expires_at:
            return _lock_aware(_expired(), True)
    # dlz (Codex A2 r3 #3): re-admit right before the card is read: the lease the guard was set for must
    # still be the live owner; a route replaced meanwhile refuses here, before any card byte is read.
    refused = _ownership_refusal(vault, task_id, supervisor, inspected, lease)
    if refused:
        return refused
    # dlz (Codex A3 r2 #2): the re-admission's status call can outlast the window too.
    return _lock_aware(_expired(), vault._is_managed()) if time.monotonic() >= inspected.expires_at else None


def _inspect(supervisor, vault, meta, stated, merchant_origin: str, bound: tuple, frame_origins: tuple, witness: dict):
    """The fill's inspection: ``(inspection, policy)`` (policy None on the reviewed pass), or a typed result dict
    (discovery's, or D-0961's press-only card when the payment came back after a return and the last pass (the
    discovery, or the reviewed one with the discovery off) read every shown frame it looks at and found no card field:
    ``no_card_controls``). Raises the inspection's refusal otherwise; a coverage refusal in a lock that came back with
    the way on as its text (``way_out``). First, on a managed browser, a lock whose Hermes connection is gone is closed
    or asked about (``browser_payment_orphan.meet``: its result dict)."""
    from tools import browser_payment_orphan as orphan

    met = orphan.meet(supervisor) if vault._is_managed() else None
    if met is not None:
        return met
    try:
        return supervisor.inspect_payment(merchant_origin, bound_origins=bound, frame_origins=frame_origins,
                                          **witness), None
    except PaymentPolicyError as exc:
        try:
            return _discover(supervisor, vault, exc, merchant_origin, bound, frame_origins, witness)
        except PaymentPolicyError as refused:
            if not _is_coverage_refusal(exc):  # a merchant mismatch (a bank page) or a changed page: as it is
                raise
            pressed = _press_only(supervisor, meta, stated) if refused.no_card_controls else None
            if pressed is not None:
                return pressed
            from tools.browser_payment_return import way_out

            text = way_out(supervisor, _RETURNED_STOP)
            if not text:  # never returned, or an order was detected: the refusal as it is
                raise
            raise PaymentDestinationError(getattr(refused, "error_type", "payment_policy_refused"), text,
                                          getattr(refused, "detail", None)) from None


def _not_approved(supervisor, consent, expires_at: float) -> dict | None:
    """The stop when the owner did not approve the card within its window, else None. After a return such a card
    also voids a fill-only tap's approval (D-0878 a): the record waits for a fresh one (``return.void``)."""
    if consent.accepted and time.monotonic() < expires_at:
        return None
    from tools.browser_payment_return import void

    void(supervisor)
    if consent.accepted:
        return _expired()
    refusal = _consent_not_given(consent.verdict, consent.reason)
    if consent.detail:
        refusal["error"] += " " + consent.detail
    return refusal


def _press_only(supervisor, meta, stated) -> dict | None:
    """D-0961: the fill found no card form, and the payment came back after a return (``browser_payment_return``).
    When the page is past the card step (``press_page``), the approval card's press-only form: the same facts but the
    fill, the same gateway path and window; the owner's tap binds the stated total to the lock as a fill's would.
    None: not this case (the fill's own refusal stands)."""
    from tools.browser_payment_return import PRESS_APPROVED, answered, bind_press, observe, press_page
    from tools.browser_supervisor_payment import INSPECTION_WINDOW_S
    from tools.payment_consent_prompt import PageMatch, PaymentPromptFacts, pays_once, request_payment_approval

    page = press_page(supervisor, *_cents(stated)) if stated is not None else None
    if page is None:
        return None
    gen, top, merchant, where = page
    expires_at = time.monotonic() + INSPECTION_WINDOW_S
    try:
        facts = PaymentPromptFacts(ref=secrets.token_hex(16), card_label=meta.label, merchant_origin=merchant,
                                   receiving=(), expires_in_s=INSPECTION_WINDOW_S, cart=stated,
                                   page_match=PageMatch("matched", where), press_only=True,
                                   **observe(supervisor))
    except Exception:  # health: allow BLE001 -- facts out of bounds: no prompt, nothing bound
        return None
    if not pays_once(facts):
        return None
    refusal = _not_approved(supervisor, request_payment_approval(facts, timeout_seconds=INSPECTION_WINDOW_S),
                            expires_at)
    if refusal is not None:
        return refusal
    if not pays_once(facts) or not bind_press(supervisor, gen, *_cents(stated), top, merchant):
        return _browser_changed(supervisor.task_id)
    answered(supervisor, facts.new_checkout, facts.named)  # D-2320 c
    return {"success": True, "press_only": True, "message": PRESS_APPROVED}


def fill_payment(backend, meta, task_id: str, merchant_origin: str = "", *, strict: bool = False,
                 cart=None, approve_origins=None, holder_name=None, billing_postal_code=None) -> str:
    """Native card fill after the owner's approval. ``strict`` (the unreviewed-destination feature): a managed
    browser is required, the capture guard's rollout exception does not apply, and each field is hit-tested
    before its setter. Reviewed fills keep ``strict=False``; an unreviewed destination always runs strict.

    dlz (Track B, design v2 B8): when the reviewed inspection refuses for coverage and
    ``vault.payment_destination_consent`` is on, a discovery inspection also admits documents that are not reviewed by
    structure (whatever the registry says of their origin: ``frame_review``). Without a valid ``cart`` and ``approve_origins`` equal to its approval-origin set it returns
    ``payment_destination_approval_required`` (nothing read, no prompt); with them, the owner's one approval card
    names every receiving origin (UNREVIEWED marked), the cart as stated by Sera and the page check, and the fill
    continues with the strict checks, the topology/cart/absence bindings and the switch re-read after the accept,
    in context, after the page checks, at the commit fence and inside the commit (between documents and on every
    paced resume).

    dlz (fill-auto, 11-13; ``vault.payment_fill_auto``, on by default): the inspection the approval card is built
    from is armed (``_arm_auto``): the approval binds the tab and top document, the card field tokens per origin,
    the unreviewed origins and the cart readings, not DOM nodes. A form that re-rendered while the approval was
    open (``_approved_page``) or re-renders under the fill (``_auto_commit``) is inspected again in full and the
    fill goes on only on a reading that matches (tools.browser_supervisor_payment_auto); no second approval, no
    second card read. Not armed, any change stops the fill as before.

    Order after consent (design v2 A6): backend context -> item revision -> live ownership -> page freshness
    -> capture guard (for the approved lease only) and local mark -> expiry -> live ownership again -> read the
    card -> its revision -> fills -> commit fence (ownership again, expiry) -> commit with its own per-document
    and per-setter checks.

    dlz (D-0360 a, 11-18): ``holder_name`` and ``billing_postal_code`` are non-secret values the agent may supply for the
    ``cc-name`` and ``postal-code`` fields; each is used only when the saved card has no value for it (the item wins),
    the approval card says they were supplied by Sera, and the result's ``field_sources`` says per written token whether
    its value came from the vault or the agent. A value that is not usable refuses the fill first
    (``payment_field_value_invalid``)."""
    from tools import browser_vault_tool as vault
    from tools.payment_consent_prompt import (
        UNAVAILABLE_FACTS, PaymentConsent, facts_for_inspection, request_payment_approval)

    supplied, invalid = _supplied_values(holder_name, billing_postal_code)
    if invalid is not None:
        return json.dumps(invalid)
    if strict and not vault._is_managed():
        return json.dumps({"success": False, "error_type": "payment_destination_requires_managed_browser",
                           "error": _REQUIRES_MANAGED})
    try:
        supervisor = vault._ensure_supervisor(task_id)
    except vault._PageUnavailable as exc:
        return json.dumps(exc.result())
    except Exception:  # health: allow BLE001 -- CDP attach errors can carry endpoint credentials; fixed type only
        return json.dumps({"success": False, "error_type": "supervisor_required", "error": _SUPERVISOR_REQUIRED})
    if supervisor is None:
        return json.dumps({"success": False, "error_type": "supervisor_required", "error": _SUPERVISOR_REQUIRED})
    inspected = None
    tap: dict = {}  # D-1825 a: ``one_tap``, on every result once the approval card is built
    # dlz (11-18): the step the fill is at, a fixed code a payment_fill_refused names (``failed_check``).
    at = {"step": "item_binding"}
    try:
        bound = tuple(meta.allowed_origins) or ((meta.origin,) if meta.origin else ())
        if not bound and meta.payment_scope != "confirmed_page":
            return json.dumps({"success": False, "error_type": "no_origin", "error": _NO_ORIGIN})
        # dlz: a backend with revisions must name the card's revision now, or no prompt is shown at all.
        bound_revision = _bound_revision(backend, meta) if _binds_revisions(backend) else ""
        if _binds_revisions(backend) and not bound_revision:
            return json.dumps({"success": False, "error_type": "payment_item_revision_unavailable",
                               "error": _REVISION_UNAVAILABLE})
        # dlz: the lease this approval is for, snapshotted before the prompt (managed mode).
        lease = _route_lease(task_id) if vault._is_managed() else ""
        frame_origins = effective_frame_origins(meta.payment_frame_origins)
        stated = _stated_cart(cart) if cart is not None else None
        witness = {"cart": _cents(stated)} if stated is not None else {}
        at["step"] = "inspect"
        # policy: (enabled, generation, strict) captured for the discovery inspection (B6)
        found = _inspect(supervisor, vault, meta, stated, merchant_origin, bound, frame_origins, witness)
        if isinstance(found, dict):
            return json.dumps(found)
        inspected, policy = found
        unreviewed = bool(getattr(inspected, "unreviewed_origins", ()))
        strict = strict or unreviewed
        if unreviewed:
            gate = _destination_gate(inspected, stated, approve_origins)
            if gate is not None:
                return json.dumps(gate)
            # dlz: the commit re-reads the switch between documents and on every paced resume.
            inspected.policy_check = lambda: destination_policy() == policy
        elif cart is not None and stated is None:
            return json.dumps({"success": False, "error_type": "payment_cart_invalid", "error": _CART_INVALID})
        # dlz (fill-auto): the approval card is built from this inspection; what it binds is recorded now.
        at["step"] = "approval"
        auto = _arm_auto(supervisor, inspected)
        prompt = inspected.prompt()
        # dlz: the owner-only payment card (tools.payment_consent_prompt): every fact or no prompt.
        # D-0942 a: after a return the card says what one read of the page saw and how often Sera pressed Pay
        from tools.browser_payment_return import observe

        try:
            facts = facts_for_inspection(inspected, card_label=meta.label, cart=stated, supplied=tuple(supplied),
                                         **observe(supervisor))
        except Exception:  # health: allow BLE001 -- facts out of bounds: no prompt, no fill
            facts = None
        tap.update(_tap(facts, inspected))
        consent = (request_payment_approval(facts, timeout_seconds=_remaining_seconds(inspected)) if facts is not None
                   else PaymentConsent("unavailable", "unavailable", UNAVAILABLE_FACTS))
        # Stop here unless approved in time: no secret resolved, no field written. A refusal is payment_declined, a
        # missing answer payment_consent_missing, a late one payment_consent_expired; consent_outcome says why.
        refusal = _not_approved(supervisor, consent, inspected.expires_at)
        if refusal is not None:
            return _dumps(refusal, tap)
        # dlz (B6): the switch and its policy generation, re-read after the accept.
        if unreviewed and destination_policy() != policy:
            return _dumps(_disabled(), tap)
        # The card is resolved and written inside the backend's fill_context (a plugin backend's lock /
        # snapshot / manager session), entered only after consent; an item that changed meanwhile is
        # refused before any value is resolved.
        from tools.browser_vault_context import fill_context

        at["step"] = "vault_context"
        with fill_context(backend):
            at["step"] = "item_check"
            if not _payment_item_current(backend, meta, bound_revision):
                return _dumps({"success": False, "error_type": "payment_item_changed", "error": _ITEM_CHANGED}, tap)
            if unreviewed and destination_policy() != policy:  # B6, A6 step 7
                return _dumps(_disabled(), tap)
            # dlz: live ownership and page freshness inside the context, right before the card is read.
            # dlz (fill-auto): an armed fill whose form re-rendered during the approval goes on with a fresh inspection.
            at["step"] = "page_check"
            inspected, refreshed, refused = _approved_page(vault, task_id, supervisor, inspected, lease, unreviewed,
                                                           policy, auto)
            if refused:
                return _dumps(refused, tap)
            # Capture lock (control's CDP guard, then the local mark) BEFORE the card is read: both are
            # set-only and harmless if the fill stops later, and no card byte is read unless they hold.
            from tools.browser_payment_privacy import mark_payment_session

            at["step"] = "capture_guard"
            refused, surface = _guard_capture(vault, task_id, lease, strict)
            if refused:
                return _dumps(refused, tap)
            mark_payment_session(task_id, surface)
            # dlz: the freshness pass, the guard and the backend context can outlast the window: last check
            # before any secret is read.
            if time.monotonic() >= inspected.expires_at:
                return _dumps(_expired(), tap)
            at["step"] = "payment_lock"
            refused = _claim_and_readmit(vault, task_id, supervisor, inspected, lease)
            if refused:
                return _dumps(refused, tap)
            at["step"] = "card_read"
            _record_approved_amount(supervisor, inspected, stated)
            # Never resolve at inspection/list time, on decline or on stale consent.
            raw, verdict = _resolve_card(backend, meta, bound_revision)
            if raw is None:
                return _dumps(_unreadable_card(verdict, _post_claim_locked(vault, supervisor)), tap)
            at["step"] = "card_check"
            secret = validate_card(raw)
            from_agent = _apply_supplied(secret, supplied)  # before the window opens: a supplied holder is masked too
            at["step"] = "fill_plan"
            with _UnwrittenWindow(secret, supervisor) as window:  # dlz: taken back by every return before the commit
                from tools.browser_payment_done import register_dialog_card_values

                register_dialog_card_values(secret, supervisor)  # dlz: this slot's dialog texts are scrubbed of it
                try:
                    fills = _document_fills(inspected, secret)
                except ExpiryOptionUnmatched:
                    return _dumps(_lock_aware({
                        "success": False,
                        "error_type": "payment_expiry_option_unmatched",
                        "error": _EXPIRY_UNMATCHED,
                    }, _post_claim_locked(vault, supervisor)), tap)
                if fills is None:
                    return _dumps(_lock_aware({
                        "success": False,
                        "error_type": "payment_fields_incomplete",
                        "error": _FIELDS_INCOMPLETE,
                    }, _post_claim_locked(vault, supervisor)), tap)
                # Commit fence: a takeover or lease loss while the card was read stops here, before any write.
                at["step"] = "commit_fence"
                refused = _ownership_refusal(vault, task_id, supervisor, inspected, lease)
                if refused:
                    _lock_aware(refused, _post_claim_locked(vault, supervisor))
                    refused["error"] += _READ_NOT_WRITTEN
                    return _dumps(refused, tap)
                if time.monotonic() >= inspected.expires_at:
                    out = _lock_aware(_expired(), _post_claim_locked(vault, supervisor))
                    out["error"] += _READ_NOT_WRITTEN
                    return _dumps(out, tap)
                if unreviewed and destination_policy() != policy:  # B6, A6 step 16: the commit fence
                    return _dumps(_lock_aware(_disabled(after_read=True), _post_claim_locked(vault, supervisor)), tap)
                window.committing()  # from here a card value may be in the page: only control's unlock releases it
            at["step"] = "commit"
            result = _commit(vault, supervisor, inspected, fills, strict, secret, unreviewed, auto, refreshed,
                             task_id, lease)
            at["step"] = "result"
            bound = _bind_approved_total(supervisor, inspected, stated, facts, result)
            _log_commit(result)
            locked = _post_claim_locked(vault, supervisor)
            _commit_text(result, locked=locked)
            described = _describe_result(result, backend, inspected, fills, prompt, bound_revision, unreviewed,
                                         stated, locked, from_agent)
            tap["one_tap"] = _bound_tap(tap["one_tap"], bound)
            return _dumps(described, tap)
    except BackendError as exc:
        if type(exc) is BackendError:  # unclassified op failure: keep the opaque refusal below
            return _dumps(_fill_refused(at["step"]), tap)
        return _dumps(exc.result(), tap)
    except PaymentDestinationError as exc:
        # dlz: typed refusals carry fixed text and sanitized detail (origins, field tokens, counts) only.
        return _dumps({**exc.detail, "success": False, "error_type": exc.error_type, "error": str(exc)}, tap)
    except PaymentPolicyError as exc:
        return _dumps({
            "success": False,
            "error_type": "payment_policy_refused",
            "error": str(exc) + "; inspect the checkout and request fresh consent.",
        }, tap)
    except Exception as exc:  # health: allow BLE001 -- op/JS/transport text can hold values: the step and a fixed code only
        # op/JS/transport exceptions can contain values. Do not interpolate them (the step and a check's own fixed
        # code only).
        return _dumps(_fill_refused(at["step"], getattr(exc, "code", "") if isinstance(exc, CardInvalid) else ""), tap)
    finally:
        if inspected is not None and not inspected.consumed:
            try:
                supervisor.discard_payment(inspected)
            except Exception:
                # Disconnected contexts have already lost their remote references.
                pass
