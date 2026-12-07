"""``browser_vault set_pin`` (D-1989 a): a permanent customer PIN that 1Password keeps.

On a sign-up or order form that asks the customer to choose a PIN or security code ("Kundenkennzahl",
"Wunschkennzahl", "security code", ...), the page's ONE such field is picked from metadata (no value), the owner
approves a native card naming the 1Password item (or a new item for the origin), the origin and the field's
label, and only then is the PIN made: the item's saved "Customer PIN" if it has one (the same code on every
retry, a new one only on ``rotate``), else a new digits-only code that is saved to the item (a new Login item in
the Hermes vault without a handle) BEFORE anything reaches the page. What is filled is what 1Password reads back;
the field's pixels are masked first and retention is checked by length inside the page. The code is never in a
result, a log line or an error. Non-bank accounts only, like reset_password.

The digits come from :mod:`secrets`: ``op`` generates only an item's built-in password (``--generate-password``),
never a named field, and the PIN must not replace a login's password.
"""

from __future__ import annotations

import json
import re
import secrets
from typing import Any, Optional

from agent.vault_login_classifier import LoginControl, _normalize_text

DEFAULT_LENGTH = 4  # a PIN field that names no length
_TYPES = ("tel", "password", "text", "number")
# On the field's own text (name, id, labels, aria, placeholder, title; camelCase split, accents folded).
_PIN_WORDS = re.compile(r"kennzahl|\b(?:wunsch|kunden|telefon|service|hotline|sicherheits)?pin(?:code)?\b"
                        r"|\bsecurity\s*code\b")
_ONE_TIME = re.compile(r"\b(?:sms|otp|totp|m?tan|2fa|mfa|passcode|one\s*time\w*|einmal\w*|authenticator)\b"
                       r"|\b(?:verification|verify|confirmation|best(?:a|ae)tigungs?|verifizierungs?)\s*code\b"
                       r"|best(?:a|ae)tigungscode|verifizierungscode")
_CARD = re.compile(r"\b(?:cvc|cvv|cvn|csc|cid|cc\w*|card\w*|\w*karte\w*|credit|kredit\w*|\w*prufnummer|\w*prufziffer)\b")
_PASSWORD = re.compile(r"\w*(?:password|passwort|kennwort|passphrase)")
_DIGIT_PATTERN = re.compile(r"\^?(?:\\d|\[0-9\])\{(\d{1,2})(,(\d{0,2}))?\}\$?")

# Why no field was taken (``reason``): the code-like fields the page has instead.
REASONS = ("several_pin_fields", "one_time_code", "card_code", "password", "length", "no_pin_field")


def _text(c: LoginControl) -> str:
    return _normalize_text(re.sub(r"([a-z])([A-Z])", r"\1 \2", f"{c.name} {c.label}"))


def pin_length(c: LoginControl) -> int:
    """The digits the field takes: a digits-only ``pattern``'s upper bound, else ``maxlength``, else
    :data:`DEFAULT_LENGTH`, never above ``maxlength``; 0 when that is not 4-8."""
    m = _DIGIT_PATTERN.fullmatch(c.pattern.strip())
    bounds = [c.max_length] if c.max_length is not None else []
    if m:
        low = int(m[1])
        high = int(m[3]) if m[3] else (None if m[2] else low)
        bounds.append(high if high is not None else max(low, c.max_length or low))
    length = min(bounds) if bounds else DEFAULT_LENGTH
    return length if 4 <= length <= 8 and (not m or length >= int(m[1])) else 0


def field_kind(c: LoginControl) -> str:
    """``pin`` for a customer-PIN field this step may fill; a :data:`REASONS` code for a code-like field it must
    not (a one-time code, a card code, a password, a PIN field of the wrong length); "" for anything else."""
    text, auto = _text(c), c.autocomplete.lower().split()
    if "one-time-code" in auto or _ONE_TIME.search(text):
        return "one_time_code"
    if any(t.startswith("cc-") for t in auto) or _CARD.search(text):
        return "card_code"
    named = bool(_PIN_WORDS.search(text))
    if {"current-password", "new-password"} & set(auto) or _PASSWORD.search(text):
        return "password" if named or c.type == "password" else ""
    if not named or c.type not in _TYPES or c.search or c.readonly or c.rendered is not True:
        return ""
    return "pin" if pin_length(c) else "length"


def choose_pin_field(controls: list[LoginControl]) -> tuple[Optional[LoginControl], str]:
    """``(the page's one customer-PIN field, "")`` or ``(None, reason)``. A PIN-named field in a form that also
    holds a card field is a card code ("security code" is both)."""
    kinds = [(c, field_kind(c)) for c in controls]
    card_forms = {c.form_index for c, k in kinds if k == "card_code" and c.form_index is not None}
    pins = [c for c, k in kinds if k == "pin" and c.form_index not in card_forms]
    if len(pins) == 1:
        return pins[0], ""
    if pins:
        return None, "several_pin_fields"
    found = {k for _c, k in kinds}
    return None, next((r for r in REASONS[1:-1] if r in found), "no_pin_field")


def _refuse(error_type: str, error: str, **extra: Any) -> str:
    return json.dumps({"success": False, "error_type": error_type, "error": error, **extra})


_NOTHING = " Nothing was saved or written."
_NOT_FOUND = {
    "several_pin_fields": "More than one field on this page asks for a customer PIN or security code, so none was "
                          "chosen.",
    "one_time_code": "The code field on this page asks for a one-time code (SMS, e-mail or verification code), not a "
                     "permanent customer PIN: use enter_code.",
    "card_code": "The code field on this page belongs to a payment card (CVC / card security code): never set_pin.",
    "password": "The field is a login or new-password field: use fill (purpose=signup or reset) or reset_password.",
    "length": "The customer-PIN field does not take 4 to 8 digits, so Hermes cannot choose a code for it.",
    "no_pin_field": "No field on this page asks for a customer PIN or security code.",
}


def _field_label(c: LoginControl) -> str:
    """The field's visible label for the approval card (whitespace folded, at most 80 characters)."""
    label = " ".join(c.label.split()) or " ".join(c.name.split()) or "unnamed field"
    return label if len(label) <= 80 else label[:79] + "…"


def confirm_pin(item: str, origin: str, field: str, length: int, rotate: bool) -> str:
    from tools.browser_vault_signup import ask_consent

    if not item:
        what = f"Create a {length}-digit customer PIN for {origin} and save it in a new 1Password item"
    elif rotate:
        what = f"Create a new {length}-digit customer PIN for {origin}, replacing the one saved on {item}"
    else:
        what = (f"Enter the customer PIN saved on {item} on {origin} (if it holds none, a new {length}-digit one "
                "is created and saved there first)")
    return ask_consent(
        f"{what}, then enter it into the field '{field}'?",
        "The PIN is kept in 1Password in the item's \"Customer PIN\" field; it never enters the conversation, and "
        "you can read it there (for example for a support call). Approve only if this site asks you to choose a "
        "permanent customer PIN or security code here. Nothing will be submitted.",
        surface="vault-pin", title="Set a customer PIN?")


def _new_pin(length: int) -> str:
    return "".join(secrets.choice("0123456789") for _ in range(length))


def set_pin(handle: str, task_id: Optional[str], *, label: str = "", rotate: bool = False) -> str:
    from tools import browser_vault_account as account
    from tools import browser_vault_tool as vault
    from tools.browser_vault_signup import not_given, outcome_of

    tid = task_id or "default"
    if (refusal := account._bank_refusal(tid)) is not None:
        return refusal
    backend, refusal = account._writable_backend(handle)
    if refusal:
        return refusal
    meta = None
    if handle:
        meta, refusal = account._login_meta(backend, handle)
        if refusal:
            return refusal
        origin = vault._bound_page_origin(tid, meta, "pin")
        if isinstance(origin, dict):
            if origin.get("error_type") == "origin_mismatch":
                origin["next"] = "Call set_pin without a handle to save the PIN in a new item for this site."
            return json.dumps(origin)
    else:
        vault._focus_bound_origin(tid, "", "pin")
        origin = vault._current_page_origin(tid)
        if not origin:
            return _refuse("no_page", "Open the page that asks for the customer PIN first." + _NOTHING)
    nonce, tag = secrets.token_hex(8), secrets.token_hex(8)
    raw, _classified, refusal = vault._inspect_fill_controls(tid, nonce, "login")
    if refusal:
        return refusal
    field, reason = choose_pin_field([LoginControl.from_dict(r) for r in raw if isinstance(r, dict)])
    if field is None:
        return _refuse("pin_field_not_found", _NOT_FOUND[reason] + _NOTHING, reason=reason)
    if account._inspected_origin(field) != origin:
        return _refuse("origin_changed", "The page left the site this call was bound to before it was read." + _NOTHING)
    length = pin_length(field)
    item = f"1Password item '{meta.label}' (handle: {handle})" if meta is not None else ""
    outcome = outcome_of(confirm_pin(item, origin, _field_label(field), length, rotate))
    if outcome != "accepted":
        return not_given("pin_declined", "Setting a customer PIN", outcome)
    if vault._current_page_origin(tid) != origin:
        return _refuse("origin_changed", "The page origin changed during approval." + _NOTHING)
    saved, generated, refusal = _saved_pin(backend, handle, origin, label.strip(), length, rotate)
    if refusal:
        return refusal
    return _fill(backend, saved, origin, tid, field, nonce, tag, created=not handle, generated=generated)


def _saved_pin(backend: Any, handle: str, origin: str, label: str, length: int,
               rotate: bool) -> tuple[str, bool, Optional[str]]:
    """``(handle, generated, None)`` once 1Password holds the PIN to fill, else ``("", False, refusal)``: the
    item's saved PIN when it has one and ``rotate`` is off, else a new one written to it (or to a new item)."""
    from agent.vault_backends import BackendError, BackendNetwork, UnlockRequired
    from tools import browser_vault_tool as vault

    not_filled = "Nothing was filled into the page."
    try:
        if handle and not rotate and backend.customer_pin(handle) is not None:
            return handle, False, None
        pin = _new_pin(length)
        if (refusal := vault._register_redactions([pin])) is not None:
            return "", False, refusal
        saved = backend.save_customer_pin(handle, pin, origin=origin, title=label)
        del pin
        return saved, True, None
    except BackendNetwork as exc:  # a timeout or a lost connection: the write may have been applied
        return "", False, _refuse(exc.error_type, f"{backend.display_name}: the call did not finish, so a new PIN MAY "
                                  f"have been saved. {not_filled}", saved="unknown",
                                  next=("Call set_pin again with this handle: it fills the PIN the item holds." if handle
                                        else "Call browser_vault action=list and look for a new item for this site; "
                                             "if there is one, call set_pin with its handle (it fills the PIN it "
                                             "holds), else call set_pin again."))
    except BackendError as exc:
        return "", False, _refuse(exc.error_type, f"{exc.message()} {not_filled}", saved=False)
    except UnlockRequired:
        return "", False, _refuse("unlock_required", f"{backend.display_name} locked; call browser_vault "
                                  f"action=unlock. {not_filled}", saved=False)
    except Exception:  # health: allow BLE001 -- untyped errors may quote the item or the argv: fixed text only
        return "", False, _refuse("vault_save_failed", f"Saving the PIN in {backend.display_name} failed. {not_filled}",
                                  saved=False)


def _fill(backend: Any, saved: str, origin: str, tid: str, field: LoginControl, nonce: str, tag: str, *,
          created: bool, generated: bool) -> str:
    """Read the PIN back from 1Password, write it (masked) into the approved field, check it held by length."""
    from agent.vault_login_classifier import SIGNUP_SETTLE_MS, build_fill_js
    from tools import browser_vault_outcome as outcome
    from tools import browser_vault_tool as vault

    done = {"saved": True, "handle": saved, "created": created, "generated": generated}
    retry = ("Check the page: if it still asks for the PIN, call set_pin once more with this handle (it fills the "
             "same saved PIN). Use rotate=true only when the site refused that PIN.")
    try:
        pin = backend.customer_pin(saved)
    except Exception as exc:  # health: allow BLE001 -- typed or not, the PIN is saved and nothing is filled
        return _refuse(getattr(exc, "error_type", "vault_read_failed"), "The PIN is saved in 1Password but could not "
                       "be read back, so nothing was filled.", **done, next=retry)
    if not pin:
        return _refuse("vault_read_failed", "The item holds no Customer PIN after the save, so nothing was filled.",
                       **done, next=retry)
    if (refusal := vault._register_redactions([pin])) is not None:
        return json.dumps({**json.loads(refusal), **done, "next": retry})
    if field.max_length is not None and len(pin) > field.max_length:
        del pin
        return _refuse("pin_length_mismatch", "The PIN saved on this item is longer than the page's field takes, so "
                       "nothing was filled.", **done, next="Ask the user, or call set_pin with rotate=true to replace "
                                                          "the saved PIN with one that fits.")
    try:
        answer = vault._eval_js_secret(tid, build_fill_js(
            [{"index": field.index, "token": "customer-pin", "value": pin, "mask": True, "retain": "length"}],
            expected_origin=origin, nonce=nonce, refusal_tag=tag, settle_ms=SIGNUP_SETTLE_MS))
    except Exception:  # health: allow BLE001 -- a CDP failure may have written the field: uncertain
        answer = {"success": False}
    del pin
    if not answer.get("success"):
        return json.dumps({**vault._FILL_UNVERIFIED, **done, "next": "Do not submit. " + retry})
    parsed, refusal = vault._parse_fill_result(answer, origin, tag)
    if refusal:
        return json.dumps({**json.loads(refusal), **done, "next": retry})
    filled = vault._filled_count(parsed, 1)
    if filled is None:
        return json.dumps({**vault._FILL_UNVERIFIED, **done, "next": "Do not submit. " + retry})
    if not filled:
        return _refuse("pin_not_written", "The field did not take the PIN. Nothing was submitted.", **done,
                       reason=(outcome.fill_reasons(parsed, 1) or ["unknown"])[0], next=retry)
    if parsed.get("navigated") is True:  # the site moved on by itself during the settle: the write landed
        return json.dumps({"success": True, "filled_fields": 1, "origin": origin, **done, "retention_verified": None,
                           "navigated_after_write": True, "next": "The page moved on by itself: read it."})
    if parsed.get("retained") != 1:
        return _refuse("pin_not_retained", "The PIN was written, but after the page settled the field no longer held "
                       "a value of its length. Nothing was submitted.", **done, filled_fields=1,
                       retained_fields=parsed.get("retained") if type(parsed.get("retained")) is int else None,
                       next="Do not submit. " + retry)
    return json.dumps({"success": True, "filled_fields": 1, "origin": origin, **done, "retention_verified": True,
                       "next": "Review the form, then submit it. The PIN is saved in 1Password under handle (field "
                               "\"Customer PIN\"): tell the user that item's name, never a code."})
