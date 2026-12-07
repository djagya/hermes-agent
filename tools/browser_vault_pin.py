"""``browser_vault set_pin`` (D-1989 a): a permanent customer PIN that 1Password keeps.

On a sign-up or order form that asks the customer to choose a PIN ("Kundenkennzahl", "Wunschkennzahl",
"customer PIN", ...), the page's ONE such field is picked from metadata (no value), the owner
approves a native card naming the 1Password item (or a new item for the origin), the origin and the field's
label, and only then is the PIN made: the item's saved "Customer PIN" if it has one (the same code on every
retry; a saved PIN is never replaced), else a new digits-only code that is saved to the item (a new Login item in
the Hermes vault without a handle) BEFORE anything reaches the page. What is filled is what 1Password reads back;
the field's pixels are masked first and retention is checked by length inside the page. The code is never in a
result, a log line or an error. It is registered like any pure-digit vault value (every digit run of its length
masked for 15 minutes, never an exact mask), and the filling task's browser results keep masking runs of its length
outside currency amounts until the task's browser cleanup (agent/redact_vault.py). A card security code (a card
field anywhere on the page, or card words in the field's own text), a postal code, a one-time code and a password
are never taken. A NEW PIN is made only when the field's own label says the customer chooses it here
(:func:`may_create_pin`); any other PIN field gets the item's saved PIN or nothing. For 15 minutes after the fill (and
while the filling task holds its PIN mask), every task of the profile gets no screenshot image: browser_exec, browser_cdp
captures and the desktop capture refuse or withhold it. Non-bank accounts only, like reset_password.

The digits come from :mod:`secrets`: ``op`` generates only an item's built-in password (``--generate-password``),
never a named field, and the PIN must not replace a login's password.
"""

from __future__ import annotations

import json
import re
import secrets
from typing import Any, Optional

from agent.vault_login_classifier import LoginControl, _normalize_text

DEFAULT_LENGTH = 4  # a PIN field that names no usable length
_TYPES = ("tel", "password", "text", "number")
# On the field's own text (name, id, labels, aria, placeholder, title; camelCase split, accents folded). Customer
# codes are called PIN or Kennzahl; "security code" is the card's CVC name too, so it is no PIN word.
_PIN_WORDS = re.compile(r"kennzahl|\b(?:wunsch|kunden|telefon|service|hotline|sicherheits)?pin\b")
_ONE_TIME = re.compile(r"\b(?:sms|otp|totp|m?tan|2fa|mfa|passcode|one\s*time\w*|einmal\w*|authenticator)\b"
                       r"|\b(?:verification|verify|confirmation|best(?:a|ae)tigungs?|verifizierungs?)\s*code\b"
                       r"|best(?:a|ae)tigungscode|verifizierungscode")
# On a field's own text only: a payment option's label elsewhere in the form ("Kreditkarte") is no card field.
_CARD = re.compile(r"\b(?:cvc|cvv|cvn|csc|cid|cc\w*|card\w*|\w*karte\w*|credit|kredit\w*|\w*prufnummer|\w*prufziffer"
                   r"|expir\w*|ablauf\w*|gultig\s*bis|valid\s*(?:thru|until))\b")
_PASSWORD = re.compile(r"\w*(?:password|passwort|kennwort|passphrase)")
# A postal code: "PIN code" is India's postal code, "Postleitzahl" Germany's.
_POSTAL = re.compile(r"\b(?:postleitzahl|plz|zip|postal\w*|post\s*code|pin\s*code)\b")
_ADDRESS_AUTOCOMPLETE = ("postal-code", "street-address", "address-line1", "address-line2", "address-line3",
                         "address-level1", "address-level2", "country", "country-name")
# On the PIN field's own label (accents folded): the customer chooses the code here, in present-tense or imperative
# words. Past or held wording ("Ihre bei der Registrierung gewählte PIN", "festgelegt", "the PIN you set") matches none.
_CHOOSE_HERE = re.compile(
    r"\bwahlbar\w*|\bwunsch\s*(?:\w*kennzahl|pin|code)\b"                     # "frei wählbare", Wunschkennzahl, Wunsch-PIN
    r"|\bfestlegen\b|\blegen\s+sie\s+(?:\w+\s+){0,6}?fest\b"                   # "(legen Sie ...) fest(legen)"
    r"|\bvergeben\s+sie\b|\bwahlen\s+sie\b|\b(?:kennzahl|pin)\s+(?:wahlen|vergeben)\b"
    r"|\bneue[nr]?\s+(?:\w*kennzahl|\w*pin)\b|\bnew\s+(?:\w+\s+)?pin\b"
    r"|\b(?:choose|create|set|pick)\s+(?:up\s+)?(?:(?:a|an|your)\s+(?:new\s+)?(?:\d+\s+digit\s+)?(?:\w+\s+)?"
    r"(?:pin|code)|pin)\b")                                                      # "Create a PIN", "Set PIN"
# On the same label: it sends the customer elsewhere for the code ("PIN vergessen? Neue PIN anfordern") or names one the
# customer already holds (a PIN from a letter, "bei Bestellung angegeben", "gewählte"): a sign-in field, never a new PIN.
_NOT_HERE = re.compile(r"\bforg[eo]t\w*|\bvergessen\w*|\banfordern\b|\brequest\w*|\breset\w*|\bzurucksetzen\b|\blost\b"
                       r"|\bverloren\w*|\bbrief\b|\bletter\b|\bpost\b|\bmail(?:ed)?\b|\bzugeschickt\b|\bzugesandt\b"
                       r"|\berhalten\b|\breceived\b|\bangegeben\b|\bgewahlt\w*|\bfestgelegt\w*|\bvergebene\w*"
                       r"|\byou\s+(?:set|chose)\b|\bchosen\b|\bduring\s+registration\b|\bat\s+sign\s*up\b|\bpreviously\b")
_DIGIT_PATTERN = re.compile(r"\^?(?:\\d|\[0-9\])\{(\d{1,2})(,(\d{0,2}))?\}\$?")

# Why no field was taken (``reason``): the code-like fields the page has instead.
REASONS = ("several_pin_fields", "one_time_code", "card_code", "password", "length", "no_pin_field")


def _text(c: LoginControl) -> str:
    return _normalize_text(re.sub(r"([a-z])([A-Z])", r"\1 \2", f"{c.name} {c.label}"))


def _digit_range(c: LoginControl) -> Optional[tuple[int, Optional[int]]]:
    """``(min, max)`` digits of a digits-only ``pattern`` (max None when open-ended), else None."""
    m = _DIGIT_PATTERN.fullmatch(c.pattern.strip())
    if not m:
        return None
    return int(m[1]), (int(m[3]) if m[3] else (None if m[2] else int(m[1])))


def pin_length(c: LoginControl) -> int:
    """The digits the field takes: a digits-only ``pattern``'s upper bound, else ``maxlength`` when it is 4-8, else
    :data:`DEFAULT_LENGTH`, never above ``maxlength``; 0 when that is not 4-8."""
    rng = _digit_range(c)
    if rng is None:
        length = c.max_length if c.max_length is not None and c.max_length <= 8 else DEFAULT_LENGTH
        return length if length >= 4 else 0
    low, high = rng
    bounds = ([c.max_length] if c.max_length is not None else []) + [high if high is not None
                                                                    else max(low, c.max_length or low)]
    length = min(bounds)
    return length if 4 <= length <= 8 and length >= low else 0


def pin_fits(c: LoginControl, pin: str) -> bool:
    """A saved ``pin`` is within the field's ``maxlength`` and, with a digits-only ``pattern``, its digit range."""
    rng = _digit_range(c)
    low, high = rng or (1, None)
    if c.max_length is not None:
        high = c.max_length if high is None else min(high, c.max_length)
    return low <= len(pin) and (high is None or len(pin) <= high) and (rng is None or (pin.isascii() and pin.isdigit()))


def field_kind(c: LoginControl) -> str:
    """``pin`` for a customer-PIN field this step may fill; a :data:`REASONS` code for a code-like field it must
    not (a one-time code, a card code, a password, a PIN field of the wrong length); "" for anything else."""
    text, auto = _text(c), c.autocomplete.lower().split()
    if "one-time-code" in auto or _ONE_TIME.search(text):
        return "one_time_code"
    if any(t.startswith("cc-") for t in auto) or _CARD.search(text):
        return "card_code"
    if _POSTAL.search(text) or any(t in _ADDRESS_AUTOCOMPLETE for t in auto):
        return ""
    named = bool(_PIN_WORDS.search(text))
    if {"current-password", "new-password"} & set(auto) or _PASSWORD.search(text):
        return "password" if named else ""
    if not named or c.type not in _TYPES or c.search or c.readonly or c.rendered is not True:
        return ""
    return "pin" if pin_length(c) else "length"


def choose_pin_field(controls: list[LoginControl]) -> tuple[Optional[LoginControl], str]:
    """``(the page's one customer-PIN field, "")`` or ``(None, reason)``. A card input anywhere on the page makes the
    code a card code: never chosen."""
    kinds = [(c, field_kind(c)) for c in controls]
    pins = [c for c, k in kinds if k == "pin"]
    if len(pins) > 1:
        return None, "several_pin_fields"
    found = {k for _c, k in kinds}
    if pins:
        return (None, "card_code") if "card_code" in found else (pins[0], "")
    return None, next((r for r in REASONS[1:-1] if r in found), "no_pin_field")


def may_create_pin(field: LoginControl, others: list[LoginControl]) -> bool:
    """Whether set_pin may make a NEW PIN for the PIN ``field``: only its own label (labels, aria-label and
    -labelledby, placeholder, title) says the customer chooses the code here and has no word that sends them elsewhere
    for it or names one they hold (:data:`_NOT_HERE`), and no other control in its form (the
    page, for a formless input) is a sign-in field (autocomplete ``username`` or ``current-password``). Hint text,
    links, headings and the page's wording never count. Any other PIN field asks for the one the user already
    has: only the item's saved PIN may go there, since a new one would lock the user out."""
    sign_in = any(o is not field and o.form_index == field.form_index
                  and {"username", "current-password"} & set(o.autocomplete.lower().split()) for o in others)
    label = _normalize_text(field.label)
    return not sign_in and bool(_CHOOSE_HERE.search(label)) and not _NOT_HERE.search(label)


def _refuse(error_type: str, error: str, **extra: Any) -> str:
    return json.dumps({"success": False, "error_type": error_type, "error": error, **extra})


def _locked(backend: Any, tail: str, **extra: Any) -> str:
    return _refuse("unlock_required", f"{backend.display_name} locked; call browser_vault action=unlock.{tail}", **extra)


_NOTHING = " Nothing was saved or written."
_SHOTS = (" Screenshots come back without the image for 15 minutes (the page may show the "
          "PIN); text snapshots stay available, masked.")
_NOT_FOUND = {
    "several_pin_fields": "More than one field on this page asks for a customer PIN, so none was "
                          "chosen.",
    "one_time_code": "The code field on this page asks for a one-time code (SMS, e-mail or verification code), not a "
                     "permanent customer PIN: use enter_code.",
    "card_code": "The page has a payment card field or card words around the code field (CVC / card security "
                 "code): never set_pin.",
    "password": "The field is a login or new-password field: use fill (purpose=signup or reset) or reset_password.",
    "length": "The customer-PIN field does not take 4 to 8 digits, so Hermes cannot choose a code for it.",
    "no_pin_field": "No field on this page asks for a customer PIN.",
    "no_choose_evidence": "The PIN field's own label does not say the customer chooses the PIN here, so it may ask "
                          "for the PIN the user already has: Hermes fills only a PIN saved on the given item, never a "
                          "new one, and there is none.",
}


def _field_label(c: LoginControl) -> str:
    """The field's visible label for the approval card (whitespace folded, at most 80 characters)."""
    label = " ".join(c.label.split()) or " ".join(c.name.split()) or "unnamed field"
    return label if len(label) <= 80 else label[:79] + "…"


def confirm_pin(item: str, origin: str, field: str, length: int, create: bool) -> str:
    from tools.browser_vault_signup import ask_consent

    if not item:
        what = f"Create a {length}-digit customer PIN for {origin} and save it in a new 1Password item"
    else:
        what = f"Enter the customer PIN saved on {item} on {origin}" + (
            f" (if it holds none, a new {length}-digit one is created and saved there first)" if create else "")
    return ask_consent(
        f"{what}, then enter it into the field '{field}'?",
        "The PIN is kept in 1Password in the item's \"Customer PIN\" field; it never enters the conversation, and "
        "you can read it there (for example for a support call). Approve only if this site asks for a permanent "
        "customer PIN or security code here. Nothing will be submitted.",
        surface="vault-pin", title="Set a customer PIN?")


def _new_pin(length: int) -> str:
    return "".join(secrets.choice("0123456789") for _ in range(length))


def set_pin(handle: str, task_id: Optional[str], *, label: str = "") -> str:
    from agent.vault_backends import UnlockRequired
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
    controls = [LoginControl.from_dict(r) for r in raw if isinstance(r, dict)]
    field, reason = choose_pin_field(controls)
    if field is None:
        return _refuse("pin_field_not_found", _NOT_FOUND[reason] + _NOTHING, reason=reason)
    if account._inspected_origin(field) != origin:
        return _refuse("origin_changed", "The page left the site this call was bound to before it was read." + _NOTHING)
    create = may_create_pin(field, controls)
    if not create:
        try:
            held = bool(handle) and backend.customer_pin(handle) is not None
        except UnlockRequired:
            return _locked(backend, _NOTHING)
        if not held:
            return _refuse("pin_field_not_found", _NOT_FOUND["no_choose_evidence"] + _NOTHING,
                           reason="no_choose_evidence")
    length = pin_length(field)
    item = f"1Password item '{meta.label}' (handle: {handle})" if meta is not None else ""
    outcome = outcome_of(confirm_pin(item, origin, _field_label(field), length, create))
    if outcome != "accepted":
        return not_given("pin_declined", "Setting a customer PIN", outcome)
    if vault._current_page_origin(tid) != origin:
        return _refuse("origin_changed", "The page origin changed during approval." + _NOTHING)
    saved, generated, refusal = _saved_pin(backend, handle, origin, tid, field, label.strip(), length, create)
    if refusal:
        return refusal
    return _fill(backend, saved, origin, tid, field, tag, created=not handle, generated=generated)


def _saved_pin(backend: Any, handle: str, origin: str, tid: str, approved: LoginControl, label: str, length: int,
               create: bool) -> tuple[str, bool, Optional[str]]:
    """``(handle, generated, None)`` once 1Password holds the PIN to fill, else ``("", False, refusal)``: the
    item's saved PIN when it has one (never replaced), else, only when ``create`` (:func:`may_create_pin`) still
    holds on a fresh inspection of the page, a new one written to it (or to a new item)."""
    from agent.vault_backends import BackendError, BackendNetwork, UnlockRequired
    from tools import browser_vault_tool as vault

    not_filled = "Nothing was filled into the page."
    wrote = False  # set just before the first call that can write: a timeout before it saved nothing
    try:
        if handle and backend.customer_pin(handle) is not None:
            return handle, False, None
        if not create:  # the saved PIN went away during the approval: still never a new one here
            return "", False, _refuse("pin_field_not_found", _NOT_FOUND["no_choose_evidence"] + _NOTHING,
                                      reason="no_choose_evidence", saved=False)
        _field, _nonce, refusal = _approved_field(tid, origin, approved, {"saved": False}, "Call set_pin again.",
                                                  creating=True)  # the form may have changed during the approval
        if refusal:
            return "", False, refusal
        pin = _new_pin(length)
        if (refusal := vault._register_redactions([pin])) is not None:
            return "", False, refusal
        wrote = True
        saved = backend.save_customer_pin(handle, pin, origin=origin, title=label)
        del pin
        return saved, True, None
    except BackendNetwork as exc:  # a timeout or a lost connection
        if not wrote:
            return "", False, _refuse(exc.error_type, f"{backend.display_name}: the call did not finish; nothing was "
                                      f"saved. {not_filled}", saved=False, next="Call set_pin again.")
        return "", False, _refuse(exc.error_type, f"{backend.display_name}: the call did not finish, so a new PIN MAY "
                                  f"have been saved. {not_filled}", saved="unknown",
                                  next=("Call set_pin again with this handle: it fills the PIN the item holds." if handle
                                        else "Call browser_vault action=list and look for a new item for this site; "
                                             "if there is one, call set_pin with its handle (it fills the PIN it "
                                             "holds), else call set_pin again."))
    except BackendError as exc:
        return "", False, _refuse(exc.error_type, f"{exc.message()} {not_filled}", saved=False)
    except UnlockRequired:
        return "", False, _locked(backend, f" {not_filled}", saved=False)
    except Exception:  # health: allow BLE001 -- untyped errors may quote the item or the argv: fixed text only
        return "", False, _refuse("vault_save_failed", f"Saving the PIN in {backend.display_name} failed. {not_filled}",
                                  saved=False)


def _identity(c: LoginControl) -> tuple:
    return (c.name, c.label, c.type, c.autocomplete, c.form_index, c.max_length, c.pattern, c.page_url,
            c.form_action)


def _approved_field(tid: str, origin: str, approved: LoginControl, done: dict, retry: str, *, creating: bool = False):
    """``(field, nonce, None)``: a fresh inspection (its stamps are what the write uses) whose one PIN field is the
    approved one on the bound origin (and, when ``creating``, still one :func:`may_create_pin` allows a new PIN
    for); else ``(None, "", refusal)`` naming what is saved."""
    from tools import browser_vault_account as account
    from tools import browser_vault_tool as vault

    nonce = secrets.token_hex(8)
    gone = "After the approval the page no longer shows the approved field, so nothing was filled."
    try:
        raw, _classified, refusal = vault._inspect_fill_controls(tid, nonce, "login")
    except vault._PageUnavailable as exc:
        return None, "", json.dumps({**exc.result(), **done, "next": retry})
    if refusal:
        return None, "", json.dumps({**json.loads(refusal), **done, "next": retry})
    controls = [LoginControl.from_dict(r) for r in raw if isinstance(r, dict)]
    field, reason = choose_pin_field(controls)
    if field is not None and account._inspected_origin(field) != origin:
        return None, "", _refuse("origin_changed", "The page left the site the PIN was approved for, so nothing was "
                                 "filled.", **done, next=retry)
    if field is None or _identity(field) != _identity(approved):
        return None, "", _refuse("pin_field_not_found", gone, reason=reason or "page_changed", **done, next=retry)
    if creating and not may_create_pin(field, controls):
        return None, "", _refuse("pin_field_not_found", _NOT_FOUND["no_choose_evidence"] + _NOTHING,
                                 reason="no_choose_evidence", **done)
    return field, nonce, None


def _fill(backend: Any, saved: str, origin: str, tid: str, approved: LoginControl, tag: str, *,
          created: bool, generated: bool) -> str:
    """Read the PIN back from 1Password, check the approved field is still the page's one, write the PIN (masked)
    into it, check it held by length."""
    from agent.redact_vault import mask_browser_task_digits
    from agent.vault_login_classifier import SIGNUP_SETTLE_MS, build_fill_js
    from tools import browser_vault_outcome as outcome
    from tools import browser_vault_tool as vault

    done = {"saved": True, "handle": saved, "created": created, "generated": generated}
    retry = ("Check the page: if it still asks for the PIN, call set_pin once more with this handle (it fills the "
             "same saved PIN). If the site refuses that PIN, ask the user.")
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
    mask_browser_task_digits(tid, len(pin))  # the site may show it again on a later page of this task
    field, nonce, refusal = _approved_field(tid, origin, approved, done, retry)
    if refusal:
        return refusal
    if not pin_fits(field, pin):
        del pin
        return _refuse("pin_length_mismatch", "The PIN saved on this item does not fit the page's field (its length "
                       "or digits), so nothing was filled.", **done, next="Ask the user.")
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
                           "navigated_after_write": True, "next": "The page moved on by itself: read it." + _SHOTS})
    if parsed.get("retained") != 1:
        return _refuse("pin_not_retained", "The PIN was written, but after the page settled the field no longer held "
                       "a value of its length. Nothing was submitted.", **done, filled_fields=1,
                       retained_fields=parsed.get("retained") if type(parsed.get("retained")) is int else None,
                       next="Do not submit. " + retry)
    return json.dumps({"success": True, "filled_fields": 1, "origin": origin, **done, "retention_verified": True,
                       "next": "Review the form, then submit it. The PIN is saved in 1Password under handle (field "
                               "\"Customer PIN\"): tell the user that item's name, never a code." + _SHOTS})
