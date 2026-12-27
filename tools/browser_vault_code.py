"""One-time codes for ``browser_vault`` ``enter_code``: the rules for a code the caller supplies (one read from a
mailbox, or one the user sent in chat), and the refusal texts when a page or a session cannot take a code."""

from __future__ import annotations

import json
from typing import Any, Optional

from tools.browser_vault_context import saved_origins

_MIN_SUPPLIED_OTP_LENGTH = 4
# A one-time code is worthless after minutes: its masking ends with it.
OTP_REDACTION_TTL_S = 300.0


def validate_supplied_otp(code: str) -> tuple[Optional[str], Optional[str]]:
    """Validate an explicit one-time code. Returns ``(normalized, error)``.

    Bounded (4-16 characters), no control characters, no whitespace; leading zeros and
    alphanumeric bodies are preserved (some sites use alphanumeric codes).
    Interior hyphens are preserved too — a site that issues ``123-456`` wants
    exactly those bytes, and silently stripping a separator would corrupt the
    fill. Only surrounding whitespace is trimmed. The error message never
    embeds the input.
    """
    if not isinstance(code, str) or not code.strip():
        return None, "The supplied code is empty. Provide the code exactly as shown."
    trimmed = code.strip()
    if len(trimmed) > 16:
        return None, "The supplied code is longer than any one-time code (max 16 characters)."
    if len(trimmed) < _MIN_SUPPLIED_OTP_LENGTH:
        # Also the redaction floor: a 1-3 character value would be scrubbed from every later output.
        return None, "The supplied code is shorter than any one-time code (min 4 characters)."
    if any(ch.isspace() for ch in trimmed):
        return None, "The supplied code contains internal whitespace. Provide the code exactly as issued."
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in trimmed):
        return None, "The supplied code contains control characters."
    return trimmed, None


def supplied_code_origin_refusal(handle: str, origin: str, expected_origin: str) -> Optional[dict[str, Any]]:
    """Explicit-code origin gate: ``expected_origin`` is mandatory and must equal the page origin exactly
    (after normalization), and a login ``handle``'s bound origin(s) must include it too. A handle whose
    metadata cannot be read adds no constraint (the expected_origin gate still governs, exactly as when no
    handle is passed). Returns the refusal payload, or None when the fill may proceed."""
    from agent.vault_backends import UnlockRequired, backend_for_handle
    from agent.vault_store import VaultError, normalize_origin

    if not expected_origin:
        return {"success": False, "error_type": "origin_required",
                "error": ("Explicit-code mode requires expected_origin to equal the page's origin "
                          f"({origin}). It is checked again immediately before the fill.")}
    try:
        wanted_origin = normalize_origin(expected_origin)
    except VaultError:
        return {"success": False, "error_type": "invalid_origin",
                "error": "expected_origin could not be parsed; use scheme://host[:port]."}
    if wanted_origin != origin:
        return {"success": False, "error_type": "origin_mismatch",
                "error": (f"Refused: current page origin ({origin}) does not match "
                          f"expected_origin ({wanted_origin}). Nothing was written.")}
    backend = backend_for_handle(handle) if handle else None
    try:
        meta = backend.get_meta(handle) if backend is not None else None
    except (UnlockRequired, VaultError, RuntimeError, ValueError):  # locked / CLI failure: no handle constraint
        meta = None
    bound = saved_origins(meta) if meta is not None else []
    if bound and origin not in bound:
        return {"success": False, "error_type": "origin_mismatch",
                "error": (f"Refused: the login handle's bound origin(s) ({', '.join(bound)}) do not match "
                          f"the current page origin ({origin}). Nothing was written.")}
    return None


_READ_MAIL_FIRST = ("If the site emailed it, read the code from the mailbox with Hermes' own mail workflow (give the "
                   "mail up to 2 minutes) and call enter_code with code and expected_origin set to the page's origin. ")


def no_code_prompt(site: str, *, in_chat: bool) -> str:
    """The session has no masked code prompt. The mailbox comes first; the user is asked only for a code that went
    to their phone or never arrived by mail. A chat is not headless: the user can send the code there."""
    if in_chat:
        return json.dumps({"success": False, "error_type": "prompt_unavailable",
                           "error": (f"{site} asks for a one-time code and this chat has no masked code prompt. "
                                     + _READ_MAIL_FIRST + "Ask the user to send the code in chat only when it went to "
                                     "their phone or no mail arrived. enroll_totp on a non-bank login makes later "
                                     "codes automatic.")})
    return json.dumps({"success": False, "error_type": "prompt_unavailable",
                       "error": (f"{site} asks for a one-time code and this session cannot ask the user (headless/cron/API). "
                                 + _READ_MAIL_FIRST + "A code sent to the user's phone cannot be read here: enroll_totp "
                                 "on a non-bank login makes codes automatic.")})


def no_code_field_result(listed: list) -> dict[str, Any]:
    """No code field classified. Code-like inputs on the page (counts only) -> ``code_field_unrecognised``;
    none at all -> ``no_code_field`` with the passkey / app-approval hint."""
    from agent.vault_login_classifier import count_codeish_controls

    codeish = count_codeish_controls(listed)
    if codeish:
        return {"success": False, "error_type": "code_field_unrecognised", "codeish_inputs": codeish,
                "error": (f"The page has {codeish} input(s) that look like a code box, but none could be recognised "
                          "as the code field. Nothing was written."),
                "next": ("Read the form; if it wants a one-time code, type it into that box yourself with browser "
                         "tools: one-time codes are not secrets. Read an emailed code from the mailbox first; ask the "
                         "user only for a code sent to their phone.")}
    return {"success": False, "error_type": "no_code_field",
            "error": ("No one-time-code field on the current page. If the site wants a passkey, hardware key or an "
                      "approval tap in an app, tell the user to complete it on their device and wait for the page to "
                      "move on.")}
