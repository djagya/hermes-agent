"""``browser_vault`` fill with ``purpose=signup``: pick the new-password input (and its one explicitly
labelled confirmation input, if the form has one), ask the human, write.

Kept apart from the login fill so the default ``purpose=login`` path stays as it was: a signup fill
needs a fresh native approval naming the exact login item, origin and field scope BEFORE the password is
resolved, fills one explicit new-password input (or that input plus its confirmation, same value), and
never submits. A paired fill reports success only when both fields hold the value after the page settled.
"""
from __future__ import annotations

import json
import logging
import time
from typing import Any, Callable, Optional

from agent.vault_signup_form import (
    SIGNUP_SETTLE_S, build_signup_fill_js, new_signup_outcome_tokens, select_signup_targets_detailed,
)

logger = logging.getLogger(__name__)

# dlz: a consent that was not given has three causes, and only a refusal is final ("Do not retry").
CONSENT_OUTCOMES = ("refused", "timeout", "unavailable")
_NOT_GIVEN = {
    "refused": "The user refused.",
    "timeout": "Nobody answered the approval in time.",
    "unavailable": "The approval could not be shown to the user.",
}


def _refuse(error_type: str, error: str, **extra: Any) -> str:
    return json.dumps({"success": False, "error_type": error_type, "error": error, **extra})


def ask_consent(message: str, description: str, *, surface: str, title: str) -> str:
    """One native consent: ``accepted``, ``refused``, ``timeout`` or ``unavailable``; one INFO line, no values."""
    from approval.prompt import request_elicitation_consent

    detail: dict = {}
    try:
        verdict = request_elicitation_consent(message, description, surface=surface, title=title, outcome=detail)
    except Exception:  # health: allow BLE001 -- no approval surface means no consent: fail closed
        verdict, detail = "decline", {"reason": "unavailable"}
    reason = detail.get("reason")
    if verdict == "accept":
        reason = "accepted"
    elif reason not in CONSENT_OUTCOMES:  # a stub or a surface without a reason: infer from the verdict
        reason = "timeout" if verdict == "cancel" else "refused"
    logger.info("vault consent surface=%s outcome=%s", surface, reason)
    return reason


def outcome_of(answer: Any) -> str:
    """A consent helper's answer as an outcome; a plain bool (older callers, test stubs) is accepted/refused."""
    if answer is True or answer == "accepted":
        return "accepted"
    return answer if answer in CONSENT_OUTCOMES else "refused"


def not_given(error_type: str, what: str, outcome: str) -> str:
    """The stop result for a consent that was not given. ``error_type`` is unchanged (callers stop on it);
    ``consent_outcome`` says why, and only a refusal says "Do not retry"."""
    nxt = ("Do not retry." if outcome == "refused" else
           "This is not a refusal: ask the user to approve again (one new request), do not loop.")
    return _refuse(error_type, f"{what} was not approved. {_NOT_GIVEN[outcome]} Nothing was written. {nxt}",
                   consent_outcome=outcome)


WRITER_PURPOSES = ("signup", "reset")  # the purposes the new-password writer serves (each with its own approval)


def kind_refusal(purpose: str, kind: str) -> Optional[str]:
    """Signup creates an account with a saved login (reset sets a saved login's password); any other item kind
    fails closed."""
    if purpose in WRITER_PURPOSES and kind != "login":
        return _refuse(f"{purpose}_login_required", f"purpose={purpose} requires a saved login item. Nothing was written.")
    return None


def confirm_signup_fill(handle: str, label: str, origin: str, paired: bool = False) -> str:
    """Fresh native human decision, never inherited from ordinary login permission; returns the outcome.
    ``paired``: the approval names both fields (new password and its confirmation)."""
    scope = ("into TWO fields of one registration form: the new-password field and its confirm-password "
             "field (the same password in both)" if paired else "into exactly one new-password field")
    return ask_consent(
        f"Create account on {origin} using saved login '{label}' (handle: {handle})?",
        f"Approve entering this saved password {scope} to create an account on this exact origin. This is not "
        "an ordinary login or password reset. The password never enters the conversation. Nothing will be "
        "submitted.",
        surface="vault-signup", title="Confirm signup password fill?")


def confirm_reset_fill(handle: str, label: str, origin: str, paired: bool = False) -> str:
    """Its own native approval for a choose/reset-a-new-password form; returns the outcome."""
    scope = ("into TWO fields: the new password and its confirmation (the same password in both)" if paired
             else "into exactly one new-password field")
    return ask_consent(
        f"Set the password on {origin} to saved login '{label}' (handle: {handle})?",
        f"Approve entering this saved password {scope} of a choose/reset-password form on this exact origin. The "
        "site will then expect this saved password; if it should be a new password, the vault item is updated "
        "first. The password never enters the conversation. Nothing will be submitted.",
        surface="vault-reset", title="Confirm password reset fill?")


_UNSUPPORTED = {
    "signup": ("Signup needs one new-password input on a registration form (or that input plus ONE explicitly "
               "labelled confirm-password input in the same form). reason names what did not fit. Nothing was "
               "written."),
    "reset": ("A password reset needs one new-password input on a choose/reset-password form (or that input plus "
              "ONE explicitly labelled confirmation in the same form). reason names what did not fit. Nothing was "
              "written."),
}
_HINTS = {
    "recovery_route": "This is a password reset or recovery page: call fill with purpose=reset.",
    "login_route": "This is a sign-in page: call fill with purpose=login.",
    "field_is_current_password": "The field asks for the current password: call fill with purpose=login.",
    "too_many_password_fields": "The page has more than two password fields (a change-password form?): ask the user.",
    "code_field_present": "The page asks for a code: call enter_code first.",
}


def gate(purpose: str, raw_controls: list[Any], handle: str, label: str, page_origin: str,
         current_origin: Callable[[], str]) -> tuple[Any, Optional[str]]:
    """``(targets, refusal)``. Login: ``(None, None)``. Signup / reset: the approved
    :class:`~agent.vault_signup_form.SignupTargets`, or a refusal with a fixed ``reason`` code; the password
    has not been resolved either way."""
    if purpose not in WRITER_PURPOSES:
        return None, None
    target, refusal = targets(purpose, raw_controls)
    if refusal:
        return None, refusal
    ask = confirm_signup_fill if purpose == "signup" else confirm_reset_fill
    outcome = outcome_of(ask(handle, label, page_origin, paired=target.confirm is not None))
    if outcome != "accepted":
        return None, not_given(f"{purpose}_declined", "Signup password fill" if purpose == "signup"
                               else "Password reset fill", outcome)
    if current_origin() != page_origin:
        return None, _refuse("origin_changed", "The page origin changed during approval. Nothing was written.")
    return target, None


def targets(purpose: str, raw_controls: list[Any]) -> tuple[Any, Optional[str]]:
    """``(targets, refusal)`` for the new-password writer, before any approval: the page's one new-password input
    (plus its one explicit confirmation), or a refusal with a fixed ``reason`` code."""
    from agent.vault_login_classifier import LoginControl

    target, reason = select_signup_targets_detailed(
        [LoginControl.from_dict(raw) for raw in raw_controls if isinstance(raw, dict)], purpose)
    if target is None:
        extra = {"next": _HINTS[reason]} if reason in _HINTS else {}
        return None, _refuse(f"{purpose}_target_unsupported", _UNSUPPORTED[purpose], reason=reason, **extra)
    return target, None


def password_fills(target: Any, classified: list[Any], password: str) -> list[dict[str, Any]]:
    """The signup target's new-password write (and its confirmation write, same value), or the ordinary
    login selection."""
    from agent.vault_login_classifier import select_password_fill

    if target is None or not password:
        return select_password_fill(classified, password)
    fills = [{"index": target.primary.index, "token": "new-password", "value": password}]
    if target.confirm is not None:
        fills.append({"index": target.confirm.index, "token": "confirm-password", "value": password})
    return fills


NO_SUBMIT = "Nothing was submitted. Do not submit the form and do not retry the fill; tell the user."
_FAILURES = {
    "signup_fill_partial": "The fill stopped part-way: the form changed or a write failed between fields, so up to "
                           "fields_possibly_written of the approved password fields may hold the password. "
                           + NO_SUBMIT,
    "signup_form_changed": "The password was written into every approved field, but afterwards the form no longer "
                           "matched what was approved (a field, its type or role, the form or its action changed, or "
                           "another password or code field appeared), so the fill cannot be confirmed. " + NO_SUBMIT,
    "signup_fields_not_retained": "The password was written, but after the page settled at least one approved field "
                                  "no longer held it (field_retention names which). " + NO_SUBMIT,
    "signup_fill_uncertain": "The browser did not return a verifiable answer: one or more password fields may have "
                             "been written. " + NO_SUBMIT,
}
_ROLES = ("new-password", "confirm-password")


def _failure(error_type: str, base: dict[str, Any], **extra: Any) -> str:
    # The signup texts serve reset too; the error_type names the purpose (reset_fill_partial, ...).
    purpose = base.get("purpose", "signup")
    return json.dumps({"success": False, "error_type": error_type.replace("signup_", purpose + "_", 1),
                       "error": _FAILURES[error_type], "partially_filled": True, **extra, **base})


def _base(backend_name: str, kind: str, page_origin: str, purpose: str = "signup") -> dict[str, Any]:
    return {"backend": backend_name, "kind": kind, "origin": page_origin, "purpose": purpose}


def write(evaluate: Callable[[str], dict[str, Any]], fills: list[dict[str, Any]], nonce: str, bind: str, target: Any,
          *, backend_name: str, kind: str, page_origin: str, purpose: str = "signup") -> str:
    """The approved write, then the read-back once the page settled (:func:`build_signup_fill_js`), as one result.
    ``evaluate`` runs a secret-bearing script. A script that failed or never answered may have written, so it is
    reported as uncertain, never as "nothing written"."""
    tokens = new_signup_outcome_tokens()

    def answer(read_back: bool) -> Any:
        try:
            result = evaluate(build_signup_fill_js(fills, page_origin, nonce, target, bind=bind, tokens=tokens,
                                                   purpose=purpose, read_back=read_back))
        except Exception:  # health: allow BLE001 -- its text can quote the script, i.e. the secret
            return None
        raw = result.get("result") if result.get("success") else None
        if isinstance(raw, str) and raw.startswith('"'):
            try:
                raw = json.loads(raw)
            except ValueError:
                return None
        return raw

    raw = answer(False)
    if raw == tokens["written"]:
        time.sleep(SIGNUP_SETTLE_S)
        raw = answer(True)
    return finish(raw, backend_name, kind, page_origin, target, tokens, purpose)


def finish(raw: Any, backend_name: str, kind: str, page_origin: str, target: Any,
           tokens: dict[str, str], purpose: str = "signup") -> str:
    """Result of a signup write that the native transport ran: states only, never submitted, never a value.

    ``raw`` is the script's answer: one of this fill's outcome tokens, or anything else (garbled or forged by
    the page), which is uncertain. Success only when every approved field was written and still held the
    value after the page settled and the form was revalidated."""
    outcome = {token: name for name, token in tokens.items()}.get(raw) if isinstance(raw, str) else None
    base = _base(backend_name, kind, page_origin, purpose)
    fields = list(_ROLES[:len(target.controls)])
    if outcome == "none":
        return _refuse(f"{purpose}_target_changed", f"The approved {purpose} target changed. Nothing was written.")
    if outcome == "origin":
        return _refuse("origin_changed", "The page navigated away from the approved origin before the fill. "
                                         "Nothing was written.")
    if outcome in ("partial:1", "partial:2") and int(outcome[-1]) <= len(fields):
        return _failure("signup_fill_partial", base, fields_possibly_written=int(outcome[-1]))
    if outcome == "changed":
        return _failure("signup_form_changed", base, fields=fields)
    bits = outcome[len("mask:"):] if outcome and outcome.startswith("mask:") else ""
    if len(bits) != len(fields):
        return _failure("signup_fill_uncertain", base)
    if bits == "1" * len(fields):
        nxt = ("Both password fields filled with the same saved password; nothing submitted. " if len(fields) == 2
               else "Password filled only; nothing submitted. ")
        return json.dumps({"success": True, "filled_fields": len(fields), "retention_verified": True,
                           "fields": fields, **base,
                           "next": nxt + ("Review the account-creation form before submitting." if purpose == "signup"
                                          else "Submit the form; the site then uses the saved password.")})
    return _failure("signup_fields_not_retained", base, filled_fields=bits.count("1"),
                    field_retention={f: ("held" if b == "1" else "lost") for f, b in zip(fields, bits)})


def with_challenge(task_id: str, result: str) -> str:
    """``result`` plus ``challenge`` / ``challenge_next`` when the page shows a captcha after a write. One
    non-secret read; a failed read adds nothing."""
    from agent.vault_captcha import CAPTCHA_JS, challenge_fields
    from tools import browser_vault_tool as vault

    try:
        read = vault._eval_js(task_id, "(" + CAPTCHA_JS + ")()")
        code = read.get("result") if read.get("success") else None
        if isinstance(code, str) and code.startswith('"'):
            code = json.loads(code)
        extra = challenge_fields({"challenge": code})
        return json.dumps({**json.loads(result), **extra}) if extra else result
    except Exception:  # health: allow BLE001 -- the captcha note is advice; the write result stands without it
        return result
