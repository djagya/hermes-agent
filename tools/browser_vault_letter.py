"""``browser_vault`` with a sealed letter credential (``agent/vault_letter.py``): letter_login fills the letter's
identifier and one-time password on the current page, letter_signed_in confirms from the page itself that the
sign-in worked, letter_done retires the password. The secret goes into the page by the vault's guarded JS write and
the results carry only counts; nothing here submits a form."""

from __future__ import annotations

import json
from typing import Any, Optional

from tools import browser_vault_signup as signup


def _refuse(error_type: str, error: str, **extra: Any) -> str:
    return json.dumps({"success": False, "error_type": error_type, "error": error, **extra}, ensure_ascii=False)


def _confirm_origin(organization: str, origin: str) -> str:
    """The page is not on a host the letter printed: only the user can say it belongs to the sender.
    Returns the consent outcome (:func:`tools.browser_vault_signup.ask_consent`)."""
    return signup.ask_consent(
        f"Sign in to {origin} with the temporary login from the {organization or 'photographed'} letter",
        "The letter does not print this site's address, so Hermes cannot match it to the sender. The "
        "one-time password never enters the conversation. Approve only if this site belongs to the sender.",
        surface="vault-letter", title="Use letter login on this site?")


def _confirm_reuse(organization: str, origin: str) -> str:
    """Whether a letter's password may be used again is printed by the sender, not knowable here.
    Returns the consent outcome (:func:`tools.browser_vault_signup.ask_consent`)."""
    return signup.ask_consent(
        f"Sign in to {origin} again with the {organization or 'photographed'} letter login",
        "The earlier sign-in worked and its session has expired. Approve only if this letter's password stays "
        "valid for another sign-in (for example, the site says it works until you send the form). Signing in "
        "again does not send, sign or change anything.",
        surface="vault-letter", title="Sign in again with the letter?")


def _usable_letter(handle: str) -> tuple[Any, Optional[str]]:
    """``(cred, None)`` for a letter that can still sign in, else ``(None, refusal)``."""
    from agent.vault_letter import get_letter

    cred = get_letter(handle)
    if cred is None:
        return None, _refuse("letter_unknown", "No sealed letter with this handle (expired, or the gateway "
                                               "restarted). Ask the user to send the photo of the letter again.")
    if cred.state == "done":
        return None, _refuse("letter_consumed", "The form this letter was for was already sent, so its "
                                                "password is retired. Nothing was written.")
    if cred.status != "ready" or not cred.secret:
        return None, _refuse("letter_ambiguous", "The credentials in this letter could not be read reliably, "
                                                 "so nothing is filled. Ask for a sharper photo of the "
                                                 "credentials block or offer a handoff.")
    return cred, None


def _reuse_refusal(cred: Any, task: str, origin: str) -> Optional[str]:
    """A session-expiry sign-in may run only on the proven task and login origin, and only after the
    user says the letter's password can be reused. Checked before asking, re-checked when reserving."""
    from agent.vault_letter import fill_refusal

    early = fill_refusal(cred, session_expired=True, task=task, origin=origin)
    if early:
        return _refuse(*early)
    outcome = signup.outcome_of(_confirm_reuse(cred.organization, origin))
    # A timeout or a missing approval surface is not the user's "no".
    return None if outcome == "accepted" else signup.not_given("reuse_declined", "Reusing this letter's password", outcome)


def letter_login(handle: str, task_id: Optional[str] = None, *, secret_field: str = "", identifier_field: str = "",
                 expected_origin: str = "", after_failed_login: bool = False, session_expired: bool = False) -> str:
    """Fill the CURRENT page's login form from a sealed letter credential. Never submits.

    A refill needs either ``after_failed_login`` (the page showed the sign-in failed; once) or
    ``session_expired``: a sign-in confirmed with :func:`letter_signed_in`, in this task and on the same login
    origin, a login form on the page again, and the user's yes that the password can be reused
    (``MAX_REAUTHS`` times). So a timed-out submit is never replayed blind and a one-time password is not burnt
    by repeated tries."""
    from agent.vault_letter import fill_refusal, origin_allowed
    from agent.vault_store import VaultError, normalize_origin
    from tools import browser_vault_tool as vault

    cred, refused = _usable_letter(handle)
    if refused:
        return refused
    early = fill_refusal(cred, after_failed_login=after_failed_login, session_expired=session_expired)
    if early:
        return _refuse(*early)

    task = task_id or "default"
    wanted = ""
    if expected_origin:
        try:
            wanted = normalize_origin(expected_origin)
        except VaultError:
            return _refuse("invalid_origin", "expected_origin could not be parsed; use scheme://host[:port].")
    page = vault._open_page(task, "letter", wanted)
    if page is None:
        return json.dumps(vault._unreadable_page_refusal(
            task, "No http(s) page is open in the browser this task drives. Open the portal first."))
    origin = page.origin
    if wanted and wanted != origin:
        return _refuse("origin_mismatch",
                       f"Current page origin ({origin}) is not expected_origin ({wanted}). Nothing was written.")
    if not origin_allowed(origin, cred):
        if wanted != origin:
            printed = ", ".join(cred.portal_urls) or "no address"
            return _refuse("origin_unverified",
                           f"{origin} is not a site printed in the letter ({printed}). If the user's letter really "
                           "sends them here, call again with expected_origin set to this origin to ask the user to confirm.")
        outcome = signup.outcome_of(_confirm_origin(cred.organization, origin))
        if outcome != "accepted":
            return signup.not_given("origin_declined", "This site for the letter login", outcome)
    with vault._inspection(task, page) as (nonce, moved):
        return moved or _fill_letter(cred, task, origin, nonce, secret_field=secret_field,
                                     identifier_field=identifier_field, after_failed_login=after_failed_login,
                                     session_expired=session_expired)


def _fill_letter(cred: Any, task: str, origin: str, nonce: str, *, secret_field: str, identifier_field: str,
                 after_failed_login: bool, session_expired: bool) -> str:
    from agent.redact import register_vault_redaction_value
    from agent.vault_letter import MAX_FAILED_RETRIES, MAX_REAUTHS, reserve_fill, select_letter_fills
    from tools import browser_vault_tool as vault

    fills, info = select_letter_fills(vault._page_controls(task, nonce), cred, secret_field=secret_field,
                                      identifier_field=identifier_field)
    if not fills:
        hints = {
            "no_secret_field": "No field for the letter's secret was recognised on this page. Read the form and pass "
                               "secret_field (the field's name, id or visible label).",
            "secret_field_ambiguous": "Several fields could take the secret. Pass secret_field (name, id or visible label).",
            "field_not_found": f"No visible field matches {info.get('field')}.",
            "field_ambiguous": f"More than one visible field matches {info.get('field')}; use its exact name or id.",
            "field_not_fillable": "secret_field names a control that cannot take text.",
        }
        return _refuse(info["error_type"], hints.get(info["error_type"], "No fillable field.") + " Nothing was written.")

    if session_expired:
        refused = _reuse_refusal(cred, task, origin)
        if refused:
            return refused
    register_vault_redaction_value(cred.secret)
    # Counted before the write, whatever its outcome; re-checks every rule under the store lock.
    blocked = reserve_fill(cred.handle, after_failed_login=after_failed_login, session_expired=session_expired,
                           task=task, origin=origin)
    if blocked:
        return _refuse(*blocked)
    done = vault._js_write(task, fills, origin, nonce, {"secret": cred.secret})
    if done["success"]:
        done = vault._read_back(task, fills, nonce, origin, done["document"])
    if not done["success"]:
        return json.dumps({**done, "next": "Do not submit. Read the page first: it may have moved on by itself, then go "
                                           "on from there. Only if the form is still there with the letter's fields "
                                           "empty or wrong, call letter_login once more with after_failed_login=true, "
                                           "and secret_field / identifier_field if a field was wrong."},
                          ensure_ascii=False)
    navigated = done.get("navigated") is True
    first = ("The page moved on by itself after the fill: read it." if navigated else
             "Submit the form ONCE. If the submit times out, read the page before doing anything else.")
    out: dict[str, Any] = {"success": True, "filled_fields": len(fills), "origin": origin, "organization": cred.organization,
                           "identifier_filled": bool(info.get("identifier_filled")), "attempt": cred.fills,
                           "retries_left": MAX_FAILED_RETRIES - cred.failed_retries,
                           "reauths_left": MAX_REAUTHS - cred.reauths,
                           **({"navigated_after_write": True} if navigated else {}),
                           "next": (first + " Never refill or resubmit blind. Once the page shows you are signed in, call "
                                    "browser_vault action=letter_signed_in with this handle: only a confirmed sign-in "
                                    "can be renewed if the session later expires. Signing in is not consent to submit "
                                    "forms, sign or accept terms: those still need the user's go-ahead. After the "
                                    "user's form is sent, call action=letter_done.")}
    if not out["identifier_filled"] and cred.identifier:
        out["identifier_hint"] = info.get("identifier_hint") or (
            f"Type the {cred.identifier_label or 'identifier'} yourself (it is not secret) or pass identifier_field.")
    return json.dumps(out, ensure_ascii=False)


def letter_signed_in(handle: str, task_id: Optional[str] = None) -> str:
    """Confirm that the sign-in after a letter fill worked, from the page itself: this task's current page
    is on the letter's site (or the login origin the user confirmed) and shows no field that could take
    the letter's secret. The confirmation is what a later ``session_expired`` sign-in requires."""
    from agent.vault_letter import origin_allowed, record_signed_in, shows_login_form
    from tools import browser_vault_tool as vault

    cred, refused = _usable_letter(handle)
    if refused:
        return refused
    task = task_id or "default"
    page = vault._current_page_check(task)
    if page is None:
        return _refuse("no_page", "No http(s) page is open in the browser this task drives.")
    if page.origin != cred.login_origin and not origin_allowed(page.origin, cred):
        return _refuse("origin_unverified", f"{page.origin} is not the letter's site, so it cannot show this "
                                            "letter's sign-in worked.")
    with vault._inspection(task, page) as (nonce, moved):
        if moved is not None:
            return moved
        if shows_login_form(vault._page_controls(task, nonce), cred):
            return _refuse("still_on_login", "The page still shows a login form, so the sign-in is not confirmed. "
                                             "Read the page: an error there means the password failed.")
    blocked = record_signed_in(handle, task=task)
    if blocked:
        return _refuse(*blocked)
    return json.dumps({"success": True, "origin": page.origin, "state": "signed_in",
                       "next": ("Continue. If the session later expires and the login form returns, call letter_login "
                                "with session_expired=true. Signing in is not consent to submit, sign or change anything.")},
                      ensure_ascii=False)


def letter_done(handle: str) -> str:
    """The form the letter was for was sent: retire its password so nothing can fill it again."""
    from agent.vault_letter import retire_letter

    if not retire_letter(handle):
        return _refuse("letter_unknown", "No sealed letter with this handle (expired, or the gateway restarted).")
    return json.dumps({"success": True, "state": "done", "next": "The letter's password is retired; nothing will fill it again."})
