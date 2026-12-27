#!/usr/bin/env python3
"""Vault-backed model-blind browser autofill tools.

One model-facing tool, ``browser_vault``, deferred behind tool_search (only its catalog line is
paid per request) and available wherever a browser is. Its actions:

- ``list``  → handles + metadata (for logins this includes the
  identifier — it is NOT a secret; ``fill`` types it with the password). Passwords are
  never returned.
- ``fill``  → server-side fill of the CURRENT page from a vault
  handle: the password field for logins, card fields for payment items (after
  the user confirms), address fields for address items. The secret is
  resolved locally, the page origin must EXACTLY match the item's bound
  origin (pre-checked AND re-asserted synchronously inside the fill script),
  the field is chosen by the ported login-control classifier, injection runs
  exclusively over the supervisor CDP WebSocket (never argv) — or, for a plugin browser with no CDP
  endpoint, through its registered ``BrowserBackend`` (Camofox's REST evaluate) — and the tool
  result reports only ``{filled_fields, kind, origin, success}`` (a login also says whether its
  identifier was filled, ``identifier_filled``) — the
  password never appears in tool results, logs, or the session DB, and its
  exact bytes are registered with the browser-result redaction boundary so
  no later browser tool call can echo them back to the model.
- ``enter_code`` → a one-time code for the current page: minted from a saved
  login's authenticator key (same origin binding as ``fill``, checked before
  the code is generated), supplied by the caller for one exact origin, or typed
  by the user into their surface's prompt.

The other actions live next door: ``browser_vault_payment`` (the card fill), ``browser_vault_payment_lock``
(the locked payment tab), ``browser_vault_letter``, ``browser_vault_account`` (password reset, authenticator
setup), ``browser_vault_pin`` and ``browser_vault_recovery``. All of them write through the plumbing here.

Ported design from Merit-Systems/OpenInstinct (MIT): opaque-handle vault
autofill (kernel-login-autofill.ts / fill_from_vault.ts).
"""

from __future__ import annotations

import json
import re
import secrets
import logging
import time
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Generator, Optional

from agent.browser_page_backend import BrowserBackend, PageValue, is_page_value
from agent.vault_payment_policy import PaymentPolicyError, destination_consent_enabled, effective_frame_origins
from agent.vault_store import normalize_origin
from tools.browser_vault_code import (
    OTP_REDACTION_TTL_S, no_code_field_result, no_code_prompt, supplied_code_origin_refusal, validate_supplied_otp)
from tools.browser_vault_context import (fill_context, plugin_errors_as_refusal, saved_origins, snapshot_refusal,
                                         write_backend_code)
from tools.browser_vault_outcome import LOGIN_REASONS, fill_reasons, frames_refusal, log_outcome
from tools.browser_vault_payment_lock import native, outside_payment_lock
from tools.browser_vault_recovery import enter_recovery_code
from tools.browser_vault_schema import BROWSER_VAULT_SCHEMA

if TYPE_CHECKING:
    from browser.supervisor import CDPSupervisor

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Availability check
# ---------------------------------------------------------------------------

def _check_vault_available() -> bool:
    """Schema-gate: the vault rides with the browser. An empty vault still needs save_login so the
    agent can offer to remember a login the first time it meets a form; hiding the tool until an item
    exists meant nobody ever discovered the feature. Deferral keeps that presence nearly free."""
    from agent.browser_page_registry import list_providers  # ty: ignore[missing-module-member]  # dynamically exported by ProviderRegistry.export(globals())
    from browser.session_cdp import get_cdp_override_raw
    from tools.browser_use_cli import browser_exec_available
    return bool(browser_exec_available() or get_cdp_override_raw() or list_providers())


# ---------------------------------------------------------------------------
# JS evaluation plumbing (server-side; results never carry secret values)
# ---------------------------------------------------------------------------

class _PageUnavailable(Exception):
    """Why the vault cannot reach the page the agent drives; surfaced as a typed tool result."""

    def __init__(self, error_type: str, message: str) -> None:
        super().__init__(message)
        self.error_type = error_type

    def result(self) -> dict[str, Any]:
        return {"success": False, "error_type": self.error_type, "error": str(self)}


def _is_managed() -> bool:
    """Whether a browser-control service owns the browsers. An unimportable route module fails closed (managed): the
    managed path then refuses with a typed result instead of falling through to a local/plugin browser."""
    try:
        from tools.browser_control_route import is_managed
        return is_managed()
    except Exception:  # health: allow BLE001 -- a broken import or probe must not look unmanaged
        logger.exception("vault: managed-browser probe failed; treating the browser as managed")
        return True


_PREVIEW_MANAGED_ERROR = ("The in-app browser is not used while Hermes drives the managed browser: open the page "
                          "with browser_exec and call browser_vault with target=browser. Nothing was read or written.")
# The in-app browser runs only these operations; card, letter and payment-lock
# actions (payment_controls / payment_click / payment_done / payment_dialog) stay on the managed browser's fences.
_PREVIEW_ACTIONS = ("fill", "save_login", "enter_code")


def _preview_refusal() -> Optional[str]:
    """Managed mode refuses every in-app (preview) vault operation before any page access."""
    if not _is_managed():
        return None
    return json.dumps({"success": False, "error_type": "preview_unavailable", "error": _PREVIEW_MANAGED_ERROR})


def _managed_supervisor(task_id: str, *, admit: bool = False):
    """Managed mode: the supervisor on the browser browser_exec last drove for this task.

    Never acquires: a fresh lease is a different browser without the page, and the legacy session
    path acquires without the exec's identity. A dropped socket is re-attached to the same lease after
    control confirms the agent still holds it; ``admit`` asks control even when the socket looks live
    (start of every vault page operation, and again right before a secret is written)."""
    from tools.browser_vault_preview import active_page
    if active_page() is not None:
        # A vault operation pinned to the Desktop in-app page must never land on the leased slot.
        raise _PageUnavailable("preview_unavailable", _PREVIEW_MANAGED_ERROR)
    try:
        from tools.browser_control_route import _lease_alive, control_url
    except ImportError:
        raise _PageUnavailable("unavailable", "The managed browser route is unavailable in this install. "
                               "Nothing was read or written.") from None
    from browser.session_cdp import get_dialog_policy_config, resolve_cdp_override
    from browser.supervisor import SUPERVISOR_REGISTRY, _redact_cdp_error_text
    from tools.browser_use_cli import vault_route

    route = vault_route(task_id)
    if not route:
        raise _PageUnavailable("no_browser_session", "This task has no managed browser page. Open the login page "
                               "with browser_exec (same task), then retry.")
    supervisor = SUPERVISOR_REGISTRY.get(task_id)
    active = supervisor is not None and supervisor.snapshot().active
    if active and not admit:
        return supervisor
    alive = _lease_alive(control_url(), route.get("lease", ""))
    if alive is None:
        raise _PageUnavailable("lease_unavailable", "Managed browser control did not answer the lease check. Retry.")
    if not alive:
        raise _PageUnavailable("lease_unavailable", "The managed browser lease ended (released, expired, recycled, "
                               "or a human took control). Re-open the page with browser_exec, then retry.")
    if active:
        return supervisor
    policy, timeout_s = get_dialog_policy_config()
    try:
        return SUPERVISOR_REGISTRY.get_or_start(task_id=task_id, cdp_url=resolve_cdp_override(route["cdp"]),
                                                dialog_policy=policy, dialog_timeout_s=timeout_s)
    except Exception as exc:  # health: allow BLE001 -- re-raised as _PageUnavailable; a traceback would leak the CDP endpoint
        cause = _redact_cdp_error_text(exc)[:200]
        logger.warning("vault: supervisor attach to the managed browser failed: %s", cause)
        raise _PageUnavailable("supervisor_unavailable",
                               f"Could not open the vault's CDP connection to the managed browser: {cause}") from None


# A secret-bearing script runs inside this wrapper, so a page exception is answered in-page and its message
# (which may quote the script, or carry the value a page handler read back) never reaches a backend's error
# path or logs. Strict mode, inherited by the wrapped script: a page function the script calls gets
# ``.caller === null``, never the secret-bearing source.
_PAGE_FILL_FAILED = {"hermes_vault_eval_failed": True}
# Null-prototype like every vault verdict (see ``agent.vault_login_classifier._ORIGIN_GUARD_JS``).
_PAGE_FILL_FAILED_JS = "{ __proto__: null, hermes_vault_eval_failed: true }"

# Read-back pacing. A framework commits on its own schedule, so one read is a guess: 500 ms (~30
# frames) is where a real commit has happened or is not coming. Polling beats a single sleep because a
# mask or a late revert can write the value twice.
# The read-back is a sample, so a revert shorter than the gap between two samples is not seen. 10 ms
# is under one frame; on a remote browser the CDP round trip is the real gap. A watcher inside the page
# would not close it: an input listener never fires on a programmatic revert, MutationObserver does not
# see the value property, a value-setter hook fights React's own tracker on that property, and a script
# that waits needs a backend that awaits promises (a plugin page backend's evaluate does not promise
# to) and a page whose timers run (a background tab's run about once a second). So every vault script
# answers synchronously, and the supervisor runs them without ``awaitPromise``: an awaited result is
# resolved through the page's own ``then``, which a page can define on ``Object.prototype``.
_FILL_VERIFY_INTERVAL_S = 0.01
_FILL_VERIFY_CEILING_S = 0.5
# A value counts as kept only once every field has read back right for this long without a miss:
# a framework can show the value for a frame and revert it on its next commit.
_FILL_VERIFY_STABLE_S = 0.2

@dataclass(frozen=True)
class _Pin:
    """The page channel a running vault operation checked its origin on: the plugin page backend
    (``page``), or the CDP supervisor (``page`` None) on page session ``session``."""

    page: Optional[BrowserBackend]
    session: Optional[str]


# The channel the running fill or enter_code validated. Every script of it goes there: the
# inspection, the write, each focus check, the read-back that carries the expected values, and the
# cleanup. The supervisor refuses a session it has moved off (focus_page, a reconnect), and
# ``_eval_channel`` refuses once ``_page_backend`` names another channel, so no script runs on a page
# the operation never inspected. None = no operation is running.
_fill_pin: ContextVar[Optional[_Pin]] = ContextVar("vault_fill_pin", default=None)

_MOVED = {"success": False, "error_type": "supervisor_required",
          "error": "The browser moved to another tab or is reconnecting since the page origin was checked. "
                   "Nothing was written; retry in a moment."}
# The same move refused at a keystroke: by then the JS write (the password) and any earlier keys are on
# the page the origin check passed, so only what is left is withheld.
_READ_FIRST = "The value may be in the page or sent already: read the page before you fill again."
_MOVED_WHILE_TYPING = ("The browser moved to another tab or is reconnecting since the page origin was checked. "
                       f"Nothing further was typed. {_READ_FIRST}")
_MOVED_AFTER_WRITE = ("The browser moved to another tab or is reconnecting since the write, so it could not be read "
                      f"back. {_READ_FIRST}")

# Per-key pacing for a masked field. A mask processes keystrokes as they arrive, so a value typed
# one character at a time (60 ms apart, roughly a fast human) survives where a bulk insert loses
# characters. Only used after a bulk insert read back as a mismatch.
_TYPE_PER_KEY_DELAY_S = 0.06


def _secret_wrapped(expression: str) -> str:
    return ('(() => { "use strict"; try { return (' + expression + "); } catch (_) { return "
            + _PAGE_FILL_FAILED_JS + "; } })()")


def _page_backend(task_id: str) -> Optional[BrowserBackend]:
    """The page this operation runs on when it is not the task's CDP session: the Desktop in-app browser
    page pinned for a ``target='preview'`` operation, else the plugin browser holding this task's live page
    (e.g. Camofox), else None.

    Never in managed mode: the leased slot is the only browser there, and a plugin or in-app page is outside
    control's fence. A pinned preview page is refused (:func:`_preview_refusal`, :func:`_managed_supervisor`),
    never silently swapped for the slot."""
    if _is_managed():
        return None
    from agent.browser_page_registry import backend_for_task
    from tools.browser_vault_preview import active_page
    return active_page() or backend_for_task(task_id)


def _page_eval(backend: BrowserBackend, task_id: str, expression: str, *, secret: bool) -> dict[str, PageValue]:
    """Evaluate on a plugin page backend. On the secret path every failure gets fixed text."""
    try:
        result = backend.evaluate(task_id, expression, secret=secret)
        if not is_page_value(result):
            raise ValueError("Expected JSON data from the browser")
    except Exception as exc:  # health: allow BLE001 -- plugin failure becomes a typed refusal
        detail = "" if secret else f": {str(exc)[:200]}"
        return {"success": False, "error_type": "eval_failed",
                "error": f"The {backend.name} browser could not run the vault script{detail}"}
    if secret and _parse_json_result(result) == _PAGE_FILL_FAILED:
        return {"success": False, "error_type": "eval_failed",
                "error": f"The {backend.name} browser could not run the vault script"}
    return {"success": True, "result": result}


@dataclass(frozen=True)
class _CheckedPage:
    """A page origin and the channel it was checked on: the plugin page backend (``page``), or the
    CDP page session (``session``). ``session`` is None when there is no session to check: a plugin
    page backend owns its page, and without a supervisor there is no CDP."""

    origin: str
    session: Optional[str] = None
    page: Optional[BrowserBackend] = None


def _holds_checked_session(task_id: str, checked: Optional[str]) -> bool:
    """True when the CDP side still holds ``checked``: the supervisor is on that session, or there is
    neither a supervisor nor a checked session (nothing to move)."""
    supervisor = _ensure_supervisor(task_id)
    if supervisor is None:
        return checked is None
    return checked is not None and supervisor.current_page_session() == checked


@contextmanager
def _stamps_removed(task_id: str, nonce: str) -> Generator[None, None, None]:
    """Remove the stamps of the inspection ``nonce`` on every exit of the operation that made them.

    Each operation stamps under its own attribute name, so nothing else ever removes them, and a
    stamp left behind lets a later read address the control the vault targeted. Runs inside the
    pinned block, on the channel the operation checked; a failed or refused removal leaves the
    result as is, also when the managed browser is gone by then. After a channel move the removal is refused by design (sending it to the new
    channel would act on a page the operation never inspected), so the old page keeps its stamps.
    It still runs while a human holds the Bot Desktop screen (see ``_fenced_page_op``).
    """
    from agent.vault_login_classifier import build_unstamp_js
    try:
        yield
    finally:
        with suppress(_PageUnavailable):
            _eval_js(task_id, build_unstamp_js(nonce))


@contextmanager
def _pinned_page_session(task_id: str, checked: _CheckedPage) -> Generator[Optional[dict[str, Any]], None, None]:
    """Pin every eval inside this block to the channel the origin check ran on.

    The pin is that plugin page or CDP session, not the one current when the block is entered: a
    reconnect or a ``focus_page`` in between (a payment prompt can last minutes) moves the
    supervisor to a tab the origin check never looked at, and a plugin page that closed or opened
    moves the operation between the plugin and CDP. ``_eval_channel`` holds every script inside the
    block to the same channel, because ``enter_code`` waits for the user while inside it.
    Yields the refusal to return when the channel is no longer the checked one (the supervisor moved,
    is reconnecting or is gone, a plugin page came or went), or when there was a supervisor but no
    session to check.
    """
    page = _page_backend(task_id)
    moved = page is not checked.page or (page is None and not _holds_checked_session(task_id, checked.session))
    token = _fill_pin.set(_Pin(checked.page, checked.session))
    try:
        yield dict(_MOVED) if moved else None
    finally:
        _fill_pin.reset(token)


@contextmanager
def _inspection(task_id: str, page: _CheckedPage) -> Generator[tuple[str, Optional[str]], None, None]:
    """One inspection of ``page`` and the write that follows it, pinned to the channel the page was checked on.
    Yields ``(nonce, None)``: the nonce names this inspection's stamps, so a write addresses only controls it saw,
    and they are removed on every exit. Yields ``("", refusal)`` when the browser moved since the check."""
    with _pinned_page_session(task_id, page) as moved:
        if moved is not None:
            yield "", json.dumps(moved)
            return
        nonce = secrets.token_hex(8)
        with _stamps_removed(task_id, nonce):
            yield nonce, None


def _eval_channel(task_id: str) -> tuple[BrowserBackend | None, str | None, dict[str, PageValue] | None]:
    """``(page backend or None for CDP, CDP session to pin, refusal)`` for the next script. Inside a
    pinned block the channel is the checked one; a channel that changed since is refused, so a
    script is never re-routed between the plugin page and the supervisor mid-operation."""
    page = _page_backend(task_id)
    pin = _fill_pin.get()
    if pin is None:
        return page, None, None
    if page is not pin.page:
        return None, None, dict(_MOVED)
    if page is None and pin.session is None and _ensure_supervisor(task_id) is not None:
        # Checked with no CDP session (no supervisor then, or one mid-reconnect): a script sent with no
        # session would run on whatever tab a supervisor attached since holds.
        return None, None, dict(_MOVED)
    return page, pin.session, None


def _eval_js(task_id: str, expression: str) -> dict[str, Any]:
    """Evaluate NON-SECRET JS on the current page (inspection, origin reads): on the plugin browser
    holding the task's page, else over the task's CDP supervisor. Without either the call reports it.
    Managed mode reads only the leased slot (:func:`_managed_supervisor`; raises :class:`_PageUnavailable`)."""
    page, session, refusal = _eval_channel(task_id)
    if refusal is not None:
        return refusal
    if page is not None:
        return _page_eval(page, task_id, expression, secret=False)
    supervisor = _ensure_supervisor(task_id)
    if supervisor is None:
        return {"success": False, "error_type": "supervisor_required",
                "error": "no supervised browser session for this task; open the page with browser_exec first"}
    sup = native(supervisor, lambda: supervisor.evaluate_runtime(expression, session_id=session, await_promise=False))
    if sup.get("ok"):
        return {"success": True, "result": sup.get("result")}
    return {"success": False, "error_type": "eval_failed", "error": str(sup.get("error") or "evaluate failed")}


def _ensure_supervisor(task_id: str):
    """The supervisor for ``task_id`` (browser_exec attaches one on every call), attaching one on demand to
    the task's session CDP endpoint when none is running. None when no endpoint is known; a fill then
    refuses rather than touching argv. Managed mode raises :class:`_PageUnavailable` instead
    (see :func:`_managed_supervisor`)."""
    from browser.supervisor import SUPERVISOR_REGISTRY

    if _is_managed():
        return _managed_supervisor(task_id)
    supervisor = SUPERVISOR_REGISTRY.get(task_id)
    if supervisor is not None:
        return supervisor
    from browser.session import session_for_task
    from browser.session_cdp import get_dialog_policy_config, resolve_cdp_override

    cdp_url = str(session_for_task(task_id).get("cdp_url") or "")
    if not cdp_url:
        return None
    policy, timeout_s = get_dialog_policy_config()
    try:
        return SUPERVISOR_REGISTRY.get_or_start(task_id=task_id, cdp_url=resolve_cdp_override(cdp_url),
                                                dialog_policy=policy, dialog_timeout_s=timeout_s)
    except Exception as exc:  # health: allow BLE001 -- a failed attach is reported as supervisor_required
        logger.debug("vault fill: supervisor attach to the task's session failed (%s)", exc)
        return None


def _eval_js_secret(task_id: str, expression: str) -> dict[str, Any]:
    """Evaluate a SECRET-BEARING JS expression. Supervisor CDP-WS only.

    Fails closed: there is deliberately NO subprocess path, because that would
    place the expression — and therefore the credential bytes — in argv,
    visible to any process listing. When no supervisor session is available
    the caller gets a typed refusal (``error_type='supervisor_required'``) and
    nothing is written. A plugin browser holding the task's page (no CDP endpoint) carries the
    expression over its own transport instead; see ``agent.browser_page_backend``.
    Inside a pinned block the script goes only to the checked channel (``_eval_channel``).
    """
    expression = _secret_wrapped(expression)
    page, session, refusal = _eval_channel(task_id)
    if refusal is not None:
        return refusal
    supervisor = None
    if page is None:
        try:
            # Managed mode asks control again, right before every such script, whether the agent still holds
            # the slot.
            supervisor = _managed_supervisor(task_id, admit=True) if _is_managed() else _ensure_supervisor(task_id)
        except _PageUnavailable as exc:
            return exc.result()
        except Exception as exc:
            logger.debug("vault fill: supervisor unavailable (%s)", exc)

    if page is None and supervisor is None:
        return {
            "success": False,
            "error_type": "supervisor_required",
            "error": (
                "Vault fill requires the supervised browser session (direct "
                "CDP WebSocket), and this task has none. Open the page with "
                "browser_exec and retry."
            ),
        }

    taken = _human_lease_refusal(task_id)
    if taken is not None:
        return taken

    if page is not None:
        return _page_eval(page, task_id, expression, secret=True)
    assert supervisor is not None
    failed = {"success": False, "error_type": "eval_failed", "error": "The browser could not run the vault script."}
    try:
        sup = native(supervisor, lambda: supervisor.evaluate_runtime(expression, session_id=session,
                                                                     await_promise=False))
    except Exception as exc:  # health: allow BLE001 -- its text can quote the expression, i.e. the secret
        logger.debug("vault fill: secret-bearing evaluate raised %s", type(exc).__name__)
        return failed
    if sup.get("ok") and _parse_json_result(sup.get("result")) == _PAGE_FILL_FAILED:
        return failed
    if sup.get("ok"):
        return {"success": True, "result": sup.get("result"), "document": sup.get("document")}
    return {
        "success": False,
        "error_type": "supervisor_required"
        if "supervisor" in str(sup.get("error") or "").lower() or sup.get("code") == "session_changed"
        else "eval_failed",
        "error": str(sup.get("error") or "eval failed"),
    }


def _human_lease_refusal(task_id: str) -> Optional[dict[str, Any]]:
    """The refusal for a write while a human holds the Bot Desktop screen, else None.

    Re-admit at every WRITE: the handler-level fence (_fenced_page_op) admitted before a possibly
    human-length prompt (enter_code waits for the user's code) or a run of focus checks; a takeover
    since must refuse before the credential lands in a page the human is now typing into. The outer
    epoch check only discards the result, and a fill is a side effect, not a result.
    """
    from tools.browser_vault_preview import active_page
    if active_page() is not None or not _bot_desktop_browser_session(task_id):
        return None
    from bots.desktop import lease as _bd_lease
    try:
        _bd_lease.assert_agent_may_act()
    except _bd_lease.HumanHasControl as exc:
        return {"success": False, "error_type": "human_has_control", "error": str(exc)}
    return None


def _parse_json_result(raw: Any) -> Any:
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            return raw
    return raw


def _page_answer(res: dict[str, Any]) -> Any:
    """A script's answer, or None when it did not run. Some transports hand an object back as JSON text."""
    answer = _parse_json_result(res.get("result")) if res.get("success") else None
    return _parse_json_result(answer) if isinstance(answer, str) else answer


def _current_page_origin(task_id: str) -> Optional[str]:
    res = _eval_js(task_id, "window.location.href")
    if not res.get("success"):
        return None
    href = str(res.get("result") or "").strip().strip('"').strip("'")
    if not href or href == "about:blank":
        return None
    try:
        from agent.vault_store import normalize_origin

        return normalize_origin(href)
    except Exception:
        return None


def _deep_probe(selector: str, *, rendered: bool = True) -> str:
    """A JS expression truthy when ``selector`` matches in the document or any open shadow root (the
    inspection and fill scripts reach shadow-root forms, so tab selection must too). With ``rendered``
    only a control the fill could use counts, by the inspection script's own visibility test: a tab
    whose password box sits in a hidden container (an earlier step of the flow) is not a login tab."""
    shown = ("(e) => { const st = getComputedStyle(e); return st.display !== 'none' && st.visibility !== 'hidden'"
             " && e.getClientRects().length !== 0; }") if rendered else "() => true"
    return ("((s, shown) => { const w = (r) => Array.from(r.querySelectorAll(s)).some(shown) || "
            "Array.from(r.querySelectorAll('*')).some((e) => e.shadowRoot && w(e.shadowRoot)); return w(document); })("
            + json.dumps(selector) + ", " + shown + ")")


# Per kind: a JS probe that is truthy on a tab holding the form this kind fills.
_TAB_PROBES = {
    "login": _deep_probe("input[type=password]"),
    "payment": _deep_probe("input[autocomplete^=cc-], [name*=card i], [placeholder*=card i], [name*=cvc i], [name*=cvv i]"),
    "address": _deep_probe("input[autocomplete^=address-], [autocomplete=postal-code], [name*=address i], [name*=zip i], [name*=postal i]"),
    "letter": _deep_probe("input[type=password], input[type=text], input:not([type])"),
}
# Input.insertText types into whatever holds focus, and a frame on the page (another origin, its own
# process) can take focus between the focus check and the keystroke. Such a page gets the JS write,
# which addresses the stamped control itself; the focus check refuses a frame that appears later. A
# hidden frame counts too: refusing the keystroke there costs nothing.
_FRAME_PROBE = _deep_probe("iframe, frame, object, embed", rendered=False)


def _focus_bound_origin(task_id: str, origins: str | tuple[str, ...], kind: str) -> Optional[_CheckedPage]:
    """Point the supervisor's page session at the open tab on one of ``origins`` that holds a ``kind``
    form (browser_exec sessions open their own tabs, so the tab the supervisor attached to first is
    rarely the login page); the tab browser_exec drives wins over every other on any of them. Returns
    the focused tab's origin (``""`` matches any http(s) page) and the session ``focus_page``
    attached, else None (caller falls back to the current page).
    A plugin page backend's current page IS the tab the agent drove, so there is nothing to focus."""
    if _page_backend(task_id) is not None:
        return None
    try:
        supervisor = _ensure_supervisor(task_id)
    except _PageUnavailable:
        raise
    except Exception:
        supervisor = None
    if supervisor is None:
        return None
    focused = native(supervisor, lambda: supervisor.focus_page(origins, accept=_TAB_PROBES.get(kind)))
    if not focused.get("ok"):
        # The probe reads only the top document: a field in an iframe or a shadow root, or a step that asks for the
        # identifier alone, fails it. A new turn's supervisor knows no driven tab either and sits on the blank first
        # tab, so a tab on the exact origin is the better target; the classifier decides whether it holds the form.
        focused = native(supervisor, lambda: supervisor.focus_page(origins))
    if not focused.get("ok"):
        return None
    if isinstance(origins, str):
        return _CheckedPage(origins or str(focused.get("url") or ""), focused.get("session_id"))
    return _CheckedPage(normalize_origin(str(focused.get("url") or "")), focused.get("session_id"))


def _current_page_check(task_id: str) -> Optional[_CheckedPage]:
    """The current page's origin, read on the channel current now (the plugin page, or the session the
    supervisor holds) and returned with it. The read is pinned to that channel, so a reconnect or a
    plugin page coming or going during the read cannot answer for another tab."""
    page = _page_backend(task_id)
    supervisor = None if page is not None else _ensure_supervisor(task_id)
    session = supervisor.current_page_session() if supervisor is not None else None
    token = _fill_pin.set(_Pin(page, session))
    try:
        origin = _current_page_origin(task_id)
    finally:
        _fill_pin.reset(token)
    return _CheckedPage(origin, session, page) if origin else None


def _open_page(task_id: str, kind: str, origin: str = "") -> Optional[_CheckedPage]:
    """The page the browser is on, preferring a tab on ``origin`` (any when ``""``) that holds a ``kind`` form."""
    _focus_bound_origin(task_id, origin, kind)
    return _current_page_check(task_id)


def _unreadable_page_refusal(task_id: str, no_page_error: str) -> dict[str, Any]:
    """The refusal when no page origin could be read: why, when the browser itself is the cause.

    A browser the vault cannot reach (no CDP endpoint, e.g. a direct Browser Use Cloud session) or
    cannot read (Lightpanda, whose single page the supervisor never binds) would otherwise be told to
    open a login page that is already open. ``no_page_error`` is the text when the browser is fine, and
    when no browser is open yet (no session record): then no page is open either."""
    if _page_backend(task_id) is None:
        # health: allow PLC0415 -- browser.session loads the config module; tool registration imports this file
        from browser.session import session_for_task
        session = session_for_task(task_id)
        if (session.get("features") or {}).get("lightpanda"):
            return {"success": False, "error_type": "engine_unsupported",
                    "error": ("browser_vault cannot read or fill pages on the Lightpanda engine. Set "
                              "browser.engine to auto (Chromium) to use saved logins.")}
        if session and _ensure_supervisor(task_id) is None:
            return {"success": False, "error_type": "supervisor_required",
                    "error": ("browser_vault needs a browser it reaches over CDP, and this session's browser "
                              "exposes none (a direct Browser Use Cloud session, for example). Use the local "
                              "browser, `/browser connect`, or a browser provider with a CDP endpoint.")}
    return {"success": False, "error_type": "no_page", "error": no_page_error}


def _bound_page_origin(task_id: str, meta: Any, probe_kind: str) -> _CheckedPage | dict[str, Any]:
    """The origin guard every fill of a stored secret (password, one-time code, card, address) passes
    BEFORE the backend resolves any value: the checked page (origin + the session it was checked on)
    when its origin is one of the item's saved origins, else the refusal to return. Manager items may
    bind several websites; matching is exact and nothing wildcard or parent-domain is inferred. The
    caller pins the checked session and hands the origin to ``build_fill_js``, which re-asserts it
    inside the page immediately before the write (navigation between check and fill)."""
    allowed = saved_origins(meta)
    if not allowed:
        return {"success": False, "error_type": "no_origin",
                "error": f"Vault item {meta.id!r} has no bound origin; {meta.kind} items are filled only on "
                         "the site they were saved for."}
    # One call over every saved origin, so the tab browser_exec drives wins on whichever of them it is on.
    origins = allowed[0] if len(allowed) == 1 else tuple(allowed)
    # Without one, the refusal names the page the browser is on, not the supervisor's blank first tab.
    page = _focus_bound_origin(task_id, origins, probe_kind) or _open_page(task_id, probe_kind)
    if page is None:
        return _unreadable_page_refusal(task_id, "Could not determine the current page origin. Navigate to the login page first.")
    if page.origin not in allowed:
        return {"success": False, "error_type": "origin_mismatch",
                "error": (f"Refused: current page origin ({page.origin}) does not match the vault item's bound "
                          f"origin(s) ({', '.join(allowed)}). Vault fills only run on the exact origin(s) the "
                          "credential was saved for.")}
    return page


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------

def _hosted_origins(meta) -> list:
    """What a fill on this card would actually admit: the same rule the fill applies."""
    try:
        return list(effective_frame_origins(meta.payment_frame_origins))
    except PaymentPolicyError:
        return []  # the fill refuses this card's metadata; report no hosted origin rather than the claim


def _payment_entry(meta: Any) -> dict[str, Any]:
    """What the card fill accepts: one card document, or fields split across the merchant and at most ONE hosted
    origin (``browser_supervisor_payment._card_documents``)."""
    from tools.browser_supervisor_payment import _MAX_CARD_DOCUMENTS

    return {"available": True, "payment_scope": meta.payment_scope, "confirmation_required": True,
            "supported_layout": "single_or_split_one_provider", "max_card_documents": _MAX_CARD_DOCUMENTS,
            "hosted_origins": _hosted_origins(meta),
            # hosted_origins is the reviewed set; an unreviewed hosted form can only be filled per fill, after the
            # user's own approval of its exact origins.
            "destination_consent": "per_fill_owner_approval" if destination_consent_enabled() else "off"}


def browser_vault_list() -> str:
    """List login handles + metadata across every enabled backend. Passwords are never included.

    A locked external manager contributes no items; instead it is reported under ``locked`` so the
    agent knows to call fill (which prompts the user to unlock) or tell the user.
    """
    from agent.vault_backends import BackendError, enabled_backends
    from agent.vault_backends.unlock import can_prompt_here
    from agent.vault_letter import list_letters

    items, locked, errors, skipped = [], [], [], []
    for backend in enabled_backends():
        if backend.needs_unlock and not backend.is_unlocked():
            locked.append({"backend": backend.name, "display_name": backend.display_name,
                           "unlock": "browser_vault action=unlock" if can_prompt_here() else "unavailable_in_this_session"})
            continue
        try:
            metas = backend.list_items()
        except BackendError as exc:
            errors.append({"backend": backend.name, "error_type": exc.error_type, "error": exc.message()})
            continue
        except Exception as exc:
            errors.append({"backend": backend.name, "error": str(exc)[:200]})
            continue
        for entry in getattr(backend, "skipped", ()) or ():
            if isinstance(entry, dict):  # an item the fill cannot bind is named, not hidden
                skipped.append({"backend": backend.name, "title": str(entry.get("title") or ""),
                                "reason": str(entry.get("reason") or "")})
        for meta in metas:
            entry = {"handle": meta.id, "backend": backend.name, "label": meta.label, "kind": meta.kind,
                     "origin": meta.origin, "available": meta.kind == "login" or bool(meta.origin)}
            if meta.kind == "payment":
                entry.update(_payment_entry(meta))
            if len(meta.allowed_origins) > 1:
                entry["allowed_origins"] = list(meta.allowed_origins)
            if meta.has_otp or backend.needs_unlock:
                entry["two_factor"] = "automatic" if meta.has_otp else "automatic if the manager stores a TOTP seed, else the user is asked"
            if meta.identifier:
                entry["identifier"] = meta.identifier
                entry["identifier_type"] = meta.identifier_type
            items.append(entry)
    out: dict[str, Any] = {"success": True, "items": items}
    letters = list_letters()
    if letters:
        out["letters"] = letters  # sealed letter logins: metadata only, the secret never leaves the store
    if not items:
        out["hint"] = ("No saved logins. On a login page, call browser_vault action=save_login to ask the user to save one, "
                       "or for a non-bank account reset the password yourself (forgot-password email link, then "
                       "action=reset_password). Never type a password yourself or ask for one in chat, even if it is "
                       "shown on the page.")
    if locked:
        out["locked"] = locked
    if errors:
        out["errors"] = errors
    if skipped:
        out["skipped"] = skipped
        out["skipped_hint"] = ("These items cannot be filled: website_unreadable means the saved website is not a "
                               "readable address (a website without https:// is read as https:// and listed); ask "
                               "the user to correct it (or correct it with your own 1Password tools), then list again.")
    return json.dumps(out, ensure_ascii=False)


# Sessions with no human chat (or with their own masked prompt).
_NON_CHAT_PLATFORMS = frozenset({"", "cli", "tui", "desktop", "local", "cron", "webhook", "msgraph_webhook",
                                 "api_server"})


def _chat_session() -> bool:
    """A session on a chat platform (Telegram, Discord, ...), never cron or an API turn. Picks refusal wording only:
    "headless/cron/API" is wrong for a user who can answer in the chat."""
    try:
        from approval.context import _get_session_platform, _is_cron_approval_context

        platform = str(_get_session_platform() or "").strip().lower()
        return platform not in _NON_CHAT_PLATFORMS and not _is_cron_approval_context()
    except Exception:  # health: allow BLE001 -- only picks a refusal text; the refusal itself stands
        return False


def _prompt_unavailable(kind: str, fallback: str) -> str:
    """No surface answered a vault prompt (no client attached, a client without the card, a timeout).
    That is not a user decline, so the agent must not be told the user declined or not to ask again."""
    return json.dumps({"success": False, "error_type": "prompt_unavailable",
                       "error": (f"No client answered the {kind} prompt (none is attached, it cannot show the card, "
                                 f"or nobody responded in time). Tell the user to {fallback}.")})


def browser_vault_unlock(backend_name: str) -> str:
    """Ask the user (via the surface's masked prompt) to unlock an external manager for this session."""
    from agent.vault_backends import enabled_backends
    # health: allow PLC0415 -- the vault store costs ~30 ms at tool discovery; only a vault call needs it
    from agent.vault_backends.unlock import VaultPromptUnavailable, can_prompt_here, get_unlock_prompt_callback

    backend = next((b for b in enabled_backends() if b.name == backend_name and b.needs_unlock), None)
    if backend is None:
        return json.dumps({"success": False, "error_type": "unknown_backend",
                           "error": "No unlockable vault backend has that name."})
    if backend.is_unlocked():
        return json.dumps({"success": True, "backend": backend.name, "already_unlocked": True})
    if not can_prompt_here():
        where = ("this chat has no masked prompt for it" if _chat_session()
                 else "this session cannot prompt for the master password (headless/cron/API)")
        return json.dumps({"success": False, "error_type": "unlock_unavailable",
                           "error": (f"{backend.display_name} is locked and {where}. Unlock it from an interactive "
                                     "Hermes session or the Desktop app first, or ask the operator to configure its "
                                     "service-account token.")})
    prompt = get_unlock_prompt_callback()
    try:
        master = prompt(backend.name, backend.display_name) if prompt else ""
    except VaultPromptUnavailable:
        return _prompt_unavailable("unlock", f"unlock {backend.display_name} from an interactive Hermes session "
                                             "or the Desktop app first")
    if not master:
        return json.dumps({"success": False, "error_type": "unlock_cancelled",
                           "error": f"The user declined to unlock {backend.display_name}."})
    try:
        unlock_fn = getattr(backend, "unlock", None)
        if not callable(unlock_fn):
            raise RuntimeError(f"{backend.display_name} does not support interactive unlock.")
        unlock_fn(master)
    except Exception as exc:
        return json.dumps({"success": False, "error_type": "unlock_failed", "error": str(exc)[:300]})
    finally:
        del master
    return json.dumps({"success": True, "backend": backend.name})


def browser_vault_save_login(label: str = "", task_id: Optional[str] = None) -> str:
    """Ask the user (masked prompt on their surface) for the login of the CURRENT page, store it in the local
    vault bound to that origin, and fill the login at once. The values never enter the conversation."""
    # health: allow PLC0415 -- surfaces swap these callbacks per turn; the names are read at call time
    from agent.vault_backends.unlock import (VaultPromptUnavailable, can_prompt_here,
                                              get_save_login_prompt_callback)
    from agent.vault_store import get_vault_store

    effective_task_id = task_id or "default"
    # The supervisor's default page session is whatever tab it attached to first (on Browser Use that is
    # the daemon's blank tab); the login form lives in the tab with a password field, so focus that one.
    _focus_bound_origin(effective_task_id, "", "login")
    origin = _current_page_origin(effective_task_id)
    if not origin:
        return json.dumps(_unreadable_page_refusal(
            effective_task_id, "Open the site's login page first; the login is saved for that page's origin."))
    prompt = get_save_login_prompt_callback()
    if prompt is None or not can_prompt_here():
        if _chat_session():
            return json.dumps({"success": False, "error_type": "prompt_unavailable",
                               "error": (f"This chat cannot take a password securely. For a non-bank account, reset it "
                                         "yourself: the site's forgot-password email link, then browser_vault "
                                         f"action=reset_password saves a new one in 1Password for {origin}. Otherwise "
                                         "send the user a browser_control handoff for this tab.")})
        return json.dumps({"success": False, "error_type": "prompt_unavailable",
                           "error": (f"This session cannot ask the user for a login (headless/cron/API). Tell them to run "
                                     f"`hermes vault add` or use Desktop → Settings → Passwords & Logins for {origin}.")})
    host = origin.split("://", 1)[-1]
    site = label.strip() or host
    try:
        answer = prompt(origin, host)  # the prompt names the site by host: the user recognises URLs, not agent labels
    except VaultPromptUnavailable:
        return _prompt_unavailable("save-login", "run `hermes vault add` or use Desktop → Settings → "
                                                 f"Passwords & Logins for {origin}")
    if not answer or not answer.get("password") or not answer.get("identifier"):
        return json.dumps({"success": False, "error_type": "save_declined",
                           "error": "The user chose not to save a login for this site. Do not ask again this turn."})
    identifier = str(answer["identifier"]).strip()
    id_type = "email" if "@" in identifier else ("phone" if _looks_like_phone(identifier) else "username")
    try:
        meta = get_vault_store().add_item("login", site, {"identifier_type": id_type, "identifier": identifier,
                                                        "password": str(answer["password"])}, origin=origin)
    except Exception as exc:
        return json.dumps({"success": False, "error_type": "save_failed", "error": str(exc)[:200]})
    finally:
        answer.clear()
    filled = json.loads(browser_vault_fill(meta.id, task_id=effective_task_id))
    return json.dumps({"success": True, "handle": meta.id, "origin": origin, "identifier": identifier,
                       "identifier_type": id_type, "fill": filled,
                       "next": filled.get("next") or "The login is saved but the fill did not land (see fill); call "
                                                     "browser_vault action=fill with this handle once the form is ready."},
                      ensure_ascii=False)


# Digits with the separators people type a number with ("+48 600 100 200", "(600) 100-200").
# The + may lead, or follow one "(" ("(+48) 600 ..."), as the tel read-back allows; nowhere else.
_RE_PHONE = re.compile(r"(?:\(\s*)?\+?[\d\s().-]+")


def _looks_like_phone(identifier: str) -> bool:
    """A typed phone number, however it is grouped: the fill reads a phone back as ``tel``, which
    lets a site's mask regroup the digits. Seven digits at least, so a short numeric handle stays a
    username. The identifier itself is stored as typed."""
    return bool(_RE_PHONE.fullmatch(identifier)) and sum(ch.isdigit() for ch in identifier) >= 7


_TAB_PROBES["otp"] = _deep_probe("input[autocomplete=one-time-code], input[name*=otp i], input[name*=code i], "
                                  "input[id*=otp i], input[id*=code i], input[name*=totp i], input[aria-label*=code i]")


def _saved_login(handle: str) -> tuple[Any, Any]:
    """(backend, meta) for a vault handle, or (None, None) when nothing is saved under it (or its manager is
    locked): enter_code then asks the user instead of minting a code."""
    from agent.vault_backends import UnlockRequired, backend_for_handle

    backend = backend_for_handle(handle) if handle else None
    if backend is None:
        return None, None
    try:
        return backend, _meta_relisted(backend, handle)
    except UnlockRequired:
        return backend, None


def _meta_relisted(backend: Any, handle: str) -> Any:
    """``backend.get_meta(handle)``; a miss on a backend with a listing cache (1Password) lists once more without
    it, so an item saved a minute ago is found. None when the handle names nothing either way."""
    if backend is None:
        return None
    meta = backend.get_meta(handle)
    refresh = getattr(backend, "invalidate_listing", None)
    if meta is None and callable(refresh):
        refresh()
        meta = backend.get_meta(handle)
    return meta


@plugin_errors_as_refusal
def browser_vault_enter_code(handle: str = "", task_id: Optional[str] = None, code: str = "", expected_origin: str = "",
                             code_source: str = "", field: str = "") -> str:
    """Second factor: fill the one-time code the CURRENT page asks for. If the saved login (``handle``) has an
    authenticator seed, the code is minted server-side and nobody is asked; otherwise the user is prompted on
    their surface for the code their phone/email/app shows. The code goes into the page over the supervisor
    socket and never enters the conversation. A saved login's code is only minted on its saved origin(s).

    With ``code`` that explicit code is used directly, no authenticator lookup and no prompt: one the agent read
    from an authorized mailbox, or one the user sent in chat. ``expected_origin`` is mandatory then and must equal
    the current page origin; a login ``handle``'s bound origin must agree too.

    ``code_source="recovery"`` types ONE stored recovery code from the login ``handle``'s one recovery-code field
    (``field`` only picks among several), after its own approval (:mod:`tools.browser_vault_recovery`)."""
    if code_source == "recovery":
        return enter_recovery_code(handle, task_id or "default", field)
    if code_source not in ("", "otp"):
        return json.dumps({"success": False, "error_type": "invalid_code_source",
                           "error": "code_source is otp (default) or recovery. Nothing was written."})
    effective_task_id = task_id or "default"
    supplied: Optional[str] = None
    if code:  # a malformed code fails here, before any page access, and never falls back to another source
        supplied, code_error = validate_supplied_otp(code)
        if code_error:
            return json.dumps({"success": False, "error_type": "invalid_code", "error": code_error})
    # A supplied code is governed by expected_origin and the handle's origins (supplied_code_origin_refusal).
    backend, meta = _saved_login(handle) if supplied is None else (None, None)
    if meta is not None:
        page = _bound_page_origin(effective_task_id, meta, "otp")
        if isinstance(page, dict):
            if page.get("error_type") == "origin_mismatch":
                page["next"] = ("If this page asks for the code of a different account, call enter_code without a "
                                "handle so the user is asked.")
            return json.dumps(page)
    else:
        page = _open_page(effective_task_id, "otp")
        if page is None:
            return json.dumps(_unreadable_page_refusal(effective_task_id, "No page with a code field is open."))
    if supplied is not None:
        refusal = supplied_code_origin_refusal(handle, page.origin, expected_origin)
        if refusal is not None:
            return json.dumps(refusal)
    with _inspection(effective_task_id, page) as (nonce, moved):
        return moved or _enter_code_on_page(backend, handle, meta, page.origin, effective_task_id, nonce, supplied)


def _page_controls(task_id: str, nonce: str) -> list:
    """The page's input controls, stamped under ``nonce``; empty when the page could not be inspected."""
    from agent.vault_login_classifier import LoginControl, build_inspection_js

    raw_controls = _page_answer(_eval_js(task_id, build_inspection_js(nonce)))
    return [LoginControl.from_dict(r) for r in (raw_controls or []) if isinstance(r, dict)]


def _enter_code_on_page(backend: Any, handle: str, meta: Any, origin: str, effective_task_id: str,
                        nonce: str, supplied: Optional[str] = None) -> str:
    """Inspect the page for its code field (stamping under ``nonce``) and write the code (``supplied``, else
    minted, else asked of the user)."""
    from agent.redact import register_vault_redaction_value
    # health: allow PLC0415 -- the vault store costs ~30 ms at tool discovery; only a vault call needs it
    from agent.vault_backends.unlock import VaultPromptUnavailable, can_prompt_here, get_code_prompt_callback
    from agent.vault_login_classifier import SEVERAL_CODE_FIELDS, build_otp_fills, classify_otp_controls_detailed
    from tools.browser_vault_signup import with_challenge

    site = origin.split("://", 1)[-1]
    listed = _page_controls(effective_task_id, nonce)
    otp_controls, why_none = classify_otp_controls_detailed(listed)
    if why_none == SEVERAL_CODE_FIELDS:
        return json.dumps({"success": False, "error_type": "no_code_field",
                           "error": ("Several possible code fields on the current page, so none was filled. Nothing was written. "
                                     "Read the form and type the code into the right box yourself with browser tools "
                                     "(one-time codes are not secrets).")})
    if not otp_controls:
        framed = None if listed else frames_refusal(effective_task_id, meta)
        return json.dumps(framed or no_code_field_result(listed))

    def write(code: str, source: str) -> str:
        register_vault_redaction_value(code, known_to_model=source == "supplied", ttl_s=OTP_REDACTION_TTL_S)
        fills = build_otp_fills(otp_controls, code, listed)
        if not fills:  # the code would not fit the chosen field (maxlength): nothing is written
            return json.dumps({"success": False, "error_type": "no_code_field",
                               "error": "The code field cannot hold the whole code, so none was filled. Nothing was written."})
        written = _js_write(effective_task_id, fills, origin, nonce, {"code": code})
        if not written["success"]:
            return json.dumps(written)
        return with_challenge(effective_task_id, json.dumps({
            "success": True, "filled_fields": written["filled"], "origin": origin, "source": source,
            "next": "Submit the form (many sites auto-submit when the last digit lands)."}))

    if supplied is not None:
        return write(supplied, "supplied")
    if meta is not None:  # a saved login on its bound origin: mint + write inside the backend's fill_context
        written = write_backend_code(backend, handle, meta, origin, lambda code: write(code, backend.name))
        if written is not None:
            return written
    prompt = get_code_prompt_callback()
    if prompt is None or not can_prompt_here(prompt):
        return no_code_prompt(site, in_chat=_chat_session())
    try:
        code = (prompt(site, "") or "").strip().replace(" ", "").replace("-", "")
    except VaultPromptUnavailable:
        return _prompt_unavailable("one-time-code", "enter the code on the page themselves, or save an "
                                                    "authenticator key for this login")
    if not code:
        return json.dumps({"success": False, "error_type": "code_declined",
                           "error": "The user did not enter a code. Do not ask again this turn."})
    return write(code, "user")


@plugin_errors_as_refusal
def browser_vault_fill(handle: str, task_id: Optional[str] = None, merchant_origin: str = "", purpose: str = "login",
                       cart: Any = None, approve_origins: Any = None, *, with_identifier: bool = True,
                       holder_name: Any = None, billing_postal_code: Any = None) -> str:
    """Fill the current page's login from a vault handle: the identifier and the password.

    The identifier is typed as trusted browser input: a normal input tool writes the value into
    the DOM without React/Vue/MUI accepting it, and the page then re-renders the field empty. The
    password goes by the guarded JS write on its stamped control (never a keystroke, which lands
    wherever focus is). Both are read back. An address item goes by the same JS write:
    the login identifier is the only value ever typed.
    Pass ``with_identifier=False`` to write the password only.
    The password is resolved server-side and never enters a result; the result reports only
    counts and metadata.

    ``purpose`` signup / reset writes the saved password into a form's new-password field(s) after the user's own
    approval (:mod:`tools.browser_vault_signup`). A card goes to :mod:`tools.browser_vault_payment`, which alone
    takes ``merchant_origin``, ``cart``, ``approve_origins``, ``holder_name`` and ``billing_postal_code``.
    """
    from agent.vault_backends import UnlockRequired, backend_for_handle
    from tools import browser_vault_signup as signup
    from tools.browser_vault_preview import active_page

    effective_task_id = task_id or "default"
    if purpose not in ("login", *signup.WRITER_PURPOSES):
        return json.dumps({"success": False, "error_type": "invalid_purpose",
                           "error": "Use purpose=login (default), signup or reset. Nothing was written."})
    if active_page() is not None and (refusal := _preview_refusal()) is not None:
        return refusal  # the Desktop key button (vault.preview.fill) reaches here without _handle_vault
    backend = backend_for_handle(handle)
    if backend is not None and backend.needs_unlock and not backend.is_unlocked():
        unlocked = json.loads(browser_vault_unlock(backend.name))
        if not unlocked.get("success"):
            return json.dumps(unlocked)

    try:
        meta = _meta_relisted(backend, handle)
    except UnlockRequired:
        return json.dumps({"success": False, "error_type": "unlock_required",
                           "error": f"{backend.display_name} locked again; call browser_vault action=unlock."})  # ty: ignore[missing-union-attribute]
    if backend is None or meta is None:
        return json.dumps(
            {
                "success": False,
                "error_type": "vault_item_not_found",
                "error": (
                    "No vault item with that handle. Use browser_vault action=list. "
                    "To save a credential: run `hermes vault add` in a terminal, or "
                    "in the desktop app open Settings → Credential Vault."
                ),
            }
        )
    refused = signup.kind_refusal(purpose, meta.kind)
    if refused:
        return refused
    if meta.kind == "payment":
        # The card fill checks the merchant and the hosted origins before the user's approval and again before the
        # write, and resolves the card only after the approval.
        from tools.browser_vault_payment import fill_payment

        if active_page() is not None:
            return json.dumps({"success": False, "error_type": "payment_destination_requires_managed_browser",
                               "error": "Cards are filled only in the managed browser, never in the in-app browser. "
                                        "Nothing was written."})
        return fill_payment(backend, meta, effective_task_id, merchant_origin, cart=cart,
                            approve_origins=approve_origins, holder_name=holder_name,
                            billing_postal_code=billing_postal_code)
    if meta.kind == "login" and purpose != "signup":
        from tools.browser_control_tool import note_sign_in_try

        note_sign_in_try(effective_task_id)  # whatever comes of it: a login may be handed off after a try
    return outside_payment_lock(effective_task_id, lambda: _fill_non_card(
        backend, handle, meta, effective_task_id, purpose, with_identifier))


def _fill_non_card(backend: Any, handle: str, meta: Any, effective_task_id: str, purpose: str,
                   with_identifier: bool) -> str:
    # Origin binding pre-check (the authoritative re-check runs inside the fill script), before the backend's
    # fill_context is entered and before any value is resolved.
    page = _bound_page_origin(effective_task_id, meta, meta.kind)
    if isinstance(page, dict):
        return json.dumps(page)
    with fill_context(backend), _inspection(effective_task_id, page) as (nonce, moved):
        if moved is not None:
            return moved
        refusal = snapshot_refusal(backend, handle, meta, page.origin)
        if refusal is not None:
            return json.dumps(refusal)
        return _fill_bound_page(backend, handle, meta, page.origin, effective_task_id, nonce, with_identifier, purpose)


def _identifier_fill(classified: list, raw_controls: list[dict[str, Any]],
                     password_fill: list[dict[str, Any]], identifier: str,
                     identifier_type: Optional[str] = None) -> list[dict[str, Any]]:
    """The username/email/phone control for a user-chosen login.

    With a password field, only a control in the password's form is a candidate (a formless
    password takes only formless controls): a newsletter or search box in another form is never
    the identifier. The best classified candidate wins; when none was classified, the fallback
    takes the single other text box in that form that the classifier does not exclude outright —
    a phone entry on a framework form often carries no autocomplete, name, id or placeholder at
    all, so there is nothing to score. On an identifier-only step (no password field yet) the
    best classified control on the page is the whole fill (formless first, as before).

    A saved phone number is read back as ``tel`` whatever box it went into: only ``tel`` lets a
    display mask regroup the digits ("+48 600 100 200"), and the box's own guess (``username``, or
    nothing at all in the fallback) would report a correctly masked number as reverted.
    """
    if not identifier:
        return []
    from agent.vault_login_classifier import classify_otp_controls

    phone = identifier_type == "phone"
    anchor = password_fill[0]["index"] if password_fill else None
    form = next((c.control.form_index for c in classified if c.control.index == anchor), None)

    # A box enter_code would write the code into (one-time-code, or a code/OTP/2FA name or label) is not the
    # identifier unless the page declares a login token on it (score 100): a type=tel code box would otherwise
    # be classified as a phone and outscore a labelled username box.
    fields = [c for c in classified if c.token in ("username", "email", "tel")
              and (anchor is None or c.control.form_index == form)
              and (c.score == 100 or not classify_otp_controls([c.control]))]
    if fields:
        best = min(fields, key=lambda c: (c.control.form_index != form, -c.score, c.control.index))
        return [{"index": best.control.index, "token": "tel" if phone else best.token, "value": identifier}]
    if anchor is None:
        return []
    box = _single_unclassified_box(raw_controls, form, {f["index"] for f in password_fill})
    return [] if box is None else [{"index": box, "token": "tel" if phone else "username", "value": identifier}]


def _single_unclassified_box(raw_controls: list[dict[str, Any]], form: Optional[int], taken: set) -> Optional[int]:
    """The index of the only text box in ``form`` outside ``taken`` that is neither excluded nor a code
    box, or None when there is none or more than one (ambiguous: fill nothing rather than guess)."""
    from agent.vault_login_classifier import LoginControl, classify_otp_controls, is_excluded_login_control

    candidates = []
    for raw in raw_controls:
        if not isinstance(raw, dict):
            continue
        try:
            control = LoginControl.from_dict(raw)
        except (TypeError, ValueError):
            continue
        if control.index in taken or control.type not in ("text", "tel", "email"):
            continue
        # A one-time-code or new-password box is never the identifier, classified or not.
        if control.form_index != form or is_excluded_login_control(control) or classify_otp_controls([control]):
            continue
        candidates.append(control.index)
    return candidates[0] if len(candidates) == 1 else None


def _trusted_typing_fill(supervisor: Any, task_id: str, type_fills: list[dict[str, Any]],
                         js_fills: list[dict[str, Any]], page_origin: str, nonce: str,
                         secret: dict[str, Any]) -> dict[str, Any]:
    """Fill a login's identifier with CDP TRUSTED typing (``Input.insertText``).

    A framework-controlled input (React/Vue/MUI) accepts a trusted input event and rejects a
    JS value write: the page sees the same ``input`` event a human keystroke produces.
    ``Input.insertText`` types into whatever element holds focus, so the focus is asserted
    immediately before every insert (``build_focus_js``) — once per field, and before every key of
    a key-by-key retype — and every insert is pinned to the page session the fill started on; the
    value is read back after it
    (``build_fill_verify_js``). A focus that drifted, or a value the page reverted, aborts the
    whole fill: nothing further is typed (the caller removes this fill's inspection stamps).

    ``js_fills`` (the password, ``select`` / checkbox / radio controls) go by the guarded JS write
    (``build_fill_js``) on their stamped controls, never by keystroke.

    Returns ``{"ok": True, "filled": n, "landed": n, "reverted": n}`` or
    ``{"ok": False, "success": False, "error_type": ..., "error": ...}``.
    """
    from agent.vault_login_classifier import (
        build_clear_js,
        build_fill_js,
        build_fill_verify_js,
        build_focus_js,
        build_origin_check_js,
    )
    from agent.vault_store import scrub_secret_from_text

    # The latest script's refusal and its document, and whether any value was sent to the page yet.
    last: dict[str, Any] = {"failure": None, "document": None, "wrote": False}

    def _abort(error_type: str, message: str) -> dict[str, Any]:
        # A script refused because the channel moved or a human took over names that cause, not the
        # check it broke (focus_lost, origin_changed): the caller retries or stops on it.
        moved = _channel_refusal(last["failure"], wrote=last["wrote"])
        if moved is not None:
            return {"ok": False, **moved}
        return {"ok": False, "success": False, "error_type": error_type, "filled_fields": 0,
                "error": scrub_secret_from_text(message, secret)}

    def _script(expression: str) -> Any:
        res = _eval_js_secret(task_id, expression)
        last["failure"] = None if res.get("success") else res
        last["document"] = res.get("document")
        if not res.get("success"):
            return None
        parsed = _parse_json_result(res.get("result"))
        if isinstance(parsed, str):
            parsed = _parse_json_result(parsed)
        return parsed

    # Every keystroke goes to the page session this fill validated, the one its focus checks ran on.
    # If another tool moves the supervisor to a different page session (focus_page, a reconnect), the
    # next keystroke is refused rather than typed into a page the focus check never looked at.
    pin = _fill_pin.get()
    pinned = pin.session if pin is not None else None
    if not pinned:
        return _abort("fill_unverified", "The browser has no attached page to type into; nothing was written.")

    def _insert(text: str, document: Any) -> Optional[dict[str, Any]]:
        # The same write-time admissions every secret script gets (_eval_js_secret): the channel the
        # origin check ran on (a plugin page that took the task during the focus check leaves the CDP
        # session and document as they were), and the screen a human can have taken since.
        if _eval_channel(task_id)[2] is not None:
            return _abort("supervisor_required", _MOVED_WHILE_TYPING)
        taken = _human_lease_refusal(task_id)
        if taken is not None:
            return _abort("human_has_control", taken["error"])
        # Typed only into the document the focus check ran on (``document``): a redirect that
        # committed since is refused by the supervisor.
        last["wrote"] = True
        typed = native(supervisor, lambda: supervisor.insert_text(text, session_id=pinned, document=document))
        if typed.get("ok"):
            return None
        error_type, message = _INSERT_REFUSALS.get(typed.get("code"), ("fill_unverified", ""))
        return _abort(error_type, message or ("The browser refused the trusted input for one field: "
                                              f"{scrub_secret_from_text(str(typed.get('error') or 'input failed'), secret)}"))

    # The page that holds the stamps must still be the bound origin: the supervisor's tab can
    # have navigated between the inspection and the first keystroke.
    origin = _script(build_origin_check_js(page_origin))
    if not isinstance(origin, dict) or origin.get("refused") == "origin_changed":
        found = origin.get("found") if isinstance(origin, dict) else None
        return _abort("origin_changed",
                      f"Refused: the page navigated away from the bound origin ({page_origin}) "
                      f"before the value could be typed (now on {found or 'unknown'}). Nothing was written.")

    filled = 0
    # The password and non-text controls (select, checkbox, radio) go by the JS write.
    if js_fills:
        js_result = _script(build_fill_js(js_fills, expected_origin=page_origin, nonce=nonce))
        # Only a lost answer (eval_failed) can follow a write; every other refusal comes before the script is sent.
        last["wrote"] = last["failure"] is None or last["failure"].get("error_type") == "eval_failed"
        if not isinstance(js_result, dict):
            return _abort("fill_unverified", f"The page did not answer the write. {_READ_FIRST}")
        if js_result.get("refused") == "origin_changed":
            return _abort("origin_changed",
                          f"Refused: the page navigated away from the bound origin ({page_origin}) "
                          f"before the fill could run (now on {js_result.get('found') or 'unknown'}). "
                          "Nothing was written.")
        filled += int(js_result.get("filled", 0) or 0)

    def _type_field(f: dict[str, Any]) -> Optional[dict[str, Any]]:
        """Type one field, read it back, and retype key by key when a mask mangled it.

        Returns ``None`` when the field holds exactly the value we typed, or a finished refusal.
        """
        def _verify() -> Any:
            return _script(build_fill_verify_js([f], nonce=nonce, expected_origin=page_origin, unstamp=False))

        def _holds(checked: Any) -> bool:
            return (isinstance(checked, dict)
                    and int(checked.get("landed", 0) or 0) == 1
                    and not int(checked.get("reverted", 0) or 0))

        def _focused_insert(text: str, *, refocus: bool = True) -> Optional[dict[str, Any]]:
            return _assert_focus(refocus=refocus) or _insert(text, last["document"])

        def _assert_focus(*, refocus: bool = True) -> Optional[dict[str, Any]]:
            focus = _script(build_focus_js([f], nonce, expected_origin=page_origin, refocus=refocus))
            if isinstance(focus, dict) and focus.get("focused") == f["index"]:
                return None
            if isinstance(focus, dict) and focus.get("refused") == "frame_on_page":
                return _abort("frame_on_page", "Refused: a frame appeared on the page before the value could be typed; "
                                               "a frame can take the focus. Nothing further was typed.")
            if isinstance(focus, dict) and focus.get("refused") == "origin_changed":
                return _abort("origin_changed",
                              f"Refused: the page navigated away from the bound origin ({page_origin}) "
                              f"while the value was being typed (now on {focus.get('found') or 'unknown'}). "
                              "Nothing further was typed.")
            tag = focus.get("tag") if isinstance(focus, dict) else None
            found = focus.get("found") if isinstance(focus, dict) else None
            return _abort("focus_lost",
                          f"Refused: focus moved off the target field (tag {tag or 'unknown'}, "
                          f"focus now on {found or 'nothing'}) before the value could be typed. "
                          "Nothing further was typed.")

        aborted = _focused_insert(f["value"])
        if aborted:
            return aborted
        verified = _verify()
        if not isinstance(verified, dict):
            return _abort("fill_unverified",
                          "The page could not be read back after the value was typed; "
                          "treating the fill as failed.")
        if _holds(verified):
            return None

        # A bulk insert lands wrong in a masked field (phone, date, card): the mask drops or
        # reformats characters as they stream in. Clear it and type the value one key at a time,
        # the way a person does, then read it back again.
        # Focus is asserted before EVERY key: a page can move it after the first one, and the rest
        # of the value would land in whatever took it. Only the first key may (re)focus the field.
        _script(build_clear_js([f], nonce, expected_origin=page_origin))
        for position, char in enumerate(str(f["value"])):
            aborted = _focused_insert(char, refocus=position == 0)
            if aborted:
                return aborted
            time.sleep(_TYPE_PER_KEY_DELAY_S)
        verified = _verify()
        if _holds(verified):
            return None
        return _abort("fill_reverted",
                      "The page rejected the value: the field did not hold it after it was "
                      "typed key by key. Nothing is filled.")

    for f in type_fills:
        aborted = _type_field(f)
        if aborted:
            return aborted

    # The document that took every value; None when a JS write missed one (the read-back then says which).
    return {"ok": True, "filled": filled + len(type_fills),
            "document": last["document"] if filled == len(js_fills) else None}


# ``insert_text`` refusals that name a page move, mapped to the cause the fill reports.
_INSERT_REFUSALS = {
    "session_changed": ("supervisor_required", _MOVED_WHILE_TYPING),
    "document_changed": ("page_navigated", "The page navigated after the focus check, before the value could be "
                                           "typed. Nothing further was typed; read the page once it settles."),
}


def _channel_refusal(failure: Optional[dict[str, Any]], *, wrote: bool) -> Optional[dict[str, Any]]:
    """The refusal to report when a failed script names a moved channel or a human takeover, else None.

    A move is reported with fixed text (the browser's own error text stays out of the result), which after a write
    (``wrote``) must not say that nothing was written; a takeover or an ended managed lease with the lease's text,
    which is Hermes's.
    """
    if not failure or failure.get("error_type") not in ("supervisor_required", "human_has_control", "lease_unavailable"):
        return None
    if failure["error_type"] == "supervisor_required" and wrote:
        return {"success": False, "error_type": "fill_unverified", "filled_fields": 0, "error": _MOVED_AFTER_WRITE}
    text = str((_MOVED["error"] if failure["error_type"] == "supervisor_required" else failure.get("error")) or "")
    if wrote and failure["error_type"] == "lease_unavailable":  # its text says to retry
        text = f"{text} {_READ_FIRST}"
    return {"success": False, "error_type": failure["error_type"], "filled_fields": 0, "error": text}


def _typing_channel(task_id: str) -> CDPSupervisor | None:
    """Attaching a managed browser would switch away from a plugin or preview page."""
    page_backend, _session, moved = _eval_channel(task_id)
    if moved is not None or page_backend is not None:
        return None
    try:
        supervisor = _ensure_supervisor(task_id)
    except Exception as exc:  # health: allow BLE001 -- a missing supervisor is not a fill failure
        logger.debug("vault fill: supervisor unavailable for trusted typing (%s)", exc)
        return None
    return supervisor if callable(getattr(supervisor, "insert_text", None)) else None


def _js_write(task_id: str, fills: list[dict[str, Any]], page_origin: str, nonce: str,
              secret: dict[str, str]) -> dict[str, Any]:
    """Write the fields with the JS fill script: every value but a typed login identifier.

    Returns ``{"success": True, "filled": n, "document": <the document that took every value, else None>}`` or a
    refusal dict ready to be serialised: the caller does not have to interpret anything. Every error string is
    scrubbed of the secret before it leaves.
    """
    from agent.vault_login_classifier import build_fill_js
    from agent.vault_store import scrub_secret_from_text

    fill_result = _eval_js_secret(task_id, build_fill_js(fills, expected_origin=page_origin, nonce=nonce))
    if not fill_result.get("success"):
        error_type = str(fill_result.get("error_type") or "eval_failed")
        error = scrub_secret_from_text(str(fill_result.get("error") or "fill failed"), secret)
        # Every other refusal comes before the script is sent; this one is an answer that was lost or cut short.
        return {"success": False, "error_type": error_type,
                "error": f"{error} {_READ_FIRST}" if error_type == "eval_failed" else error}
    parsed = _page_answer(fill_result)
    if isinstance(parsed, dict) and parsed.get("refused") == "field_not_visible":
        return {"success": False, "error_type": "field_not_visible", "filled_fields": 0,
                "error": "The field is not visible on the page. Nothing was written."}
    if isinstance(parsed, dict) and parsed.get("refused") == "origin_changed":
        return {"success": False, "error_type": "origin_changed",
                "error": ("Refused: the page navigated away from the bound origin "
                          f"({page_origin}) before the fill could run "
                          f"(now on {parsed.get('found') or 'unknown'}). Nothing was written.")}
    wrote = int(parsed.get("filled", 0) or 0) if isinstance(parsed, dict) else 0
    if not wrote:
        reason = next((r for r in fill_reasons(parsed, len(fills)) or [] if r != "written"), "unknown")
        return {"success": False, "error_type": "fill_not_written", "filled_fields": 0, "reason": reason,
                "error": "No field accepted the write: nothing was filled on this page. Do not submit; read the form."}
    return {"success": True, "filled": wrote, "document": fill_result.get("document") if wrote == len(fills) else None}


def _read_back(task_id: str, fills: list[dict[str, Any]], nonce: str, page_origin: str,
               document: Optional[int] = None) -> dict[str, Any]:
    """Poll the filled controls until the page has kept every value for ``_FILL_VERIFY_STABLE_S``.

    A miss resets the window; a fill that has not landed in full by ``_FILL_VERIFY_CEILING_S`` is
    reported as reverted, so the longest wait is the ceiling plus one stability window.

    The fill's own count is a claim about the write; this is the claim about the page. A controlled
    input (React/Vue/MUI) reverts a value it did not accept, and a re-rendered field loses its stamp.
    Polling rather than sleeping once: a mask reformat or a late revert writes twice, and the second
    write is the one that matters. Counts only — no value leaves the page. Each poll re-asserts
    ``page_origin`` in the page: a login that submits on input can land on the next page mid-poll.

    ``document`` is the document that took every value (``_js_write``). Once the tab shows another one the site
    submitted by itself: the values were sent, so the answer is a success with ``navigated``, never a revert that
    asks for the same secret again.
    """
    from agent.vault_login_classifier import build_fill_verify_js

    expected = len(fills)
    started = time.monotonic()
    held_since: Optional[float] = None
    landed = 0
    reverted = 0
    while True:
        time.sleep(_FILL_VERIFY_INTERVAL_S)
        verify = _eval_js_secret(task_id, build_fill_verify_js(fills, nonce=nonce, expected_origin=page_origin,
                                                               unstamp=False))
        moved = _channel_refusal(verify, wrote=True)
        if moved is not None:
            return moved
        verified = _parse_json_result(verify.get("result")) if verify.get("success") else None
        if isinstance(verified, str):
            verified = _parse_json_result(verified)
        left = isinstance(verified, dict) and verified.get("refused") == "origin_changed"
        # Another origin is another document too, also while the browser's own navigation event is still on its way.
        if document is not None and (left or verify.get("document") not in (None, document)):
            return {"success": True, "landed": expected, "navigated": True}
        if left:
            return {"success": False, "error_type": "origin_changed", "filled_fields": 0,
                    "error": (f"The page left the bound origin ({page_origin}) before the fill could be read "
                              f"back (now on {verified.get('found') or 'unknown'}); treating it as failed.")}
        if not isinstance(verified, dict):
            return {"success": False, "error_type": "fill_unverified", "filled_fields": 0,
                    "error": "The page could not be read back; treating the fill as failed rather than claiming it landed."}
        landed = int(verified.get("landed", 0) or 0)
        reverted = int(verified.get("reverted", 0) or 0)
        now = time.monotonic()
        if landed < expected:
            held_since = None
            if now - started >= _FILL_VERIFY_CEILING_S:
                break
            continue
        held_since = now if held_since is None else held_since
        if now - held_since >= _FILL_VERIFY_STABLE_S:
            break
    if landed < expected:
        return {"success": False, "error_type": "fill_reverted", "filled_fields": 0,
                "error": (f"The page did not keep the value: {reverted} of {expected} field(s) reverted "
                          "or were re-rendered. Nothing is filled.")}
    return {"success": True, "landed": landed}


def _inspect_fill_controls(task_id: str, nonce: str, kind: str, bind: str = "") -> tuple[list, list, Optional[str]]:
    """``(raw_controls, classified, refusal)`` for this inspection's stamps (and, with ``bind``, its identity
    marks for the new-password writer); nothing secret is involved yet."""
    from agent.vault_login_classifier import (
        ClassifiedLoginControl, LoginControl, build_inspection_js, classify_checkout_control, classify_login_controls,
    )

    inspect = _eval_js(task_id, build_inspection_js(nonce, bind))
    if not inspect.get("success"):
        return [], [], json.dumps(
            {"success": False, "error_type": "inspection_failed",
             "error": f"Could not inspect page inputs: {inspect.get('error', 'eval failed')}"}
        )
    raw_controls = _page_answer(inspect)
    if not isinstance(raw_controls, list):
        return [], [], json.dumps({"success": False, "error_type": "inspection_failed",
                                   "error": "Page input inspection returned no usable controls."})

    controls = [LoginControl.from_dict(raw) for raw in raw_controls if isinstance(raw, dict)]
    if kind == "login":  # list-level: a lone confirm-password step-up field needs its form's other fields
        return raw_controls, classify_login_controls(controls), None
    classified: list[ClassifiedLoginControl] = []
    for control in controls:
        result = classify_checkout_control(control)
        if result is not None:
            classified.append(result)
    return raw_controls, classified, None


def _new_password_page(raw_controls: list) -> bool:
    return any("new-password" in str(r.get("autocomplete") or "").lower().split()
               for r in raw_controls if isinstance(r, dict))


def _no_match_hint(kind: str, raw_controls: list, classified: list) -> str:
    """What to do when no control took the saved item, read from the page's controls (never values)."""
    if kind == "login":
        if _new_password_page(raw_controls):
            return ("The page has a new-password field: for creating an account call fill again with "
                    "purpose=signup; on a choose/reset-a-new-password page (emailed link) of a non-bank account use "
                    "action=reset_password (a new password, saved first); for a change-password form that also asks "
                    "for the old password, ask the user.")
        tokens = {c.token for c in classified}
        if tokens & {"username", "email", "tel"} and "current-password" not in tokens:
            return ("This step asks only for the identifier, and this login has none saved that fits: type it yourself "
                    "with the browser's input tool (ask the user for it), continue, then call fill again on the "
                    "password step.")
    return "Read the form: the right page or step may not be open yet. Do not retry the same fill unchanged."


def _register_redactions(values: Any) -> Optional[str]:
    """Register every secret value for output scrubbing BEFORE it touches the page; a refusal if that fails."""
    from agent.redact import register_vault_redaction_value

    try:
        for value in values:
            register_vault_redaction_value(value)
    except Exception:  # health: allow BLE001 -- without redaction the write must not run: fail closed
        return json.dumps({"success": False, "error_type": "redaction_unavailable",
                           "error": "Secret redaction could not be registered. Nothing was written."})
    return None


def _fill_bound_page(backend: Any, handle: str, meta: Any, page_origin: str, effective_task_id: str,
                     nonce: str, with_identifier: bool = False, purpose: str = "login") -> str:
    """Inspect the page (stamping under ``nonce``), resolve the item's secret and write it; runs inside
    the backend's fill_context after the origin guard passed. ``with_identifier`` also writes the
    login's (non-secret) identifier; a signup / reset write targets the new-password controls alone."""
    from agent.vault_backends import BackendError, UnlockRequired
    from agent.vault_backends.plugin import PluginBackendError
    from agent.vault_login_classifier import LoginControl, select_checkout_fills, select_password_fill_detailed
    from agent.vault_store import ADDRESS_FIELDS
    from tools import browser_vault_signup as signup

    # ── Inspect + classify page controls ────────────────────────────────────
    bind = secrets.token_hex(8)  # never in the DOM: names the identity marks the new-password writer checks
    raw_controls, classified, refusal = _inspect_fill_controls(effective_task_id, nonce, meta.kind, bind)
    if refusal:
        return refusal
    target, refusal = signup.gate(purpose, raw_controls, handle, meta.label, page_origin,
                                  lambda: _current_page_origin(effective_task_id))  # ty: ignore[invalid-argument-type]
    if refusal:
        return refusal

    def no_match() -> str:
        return json.dumps(frames_refusal(effective_task_id, meta) or {
            "success": False, "error_type": "no_matching_field",
            "error": f"No {meta.kind} field on the current page matches the saved item. Nothing was written.",
            "next": _no_match_hint(meta.kind, raw_controls, classified)})

    if not classified and target is None:
        return no_match()
    controls = [LoginControl.from_dict(raw) for raw in raw_controls if isinstance(raw, dict)]
    # Every inspected control's type, classified or not: the identifier fallback picks an
    # unclassified text box, and it is typed like any other text field.
    type_by_index = {control.index: control.type for control in controls}

    # ── Resolve secret and fill (secret never enters any logged string) ─────
    identifier_fill: list[dict[str, Any]] = []
    choice = ""
    try:
        if meta.kind == "login":
            secret = {"password": backend.resolve_password(handle)}
            if target is not None:
                fills = signup.password_fills(target, classified, secret["password"])
            else:
                fills, choice = select_password_fill_detailed(classified, secret["password"], controls)
        else:
            secret = backend.resolve_secret(handle)
            fills = select_checkout_fills(classified, secret, ADDRESS_FIELDS)
    except UnlockRequired:
        return json.dumps({"success": False, "error_type": "unlock_required",
                           "error": f"{backend.display_name} locked again; call browser_vault action=unlock."})
    except (BackendError, PluginBackendError):
        raise  # typed failures carry advice and no secret; the callers' wrappers turn them into results
    except Exception:  # health: allow BLE001 -- an untyped backend error can carry secret bytes: never echoed
        return json.dumps({"success": False, "error_type": "secret_resolution_failed",
                           "error": "Could not resolve the saved item. Nothing was written."})
    if choice in LOGIN_REASONS and not fills:
        return json.dumps({"success": False, "error_type": choice, "error": LOGIN_REASONS[choice],
                           "next": "Read the page: close what should not be open, or ask the user which form it is."})
    # A page with a new-password field and no current one is a sign-up or reset form, not an identifier step.
    if meta.kind == "login" and target is None and with_identifier and (fills or not _new_password_page(raw_controls)):
        identifier_fill = _identifier_fill(classified, raw_controls, fills, str(meta.identifier or ""),
                                           meta.identifier_type)
    password_filled = bool(fills)
    fills = fills + identifier_fill
    if not fills:
        return no_match()

    # Register the secret bytes with the model-egress redaction boundary
    # BEFORE they touch the page: any later browser_* result (including
    # browser_cdp Runtime.evaluate reads) that echoes them is scrubbed.
    # Address values are not secrets.
    refusal = _register_redactions([secret.get("password", "")])
    if refusal:
        return refusal
    if target is not None:
        return signup.with_challenge(effective_task_id, signup.write(
            lambda script: _eval_js_secret(effective_task_id, script), fills, nonce, bind, target,
            backend_name=backend.name, kind=meta.kind, page_origin=page_origin, purpose=purpose))

    # Trusted typing (CDP ``Input.insertText``) types the identifier when the task's CDP supervisor
    # is available: a controlled input (React/Vue/MUI) accepts a trusted input event and rejects a
    # JS value write. ``Input.insertText`` types into whatever holds focus, so the focus is
    # asserted immediately before every single keystroke (build_focus_js) and the value is read
    # back after it. A page backend (plugin browser) has no CDP channel: that path stays on JS.
    supervisor = _typing_channel(effective_task_id)
    trusted = supervisor is not None and _eval_js(effective_task_id, _FRAME_PROBE).get("result") is not True
    # Only a login's identifier is typed: Input.insertText lands wherever focus is when the browser
    # processes it, and a frame inside a closed shadow root (which no page script can see) can take
    # focus after the check. The password and address values go by the guarded JS write,
    # which addresses the stamped control itself.
    type_fills = [f for f in identifier_fill
                  if type_by_index.get(f["index"]) not in (None, "select", "checkbox", "radio")]
    js_fills = [f for f in fills if f not in type_fills]

    if trusted and type_fills:
        typed = _trusted_typing_fill(supervisor, effective_task_id, type_fills, js_fills,
                                     page_origin, nonce, secret)
        if not typed.get("ok"):
            return json.dumps({k: v for k, v in typed.items() if k != "ok"})
        document = typed["document"]
    else:
        written = _js_write(effective_task_id, fills, page_origin, nonce, secret)
        if not written.get("success"):
            return json.dumps(written)
        document = written["document"]

    checked = _read_back(effective_task_id, fills, nonce, page_origin, document)
    if not checked.get("success"):
        return signup.with_challenge(effective_task_id, json.dumps(checked))

    navigated = checked.get("navigated") is True
    out = {"success": True, "filled_fields": int(checked["landed"]), "backend": backend.name,
           "kind": meta.kind, "origin": page_origin, **({"navigated_after_write": True} if navigated else {})}
    if meta.kind == "login":
        # The read-back passed, so every targeted field took its value: the identifier was filled
        # exactly when one was targeted.
        out["identifier_filled"] = bool(identifier_fill)
        out["next"] = _login_next(meta, identifier_filled=bool(identifier_fill), password_filled=password_filled,
                                  navigated=navigated)
        return signup.with_challenge(effective_task_id, json.dumps(out))
    out["fields"] = sorted(f["token"] for f in fills)  # which controls were targeted, never the values
    return json.dumps(out)


def _login_next(meta: Any, *, identifier_filled: bool, password_filled: bool, navigated: bool = False) -> str:
    """The next step after a login fill landed: submit, after typing the identifier when the fill
    found no single box for it (the password field is filled; the username box may still be empty)."""
    if navigated:
        first = "The page moved on by itself after the fill: read it."
    elif not password_filled:
        return "This step asks only for the identifier. Continue, then call fill again on the password step."
    else:
        first = ("Type the identifier into the username field if the form has one, then submit."
                 if meta.identifier and not identifier_filled else "Submit.")
    return (first + " If the site then asks for a verification code, call browser_vault action=enter_code with "
            "this handle" + (" (a code will be generated automatically)." if meta.has_otp else "."))


# ---------------------------------------------------------------------------
# Dispatch + registration
# ---------------------------------------------------------------------------

def _bot_desktop_browser_session(task_id: Optional[str]) -> bool:
    from browser.session import session_for_task, shares_bot_desktop_browser
    return shares_bot_desktop_browser(session_for_task(task_id))


def typed_page_op(fn: Callable[[], str]) -> str:
    """``fn()`` with the vault's typed failures as results: :class:`_PageUnavailable` and a typed manager failure
    (``BackendError``: rate budget, expired token, network, missing item; model-facing advice and no secret). The
    preview paths (``target=preview``, the Desktop key button) skip ``_fenced_page_op`` and use this directly."""
    from agent.vault_backends import BackendError
    try:
        return fn()
    except (_PageUnavailable, BackendError) as exc:
        return json.dumps(exc.result())


def _fenced_page_op(task_id: Optional[str], fn) -> str:
    """Vault operations focus, inspect and fill the page over the supervisor socket, bypassing
    browser_exec; they must honour the Bot Desktop lease like every other page access, or a human
    typing a credential on the taken-over screen could be read or written to.

    One exception: removing an operation's own stamps (``_stamps_removed``) still runs after a
    takeover. It reads and writes no value, moves no focus and fires no event, and the stamps carry
    a per-operation name that nothing else would ever remove."""
    from browser.session import run_fenced, session_for_task

    def op() -> str:
        if _is_managed():  # control confirms the agent still holds the slot before any page read
            _managed_supervisor(task_id or "default", admit=True)
        return fn()

    res = run_fenced(session_for_task(task_id), lambda: {"raw": typed_page_op(op)})
    return res["raw"] if "raw" in res else json.dumps(res)


def _handle_vault(args: dict[str, Any], **kwargs) -> str:
    """Every page-derived field of the result (errors, urls, titles, origins: :func:`_scrub_page_fields`)
    and any raised error get the browser-audience vault scrub; handles, refs and the echoed approval fields
    stay as they are so they remain usable."""
    from agent.redact import redact_sensitive_text

    try:
        out = _handle_vault_inner(args, **kwargs)
    except Exception as exc:  # health: allow BLE001 -- the registry fallback would quote the page text raw
        logger.info("browser_vault %s raised %s", args.get("action"), type(exc).__name__)
        return json.dumps({"success": False, "error_type": "vault_internal_error",
                           "error": redact_sensitive_text(f"{type(exc).__name__}: {exc}", force=True, vault="browser")[:300]})
    try:
        result = json.loads(out)
    except (TypeError, ValueError):
        return out
    if not isinstance(result, dict):
        return out
    log_outcome(args, result)
    scrubbed = _scrub_page_fields(result, redact_sensitive_text)
    return out if scrubbed == result else json.dumps(scrubbed)


_PAGE_FIELDS = ("error", "url", "title", "page", "origin", "receiving")  # page-derived text
# Fields the model must echo back exactly (approve_origins = approval_origins, merchant_origin): masking them
# would refuse every fill on a slot whose card window is still open; they are origins the page already chose.
_ECHO_FIELDS = ("approval_origins", "merchant_origin")


def _page_key(key: Any) -> bool:
    return isinstance(key, str) and key not in _ECHO_FIELDS and (
        key in _PAGE_FIELDS or key.endswith(("_origin", "_origins", "_url")))


def _scrub_page_fields(value: Any, redact: Any, inside: bool = False) -> Any:
    """Browser-audience scrub of every page-derived field of a vault result (errors, urls, titles, origins,
    origin lists and origin-keyed maps, at any depth); handles, refs and ids elsewhere are left as they are so
    they stay usable."""
    if isinstance(value, str):
        return redact(value, force=True, vault="browser") if inside else value
    if isinstance(value, list):
        return [_scrub_page_fields(v, redact, inside) for v in value]
    if isinstance(value, dict):
        return {(redact(k, force=True, vault="browser") if inside and isinstance(k, str) else k):
                _scrub_page_fields(v, redact, inside or _page_key(k)) for k, v in value.items()}
    return value


def _handle_vault_inner(args: dict[str, Any], **kwargs) -> str:
    from tools import browser_vault_account as account
    from tools import browser_vault_letter as letter
    from tools import browser_vault_payment_lock as lock
    from tools.browser_vault_pin import set_pin

    tid = kwargs.get("task_id")
    action = str(args.get("action") or "")
    handle, label = str(args.get("handle") or ""), str(args.get("label") or "")
    if action == "list":
        return browser_vault_list()
    if action == "unlock":
        return browser_vault_unlock(str(args.get("backend") or ""))
    if action == "letter_done":
        return letter.letter_done(handle)
    page_ops = {
        "fill": lambda: browser_vault_fill(handle=handle, task_id=tid,
                                           merchant_origin=str(args.get("merchant_origin") or ""),
                                           purpose=str(args.get("purpose") or "login"),
                                           # card fills only; passed only when given
                                           **{k: args[k] for k in ("cart", "approve_origins", "holder_name", "billing_postal_code")
                                              if k in args}),
        "save_login": lambda: outside_payment_lock(tid, lambda: browser_vault_save_login(label=label, task_id=tid)),
        "reset_password": lambda: outside_payment_lock(tid, lambda: account.reset_password(
            handle, tid, identifier=str(args.get("identifier") or ""), label=label,
            rotate=args.get("rotate") is True, symbols=args.get("symbols") is not False)),
        "enroll_totp": lambda: outside_payment_lock(tid, lambda: account.enroll_totp(handle, tid)),
        "set_pin": lambda: outside_payment_lock(tid, lambda: set_pin(handle, tid, label=label)),
        "enter_code": lambda: outside_payment_lock(tid, lambda: browser_vault_enter_code(
            handle=handle, task_id=tid, code=str(args.get("code") or ""),
            expected_origin=str(args.get("expected_origin") or ""),
            code_source=str(args.get("code_source") or ""), field=str(args.get("field") or ""))),
        "letter_login": lambda: outside_payment_lock(tid, lambda: letter.letter_login(
            handle, task_id=tid, secret_field=str(args.get("secret_field") or ""),
            identifier_field=str(args.get("identifier_field") or ""),
            expected_origin=str(args.get("expected_origin") or ""),
            after_failed_login=args.get("after_failed_login") is True,
            session_expired=args.get("session_expired") is True)),
        "letter_signed_in": lambda: outside_payment_lock(
            tid, lambda: letter.letter_signed_in(handle, task_id=tid)),
        "payment_controls": lambda: lock.surface_action(tid, None),
        "payment_click": lambda: lock.surface_action(
            tid, str(args.get("ref") or ""), args.get("owner_go") is True, args.get("leave_unticked") or ()),
        "payment_done": lambda: lock.done_action(tid, str(args.get("expected_origin") or "")),
        "payment_dialog": lambda: lock.dialog_action(tid, args.get("dialog_id"), args.get("accept")),
        "payment_close": lambda: lock.close_action(tid),
    }
    if action not in page_ops:
        return json.dumps({"success": False, "error_type": "unknown_action",
                           "error": "Unknown action; use list, fill, save_login, "
                                                       "enter_code, unlock, letter_login, letter_signed_in, "
                                                       "letter_done, reset_password, enroll_totp, set_pin, payment_controls, "
                                                       "payment_click, payment_done, payment_dialog or payment_close."})
    target = args.get("target") or "browser"
    if target == "preview":
        if action not in _PREVIEW_ACTIONS:
            return json.dumps({"success": False, "error_type": "invalid_target",
                               "error": f"target=preview supports fill, save_login and enter_code, not {action}. "
                                        "Nothing was read or written."})
        if (refusal := _preview_refusal()) is not None:
            return refusal
        # The in-app browser is not the Bot Desktop browser; its window owns the page and refuses a
        # changed tab or document itself. Never retried on another browser.
        from tools.browser_vault_preview import run_preview_vault
        return run_preview_vault(kwargs.get("preview_callback"), lambda: typed_page_op(page_ops[action]))
    if target != "browser":
        return json.dumps({"success": False, "error_type": "invalid_target",
                           "error": "target must be 'browser' or 'preview'."})
    return _fenced_page_op(tid, page_ops[action])


from agent.redact_vault import for_browser_task
from tools.registry import no_cache_check_fn, registry

registry.register(
    name="browser_vault",
    toolset="browser",
    schema=BROWSER_VAULT_SCHEMA,
    handler=for_browser_task(_handle_vault),
    check_fn=no_cache_check_fn(_check_vault_available),
    emoji="🔐",
)
