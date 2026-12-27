"""``browser_vault`` while a card payment locks the browser: the fence every other page operation runs behind, and
the native actions that still work on the locked payment tab (managed browser only)."""

from __future__ import annotations

import contextvars
import json
from typing import Any, Callable, Optional


def lock_refusal(task_id: Optional[str]) -> Optional[str]:
    """``payment_surface_locked`` for a non-card page operation while a card payment locks the task's slot. Only the
    native payment actions (card fill, payment_controls / payment_click, payment_done) work on a locked slot; a slot
    this process never attached a supervisor to holds no claim."""
    from browser.supervisor import SUPERVISOR_REGISTRY
    from tools.browser_payment_surface import vault_lock_refusal

    supervisor = SUPERVISOR_REGISTRY.get(task_id or "default")
    # An unknown lock state with no claim or lock of this process is browser_connection_unavailable.
    refused = vault_lock_refusal(supervisor) if supervisor is not None else None
    return json.dumps(refused) if refused else None


# The fence of the non-card page operation running in this context, if any.
_fence: contextvars.ContextVar[Optional[dict[str, Any]]] = contextvars.ContextVar("vault_payment_fence", default=None)


def outside_payment_lock(task_id: Optional[str], op: Callable[[], str]) -> str:
    """Run a non-card page operation only while no card payment locks the slot. Every read or write it dispatches
    (:func:`native`) is fenced again right before it goes out, so a claim during a user prompt (enter_code waits for
    the code) stops the next write; the whole payload (success or error) is withheld when a claim happened while the
    operation ran. Human waits never hold the claim lock."""
    from browser.supervisor import SUPERVISOR_REGISTRY
    from tools import browser_payment_surface as pay

    refused = lock_refusal(task_id)
    if refused:
        return refused
    supervisor = SUPERVISOR_REGISTRY.get(task_id or "default")
    fence = {"sup": supervisor, "before": pay.epoch(supervisor) if supervisor is not None else 0, "refused": None}
    token = _fence.set(fence)
    try:
        out = op()
    finally:
        _fence.reset(token)
    if fence["refused"] is not None:
        return json.dumps(fence["refused"])
    if fence["sup"] is not None and pay.epoch(fence["sup"]) != fence["before"]:
        return json.dumps(pay.locked_withheld())
    return out


def native(supervisor: Any, call: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    """One dispatch (evaluate, focus, keystroke) on the supervisor socket. Inside a fenced non-card operation it
    goes out only under the claim lock, with the slot unlocked and no claim since the operation started (a
    different supervisor than the one first seen refuses too); a refusal dispatches nothing."""
    fence = _fence.get()
    if fence is None:
        return call()
    from tools import browser_payment_surface as pay

    if fence["refused"] is not None:
        return {"ok": False, "error": pay.LOCKED}
    if fence["sup"] is None:
        fence["sup"], fence["before"] = supervisor, pay.epoch(supervisor)
    if fence["sup"] is not supervisor:
        fence["refused"] = pay.locked_withheld()
        return {"ok": False, "error": pay.LOCKED}
    state, out = pay.fenced_dispatch(supervisor, fence["before"], call)
    if state != "ok":
        fence["refused"] = out
        return {"ok": False, "error": pay.LOCKED}
    return out


def _payment_supervisor(task_id: Optional[str], *, admit: bool = False) -> Any:
    """The managed browser's supervisor, or None outside the managed browser, which alone protects card frames."""
    from tools import browser_vault_tool as vault

    return vault._managed_supervisor(task_id or "default", admit=admit) if vault._is_managed() else None


_NO_PAYMENT_LOCK = json.dumps({
    "success": False, "error_type": "payment_surface_none",
    "error": "Only the managed browser protects and locks a card payment; use the browser tools as usual."})


def surface_action(task_id: Optional[str], ref: Optional[str], owner_go: bool = False, leave: Any = ()) -> str:
    """List the locked tab's controls (``ref`` None) or make one trusted click on a listed one."""
    from tools import browser_payment_surface as surface

    supervisor = _payment_supervisor(task_id)
    if supervisor is None:
        return _NO_PAYMENT_LOCK
    if ref is None:
        return json.dumps(surface.payment_controls(supervisor))
    return json.dumps(surface.payment_click(supervisor, ref, owner_go=owner_go, leave=leave))


def dialog_action(task_id: Optional[str], dialog_id: Any, accept: Any) -> str:
    """One native answer to a confirm the payment lock holds."""
    from tools.browser_payment_done import payment_dialog

    supervisor = _payment_supervisor(task_id)
    return json.dumps(payment_dialog(supervisor, dialog_id, accept)) if supervisor is not None else _NO_PAYMENT_LOCK


def done_action(task_id: Optional[str], expected_origin: str) -> str:
    """The native confirmation handover after Pay."""
    from tools import browser_payment_surface as surface
    from tools.browser_payment_done import payment_done

    supervisor = _payment_supervisor(task_id)
    if supervisor is None:
        return _NO_PAYMENT_LOCK
    presses = surface.presses_in_lock(supervisor)  # read before the call: a done that ends the lock forgets it
    return json.dumps({**payment_done(supervisor, expected_origin), "presses_in_lock": presses})


def close_action(task_id: Optional[str]) -> str:
    """Close the locked payment tab(s) natively, no confirmation; control confirms this task's lease first."""
    from tools.browser_payment_done import payment_close

    supervisor = _payment_supervisor(task_id, admit=True)
    return json.dumps(payment_close(supervisor)) if supervisor is not None else _NO_PAYMENT_LOCK
