"""Whether a Pay press reached its control (pay-press-receipt): a listener armed in the controls' isolated world right
before the press records one trusted click on the control at the point the press aimed at, and is read right after it.

Only a seen receipt keeps the answer "Pay pressed"; any other receipt (not seen, the listener not armed, the read
failed or ran out) answers that it is unclear whether Pay was pressed, unless the press's own evidence proves it
landed: a payment detected, or a confirm its page opened after the press (a dialog blocks the page's script, so the
read cannot run while it is open). A page that stops the click's propagation
before it reaches the control's root reads as not seen, so the answer never says the press missed and never invites a
retry. The receipt never refuses a press and never presses: it can only make the answer more cautious."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Optional

from tools.browser_payment_point import _AIM

logger = logging.getLogger(__name__)

SEEN, NOT_SEEN, NOT_ARMED, READ_FAILED, TIMED_OUT = "seen", "not_seen", "not_armed", "read_failed", "timed_out"
UNCLEAR = "payment_click_uncertain"
UNCLEAR_TEXT = ("unclear whether Pay was pressed: do not press again, check the order and tell Danil; once it is "
                "checked, call browser_vault payment_done to see where the payment tab ended up")
_NEAR_PX = 4  # how far (CSS px of the control's document) the click may land from the aimed point
_WAIT_S = 1.0  # the longest the read waits for the click after the release
_POLL_S = 0.05

# On the control, right before the press: a capture listener on the control's root (its document, or the shadow root
# it sits in, so a closed shadow root still shows the real target) that records a trusted click on the control or
# inside it within _NEAR_PX of the point a click on it lands (``_AIM``, the point the press aimed at).
_ARM = ("function(){ const el = this, root = el.getRootNode(), a = (" + _AIM + r""").call(el);
  const r = {seen: false};
  if (!a) return null;
  const on = e => { if (e.isTrusted && el.contains(e.target) && Math.abs(e.clientX - a.x) <= __NEAR__
                         && Math.abs(e.clientY - a.y) <= __NEAR__) r.seen = true; };
  root.addEventListener('click', on, true);
  r.off = () => root.removeEventListener('click', on, true);
  return r; }""").replace("__NEAR__", str(_NEAR_PX))
_READ = "function(){ return this.seen === true; }"
_OFF = "function(){ this.off(); }"


def uncertain() -> dict:
    """A press that may have landed: the click was being sent when the action failed or ran out of time."""
    return {"success": False, "error_type": UNCLEAR, "error": (
        "Outcome uncertain: a press may have landed (the click was being sent when the action failed or ran out of "
        "time). Do NOT click again or retry; call browser_vault payment_done to see where the payment tab ended up, "
        "or ask the user whether the purchase went through.")}


def answer(outcome: dict, receipt: str, dialog: bool = False) -> dict:
    """The answer of a Pay-like press from what the press path answered (``outcome``: a refusal before the dispatch,
    nothing pressed, or the answer that Pay was pressed) and the receipt read after it. A refusal stands as it is; the
    pressed answer stands on a ``SEEN`` receipt, a detected payment, or ``dialog`` (a confirm held after the press,
    ``dialog_since``); any other receipt answers that it is unclear whether Pay was pressed, with what the press
    found (``payment_detected``, ``opened_windows``, ``effect``)."""
    # a dialog proves the press only when the page could not answer the read (a confirm from the Pay handler blocks
    # it); a page that answered and saw no matching click (NOT_SEEN) is not proven by a confirm opening later
    proven = dialog and receipt != NOT_SEEN
    if outcome.get("success") is not True or receipt == SEEN or proven or outcome.get("payment_detected") is True:
        return outcome
    found = {k: outcome[k] for k in ("payment_detected", "opened_windows", "effect") if outcome.get(k) is not None}
    return {"success": False, "error_type": UNCLEAR, "error": UNCLEAR_TEXT, **found}


def dialog_since(sup: Any, page_sid: str, since: float) -> bool:
    """A confirm (or beforeunload) held on the payment tab (its page session or one of its frames' sessions) that
    opened at or after ``since`` (``time.time()`` before the press): proof the click reached the page's handler."""
    from tools.browser_payment_done import _held_dialogs

    with sup._state_lock:
        sessions = {page_sid} | {f.cdp_session_id for f in getattr(sup, "_frames", {}).values() if f.cdp_session_id}
    return any(getattr(d, "cdp_session_id", None) in sessions and d.opened_at >= since for d in _held_dialogs(sup))


async def arm(sup: Any, sid: str, element: str) -> Optional[str]:
    """The armed receipt's object id in the controls' world, or None (not armed: the press still goes on)."""
    try:
        reply = (await sup._cdp("Runtime.callFunctionOn", {"objectId": element, "functionDeclaration": _ARM,
                                                           "returnByValue": False}, session_id=sid))["result"]
        res = reply.get("result")
    except Exception:  # health: allow BLE001 -- not armed: the answer is unclear, the press is not refused
        return None
    if reply.get("exceptionDetails") or not isinstance(res, dict):  # a thrown in-page Error is a reply, not a raise
        return None
    return res.get("objectId") or None


async def read(sup: Any, sid: str, receipt: Optional[str], *, now=time.monotonic, sleep=asyncio.sleep) -> str:
    """After the release: ``SEEN`` once the armed listener recorded the click, ``NOT_SEEN`` when it has not within
    ``_WAIT_S``, ``TIMED_OUT`` when a read ran out, ``READ_FAILED`` when one failed, ``NOT_ARMED`` without a receipt."""
    if receipt is None:
        return NOT_ARMED
    until = now() + _WAIT_S
    while (left := until - now()) > 0:
        try:
            res = (await sup._cdp("Runtime.callFunctionOn", {"objectId": receipt, "functionDeclaration": _READ,
                                                             "returnByValue": True}, session_id=sid,
                                  timeout=left))["result"]["result"]
        except TimeoutError:
            return TIMED_OUT
        except Exception:  # health: allow BLE001 -- unread: unclear, never "missed"
            return READ_FAILED
        if res.get("value") is True:
            return SEEN
        await sleep(min(_POLL_S, left))
    return NOT_SEEN


async def disarm(sup: Any, sid: str, receipt: str) -> None:
    """The listener removed and its object released (pressed or not)."""
    try:
        await sup._cdp("Runtime.callFunctionOn", {"objectId": receipt, "functionDeclaration": _OFF,
                                                  "returnByValue": True}, session_id=sid, timeout=1.0)
    except Exception as exc:  # health: allow BLE001 -- a navigation already dropped the listener with its world
        logger.info("payment_click: receipt not disarmed (%s)", type(exc).__name__)
    await sup._release_payment_object(sid, receipt)
