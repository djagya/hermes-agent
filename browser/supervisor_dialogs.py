# ty: ignore[missing-attribute]  # dlz: a mixin; the class that composes it provides these attributes
"""Dialog capture + response half of the CDP supervisor.

Two capture paths feed one ``PendingDialog`` queue: native ``Page.javascriptDialogOpening``
events (answered with ``Page.handleJavaScriptDialog``), and the injected *dialog bridge* —
a page script rewriting alert/confirm/prompt into a sync XHR to a magic host we intercept
via the CDP ``Fetch`` domain and answer with ``Fetch.fulfillRequest``. The bridge works on
Browserbase (whose CDP proxy auto-dismisses native dialogs) because the native dialog never fires.
``DialogSupervisionMixin`` relies on state ``CDPSupervisor.__init__`` sets.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import time
import weakref
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional
from urllib.parse import parse_qs, urlparse

# Logger-name parity with the origin module (records must look unchanged).
logger = logging.getLogger("browser.supervisor")


DIALOG_TEXT_WITHHELD = "[dialog text withheld: payment exposure]"


def _redact_supervisor_text(value: str, owner: Any = None) -> str:
    """Redact page-originated text before exposing supervisor snapshots. dlz: the forced secret redactor and
    the raw registered-vault-value scrub always; the payment masking (every 3+ digit run, date-like group and
    amount, and the card values registered for the dialog's own supervisor ``owner``) only while that
    supervisor's slot has payment exposure (:func:`payment_text_exposed` — owner decision 2026-11-11), so an
    ordinary confirmation keeps its invoice number and date while a page that echoes card values in a dialog
    on an exposed slot still cannot pass them on. An exposed slot whose card values this process no longer
    holds (a restart while its mark stays) gets no text at all: the holder name could not be scrubbed."""
    from agent.redact import redact_registered_vault_values, redact_sensitive_text
    from tools.browser_payment_done import payment_text_exposed

    raw = redact_registered_vault_values(
        str(value or "").replace("\ue000", "").replace("\ue001", ""), nondigit_only=True, audience="browser"
    )
    if payment_text_exposed(owner):
        from tools.browser_payment_done import dialog_card_values, redact_dialog_text

        if raw and not dialog_card_values(owner):
            return DIALOG_TEXT_WITHHELD
        return redact_dialog_text(raw, owner)
    return redact_sensitive_text(raw, force=True, vault="browser")


def _trim_ring(events: list, keep: int) -> list:
    """Cap a ring buffer at ``keep`` entries once it overflows to 2x (slack reduces churn)."""
    return events[-keep:] if len(events) > keep * 2 else events


_REDACTED_FIELDS = frozenset({"message", "default_prompt"})


def _dialog_dict(obj: Any, keys: tuple) -> dict[str, Any]:
    """Snapshot dict of ``keys`` with page-originated text fields redacted. dlz: a dialog that opened while a
    card payment locked the slot never shows its text here (payment_done reports a held confirm itself)."""
    if getattr(obj, "opened_locked", False):
        out = {k: "" if k in _REDACTED_FIELDS else getattr(obj, k) for k in keys}
        out["withheld"] = "payment_surface_locked"
        return out
    ref = getattr(obj, "owner", None)
    owner = ref() if callable(ref) else None
    return {k: _redact_supervisor_text(getattr(obj, k), owner) if k in _REDACTED_FIELDS else getattr(obj, k)
            for k in keys}


DIALOG_POLICY_MUST_RESPOND = "must_respond"
DIALOG_POLICY_AUTO_DISMISS = "auto_dismiss"
DIALOG_POLICY_AUTO_ACCEPT = "auto_accept"
_VALID_POLICIES = frozenset(
    {DIALOG_POLICY_MUST_RESPOND, DIALOG_POLICY_AUTO_DISMISS, DIALOG_POLICY_AUTO_ACCEPT}
)
DEFAULT_DIALOG_POLICY = DIALOG_POLICY_MUST_RESPOND
DEFAULT_DIALOG_TIMEOUT_S = 300.0

# Last N closed dialogs kept so agents on backends that auto-dismiss server-side
# (Browserbase) can still observe that a dialog fired.
RECENT_DIALOGS_MAX = 20

# Magic host the bridge XHRs to; intercepted via CDP Fetch before any network
# resolution, so it never has to exist. Keep ASCII + URL-safe (Fetch patterns gate on it).
DIALOG_BRIDGE_HOST = "hermes-dialog-bridge.invalid"
DIALOG_BRIDGE_URL_PATTERN = f"http://{DIALOG_BRIDGE_HOST}/*"

# Injected into every frame via Page.addScriptToEvaluateOnNewDocument. Sync GET with
# query params so the Fetch interceptor never parses a body; unreachable bridge → null
# so the page still sees *some* behavior. onbeforeunload is left native (can't be
# prompted synchronously without racing navigation); the native path still records it.
_DIALOG_BRIDGE_SCRIPT = r"""
(() => {
  if (window.__hermesDialogBridgeInstalled) return;
  window.__hermesDialogBridgeInstalled = true;
  const ENDPOINT = "http://hermes-dialog-bridge.invalid/";
  // dlz: an unanswered bridge request (no interception yet, a failed fulfil) falls back to the browser's own
  // dialog, never to a silent "false": the native path still captures it.
  const nativeAlert = window.alert, nativeConfirm = window.confirm, nativePrompt = window.prompt;
  const FAILED = {};
  function ask(kind, message, defaultPrompt) {
    try {
      const xhr = new XMLHttpRequest();
      const params = new URLSearchParams({
        kind: String(kind || ""),
        message: String(message == null ? "" : message),
        default_prompt: String(defaultPrompt == null ? "" : defaultPrompt),
      });
      xhr.open("GET", ENDPOINT + "?" + params.toString(), false);  // sync
      xhr.send(null);
      if (xhr.status !== 200) return FAILED;
      let parsed;
      try { parsed = JSON.parse(xhr.responseText || ""); } catch (e) { return FAILED; }
      if (!parsed || typeof parsed !== "object") return FAILED;
      if (kind === "alert") return undefined;
      if (kind === "confirm") return Boolean(parsed.accept);
      if (kind === "prompt") {
        if (!parsed.accept) return null;
        return parsed.prompt_text == null ? "" : String(parsed.prompt_text);
      }
      return FAILED;
    } catch (e) {
      return FAILED;
    }
  }
  window.alert   = function(message) {
    if (ask("alert", message, "") === FAILED) return nativeAlert.call(window, message);
  };
  window.confirm = function(message) {
    const r = ask("confirm", message, "");
    return r === FAILED ? nativeConfirm.call(window, message) : Boolean(r);
  };
  window.prompt  = function(message, def) {
    const r = ask("prompt", message, def == null ? "" : def);
    if (r === FAILED) return nativePrompt.call(window, message, def);
    return r === null ? null : String(r);
  };
})();
"""


_BRIDGE_KINDS = frozenset({"alert", "confirm", "prompt", "beforeunload"})


@dataclass
class PendingDialog:
    """A JS dialog currently open on some frame's session."""

    id: str
    type: str  # "alert" | "confirm" | "prompt" | "beforeunload"
    message: str
    default_prompt: str
    opened_at: float
    cdp_session_id: str  # which attached CDP session the dialog fired in
    frame_id: Optional[str] = None
    # Bridge XHR path: respond via Fetch.fulfillRequest, NOT Page.handleJavaScriptDialog.
    bridge_request_id: Optional[str] = None
    # Page URL (or origin) the dialog came from, when CDP reported one; feeds the decider.
    url: str = ""
    # The tab's top-level URL: a cross-origin widget on /checkout raises dialogs from its own URL.
    top_url: str = ""
    # dlz: opened while a card payment locked the slot; its text is never shown to browser_exec.
    opened_locked: bool = False
    # dlz: weak reference to the supervisor that saw it: its text is scrubbed of that slot's card only.
    owner: Any = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _dialog_dict(self, ("id", "type", "message", "default_prompt", "opened_at", "frame_id"))


@dataclass
class DialogRecord:
    """A dialog that was opened and then handled (kept briefly in ``recent_dialogs``)."""

    id: str
    type: str
    message: str
    opened_at: float
    closed_at: float
    closed_by: str  # "agent" | "auto_policy" | "remote" | "watchdog"
    frame_id: Optional[str] = None
    # "accept" / "dismiss" when this side answered it; "" when the page or browser closed it.
    action: str = ""
    url: str = ""
    opened_locked: bool = False
    owner: Any = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        out = _dialog_dict(self, ("id", "type", "message", "opened_at", "closed_at", "closed_by", "frame_id"))
        if self.action:
            out["action"] = self.action
        return out


class DialogSupervisionMixin:
    """Dialog event handling for ``CDPSupervisor`` (all methods run on its loop)."""

    async def _cdp_quiet(self, method: str, params: dict[str, Any], *, session_id: Optional[str],
                         timeout: float, what: str) -> None:
        """Best-effort CDP call: failures are logged at debug and swallowed."""
        try:
            await self._cdp(method, params, session_id=session_id, timeout=timeout)
        except Exception as e:
            logger.debug("%s failed (%s): %s", method, what, e)

    def _payment_locked(self) -> bool:
        """dlz (payment lockdown): while a card payment locks the slot, dialog automation stands down (no tab
        watching, no bridge install, no policy answer) and only :meth:`_lock_answer`'s rules apply. Local
        state only: this runs on the loop and cannot wait for control's status."""
        try:
            from tools.browser_payment_surface import locally_locked

            return locally_locked(self)
        except Exception:  # health: allow BLE001 -- unknown lock state: stand down (fail closed)
            return True

    def _lock_answer(self, dialog: PendingDialog) -> Optional[tuple[bool, str]]:
        """dlz (owner decision 2026-11-11): the answer while a card payment locks the slot, or None to hold it.
        An alert is accepted (OK is its only answer), a prompt dismissed (no text is ever typed), a
        beforeunload accepted only while payment_done closes the payment tab. A confirm (or another
        beforeunload) is held for browser_vault payment_dialog; the watchdog dismisses it if nobody answers,
        so no dialog stalls the page for good."""
        if dialog.type == "alert":
            return True, ""
        if dialog.type == "prompt":
            return False, ""
        closing = getattr(self, "_payment_handover_closing", None)
        if dialog.type == "beforeunload" and closing and dialog.cdp_session_id == closing:
            return True, ""  # only the payment tab payment_done is closing, only during that close
        return None

    async def _install_dialog_bridge(self, session_id: str) -> None:
        """Install the Fetch interceptor and then the dialog-bridge init script on a session. Idempotent at
        the CDP level (Chromium de-dupes identical add-script calls; Fetch.enable replaces prior patterns);
        the final Runtime.evaluate injects into the already-loaded document so existing pages pick up the
        override on reconnect. dlz: interception first, and the overrides only once it is on; cut short at
        any step (cancelled, timed out, locked) a page keeps a consistent state, because an override whose
        request is not answered falls back to the browser's own dialog (see the script)."""
        sid = (session_id or "")[:16]
        if self._payment_locked():  # checked before every step: a claim can land during any await
            return
        try:
            await self._cdp("Fetch.enable", {"patterns": [{"urlPattern": DIALOG_BRIDGE_URL_PATTERN,
                                                           "requestStage": "Request"}],
                                             "handleAuthRequests": False}, session_id=session_id, timeout=5.0)
        except Exception as e:  # health: allow BLE001 -- no interception: leave the native dialogs alone
            logger.debug("Fetch.enable failed (dialog bridge sid=%s): %s", sid, e)
            return
        steps = (
            ("Page.addScriptToEvaluateOnNewDocument", {"source": _DIALOG_BRIDGE_SCRIPT, "runImmediately": True},
             5.0, f"dialog bridge sid={sid}"),
            ("Runtime.evaluate", {"expression": _DIALOG_BRIDGE_SCRIPT, "returnByValue": True},
             3.0, f"dialog bridge inject sid={sid}"),
        )
        for method, params, timeout, what in steps:
            if self._payment_locked():
                return
            await self._cdp_quiet(method, params, session_id=session_id, timeout=timeout, what=what)

    # ── Capture ──────────────────────────────────────────────────────────────

    async def _on_dialog_opening(self, params: dict[str, Any], session_id: Optional[str]) -> None:
        self._admit_dialog(
            type=str(params.get("type") or ""), message=str(params.get("message") or ""),
            default_prompt=str(params.get("defaultPrompt") or ""), session_id=session_id, frame_id=params.get("frameId"),
            url=str(params.get("url") or ""),
        )

    async def _on_fetch_paused(self, params: dict[str, Any], session_id: Optional[str]) -> None:
        """Bridge XHR captured mid-flight — materialize as a pending dialog. The page's JS
        thread is blocked on the XHR until we Fetch.fulfillRequest (agent or watchdog);
        requests for other hosts are forwarded unchanged."""
        url = str(params.get("request", {}).get("url") or "")
        request_id = params.get("requestId")
        if not request_id:
            return
        if DIALOG_BRIDGE_HOST not in url:
            await self._cdp_quiet("Fetch.continueRequest", {"requestId": request_id},
                                  session_id=session_id, timeout=3.0, what="passthrough")
            return
        q = {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}
        kind = q.get("kind") or "alert"
        if kind not in _BRIDGE_KINDS:  # dlz: page-controlled; only the dialog types the bridge script sends
            await self._cdp_quiet("Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByClient"},
                                  session_id=session_id, timeout=3.0, what="bridge kind refused")
            return
        headers = params.get("request", {}).get("headers") or {}
        referer = next((str(v) for k, v in headers.items() if str(k).lower() in {"referer", "origin"}), "")
        self._admit_dialog(
            type=kind, message=q.get("message", ""), default_prompt=q.get("default_prompt", ""),
            session_id=session_id, frame_id=params.get("frameId"), bridge_request_id=str(request_id), url=referer,
        )

    def _dialog_page_url(self, frame_id: Optional[str], hint: str) -> str:
        """Best URL for the dialog's frame: the tracked frame's URL, else the event's hint."""
        with self._state_lock:
            frame = self._frames.get(frame_id) if frame_id else None
        return (frame.url if frame is not None and frame.url else "") or hint

    def _decide_dialog(self, dialog: PendingDialog) -> Optional[tuple[bool, str]]:
        """``(accept, prompt_text)`` to answer at once, or None to hold it for the agent.

        A ``dialog_decider`` set on the supervisor (managed browser_exec) answers
        ``"accept"`` / ``"dismiss"`` / ``"hold"``; None or a failing decider falls
        back to ``dialog_policy``. A decider that raises never auto-accepts.
        """
        decider = getattr(self, "dialog_decider", None)
        if decider is not None:
            try:
                verdict = decider(dialog)
            except Exception as e:  # health: allow BLE001 -- a broken decider must hold, never accept
                logger.debug("dialog decider failed for %s: %s", dialog.id, e)
                verdict = "hold"
            if verdict == "accept":
                return True, dialog.default_prompt
            if verdict == "dismiss":
                return False, ""
            if verdict == "hold":
                return None
        return {DIALOG_POLICY_AUTO_DISMISS: (False, ""), DIALOG_POLICY_AUTO_ACCEPT: (True, dialog.default_prompt)}.get(
            self.dialog_policy
        )

    def _dialog_top_url(self, session_id: Optional[str]) -> str:
        """Top-level URL of the tab the dialog's session belongs to (best effort, "" when unknown)."""
        tabs = self._dialog_tabs()
        for target, sid in tabs.items():
            if sid and sid == session_id:
                return self._dialog_tab_urls().get(target, "")
        with self._state_lock:
            tops = [f for f in self._frames.values() if not f.parent_frame_id and not f.is_oopif and f.url]
        return tops[0].url if tops else ""

    def _admit_dialog(self, *, type: str, message: str, default_prompt: str, session_id: Optional[str],
                      frame_id: Optional[str], bridge_request_id: Optional[str] = None, url: str = "") -> None:
        """Create the dialog and apply the policy: auto-respond, or queue + arm the watchdog.
        Auto policies archive FIRST (tagged ``auto_policy``) so the ``closed`` event that
        follows our own response isn't re-archived as ``remote``."""
        self._dialog_seq += 1
        dialog = PendingDialog(
            id=f"d-{self._dialog_seq}", type=type, message=message, default_prompt=default_prompt,
            opened_at=time.time(), cdp_session_id=session_id or self._page_session_id or "",
            frame_id=frame_id, bridge_request_id=bridge_request_id, url=self._dialog_page_url(frame_id, url),
            top_url=self._dialog_top_url(session_id), owner=weakref.ref(self),
        )
        locked = self._payment_locked()
        dialog.opened_locked = locked
        auto = self._lock_answer(dialog) if locked else self._decide_dialog(dialog)
        if auto is not None:
            with self._state_lock:
                self._archive_dialog_locked(dialog, "auto_policy", action="accept" if auto[0] else "dismiss")
            asyncio.create_task(self._respond_quiet(dialog, accept=auto[0], prompt_text=auto[1]))
            return
        with self._state_lock:
            self._pending_dialogs[dialog.id] = dialog
        self._arm_dialog_watchdog(dialog.id)

    def _arm_dialog_watchdog(self, dialog_id: str) -> None:
        self._dialog_watchdogs[dialog_id] = asyncio.get_running_loop().call_later(
            self.dialog_timeout_s,
            lambda: asyncio.create_task(self._dialog_timeout_expired(dialog_id)),
        )

    # ── Responding ───────────────────────────────────────────────────────────

    async def _respond(self, dialog: PendingDialog, *, accept: bool, prompt_text: Optional[str]) -> None:
        """Bridge-fulfill for XHR-captured dialogs (swallows failures so the page
        unblocks), else native CDP — ``promptText`` only for prompt dialogs when
        given; raises on CDP failure."""
        session_id = dialog.cdp_session_id or None
        if dialog.bridge_request_id:
            body = json.dumps({"accept": bool(accept), "dialog_id": dialog.id,
                               "prompt_text": (prompt_text or "") if dialog.type == "prompt" else ""}).encode()
            await self._cdp_quiet(
                "Fetch.fulfillRequest",
                {"requestId": dialog.bridge_request_id, "responseCode": 200,
                 "responseHeaders": [{"name": "Content-Type", "value": "application/json"},
                                     {"name": "Access-Control-Allow-Origin", "value": "*"}],
                 "body": base64.b64encode(body).decode()},
                session_id=session_id, timeout=5.0, what=f"bridge fulfill {dialog.id}",
            )
            return
        params: dict[str, Any] = {"accept": accept}
        if prompt_text is not None and dialog.type == "prompt":
            params["promptText"] = prompt_text
        await self._cdp("Page.handleJavaScriptDialog", params, session_id=session_id, timeout=5.0)

    async def _respond_quiet(self, dialog: PendingDialog, *, accept: bool, prompt_text: Optional[str],
                             watchdog: bool = False) -> None:
        """Auto-policy / watchdog response (already archived by the caller); failures logged only. dlz: the
        lock's rules are applied again here, at dispatch: a slot locked since the answer was decided gets the
        lock's answer, or the dialog goes back to pending (a watchdog dismiss always goes through)."""
        if not watchdog and self._payment_locked():
            locked_answer = self._lock_answer(dialog)
            if locked_answer is None:
                with self._state_lock:
                    self._recent_dialogs = [r for r in self._recent_dialogs if r.id != dialog.id]
                    self._pending_dialogs[dialog.id] = dialog
                self._arm_dialog_watchdog(dialog.id)
                return
            accept, prompt_text = locked_answer
        try:
            await self._respond(dialog, accept=accept, prompt_text=prompt_text)
        except Exception as e:
            logger.debug("auto response failed for %s: %s", dialog.id, e)

    async def _handle_dialog_cdp(self, dialog: PendingDialog, *, accept: bool, prompt_text: str) -> None:
        """Agent response path. dlz: the dialog is consumed (and its watchdog cancelled) BEFORE the answer is
        sent, and stays consumed if sending fails (a CDP error usually means it already closed). Only the
        caller that consumed it answers: the agent and the watchdog never both do."""
        if not self._retire_dialog(dialog.id, "agent", action="accept" if accept else "dismiss"):
            raise RuntimeError(f"dialog {dialog.id} is no longer pending (already answered or closed)")
        await self._respond(dialog, accept=accept, prompt_text=prompt_text)

    async def _dialog_timeout_expired(self, dialog_id: str) -> None:
        with self._state_lock:
            dialog = self._pending_dialogs.get(dialog_id)
        if dialog is None:
            return
        # dlz: also while a card payment locks the slot: a dismiss reveals nothing and cancels safely, and no
        # dialog may stall the page for good.
        logger.warning("CDP supervisor %s: dialog %s (%s) auto-dismissed after %ss timeout",
                       self.task_id, dialog_id, dialog.type, self.dialog_timeout_s)
        # Archive with watchdog tag BEFORE unblocking the page; answer only if this side consumed it.
        if not self._retire_dialog(dialog_id, "watchdog", action="dismiss"):
            return
        await self._respond_quiet(dialog, accept=False, prompt_text=None, watchdog=True)

    # ── Bookkeeping ──────────────────────────────────────────────────────────

    def _retire_dialog(self, dialog_id: str, closed_by: str, *, action: str = "") -> bool:
        """Remove a pending dialog (archiving it with ``closed_by``) and cancel its watchdog. True only for
        the one caller that removed it."""
        with self._state_lock:
            dialog = self._pending_dialogs.pop(dialog_id, None)
            if dialog is not None:
                self._archive_dialog_locked(dialog, closed_by, action=action)
        handle = self._dialog_watchdogs.pop(dialog_id, None)
        if handle is not None:
            handle.cancel()
        return dialog is not None

    def _retire_session_dialogs(self, session_id: Optional[str]) -> None:
        """dlz: a closed tab's held dialogs go with it (nobody may answer a dialog of a page that is gone)."""
        if not session_id:
            return
        with self._state_lock:
            gone = [d.id for d in self._pending_dialogs.values() if d.cdp_session_id == session_id]
        for dialog_id in gone:
            self._retire_dialog(dialog_id, "remote")

    def _archive_dialog_locked(self, dialog: PendingDialog, closed_by: str, *, action: str = "") -> None:
        """Move a pending dialog to the recent_dialogs ring buffer. Must hold state_lock."""
        record = DialogRecord(id=dialog.id, type=dialog.type, message=dialog.message, opened_at=dialog.opened_at,
                              closed_at=time.time(), closed_by=closed_by, frame_id=dialog.frame_id,
                              action=action, url=dialog.url, opened_locked=dialog.opened_locked,
                              owner=dialog.owner)
        self._recent_dialogs = _trim_ring([*self._recent_dialogs, record], RECENT_DIALOGS_MAX)

    async def _on_dialog_closed(self, params: dict[str, Any], session_id: Optional[str]) -> None:
        # ``Page.javascriptDialogClosed`` carries only ``result``/``userInput``: match by
        # session id and clear the oldest native dialog on it (the JS thread blocks while
        # a dialog is up, so at most one is in flight). Bridge dialogs resolve via Fetch.
        with self._state_lock:
            candidate = next((d.id for d in self._pending_dialogs.values()
                              if d.cdp_session_id == session_id and d.bridge_request_id is None), None)
        if candidate:
            self._retire_dialog(candidate, "remote")

    # ── Other tabs (managed browser_exec) ───────────────────────────────────
    # The supervisor's own page session is one tab; browser_exec can drive any
    # tab of its leased browser (new_tab, switch_tab). ``watch_dialog_tabs``
    # attaches every other page target for dialog capture only: frame/target
    # events from those sessions are ignored (``_dialog_tab_event_ignored``) so
    # the frame tree and payment inspection still describe the main page.

    def _dialog_tabs(self) -> dict[str, str]:
        """target id -> session id ("" while the attach is in flight: reserves the target)."""
        tabs = getattr(self, "_dialog_tab_sessions", None)
        if tabs is None:
            tabs = self._dialog_tab_sessions = {}
        return tabs

    def _dialog_tab_urls(self) -> dict[str, str]:
        urls = getattr(self, "_dialog_tab_url_map", None)
        if urls is None:
            urls = self._dialog_tab_url_map = {}
        return urls

    def _reset_dialog_tabs(self) -> None:
        """A new connection: every per-tab session died with the old socket."""
        self._dialog_tabs().clear()
        self._dialog_tab_urls().clear()

    def _dialog_tab_event_ignored(self, method: str, params: dict[str, Any], session_id: Optional[str]) -> bool:
        tabs = self._dialog_tabs()
        if method == "Target.attachedToTarget":
            # Flattened attach announces the session before the attach reply resumes _watch_tab:
            # bind it now so none of the tab's frame events reach the main page's frame tree.
            target = str((params.get("targetInfo") or {}).get("targetId") or "")
            if target in tabs and not tabs[target]:
                tabs[target] = str(params.get("sessionId") or "")
                return True
            return False
        if method == "Target.detachedFromTarget":
            sid = params.get("sessionId")
            for target, tab_sid in list(tabs.items()):
                if tab_sid and tab_sid == sid:
                    tabs.pop(target, None)
                    self._dialog_tab_urls().pop(target, None)
                    self._retire_session_dialogs(sid)
                    return True
            return False
        if method == "Target.targetInfoChanged":
            info = params.get("targetInfo") or {}
            target = str(info.get("targetId") or "")
            if target in tabs:
                self._dialog_tab_urls()[target] = str(info.get("url") or "")
            return False
        if method == "Target.targetCreated":
            return False
        if not session_id or session_id not in tabs.values():
            return False
        return method not in {"Page.javascriptDialogOpening", "Page.javascriptDialogClosed", "Fetch.requestPaused"}

    async def _watch_tab(self, target_id: str, url: str = "") -> None:
        tabs = self._dialog_tabs()
        if not target_id or target_id in tabs or target_id == getattr(self, "_main_page_target", None):
            return
        if self._payment_locked():  # no attach (a session-scoped native connection) on a locked slot
            return
        tabs[target_id] = ""  # reserved before the await: a concurrent caller sees it and returns
        if url:
            self._dialog_tab_urls()[target_id] = url
        try:
            attach = await self._cdp("Target.attachToTarget", {"targetId": target_id, "flatten": True}, timeout=3.0)
            sid = attach["result"]["sessionId"]
        except Exception as e:  # health: allow BLE001 -- a closed or hung tab is skipped; the others stay watched
            logger.debug("dialog tab attach failed for %s: %s", target_id[:12], e)
            if not tabs.get(target_id):
                tabs.pop(target_id, None)
            return
        if self._payment_locked():  # locked while the attach was in flight: no session work, let it go
            tabs.pop(target_id, None)
            await self._cdp_quiet("Target.detachFromTarget", {"sessionId": sid}, session_id=None, timeout=3.0,
                                  what="dialog tab")
            return
        tabs[target_id] = sid
        await self._cdp_quiet("Page.enable", {}, session_id=sid, timeout=3.0, what="dialog tab")
        await self._install_dialog_bridge(sid)

    async def _watch_dialog_tabs(self) -> int:
        if self._payment_locked():
            return len(self._dialog_tabs())
        await self._cdp_quiet("Target.setDiscoverTargets", {"discover": True}, session_id=None,
                              timeout=3.0, what="dialog tab discovery")
        self._watch_new_tabs = True
        targets = (await self._cdp("Target.getTargets", timeout=3.0)).get("result", {}).get("targetInfos", [])
        for target in targets:
            if target.get("type") == "page":
                await self._watch_tab(str(target.get("targetId") or ""), str(target.get("url") or ""))
        return len(self._dialog_tabs())

    async def _rewatch_dialog_tabs(self) -> None:
        """After a reconnect: discovery and the per-tab sessions died with the socket; restore them."""
        if not getattr(self, "_watch_new_tabs", False):
            return
        try:
            await self._watch_dialog_tabs()
        except Exception as e:  # health: allow BLE001 -- best effort; the next browser_exec re-arms
            logger.debug("dialog tab re-watch failed: %s", e)

    def watch_dialog_tabs(self, timeout: float = 8.0) -> int:
        """Capture dialogs on every tab of this browser, now and as tabs open. Sync bridge;
        returns the number of extra tabs watched, -1 when the loop is not available."""
        loop = getattr(self, "_loop", None)
        if loop is None or not loop.is_running():
            return -1
        try:
            return int(asyncio.run_coroutine_threadsafe(self._watch_dialog_tabs(), loop).result(timeout=timeout))
        except Exception as e:  # health: allow BLE001 -- best effort; the main page keeps its bridge
            logger.debug("watch_dialog_tabs failed: %s", e)
            return -1

    async def _on_target_created(self, params: dict[str, Any], session_id: Optional[str]) -> None:
        info = params.get("targetInfo") or {}
        if getattr(self, "_watch_new_tabs", False) and info.get("type") == "page":
            # Off the reader: _watch_tab awaits replies only the reader can deliver. _watch_tab
            # swallows its own failures; the set keeps the task referenced until it finishes.
            tasks = self.__dict__.setdefault("_dialog_tab_tasks", set())
            task = asyncio.create_task(self._watch_tab(str(info.get("targetId") or ""), str(info.get("url") or "")))
            tasks.add(task)
            task.add_done_callback(tasks.discard)

    # CDP event → handler(self, params, session_id); merged into CDPSupervisor._EVENT_HANDLERS.
    EVENT_HANDLERS: dict[str, Callable[..., Any]] = {
        "Page.javascriptDialogOpening": _on_dialog_opening,
        "Page.javascriptDialogClosed": _on_dialog_closed,
        "Fetch.requestPaused": _on_fetch_paused,
        "Target.targetCreated": _on_target_created,
    }
