"""Persistent CDP supervisor for browser dialog + frame detection.

One ``CDPSupervisor`` per Hermes ``task_id`` with a reachable CDP endpoint: one
persistent WebSocket, ``Page`` / ``Runtime`` / ``Target`` events on every attached
session (top page + auto-attached OOPIF / worker targets), pending dialogs + frame
tree exposed via a thread-safe snapshot. Not in the tool schema — output reaches the
agent via ``browser_dialog``. Dialog capture and frame tracking
are mixins (``browser_supervisor_dialogs`` / ``browser_supervisor_frames``).
Design spec: ``apps/docs/content/en/developer-guide/browser-supervisor.md``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple, TYPE_CHECKING

from browser.supervisor_dialogs import (
    DEFAULT_DIALOG_POLICY, DEFAULT_DIALOG_TIMEOUT_S, RECENT_DIALOGS_MAX, _VALID_POLICIES, DialogRecord,
    DialogSupervisionMixin, PendingDialog,
)
from browser.supervisor_frames import FrameInfo, FrameTrackingMixin
from hermes_constants import hermes_home_key
from tools.browser_supervisor_payment import PaymentSupervisionMixin

# ``websockets`` costs ~22 ms at import and is only needed once a supervisor connects.
if TYPE_CHECKING:
    from websockets.asyncio.client import ClientConnection

    from browser.supervisor_capture import CapturedCDP

logger = logging.getLogger(__name__)
_transport_logger = logging.getLogger("hermes.cdp.transport")
# WebSocket DEBUG frame logs include secret-bearing CDP payloads before the
# general log redactor can see complete values. Never emit wire payloads.
_transport_logger.setLevel(logging.WARNING)

# Browserbase can transiently drop a CDP socket while a short-lived client
# reconnects.  A locally owned browser endpoint, however, is gone for good
# once its process exits; leave enough room for the former without leaking a
# supervisor thread and warnings forever for the latter.
MAX_POST_ATTACH_RECONNECT_FAILURES = 5
# dlz (r2 P5): a socket serving a payment lock status-only polls control this often, and redials no faster
PAYMENT_RECOVERY_POLL_S = 3.0
# A persistent browser accumulates tabs whose renderer crashed: they stay in Target.getTargets, but
# Page.enable / Runtime.evaluate never answer. Bound each page attach so one such tab is skipped,
# and keep the initial-attach tries inside start()'s 15 s budget.
PAGE_ATTACH_TIMEOUT_S = 4.0
INITIAL_ATTACH_TRIES = 2
# dlz: one timeout table with browser-control (monolith services/browser/contract/control-v1.json
# ``timeouts``): server discovery budget (7 s) < client read timeout (10 s) < supervisor start (15 s).
SUPERVISOR_START_TIMEOUT_S = 15.0
CDP_CLIENT_TIMEOUT_S = 10.0
# dlz: Each page attach is attach + 3 enables (4 s each, up to 16 s), so two hung tabs
# used the whole start budget before the createTarget fallback ran. The initial attach now runs against
# one deadline and keeps this much of it for the fresh blank tab.
CREATE_TARGET_RESERVE_S = 4.0
# dlz (J-0001): a WebSocket close waits this long for the closing handshake, then the transport is aborted
# (inside stop()'s 2 s budget for the close).
WS_CLOSE_TIMEOUT_S = 1.5


def _redact_cdp_error_text(exc: object) -> str:
    """Redact CDP endpoint credentials from an exception's (or URL's) string form.
    ``websockets`` bakes the raw URL (``?token=`` / ``user:pass@``) into its exception
    messages, so every egress point turning one into log/re-raise text MUST route through
    here; falls back to a fixed sentinel if redaction itself raises (err toward masking)."""
    try:
        from agent.redaction.cdp_path import redact_cdp_url

        return redact_cdp_url(str(exc))
    except Exception:
        return "<error redacted>"


def _redial_refused(exc: BaseException) -> bool:
    """dlz: A 403 on the WebSocket upgrade is control refusing a lease that ended
    (released, recycled, taken by a human): final, never a reason to redial the dead lease."""
    response = getattr(exc, "response", None)
    status = getattr(response, "status_code", None)
    if status is None:
        status = getattr(exc, "status_code", None)  # legacy websockets InvalidStatusCode
    return status == 403


def _shutdown_socket(ws: Any) -> None:
    """dlz (J-0001): last resort from a thread that is not the loop's: shut the TCP socket under ``ws`` down
    (thread-safe at the OS level, unlike the transport's own close) so the peer sees the end of the stream."""
    import socket

    transport = getattr(ws, "transport", None)
    with contextlib.suppress(Exception):
        sock = transport.get_extra_info("socket") if transport is not None else None
        if sock is not None:
            sock.shutdown(socket.SHUT_RDWR)


def _cdp_reconnect_is_handshake_race(redial_failures: int) -> bool:
    """The first failed dial after a live session is Chrome's known reconnect handshake race
    (``InvalidMessage`` while the endpoint re-arms); log it at debug and warn from the second."""
    return redial_failures == 1


class _LoopUnavailable(RuntimeError):
    """The supervisor loop refused new work (closed / shutting down)."""


# dlz (payment lockdown): how long a timed-out call waits for its cancelled coroutine to stop.
_DRAIN_S = 5.0


def run_bounded(coro, loop, *, timeout: float, unavailable=None):
    """Run ``coro`` on ``loop`` from a sync caller and wait at most ``timeout`` for its result. dlz: on a
    timeout (or any failure to wait) the coroutine is cancelled AND drained (bounded) before this returns,
    so no abandoned work keeps sending CDP after the caller (and any fence it holds) moved on."""
    from agent.async_utils import safe_schedule_threadsafe

    gate, done = threading.Lock(), threading.Event()
    state = {"started": False, "abandoned": False}

    async def bounded():
        with gate:  # a caller that already gave up never lets the work start
            if state["abandoned"]:
                raise asyncio.CancelledError
            state["started"] = True
        try:
            return await coro
        finally:
            done.set()

    fut = safe_schedule_threadsafe(bounded(), loop)
    if fut is None:
        coro.close()
        raise (unavailable or _LoopUnavailable("Browser supervisor loop unavailable"))
    try:
        return fut.result(timeout=timeout)
    except BaseException:
        with gate:
            state["abandoned"] = True
            started = state["started"]
        fut.cancel()
        if started:
            done.wait(_DRAIN_S)
        else:
            coro.close()
        raise


def _schedule(coro, loop, *, timeout: float):
    """Run ``coro`` on the supervisor loop from a sync caller and wait for its result (cancelled and drained
    on a timeout: :func:`run_bounded`)."""
    return run_bounded(coro, loop, timeout=timeout)


def _fail(error: str, *, code: str = "") -> dict[str, Any]:
    return {"ok": False, "error": error, **({"code": code} if code else {})}


_SESSION_CHANGED = "the page session changed since it was validated"


def _err(exc: BaseException) -> dict[str, Any]:
    return _fail(f"{type(exc).__name__}: {exc}")


@dataclass(frozen=True)
class SupervisorSnapshot:
    """Read-only snapshot of supervisor state for tool handlers."""

    pending_dialogs: tuple[PendingDialog, ...]
    recent_dialogs: tuple[DialogRecord, ...]
    frame_tree: dict[str, Any]
    active: bool  # False if supervisor is detached/stopped
    cdp_url: str
    task_id: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize for inclusion in tool output."""
        out: dict[str, Any] = {"pending_dialogs": [d.to_dict() for d in self.pending_dialogs], "frame_tree": self.frame_tree}
        if self.recent_dialogs:
            out["recent_dialogs"] = [d.to_dict() for d in self.recent_dialogs]
        return out


class CDPSupervisor(DialogSupervisionMixin, FrameTrackingMixin, PaymentSupervisionMixin):
    """One supervisor per (task_id, cdp_url) pair. ``start()`` spawns a daemon thread
    running its own asyncio loop, connects, attaches to the first page target, enables
    domains and auto-attach. ``snapshot()`` / ``respond_to_dialog()`` / ``evaluate_runtime()``
    are sync, thread-safe bridges onto that loop; all CDP I/O lives on the loop."""

    def __init__(self, task_id: str, cdp_url: str, *, dialog_policy: str = DEFAULT_DIALOG_POLICY,
                 dialog_timeout_s: float = DEFAULT_DIALOG_TIMEOUT_S) -> None:
        if dialog_policy not in _VALID_POLICIES:
            raise ValueError(f"Invalid dialog_policy {dialog_policy!r}; must be one of {sorted(_VALID_POLICIES)}")
        self.task_id = task_id
        self.cdp_url = cdp_url
        self.dialog_policy = dialog_policy
        self.dialog_timeout_s = float(dialog_timeout_s)

        # State protected by ``_state_lock`` for cross-thread reads.
        self._state_lock = threading.Lock()
        self._pending_dialogs: dict[str, PendingDialog] = {}
        self._recent_dialogs: list[DialogRecord] = []
        self._frames: dict[str, FrameInfo] = {}
        self._active = False
        # Supervisor loop machinery — populated in start().
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._ready_event = threading.Event()
        self._attach_deadline: Optional[float] = None  # monotonic; set by start() for the first attach
        self._start_error: Optional[BaseException] = None
        self._stop_requested = False
        # CDP call tracking (runs on supervisor loop only).
        self._next_call_id = 1
        self._pending_calls: dict[int, asyncio.Future] = {}
        self._ws: Optional[ClientConnection] = None
        self._page_session_id: Optional[str] = None
        # Per page session: how many top-level documents it has committed (``Page.frameNavigated``).
        # ``evaluate_runtime`` reports the count its script was sent under; ``insert_text`` refuses
        # once it moved, so a keystroke checked on one document never lands in the next one.
        self._documents: dict[str, int] = {}
        # The tab the task's browser_exec daemon last drove (``set_driven_target``); ``focus_page`` prefers it.
        self._driven_target_id: Optional[str] = None
        # Dialog auto-dismiss watchdog handles (per dialog id) + id generator.
        self._dialog_watchdogs: dict[str, asyncio.TimerHandle] = {}
        self._dialog_seq = 0

    # ── Public sync API ──────────────────────────────────────────────────────

    def start(self, timeout: float = SUPERVISOR_START_TIMEOUT_S) -> None:
        """Launch the background loop and block until attachment completes; raises what attach failed with (redacted)."""
        if self._thread and self._thread.is_alive():
            return
        self._ready_event.clear()
        self._start_error, self._stop_requested = None, False
        # dlz: the first attach finishes (or fails with its real cause) inside start()'s wait.
        self._attach_deadline = time.monotonic() + max(timeout - 0.5, 0.5)
        self._thread = threading.Thread(target=self._thread_main, name=f"cdp-supervisor-{self.task_id}", daemon=True)
        self._thread.start()
        if not self._ready_event.wait(timeout=timeout):
            self.stop()
            raise TimeoutError(f"CDP supervisor did not attach within {timeout}s "
                               f"(cdp_url={_redact_cdp_error_text(self.cdp_url)[:80]}...)")
        if (err := self._start_error) is not None:
            self.stop()
            # ``err`` is a raw ``websockets`` exception embedding the full cdp_url (token /
            # userinfo): re-raise redacted, ``from None`` so the traceback chain leaks nothing.
            raise RuntimeError(f"CDP supervisor failed to start: {_redact_cdp_error_text(err)}") from None

    def stop(self, timeout: float = 5.0) -> None:
        """Cancel the supervisor task and join the thread. dlz (J-0001): the socket is closed whatever the
        close does: a failed or slow close aborts the transport on the loop (:meth:`_close_ws`), and a loop
        that never ran the close in time (blocked, or the thread outlived the join) has the socket shut
        down from this thread, so browser-control sees the transport end and the lease can go idle."""
        self._stop_requested = True
        ws, loop = self._ws, self._loop
        if loop is not None and loop.is_running():
            # Close the WebSocket from inside the loop so ``async for raw in self._ws``
            # returns cleanly, ``_run`` hits its ``finally``, THEN the thread exits.
            with contextlib.suppress(Exception):  # loop already shutting down / close timed out
                _schedule(self._close_ws(), loop, timeout=2.0)
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            if self._thread.is_alive():
                _shutdown_socket(self._ws or ws)
        self._set_active(False)
        self._park_payment()  # the socket is closed by now, even when the thread outlived the join

    def _park_payment(self) -> None:
        """dlz: this supervisor's payment lock record waits for the task's next one. Called once it can
        send nothing more and before it leaves the registry, so a replacement always finds the record."""
        with contextlib.suppress(Exception):
            from tools.browser_payment_return import park

            park(self)

    def _set_active(self, value: bool) -> None:
        with self._state_lock:
            self._active = value

    def snapshot(self) -> SupervisorSnapshot:
        """Return an immutable snapshot of current state."""
        with self._state_lock:
            return SupervisorSnapshot(
                pending_dialogs=tuple(self._pending_dialogs.values()),
                recent_dialogs=tuple(self._recent_dialogs[-RECENT_DIALOGS_MAX:]),
                frame_tree=self._build_frame_tree_locked(),
                active=self._active, cdp_url=self.cdp_url, task_id=self.task_id,
            )

    def respond_to_dialog(self, action: str, *, prompt_text: Optional[str] = None,
                          dialog_id: Optional[str] = None, timeout: float = 10.0) -> dict[str, Any]:
        """Accept/dismiss a pending dialog (sync bridge onto the supervisor loop). Returns
        ``{"ok": True, "dialog"}`` or ``{"ok": False, "error"}`` for recoverable errors."""
        if action not in {"accept", "dismiss"}:
            return _fail(f"action must be 'accept' or 'dismiss', got {action!r}")
        with self._state_lock:
            if not self._active:
                return _fail("supervisor is not active")
            pending = list(self._pending_dialogs.values())
            if not pending:
                return _fail("no dialog is currently open")
            if dialog_id:
                dialog = self._pending_dialogs.get(dialog_id)
                if dialog is None:
                    return _fail(f"dialog_id {dialog_id!r} not found (known: {sorted(self._pending_dialogs)})")
            elif len(pending) > 1:
                return _fail(f"{len(pending)} pending dialogs; specify dialog_id. Candidates: {[d.id for d in pending]}")
            else:
                dialog = pending[0]
        loop = self._loop
        if loop is None:
            return _fail("supervisor loop is not running")
        try:
            coro = self._handle_dialog_cdp(dialog, accept=(action == "accept"), prompt_text=prompt_text or "")
            _schedule(coro, loop, timeout=timeout)
        except _LoopUnavailable as e:
            return _fail(str(e))
        except Exception as e:
            return _err(e)
        return {"ok": True, "dialog": dialog.to_dict()}

    def evaluate_runtime(self, expression: str, *, return_by_value: bool = True,
                         await_promise: bool = True, timeout: float = 10.0,
                         session_id: Optional[str] = None) -> dict[str, Any]:
        """Evaluate ``expression`` in the page's Runtime context over the live WS.
        Returns ``{"ok": True, "result", "result_type", "document"}`` or ``{"ok": False, "error"}``;
        ``document`` names the top-level document the script was sent to (see ``insert_text``).
        ``return_by_value=True`` JSON-serializes the result (DevTools-console
        semantics); non-serializable objects come back as a description string.

        ``session_id`` pins the call to a page session the caller validated
        (``current_page_session``), as ``insert_text`` does: it is refused once the supervisor
        has moved to another session. None = the session the supervisor is on now."""
        loop = self._loop
        if loop is None or not loop.is_running():
            return _fail("supervisor loop is not running")
        with self._state_lock:
            active, current = self._active, self._page_session_id
        if not active:
            return _fail("supervisor is not active")
        if not current:
            return _fail("supervisor has no attached page session")
        if session_id is not None and session_id != current:
            return _fail(_SESSION_CHANGED, code="session_changed")
        session_id = current

        async def _eval(params: dict[str, Any]) -> tuple[dict[str, Any], int]:
            # The document count is read on the loop BEFORE the script is sent: a navigation whose
            # event lands later (before or after the script ran) moves the count past it.
            document = self._document_of(session_id)
            return await self._cdp("Runtime.evaluate", params, session_id=session_id, timeout=timeout), document

        def _run_eval(by_value: bool) -> tuple[dict[str, Any], int]:
            # userGesture: clipboard / fullscreen APIs need user activation.
            params = {"expression": expression, "returnByValue": by_value,
                      "awaitPromise": await_promise, "userGesture": True}
            return _schedule(_eval(params), loop, timeout=timeout + 1)

        try:
            response, document = _run_eval(return_by_value)
        except Exception as exc:
            # Deep-serializing live DOM nodes / NodeLists / Window can blow past
            # CDP's recursion guard (``Object reference chain is too long``).
            # Retry once with returnByValue=False so Chrome returns the description.
            if not (return_by_value and "reference chain is too long" in str(exc).lower()):
                return _err(exc)
            try:
                response, document = _run_eval(False)
            except Exception as exc2:
                return _err(exc2)

        # Response: {"result": {"result": {"type", "value", ...}, "exceptionDetails"?}}
        result_payload = response.get("result", {}) if isinstance(response, dict) else {}
        exception_details = result_payload.get("exceptionDetails")
        if exception_details:
            exc_text = exception_details.get("text") or "JavaScript exception"
            description = (exception_details.get("exception") or {}).get("description")
            return _fail(f"{exc_text}: {description}" if description else exc_text)

        result_obj = result_payload.get("result", {})
        result_type = result_obj.get("type", "undefined")
        if "value" in result_obj:
            value = result_obj["value"]
        elif result_type == "undefined":
            value = None
        else:
            # Non-serializable (functions, DOM nodes…) — give the model the browser's description.
            value = result_obj.get("description") or result_obj.get("unserializableValue")
        return {"ok": True, "result": value, "result_type": result_type, "document": document}

    def _document_of(self, session_id: Optional[str]) -> int:
        with self._state_lock:
            return self._documents.get(session_id or "", 0)

    def current_page_session(self) -> Optional[str]:
        """The CDP session id of the page the supervisor is attached to now (None: none attached).

        A caller that validates a page (``insert_text``'s focus check) pins this id and passes it
        back, so a later ``focus_page`` or reconnect cannot silently move the keystrokes elsewhere.
        """
        with self._state_lock:
            return self._page_session_id if self._active else None

    def insert_text(self, text: str, *, session_id: str, document: int, timeout: float = 5.0) -> dict[str, Any]:
        """Type ``text`` into the element that holds focus in page session ``session_id``, as TRUSTED
        browser input.

        ``Input.insertText`` is the CDP-level equivalent of a user keystroke: the page sees the
        same ``input`` events a human would trigger, so framework-controlled inputs (React/Vue/MUI)
        accept the value instead of reverting it — and a page cannot tell the value apart from
        a human typing it.

        TRUSTED INPUT IS ADDRESSED TO WHATEVER HOLDS FOCUS. This method does not know which
        element that is and does not check: the caller MUST assert focus first (see
        ``agent.vault_login_classifier.build_focus_js``) and abort if the focus is not the
        intended field. Typing a secret into the wrong focused element leaks it.

        ``session_id`` is the page session the caller validated (``current_page_session``). The
        frame is sent on that session only, and refused when the supervisor has since moved to
        another page session: the focus check no longer describes the page that would get the text.
        ``document`` is what the focus check's ``evaluate_runtime`` reported: once that session has
        committed another top-level document (a redirect, a submit) the text is refused too. Both are
        checked on the supervisor loop immediately before the frame is sent. What remains is the
        browser's side of the socket: a navigation that commits after the frame left, or whose event is
        still in flight, is not seen here; the caller's read-back (origin-guarded) reports it after.

        Returns ``{"ok": True}`` or ``{"ok": False, "error": <str>, "code"?}`` (``session_changed`` /
        ``document_changed`` when the page moved). Never raises.
        """
        loop = self._loop
        if loop is None or not loop.is_running():
            return _fail("supervisor loop is not running")
        with self._state_lock:
            active, current = self._active, self._page_session_id
        if not active:
            return _fail("supervisor is not active")
        if not session_id or session_id != current:
            return _fail(_SESSION_CHANGED, code="session_changed")

        async def _type() -> Optional[dict[str, Any]]:
            with self._state_lock:
                moved = self._page_session_id != session_id or self._documents.get(session_id, 0) != document
            if moved:
                return None
            return await self._cdp("Input.insertText", {"text": text}, session_id=session_id, timeout=timeout)

        try:
            response = _schedule(_type(), loop, timeout=timeout + 1)
            if response is None:
                return _fail("the page navigated or moved since it was checked", code="document_changed")
        except Exception as exc:  # health: allow BLE001 -- trusted typing must report failure, never raise into a fill
            return _err(exc)
        if isinstance(response, dict) and response.get("error"):
            return _fail(f"Input.insertText failed: {response['error']}")
        return {"ok": True}

    def set_driven_target(self, target_id: Optional[str]) -> None:
        """Record the CDP target the task's browser_exec session drives (None: unknown)."""
        with self._state_lock:
            self._driven_target_id = target_id

    def focus_page(self, origin: str | tuple[str, ...], *, accept: Optional[str] = None,
                   timeout: float = 10.0) -> dict[str, Any]:
        """Re-attach the supervisor's page session to an open page target on ``origin``
        (``scheme://host[:port]``, or a tuple of them for an item saved for several sites). The
        initial attach picks the FIRST page target, but tools that open their own tabs (browser_exec)
        put the login form somewhere else. With ``accept`` (a JS expression) only matching tabs where it
        evaluates truthy qualify, so a login and a checkout tab on one site resolve to the right one. dlz:
        among those the visible one wins (a persistent browser keeps stale tabs of the same site in the
        background), and a tab that does not answer (crashed renderer) is skipped. When the tab browser_exec
        drives (``set_driven_target``) is on one of the origins it is the only candidate, probe or not: on a
        shared CDP browser another matching tab can be another session's or a stale one, and that holds
        across all the origins at once (a tab on the first saved site never outranks the driven tab on the
        second). Returns ``{"ok": True, "url", "session_id"}`` (the session it attached, for the caller to
        pin) or ``{"ok": False, "error"}``; on failure the previous session stays."""
        wanted = (origin,) if isinstance(origin, str) else tuple(origin)
        loop = self._loop
        if loop is None or not loop.is_running():
            return _fail("supervisor loop is not running")
        async def _detach(sid: str) -> None:
            with contextlib.suppress(Exception):
                await self._cdp("Target.detachFromTarget", {"sessionId": sid}, timeout=2.0)

        async def _probe(target_id: str, expect: Optional[str]) -> tuple[str, bool, bool]:
            probe_js = f"[!!({expect or 'true'}), document.visibilityState === 'visible']"
            sid = await self._attach_page(target_id, timeout=PAGE_ATTACH_TIMEOUT_S, refuse_locked=True)
            try:
                if self._payment_locked():  # dlz: locked during the attach: no page is read
                    raise RuntimeError("payment_surface_locked: a card payment locks this browser")
                probe = await self._cdp("Runtime.evaluate", {"expression": probe_js, "returnByValue": True},
                                        session_id=sid, timeout=PAGE_ATTACH_TIMEOUT_S)
            except Exception:
                await _detach(sid)
                raise
            value = probe.get("result", {}).get("result", {}).get("value") or [False, False]
            return sid, bool(value[0]), bool(value[1])

        async def _focus() -> dict[str, Any]:
            from agent.vault_store import normalize_origin
            deadline = loop.time() + timeout
            targets = (await self._cdp("Target.getTargets", timeout=timeout)).get("result", {}).get("targetInfos", [])
            candidates = []
            for t in targets:
                url = str(t.get("url") or "")
                try:
                    # origin="" = any http(s) page (used to FIND the login tab before its origin is known)
                    if t.get("type") == "page" and url.startswith(("http://", "https://")) \
                            and ("" in wanted or normalize_origin(url) in wanted):
                        candidates.append((t["targetId"], url))
                except Exception:
                    continue
            with self._state_lock:
                driven = self._driven_target_id
            expect = accept
            if own := [c for c in candidates if c[0] == driven]:
                # Focus our own tab even before its form renders (the fill then finds no field) rather
                # than let the probe fall through to another session's tab on the same origin.
                candidates, expect = own, None
            chosen: Optional[tuple[str, str]] = None
            for target_id, url in candidates:
                if deadline - loop.time() < PAGE_ATTACH_TIMEOUT_S:
                    break
                if self._payment_locked():  # dlz: a card payment locked the slot meanwhile: nothing more is sent
                    if chosen:
                        await _detach(chosen[0])
                    return _fail("payment_surface_locked: a card payment locks this browser")
                try:
                    sid, passed, visible = await _probe(target_id, expect)
                except Exception as e:  # health: allow BLE001 -- a dead tab is skipped; a traceback would leak the CDP endpoint
                    logger.debug("CDP supervisor %s: tab did not answer, skipping: %s",
                                 self.task_id, _redact_cdp_error_text(e))
                    continue
                if not passed or (chosen and not visible):
                    await _detach(sid)
                    continue
                if chosen:
                    await _detach(chosen[0])
                chosen = (sid, url)
                if visible:
                    break
            if chosen is None:
                return _fail(f"no open page on {', '.join(o for o in wanted if o) or 'any site'}"
                             + (" with the expected form" if accept and candidates else ""))
            if self._payment_locked():  # dlz: never swap the page session on a locked slot
                await _detach(chosen[0])
                return _fail("payment_surface_locked: a card payment locks this browser")
            with self._state_lock:
                self._page_session_id = chosen[0]
            return {"ok": True, "url": chosen[1], "session_id": chosen[0]}

        try:
            return _schedule(_focus(), loop, timeout=timeout + 1)
        except Exception as exc:
            return _err(exc)

    # ── Supervisor loop internals ────────────────────────────────────────────

    def _thread_main(self) -> None:
        """Entry point for the supervisor's dedicated thread."""
        loop = asyncio.new_event_loop()
        self._loop = loop
        try:
            asyncio.set_event_loop(loop)
            loop.run_until_complete(self._run())
        except BaseException as e:
            if not self._fail_start(e):
                # dlz: repr, redacted; str() of a bare TimeoutError/CancelledError logged an empty cause.
                logger.warning("CDP supervisor %s crashed: %s", self.task_id, _redact_cdp_error_text(repr(e)))
        finally:
            # Cancel + flush remaining tasks before closing the loop to avoid
            # "Task was destroyed but it is pending" warnings.
            with contextlib.suppress(Exception):
                pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
                for t in pending:
                    t.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            with contextlib.suppress(Exception):
                loop.close()
            self._set_active(False)

    def _fail_start(self, e: BaseException) -> bool:
        """Propagate ``e`` to ``start()`` if we never got ready; True if it was consumed."""
        if self._ready_event.is_set():
            return False
        self._start_error = e
        self._ready_event.set()
        return True

    async def _close_ws(self) -> None:
        """Detach and close the current WebSocket, swallowing close errors. dlz (J-0001): a close that
        raises, hangs past WS_CLOSE_TIMEOUT_S or is cancelled still aborts the transport."""
        ws, self._ws = self._ws, None
        if ws is not None:
            try:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(ws.close(), timeout=WS_CLOSE_TIMEOUT_S)
            finally:
                transport = getattr(ws, "transport", None)
                if transport is not None:
                    with contextlib.suppress(Exception):
                        transport.abort()

    def _reconnect_budget_spent(self, failures: int, e: BaseException) -> bool:
        """True once ``failures`` consecutive post-attach reconnects failed: log ONE final line
        and drop this supervisor from the registry so a dead endpoint (its Chrome exited with
        the task) leaves neither a retrying thread nor a stale registry entry behind. A later
        browser call for the task starts a fresh supervisor via ``get_or_start``."""
        if failures < MAX_POST_ATTACH_RECONNECT_FAILURES:
            return False
        logger.warning("CDP supervisor %s: stopped after %s failed reconnect attempts: %s",
                       self.task_id, failures, _redact_cdp_error_text(e))
        self._park_payment()
        if SUPERVISOR_REGISTRY.get(self.task_id) is self:
            SUPERVISOR_REGISTRY._pop(self.task_id)
        return True

    async def _run(self) -> None:
        """Top-level reconnecting supervisor coroutine. Browserbase tears down the CDP
        socket whenever a short-lived client (a per-call browser_cdp or harness CDP connection)
        disconnects, so on drop we reset per-session ids, re-attach, and keep going.
        A failure before the first successful attach is fatal for ``start()``."""
        reconnect_failures, last_success_at, backoff = 0, 0.0, 0.5
        redial_failures = 0  # failed dials since the last live attach (budget counter also counts drops)
        import websockets  # deferred: only supervisors that connect pay the import
        from agent.proxy_bypass import loopback_connect_kwargs
        connect_kwargs = {"max_size": 50 * 1024 * 1024, "logger": _transport_logger,
                          **loopback_connect_kwargs(self.cdp_url)}
        while not self._stop_requested:
            try:
                self._ws = await asyncio.wait_for(websockets.connect(self.cdp_url, **connect_kwargs),
                                                  timeout=CDP_CLIENT_TIMEOUT_S)
                if self._stop_requested:  # dlz (J-0001): stop() ran during the dial; its close saw no socket
                    await self._close_ws()
                    return
            except Exception as e:
                if self._fail_start(e):
                    return
                if _redial_refused(e):
                    # dlz: the lease ended; one line, leave the registry, no 5-try redial loop.
                    logger.info("CDP supervisor %s: lease ended (gate refused the redial with 403); stopping",
                                self.task_id)
                    self._park_payment()
                    if SUPERVISOR_REGISTRY.get(self.task_id) is self:
                        SUPERVISOR_REGISTRY._pop(self.task_id)
                    return
                reconnect_failures += 1
                redial_failures += 1
                if self._reconnect_budget_spent(reconnect_failures, e):
                    return
                log = logger.debug if _cdp_reconnect_is_handshake_race(redial_failures) else logger.warning
                log("CDP supervisor %s: connect failed (attempt %s/%s): %s",
                    self.task_id, reconnect_failures, MAX_POST_ATTACH_RECONNECT_FAILURES,
                    _redact_cdp_error_text(e))
                await asyncio.sleep(min(backoff, 10.0))
                backoff = min(backoff * 2, 10.0)
                continue

            reader_task = asyncio.create_task(self._read_loop(), name="cdp-reader")
            try:
                # Reset the per-connection page session id; ``_pending_dialogs`` / ``_frames``
                # are deliberately kept — they reconcile as fresh events arrive (worst case a
                # stale dialog entry is rejected with "no dialog is showing", logged only).
                self._page_session_id = None
                self._reset_dialog_tabs()
                recovery = await self._payment_recovery()
                if recovery:
                    # dlz (build C4, r2 P5): control refuses every session command on this socket while the lock
                    # holds, so nothing is attached: the socket serves status, the tab list and payment_close, and
                    # payment actions answer payment_native_lost / payment_lock_foreign. Status is polled until it
                    # proves the slot unlocked; then this socket is closed and the next dial attaches as usual. An
                    # unanswered or malformed status never falls back to attaching.
                    self._ready_event.set()  # start() returns (a foreign lock at startup): not active
                    answered, unlocked = await self._payment_status_only(reader_task)
                    if answered:  # the endpoint lives: the budget counts dead endpoints, not a long lock
                        reconnect_failures = redial_failures = 0
                    if unlocked:
                        backoff = 0.5
                    else:  # no fast redial loop while the lock holds (control may close this socket at once)
                        reconnect_failures += 0 if answered else 1
                        backoff = max(backoff, PAYMENT_RECOVERY_POLL_S)
                        if self._reconnect_budget_spent(reconnect_failures, RuntimeError("payment lock status "
                                                                                         "unanswered")):
                            return
                else:
                    await self._attach_initial_page()
                    await self._rewatch_dialog_tabs()
                    self._set_active(True)
                    last_success_at = time.time()
                    reconnect_failures = redial_failures = 0
                    backoff = 0.5  # reset after a successful attach
                    self._ready_event.set()
                    await reader_task
            except BaseException as e:
                if self._fail_start(e):
                    raise
                reconnect_failures += 1
                if self._reconnect_budget_spent(reconnect_failures, e):
                    return
                logger.warning("CDP supervisor %s: session dropped after %.1fs (attempt %s/%s): %s",
                               self.task_id, time.time() - last_success_at, reconnect_failures,
                               MAX_POST_ATTACH_RECONNECT_FAILURES, _redact_cdp_error_text(e))
            finally:
                self._set_active(False)
                if not reader_task.done():
                    reader_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await reader_task
                for handle in self._dialog_watchdogs.values():
                    handle.cancel()
                self._dialog_watchdogs.clear()
                await self._close_ws()
                # Replies to calls still in flight died with the socket: fail them now
                # instead of letting each caller sit out its full timeout.
                for fut in self._pending_calls.values():
                    if not fut.done():
                        fut.set_exception(ConnectionError("CDP connection closed before reply"))
                self._pending_calls.clear()

            if self._stop_requested:
                return
            logger.debug("CDP supervisor %s: reconnecting in %.1fs...", self.task_id, backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 10.0)

    async def _payment_recovery(self) -> Optional[str]:
        """dlz (build C4, r2 P5/P6): on a (re)dialled socket, whether it must serve a payment lock status-only (no
        attach): ``"lost"`` when this supervisor's lock record names another claim socket (known locally, no status
        needed: an unanswered status never falls back to attaching), ``"foreign"`` when it holds no record and no
        payment, the browser is managed and control's status on this socket says locked and not native. None: the
        usual attach (a foreign-lock check that cannot be read attaches as before; control refuses it if locked)."""
        from tools import browser_payment_surface as pay

        if pay.claim_socket_changed(self):
            pay.mark_native_lost(self)
            logger.warning("CDP supervisor %s: native payment connection lost during a payment lock; status only "
                           "until the lock ends (payment actions answer payment_native_lost)", self.task_id)
            return "lost"
        from tools.browser_payment_return import take_back

        if not await take_back(self):  # dlz: a record the task's last supervisor left, not adopted
            logger.warning("CDP supervisor %s: the payment lock of this task could not be taken back; status only "
                           "until the lock ends (payment actions answer payment_native_lost)", self.task_id)
            return "lost"
        try:
            from tools.browser_payment_done import has_payment

            if has_payment(self) or not pay._managed():
                return None
            reply = await self._cdp(pay.STATUS_METHOD, {}, timeout=5)
            state, _tabs, native = pay.parse_lock_status_native(reply.get("result") if isinstance(reply, dict) else None)
        except Exception as e:  # health: allow BLE001 -- unknown: today's attach (control refuses it if locked)
            logger.debug("CDP supervisor %s: payment lock status on dial unknown: %s", self.task_id,
                         _redact_cdp_error_text(e))
            return None
        if state != "locked" or native is not False:
            return None
        pay.lock_status_seen(self, native=False)
        logger.warning("CDP supervisor %s: another connection holds a payment lock on this browser; status only "
                       "until it ends (payment actions answer payment_lock_foreign)", self.task_id)
        return "foreign"

    async def _payment_status_only(self, reader_task: asyncio.Task) -> tuple[bool, bool]:
        """dlz (r2 P5): poll control's lock status every ``PAYMENT_RECOVERY_POLL_S`` on this socket (through the
        surface's own reader, which books an unlock) until it proves the slot unlocked, the socket ends or the
        supervisor stops. ``(answered, unlocked)``: whether any status was answered (locked or unlocked) on it."""
        from tools import browser_payment_surface as pay

        loop = asyncio.get_running_loop()
        answered = False
        while not self._stop_requested and not reader_task.done():
            read = loop.run_in_executor(None, pay.lock_status, self)
            await asyncio.wait({read, reader_task}, return_when=asyncio.FIRST_COMPLETED)
            if not read.done():  # the socket ended first: _run's cleanup fails the status call; nothing was read
                read.add_done_callback(lambda f: f.cancelled() or f.exception())
                break
            try:
                state = read.result()
            except Exception:  # health: allow BLE001 -- unanswered: keep polling, never attach
                state = "unknown"
            answered = answered or state in {"locked", "unlocked"}
            if state == "unlocked":
                logger.info("CDP supervisor %s: payment lock ended; reconnecting to attach", self.task_id)
                return answered, True
            await asyncio.wait({reader_task}, timeout=PAYMENT_RECOVERY_POLL_S)
        if reader_task.done() and not reader_task.cancelled():
            reader_task.exception()  # retrieved: the read loop logs its own end
        return answered, False

    async def _attach_page(self, target_id: str, *, timeout: float, deadline: Optional[float] = None,
                           refuse_locked: bool = False) -> str:
        """Attach flattened, enable domains, install the dialog bridge; returns the session id. A target
        that does not answer (crashed renderer, hung tab) is detached again and the error re-raised.
        dlz: with ``deadline`` (monotonic) the attach and all enables together finish by then. With
        ``refuse_locked`` (an agent-initiated attach: focus_page) nothing is attached on a locked slot; the
        supervisor's own reattach after a reconnect still attaches, its page session is what payment_done
        reads the confirmation over."""
        def left() -> float:
            return timeout if deadline is None else max(0.05, min(timeout, deadline - time.monotonic()))

        if refuse_locked and self._payment_locked():  # dlz: no agent-initiated attach on a locked slot
            raise RuntimeError("payment_surface_locked: a card payment locks this browser")
        attach = await self._cdp("Target.attachToTarget", {"targetId": target_id, "flatten": True}, timeout=left())
        sid = attach["result"]["sessionId"]
        try:
            if refuse_locked and self._payment_locked():  # locked while the attach was on the wire: let it go
                raise RuntimeError("payment_surface_locked: a card payment locks this browser")
        except BaseException:
            with contextlib.suppress(Exception):
                await self._cdp("Target.detachFromTarget", {"sessionId": sid}, timeout=min(2.0, left()))
            raise
        self._main_page_target = target_id
        try:
            enable = self._enable_page_domains(sid, timeout=timeout)
            if deadline is None:
                await enable
            else:
                await asyncio.wait_for(enable, timeout=left())
        except BaseException:
            with contextlib.suppress(Exception):
                await self._cdp("Target.detachFromTarget", {"sessionId": sid}, timeout=min(2.0, left()))
            raise
        # dlz: the bridge install stays outside that deadline: cancelling it mid-way could
        # leave the page's dialogs replaced without the Fetch interception that answers them.
        await self._install_dialog_bridge(sid)
        return sid

    async def _attach_initial_page(self) -> None:
        """Attach the first page target that answers, else a new blank one. One crashed tab first in
        the list used to fail the whole supervisor, and with it every vault fill."""
        if self._page_session_id:  # dlz: take_back attached the payment tab it adopted
            return
        # dlz: one deadline for the whole initial attach (start()'s, or a fresh start budget on a
        # reconnect); existing tabs get what is left after the createTarget reserve.
        deadline = self._attach_deadline if not self._ready_event.is_set() and self._attach_deadline \
            else time.monotonic() + SUPERVISOR_START_TIMEOUT_S

        def left() -> float:
            return deadline - time.monotonic()

        # A short start budget (tests, callers passing start_timeout) keeps most of it for the existing tabs.
        reserve = min(CREATE_TARGET_RESERVE_S, max(left(), 0.0) * 0.3)
        targets = (await self._cdp("Target.getTargets", timeout=max(0.05, min(CDP_CLIENT_TIMEOUT_S, left()))))
        pages = [t for t in targets.get("result", {}).get("targetInfos", []) if t.get("type") == "page"]
        for page_target in pages[:INITIAL_ATTACH_TRIES]:
            if left() - reserve < 0.5:
                break
            try:
                self._page_session_id = await self._attach_page(page_target["targetId"],
                                                                timeout=PAGE_ATTACH_TIMEOUT_S,
                                                                deadline=deadline - reserve)
                return
            except Exception as e:  # health: allow BLE001 -- one crashed tab must not fail the supervisor; logged redacted
                logger.debug("CDP supervisor %s: page target did not answer, skipping: %s",
                             self.task_id, _redact_cdp_error_text(e))
        page_target = (await self._cdp("Target.createTarget", {"url": "about:blank"},
                                       timeout=max(0.5, min(CDP_CLIENT_TIMEOUT_S, left()))))["result"]
        self._page_session_id = await self._attach_page(page_target["targetId"], timeout=CDP_CLIENT_TIMEOUT_S,
                                                        deadline=max(deadline, time.monotonic() + 0.5))

    async def _cdp(self, method: str, params: Optional[dict[str, Any]] = None, *,
                   session_id: Optional[str] = None, timeout: Optional[float] = 10.0) -> dict[str, Any]:
        """Send a CDP command and await its response."""
        if self._ws is None:
            raise RuntimeError("supervisor WebSocket is not connected")
        call_id, self._next_call_id = self._next_call_id, self._next_call_id + 1
        payload: dict[str, Any] = {"id": call_id, "method": method}
        payload.update({k: v for k, v in (("params", params), ("sessionId", session_id)) if v})
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending_calls[call_id] = fut
        await self._ws.send(json.dumps(payload))
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending_calls.pop(call_id, None)

    async def _read_loop(self) -> None:
        """Continuously dispatch incoming CDP frames (responses → futures, events → handlers)."""
        assert self._ws is not None
        try:
            async for raw in self._ws:
                if self._stop_requested:
                    break
                try:
                    msg = json.loads(raw)
                except Exception:
                    logger.debug("CDP supervisor: non-JSON frame dropped")
                    continue
                if "id" in msg:
                    fut = self._pending_calls.pop(msg["id"], None)
                    if fut is None or fut.done():
                        continue
                    if "error" in msg:
                        fut.set_exception(RuntimeError(f"CDP error on id={msg['id']}: {msg['error']}"))
                    else:
                        fut.set_result(msg)
                elif handler := self._EVENT_HANDLERS.get(msg.get("method")):
                    if self._dialog_tab_event_ignored(msg.get("method"), msg.get("params", {}), msg.get("sessionId")):
                        continue
                    result = handler(self, msg.get("params", {}), msg.get("sessionId"))
                    if result is not None:
                        await result
        except Exception as e:
            logger.debug("CDP read loop exited: %s", e)

    # CDP event → handler(self, params, session_id). Async handlers return an
    # awaitable that ``_read_loop`` awaits; sync handlers return None.
    _EVENT_HANDLERS: dict[str, Callable[..., Any]] = {
        **DialogSupervisionMixin.EVENT_HANDLERS, **FrameTrackingMixin.EVENT_HANDLERS
    }


class _SupervisorRegistry:
    """Process-global (task_id → supervisor) map with idempotent start/stop (``SUPERVISOR_REGISTRY``)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_task: dict[str, CDPSupervisor] = {}
        self._home_by_task: dict[str, str] = {}  # profile home that started it (``stop_home``)

    def get(self, task_id: str) -> Optional[CDPSupervisor]:
        with self._lock:
            return self._by_task.get(task_id)

    def _pop(self, task_id: str) -> Optional[CDPSupervisor]:
        with self._lock:
            self._home_by_task.pop(task_id, None)
            return self._by_task.pop(task_id, None)

    def capture(self, task_id: str, *, timeout: float = 10.0) -> CapturedCDP:
        """Public CDP seam for trusted in-process plugins: a handle pinned to this task's
        current connection and default page session (``browser.supervisor_capture``)."""
        from browser.supervisor_capture import capture

        return capture(self, task_id, timeout=timeout)

    def get_or_start(self, task_id: str, cdp_url: str, *, dialog_policy: str = DEFAULT_DIALOG_POLICY,
                     dialog_timeout_s: float = DEFAULT_DIALOG_TIMEOUT_S,
                     start_timeout: float = SUPERVISOR_START_TIMEOUT_S) -> CDPSupervisor:
        """Idempotently ensure a supervisor runs for ``(task_id, cdp_url)``; one bound to a
        different ``cdp_url`` or unhealthy (dead thread / stopped loop) is stopped and replaced. dlz: so
        is one that dialled before its task's payment lock record was parked (``browser_payment_return.stranded``):
        the replacement takes the record back on its first dial, so every later call (a payment action) adopts it."""
        from tools.browser_payment_return import stranded
        home = hermes_home_key()
        with self._lock:
            existing = self._by_task.get(task_id)
            if existing is not None:
                thread, loop = existing._thread, existing._loop
                healthy = thread is not None and thread.is_alive() and loop is not None and loop.is_running()
                if existing.cdp_url == cdp_url and healthy and not stranded(existing):
                    return existing
                self._by_task.pop(task_id, None)
        if existing is not None:
            existing.stop()

        supervisor = CDPSupervisor(task_id=task_id, cdp_url=cdp_url,
                                   dialog_policy=dialog_policy, dialog_timeout_s=dialog_timeout_s)
        supervisor.start(timeout=start_timeout)
        with self._lock:
            # Guard against a concurrent get_or_start from another thread.
            already = self._by_task.get(task_id)
            if already is not None and already.cdp_url == cdp_url:
                supervisor.stop()
                return already
            self._by_task[task_id] = supervisor
            self._home_by_task[task_id] = home
        return supervisor

    def stop(self, task_id: str) -> None:
        supervisor = self._pop(task_id)
        if supervisor is not None:
            supervisor.stop()

    def stop_exact(self, task_id: str, supervisor: CDPSupervisor) -> None:
        """dlz (J-0001): stop ``supervisor``; unregister it only while ``task_id`` still maps to it, so a
        replacement registered meanwhile is neither removed nor stopped."""
        with self._lock:
            if self._by_task.get(task_id) is supervisor:
                self._home_by_task.pop(task_id, None)
                self._by_task.pop(task_id, None)
        supervisor.stop()

    def stop_home(self, home_key: str) -> None:
        """Stop the supervisors one profile home started (``/browser connect`` on a multiplexed gateway)."""
        with self._lock:
            tasks = [task for task, home in self._home_by_task.items() if home == home_key]
        for task_id in tasks:
            self.stop(task_id)

    def stop_all(self) -> None:
        """Stop every running supervisor. For shutdown / test teardown."""
        with self._lock:
            items = list(self._by_task.values())
            self._by_task.clear()
            self._home_by_task.clear()
        for supervisor in items:
            supervisor.stop()


SUPERVISOR_REGISTRY = _SupervisorRegistry()


__all__ = ["SUPERVISOR_REGISTRY", "CDPSupervisor", "SupervisorSnapshot", "_SupervisorRegistry"]
