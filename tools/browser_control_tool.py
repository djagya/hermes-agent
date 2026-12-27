"""``browser_control``: managed browser-control operations without the controller key in model code.

Managed mode (``HERMES_BROWSER_CONTROL_URL`` / ``browser.control_url``) gives
``browser_exec`` a leased slot. Releasing it, minting a human handoff link,
cancelling a native passkey prompt, moving files in and out of the slot and
answering a page dialog used to be hand-written ``urllib`` calls inside
``browser_exec`` code, carrying ``HERMES_BROWSER_CONTROL_KEY`` and the
lease's command token through model-written Python. This tool makes those
calls from Hermes itself: the key is read from the environment or
``HERMES_BROWSER_CONTROL_KEY_FILE`` by ``tools.browser_control_route`` and
the command token from the lease this task holds; neither is ever returned.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Optional
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from tools.registry import registry, tool_error, tool_result

ACTIONS = ("status", "release", "cancel", "handoff", "native_cancel", "upload", "download", "dialog")
HANDOFF_REASONS = ("captcha", "login", "bank_login", "device_approval", "other")
_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_FILE_TIMEOUT_S = 60.0
_DEFAULT_FILE_MAX_MB = 32
_SHA_HEADER = "X-Sha256"
# Fields of a control slot row the model may see. Tokens never ride /v1/status;
# lease ids are left out too: the model does not need them any more.
_STATUS_FIELDS = ("slot_id", "state", "owner", "identity", "mode", "kind", "busy_reason", "chrome_running",
                  "handback_due", "acquired_at", "last_gate_hit")


def _route():
    from tools import browser_control_route

    return browser_control_route


def _available() -> bool:
    try:
        route = _route()
    except ImportError:
        return False
    url = route.control_url()
    return bool(url) and not route.is_disabled_url(url) and url != route.CONFIG_UNREADABLE_URL


_RESEARCH_NAMES = frozenset({"research", "(research)"})


def _lease(task_id: Optional[str], identity: str = "", mode: str = "") -> tuple[Optional[dict], Optional[str]]:
    """The lease this task holds (filtered by identity/mode), or an error message."""
    leases = _route().held_leases_for_task(task_id)
    # dlz: the research slot has no identity; "research" (as the error below names it) picks it.
    research = identity.strip().lower() in _RESEARCH_NAMES
    if research:
        leases = [lease for lease in leases if not lease.get("identity")]
    elif identity:
        leases = [lease for lease in leases if lease.get("identity") == identity]
    if mode:
        leases = [lease for lease in leases if lease.get("mode") == mode]
    if not leases:
        return None, ("This task holds no browser lease" + (f" for identity {identity!r}" if identity else "")
                      + ". Run browser_exec first; it acquires the slot.")
    if len(leases) > 1:
        names = sorted({lease.get("identity") or "research" for lease in leases})
        return None, f"This task holds {len(leases)} leases ({', '.join(names)}); pass identity to pick one."
    return leases[0], None


def _lease_args(lease: dict) -> dict[str, str]:
    route = _route()
    return {"lease_id": lease.get(route.MANAGED_LEASE_ENV, ""), "command_token": lease.get(route.MANAGED_TOKEN_ENV, "")}


def _control_error(reply: dict) -> Optional[str]:
    if not isinstance(reply, dict):
        return "control returned a non-object"
    if reply.get("error"):
        detail = str(reply.get("detail") or "").strip()
        return f"{reply['error']}: {detail}" if detail else str(reply["error"])
    return None


def _workspace(task_id: Optional[str]) -> Optional[str]:
    from tools.browser_use_cli import _workspace_dir

    return _workspace_dir(task_id)


def _public_row(row: dict, mine: set[str]) -> dict[str, Any]:
    out = {k: row.get(k) for k in _STATUS_FIELDS if k in row}
    out["mine"] = row.get("slot_id") in mine
    return out


def _status(task_id: Optional[str]) -> str:
    route = _route()
    data = route.get_json("/v1/status")
    err = _control_error(data)
    if err:
        return tool_error(err)
    held = route.held_leases_for_task(task_id)
    mine = {lease.get(route.MANAGED_SLOT_ENV, "") for lease in held}
    slots = data.get("slots") if isinstance(data.get("slots"), dict) else {}
    handoff = ((data.get("capabilities") or {}).get("handoff") or {}) if isinstance(data.get("capabilities"), dict) else {}
    return tool_result({
        "success": True,
        "slots": [_public_row(row, mine) for row in slots.values() if isinstance(row, dict)],
        "held_by_this_task": [{"slot_id": lease.get(route.MANAGED_SLOT_ENV, ""), "identity": lease.get("identity", ""),
                               "mode": lease.get("mode", "")} for lease in held],
        # Live waiters only (newer control); older control listed every request id.
        "queue_length": data.get("queue_length") if isinstance(data.get("queue_length"), int)
        else len(data.get("queue") or []),
        "handoff_available": bool(handoff.get("available")),
    })


def _release(task_id: Optional[str], identity: str, mode: str, revoke_unused_handoff: bool = False) -> str:
    lease, err = _lease(task_id, identity, mode)
    if err:
        return tool_error(err)
    route = _route()
    slot_id = lease.get(route.MANAGED_SLOT_ENV, "")  # ty: ignore[missing-union-attribute]
    outcome, failure = route.release_lease_outcome(
        dict(lease), revoke_unused_handoff=revoke_unused_handoff, keep_if_revocable=True)  # ty: ignore[no-matching-overload]
    if failure:
        return tool_error(failure, slot_id=slot_id)
    if outcome == route.RELEASE_DEFERRED_REVOCABLE:
        # Nobody opened the link: the lease entry (no daemon) stays so this call can be repeated with the flag.
        return tool_result({"success": True, "released": slot_id, "deferred": True, "revocable": True,
                            "note": "Control keeps the slot while the handoff link is live. Nobody has opened it: "
                                    "if the owner is no longer needed on that tab, call release again with "
                                    "revoke_unused_handoff=true to withdraw the link and free the slot now, and "
                                    "tell the owner the link is withdrawn. Otherwise leave it; control releases "
                                    "when the link is used or expires."})
    if outcome == route.RELEASE_DEFERRED:
        # dlz: control keeps a lease whose handoff link is still open; not an error, never retry.
        return tool_result({"success": True, "released": slot_id, "deferred": True,
                            "note": "Released from your side. Control keeps the slot while the handoff link is "
                                    "still live and frees it when the link is used or expires; do not call "
                                    "release again."})
    if outcome == route.RELEASE_ALREADY_ENDED:
        return tool_result({"success": True, "released": slot_id, "already_ended": True,
                            "note": "Control had already ended this lease; the slot is free."})
    return tool_result({"success": True, "released": slot_id,
                        "note": "The slot is free; the next browser_exec acquires afresh."})


def _cancel(task_id: Optional[str], request_id: str) -> str:
    if not request_id:
        return tool_error("request_id is required: the queued_id (ticket) from a busy browser_exec result.")
    route = _route()
    if not route.ticket_issued_to(task_id, request_id):
        return tool_error("That ticket was not issued to this task; only your own queued acquire can be cancelled.")
    reply = route.post_json("/v1/cancel", {"request_id": request_id, "task": str(task_id or "browser-exec")})
    err = _control_error(reply)
    return tool_error(err) if err else tool_result({"success": True, "cancelled": request_id})


# Tasks that tried to sign in by themselves, the latest last (the gateway is long-lived, so only so many are kept).
_sign_in_tries: dict[str, None] = {}
_SIGN_IN_TRIES_MAX = 256


def note_sign_in_try(task_id: Optional[str]) -> None:
    """``browser_vault`` tried a login fill or a password reset for this task, whatever came of it."""
    task = str(task_id or "default")
    _sign_in_tries.pop(task, None)
    _sign_in_tries[task] = None
    if len(_sign_in_tries) > _SIGN_IN_TRIES_MAX:
        _sign_in_tries.pop(next(iter(_sign_in_tries)), None)


def _handoff_reason_refusal(task_id: Optional[str], reason: str) -> Optional[str]:
    if reason not in HANDOFF_REASONS:
        return f"reason is required: one of {', '.join(HANDOFF_REASONS)}."
    if reason == "login" and str(task_id or "default") not in _sign_in_tries:
        return ("Not handed off: sign in yourself first with browser_vault action=fill, and when no saved login works "
                "reset the password with action=reset_password; hand off a login only after one of them was tried.")
    return None


def _handoff(task_id: Optional[str], identity: str, mode: str, target_id: str, reason: str) -> str:
    if refusal := _handoff_reason_refusal(task_id, reason):
        return tool_error(refusal)
    if not target_id:
        return tool_error("target_id is required: print(current_tab()['targetId']) in browser_exec on the tab "
                          "the owner must see, and pass it unchanged.")
    lease, err = _lease(task_id, identity, mode)
    if err:
        return tool_error(err)
    reply = _route().post_json("/v1/handoff", {**_lease_args(lease), "target_id": target_id})  # ty: ignore[invalid-argument-type]
    err = _control_error(reply)
    if err:
        return tool_error(err, target_id=target_id)
    route = _route()
    route.note_handoff(task_id, lease.get(route.MANAGED_SLOT_ENV, ""), lease.get(route.MANAGED_LEASE_ENV, ""),  # ty: ignore[missing-union-attribute]
                       reply.get("expires_in"))
    from tools import browser_exec_dialogs

    browser_exec_dialogs.note_handoff(task_id)  # the next exec holds beforeunload (the owner's input)
    workspace = _workspace(task_id)
    if workspace:
        try:
            Path(workspace, "handoff-target").write_text(target_id, encoding="utf-8")
        except OSError:
            workspace = None
    out = {"success": True, "url": reply.get("url"), "expires_in": reply.get("expires_in"), "target_id": target_id,
           "note": ("Send exactly this URL to the owner with the action needed, the lifetime and the Return to Sera "
                    "instruction. After he returns the browser, switch_tab(target_id) before anything else.")}
    if workspace:
        out["saved_target"] = str(Path(workspace, "handoff-target"))
    return tool_result(out)


def _native_cancel(task_id: Optional[str], identity: str, mode: str, target_id: str) -> str:
    if not target_id:
        return tool_error("target_id is required: the targetId of the tab showing the native passkey prompt.")
    lease, err = _lease(task_id, identity, mode)
    if err:
        return tool_error(err)
    reply = _route().post_json("/v1/native", {"action": "cancel_prompt", **_lease_args(lease), "target_id": target_id})  # ty: ignore[invalid-argument-type]
    err = _control_error(reply)
    return tool_error(err) if err else tool_result({"success": True, **reply})


def _file_max_bytes() -> int:
    try:
        return int(float(os.environ.get("BROWSER_FILE_MAX_MB") or _DEFAULT_FILE_MAX_MB) * 1024 * 1024)
    except ValueError:
        return _DEFAULT_FILE_MAX_MB * 1024 * 1024


def _file_url(kind: str, name: str, token: str) -> str:
    base = _route().control_url().rstrip("/")
    return f"{base}/v1/files/{kind}/{quote(name)}?{urlencode({'tok': token})}"


def _http_error(exc: HTTPError) -> dict[str, Any]:
    try:
        data = json.loads(exc.read().decode("utf-8") or "{}")
    except (ValueError, OSError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    return {"status": exc.code, "error": str(data.get("error") or "unavailable"), "detail": str(data.get("detail") or "")}


def _upload(task_id: Optional[str], identity: str, mode: str, path: str, name: str) -> str:
    if not path:
        return tool_error("path is required: the local file to stage into the browser.")
    from tools.browser_upload_policy import check_upload_source

    source, refusal = check_upload_source(path, _workspace(task_id))
    if source is None:
        return tool_error(refusal)
    name = name or source.name
    if not _NAME_RE.match(name) or ".." in name:
        return tool_error("name must match [A-Za-z0-9._-]{1,128} with no '..' (it becomes /staging/<name>).")
    size = source.stat().st_size
    if size > _file_max_bytes():
        return tool_error(f"{size} bytes is over the slot file limit ({_file_max_bytes()} bytes).")
    lease, err = _lease(task_id, identity, mode)
    if err:
        return tool_error(err)
    body = source.read_bytes()
    digest = hashlib.sha256(body).hexdigest()
    token = _lease_args(lease)["command_token"]  # ty: ignore[invalid-argument-type]
    req = Request(_file_url("staging", name, token), data=body, method="PUT",
                  headers={_SHA_HEADER: digest, "Content-Type": "application/octet-stream"})
    try:
        with urlopen(req, timeout=_FILE_TIMEOUT_S) as resp:
            resp.read()
    except HTTPError as exc:
        failure = _http_error(exc)
        return tool_error(f"{failure['error']}: {failure['detail'] or 'upload refused'}", http_status=failure["status"])
    except OSError as exc:
        return tool_error(f"unavailable: control unreachable ({type(exc).__name__})")
    return tool_result({"success": True, "staged": f"/staging/{name}", "sha256": digest, "bytes": len(body),
                        "note": "Point the file input at the staged path with DOM.setFileInputFiles in browser_exec."})


def _download(task_id: Optional[str], identity: str, mode: str, name: str) -> str:
    if not name or not _NAME_RE.match(name) or ".." in name:
        return tool_error("name is required: the downloaded file's basename ([A-Za-z0-9._-]{1,128}).")
    workspace = _workspace(task_id)
    if not workspace:
        return tool_error("No browser workspace for this task; run browser_exec first.")
    lease, err = _lease(task_id, identity, mode)
    if err:
        return tool_error(err)
    token = _lease_args(lease)["command_token"]  # ty: ignore[invalid-argument-type]
    try:
        with urlopen(Request(_file_url("downloads", name, token), method="GET"), timeout=_FILE_TIMEOUT_S) as resp:
            body = resp.read()
            claimed = (resp.headers.get(_SHA_HEADER) or "").strip().lower()
    except HTTPError as exc:
        failure = _http_error(exc)
        if failure["status"] == 409 and "incomplete" in failure["detail"]:
            return tool_result({"success": False, "pending": True, "status": failure["status"],
                                "detail": failure["detail"] or "not there yet",
                                "note": "The download has not finished. Wait, then call download again."})
        if failure["status"] == 404:
            # dlz: 404 is "not in the browser's downloads", not "still downloading"; files the
            # exec code wrote are already in the workspace and never land here.
            return tool_result({"success": False, "pending": "maybe", "status": 404, "error_type": "not_downloaded",
                                "error": f"{name} is not in the browser's downloads folder.",
                                "next": "Only files Chrome itself downloaded land there. If you clicked a download "
                                        "a moment ago, wait once and retry; files your browser_exec code wrote "
                                        "are already in the workspace, so do not call download for them."})
        return tool_error(f"{failure['error']}: {failure['detail'] or 'download refused'}", http_status=failure["status"])
    except OSError as exc:
        return tool_error(f"unavailable: control unreachable ({type(exc).__name__})")
    digest = hashlib.sha256(body).hexdigest()
    if not claimed or claimed != digest:
        return tool_error("Download bytes do not match control's X-Sha256; nothing was saved. Retry once.")
    target_dir = Path(workspace, "downloads")
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / name
    tmp = target.with_name(f".{name}.part")
    tmp.write_bytes(body)
    os.replace(tmp, target)
    return tool_result({"success": True, "path": str(target), "sha256": digest, "bytes": len(body)})


def _dialog(task_id: Optional[str], dialog_action: str, dialog_id: str, prompt_text: Optional[str]) -> str:
    if dialog_action not in {"accept", "dismiss"}:
        return tool_error("dialog_action must be 'accept' or 'dismiss'.")
    from tools import browser_exec_dialogs

    reply = browser_exec_dialogs.respond(task_id, action=dialog_action, dialog_id=dialog_id, prompt_text=prompt_text)
    if reply.get("error_type"):  # dlz: payment_surface_locked keeps its type
        return json.dumps({"success": False, "error_type": reply["error_type"], "error": str(reply.get("error"))})
    if not reply.get("ok"):
        return tool_error(str(reply.get("error") or "dialog not answered"))
    return tool_result({"success": True, "answered": dialog_action, "dialog": reply.get("dialog")})


def browser_control(args: dict, task_id: Optional[str] = None) -> str:
    action = str(args.get("action") or "").strip()
    identity = str(args.get("identity") or "").strip()
    mode = str(args.get("mode") or "").strip()
    if action not in ACTIONS:
        return tool_error(f"action must be one of {', '.join(ACTIONS)}.")
    if action == "status":
        return _status(task_id)
    if action == "release":
        return _release(task_id, identity, mode, args.get("revoke_unused_handoff") is True)
    if action == "cancel":
        return _cancel(task_id, str(args.get("request_id") or "").strip())
    if action == "handoff":
        return _handoff(task_id, identity, mode, str(args.get("target_id") or "").strip(),
                        str(args.get("reason") or "").strip())
    if action == "native_cancel":
        return _native_cancel(task_id, identity, mode, str(args.get("target_id") or "").strip())
    if action == "upload":
        return _upload(task_id, identity, mode, str(args.get("path") or "").strip(), str(args.get("name") or "").strip())
    if action == "download":
        return _download(task_id, identity, mode, str(args.get("name") or "").strip())
    prompt = args.get("prompt_text")
    return _dialog(task_id, str(args.get("dialog_action") or "").strip(), str(args.get("dialog_id") or "").strip(),
                   None if prompt is None else str(prompt))


BROWSER_CONTROL_SCHEMA = {
    "name": "browser_control",
    "description": (
        "Managed browser slot operations for the lease this task's browser_exec holds. The controller key and "
        "lease tokens stay inside Hermes. Actions: status (slots, which are yours, handoff availability); "
        "release (free your slot now; a handoff link nobody opened keeps it, then revoke_unused_handoff=true frees it); cancel (drop a queued acquire: request_id = queued_id from a busy "
        "result); handoff (single-use link for the owner to finish a step only a person can do on exactly target_id, "
        "the targetId printed from current_tab() in browser_exec; needs reason; returns url + expires_in); native_cancel (one "
        "Escape for Chrome's native passkey prompt on target_id); upload (local path -> /staging/<name> in "
        "the browser); download (finished file <name> from the browser's downloads -> your workspace, "
        "sha256-checked); dialog (answer a pending page dialog from a browser_exec result: dialog_action "
        "accept|dismiss, dialog_id, prompt_text for prompts). Pass identity when the task holds more than one lease."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": list(ACTIONS)},
            "identity": {"type": "string", "description": "Which held lease (the identity used with browser_exec; research for the research slot)."},
            "mode": {"type": "string", "enum": ["research", "qa"]},
            "request_id": {"type": "string", "description": "cancel: the queued_id from a busy result."},
            "target_id": {"type": "string", "description": "handoff / native_cancel: CDP targetId of the exact tab."},
            "reason": {"type": "string", "enum": list(HANDOFF_REASONS),
                       "description": "handoff: what the owner must do. login is refused until browser_vault fill or "
                                      "reset_password was tried in this task; a bank's own sign-in is bank_login; never send a "
                                      "sign-in as other."},
            "path": {"type": "string", "description": "upload: local file to stage."},
            "name": {"type": "string", "description": "upload: staging name (default the file name); download: file name."},
            "dialog_action": {"type": "string", "enum": ["accept", "dismiss"]},
            "dialog_id": {"type": "string", "description": "dialog: id from the result's dialogs.pending."},
            "prompt_text": {"type": "string", "description": "dialog: text for a prompt() dialog."},
            "revoke_unused_handoff": {"type": "boolean", "description": "release: withdraw a handoff link the owner has not opened, so the lease can be released."},
        },
        "required": ["action"],
    },
}


registry.register(
    name="browser_control",
    toolset="browser-use",
    schema=BROWSER_CONTROL_SCHEMA,
    handler=lambda args, **kw: browser_control(args, task_id=kw.get("task_id")),
    check_fn=_available,
    emoji="🧭",
)
