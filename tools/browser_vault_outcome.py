"""Why a vault write did not happen: the writer's per-field codes, the ``form_in_frame`` refusal for frames the
inspection cannot enter, and the one INFO record per vault action. Counts and fixed codes only: nothing here sees a
secret value."""

from __future__ import annotations

import logging
from typing import Any, Optional

# The records keep the facade's logger name (operators grep "tools.browser_vault_tool").
logger = logging.getLogger("tools.browser_vault_tool")

LOGIN_REASONS = {
    "password_field_ambiguous": ("Several password fields fit equally well (in different frames or origins), so "
                                 "none was filled. Nothing was written."),
    "password_outside_open_dialog": ("A dialog is open on the page and holds no password field; the password "
                                     "fields behind it were not filled. Nothing was written."),
}


def fill_reasons(parsed: Any, most: int) -> Optional[list[str]]:
    """The writer's per-field codes, or None when absent or not one fixed code per fill (never echoed)."""
    from agent.vault_login_classifier import FILL_REASONS

    reasons = parsed.get("reasons") if isinstance(parsed, dict) else None
    if not isinstance(reasons, list) or len(reasons) != most or not all(r in FILL_REASONS for r in reasons):
        return None
    return list(reasons)


def frames_refusal(task_id: str, meta: Any) -> Optional[dict[str, Any]]:
    """``form_in_frame`` when the page embeds frames the inspection could not enter (another origin): the form
    may be inside one. Same-origin frames are already inspected and filled like the page itself. Names only the
    frame origins that are saved on the item (they can be opened directly); counts the rest."""
    from agent.vault_login_classifier import FRAME_PROBE_JS
    from tools import browser_vault_tool as vault
    from tools.browser_vault_context import saved_origins

    res = vault._eval_js(task_id, FRAME_PROBE_JS)
    origins = vault._parse_json_result(res.get("result")) if res.get("success") else None
    if isinstance(origins, str):
        origins = vault._parse_json_result(origins)
    if not isinstance(origins, list):
        return None
    frames = [o for o in origins if isinstance(o, str) and o.startswith(("https://", "http://"))][:20]
    if not frames:
        return None
    saved = [o for o in frames if meta is not None and o in saved_origins(meta)]
    out: dict[str, Any] = {"success": False, "error_type": "form_in_frame", "frames_not_inspected": len(frames),
                           "error": ("No fillable field on the page itself, and it embeds frames from another origin "
                                     "that Hermes cannot reach from the page; the form may be inside one. Nothing "
                                     "was written.")}
    if saved:
        out["saved_frame_origins"] = saved
        out["next"] = ("A frame is on an origin saved on this item: open that frame's address in the tab with "
                       "browser_exec, then call fill again.")
    else:
        out["next"] = "Open the login form's own page (the frame's address) if you can find it, else ask the user."
    return out


def on_bank_slot(task_id: str) -> bool:
    """The tab's browser slot is a sensitive* (bank-like) one, or unknown: fail closed, nothing in the vault marks
    a bank, so an unknown slot is treated like one."""
    from tools.browser_use_cli import vault_route

    slot = str(vault_route(task_id).get("slot_id") or "")
    return not slot or slot.startswith("sensitive")


LOGGED_ACTIONS = ("fill", "enter_code", "save_login", "letter_login", "reset_password", "enroll_totp", "set_pin")


def log_outcome(args: dict[str, Any], result: dict[str, Any]) -> None:
    """One INFO line per fill / enter_code (signup and reset are fill purposes): counts and fixed
    codes only, never a value, a page text, an origin or a handle."""
    action = str(args.get("action") or "")
    if action not in LOGGED_ACTIONS:
        return

    def code(key: str) -> str:
        value = result.get(key)
        return value if isinstance(value, str) and value.replace("_", "").replace("-", "").isalnum() and len(value) <= 48 else "-"

    filled = result.get("filled_fields")
    purpose = str(args.get("purpose") or "login") if action == "fill" else str(args.get("code_source") or "-")
    logger.info("browser_vault %s purpose=%s success=%s error_type=%s reason=%s kind=%s filled=%s",
                action, purpose if purpose in ("login", "signup", "reset", "recovery", "otp", "-") else "other",
                result.get("success") is True, code("error_type"), code("reason"), code("kind"),
                str(filled) if type(filled) is int else "-")
