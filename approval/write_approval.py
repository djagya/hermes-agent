#!/usr/bin/env python3
"""Write-approval gate + pending store for memory and skill writes.

A per-subsystem boolean ``write_approval`` gates the agent's cross-session writes —
**memory** (MEMORY.md / USER.md) and **skills** (SKILL.md + files) — from either
origin (**foreground** turn or **background_review** fork). The gate is enforced
by the subsystem tools that own these writes (``memory``, ``skill_manage``);
the generic file tools (``write_file``/``patch``) do not consult it (#60440
tracks closing that gap). ``false`` (default) writes freely; ``true`` never
commits directly: it prompts inline (memory, interactive CLI only) or **stages**
the write under
``<HERMES_HOME>/pending/{memory,skills}/<id>.json`` for out-of-band review. An unreadable
config or value counts as ``true``: the write waits for review instead of slipping past it.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import logging
import os
import re
import time
import uuid
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional

from hermes_constants import get_hermes_home, mkdir_under_hermes_home
from tools.skill_usage import skill_file_lock
from utils import atomic_json_write
from utils.files import fsync_directory

logger = logging.getLogger(__name__)

# Subsystem identifiers
MEMORY = "memory"
SKILLS = "skills"
_SUBSYSTEMS = (MEMORY, SKILLS)

# Per-subsystem config key. Intentionally a single boolean with no "block all writes"
# state — to disable a subsystem use its own enable flag (e.g. ``memory.memory_enabled``).
CONFIG_KEY = "write_approval"
_FALSY_STRINGS = frozenset({"off", "false", "no", "0", "disabled"})
PENDING_SCHEMA_VERSION = 2


class PendingWriteError(RuntimeError):
    """A pending record could not be stored, or cannot be trusted."""


# Set while ``apply_pending_record`` runs its callback: the one write it may make, once.
_pending_apply_capability: ContextVar[Optional[dict[str, Any]]] = ContextVar("pending_apply_capability", default=None)


# --- Config resolution ---

def write_approval_enabled(subsystem: str) -> bool:
    """Read ``<subsystem>.write_approval``: an unset key is off, anything unreadable is on."""
    if subsystem not in _SUBSYSTEMS:
        return True
    try:
        from hermes_cli.config import load_config, cfg_get
        return _normalize_enabled(cfg_get(load_config(), subsystem, CONFIG_KEY, default=False))
    except Exception:
        logger.exception("Cannot read %s.%s; staging writes for approval", subsystem, CONFIG_KEY)
        return True


def _normalize_enabled(value: Any) -> bool:
    """Only an explicit "off" value opens the gate. The string branch covers hand-edited
    configs (YAML already parses bare on/off/yes/no)."""
    if isinstance(value, bool):
        return value
    return not (isinstance(value, str) and value.strip().lower() in _FALSY_STRINGS)


# --- Pending store (file-backed) ---
#
# A record is ``pending`` until an approval claims it. The claim (``applying``) is on disk before the
# target is touched, so an approval that dies half-way leaves a quarantined record, never a second write.

def _pending_dir(subsystem: str) -> Path:
    return get_hermes_home() / "pending" / subsystem


def _pending_path(subsystem: str, pending_id: str) -> Path:
    # 32 characters: ids minted before this store took over the shorter form.
    if not isinstance(pending_id, str) or not re.fullmatch(r"[0-9a-f]{8}(?:[0-9a-f]{24})?", pending_id):
        raise ValueError("Invalid pending write id")
    return _pending_dir(subsystem) / f"{pending_id}.json"


def _pending_files(subsystem: str) -> list:
    d = _pending_dir(subsystem)
    return list(d.glob("*.json")) if d.exists() else []


@contextmanager
def _pending_lock(subsystem: str) -> Iterator[None]:
    """Hold one subsystem's queue across processes (re-entrant in a thread). Never held while a
    target is written."""
    if subsystem not in _SUBSYSTEMS:
        raise PendingWriteError(f"unknown pending subsystem: {subsystem}")
    directory = _pending_dir(subsystem)
    for path in (directory.parent, directory):
        mkdir_under_hermes_home(path)
        path.chmod(0o700)
    with skill_file_lock(directory / ".pending.lock"):
        yield


def _payload_sha256(payload: dict[str, Any]) -> str:
    text = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _read_record(subsystem: str, pending_id: str, *, current: bool = False) -> dict[str, Any]:
    """One verified record. ``current`` also refuses a record from before payloads were hashed."""
    try:
        record = json.loads(_pending_path(subsystem, pending_id).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise PendingWriteError("pending record disappeared") from None
    if (not isinstance(record, dict) or record.get("id") != pending_id or record.get("subsystem") != subsystem
            or not isinstance(record.get("payload"), dict)
            or not isinstance(record.get("created_at"), (int, float))
            or record.setdefault("state", "pending") not in {"pending", "applying"}):
        raise PendingWriteError("pending record is malformed")
    if record.get("schema_version") == PENDING_SCHEMA_VERSION:
        if record.get("payload_sha256") != _payload_sha256(record["payload"]):
            raise PendingWriteError("pending record payload hash mismatch")
    elif current:
        raise PendingWriteError("pending record must be restaged under the current schema")
    return record


def _write_record(record: dict[str, Any]) -> None:
    """Durably write one record and read it back."""
    path = _pending_path(record["subsystem"], record["id"])
    atomic_json_write(path, record, mode=0o600, fsync_dir=True)
    if _read_record(record["subsystem"], record["id"], current=True) != record:
        raise PendingWriteError(f"pending record read-back mismatch: {path}")


def _remove_record(record: dict[str, Any]) -> None:
    path = _pending_path(record["subsystem"], record["id"])
    path.unlink()
    fsync_directory(path.parent)


def _end_claim(claim: dict[str, Any], restore: Optional[dict[str, Any]] = None) -> None:
    """Put the claimed record back as ``restore``, or delete it, provided the claim is still the one on disk."""
    with _pending_lock(claim["subsystem"]):
        if _read_record(claim["subsystem"], claim["id"], current=True) != claim:
            raise PendingWriteError("the claimed record changed while it was being applied")
        if restore is None:
            _remove_record(claim)
        else:
            _write_record(restore)


def stage_write(subsystem: str, payload: dict[str, Any], *, summary: str, origin: str) -> dict[str, Any]:
    """Durably persist a pending write and return its record (``id`` + metadata). ``payload`` is the
    exact kwargs to replay the write on approval; ``origin`` is ``foreground`` or
    ``background_review``. A payload that is already queued returns its existing record. Raises
    ``PendingWriteError`` when the record is not safely on disk, so nobody reports a lost write
    as staged."""
    try:
        payload = json.loads(json.dumps(payload))  # as every later reader will see it
        digest = _payload_sha256(payload)
        with _pending_lock(subsystem):
            for queued in list_pending(subsystem):
                if queued.get("schema_version") == PENDING_SCHEMA_VERSION and queued["payload_sha256"] == digest:
                    return queued
            pid = uuid.uuid4().hex[:8]
            while _pending_path(subsystem, pid).exists():
                pid = uuid.uuid4().hex[:8]
            record = {
                "schema_version": PENDING_SCHEMA_VERSION, "id": pid, "subsystem": subsystem,
                "action": payload.get("action", ""), "summary": (summary or "").strip(),
                "origin": origin or "foreground", "created_at": time.time(), "state": "pending",
                "payload": payload, "payload_sha256": digest,
            }
            try:
                _write_record(record)
            except BaseException:
                _pending_path(subsystem, pid).unlink(missing_ok=True)
                raise
            return record
    except Exception as exc:
        logger.error("Failed to stage pending %s write: %s", subsystem, exc, exc_info=True)
        raise PendingWriteError(f"failed to durably stage pending {subsystem} write: {exc}") from exc


def list_pending(subsystem: str) -> list[dict[str, Any]]:
    """Return all pending records for ``subsystem``, oldest first."""
    records: list[dict[str, Any]] = []
    for p in _pending_files(subsystem):
        record = get_pending(subsystem, p.stem)
        if record is not None:
            records.append(record)
        else:
            logger.warning("Skipping unreadable pending record: %s", p)
    records.sort(key=lambda r: r["created_at"])
    return records


def get_pending(subsystem: str, pending_id: str) -> Optional[dict[str, Any]]:
    """Return a single verified record by id, or None."""
    try:
        return _read_record(subsystem, pending_id)
    except Exception:
        return None


def consume_pending_apply_capability(subsystem: str, payload: dict[str, Any]) -> bool:
    """Called by the target's writer right before it writes. True once, and only inside
    ``apply_pending_record`` for this very payload."""
    capability = _pending_apply_capability.get()
    if (capability is None or capability["consumed"] or capability["subsystem"] != subsystem
            or capability["payload_sha256"] != _payload_sha256(payload)):
        return False
    capability["consumed"] = True
    return True


def apply_pending_record(subsystem: str, pending_id: str, callback: Callable[[dict[str, Any]], tuple[bool, str]],
                         expected_payload_sha256: Optional[str] = None) -> tuple[bool, str]:
    """Claim one pending record, apply it with ``callback(record) -> (ok, message)`` and delete it.

    The digest the approver reviewed (``expected_payload_sha256``) must still be the record's. The
    callback runs outside the queue lock and must consume the capability before it writes: a failure
    before that returns the record to ``pending``; after it, the target may have changed, so the
    record stays quarantined in ``applying`` until ``resolve_applying``.
    """
    try:
        with _pending_lock(subsystem):
            record = _read_record(subsystem, pending_id, current=True)
            if expected_payload_sha256 is not None and record["payload_sha256"] != expected_payload_sha256:
                return False, ("the record is not the one that was reviewed (expected_payload_sha256 mismatch); "
                               "nothing was applied")
            if record["state"] != "pending":
                return False, ("the record is quarantined in applying state: check its target, then use "
                               f"/{subsystem} resolve {pending_id} applied|not-applied")
            claim = {**record, "state": "applying", "applying_started_at": time.time()}
            _write_record(claim)

        capability = {"subsystem": subsystem, "payload_sha256": record["payload_sha256"], "consumed": False}
        token = _pending_apply_capability.set(capability)
        ok, message = False, ""
        try:
            ok, message = callback(claim)
        except Exception as exc:
            logger.exception("Applying pending %s/%s failed", subsystem, pending_id)
            message = str(exc)
        finally:
            _pending_apply_capability.reset(token)
            if not capability["consumed"]:
                _end_claim(claim, restore=record)
        if not capability["consumed"]:
            return False, "the write reported success without consuming its capability" if ok else message
        if not ok:
            return False, f"the write failed after it began; the record remains quarantined in applying state: {message}"
        try:
            _end_claim(claim)
        except Exception as exc:
            raise PendingWriteError(f"the approved target may already be mutated, but its record could not be "
                                    f"removed and remains quarantined in applying state: {exc}") from exc
        return True, message
    except Exception as exc:
        logger.error("Failed to apply pending %s/%s: %s", subsystem, pending_id, exc, exc_info=True)
        return False, str(exc)


def discard_pending(subsystem: str, pending_id: str, expected_payload_sha256: Optional[str] = None) -> bool:
    """Delete a record that is still ``pending``, and only the reviewed one when its digest is given.
    True on success. An ``applying`` record is the only trace of an uncertain write, so it stays."""
    try:
        with _pending_lock(subsystem):
            record = _read_record(subsystem, pending_id)
            if record["state"] != "pending" or (
                    expected_payload_sha256 is not None and record.get("payload_sha256") != expected_payload_sha256):
                logger.warning("Kept pending %s/%s: quarantined, or not the reviewed record", subsystem, pending_id)
                return False
            _remove_record(record)
            return True
    except Exception as e:
        logger.warning("Did not discard pending %s/%s: %s", subsystem, pending_id, e)
    return False


def resolve_applying(subsystem: str, pending_id: str, resolution: str) -> tuple[bool, str]:
    """End a quarantine after someone checked the target: ``not-applied`` makes the record approvable
    again, ``applied`` moves it to ``resolved/`` as evidence. Never inspects the target itself."""
    if resolution not in {"applied", "not-applied"}:
        return False, "resolution must be 'applied' or 'not-applied'"
    try:
        with _pending_lock(subsystem):
            record = _read_record(subsystem, pending_id, current=True)
            if record["state"] != "applying":
                return False, "pending record is not quarantined in applying state"
            if resolution == "not-applied":
                _write_record({**{k: v for k, v in record.items() if k != "applying_started_at"}, "state": "pending"})
                return True, "not applied; the record is pending again"
            archive = _pending_dir(subsystem) / "resolved" / f"{pending_id}.json"
            atomic_json_write(archive, {"id": pending_id, "subsystem": subsystem, "resolution": resolution,
                                        "resolved_at": time.time(), "record": record}, mode=0o600, fsync_dir=True)
            _remove_record(record)
            return True, "applied; the record was archived"
    except Exception as exc:
        logger.error("Failed to resolve pending %s/%s: %s", subsystem, pending_id, exc, exc_info=True)
        return False, str(exc)


def pending_count(subsystem: str) -> int:
    """Cheap count of pending records (for notification badges)."""
    with suppress(OSError):
        return len(_pending_files(subsystem))
    return 0


# --- Write origin ---

def current_origin() -> str:
    """``foreground`` or ``background_review`` — reuses the skill-provenance ContextVar
    the background review fork sets; foreground turns leave it at the default."""
    with suppress(Exception):
        from tools.skill_provenance import get_current_write_origin
        return get_current_write_origin()
    return "foreground"


# --- Gate decision ---

@dataclass(slots=True, kw_only=True)
class GateDecision:
    """Result of evaluating the write gate; exactly one flag is True. ``allow``: do the real write;
    ``blocked``: user denied the inline prompt (``message`` says why); ``stage``: caller must
    ``stage_write`` the payload and answer with ``staged_message``."""

    allow: bool = False
    blocked: bool = False
    stage: bool = False
    message: str = ""


def _slash_review_surface() -> bool:
    """Whether the ACTIVE turn has a human who can type ``/<subsystem> pending``: the interactive
    CLI, TUI/desktop (exec route), and chat-gateway sessions all answer it now. Headless worker
    contexts — cron (``HERMES_CRON_SESSION``), kanban (``HERMES_KANBAN_TASK``) and the unattended
    programmatic platforms (api_server, webhook delivery) — have nobody at a prompt, so the staged
    hint must not name a command nobody can deliver (#98330); it names the pending dir instead."""
    def _env(name: str) -> str:
        try:
            from gateway.session_context import get_session_env
            return get_session_env(name, "") or ""
        except Exception:  # standalone/tests: process env is the fallback
            return os.environ.get(name, "") or ""
    if _env("HERMES_KANBAN_TASK").strip():
        return False
    try:
        from utils import is_truthy_value
        if is_truthy_value(_env("HERMES_CRON_SESSION")):
            return False
    except Exception:
        pass
    platform = (_env("HERMES_SESSION_PLATFORM") or os.environ.get("HERMES_PLATFORM", "")).strip().lower()
    return platform not in {"webhook", "msgraph_webhook", "api_server"}


def staged_message(subsystem: str, record_id: str, reason: str = "") -> str:
    """The reply for a staged write: why it waits, its id and the exact commands that review and approve it."""
    review = f"/skills diff {record_id}" if subsystem == SKILLS else f"/{subsystem} pending"
    commands = f"{review}, then /{subsystem} approve {record_id}"
    if _slash_review_surface():
        where = f"review with {commands}"
    else:
        where = f"pending records live in {_pending_dir(subsystem)} (from an interactive CLI session: {commands})"
    return (f"Staged for approval as {record_id} ({reason or f'{subsystem}.write_approval is on'}). "
            f"Not yet saved — {where}.")


def evaluate_gate(subsystem: str, *, inline_summary: str = "", inline_detail: str = "") -> GateDecision:
    """Decide what to do with a pending write: gate off → allow; gate on + skills (any origin) or
    background → stage; gate on + memory + foreground → inline prompt when an interactive channel
    exists, else stage. The gate only ever delays a write, never silently refuses it; ``blocked``
    is produced only when the user actively denies the inline prompt."""
    if not write_approval_enabled(subsystem):
        return GateDecision(allow=True)
    # Skills are too big to review inline; a background write runs in a daemon thread with no user.
    if subsystem == SKILLS or current_origin() == "background_review":
        return GateDecision(stage=True)
    granted = _prompt_inline_memory_approval(inline_summary, inline_detail)
    if granted is None:
        return GateDecision(stage=True)
    if granted:
        return GateDecision(allow=True)
    return GateDecision(blocked=True, message="Memory write denied by user. The change was not saved.")


def _prompt_inline_memory_approval(summary: str, detail: str) -> Optional[bool]:
    """Prompt inline for a memory write: True approved, False denied, None → stage. Uses the per-thread
    CLI approval callback (``tools.terminal_tool.set_approval_callback``) directly, not
    ``prompt_dangerous_approval``: that wrapper falls back to ``input()`` (deadlock-prone under
    prompt_toolkit; silent deny in gateway sessions) and turns callback errors into a deny, whereas
    here a missing channel or failed prompt must stage instead.

    ``hermes chat -q`` (and so every kanban worker), cron and unattended platforms can register a callback too,
    but nobody answers it: stage at once instead of waiting the approval timeout. See #15216.
    """
    from approval.context import _no_user_can_answer
    if _no_user_can_answer():
        return None
    try:
        from tools.terminal_tool import _get_approval_callback
    except Exception:
        return None
    callback = _get_approval_callback()
    if callback is None:
        return None
    header = summary.strip() or "Save to memory?"
    try:
        from approval.prompt import callback_accepts
        extra = {"title": "Save to memory?"} if callback_accepts(callback, "title") else {}
        choice = callback(detail.strip() or header, f"Save to memory: {header}", allow_permanent=False, **extra)
    except Exception as e:
        logger.error("Inline memory approval prompt failed: %s", e)
        return None
    # unknown outcome → stage rather than drop
    return {"once": True, "session": True, "deny": False}.get(choice)


# --- Skill-specific helpers (gist + diff for the review affordances) ---

_GIST_TEMPLATES = {"write_file": "write {file_path} in '{name}'", "remove_file": "remove {file_path} from '{name}'",
                   "delete": "delete skill '{name}'"}


def skill_gist(action: str, name: str, *, content: str = "", file_path: str = "",
               old_string: str = "", new_string: Optional[str] = None) -> str:
    """One-line heuristic gist (no model call) for a pending skill write: create/edit use
    the frontmatter ``description:``; patch/write_file describe the size of the change."""
    if (action in {"create", "edit"} or (action == "patch" and not old_string and new_string is None)) and content:
        desc = _frontmatter_description(content)
        size = f"{len(content) // 1024 + 1} KB" if len(content) >= 1024 else f"{len(content)} chars"
        return f"{'create' if action == 'create' else 'rewrite'} '{name}'{f' — {desc}' if desc else ''} ({size})"
    if action == "patch":
        removed = old_string.count("\n") + 1 if old_string else 0
        added = new_string.count("\n") + 1 if new_string else 0
        return f"patch '{name}' {file_path or 'SKILL.md'} (+{added}/-{removed} lines)"
    return _GIST_TEMPLATES.get(action, "{action} '{name}'").format(action=action, name=name, file_path=file_path)


def _frontmatter_description(content: str) -> str:
    """Extract the ``description:`` value from SKILL.md YAML frontmatter (≤140 chars)."""
    m = re.search(r"^description:\s*(.+)$", content, re.MULTILINE)
    return m.group(1).strip().strip("'\"")[:140] if m else ""


def _skill_manager():
    # The manager itself imports approval code. Load only for skill previews.
    try:
        from tools import skill_manager_tool  # health: allow PLC0415 -- defer the skill tool registry until preview
    except Exception:
        logger.debug("Skill manager unavailable for preview", exc_info=True)
        return None
    return skill_manager_tool


def _find_skill_path(name: str) -> Optional[Path]:
    """Directory of an installed skill, or None if unknown / lookup unavailable."""
    manager = _skill_manager()
    if manager is None:
        return None
    found = manager._find_skill(name)
    return found["path"] if found else None


def _staged_base(name: str, target_label: str, staged: Optional[dict[str, dict[str, str]]]) -> str:
    """What an op diffs against: the content earlier ops of the same batch left in this file,
    else the on-disk copy (empty for a file that does not exist yet)."""
    files = (staged or {}).get(name)
    if files and target_label in files:
        return files[target_label]
    skill_dir = _find_skill_path(name)
    if not skill_dir:
        return ""
    with suppress(Exception):
        p = skill_dir / target_label
        if p.exists():
            return p.read_text(encoding="utf-8-sig")
    return ""


def _preview_action(payload: dict[str, Any]) -> str:
    """A content-only patch runs the same SKILL.md rewrite as legacy edit."""
    action = payload.get("action", "")
    if action == "patch" and payload.get("content"):
        return "edit"
    return action


def skill_pending_diff(
    record: dict[str, Any], staged: Optional[dict[str, dict[str, str]]] = None
) -> str:
    """Full content (create) or unified diff vs. the base file (edit/patch/write_file),
    rendered by /skills diff <id> on surfaces that can show it. ``staged`` carries the file
    contents the earlier ops of a batch left behind, so op *i* diffs against ops 1..*i-1* and
    disk is read only for files no earlier op touched. A staged batch renders each op's diff
    under its gist header (single-op path below is unchanged)."""
    return _preview_op(record.get("payload", {}), staged)[0]


def _preview_op(payload, staged) -> tuple[str, Optional[str]]:
    """Return display text and the action to fold, or None on a rejected patch."""
    action = _preview_action(payload)
    name = payload.get("name", "")
    if payload.get("action") == "patch":
        manager = _skill_manager()
        if manager is None:
            return "(patch preview unavailable: skill manager could not load)", None
        error = manager._op_shape_error("patch", payload)
        if not error and action == "edit":
            error = manager._validate_frontmatter(payload["content"])
        if error:
            return f"(patch would fail: {error})", None
    if action == "batch":
        return _batch_pending_diff(payload), None
    if action == "create":
        return (payload.get("content") or ""), action
    if action not in {"edit", "patch", "write_file"}:
        return {"remove_file": f"remove file: {payload.get('file_path')} from skill '{name}'",
                "delete": f"delete skill '{name}'"}.get(action, f"({action} on '{name}')"), action

    # patch/write_file target a file inside the skill; edit always targets SKILL.md.
    target_label = "SKILL.md" if action == "edit" else (payload.get("file_path") or "SKILL.md")
    current = _staged_base(name, target_label, staged)

    if action == "patch":
        old_s, new_s = payload.get("old_string") or "", payload.get("new_string") or ""
        if not current:
            new = f"(patch {old_s!r} → {new_s!r})"
        else:
            # Fold through the same matcher approve will run, so the preview can't
            # fabricate a result the approve path would reject (repeated anchor without
            # replace_all, whitespace-only anchor, escape drift, old_string == new_string).
            folded, patch_err = _fold_patch(current, old_s, new_s, payload.get("replace_all"))
            if patch_err:
                return f"(patch would fail: {patch_err})", None
            new = folded
    else:
        new = payload.get("content" if action == "edit" else "file_content") or ""
    diff = difflib.unified_diff(current.splitlines(keepends=True), new.splitlines(keepends=True),
                                fromfile=f"a/{target_label}", tofile=f"b/{target_label}")
    return ("".join(diff) or "(no textual change)"), action


def _fold_patch(base: str, old_string: str, new_string: str, replace_all: Any = False
                ) -> tuple[str, Optional[str]]:
    """Fold one patch op through ``fuzzy_find_and_replace`` — the SAME matcher the approve
    path runs (``_patch_skill`` / ``apply_skill_pending``) — so a previewed diff is exactly
    what an approval would commit, and a patch approval would reject (repeated anchor with
    ``replace_all`` unset, whitespace-only anchor, escape drift, ``old_string == new_string``)
    renders as an explicit failed-patch note instead of a fabricated folded result.

    Returns ``(folded_content, None)`` or ``(base, error)``; base is returned unchanged on
    error so the caller can still render the unchanged content, matching the engine's own
    ``(content, 0, None, error)`` contract. Local import: keeps write_approval importable
    without the tool chain (fuzzy_match is core-adjacent but guarded for safety anyway).
    """
    from tools.builtin.files.fuzzy import fuzzy_find_and_replace
    folded, match_count, _strategy, error = fuzzy_find_and_replace(
        base, old_string, str(new_string), bool(replace_all))
    if error or match_count == 0:
        return base, error or "Could not find a match for old_string in the file"
    return folded, None


def _fold_staged(staged: dict[str, dict[str, str]], action: str, name: str,
                 op: dict[str, Any]) -> None:
    """Record what one op leaves in the staged view the next op diffs against."""
    if not name:
        return
    if action == "delete":
        staged.pop(name, None)
        return
    label = "SKILL.md" if action == "edit" else (op.get("file_path") or "SKILL.md")
    # Earlier full rewrites must supply the base for a subsequent targeted patch.
    files = staged.setdefault(name, {})
    if action in {"create", "edit"}:
        files["SKILL.md"] = op.get("content") or ""
    elif action == "write_file":
        files[label] = op.get("file_content") or ""
    elif action == "patch":
        base = _staged_base(name, label, staged)
        folded, patch_err = _fold_patch(base, op.get("old_string") or "",
                                        op.get("new_string") or "", op.get("replace_all"))
        if patch_err is None:
            files[label] = folded
        # On error the staged label keeps its prior content: approve would abort the batch
        # at this op, so nothing later in the preview should diff against a folded result
        # that will never be committed.
    elif action == "remove_file":
        files.pop(label, None)


def _batch_pending_diff(payload: dict[str, Any]) -> str:
    """Per-op diffs for a staged ``batch`` payload (skill_manage operations[]). Ops apply in
    order, so each op reuses the single-op path above with the earlier ops' staged content as
    its base (disk only for files no earlier op touched) — a patch to a skill an earlier op
    created shows a real diff, which is the case this renderer exists for."""
    ops = [op for op in (payload.get("operations") or []) if isinstance(op, dict)]
    total = len(ops)
    staged: dict[str, dict[str, str]] = {}
    parts = []
    for i, op in enumerate(ops):
        op_action, op_name = op.get("action", ""), op.get("name") or ""
        gist = skill_gist(op_action, op_name, content=op.get("content") or "",
                          file_path=op.get("file_path") or "",
                          old_string=op.get("old_string") or "",
                          new_string=op.get("new_string"))
        diff, fold_action = _preview_op({**op, "name": op_name}, staged)
        parts.append(f"## op {i + 1}/{total}: {gist}\n\n{diff}")
        if fold_action is not None:
            _fold_staged(staged, fold_action, op_name, op)
    return "\n\n".join(parts) or "(empty batch)"
