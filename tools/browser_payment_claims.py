"""dlz: what was done in each card-payment lock, one file per confirmed claim, so a lock whose Hermes connection is
gone (a restart, the owner's take) is still known by it: ``<profile home>/browser/payment-locks/<slot>.<time_ns>.<pid>
.json`` holding ``{slot, task, tabs, known, pay_presses, ordered, owner_had, settled}``.

- **Written** at the confirmed claim (a new file; a re-fill in the same lock keeps its file), before every Pay press (the press is counted first; a write that fails refuses the press), on
  a detected order, when the owner took the tab (the lease ended while the lock held: ``owner_had``) and on
  payment_done's confirmation (``settled``): :func:`update`.
- Every write is a read-modify-write of that one file under the directory's file lock (``skill_file_lock``: fcntl,
  msvcrt on Windows), so two processes of one profile (the gateway and a cron worker) never erase each other's
  writes. A missing file is written again from the lock record (more, never fewer); an unreadable one counts as
  unknown presses.
- **No copy in memory**: every decision reads the slot's files (:func:`read`). The key is the claim, never the task:
  one task on two slots has two files, and an orphaned lock is matched to its file by slot and owning tabs.
- **Removed** only once control reported the slot unlocked (every lock of it ended) and the file asks nothing
  (:func:`sweep`), or by the owner's tap on a card that named it (:func:`drop`: only the files it named). Nothing else removes one.

An older runtime does not read this directory."""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from tools.skill_usage import skill_file_lock

logger = logging.getLogger("tools.browser_payment_surface")

_SLOT_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_FLAGS = ("ordered", "owner_had", "settled")


def _dir(home: str) -> Path:
    return Path(home) / "browser" / "payment-locks"


def _lock(home: str):
    return skill_file_lock(_dir(home) / ".lock")


def valid_slot(slot: Any) -> bool:
    """A slot id a file name can carry (the managed slots' ids are)."""
    return isinstance(slot, str) and _SLOT_RE.fullmatch(slot) is not None


def _fresh(slot: str, task: Optional[str], tabs: Any, known: bool) -> dict:
    return {"slot": slot, "task": task, "tabs": sorted(tabs or ()), "known": known, "pay_presses": 0,
            **dict.fromkeys(_FLAGS, False)}


def _valid(rec: Any, slot: str) -> bool:
    return (isinstance(rec, dict) and set(rec) == {"slot", "task", "tabs", "known", "pay_presses", *_FLAGS}
            and rec["slot"] == slot and isinstance(rec["task"], str) and isinstance(rec["tabs"], list)
            and all(isinstance(t, str) for t in rec["tabs"]) and type(rec["pay_presses"]) is int
            and rec["pay_presses"] >= 0 and all(type(rec[k]) is bool for k in ("known", *_FLAGS)))


def _load(path: Path) -> Optional[dict]:
    """``path``'s record; None when it is gone. One that cannot be read or is not a record: unknown presses, no tabs
    (it asks and matches no lock)."""
    slot = path.name.split(".", 1)[0]
    try:
        rec = json.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        rec = None
    return rec if _valid(rec, slot) else _fresh(slot, None, (), False)


def write_json(path: Path, data: Any) -> None:
    """``data`` replaces ``path`` atomically (mode 0600). Raises OSError."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.stem}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def read(home: str, slot: str) -> list:
    """The slot's files as ``(name, record)``, oldest first; [] when there are none or the directory cannot be
    listed."""
    if not valid_slot(slot):
        return []
    try:
        paths = sorted(_dir(home).glob(f"{slot}.*.json"))
    except OSError:
        return []
    found = ((p.name, _load(p)) for p in paths if p.name.split(".", 1)[0] == slot)
    return [(name, rec) for name, rec in found if rec is not None]


def asks(rec: dict) -> bool:
    """The owner is asked whether the order went through before this lock is closed by Hermes or a card goes on
    without naming it (D-0984 a): presses unknown, a Pay press, a detected order or the owner had the tab, and no
    order confirmation read since."""
    return not rec["settled"] and (not rec["known"] or rec["pay_presses"] > 0 or rec["ordered"] or rec["owner_had"])


def new_name(slot: str) -> str:
    """The file name of a new claim on ``slot``."""
    return f"{slot}.{time.time_ns()}.{os.getpid()}.json"


def update(home: str, name: str, task: str, tabs: Any, known: bool, presses: int = 0, **flags: bool) -> bool:
    """Under the lock: ``name``'s record (missing: a new one of ``task``; unreadable: the same with presses unknown)
    with the lock's owning ``tabs`` and ``known`` (unknown stays unknown), ``presses`` added and each of ``flags``
    (ordered, owner_had, settled) set; a press or an order written without ``settled`` clears it (it asks again).
    False when it could not be written (logged)."""
    with _lock(home):
        rec = _load(_dir(home) / name)
        if rec is None or rec["task"] is None:
            rec = _fresh(name.split(".", 1)[0], task, tabs, rec is None)
        rec["tabs"] = sorted(tabs or rec["tabs"])
        rec["known"] = rec["known"] and known
        rec["pay_presses"] += presses
        rec.update({k: True for k, v in flags.items() if v and k in _FLAGS})
        if (presses or flags.get("ordered")) and not flags.get("settled"):
            rec["settled"] = False  # a Pay press or order after the confirmation was read asks again (D-0984 a)
        try:
            write_json(_dir(home) / name, rec)
        except OSError as exc:
            logger.warning("payment lock record not written (%s)", type(exc).__name__)
            return False
    return True


def _remove(home: str, slot: str, keep) -> None:
    if valid_slot(slot):
        with _lock(home):
            for name, rec in read(home, slot):
                if not keep(name, rec):
                    (_dir(home) / name).unlink(missing_ok=True)


def sweep(home: str, slot: str) -> None:
    """Control reported ``slot`` unlocked, so every lock of it ended: its files that ask nothing go."""
    _remove(home, slot, lambda _name, rec: asks(rec))


def drop(home: str, slot: str, named: Any) -> None:
    """The owner tapped a card that named these files of ``slot`` (``browser_payment_return.observe``): they go,
    every other file stays."""
    _remove(home, slot, lambda name, _rec: name not in named)
