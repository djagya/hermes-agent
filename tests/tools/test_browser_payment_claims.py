"""browser_payment_claims: one file per payment-lock claim, each write a read-modify-write under the profile's file
lock; read, sweep and drop by slot. Real files in a temp folder; the second writer is a real second process."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from tools import browser_payment_claims as claims

_REPO = Path(__file__).resolve().parents[2]
_WRITER = """import sys
from tools import browser_payment_claims as claims
home, name, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
sys.stdin.readline()
for _ in range(n):
    assert claims.update(home, name, "t-cron", ["TAB"], True, presses=1)
"""


def test_two_processes_writing_one_profiles_claim_keep_every_pay_press(tmp_path):
    """The gateway and a detached cron worker share the profile home. Each write reads the file under the file lock,
    so neither erases a press the other wrote: two processes pressing into the same file keep the sum."""
    home, name, n = str(tmp_path), claims.new_name("s1"), 150
    assert claims.update(home, name, "t-gw", ["TAB"], True)
    child = subprocess.Popen([sys.executable, "-c", _WRITER, home, name, str(n)], stdin=subprocess.PIPE, cwd=_REPO,
                             text=True)
    child.stdin.write("go\n")
    child.stdin.flush()
    for _ in range(n):
        assert claims.update(home, name, "t-gw", ["TAB"], True, presses=1)
    child.stdin.close()
    assert child.wait(timeout=120) == 0
    (rec,) = [rec for _name, rec in claims.read(home, "s1")]
    assert rec["pay_presses"] == 2 * n, rec


def test_sweep_keeps_every_file_that_asks_and_the_owners_tap_drops_all_but_the_current_lock(tmp_path):
    """Control reported the slot unlocked: clean and settled files go, every one that asks stays (a Pay press, an
    order, the owner had the tab, an unreadable file: unknown presses, no tabs). His tap on a card that named them
    drops all but the current lock's. Another slot's files are never touched."""
    home = str(tmp_path)
    cases = {"clean": {}, "pressed": {"presses": 1}, "ordered": {"ordered": True}, "owner_had": {"owner_had": True},
             "settled": {"presses": 1, "ordered": True, "settled": True}}
    names = {case: f"s1.{i}.1.json" for i, case in enumerate(cases, 1)}
    for case, change in cases.items():
        assert claims.update(home, names[case], "t-a", [f"TAB-{case}"], True, **change)
    unreadable = tmp_path / "browser" / "payment-locks" / "s1.9.1.json"
    unreadable.write_text("{", encoding="utf-8")
    assert claims.update(home, "s2.1.1.json", "t-b", ["TAB-s2"], True)
    claims.sweep(home, "s1")
    left = dict(claims.read(home, "s1"))
    assert sorted(left) == sorted([names["pressed"], names["ordered"], names["owner_had"], unreadable.name])
    assert left[unreadable.name] == {"slot": "s1", "task": None, "tabs": [], "known": False, "pay_presses": 0,
                                     "ordered": False, "owner_had": False, "settled": False}
    assert claims.update(home, unreadable.name, "t-a", ["TAB-x"], True, presses=1)
    assert dict(claims.read(home, "s1"))[unreadable.name]["known"] is False, "unknown stays unknown"
    claims.drop(home, "s1", names["pressed"])
    assert [name for name, _rec in claims.read(home, "s1")] == [names["pressed"]]
    assert [rec["task"] for _name, rec in claims.read(home, "s2")] == ["t-b"]
