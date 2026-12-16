"""browser_payment_claims: one file per payment-lock claim, each write a read-modify-write under the profile's file
lock; read, sweep and drop by slot. Real files in a temp folder; the second writer is a real second process."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from tests.waiting import wait_until
from tools import browser_payment_claims as claims

_REPO = Path(__file__).resolve().parents[2]
_WRITER = """import sys
from pathlib import Path
from tools import browser_payment_claims as claims
home, name, n, ready = sys.argv[1], sys.argv[2], int(sys.argv[3]), Path(sys.argv[4])
assert claims.update(home, name, "t-cron", ["TAB"], True, presses=1)  # its first read of the file
ready.touch()
sys.stdin.readline()  # the parent's go: both writers start together, after the child's imports and first read
for _ in range(n):
    assert claims.update(home, name, "t-cron", ["TAB"], True, presses=1)
"""


def test_two_processes_writing_one_profiles_claim_keep_every_pay_press(tmp_path):
    """The gateway and a detached cron worker share the profile home. Each write reads the file under the file lock,
    so neither erases a press the other wrote: two processes pressing into the same file keep the sum.
    The writers really interleave: the child has read the file once (a copy cached in it would now be stale) and
    signals it through a file; only then the parent releases it and writes at the same time. Red on a copy whose
    ``update`` takes the record from a per-process cache and on one without the file lock."""
    home, name, n = str(tmp_path), claims.new_name("s1"), 150
    ready = tmp_path / "child-ready"
    assert claims.update(home, name, "t-gw", ["TAB"], True)
    child = subprocess.Popen([sys.executable, "-c", _WRITER, home, name, str(n), str(ready)], stdin=subprocess.PIPE,
                             cwd=_REPO, text=True)
    try:
        wait_until(lambda: ready.exists() or child.poll() is not None, timeout=60, what="the child's first write")
        assert child.poll() is None
        child.stdin.write("go\n")
        child.stdin.flush()
        for _ in range(n):
            assert claims.update(home, name, "t-gw", ["TAB"], True, presses=1)
        child.stdin.close()
        assert child.wait(timeout=120) == 0
    finally:
        child.kill()
    (rec,) = [rec for _name, rec in claims.read(home, "s1")]
    assert rec["pay_presses"] == 2 * n + 1, rec


def test_sweep_keeps_every_file_that_asks_and_the_owners_tap_drops_only_the_files_its_card_named(tmp_path):
    """Control reported the slot unlocked: clean and settled files go, every one that asks stays (a Pay press, an
    order, the owner had the tab, an unreadable file: unknown presses, no tabs). His tap on a card that named them
    drops exactly those it named: a file it did not name (one written after the card was built) stays. Another slot's
    files are never touched."""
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
    claims.drop(home, "s1", (names["pressed"], names["ordered"]))
    assert sorted(name for name, _rec in claims.read(home, "s1")) == sorted([names["owner_had"], unreadable.name])
    assert [rec["task"] for _name, rec in claims.read(home, "s2")] == ["t-b"]


def test_a_pay_press_or_an_order_after_the_confirmation_was_read_asks_again(tmp_path):
    """D-0984 a: settled only covers what came before it. A re-fill in the same lock reuses its claim file, so a Pay
    press (or a detected order) after the confirmation was read makes the file ask again; settling it again ends that."""
    home = str(tmp_path)
    for change in ({"presses": 1}, {"ordered": True}):
        name = claims.new_name("s1")
        assert claims.update(home, name, "t-a", ["TAB"], True, presses=1, ordered=True)
        assert claims.update(home, name, "t-a", ["TAB"], True, settled=True)
        assert not claims.asks(dict(claims.read(home, "s1"))[name])
        assert claims.update(home, name, "t-a", ["TAB"], True)  # a re-fill's own write keeps it settled
        assert not claims.asks(dict(claims.read(home, "s1"))[name])
        assert claims.update(home, name, "t-a", ["TAB"], True, **change)
        assert claims.asks(dict(claims.read(home, "s1"))[name]), change
        assert claims.update(home, name, "t-a", ["TAB"], True, settled=True)
        assert not claims.asks(dict(claims.read(home, "s1"))[name])
