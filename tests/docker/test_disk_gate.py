"""disk-gate.sh: its self-test, and a run on the start hook's PATH. No docker."""
from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "docker/sera-toolbox/disk-gate.sh"
IMAGE_SQLITE = "SQLITE3=/usr/local/bin/sqlite3\n"
# The system tools the gate runs. sqlite3 is not one of them: the image keeps it in /usr/local/bin.
SYSTEM_TOOLS = ("sh", "stat", "find", "df", "awk", "dd", "mktemp", "mkdir", "rm")


@unittest.skipUnless(shutil.which("sqlite3"), "needs the sqlite3 command")
class DiskGateTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        # Off the image the pinned sqlite3 path does not exist: run a copy that names the host's.
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(text.count(IMAGE_SQLITE), 1)
        self.script = self.tmp / "disk-gate.sh"
        self.script.write_text(text.replace(IMAGE_SQLITE, f"SQLITE3={shutil.which('sqlite3')}\n"), encoding="utf-8")

    def _run(self, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["/bin/sh", str(self.script), *args], capture_output=True, text=True,
                              timeout=10, check=False, env=env)

    def test_self_test(self) -> None:
        r = self._run("--self-test")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_disk_gate_runs_under_hook_path(self) -> None:
        """The start hook's PATH has system folders only, so the gate must not look sqlite3 up."""
        tools = self.tmp / "bin"
        tools.mkdir()
        for name in SYSTEM_TOOLS:
            found = shutil.which(name)
            assert found is not None, name
            (tools / name).symlink_to(found)
        home = self.tmp / "home"
        home.mkdir()
        db = sqlite3.connect(home / "state.db")
        db.execute("CREATE TABLE t(x INTEGER)")
        db.commit()
        db.close()
        free = {"HERMES_DISK_GATE_AVAIL_KB": "9999999", "HERMES_DISK_GATE_AVAIL_INODES": "99999",
                "HERMES_DISK_GATE_TMP_AVAIL_KB": "999999"}

        for args, extra in ((("--check", str(home)), free), (("--self-test",), {})):
            r = self._run(*args, env={"PATH": os.fspath(tools), **extra})
            self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
