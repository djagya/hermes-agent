"""dlz: the boot links the operator services named in ``$HERMES_HOME/services/boot-links``.

Runs the real ``02-reconcile-profiles`` against a temp home and scan folder."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.tools.docker_root_script_harness import redirect_root_tools, write_fake_id, write_recorders

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "docker/cont-init.d/02-reconcile-profiles"
IMAGE_PYTHON = "/opt/hermes/.venv/bin/python"


@pytest.mark.platforms("posix")
def test_boot_links_only_the_good_slot(tmp_path: Path) -> None:
    home, scandir, fake = tmp_path / "home", tmp_path / "scan", tmp_path / "fake"
    service = home / "services" / "notes" / "s6"
    service.mkdir(parents=True)
    (home / "outside").mkdir()
    (home / "services" / "boot-links").write_text(
        "# operator services\n"
        "\n"
        "notes-sidecar:notes/s6\n"
        "../escape:notes/s6\n"
        "leaves:../outside\n"
        "gone:no-such-folder\n",
        encoding="utf-8",
    )
    write_recorders(fake, tmp_path / "calls.log", {"chown": ""})
    write_fake_id(fake)
    text = redirect_root_tools(SCRIPT.read_text(encoding="utf-8"), fake)
    for old, new, count in (("GATEWAY_SCANDIR=/run/hermes-service", f"GATEWAY_SCANDIR={scandir}", 1),
                            (IMAGE_PYTHON, sys.executable, 2)):
        assert text.count(old) == count, old
        text = text.replace(old, new)
    script = tmp_path / "02-reconcile-profiles"
    script.write_text(text, encoding="utf-8")

    # A non-root start takes the same path without the drop to the hermes user.
    proc = subprocess.run(
        ["/bin/sh", str(script)], capture_output=True, text=True, timeout=60, check=False, cwd=ROOT,
        env={"PATH": os.environ["PATH"], "HOME": str(home), "HERMES_HOME": str(home), "FAKE_UID": "10000",
             "S6_PROFILE_GATEWAY_SCANDIR": str(scandir), "PYTHONPATH": str(ROOT)},
    )

    assert proc.returncode == 0, proc.stderr
    links = {p.name: os.readlink(p) for p in scandir.iterdir() if p.is_symlink()}
    assert links == {"notes-sidecar": str(service)}
    assert (scandir / "gateway-default").is_dir()
    warnings = [line for line in proc.stderr.splitlines() if "boot-links" in line]
    assert len(warnings) == 3, proc.stderr
