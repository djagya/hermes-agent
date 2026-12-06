"""Mail send broker (docker/sera-toolbox/mail-broker.py) and the guard as its client.

Every refusal of the one-time send approval has a named case here, with a stubbed clock;
test_card_approval_sends_once_end_to_end runs the real guard against a real broker socket.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from email.message import EmailMessage
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "docker/sera-toolbox/himalaya-guard.sh"
_spec = importlib.util.spec_from_file_location("mail_broker", ROOT / "docker/sera-toolbox/mail-broker.py")
broker = importlib.util.module_from_spec(_spec)
assert _spec.loader
_spec.loader.exec_module(broker)

SHA = "a" * 64
MESSAGE = {"account": "fastmail", "draft_id": "M123abc", "from": "danil@example.com", "sha256": SHA}


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


class Sender:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def __call__(self, key, raw):
        self.calls.append((key, raw))
        return 0, b"sent M999\n", b""


def _send(ledger, sender, **changes):
    request = {"op": "send", **MESSAGE, "raw_b64": base64.b64encode(b"From: x\r\n\r\nbody").decode(), **changes}
    return broker.handle_request(request, ledger, lambda: False, sender)


def _mint(ledger, from_gateway=True, **changes):
    return broker.handle_request({"op": "mint", **MESSAGE, **changes}, ledger, lambda: from_gateway, Sender())


def test_minted_approval_sends_once_and_a_replay_is_refused():
    ledger, sender = broker.Ledger(Clock()), Sender()
    assert _mint(ledger) == {"ok": True}
    first = _send(ledger, sender)
    assert first["ok"] and first["exit"] == 0
    assert base64.b64decode(first["stdout"]) == b"sent M999\n"
    assert sender.calls == [(("fastmail", "M123abc", "danil@example.com", SHA), b"From: x\r\n\r\nbody")]
    replay = _send(ledger, sender)
    assert replay == {"ok": False, "exit": 64, "error": broker.NO_APPROVAL}
    assert len(sender.calls) == 1


def test_send_without_any_approval_is_refused():
    ledger, sender = broker.Ledger(Clock()), Sender()
    assert _send(ledger, sender)["error"] == broker.NO_APPROVAL
    assert sender.calls == []


def test_approval_expires_after_ten_minutes():
    clock = Clock()
    ledger, sender = broker.Ledger(clock), Sender()
    _mint(ledger)
    clock.t += 600
    assert _send(ledger, sender)["error"] == broker.EXPIRED
    _mint(ledger)
    clock.t += 599.9
    assert _send(ledger, sender)["ok"]


@pytest.mark.parametrize(
    "field,value",
    [("sha256", "b" * 64), ("from", "other@example.com"), ("draft_id", "M124abc"), ("account", "azoth")],
)
def test_send_of_another_message_is_refused_and_leaves_the_approval(field, value):
    ledger, sender = broker.Ledger(Clock()), Sender()
    _mint(ledger)
    assert _send(ledger, sender, **{field: value})["error"] == broker.NO_APPROVAL
    assert sender.calls == []
    assert _send(ledger, sender)["ok"]


def test_from_matches_case_insensitively_like_the_guard():
    ledger, sender = broker.Ledger(Clock()), Sender()
    _mint(ledger, **{"from": "Danil@Example.com"})
    assert _send(ledger, sender)["ok"]


def test_mint_from_a_process_that_is_not_the_gateway_is_refused():
    ledger, sender = broker.Ledger(Clock()), Sender()
    refused = _mint(ledger, from_gateway=False)
    assert refused["ok"] is False and "only a Hermes gateway" in refused["error"]
    assert _send(ledger, sender)["error"] == broker.NO_APPROVAL


@pytest.mark.parametrize(
    "request_,error",
    [
        ([], "JSON object"),
        ({"op": "token", **MESSAGE}, "unknown op"),
        ({"op": "mint", **MESSAGE, "sha256": "xyz"}, "invalid sha256"),
        ({"op": "mint", **MESSAGE, "account": "-c /tmp/evil"}, "invalid account"),
        ({"op": "mint", **MESSAGE, "draft_id": "../x"}, "invalid draft id"),
        ({"op": "mint", **MESSAGE, "from": "nobody"}, "invalid From"),
        ({"op": "send", **MESSAGE, "raw_b64": ""}, "message bytes"),
        ({"op": "send", **MESSAGE, "raw_b64": "%%%"}, "message bytes"),
    ],
)
def test_malformed_requests_are_refused(request_, error):
    reply = broker.handle_request(request_, broker.Ledger(Clock()), lambda: True, Sender())
    assert reply["ok"] is False and error in reply["error"]


# --- peer check over a fake /proc -------------------------------------------------------------------


def _proc(tmp_path: Path, procs: dict[int, tuple[int, int, list[str]]]) -> Path:
    """procs: pid -> (ppid, starttime ticks, argv)."""
    for pid, (ppid, started, argv) in procs.items():
        d = tmp_path / str(pid)
        d.mkdir()
        rest = ["S", str(ppid)] + ["0"] * 17 + [str(started)] + ["0"] * 10
        (d / "stat").write_text(f"{pid} (proc name) " + " ".join(rest) + "\n")
        (d / "cmdline").write_bytes("\0".join(argv).encode() + b"\0")
    return tmp_path


GATEWAY = ["/opt/hermes/.venv/bin/python", "/opt/hermes/.venv/bin/hermes", "gateway", "run", "--replace"]
SUPERVISE = ["s6-supervise", "gateway-default"]


@pytest.mark.parametrize(
    "procs,pid,ok",
    [
        ({10: (1, 50, SUPERVISE), 20: (10, 60, GATEWAY)}, 20, True),
        ({10: (1, 50, ["s6-supervise", "gateway-stay"]), 20: (10, 60, ["hermes", "-p", "stay", "gateway", "run"])}, 20, True),
        # a terminal command: child of the gateway, not of s6-supervise
        ({10: (1, 50, SUPERVISE), 20: (10, 60, GATEWAY), 30: (20, 70, ["python3", "-c", "gateway run"])}, 30, False),
        # a copy of the gateway command line started by a script, not by s6
        ({10: (1, 50, SUPERVISE), 20: (10, 60, GATEWAY), 30: (20, 70, GATEWAY)}, 30, False),
        # s6-supervise of another slot, or of the gateway's logger
        ({10: (1, 50, ["s6-supervise", "dashboard"]), 20: (10, 60, GATEWAY)}, 20, False),
        ({10: (1, 50, ["s6-supervise", "gateway-default/log"]), 20: (10, 60, GATEWAY)}, 20, False),
        # supervised, but not a gateway
        ({10: (1, 50, SUPERVISE), 20: (10, 60, ["hermes", "dashboard"])}, 20, False),
        # the pid was reused after the connection was accepted (accepted at tick 100)
        ({10: (1, 50, SUPERVISE), 20: (10, 101, GATEWAY)}, 20, False),
        # the peer is gone
        ({10: (1, 50, SUPERVISE)}, 20, False),
    ],
)
def test_only_the_s6_supervised_gateway_counts_as_the_gateway(tmp_path, procs, pid, ok):
    assert broker.peer_is_gateway(pid, 100, proc=_proc(tmp_path, procs)) is ok


# --- end to end: the real guard as client of a real broker socket -----------------------------------


def _eml(path: Path) -> str:
    msg = EmailMessage()
    msg["From"] = "danil@example.com"
    msg["To"] = "person@example.com"
    msg["Subject"] = "Reviewed"
    msg.set_content("Reviewed body")
    raw = msg.as_bytes()
    path.write_bytes(raw)
    return hashlib.sha256(raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")).hexdigest()


@pytest.fixture
def live_broker():
    sock_dir = tempfile.mkdtemp()  # short path: AF_UNIX paths are limited to ~104 bytes
    path = f"{sock_dir}/broker.sock"
    sender = Sender()
    server = broker.Broker(path, broker.Ledger(Clock()), lambda conn, accepted_at: True, sender, ticks=lambda: 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield path, sender
    server.shutdown()
    server.server_close()
    shutil.rmtree(sock_dir, ignore_errors=True)


def _call(path: str, request: dict) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(path)
        conn.sendall(json.dumps(request).encode() + b"\n")
        with conn.makefile("rb") as replies:
            return json.loads(replies.readline())


def _guard_send(sock: str, eml: Path, digest: str, **extra_env) -> subprocess.CompletedProcess:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HIMALAYA_REAL_BIN": sys.executable,  # never run: sends go to the broker
        "HIMALAYA_BROKER_SOCKET": sock,
        "HIMALAYA_APPROVED_DRAFT_ID": "M123abc",
        "HIMALAYA_APPROVED_FROM": "danil@example.com",
        "HIMALAYA_APPROVED_MESSAGE_SHA256": digest,
        **extra_env,
    }
    return subprocess.run(
        [sys.executable, str(GUARD), "-a", "fastmail", "message", "send", "--", str(eml)],
        capture_output=True, text=True, env=env, timeout=30, check=False,
    )


def test_card_approval_sends_once_end_to_end(live_broker, tmp_path):
    sock, sender = live_broker
    eml = tmp_path / "reviewed.eml"
    digest = _eml(eml)
    # The exact line the email-outbound-approval plugin sends on a one-time tap.
    mint = {"op": "mint", "account": "fastmail", "draft_id": "M123abc", "from": "danil@example.com", "sha256": digest}
    assert _call(sock, mint) == {"ok": True}

    sent = _guard_send(sock, eml, digest)
    assert sent.returncode == 0, sent.stderr
    assert sent.stdout == "sent M999\n"
    assert sender.calls == [(("fastmail", "M123abc", "danil@example.com", digest), eml.read_bytes())]

    replay = _guard_send(sock, eml, digest)
    assert replay.returncode == 64
    assert "no card approval for this exact message" in replay.stderr
    assert len(sender.calls) == 1


def test_the_old_env_variable_path_is_refused(live_broker, tmp_path):
    sock, sender = live_broker
    eml = tmp_path / "reviewed.eml"
    digest = _eml(eml)
    done = _guard_send(sock, eml, digest, HIMALAYA_SEND_APPROVED="1")
    assert done.returncode == 64
    assert "HIMALAYA_* variables never authorize a send" in done.stderr
    assert sender.calls == []


def test_send_fails_closed_when_the_broker_is_down(tmp_path):
    eml = tmp_path / "reviewed.eml"
    digest = _eml(eml)
    done = _guard_send(str(tmp_path / "absent.sock"), eml, digest)
    assert done.returncode == 64
    assert "mail send broker unavailable" in done.stderr and "nothing was sent" in done.stderr


def test_the_s6_service_runs_the_broker_as_mailsend(tmp_path):
    """The broker must run as its own user: as root it would be more than needed, as hermes
    the credentials would be Sera's again."""
    log = tmp_path / "calls.log"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, out in {"id": "0", "install": "", "s6-setuidgid": ""}.items():
        (bindir / name).write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\necho {out}\n')
        (bindir / name).chmod(0o755)
    run = ROOT / "docker/s6-rc.d/mail-broker/run"
    done = subprocess.run(
        ["sh", str(run)], env={"PATH": f"{bindir}:/usr/bin:/bin"},
        capture_output=True, text=True, timeout=10, check=False,
    )
    assert done.returncode == 0, done.stderr
    calls = log.read_text().splitlines()
    assert "install -d -o mailsend -g mailsend -m 0755 /run/hermes-mail" in calls
    assert calls[-1] == (
        "s6-setuidgid mailsend /opt/hermes/.venv/bin/python3 /usr/local/libexec/hermes-mail-broker"
    )
    assert (ROOT / "docker/user-bundles.d/user/contents.d/mail-broker").exists()
