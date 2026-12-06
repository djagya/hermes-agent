#!/usr/bin/env python3
"""Mail send broker: the one process that can send Sera's mail.

Runs as the `mailsend` user (s6 service `mail-broker`), which alone can read the
provider credentials under /opt/mail-broker. One JSON line each way per connection
on a unix socket:

- mint {account, draft_id, from, sha256}: accepted only from a Hermes gateway
  process (kernel peer pid, see peer_is_gateway). The email-outbound-approval
  plugin sends it when Danil taps the one-time approval on the send card. The
  approval is for that exact message and lives 10 minutes.
- send {account, draft_id, from, sha256, raw_b64}: from anyone (the image guard
  `himalaya`). Consumes the matching approval once, then runs the guard as
  mailsend, which checks the bytes against the sha256, the From header and the
  server-side draft before it sends.

A script with Sera's uid can neither mint (its process is not the gateway) nor
send directly (it cannot read the credentials).
"""
from __future__ import annotations

import argparse
import base64
import itertools
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import struct
import subprocess
import threading
import time
from typing import Callable

SOCKET = "/run/hermes-mail/broker.sock"
HOME = "/opt/mail-broker"
GUARD = "/usr/local/bin/himalaya"
TTL_SECONDS = 600
SEND_TIMEOUT_SECONDS = 900
MAX_REQUEST_BYTES = 80 * 1024 * 1024
NO_APPROVAL = (
    "no card approval for this exact message (account, draft id, From, sha256). An approval "
    "is created only when Danil taps the one-time approval on the send card, and it sends "
    "once; HIMALAYA_* variables never authorize a send. Nothing was sent."
)
EXPIRED = (
    "the card approval for this message expired (10 minutes). Nothing was sent; a new "
    "send needs a new card."
)
_ACCOUNT = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_DRAFT_ID = re.compile(r"[A-Za-z0-9_-]{3,256}")
_SHA256 = re.compile(r"[0-9a-f]{64}")

Key = tuple[str, str, str, str]


def message_key(request: dict) -> tuple[Key | None, str]:
    """(account, draft id, From, sha256) of a request, or an error."""
    account = str(request.get("account") or "")
    draft_id = str(request.get("draft_id") or "")
    sender = str(request.get("from") or "").strip()
    sha256 = str(request.get("sha256") or "").strip().lower()
    if not _ACCOUNT.fullmatch(account):
        return None, "invalid account"
    if not _DRAFT_ID.fullmatch(draft_id):
        return None, "invalid draft id"
    if "@" not in sender or any(c.isspace() for c in sender) or len(sender) > 320:
        return None, "invalid From address"
    if not _SHA256.fullmatch(sha256):
        return None, "invalid sha256"
    return (account, draft_id, sender.casefold(), sha256), ""


class Ledger:
    """One-time approvals by exact message, each valid for TTL_SECONDS."""

    def __init__(self, now: Callable[[], float] = time.monotonic, ttl: float = TTL_SECONDS):
        self._now = now
        self._ttl = ttl
        self._lock = threading.Lock()
        self._expires: dict[Key, float] = {}

    def mint(self, key: Key) -> None:
        with self._lock:
            now = self._now()
            # Keep a lapsed approval one more TTL so its send says "expired", not "none".
            self._expires = {k: t for k, t in self._expires.items() if t + self._ttl > now}
            self._expires[key] = now + self._ttl

    def consume(self, key: Key) -> str:
        """Remove the approval; "" when it was live, else the refusal."""
        with self._lock:
            expires = self._expires.pop(key, None)
            now = self._now()
        if expires is None:
            return NO_APPROVAL
        return "" if now < expires else EXPIRED


def boot_ticks() -> int:
    """Now in /proc/<pid>/stat starttime units (clock ticks since boot)."""
    return int(time.clock_gettime(time.CLOCK_BOOTTIME) * os.sysconf("SC_CLK_TCK"))


def _argv(proc: Path, pid: int) -> list[str]:
    return (proc / str(pid) / "cmdline").read_bytes().decode(errors="replace").split("\0")


def peer_is_gateway(pid: int, accepted_at: int, proc: Path = Path("/proc")) -> bool:
    """True when pid is a Hermes gateway that s6 runs for a gateway-<profile> slot.

    The slot's run script execs `hermes [-p P] gateway run`, so the gateway is the
    direct child of `s6-supervise gateway-<profile>`. Terminal and execute_code
    commands are the gateway's descendants, never s6-supervise's children. A
    process that started after the connection was accepted holds a reused pid.
    """
    try:
        stat = (proc / str(pid) / "stat").read_text()
        fields = stat[stat.rindex(")") + 2 :].split()
        ppid, started = int(fields[1]), int(fields[19])
        argv = _argv(proc, pid)
        parent = _argv(proc, ppid)
    except (OSError, ValueError, IndexError):
        return False
    if started > accepted_at:
        return False
    runs_gateway = ("gateway", "run") in itertools.pairwise(argv)
    slot = parent[1] if len(parent) > 1 else ""
    supervised = (
        os.path.basename(parent[0]) == "s6-supervise"
        and slot.startswith("gateway-")
        and "/" not in slot
    )
    return runs_gateway and supervised


def run_guard(key: Key, raw: bytes) -> tuple[int, bytes, bytes]:
    """Send through the image guard as mailsend, with only the broker's paths in its env."""
    account, draft_id, sender, sha256 = key
    env = {
        "PATH": "/opt/hermes/.venv/bin:/usr/local/bin:/usr/bin:/bin",
        "HOME": HOME,
        "XDG_CONFIG_HOME": f"{HOME}/.config",
        "HIMALAYA_GUARD_POLICY": f"{HOME}/.config/himalaya/guard-policy.json",
        "ORTIE_BIN": f"{HOME}/bin/ortie",
        "ORTIE_CONFIG": f"{HOME}/.config/ortie/config.toml",
        "HIMALAYA_APPROVED_DRAFT_ID": draft_id,
        "HIMALAYA_APPROVED_FROM": sender,
        "HIMALAYA_APPROVED_MESSAGE_SHA256": sha256,
    }
    try:
        done = subprocess.run(
            [GUARD, "-a", account, "message", "send"],
            input=raw, capture_output=True, env=env, cwd=HOME, timeout=SEND_TIMEOUT_SECONDS, check=False,
        )
    except subprocess.TimeoutExpired:
        return 75, b"", b"himalaya: mail send broker: the send timed out; the outcome is uncertain, check Sent before any retry\n"
    return done.returncode, done.stdout, done.stderr


def _refuse(message: str) -> dict:
    return {"ok": False, "exit": 64, "error": message}


def handle_request(
    request: object,
    ledger: Ledger,
    from_gateway: Callable[[], bool],
    send: Callable[[Key, bytes], tuple[int, bytes, bytes]],
) -> dict:
    if not isinstance(request, dict):
        return _refuse("request must be a JSON object")
    op = request.get("op")
    if op not in {"mint", "send"}:
        return _refuse(f"unknown op {op!r}")
    key, error = message_key(request)
    if key is None:
        return _refuse(error)
    if op == "mint":
        if not from_gateway():
            return _refuse("mint refused: only a Hermes gateway process may create a send approval")
        ledger.mint(key)
        return {"ok": True}
    try:
        raw = base64.b64decode(str(request.get("raw_b64") or ""), validate=True)
    except ValueError:
        return _refuse("send needs the message bytes as base64")
    if not raw:
        return _refuse("send needs the message bytes as base64")
    error = ledger.consume(key)
    if error:
        return _refuse(error)
    code, out, err = send(key, raw)
    return {
        "ok": code == 0,
        "exit": code,
        "stdout": base64.b64encode(out).decode(),
        "stderr": base64.b64encode(err).decode(),
    }


def peer_pid(conn: socket.socket) -> int:
    pid, _uid, _gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    return pid


class Broker(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(
        self,
        path: str,
        ledger: Ledger,
        is_gateway: Callable[[socket.socket, int], bool],
        send: Callable[[Key, bytes], tuple[int, bytes, bytes]],
        ticks: Callable[[], int] = boot_ticks,
    ):
        self.ledger, self.is_gateway, self.send, self.ticks = ledger, is_gateway, send, ticks
        super().__init__(path, _Handler)


class _Handler(socketserver.StreamRequestHandler):
    server: Broker

    def handle(self) -> None:
        accepted_at = self.server.ticks()
        try:
            request = json.loads(self.rfile.readline(MAX_REQUEST_BYTES))
        except ValueError as exc:
            reply = _refuse(f"bad request: {exc}")
        else:
            reply = handle_request(
                request,
                self.server.ledger,
                lambda: self.server.is_gateway(self.request, accepted_at),
                self.server.send,
            )
        self.wfile.write(json.dumps(reply).encode() + b"\n")


def _gateway_peer(conn: socket.socket, accepted_at: int) -> bool:
    return peer_is_gateway(peer_pid(conn), accepted_at)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--socket", default=SOCKET)
    path = Path(parser.parse_args(argv).socket)
    path.unlink(missing_ok=True)
    server = Broker(str(path), Ledger(), _gateway_peer, run_guard)
    path.chmod(0o666)  # any local user may ask; mint is checked per peer, send per approval
    server.serve_forever()


if __name__ == "__main__":
    main()
