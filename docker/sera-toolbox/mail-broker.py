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
- run {argv, files, write_approved} with the caller's stdin, stdout and stderr
  (and one fd per input file) passed as SCM_RIGHTS: every read and draft write.
  Runs the guard as mailsend with the caller's stdio, in an empty work dir, so
  output streams as before; input files are copied in under their own names and
  files the command writes there come back in the reply. The guard as mailsend
  refuses a send here (only `send` marks a consumed approval).

A script with Sera's uid can neither mint (its process is not the gateway) nor
send directly (it cannot read the credentials), nor make the broker read a file
Sera cannot: run refuses config/log/help options (also when their value is a file),
absolute or `..` paths, `~` and the child's own variables, so a command names only
the files Sera passed or the work dir.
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
import shutil
import subprocess
import tempfile
import threading
import time
from typing import Callable

SOCKET = "/run/hermes-mail/broker.sock"
HOME = "/opt/mail-broker"
GUARD = "/usr/local/bin/himalaya"
TTL_SECONDS = 600
SEND_TIMEOUT_SECONDS = 900
MAX_REQUEST_BYTES = 80 * 1024 * 1024
MAX_RUN_FILES = 32
WRITE_ENV = "HIMALAYA_WRITE_APPROVED"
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
_LONG_PREFIX = re.compile(r"--[a-z][a-z0-9-]*=")
_VARIABLE = re.compile(r"\$(\{|[A-Za-z0-9_]+)")
# himalaya reads its config (which can name token commands) and writes logs (which can
# hold tokens) where these say; help and version make the guard skip its policy.
_RUN_DENIED_OPTS = frozenset({"-c", "--config", "--log-level", "--log", "--log-file", "-h", "--help", "-V", "--version"})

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
    """True when pid is the default profile's Hermes gateway, the one s6 runs as gateway-default.

    The slot's run script execs `hermes gateway run`, so the gateway is the direct
    child of `s6-supervise gateway-default`. Terminal and execute_code commands are
    the gateway's descendants, never s6-supervise's children. The other profiles'
    gateways (builders, research) do not send Danil's mail. A process that started
    after the connection was accepted holds a reused pid.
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
    supervised = os.path.basename(parent[0]) == "s6-supervise" and parent[1:2] == ["gateway-default"]
    return runs_gateway and supervised


def child_env(**extra: str) -> dict[str, str]:
    """The guard's whole env as mailsend: the broker's paths, never the caller's env."""
    return {
        "PATH": "/opt/hermes/.venv/bin:/usr/local/bin:/usr/bin:/bin",
        "HOME": HOME,
        "XDG_CONFIG_HOME": f"{HOME}/.config",
        "HIMALAYA_GUARD_POLICY": f"{HOME}/.config/himalaya/guard-policy.json",
        "ORTIE_BIN": f"{HOME}/bin/ortie",
        "ORTIE_CONFIG": f"{HOME}/.config/ortie/config.toml",
        **extra,
    }


_RUN_ENV_NAMES = frozenset(child_env()) | {WRITE_ENV}


def run_guard(key: Key, raw: bytes) -> tuple[int, bytes, bytes]:
    """Send through the image guard as mailsend; HIMALAYA_BROKER_SEND marks the consumed approval."""
    account, draft_id, sender, sha256 = key
    env = child_env(
        HIMALAYA_APPROVED_DRAFT_ID=draft_id,
        HIMALAYA_APPROVED_FROM=sender,
        HIMALAYA_APPROVED_MESSAGE_SHA256=sha256,
        HIMALAYA_BROKER_SEND="1",
    )
    try:
        done = subprocess.run(
            [GUARD, "-a", account, "message", "send"],
            input=raw, capture_output=True, env=env, cwd=HOME, timeout=SEND_TIMEOUT_SECONDS, check=False,
        )
    except subprocess.TimeoutExpired:
        return 75, b"", b"himalaya: mail send broker: the send timed out; the outcome is uncertain, check Sent before any retry\n"
    return done.returncode, done.stdout, done.stderr


def run_child(argv: list[str], stdio: list[int], cwd: Path, write_approved: bool, program: str = GUARD) -> int:
    """Run the guard as mailsend on the caller's stdin/stdout/stderr; returns its exit status."""
    env = child_env(**({WRITE_ENV: "1"} if write_approved else {}))
    try:
        return subprocess.run(
            [program, *argv], stdin=stdio[0], stdout=stdio[1], stderr=stdio[2],
            env=env, cwd=cwd, timeout=SEND_TIMEOUT_SECONDS, check=False,
        ).returncode
    except subprocess.TimeoutExpired:
        os.write(stdio[2], b"himalaya: mail broker: the command timed out\n")
        return 124


def _refuse(message: str) -> dict:
    return {"ok": False, "exit": 64, "error": message}


def denied_option(token: str) -> str:
    """The refusal when token is an option the broker never passes, even with its value as a file."""
    name = token.split("=", 1)[0] if token.startswith("--") else "-c" if token.startswith("-c") else token
    return f"{name[:20]} is not available through the mail broker" if name in _RUN_DENIED_OPTS else ""


def unsafe_argument(token: str) -> str:
    """Why the broker will not pass this argument to a command run as mailsend, or "".

    mailsend can read the credentials, so an argument must not make himalaya read a
    file the caller could not (it shell-expands `~` and `$VAR` in paths, and drops
    literal `\\r` from a message argument before it reads it as a path), take its
    config from elsewhere, or log (logs can carry tokens). Relative names resolve
    in the empty work dir only mailsend can write.
    """
    if error := denied_option(token):
        return error
    values = [token]
    if token.startswith("--") and "=" in token:
        values.append(token.split("=", 1)[1])
    elif token.startswith("-") and not token.startswith("--") and len(token) > 2:
        values.append(token[2:])
    for value in values + [v.replace("\\r", "") for v in values]:
        if value.startswith(("/", "~")) or ".." in Path(value).parts:
            return (
                f"the path {value!r} cannot be read through the mail broker; "
                "name a file you can read and the guard passes it along"
            )
        for match in _VARIABLE.finditer(value):
            if match[1] == "{" or match[1] in _RUN_ENV_NAMES:
                return f"{value!r} names a broker variable; write the value out"
    return ""


def run_arguments(request: dict, fd_count: int) -> tuple[list[str], list[tuple[int, str]]]:
    """argv and its input files [(argv index, `--opt=` prefix or "")] of a run request.

    Raises ValueError with the refusal.
    """
    argv = request.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(t, str) and "\0" not in t for t in argv):
        raise ValueError("run needs argv as a list of strings")
    raw_files = request.get("files") or []
    if not isinstance(raw_files, list) or len(raw_files) > MAX_RUN_FILES:
        raise ValueError("run files must be a list of [argv index, prefix]")
    if fd_count != 3 + len(raw_files):
        raise ValueError("run needs stdin, stdout, stderr and one descriptor per file")
    files: list[tuple[int, str]] = []
    for item in raw_files:
        if not (isinstance(item, list) and len(item) == 2 and isinstance(item[0], int) and isinstance(item[1], str)):
            raise ValueError("run files must be a list of [argv index, prefix]")
        index, prefix = item
        if not 0 <= index < len(argv) or index in {i for i, _ in files}:
            raise ValueError("run file index out of range")
        if prefix and not _LONG_PREFIX.fullmatch(prefix) or not argv[index].startswith(prefix):
            raise ValueError("run file prefix does not match its argument")
        if os.path.basename(argv[index][len(prefix):]) in {"", ".", ".."}:
            raise ValueError("run file has no name")
        files.append((index, prefix))
    taken = {i for i, _ in files}
    for i, token in enumerate(argv):
        # A file's own path becomes the broker's copy; its option name is checked all the same.
        if error := (denied_option(token) if i in taken else unsafe_argument(token)):
            raise ValueError(error)
    return list(argv), files


def handle_run(
    request: dict, fds: list[int], run: Callable[[list[str], list[int], Path, bool], int],
) -> dict:
    """Run one read or draft write as mailsend; the caller's fds are closed by the caller."""
    try:
        argv, files = run_arguments(request, len(fds))
    except ValueError as exc:
        return _refuse(str(exc))
    try:
        with tempfile.TemporaryDirectory(prefix="mail-run-") as work:
            out = Path(work, "out")
            out.mkdir()
            for n, (index, prefix) in enumerate(files):
                target = Path(work, "in", str(n), os.path.basename(argv[index][len(prefix):]))
                target.parent.mkdir(parents=True)
                with open(fds[3 + n], "rb", closefd=False) as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                argv[index] = prefix + str(target)
            code = run(argv, fds[:3], out, request.get("write_approved") is True)
            written = [
                {"name": p.name, "b64": base64.b64encode(p.read_bytes()).decode()}
                for p in sorted(out.iterdir())
                if p.is_file() and not p.is_symlink()
            ]
    except OSError as exc:
        return {"ok": False, "exit": 70, "error": f"mail broker could not run the command: {exc}"}
    return {"ok": code == 0, "exit": code, "files": written}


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
        run: Callable[[list[str], list[int], Path, bool], int] = run_child,
    ):
        self.ledger, self.is_gateway, self.send, self.ticks, self.run = ledger, is_gateway, send, ticks, run
        super().__init__(path, _Handler)


def read_request(conn: socket.socket) -> tuple[bytes, list[int]]:
    """One JSON line and the fds sent with its first bytes."""
    data, fds, _flags, _addr = socket.recv_fds(conn, 1 << 16, 3 + MAX_RUN_FILES)
    chunks, size = [data], len(data)
    while data and b"\n" not in data:
        data = conn.recv(1 << 20)
        chunks.append(data)
        size += len(data)
        if size > MAX_REQUEST_BYTES:
            break
    return b"".join(chunks).split(b"\n", 1)[0], fds


class _Handler(socketserver.BaseRequestHandler):
    server: Broker

    def handle(self) -> None:
        accepted_at = self.server.ticks()
        fds: list[int] = []
        try:
            line, fds = read_request(self.request)
            request = json.loads(line)
        except (OSError, ValueError) as exc:
            reply = _refuse(f"bad request: {exc}")
        else:
            if isinstance(request, dict) and request.get("op") == "run":
                reply = handle_run(request, fds, self.server.run)
            else:
                reply = handle_request(
                    request,
                    self.server.ledger,
                    lambda: self.server.is_gateway(self.request, accepted_at),
                    self.server.send,
                )
        finally:
            for fd in fds:
                os.close(fd)
        self.request.sendall(json.dumps(reply).encode() + b"\n")


def _gateway_peer(conn: socket.socket, accepted_at: int) -> bool:
    return peer_is_gateway(peer_pid(conn), accepted_at)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--socket", default=SOCKET)
    path = Path(parser.parse_args(argv).socket)
    path.unlink(missing_ok=True)
    server = Broker(str(path), Ledger(), _gateway_peer, run_guard)
    path.chmod(0o666)  # any local user may ask; mint is checked per peer, send per approval, run per argument
    server.serve_forever()


if __name__ == "__main__":
    main()
