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
- run {command, argv, attachments, output, write_approved} with the caller's stdin,
  stdout and stderr (and one fd per attachment) passed as SCM_RIGHTS: every read and
  draft write. The broker builds himalaya's argv from its closed grammar (GRAMMAR):
  the command and each option must be on its list and each value must match its
  type; anything else is refused. It runs the guard as mailsend on the caller's
  stdio in an empty work dir: attachments go in as its own copies, downloads and
  -o/--output go to files it names there and come back in the reply. The guard as
  mailsend refuses a send here (only `send` marks a consumed approval).

A script with Sera's uid can neither mint (its process is not the gateway) nor
send directly (it cannot read the credentials), nor make the broker read or write
a file of its choosing: no caller value reaches himalaya as a path or as an option
the grammar does not list.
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
import stat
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
POLICY = f"{HOME}/.config/himalaya/guard-policy.json"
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
        "HIMALAYA_GUARD_POLICY": POLICY,
        "ORTIE_BIN": f"{HOME}/bin/ortie",
        "ORTIE_CONFIG": f"{HOME}/.config/ortie/config.toml",
        **extra,
    }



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


# --- run: the closed grammar of what a caller may ask himalaya for ------------------------------
# Deny by default. The broker builds himalaya's argv itself: a command from GRAMMAR, options from
# its list (each value matched by its type and passed as `--name=value`, so it is never read as
# another option), positionals by type after `--`. No caller value is ever a path: attachments
# come in as fds and go to himalaya as the broker's copies, downloads and -o/--output go to files
# the broker names in its work dir and come back in the reply.

_WORD = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}"
VALUE = {
    "id": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,1023}"),
    "number": re.compile(r"[0-9]{1,9}"),
    "date": re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(T[0-9:.]{2,15}(Z|[+-][0-9]{2}:[0-9]{2})?)?"),
    "word": re.compile(_WORD),  # enum values, flags, header names
    "keyword": re.compile(r"\$?" + _WORD),
    "mailbox": re.compile(r"(?!.*\.\.)[A-Za-z0-9_\[][A-Za-z0-9_ .&+()\[\]/-]{0,127}"),  # alias, name, label
    "text": re.compile(r"[^\0]*"),  # free text: subject, body, addresses, search query
}


def _options(*specs: str) -> dict[str, tuple[str, str | None]]:
    """{"-m": ("--mailbox", "mailbox"), "--mailbox": (...)} from "-m/--mailbox:mailbox"; no type = a flag."""
    table: dict[str, tuple[str, str | None]] = {}
    for spec in specs:
        names, _, kind = spec.partition(":")
        for name in names.split("/"):
            table[name] = (names.split("/")[-1], kind or None)
    return table


GLOBAL_OPTIONS = _options("-a/--account:account", "--json")
_MAILBOX = "-m/--mailbox:mailbox"
_ENVELOPES = (_MAILBOX, "-p/--page:number", "-s/--page-size:number", "-w/--max-width:number", "-r/--recipient",
              "--has-attachment")
_COMPOSE = ("--from:text", "-t/--to:text", "--cc:text", "--bcc:text", "-s/--subject:text", "--body:text",
            "--signature:text", "--save:mailbox")
_REPLY = (*_COMPOSE, _MAILBOX, "-P/--posting-style:word", "-Q/--quote-headline:text")
_MOVE = _options("-f/--from:mailbox", "-t/--to:mailbox")
_FLAGS = _options(_MAILBOX, "-f/--flag:word")
_JMAP_PAGE = ("--sort:word", "--desc", "-s/--page-size:number", "-p/--page:number")
_GMAIL_LIST = ("-q/--query:text", "-s/--max-results:number", "--page-token:id", "--include-spam-trash")
_LABELS = _options("--add-label:mailbox", "--remove-label:mailbox")
_GET = _options("--format:word", "--header:word")
_NONE = _options()
# Command -> (options, positional types; a last type ending in * or + repeats). Every command is in
# the guard's read or write tables; sends never come here (see handle_request), messages go on stdin.
GRAMMAR: dict[tuple[str, ...], tuple[dict[str, tuple[str, str | None]], tuple[str, ...]]] = {
    ("account", "list"): (_NONE, ()),
    ("account", "check"): (_NONE, ()),
    ("mailbox", "list"): (_options("--counts", "-w/--max-width:number"), ()),
    ("envelope", "list"): (_options(*_ENVELOPES), ()),
    ("envelope", "search"): (_options(*_ENVELOPES), ("text*",)),
    ("message", "read"): (_options(_MAILBOX, "--raw"), ("id",)),
    ("attachment", "list"): (_options(_MAILBOX, "-i/--inline"), ("id",)),
    ("attachment", "download"): (_options(_MAILBOX), ("id", "id*")),
    ("message", "move"): (_MOVE, ("id+",)),
    ("message", "copy"): (_MOVE, ("id+",)),
    ("message", "compose"): (_options(*_COMPOSE), ()),
    ("message", "reply"): (_options(*_REPLY), ("id",)),
    ("message", "forward"): (_options(*_REPLY), ("id",)),
    ("message", "add"): (_FLAGS, ()),
    ("flag", "add"): (_FLAGS, ("id+",)),
    ("flag", "remove"): (_FLAGS, ("id+",)),
    ("jmap", "mailbox", "get"): (_NONE, ("id+",)),
    ("jmap", "mailbox", "query"): (_options("--parent-id:id", "--role:word", "--custom-role:word", "--name:text",
                                            "--subscribed", "--has-any-role", *_JMAP_PAGE), ()),
    ("jmap", "mailbox", "create"): (_options("--parent-id:id", "--subscribe"), ("text",)),
    ("jmap", "mailbox", "update"): (_options("--name:text", "--parent-id:id", "--role:word", "--custom-role:word",
                                             "--sort-order:number", "--subscribe", "--unsubscribe"), ("id",)),
    ("jmap", "email", "get"): (_NONE, ("id+",)),
    ("jmap", "email", "query"): (_options("-m/--mailbox:id", "--before:date", "--after:date", "--min-size:number",
                                          "--max-size:number", "--has-keyword:keyword", "--not-keyword:keyword",
                                          "--has-attachment", "--text:text", "--from:text", "--to:text",
                                          "--subject:text", "--body:text", *_JMAP_PAGE), ()),
    ("jmap", "email", "read"): (_options("--html"), ("id+",)),
    ("jmap", "email", "export"): (_NONE, ("id",)),
    ("jmap", "email", "parse"): (_NONE, ("id+",)),  # blob ids
    ("jmap", "email", "update"): (_options("--add-keyword:keyword", "--remove-keyword:keyword",
                                           "--keywords:keyword"), ("id+",)),
    ("jmap", "email", "import"): (_options("--mailbox-id:id", "--keyword:keyword", "--received-at:date"), ()),
    ("jmap", "thread", "get"): (_NONE, ("id+",)),
    ("jmap", "identity", "get"): (_NONE, ("id*",)),
    ("jmap", "submission", "get"): (_NONE, ("id+",)),
    ("jmap", "submission", "query"): (_options("--undo-status:word", "--before:date", "--after:date",
                                               "-s/--page-size:number", "-p/--page:number"), ()),
    ("jmap", "vacation-response", "get"): (_NONE, ()),
    ("gmail", "profile", "get"): (_NONE, ()),
    ("gmail", "labels", "list"): (_NONE, ()),
    ("gmail", "labels", "get"): (_NONE, ("id+",)),
    ("gmail", "labels", "create"): (_NONE, ("text",)),
    ("gmail", "labels", "update"): (_NONE, ("id", "text")),
    ("gmail", "messages", "list"): (_options(*_GMAIL_LIST, "-l/--label:mailbox"), ()),
    ("gmail", "messages", "get"): (_GET, ("id",)),
    ("gmail", "messages", "modify"): (_LABELS, ("id",)),
    ("gmail", "messages", "batch-modify"): (_LABELS, ("id+",)),
    ("gmail", "attachments", "get"): (_NONE, ("id", "id")),
    ("gmail", "drafts", "list"): (_options(*_GMAIL_LIST), ()),
    ("gmail", "drafts", "get"): (_options("--format:word"), ("id",)),
    ("gmail", "drafts", "create"): (_options("--thread-id:id"), ()),
    ("gmail", "drafts", "update"): (_options("--thread-id:id"), ("id",)),
    ("gmail", "threads", "list"): (_options(*_GMAIL_LIST, "-l/--label:mailbox"), ()),
    ("gmail", "threads", "get"): (_GET, ("id",)),
    ("gmail", "threads", "modify"): (_LABELS, ("id",)),
    ("gmail", "history", "list"): (_options("--start-history-id:id", "--label-id:mailbox", "--history-type:word",
                                            "-s/--max-results:number", "--page-token:id"), ()),
    ("gmail", "settings", "send-as", "list"): (_NONE, ()),
    ("gmail", "settings", "send-as", "get"): (_NONE, ("text",)),  # an address
    ("batch-read",): (_options("--format:word"), ("id+",)),
}
ATTACHING = {("message", "compose"), ("message", "reply"), ("message", "forward")}
DOWNLOAD = ("attachment", "download")
OUTPUT = ("gmail", "attachments", "get")


def policy_accounts() -> set[str]:
    """The commissioned account names (the guard policy's); none when it cannot be read."""
    try:
        return set(json.loads(Path(POLICY).read_text())["accounts"])
    except (OSError, ValueError, KeyError, TypeError):
        return set()


def _check(kind: str, value: str, what: str, accounts: set[str]) -> None:
    if not (value in accounts if kind == "account" else VALUE[kind].fullmatch(value)):
        raise ValueError(f"{what} {value[:60]!r} is not a valid {kind} for the mail broker")


def parse_run(command: tuple[str, ...], argv: list[str], accounts: set[str]) -> tuple[list[str], list[str]]:
    """The canonical options and the positionals of a run of command; ValueError names what is refused."""
    name = " ".join(command)[:60]
    if command not in GRAMMAR:
        raise ValueError(f"{name!r} is not available through the mail broker")
    table, types = GRAMMAR[command]
    table = {**GLOBAL_OPTIONS, **table}
    options: list[str] = []
    positionals: list[str] = []
    tokens = iter(argv)
    for token in tokens:
        if token == "--":
            positionals.extend(tokens)
        elif not token.startswith("-"):
            positionals.append(token)
        else:
            option, eq, value = token.partition("=") if token.startswith("--") else (token, "", "")
            if option not in table:
                raise ValueError(f"{name} has no option {option[:40]!r} through the mail broker")
            long, kind = table[option]
            if kind is None:
                if eq:
                    raise ValueError(f"{long} takes no value")
                options.append(long)
                continue
            if not eq and (value := next(tokens, None)) is None:
                raise ValueError(f"{long} needs a value")
            _check(kind, value, long, accounts)
            options.append(f"{long}={value}")
    fixed, repeat = (types[:-1], types[-1][:-1]) if types and types[-1][-1] in "*+" else (types, "")
    least = len(fixed) + (1 if types and types[-1].endswith("+") else 0)
    if len(positionals) < least or (not repeat and len(positionals) > len(fixed)):
        usage = " ".join(types) or "no arguments"
        raise ValueError(
            f"{name} takes {usage} through the mail broker; a message goes on stdin, a file as --attach"
        )
    for n, value in enumerate(positionals):
        _check(fixed[n] if n < len(fixed) else repeat, value, "argument", accounts)
    return options, positionals


def _strings(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(t, str) and "\0" not in t for t in value)


def run_request(request: dict, fd_count: int) -> tuple[tuple[str, ...], list[str], list[str], list[str]]:
    """(command, options, positionals, attachment names) of a run request; ValueError is the refusal."""
    command, argv, names = request.get("command"), request.get("argv"), request.get("attachments") or []
    if not (_strings(command) and command and _strings(argv)):
        raise ValueError("run needs command and argv as lists of strings")
    if not _strings(names) or len(names) > MAX_RUN_FILES or fd_count != 3 + len(names):
        raise ValueError("run needs stdin, stdout, stderr and one descriptor per attachment")
    command = tuple(command)
    if names and command not in ATTACHING:
        raise ValueError(f"{' '.join(command)[:60]} takes no attachments")
    if any(n in {"", ".", ".."} or os.path.basename(n) != n for n in names):
        raise ValueError("an attachment needs a plain file name")
    if request.get("output") is True and command != OUTPUT:
        raise ValueError(f"{' '.join(command)[:60]} writes no output file")
    options, positionals = parse_run(command, argv, policy_accounts())
    return command, options, positionals, names


def handle_run(
    request: dict, fds: list[int], run: Callable[[list[str], list[int], Path, bool], int],
) -> dict:
    """Run one read or draft write as mailsend; the caller's fds are closed by the caller."""
    try:
        command, options, positionals, names = run_request(request, len(fds))
        if any(not stat.S_ISREG(os.fstat(fd).st_mode) for fd in fds[3:]):
            raise ValueError("an attachment must be a regular file")
    except (ValueError, OSError) as exc:
        return _refuse(str(exc))
    try:
        with tempfile.TemporaryDirectory(prefix="mail-run-") as work:
            out = Path(work, "out")
            out.mkdir()
            for n, name in enumerate(names):
                target = Path(work, "in", str(n), name)
                target.parent.mkdir(parents=True)
                with open(fds[3 + n], "rb", closefd=False) as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                options.append(f"--attach={target}")
            if command == DOWNLOAD:
                options.append(f"--dir={out}")
            if request.get("output") is True:
                options.append(f"--output={out / 'attachment'}")
            argv = [*command, *options, *(["--", *positionals] if positionals else [])]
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
    path.chmod(0o666)  # any local user may ask; mint is checked per peer, send per approval, run per grammar
    server.serve_forever()


if __name__ == "__main__":
    main()
