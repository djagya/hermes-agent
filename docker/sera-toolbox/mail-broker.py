#!/usr/bin/env python3
"""Mail send broker: the one process that can send Sera's mail.

Runs as the `mailsend` user (s6 service `mail-broker`), which alone can read the
provider credentials and the approval bot's token under /opt/mail-broker. One JSON
line each way per connection on a unix socket:

- send {account, draft_id, from, sha256, raw_b64[, chat, thread]}: from anyone (the image guard
  `himalaya`). The broker shows the owner its own approval card for that exact message
  through its own Telegram bot (D-1925 a) in Sera's Telegram group (the operator's
  approval-telegram-chat file; `thread` picks a topic of that group when `chat`, the
  asking turn's chat, is that group; no other chat can be named) and waits up to 9 minutes for his tap.
  Approve sends it once: the guard runs as mailsend and checks the bytes against the
  sha256, the From header and the server-side draft before it sends. Decline, no
  tap, a tap from anyone else or on another card sends nothing. The reply comes on
  the same connection, so the caller blocks until the owner answers.
- send-batch {messages: [2 to 20 of send's {account, draft_id, from, sha256, raw_b64}][, chat, thread]}: the guard's
  `himalaya batch-send <file.json>`. Every email passes every check `send` makes before its card, or the whole batch
  is refused with no card (a duplicate draft or message too). One card lists them all, numbered, and is refused
  before it is shown if it does not fit Telegram's 4096 characters (when every email shares Account and From, the
  card shows them once in its header). Approve sends each once, in order, through the same guard run as `send`;
  one failing stops none of the others. The reply holds each email's {exit, stdout, stderr} under `results` and the
  closed card a line per email. Decline or no tap sends none. The card's lock and `sending` are held for the
  whole run, as for one send. To end before the caller's 600 s limit, the card waits TTL_SECONDS less
  BATCH_SEND_SECONDS per email (whole minutes, the card says how many) and each send is cut after
  BATCH_SEND_SECONDS: exit 75, uncertain, never sent again.
- run {command, argv, attachments, output, write_approved} with the caller's stdin,
  stdout and stderr (and one fd per attachment) passed as SCM_RIGHTS: every read and
  draft write. The broker builds himalaya's argv from its closed grammar (GRAMMAR):
  the command and each option must be on its list and each value must match its
  type; anything else is refused. It runs the guard as mailsend on the caller's
  stdio in an empty work dir: attachments go in as its own copies, downloads and
  -o/--output go to files it names there and come back in the reply. The guard as
  mailsend refuses a send here (only `send` marks an approved message).

A script with Sera's uid can neither approve (only the owner's tap on the broker's own
bot counts, and only mailsend reads that bot's token) nor send directly (it cannot
read the credentials), nor make the broker read or write a file of its choosing: no
caller value reaches himalaya as a path or as an option the grammar does not list.
"""
from __future__ import annotations

import argparse
import base64
from email.errors import MessageError
from email.parser import BytesParser
import hashlib
from email.policy import default as email_policy
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import stat
import shutil
import subprocess
import tempfile
import threading
import time
import unicodedata
from typing import Callable, NamedTuple
from urllib.error import HTTPError
from urllib.request import Request, urlopen

SOCKET = "/run/hermes-mail/broker.sock"
HOME = "/opt/mail-broker"
GUARD = "/usr/local/bin/himalaya"
POLICY = f"{HOME}/.config/himalaya/guard-policy.json"
BOT_TOKEN = f"{HOME}/tokens/approval-bot.token"  # mailsend's own 0600 file
BOT_USER = f"{HOME}/.config/approval-telegram-user"  # the owner's Telegram user id, root:mailsend 0640
BOT_CHAT = f"{HOME}/.config/approval-telegram-chat"  # `<chat id>` or `<chat id>:<default topic id>`, same owner and mode
THREAD_MAX = 2**31 - 1  # a Telegram message_thread_id is a 32-bit message id; 1 is the General topic
TELEGRAM_API = "https://api.telegram.org"
TTL_SECONDS = 540  # under the terminal tool's 600 s limit, so Sera reads EXPIRED, not a killed call
CARD_LIMIT = 4096  # Telegram's message text limit; a longer card is refused, never cut
OUTCOME_LINE = 30  # the longest per-email line closing a batch card adds: "Email 20: failed (exit -15)"
BATCH_MAX = 20  # emails under one card; a batch is at least 2 (one is a send)
# Each email of a batch gets this long for its send. A healthy send is a handful of API calls (seconds); the guard
# bounds each call at 60 s, so a stuck one would run for minutes. The caller's terminal call ends at 600 s, so a
# batch's card waits TTL_SECONDS less this per email: a tap at the last second, then every send at its bound,
# still ends by TTL_SECONDS. A send that outruns it is cut and reported uncertain (exit 75), never sent again.
BATCH_SEND_SECONDS = 15
POLL_SECONDS = 25  # getUpdates long poll
CALL_SECONDS = 15  # every Bot API call is bounded by this plus its long poll
RETRY_SECONDS = 5
SEND_TIMEOUT_SECONDS = 900
MAX_REQUEST_BYTES = 80 * 1024 * 1024
MAX_RUN_FILES = 32
WRITE_ENV = "HIMALAYA_WRITE_APPROVED"
DECLINED = "The owner declined this email on the approval card. Nothing was sent."
def expired(minutes: int) -> str:
    return (f"no tap on the mail approval card within {minutes} minutes. Nothing was sent; a new send "
            "shows a new card.")


EXPIRED = expired(TTL_SECONDS // 60)
SENDING = "an approved email is being sent; try again once it is out. Nothing was changed."
BUSY = (
    "another email is waiting for the owner's tap on the mail approval card; send this one "
    "after that card is answered. Nothing was sent."
)
_ACCOUNT = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_DRAFT_ID = re.compile(r"[A-Za-z0-9_-]{3,256}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_BOT_TOKEN = re.compile(r"[0-9]{1,20}:[A-Za-z0-9_-]{20,200}")
_CHAT = re.compile(r"(-?[0-9]{1,20})(?::([0-9]{1,10}))?")

ADDRESS_HEADERS = ("From", "To", "Cc", "Bcc", "Reply-To")
Key = tuple[str, str, str, str]


def _text(request: dict, name: str) -> str:
    """A request value that is a JSON string; anything else reads as empty, so the check on it refuses it."""
    value = request.get(name)
    return value if isinstance(value, str) else ""


def message_key(request: dict) -> tuple[Key | None, str]:
    """(account, draft id, From, sha256) of a request, or an error."""
    account = _text(request, "account")
    draft_id = _text(request, "draft_id")
    sender = _text(request, "from").strip()
    sha256 = _text(request, "sha256").strip().lower()
    if not _ACCOUNT.fullmatch(account):
        return None, "invalid account"
    if not _DRAFT_ID.fullmatch(draft_id):
        return None, "invalid draft id"
    if "@" not in sender or any(c.isspace() for c in sender) or len(sender) > 320:
        return None, "invalid From address"
    if not _SHA256.fullmatch(sha256):
        return None, "invalid sha256"
    return (account, draft_id, sender.casefold(), sha256), ""


def valid_thread(value: object) -> bool:
    """A topic id: a real integer (not a bool or a string) from 1 to THREAD_MAX."""
    return type(value) is int and 1 <= value <= THREAD_MAX


# --- the approval card: the broker's own Telegram bot ------------------------------------------


class TelegramError(Exception):
    pass


class Telegram:
    """The approval bot's Bot API connector. Every call has a timeout; no error names the token."""

    def __init__(self, token: str, opener: Callable = urlopen, base: str = TELEGRAM_API):
        self._token, self._open, self._base = token, opener, base

    def call(self, method: str, params: dict, poll: float = 0) -> object:
        request = Request(
            f"{self._base}/bot{self._token}/{method}",
            data=json.dumps(params).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            with self._open(request, timeout=poll + CALL_SECONDS) as response:
                body = json.loads(response.read())
        except HTTPError as exc:
            raise TelegramError(f"{method}: HTTP {exc.code}") from None
        except (OSError, ValueError) as exc:  # URLError and timeouts are OSError
            raise TelegramError(f"{method}: {type(exc).__name__}") from None
        if not isinstance(body, dict) or body.get("ok") is not True:
            detail = str(body.get("description") or "" if isinstance(body, dict) else "")[:200]
            raise TelegramError(f"{method}: {detail.replace(self._token, '<token>') or 'not ok'}")
        return body.get("result")


class Bot(NamedTuple):
    telegram: Telegram
    user: int  # the only Telegram user whose tap counts
    chat: int  # where the card is posted: Sera's group
    thread: int | None  # the group's default topic


def approval_bot(token_path: str = BOT_TOKEN, user_path: str = BOT_USER, chat_path: str = BOT_CHAT) -> Bot:
    """The bot, the owner's user id and the card's chat; ValueError says what is missing (the operator's host step)."""
    fix = "the operator runs scripts/move-mail-credentials.sh --approval-bot on the box"
    try:
        fd = os.open(token_path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ValueError(f"the approval bot token {token_path} cannot be read ({exc.strerror}); {fix}") from None
    with os.fdopen(fd) as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
            raise ValueError(f"the approval bot token {token_path} must be mailsend's own file, mode 0600; {fix}")
        token = handle.read().strip()
    if not _BOT_TOKEN.fullmatch(token):
        raise ValueError(f"the approval bot token {token_path} is not a bot token; {fix}")
    try:
        user = Path(user_path).read_text().strip()
    except OSError as exc:
        raise ValueError(f"the owner's Telegram user id {user_path} cannot be read ({exc.strerror}); {fix}") from None
    if not user.isdigit():
        raise ValueError(f"{user_path} must hold the owner's numeric Telegram user id; {fix}")
    try:
        chat = _CHAT.fullmatch(Path(chat_path).read_text().strip())
    except OSError as exc:
        raise ValueError(f"the approval chat {chat_path} cannot be read ({exc.strerror}); {fix}") from None
    thread = int(chat[2]) if chat and chat[2] else None
    if not chat or (thread is not None and not valid_thread(thread)):
        raise ValueError(f"{chat_path} must hold <chat id> or <chat id>:<topic id>; {fix}")
    return Bot(Telegram(token), int(user), int(chat[1]), thread)


def canonical_sha256(raw: bytes) -> str:
    """The guard's hash: bare LF made CRLF, as himalaya hands the message to the provider."""
    return hashlib.sha256(re.sub(rb"(?<!\r)\n", b"\r\n", raw)).hexdigest()


def _one_line(value: str) -> str:
    """Line breaks, control and format characters (U+202E, U+200B, ...) become spaces."""
    return "".join(" " if unicodedata.category(c) in {"Cc", "Cf", "Zl", "Zp"} else c for c in value)


def _files(part, nested: bool = False) -> list[str]:
    """Every part that goes out as a file, by name or `(unnamed <type>)`. Only a body text part is no file; what
    sits inside an attached message (`nested`) counts as files, its text too."""
    kind = part.get_content_type()
    if kind.startswith("multipart/"):
        return [name for sub in part.iter_parts() for name in _files(sub, nested)]
    name = part.get_filename()
    body = not nested and kind in {"text/plain", "text/html"} and not name and part.get_content_disposition() != "attachment"
    inner = [n for sub in part.iter_parts() for n in _files(sub, True)] if part.is_multipart() else []
    return ([] if body else [str(name or f"(unnamed {kind})")]) + inner


def card_text(key: Key, raw: bytes) -> str:
    """One message's lines on the card, as the provider will get it (ValueError: unreadable headers)."""
    account, draft_id, _, sha256 = key
    try:
        message = BytesParser(policy=email_policy).parsebytes(raw)
        repeated = [name for name in (*ADDRESS_HEADERS, "Subject") if len(message.get_all(name) or []) > 1]
        # an address list the card cannot show whole (`a@x; b@y`, `a@x b@y` read as `a@x, <>`) hides recipients
        unclear = [name for name in ADDRESS_HEADERS for header in message.get_all(name) or []
                   if header.defects or any(not (a.username and a.domain) for a in header.addresses)]
        # one card line per header: a decoded line break or control character must not fake another line
        headers = {name: _one_line(str(message.get(name) or "")) for name in (*ADDRESS_HEADERS, "Subject")}
        attachments = [_one_line(name) for name in _files(message)]
    except (MessageError, ValueError, LookupError, TypeError, AttributeError) as exc:  # malformed headers
        raise ValueError(f"the message headers cannot be read ({type(exc).__name__}); nothing was sent") from None
    if message.defects:  # a junk line in the header block can hide the headers after it from the card
        raise ValueError(f"the message has a defect ({type(message.defects[0]).__name__}); nothing was sent")
    if unclear:
        raise ValueError(f"the {unclear[0]} header is not an address list the card can show whole; nothing was sent")
    if repeated:  # the card would show only the first of them
        raise ValueError(f"the message has more than one {repeated[0]} header; nothing was sent")
    lines = [f"Account: {account}"]
    lines += [f"{name}: {value}" for name, value in headers.items() if value or name in {"To", "Subject"}]
    lines += [f"Attachments: {', '.join(attachments) or 'none'}", f"Draft: {draft_id}", f"sha256: {sha256[:12]}"]
    return "\n".join(lines)


def limits(count: int) -> tuple[int, float]:
    """(seconds the card waits for the tap, seconds each send may run) for `count` emails: a send as before, or a batch
    whole minutes shorter by at least BATCH_SEND_SECONDS per email, each send getting its share of what the whole minutes
    leave, so the last tap and every send end within TTL_SECONDS."""
    if count == 1:
        return TTL_SECONDS, SEND_TIMEOUT_SECONDS
    window = (TTL_SECONDS - BATCH_SEND_SECONDS * count) // 60 * 60
    return window, (TTL_SECONDS - window) // count


def card(messages: list[str]) -> str:
    """The whole card: one message, or a batch numbered under one header; over CARD_LIMIT it is refused, never cut."""
    # room: what closing the card adds, one outcome line and, for a batch, one line per email
    minutes = limits(len(messages))[0] // 60
    if len(messages) == 1:
        parts, room = [f"Sera asks to send this email. Approve sends it once; the card lapses in {minutes} minutes.",
                       *messages], 100
    else:
        parts = [f"Sera asks to send {len(messages)} emails, one approval. Approve sends each once, in order; the "
                 f"card lapses in {minutes} minutes."]
        blocks = [text.splitlines() for text in messages]
        # the Account and From lines every email has alike are shown once, so more emails fit one card
        shared = [line for line in blocks[0] if line.startswith(("Account: ", "From: ")) and all(line in b for b in blocks)]
        if shared:
            parts.append("\n".join(["Every email:", *shared]))
        parts += [f"Email {n} of {len(blocks)}\n" + "\n".join(line for line in block if line not in shared)
                  for n, block in enumerate(blocks, 1)]
        room = 100 + OUTCOME_LINE * len(messages)
    text = "\n\n".join(parts)
    if len(text) > CARD_LIMIT - room:
        raise ValueError("the mail approval card could not be shown (the recipients, subject and attachment names "
                         "do not fit one card). Nothing was sent.")
    return text


class Approver:
    """One card at a time; only the owner's tap on its buttons, within its window (9 minutes for one email, less for a
    batch), lets the send run."""

    def __init__(
        self,
        bot: Callable[[], Bot] = approval_bot,
        now: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        nonce: Callable[[], str] = lambda: secrets.token_urlsafe(16),
    ):
        self._bot, self._now, self._sleep, self._nonce = bot, now, sleep, nonce
        self._lock = threading.Lock()
        # held from the tap through the guard's send and its after-send check: a draft write waits for it
        self.sending = threading.Lock()
        self._offset = 0  # the next Bot API update id; older updates are never read twice

    def send(
        self, text: str, run: Callable[[], tuple[dict, str]], thread: int | None = None, asked_chat: int | None = None,
        window: int = TTL_SECONDS,
    ) -> dict:
        """Show the card in the configured chat, wait `window` seconds for the tap, run the send(s) on Approve; the reply.
        `run` returns the reply and the outcome the closed card shows; it runs holding both locks, the card's and
        `sending`, so a batch's emails go out with no other card and no draft write between them.
        The topic is `thread` only when the asking turn's `asked_chat` is the configured chat (a private-chat topic id
        means nothing in the group), else the default topic. Topic 1 is the General topic: no thread id."""
        if not self._lock.acquire(blocking=False):
            return _refuse(BUSY)
        try:
            try:
                telegram, user, chat, default = self._bot()
            except ValueError as exc:
                return _refuse(str(exc))
            nonce = self._nonce()
            buttons = [[{"text": "Approve", "callback_data": f"approve:{nonce}"},
                        {"text": "Decline", "callback_data": f"decline:{nonce}"}]]
            topic = (thread if asked_chat == chat else None) or default
            where = {"chat_id": chat, **({"message_thread_id": topic} if topic and topic != 1 else {})}
            try:
                card = telegram.call("sendMessage", {**where, "text": text, "reply_markup": {"inline_keyboard": buttons}})
                card_id = card["message_id"]  # type: ignore[index]
            except (TelegramError, TypeError, KeyError) as exc:
                return _refuse(f"the mail approval card could not be shown ({exc}). Nothing was sent.")
            choice, problem = self._wait(telegram, user, nonce, self._now() + window)
            if choice == "approve":
                with self.sending:
                    reply, outcome = run()
            else:
                reply = _refuse(DECLINED if choice == "decline" else expired(window // 60) + problem)
                outcome = "Declined: not sent." if choice == "decline" else f"No tap in {window // 60} minutes: not sent."
            try:  # close the card (no buttons left); the reply does not depend on it
                telegram.call("editMessageText", {"chat_id": chat, "message_id": card_id, "text": f"{text}\n\n{outcome}"})
            except TelegramError:
                pass
            return reply
        finally:
            self._lock.release()

    def _wait(self, telegram: Telegram, user: int, nonce: str, deadline: float) -> tuple[str, str]:
        """("approve" | "decline" | "", why there was no answer) for this card's nonce."""
        problem = ""
        while (left := deadline - self._now()) > 0:
            try:
                updates = telegram.call(
                    "getUpdates",
                    {"offset": self._offset, "timeout": int(min(POLL_SECONDS, left)), "allowed_updates": ["callback_query"]},
                    poll=POLL_SECONDS,
                )
            except TelegramError as exc:
                problem = f" The approval bot could not reach Telegram ({exc})."
                self._sleep(min(RETRY_SECONDS, left))
                continue
            for update in updates if isinstance(updates, list) else []:
                self._offset = max(self._offset, int(update.get("update_id", 0)) + 1)
                query = update.get("callback_query") or {}
                action, _, tapped = str(query.get("data") or "").partition(":")
                ours = tapped == nonce and action in {"approve", "decline"} and query.get("from", {}).get("id") == user
                late = ours and self._now() >= deadline
                note = "This card is closed or not yours." if not ours or late else ("Sending." if action == "approve" else "Declined.")
                try:
                    telegram.call("answerCallbackQuery", {"callback_query_id": str(query.get("id") or ""), "text": note})
                except TelegramError:
                    pass
                if ours:
                    return ("", "") if late else (action, "")
        return "", problem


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



def run_guard(key: Key, raw: bytes, timeout: float) -> tuple[int, bytes, bytes]:
    """Send through the image guard as mailsend, cut after `timeout` seconds; HIMALAYA_BROKER_SEND marks the owner's
    approval. Not sent only when the guard never started; anything after that is uncertain (75), never sent again."""
    account, draft_id, sender, sha256 = key
    env = child_env(
        HIMALAYA_APPROVED_DRAFT_ID=draft_id,
        HIMALAYA_APPROVED_FROM=sender,
        HIMALAYA_APPROVED_MESSAGE_SHA256=sha256,
        HIMALAYA_BROKER_SEND="1",
    )
    try:
        child = subprocess.Popen(
            [GUARD, "-a", account, "message", "send"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=HOME,
        )
    except OSError as exc:  # the guard did not start: this email is not sent, and a batch goes on to the next
        return 70, b"", f"himalaya: mail send broker could not start the send ({exc.strerror}); it was not sent\n".encode()
    with child:  # waits for it and closes its pipes
        try:
            out, err = child.communicate(raw, timeout=timeout)
        except (subprocess.TimeoutExpired, OSError) as exc:  # it started: the send may have gone out
            child.kill()
            why = "timed out" if isinstance(exc, subprocess.TimeoutExpired) else f"broke off ({exc.strerror})"
            return 75, b"", (f"himalaya: mail send broker: the send {why}; the outcome is uncertain, check Sent "
                             "before any retry\n").encode()
    return child.returncode, out, err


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
    "mailbox": re.compile(r"(?!.*\.\.)[\w\[][\w .&+()\[\]/-]{0,127}"),  # alias, name or label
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
    request: dict, fds: list[int], run: Callable[[list[str], list[int], Path, bool], int], sending: threading.Lock,
) -> dict:
    """Run one read or draft write as mailsend; the caller's fds are closed by the caller. A write waits for
    an approved send in flight (`sending`): a draft swapped between the guard's check and the send would go out."""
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
            write = request.get("write_approved") is True
            if write and not sending.acquire(timeout=SEND_TIMEOUT_SECONDS):
                return _refuse(SENDING)
            try:
                code = run(argv, fds[:3], out, write)
            finally:
                if write:
                    sending.release()
            written = [
                {"name": p.name, "b64": base64.b64encode(p.read_bytes()).decode()}
                for p in sorted(out.iterdir())
                if p.is_file() and not p.is_symlink()
            ]
    except OSError as exc:
        return {"ok": False, "exit": 70, "error": f"mail broker could not run the command: {exc}"}
    return {"ok": code == 0, "exit": code, "files": written}


def checked_message(message: object) -> tuple[Key, bytes, str]:
    """(key, bytes, card lines) of one email to send, after every check made before a card; ValueError refuses it."""
    if not isinstance(message, dict):
        raise ValueError("each email must be a JSON object")
    key, error = message_key(message)
    if key is None:
        raise ValueError(error)
    try:
        raw = base64.b64decode(_text(message, "raw_b64"), validate=True)
    except ValueError:
        raise ValueError("send needs the message bytes as base64") from None
    if not raw:
        raise ValueError("send needs the message bytes as base64")
    if re.search(rb"\r(?!\n)", raw):  # a bare CR ends a header block for some readers, not for the card's parser
        raise ValueError("the message has a carriage return without a line feed. Nothing was sent.")
    if canonical_sha256(raw) != key[3]:
        raise ValueError("the message bytes do not match HIMALAYA_APPROVED_MESSAGE_SHA256. Nothing was sent.")
    return key, raw, card_text(key, raw)


def _result(code: int, out: bytes, err: bytes) -> dict:
    return {"ok": code == 0, "exit": code, "stdout": base64.b64encode(out).decode(), "stderr": base64.b64encode(err).decode()}


Send = Callable[[Key, bytes, float], tuple[int, bytes, bytes]]  # key, bytes, seconds it may run


def outcome(code: object) -> str:
    """One email's outcome in a batch: exit 75 means it may have gone out."""
    return "sent" if code == 0 else "uncertain (exit 75), check Sent" if code == 75 else f"failed (exit {code})"


def send_each(send: Send, messages: list[tuple[Key, bytes]]) -> tuple[dict, str]:
    """Each approved email once, in order (one failing stops none of the others); the reply and the card's outcome."""
    timeout = limits(len(messages))[1]
    results = [_result(*send(key, raw, timeout)) for key, raw in messages]
    if len(results) == 1:
        code = results[0]["exit"]
        return results[0], "Approved: sent." if code == 0 else f"Approved, but the send failed (exit {code})."
    failed = [r["exit"] for r in results if not r["ok"]]
    lines = [f"Email {n}: {outcome(r['exit'])}" for n, r in enumerate(results, 1)]
    reply = {"ok": not failed, "exit": failed[0] if failed else 0, "results": results}
    return reply, "\n".join([f"Approved: {len(results) - len(failed)} of {len(results)} sent.", *lines])


def handle_request(
    request: object,
    approver: Approver,
    send: Send,
) -> dict:
    """A send, or a batch of 2 to BATCH_MAX sends (`send-batch`, each email as `send` takes it, under `messages`):
    every email checked here, then all shown to the owner on one card of the broker's; they run only on his Approve."""
    if not isinstance(request, dict):
        return _refuse("request must be a JSON object")
    op = request.get("op")
    if op not in {"send", "send-batch"}:
        return _refuse(f"unknown op {op!r}")
    thread = request.get("thread")
    if thread is not None and not valid_thread(thread):
        return _refuse(f"thread must be an integer topic id from 1 to {THREAD_MAX}")
    asked_chat = request.get("chat")
    if asked_chat is not None and type(asked_chat) is not int:
        return _refuse("chat must be an integer Telegram chat id")
    try:
        if op == "send":
            checked = [checked_message(request)]
        else:
            batch = request.get("messages")
            if not isinstance(batch, list) or not 2 <= len(batch) <= BATCH_MAX:
                raise ValueError(f"send-batch takes 2 to {BATCH_MAX} emails under messages (one is a send). "
                                 "Nothing was sent.")
            checked = []
            for n, message in enumerate(batch, 1):
                try:
                    checked.append(checked_message(message))
                except ValueError as exc:
                    raise ValueError(f"the batch is refused, none of it sent (email {n} of {len(batch)}): {exc}") from None
            keys = [key for key, _, _ in checked]
            if len({k[:2] for k in keys}) < len(keys) or len({k[3] for k in keys}) < len(keys):
                raise ValueError("the batch names the same draft or the same message twice. Nothing was sent.")
        text = card([lines for _, _, lines in checked])
    except ValueError as exc:
        return _refuse(str(exc))
    return approver.send(text, lambda: send_each(send, [(key, raw) for key, raw, _ in checked]), thread, asked_chat,
                         limits(len(checked))[0])


class Broker(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(
        self,
        path: str,
        approver: Approver,
        send: Send,
        run: Callable[[list[str], list[int], Path, bool], int] = run_child,
    ):
        self.approver, self.send, self.run = approver, send, run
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
        fds: list[int] = []
        try:
            line, fds = read_request(self.request)
            request = json.loads(line)
        except (OSError, ValueError) as exc:
            reply = _refuse(f"bad request: {exc}")
        else:
            if isinstance(request, dict) and request.get("op") == "run":
                reply = handle_run(request, fds, self.server.run, self.server.approver.sending)
            else:
                reply = handle_request(request, self.server.approver, self.server.send)
        finally:
            for fd in fds:
                os.close(fd)
        self.request.sendall(json.dumps(reply).encode() + b"\n")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--socket", default=SOCKET)
    path = Path(parser.parse_args(argv).socket)
    path.unlink(missing_ok=True)
    server = Broker(str(path), Approver(), run_guard)
    path.chmod(0o666)  # any local user may ask: a send waits for the owner's tap, a run is held to the grammar
    server.serve_forever()


if __name__ == "__main__":
    main()
