#!/usr/bin/env python3
"""Mail send broker: the one process that can send the agent's mail.

Runs as the `mailsend` user (s6 service `mail-broker`), which alone can read the
provider credentials and the approval bot's token under /opt/mail-broker. One JSON
line each way per connection on a unix socket:

- send {account, draft_id, from, sha256, raw_b64[, chat, thread]}: from anyone (the image guard
  `himalaya`). The broker shows the owner its own approval card for that exact message
  through its own Telegram bot in the agent's Telegram group (the operator's
  approval-telegram-chat file; `thread` picks a topic of that group when `chat`, the
  asking turn's chat, is that group; no other chat can be named) and waits up to 9 minutes for his tap.
  Approve sends it once: the guard runs as mailsend and checks the bytes against the
  sha256, the From header and the server-side draft before it sends. Decline, no
  tap, a tap from anyone else or on another card sends nothing. The reply comes on
  the same connection, so the caller blocks until the owner answers.
- send-batch {messages: [2 to 20 of send's {account, draft_id, from, sha256, raw_b64}][, chat, thread]}: the guard's
  `himalaya batch-send <file.json>`. Every email passes every check `send` makes before its card, or the whole batch
  is refused with no card (a duplicate draft or message too). One card lists them all, numbered, by their header
  lines (a batch card shows no bodies; a single send's card does), and a card whose headers do not fit
  Telegram's 4096 characters is refused before it is shown (when every email shares Account and From, the card
  shows them once in its header). Approve sends each once, in order, through the same guard run as `send`;
  one failing stops none of the others. The reply holds each email's {exit, stdout, stderr} under `results` and the
  closed card a line per email. Decline or no tap sends none. The card's lock and `sending` are held for the
  whole run, as for one send. The card waits as long as a send's card, and each send has a send's bound: a batch
  can outlast the caller's 600 s terminal limit, so the agent runs batch-send in the background; a caller that ends
  first stops nothing approved, and the closed card still lists each outcome.
- run {command, argv, attachments, output, write_approved} with the caller's stdin,
  stdout and stderr (and one fd per attachment) passed as SCM_RIGHTS: every read and
  draft write. The broker builds himalaya's argv from its closed grammar (GRAMMAR):
  the command and each option must be on its list and each value must match its
  type; anything else is refused. It runs the guard as mailsend on the caller's
  stdio in an empty work dir: attachments go in as its own copies, downloads and
  -o/--output go to files it names there and come back in the reply. The guard as
  mailsend refuses a send here (only `send` marks an approved message).

A script with the agent's uid can neither approve (only the owner's tap on the broker's own
bot counts, and only mailsend reads that bot's token) nor send directly (it cannot
read the credentials), nor make the broker read or write a file of its choosing: no
caller value reaches himalaya as a path or as an option the grammar does not list.
"""
from __future__ import annotations

import argparse
import base64
import codecs
from email.errors import MessageError
from email.parser import BytesParser
import hashlib
from html.parser import HTMLParser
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
TTL_SECONDS = 540  # under the terminal tool's 600 s limit, so the agent reads EXPIRED, not a killed call
CARD_LIMIT = 4096  # Telegram's message text limit (UTF-16 units); the bodies are cut to fit, the headers never are
# Telegram would fetch a link in the body for its preview: an unsent mail's one-time link must not be opened
NO_PREVIEW = {"link_preview_options": {"is_disabled": True}}
BATCH_MAX = 20  # emails under one card; a batch is at least 2 (one is a send)
POLL_SECONDS = 25  # getUpdates long poll
CALL_SECONDS = 15  # every Bot API call is bounded by this plus its long poll
RETRY_SECONDS = 5
SEND_TIMEOUT_SECONDS = 900
MAX_REQUEST_BYTES = 80 * 1024 * 1024
MAX_RUN_FILES = 32
WRITE_ENV = "HIMALAYA_WRITE_APPROVED"
DECLINED = "The owner declined this email on the approval card. Nothing was sent."
EXPIRED = (
    "no tap on the mail approval card within 9 minutes. Nothing was sent; a new send "
    "shows a new card."
)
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
    chat: int  # where the card is posted: the agent's group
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
        user = Path(user_path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ValueError(f"the owner's Telegram user id {user_path} cannot be read ({exc.strerror}); {fix}") from None
    if not user.isdigit():
        raise ValueError(f"{user_path} must hold the owner's numeric Telegram user id; {fix}")
    try:
        chat = _CHAT.fullmatch(Path(chat_path).read_text(encoding="utf-8").strip())
    except OSError as exc:
        raise ValueError(f"the approval chat {chat_path} cannot be read ({exc.strerror}); {fix}") from None
    thread = int(chat[2]) if chat and chat[2] else None
    if not chat or (thread is not None and not valid_thread(thread)):
        raise ValueError(f"{chat_path} must hold <chat id> or <chat id>:<topic id>; {fix}")
    return Bot(Telegram(token), int(user), int(chat[1]), thread)


def canonical_sha256(raw: bytes) -> str:
    """The guard's hash: bare LF made CRLF, as himalaya hands the message to the provider."""
    return hashlib.sha256(re.sub(rb"(?<!\r)\n", b"\r\n", raw)).hexdigest()


FILLERS = "\u115f\u1160\u3164\uffa0\u2800"  # Hangul fillers and the braille blank: letters that draw as a gap


_DASHES = str.maketrans({c: "-" for c in "‐‑‒–—−﹣－"})  # hyphen, non-breaking, figure, en, em, minus, small, fullwidth


def _blank(char: str) -> bool:
    """A character the card shows as a space: line breaks, control and format characters (U+202E, U+200B, ...), lone
    surrogates, and the letters that draw as nothing."""
    return unicodedata.category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"} or char in FILLERS


def _has_blank(text: str) -> bool:
    """Whether a character of `text` may be `_blank` (a test at C speed, so a long plain text is not walked per character)."""
    return not text.isprintable() or any(filler in text for filler in FILLERS)


def _one_line(value: str) -> str:
    """Every `_blank` character becomes a space, one for one."""
    return "".join(" " if _blank(c) else c for c in value) if _has_blank(value) else value


def _money(char: str) -> bool:
    return unicodedata.category(char) == "Sc"


def _number(char: str) -> bool:
    """A character of a number as an email shows it: a digit, a sign or dash, a currency symbol."""
    return char.isdigit() or char in "+-" or ord(char) in _DASHES or _money(char)


def _number_side(text: str, end: bool) -> bool:
    """The run of printed characters that are not letters at the end (`end`) or start of `text`, up to the nearest
    letter or white space, holds a number character (`_number`): `1.`, `1-.`, `€,` at an end; `.5`, `,-500` at a start.
    Callers pass at most `_SIDE` characters; a longer run of marks counts by its part nearest the break."""
    for char in reversed(text) if end else text:
        if char.isalpha() or char.isspace() or char == "\0":
            return False
        if _number(char):
            return True
    return False


_SIDE = 16  # characters each side of a break that `_number_side` reads


# white space the email may show as more than a gap: not a space, a tab (HTML shows it as a space) or a space separator
_ASIDE = re.compile(r"[^\S \t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]")


def _units(text: str) -> int:
    """A text's length as Telegram counts it: UTF-16 code units."""
    return len(text.encode("utf-16-le")) // 2


def _is_body(part, nested: bool) -> bool:
    """A text part the reader sees as the message, not as a file: never one inside an attached message."""
    return (not nested and part.get_content_type() in {"text/plain", "text/html"} and not part.get_filename()
            and part.get_content_disposition() != "attachment")


def _size(part) -> str:
    """The decoded size of a file part (an attached message: its bytes)."""
    size = len(part.get_payload(0).as_bytes() if part.is_multipart() else part.get_payload(decode=True) or b"")
    return f"{size} B" if size < 1024 else f"{size / 1024:.1f} KB" if size < 1024**2 else f"{size / 1024**2:.1f} MB"


def _files(part, nested: bool = False) -> list[str]:
    """Every part that goes out as a file, as `name (size)` or `(unnamed <type>) (size)`. Only a body text part is
    no file; what sits inside an attached message (`nested`) counts as files, its text too."""
    kind = part.get_content_type()
    if kind.startswith("multipart/"):
        return [name for sub in part.iter_parts() for name in _files(sub, nested)]
    inner = [n for sub in part.iter_parts() for n in _files(sub, True)] if part.is_multipart() else []
    return ([] if _is_body(part, nested) else [f"{part.get_filename() or f'(unnamed {kind})'} ({_size(part)})"]) + inner


class _HtmlText(HTMLParser):
    """An HTML body as a reader sees its text: tags dropped, entities decoded, scripts, styles and the title left out.
    With `links` (the card), a link shows as `text (href)`, its href as written (once when its text is the href), and
    every tag is an edge (`_settle`): no CSS is read, so nothing the email may show apart is joined. Without `links`
    (the words two versions are compared by), a tag joins nothing; an image's alt text and a field's value are text in both."""

    HIDDEN = {"script", "style", "title"}
    VOID = {"br", "hr"}  # `<br/>` is the start tag alone; a stray `</br>` still breaks, as browsers do
    BREAKS = {"br", "p", "div", "li", "table", "ul", "ol", "dl", "dd", "dt", "blockquote", "pre", "hr", "address",
              "section", "article", "aside", "nav", "header", "footer", "main", "center", "figure", "figcaption",
              "details", "summary", "h1", "h2", "h3", "h4", "h5", "h6"}
    EDGE = "\0"  # where a tag was; a NUL in the text itself reads as one (the card shows it as a space either way)

    def __init__(self, links: bool) -> None:
        super().__init__(convert_charrefs=True)
        self.links = links
        self.parts: list[str] = []
        self._hidden = 0
        self._pre = 0  # inside <pre>: line breaks and spacing stay
        self._cells = [0]  # the cells so far of each open row, innermost last
        self._fresh = True  # the text so far ends in a line break
        self._link: tuple[str, int] | None = None  # the open link's href and where its text starts in `parts`
        self.hrefs: list[str] = []  # every link target, as written, with `links`

    def _break(self, once: bool = False) -> None:
        if not (once and self._fresh):
            self.parts.append("\n")
            self._fresh = True

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._close_link()  # a link ends where the next one starts, its edge outside it
        self.parts.append(self.EDGE)
        self._hidden += tag in self.HIDDEN
        self._pre += tag == "pre"
        if tag == "table":  # its own cell count, so a cell outside a row or an earlier table does not leak in
            self._cells.append(0)
        if tag in self.BREAKS:
            self._break()
        elif tag == "tr":  # a row is a line, never a blank line; its cells are told apart by " | "
            self._break(once=True)
            self._cells[-1] = 0
        elif tag in {"td", "th"}:
            self.parts += [" | "] if self._cells[-1] else []
            self._cells[-1] += 1
            self._fresh = False
        if tag == "a" and self.links:
            href = dict(reversed(attrs)).get("href")  # the first of a repeated attribute is the one a browser reads
            self._link = None if href is None else (re.sub(r"\s+", " ", _one_line(href)).strip(), len(self.parts))
            self.hrefs += [] if href is None else [href]
        if not self._hidden and tag in {"img", "input"}:  # what a reader sees with images off, a field's text
            attributes = dict(reversed(attrs))
            shown = attributes.get("alt" if tag == "img" else "value") or ""
            shown = re.sub(r"\s+", " ", _one_line(shown)).strip()
            if shown and (attributes.get("type") or "").lower() not in {"hidden", "checkbox", "radio", "password"}:
                self.parts += [self.EDGE, f"[{shown}]", self.EDGE]
                self._fresh = False

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in self.VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == "a":
            self._close_link()
        self.parts.append(self.EDGE)
        self._hidden -= tag in self.HIDDEN and self._hidden > 0
        self._pre -= tag == "pre" and self._pre > 0
        if tag in self.BREAKS:
            self._break()
        elif tag == "tr":
            self._break(once=True)
        if tag == "table" and len(self._cells) > 1:
            self._cells.pop()

    def _close_link(self) -> None:
        if self._link is None:
            return
        (href, start), self._link = self._link, None
        # one line: its edges settled as if its line breaks were spaces, so two blocks' "1" and "500" stay apart
        text = re.sub(r"\s+", " ", self._settle("".join(self.parts[start:]), flat=True))
        if text.strip() != href:
            shown = f"{text.strip()} ({href})".lstrip()
            self.parts[start:] = [" " * text.startswith(" ") + shown + " " * text.endswith(" ")]
            self._fresh = False

    def handle_data(self, data):
        if self._hidden:
            return
        # a `_blank` character is a space and an edge: the email may show it apart (a tab in <pre>, U+2028, a zero-width space)
        data = "".join(f" {self.EDGE}" if _blank(c) and (not c.isspace() or self._pre and c != "\n") else c for c in data) \
            if _has_blank(data) else data
        if not self._pre:  # a run holding a line break or the like is an edge too: CSS (white-space: pre-line) may show it apart
            data = re.sub(r"\s+", lambda run: f" {self.EDGE}" if _ASIDE.search(run.group()) else " ", data)
        self.parts.append(data)
        self._fresh = self._fresh and not data.replace(self.EDGE, "").strip()

    def parse_html_declaration(self, i):
        # a browser shows what follows the first ">" of `<![CDATA[` in HTML (a bogus comment), not what follows "]]>"
        if self.rawdata.startswith("<![CDATA[", i):
            return self.parse_bogus_comment(i)
        return super().parse_html_declaration(i)

    @classmethod
    def read(cls, html: str, links: bool) -> tuple[str, list[str]]:
        """The text of `html` and, with `links`, the targets of its links."""
        parser = cls(links)
        parser.feed(html)
        parser.close()
        parser._close_link()
        text = "".join(parser.parts)
        text = cls._settle(text, flat=False) if links else text.replace(cls.EDGE, "")
        lines = [line.strip() for line in text.split("\n")]
        return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip("\n"), parser.hrefs

    @classmethod
    def text(cls, html: str, links: bool) -> str:
        return cls.read(html, links)[0]

    @classmethod
    def _settle(cls, text: str, flat: bool) -> str:
        """A run of white space holding an edge: " ¦ " between two sides of numbers (`_number_side`), which the email may
        show apart, unless it breaks the line (`flat`: never); a space between others if
        bare, none before a closing mark; else its spaces."""
        def gap(match: re.Match) -> str:
            run, before, after = match.group(), text[match.start() - 1:match.start()], text[match.end():match.end() + 1]
            if cls.EDGE not in run:
                return run
            if before and after:
                start, stop = match.start(), match.end()
                sides = _number_side(text[max(start - _SIDE, 0):start], True), _number_side(text[stop:stop + _SIDE], False)
                if (flat or "\n" not in run) and all(sides):
                    return " ¦ "
                bare = run.replace(cls.EDGE, "")
                # a tag between a word and the mark that follows it (`paid</b>.`) adds no space
                return "" if not bare and after in ".,;:!?)" and not _number(before) else bare or " "
            return run.replace(cls.EDGE, "")
        return re.sub(r"[\s\0]+", gap, text)  # a run is matched once: a pattern that backtracks over it is quadratic


_URL = r"(?i:https?://|mailto:|www\.)\S+"
_ATOM = re.compile(r"\d+(?:[.,]\d+)*|[^\W\d_]+|[^\w\s]")  # a number (1.000, 1,5), a word, any other mark
_UUENCODED = {"x-uuencode", "uuencode", "uue", "x-uue"}  # some mail apps decode these, others show the code


class _Uuencoded(Exception):
    """A body text part has a uuencode transfer encoding (`_leaves`)."""


class _Leaf(NamedTuple):
    """A body text part: `text` as the card shows it, `flat` as `_words` reads it (links left out, a tag joins nothing),
    its `urls` (`_url_set`), and `differs` when another version of the email reads differently."""
    kind: str
    text: str
    flat: str
    urls: frozenset[str]
    differs: bool = False


def _words(leaves: list[_Leaf]) -> list[str]:
    """What two versions of one email must share to read the same, in order: words, numbers (`1.000` is one, `1 500` is
    two), currency symbols, `% < > :`, and a sign right before a digit or a currency symbol (not a bullet). A dash
    between digits (`10 - 17`, `10…17`) is written `10-17`, a range any spelling shows alike and `10 17` is not. URLs and
    quote marks (`> ` at a line start) are left out, dashes are alike."""
    text = re.sub(r"<?" + _URL, " ", "\n".join(leaf.flat for leaf in leaves)).translate(_DASHES)
    text = re.sub(r"(?<=\d)[^\S\n]*[-…][^\S\n]*(?=\d)", "-", text)  # a line break between is a bullet
    text = re.sub(r"(?m)^[ \t]*(?:>[ \t]*)+", "", text)
    words = []
    for found in _ATOM.finditer(text):
        word, after = found.group(), text[found.end():found.end() + 1]
        if word in "+-":
            if after and (after.isdigit() or _money(after)):
                words.append(word)
        elif word[0].isalnum() or word in "%<>:" or _money(word):
            words.append(word)
    return words


def _url_set(text: str, hrefs: list[str]) -> frozenset[str]:
    """The URLs written in `text` (a shown link has its href there) and every link target that goes somewhere (a scheme
    such as `http:` or `javascript:`, or `//host`), as a browser reads it: no tab, line break or space inside."""
    targets = (re.sub(r"[\x00-\x20\x7f]", "", href) for href in hrefs)
    found = re.findall(_URL, text) + [t for t in targets if re.match(r"(?i)[a-z][a-z0-9+.-]*:|//", t)]
    return frozenset(url.rstrip(".,;:!?)]>'\"") for url in found)


def _urls(leaves: list[_Leaf]) -> frozenset[str]:
    return frozenset().union(*(leaf.urls for leaf in leaves))


def _read(part) -> str:
    """A text part's characters as mail apps read them: iso-8859-1 as windows-1252 (browsers and apps do), a charset
    Python does not know as UTF-8, bad bytes replaced."""
    data = part.get_payload(decode=True) or b""
    charset = part.get_content_charset() or "us-ascii"
    try:
        text = data.decode("cp1252" if codecs.lookup(charset).name == "iso8859-1" else charset, "replace")
    except LookupError:
        text = data.decode("utf-8", "replace")
    return text.replace("\r\n", "\n").replace("\r", "\n")  # a bare CR breaks the line too


def _flowed(text: str, delsp: bool) -> str:
    """Text as a mail app shows format=flowed (RFC 3676): a line ending in a space, the signature mark `-- ` aside, runs
    on into the next line of the same quote depth (the space dropped with delsp=yes). A join whose nearest printed
    characters on both sides belong to numbers (`_number_side`, white space of any kind aside) leaves an edge, since an
    app without flowed support shows the two lines apart (`_settle`).
    A signature mark `-- ` always starts its own line; one space at a line start is stuffing. The pieces of a line are
    joined once."""
    lines: list[list[str]] = []
    running = None  # the quote depth of the line above when it runs on
    last = ""  # the last printed characters of the line being built (`_SIDE`)
    for raw in text.split("\n"):
        line = raw.lstrip(">")
        depth, line = len(raw) - len(line), line.removeprefix(" ")
        if running == depth and line != "-- ":
            if _number_side(last, True) and _number_side(line.lstrip()[:_SIDE], False):
                lines[-1].append(_HtmlText.EDGE)
            lines[-1].append(line)
        else:
            lines.append([">" * depth + " " * (depth > 0 and bool(line)) + line])
            last = ""
        flows = line.endswith(" ") and line != "-- "
        if flows and delsp:
            lines[-1][-1] = lines[-1][-1][:-1]
        last = (last + lines[-1][-1].strip())[-_SIDE:]
        running = depth if flows else None
    return "\n".join("".join(pieces) for pieces in lines)


def _plain(text: str) -> str:
    """Plain text as the card shows it: a `_blank` character other than the line break is a space and an edge
    (`_settle`), so a tab or U+2028 between number characters shows as " ¦ " as a tag does."""
    probe = text.replace("\n", "")
    if not _has_blank(probe):
        return text
    return _HtmlText._settle("".join(f" {_HtmlText.EDGE}" if c != "\n" and _blank(c) else c for c in text), flat=False)


def _leaves(part) -> list[_Leaf]:
    """Every body text part in order; of a multipart/alternative only its last variant with text, as mail apps show it
    (RFC 2046 5.1.4), `differs` when another variant's words (`_words`) are not the same or it has a URL (`_urls`) the
    shown one lacks. Each part is read once."""
    kind = part.get_content_type()
    if kind == "multipart/alternative":
        variants = [found for sub in part.iter_parts() if (found := _leaves(sub))]
        if not variants:
            return []
        shown = variants[-1]
        words, urls = _words(shown), _urls(shown)
        differs = any(_words(other) != words or not _urls(other) <= urls for other in variants)
        return [leaf._replace(differs=leaf.differs or differs) for leaf in shown]
    if kind.startswith("multipart/"):
        return [leaf for sub in part.iter_parts() for leaf in _leaves(sub)]
    if not _is_body(part, False):
        return []
    if getattr(part.get("content-transfer-encoding"), "cte", "") in _UUENCODED:  # as `email` reads it to decode
        raise _Uuencoded
    text = _read(part)
    if kind == "text/html":
        shown, hrefs = _HtmlText.read(text, True)
        return [_Leaf(kind, shown, _HtmlText.text(text, False), _url_set(shown, hrefs))]
    if str(part.get_param("format") or "").lower() == "flowed":
        text = _flowed(text, str(part.get_param("delsp") or "").lower() == "yes")
    text = _plain(text)
    return [_Leaf(kind, text, text, _url_set(text, []))]


def _texts(part) -> list[tuple[str, str, bool]]:
    """(type, text, differs) of every body text part in order (`_leaves`)."""
    return [(leaf.kind, leaf.text, leaf.differs) for leaf in _leaves(part)]


OUTCOME_ROOM = len("\n\nApproved, but the send failed (exit -128).")  # the longest line a single email's card gets when it closes
NO_BODY = "Body: (no text body)"
BAR = "│\u200e "  # the left-to-right mark keeps a line that starts with Hebrew or Arabic letters from being drawn right to left
Text = tuple[str, str, bool]  # (type, text, differs) of a body text part, as `_texts` reads it


def _fit(line: str, room: int) -> str:
    """The most of `line` (as `BAR` + text + line break) that fits in `room` UTF-16 units, cut at a word boundary;
    a single word longer than the room is cut at the room."""
    used, fit = _units(BAR) + 1, 0
    for char in line:
        used += _units(char)
        if used > room:
            break
        fit += 1
    head = line[:fit]
    if fit < len(line) and line[fit] != " " and " " in head.strip():  # the cut falls inside a word: drop its start
        head = head[:head.rfind(" ")]
    return head.rstrip()


def _row(line: str) -> str:
    """A body line on the card: control and format characters made spaces, one for one (the counts are the body's)."""
    return f"{BAR}{_one_line(line)}" if line else "│"


def _cut(hidden: int) -> str:
    return f"Cut: {hidden} more characters of the body are not shown."


def _block_units(block: list[str]) -> int:
    """What a body block adds to the card: the blank line before it, and each line with its line break."""
    return 1 + sum(_units(line) + 1 for line in block)


def _body_block(texts: list[Text], room: int) -> list[str]:
    """The body as card lines, every one prefixed `│` so no body line can pass for a card line, in `room` UTF-16 units
    (`_block_units`): the whole body and `End of body.`, or whole lines while they fit, the first that does not cut at a
    word boundary, and a line counting the characters not shown. With less room than its first line and its Cut line,
    those two with all the body counted as cut (a card holding them over its limit is refused)."""
    if not texts:
        return [NO_BODY]
    html = all(kind == "text/html" for kind, _, _ in texts)
    first = "Body (HTML shown as text):" if html else "Body:"
    body = "\n\n".join(text.rstrip("\n") for _, text, _ in texts)
    if len(body) < room:  # every character takes a unit at least: a longer body cannot fit whole
        whole = [first, *map(_row, body.split("\n")), "End of body."]
        if _block_units(whole) <= room:
            return whole
    room = max(room - _block_units([first, _cut(len(body))]), 0)  # the Cut line at its longest
    lines, shown, head = [first], 0, ""
    for line in body.split("\n", room):  # a row takes two units at least: no more than `room` of them are read
        line = line[:room]  # a character takes a unit at least: the rest of a longer line never fits
        row = _row(line)
        if _units(row) + 1 > room:
            head = _fit(_one_line(line), room)
            lines += [f"{BAR}{head}"] if head else []
            break
        lines.append(row)
        room -= _units(row) + 1
        shown += len(line) + 1
    return lines + [_cut(len(body) - shown - len(head))]


def card_email(key: Key, raw: bytes) -> tuple[list[str], list[Text]]:
    """One email as the card shows it, as the provider will get it: its header lines and its body texts (ValueError:
    unreadable headers)."""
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
        texts = _texts(message)
        defects = [defect for part in message.walk() for defect in part.defects]
    except _Uuencoded:  # one app shows the decoded text, another the code: the card cannot show what he will read
        raise ValueError("a body text is uuencoded, which mail apps show differently; nothing was sent") from None
    except (MessageError, ValueError, LookupError, TypeError, AttributeError) as exc:  # malformed headers
        raise ValueError(f"the message headers cannot be read ({type(exc).__name__}); nothing was sent") from None
    if defects:  # a junk header line, or a part's broken boundary, can hide what follows it from the card
        raise ValueError(f"the message has a defect ({type(defects[0]).__name__}); nothing was sent")
    if unclear:
        raise ValueError(f"the {unclear[0]} header is not an address list the card can show whole; nothing was sent")
    if repeated:  # the card would show only the first of them
        raise ValueError(f"the message has more than one {repeated[0]} header; nothing was sent")
    lines = [f"Account: {account}"]
    lines += [f"{name}: {value}" for name, value in headers.items() if value or name in {"To", "Subject"}]
    # one file a line: a name with a comma or a size in it cannot pass for two files
    lines += ["Attachments:", *(f"• {name}" for name in attachments)] if attachments else ["Attachments: none"]
    lines += [f"Draft: {draft_id}", f"sha256: {sha256[:12]}"]
    return lines, texts


DIFFERS = "Another version of this email (some mail apps show it) reads differently."


def card(emails: list[tuple[list[str], list[Text]]]) -> str:
    """The whole card: one email, with its body block after its header lines, or a batch numbered under one header,
    which shows no bodies. Over CARD_LIMIT it is refused: the headers are never cut, the single email's body is cut to
    the room they leave (down to `Body:` and a Cut line counting it whole, when they leave no room for its start)."""
    # room: what closing the card adds, one outcome line and, for a batch, one line per email
    minutes = TTL_SECONDS // 60
    if len(emails) == 1:
        (head, texts), = emails
        if any(differs for *_, differs in texts):  # the body below is the version most mail apps show, not every one
            head = [*head, DIFFERS]
        parts, room = [f"Sera asks to send this email. Approve sends it once; the card lapses in {minutes} minutes.",
                       "\n".join(head)], OUTCOME_ROOM
        parts[-1] += "\n\n" + "\n".join(_body_block(texts, CARD_LIMIT - room - _units("\n\n".join(parts))))
    else:
        parts = [f"Sera asks to send {len(emails)} emails, one approval. Approve sends each once, in order; the "
                 f"card lapses in {minutes} minutes."]
        blocks = [head for head, _ in emails]
        # the Account and From lines every email has alike are shown once, so more emails fit one card
        shared = [line for line in blocks[0] if line.startswith(("Account: ", "From: ")) and all(line in b for b in blocks)]
        if shared:
            parts.append("\n".join(["Every email:", *shared]))
        parts += [f"Email {n} of {len(blocks)}\n" + "\n".join(line for line in block if line not in shared)
                  for n, block in enumerate(blocks, 1)]
        room = OUTCOME_ROOM + max(len(f"\nEmail {BATCH_MAX}: {outcome(code)}") for code in (75, -15)) * len(emails)
    text = "\n\n".join(parts)
    if _units(text) > CARD_LIMIT - room:
        raise ValueError("the mail approval card could not be shown (the recipients, subject and attachment names do not "
                         "fit one card). Nothing was sent.")
    return text


class Approver:
    """One card at a time; only the owner's tap on its buttons, within 9 minutes, lets the send run."""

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
    ) -> dict:
        """Show the card in the configured chat, wait TTL_SECONDS for the tap, run the send(s) on Approve; the reply.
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
                card = telegram.call("sendMessage", {**where, **NO_PREVIEW, "text": text,
                                                     "reply_markup": {"inline_keyboard": buttons}})
                card_id = card["message_id"]  # type: ignore[index]  # ty: ignore[not-subscriptable]
            except (TelegramError, TypeError, KeyError) as exc:
                return _refuse(f"the mail approval card could not be shown ({exc}). Nothing was sent.")
            choice, problem = self._wait(telegram, user, nonce, self._now() + TTL_SECONDS)
            if choice == "approve":
                with self.sending:
                    reply, outcome = run()
            else:
                reply = _refuse(DECLINED if choice == "decline" else EXPIRED + problem)
                outcome = "Declined: not sent." if choice == "decline" else "No tap in 9 minutes: not sent."
            try:  # close the card (no buttons left); the reply does not depend on it
                telegram.call("editMessageText",
                              {"chat_id": chat, "message_id": card_id, **NO_PREVIEW, "text": f"{text}\n\n{outcome}"})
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
        return set(json.loads(Path(POLICY).read_text(encoding="utf-8"))["accounts"])
    except (OSError, ValueError, KeyError, TypeError):
        return set()


def _check(kind: str, value: str, what: str, accounts: set[str]) -> None:
    if not (value in accounts if kind == "account" else VALUE[kind].fullmatch(value)):
        raise ValueError(f"{what} {value[:60]!r} is not a valid {kind} for the mail broker")


_SEARCH_HINT = 'a query goes to search: himalaya -a <account> --json envelope search -m <folder> "<query>"'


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
                hint = ""
                if command == ("envelope", "list"):
                    hint = f"; {_SEARCH_HINT}" if option in ("-q", "--query", "--filter") else "; the folder is -m"
                raise ValueError(f"{name} has no option {option[:40]!r} through the mail broker{hint}")
            long, kind = table[option]
            if kind is None:
                if eq:
                    raise ValueError(f"{long} takes no value")
                options.append(long)
                continue
            if not eq and (value := next(tokens, None)) is None:
                raise ValueError(f"{long} needs a value")
            _check(kind, value, long, accounts)  # ty: ignore[invalid-argument-type]
            options.append(f"{long}={value}")
    fixed, repeat = (types[:-1], types[-1][:-1]) if types and types[-1][-1] in "*+" else (types, "")
    least = len(fixed) + (1 if types and types[-1].endswith("+") else 0)
    if len(positionals) < least or (not repeat and len(positionals) > len(fixed)):
        usage = " ".join(types) or "no arguments"
        hint = _SEARCH_HINT if command == ("envelope", "list") else "a message goes on stdin, a file as --attach"
        raise ValueError(f"{name} takes {usage} through the mail broker; {hint}")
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
    options, positionals = parse_run(command, argv, policy_accounts())  # ty: ignore[invalid-argument-type]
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


def checked_message(message: object) -> tuple[Key, bytes, tuple[list[str], list[Text]]]:
    """(key, bytes, `card_email`) of one email to send, after every check made before a card; ValueError refuses it."""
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
    return key, raw, card_email(key, raw)


def _result(code: int, out: bytes, err: bytes) -> dict:
    return {"ok": code == 0, "exit": code, "stdout": base64.b64encode(out).decode(), "stderr": base64.b64encode(err).decode()}


Send = Callable[[Key, bytes, float], tuple[int, bytes, bytes]]  # key, bytes, seconds it may run


def outcome(code: object) -> str:
    """One email's outcome in a batch: exit 75 means it may have gone out."""
    return "sent" if code == 0 else "uncertain, check Sent" if code == 75 else f"failed (exit {code})"


def send_each(send: Send, messages: list[tuple[Key, bytes]]) -> tuple[dict, str]:
    """Each approved email once, in order (one failing stops none of the others); the reply and the card's outcome."""
    results = [_result(*send(key, raw, SEND_TIMEOUT_SECONDS)) for key, raw in messages]
    if len(results) == 1:
        code = results[0]["exit"]
        return results[0], "Approved: sent." if code == 0 else f"Approved, but the send failed (exit {code})."
    failed = [r["exit"] for r in results if not r["ok"]]
    lines = [f"Email {n}: {outcome(r['exit'])}" for n, r in enumerate(results, 1)]
    exit_code = 75 if 75 in failed else failed[0] if failed else 0  # an uncertain send outranks a failed one
    reply = {"ok": not failed, "exit": exit_code, "results": results}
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
        text = card([email for _, _, email in checked])
    except ValueError as exc:
        return _refuse(str(exc))
    return approver.send(text, lambda: send_each(send, [(key, raw) for key, raw, _ in checked]), thread, asked_chat)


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
    """One JSON line and the fds sent with its first bytes; a line over MAX_REQUEST_BYTES is refused whole."""
    data, fds, _flags, _addr = socket.recv_fds(conn, 1 << 16, 3 + MAX_RUN_FILES)
    chunks, size = [data], len(data)
    while data and b"\n" not in data:
        data = conn.recv(1 << 20)
        chunks.append(data)
        size += len(data)
        if size > MAX_REQUEST_BYTES:
            break
    line = b"".join(chunks).split(b"\n", 1)[0]
    if len(line) > MAX_REQUEST_BYTES:  # a read can end past the limit with the whole line in it
        for fd in fds:  # the handler never gets them to close
            os.close(fd)
        raise ValueError("the request is over the size limit")
    return line, fds


class _Handler(socketserver.BaseRequestHandler):
    server: Broker  # ty: ignore[incompatible-mutable-override]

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
