"""Mail send broker (docker/sera-toolbox/mail-broker.py) and the guard as its client.

Every refusal of a send has a named case here, with a stubbed clock and a fake Bot API
at the connector (FakeBot stands in for Telegram; the connector's own tests stub urlopen);
test_the_owners_approve_sends_once_end_to_end and test_a_read_needs_no_approval_and_a_send_still_does_end_to_end
run the real guard against a real broker socket.
"""
from __future__ import annotations

import array
import base64
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from email.message import EmailMessage
from pathlib import Path
from urllib.error import HTTPError

import pytest

from tests.tools.docker_root_script_harness import records, redirect_root_tools, write_fake_id, write_recorders

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "docker/sera-toolbox/himalaya-guard.sh"
_spec = importlib.util.spec_from_file_location("mail_broker", ROOT / "docker/sera-toolbox/mail-broker.py")
broker = importlib.util.module_from_spec(_spec)
assert _spec.loader
_spec.loader.exec_module(broker)

SHA = "a" * 64
USER = 4242  # a made-up Telegram user id: the owner's, as the broker config holds it
CHAT = -1001234567890  # a made-up Telegram group id: the agent's group, as the broker config holds it
TOKEN = "123456:" + "T" * 35  # a made-up bot token


def _message(**headers: str) -> bytes:
    msg = EmailMessage()
    msg["From"] = "owner@example.com"
    msg["To"] = "person@example.com"
    msg["Subject"] = headers.pop("Subject", "Reviewed")
    for name, value in headers.items():
        msg[name] = value
    msg.set_content("Reviewed body")
    return msg.as_bytes()


def _digest(raw: bytes) -> str:
    """By hand, not through the broker: bare LF made CRLF, then sha256."""
    return hashlib.sha256(raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")).hexdigest()


def _card_text(key: tuple, raw: bytes) -> str:
    """The card of a single send of `raw`, as the owner sees it."""
    return broker.card([broker.card_email(key, raw)])


RAW = _message()
MESSAGE = {"account": "fastmail", "draft_id": "M123abc", "from": "owner@example.com", "sha256": _digest(RAW)}
KEY = ("fastmail", "M123abc", "owner@example.com", _digest(RAW))


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


class Sender:
    """The guard's send as mailsend: records each call; a draft id in `fail` ends in a timed-out send (exit 75)."""

    def __init__(self, fail=()) -> None:
        self.calls: list[tuple] = []
        self.timeouts: list[float] = []  # the seconds each send was allowed
        self.fail = set(fail)

    def __call__(self, key, raw, timeout):
        self.calls.append((key, raw))
        self.timeouts.append(timeout)
        if key[1] in self.fail:
            return 75, b"", b"the send timed out\n"
        return 0, b"sent M999\n", b""


class FakeBot:
    """The approval bot's Bot API: records every call; getUpdates plays scripted taps.

    batches: (seconds the answer takes, [(action, user id, nonce)]) per getUpdates; nonce "card"
    is the card shown last. An update is delivered again until the broker's offset passes it.
    With nothing scripted, a long poll returns empty after its timeout.
    """

    def __init__(self, clock: Clock, batches=(), fail=()):
        self.clock, self.batches, self.fail = clock, list(batches), set(fail)
        self.calls: list[tuple[str, dict]] = []
        self.queue: list[dict] = []
        self.next_id = 100
        self.card = ""

    def call(self, method: str, params: dict, poll: float = 0):
        self.calls.append((method, params))
        if method in self.fail:
            raise broker.TelegramError(f"{method}: Bad Request")
        if method == "sendMessage":
            self.card = params["reply_markup"]["inline_keyboard"][0][0]["callback_data"].split(":", 1)[1]
            return {"message_id": 7}
        if method != "getUpdates":
            return True
        self.queue = [u for u in self.queue if u["update_id"] >= params["offset"]]
        if not self.queue and self.batches:
            delay, taps = self.batches.pop(0)
            self.clock.t += delay
            for action, user, nonce in taps:
                self.next_id += 1
                data = f"{action}:{self.card if nonce == 'card' else nonce}"
                self.queue.append({"update_id": self.next_id,
                                   "callback_query": {"id": f"q{self.next_id}", "from": {"id": user}, "data": data}})
        elif not self.queue:
            self.clock.t += params["timeout"] or 1
        return list(self.queue)

    def methods(self) -> list[str]:
        return [method for method, _ in self.calls]

    def answers(self) -> list[str]:
        return [params["text"] for method, params in self.calls if method == "answerCallbackQuery"]


def _approver(bot: FakeBot, clock: Clock, thread: int | None = None) -> broker.Approver:
    nonces = iter(f"nonce{n}" for n in range(1, 100))
    return broker.Approver(
        bot=lambda: broker.Bot(bot, USER, CHAT, thread), now=clock, sleep=clock.sleep, nonce=lambda: next(nonces)
    )


def _send(approver, sender, raw: bytes = RAW, **changes):
    request = {"op": "send", **MESSAGE, "raw_b64": base64.b64encode(raw).decode(), **changes}
    return broker.handle_request(request, approver, sender)


def _setup(batches=(), fail=()):
    clock = Clock()
    bot = FakeBot(clock, batches, fail)
    return clock, bot, _approver(bot, clock), Sender()


def test_approve_sends_that_message_once_and_closes_the_card():
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    reply = _send(approver, sender)
    assert reply["ok"] and reply["exit"] == 0
    assert base64.b64decode(reply["stdout"]) == b"sent M999\n"
    assert sender.calls == [(KEY, RAW)]
    method, card = bot.calls[0]
    assert method == "sendMessage" and card["chat_id"] == CHAT and "message_thread_id" not in card
    assert card["reply_markup"] == {"inline_keyboard": [[
        {"text": "Approve", "callback_data": "approve:nonce1"}, {"text": "Decline", "callback_data": "decline:nonce1"}]]}
    assert bot.answers() == ["Sending."]
    method, closed = bot.calls[-1]
    assert method == "editMessageText" and closed["message_id"] == 7 and "reply_markup" not in closed
    assert closed["text"].endswith("Approved: sent.")


def test_decline_sends_nothing():
    _, bot, approver, sender = _setup([(3, [("decline", USER, "card")])])
    assert _send(approver, sender) == {"ok": False, "exit": 64, "error": broker.DECLINED}
    assert sender.calls == []
    assert bot.calls[-1][1]["text"].endswith("Declined: not sent.")


@pytest.mark.parametrize("seconds,sent", [(539.9, True), (540, False), (700, False)])
def test_a_tap_counts_only_within_nine_minutes_of_the_card(seconds, sent):
    """700 s: a slow answer (the long poll returned late) that carries a tap made too late."""
    _, bot, approver, sender = _setup([(seconds, [("approve", USER, "card")])])
    reply = _send(approver, sender)
    assert reply["ok"] is sent and len(sender.calls) == int(sent)
    if not sent:
        assert reply["error"] == broker.EXPIRED and bot.answers() == ["This card is closed or not yours."]


def test_no_tap_within_nine_minutes_sends_nothing():
    clock, bot, approver, sender = _setup()
    assert _send(approver, sender)["error"] == broker.EXPIRED
    assert sender.calls == [] and clock.t == 1540
    assert bot.methods().count("getUpdates") == 22  # 25 s long polls, the window's last one cut to what is left
    assert bot.calls[-1][1]["text"].endswith("No tap in 9 minutes: not sent.")


def test_a_second_tap_sends_nothing_more_and_approves_no_later_card():
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card"), ("approve", USER, "card")])])
    assert _send(approver, sender)["ok"]
    # The second tap of the first card is read while the next card waits: it approves nothing.
    assert _send(approver, sender)["error"] == broker.EXPIRED
    assert sender.calls == [(KEY, RAW)]
    assert bot.answers() == ["Sending.", "This card is closed or not yours."]


def test_a_tap_from_another_telegram_user_is_ignored():
    _, bot, approver, sender = _setup([(3, [("approve", 999, "card")]), (3, [("decline", USER, "card")])])
    assert _send(approver, sender)["error"] == broker.DECLINED
    assert sender.calls == [] and bot.answers() == ["This card is closed or not yours.", "Declined."]


@pytest.mark.parametrize("data", [("approve", USER, "forged"), ("send", USER, "card"), ("approve", USER, "")])
def test_an_unknown_nonce_or_action_is_ignored(data):
    _, _, approver, sender = _setup([(3, [data])])
    assert _send(approver, sender)["error"] == broker.EXPIRED
    assert sender.calls == []


def test_a_tap_on_another_messages_card_does_not_approve_this_one():
    _, _, approver, sender = _setup([(3, [("decline", USER, "card")]), (3, [("approve", USER, "nonce1")])])
    assert _send(approver, sender, raw=_message(Subject="First"), sha256=_digest(_message(Subject="First")))["error"] \
        == broker.DECLINED
    assert _send(approver, sender)["error"] == broker.EXPIRED  # its card is nonce2; nonce1 was the first message's
    assert sender.calls == []


def test_a_telegram_error_showing_the_card_sends_nothing():
    _, bot, approver, sender = _setup(fail={"sendMessage"})
    reply = _send(approver, sender)
    assert reply["ok"] is False
    assert reply["error"] == "the mail approval card could not be shown (sendMessage: Bad Request). Nothing was sent."
    assert sender.calls == [] and bot.methods() == ["sendMessage"]


def test_telegram_errors_while_waiting_are_retried_until_the_window_closes():
    clock, bot, approver, sender = _setup(fail={"getUpdates"})
    reply = _send(approver, sender)
    assert reply["error"] == broker.EXPIRED + " The approval bot could not reach Telegram (getUpdates: Bad Request)."
    assert sender.calls == [] and clock.t == 1540
    assert bot.methods().count("getUpdates") == 108  # one try every 5 s, no busy loop


def test_a_hung_connector_is_bounded_and_ends_in_no_send():
    """The opener stands in for a socket that never answers: urlopen raises its timeout."""
    timeouts: list[float] = []

    def hang(request, timeout):
        timeouts.append(timeout)
        if request.full_url.endswith("/sendMessage"):
            return io.BytesIO(b'{"ok": true, "result": {"message_id": 7}}')
        raise TimeoutError("timed out")

    clock = Clock()
    approver = broker.Approver(bot=lambda: broker.Bot(broker.Telegram(TOKEN, opener=hang), USER, CHAT, None), now=clock, sleep=clock.sleep)
    sender = Sender()
    reply = _send(approver, sender)
    assert reply["error"] == broker.EXPIRED + " The approval bot could not reach Telegram (getUpdates: TimeoutError)."
    assert sender.calls == []
    assert timeouts[0] == broker.CALL_SECONDS and set(timeouts[1:-1]) == {broker.POLL_SECONDS + broker.CALL_SECONDS}


def _opener(answer):
    seen: list = []

    def open_(request, timeout):
        seen.append((request, timeout))
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(json.dumps(answer).encode())

    return open_, seen


def test_the_connector_posts_json_to_the_bots_method_with_a_timeout():
    open_, seen = _opener({"ok": True, "result": [{"update_id": 1}]})
    assert broker.Telegram(TOKEN, opener=open_).call("getUpdates", {"offset": 5}, poll=25) == [{"update_id": 1}]
    request, timeout = seen[0]
    assert request.full_url == f"https://api.telegram.org/bot{TOKEN}/getUpdates"
    assert json.loads(request.data) == {"offset": 5} and timeout == 25 + broker.CALL_SECONDS


@pytest.mark.parametrize(
    "answer,error",
    [
        (HTTPError(f"https://api.telegram.org/bot{TOKEN}/sendMessage", 401, "Unauthorized", {}, None), "sendMessage: HTTP 401"),
        ({"ok": False, "description": f"Bad Request: chat not found for bot{TOKEN}"},
         "sendMessage: Bad Request: chat not found for bot<token>"),
        ({"ok": False}, "sendMessage: not ok"),
        (TimeoutError("timed out"), "sendMessage: TimeoutError"),
        (ConnectionResetError(), "sendMessage: ConnectionResetError"),
        ("not json", "sendMessage: not ok"),
    ],
)
def test_a_telegram_error_names_the_call_never_the_token(answer, error):
    open_, _ = _opener(answer)
    with pytest.raises(broker.TelegramError) as raised:
        broker.Telegram(TOKEN, opener=open_).call("sendMessage", {"chat_id": USER, "text": "x"})
    assert str(raised.value) == error and TOKEN not in str(raised.value)


def _bot_files(
    tmp_path: Path, token: str = TOKEN, mode: int = 0o600, user: str | None = "4242\n", chat: str | None = "-1001234567890\n"
):
    token_file, user_file, chat_file = (
        tmp_path / "approval-bot.token", tmp_path / "approval-telegram-user", tmp_path / "approval-telegram-chat")
    token_file.write_text(token + "\n")
    token_file.chmod(mode)
    if user is not None:
        user_file.write_text(user)
    if chat is not None:
        chat_file.write_text(chat)
    return str(token_file), str(user_file), str(chat_file)


def test_the_approval_bot_reads_mailsends_own_token_the_owners_user_id_and_the_chat(tmp_path):
    telegram, user, chat, thread = broker.approval_bot(*_bot_files(tmp_path))
    assert isinstance(telegram, broker.Telegram) and (user, chat, thread) == (USER, CHAT, None)


@pytest.mark.parametrize("line,expected", [("-1001234567890:77", (CHAT, 77)), ("-1001234567890:1", (CHAT, 1)), ("555", (555, None))])
def test_the_chat_file_holds_a_chat_id_and_optionally_a_default_topic(tmp_path, line, expected):
    _, _, chat, thread = broker.approval_bot(*_bot_files(tmp_path, chat=line + "\n"))
    assert (chat, thread) == expected


@pytest.mark.parametrize("line", ["", "group", "-100:", ":5", "-100:0", "-100:abc", "-100:2147483648", "-100:5:6", "- 100", "1.5"])
def test_a_malformed_chat_file_refuses_the_send(tmp_path, line):
    files = _bot_files(tmp_path, chat=line + "\n")
    reply = _send(broker.Approver(bot=lambda: broker.approval_bot(*files)), Sender())
    assert reply["ok"] is False and "approval-telegram-chat must hold <chat id> or <chat id>:<topic id>" in reply["error"]


def test_a_missing_chat_file_refuses_before_any_card(tmp_path):
    files = _bot_files(tmp_path, chat=None)
    sender = Sender()
    reply = _send(broker.Approver(bot=lambda: broker.approval_bot(*files)), sender)
    assert reply["ok"] is False and "approval-telegram-chat cannot be read" in reply["error"]
    assert "move-mail-credentials.sh --approval-bot" in reply["error"] and sender.calls == []  # no bot, so no card


def test_the_card_goes_to_the_configured_chat_and_thread():
    clock = Clock()
    bot = FakeBot(clock, [(3, [("approve", USER, "card")])])
    reply = _send(_approver(bot, clock, thread=77), sender := Sender())
    assert reply["ok"] and sender.calls == [(KEY, RAW)]
    (method, card), (_, closed) = bot.calls[0], bot.calls[-1]
    assert method == "sendMessage" and (card["chat_id"], card["message_thread_id"]) == (CHAT, 77)
    assert closed["chat_id"] == CHAT and closed["message_id"] == 7


@pytest.mark.parametrize("default,asked,topic", [(77, 5, 5), (None, 5, 5), (77, 1, None), (77, None, 77), (None, None, None)])
def test_a_request_thread_is_used_in_the_configured_chat_only(default, asked, topic):
    """The request names a topic, never a chat: whatever it carries, chat_id stays the configured group."""
    clock = Clock()
    bot = FakeBot(clock, [(3, [("approve", USER, "card")])])
    extra = {} if asked is None else {"thread": asked, "chat_id": 999, "chat": CHAT}
    assert _send(_approver(bot, clock, thread=default), Sender(), **extra)["ok"]
    card = bot.calls[0][1]
    assert card["chat_id"] == CHAT and card.get("message_thread_id") == topic


def test_thread_from_dm_turn_uses_default_topic():
    """A topic of a private chat (or a request naming no chat) is no topic of the group: the default topic."""
    for extra in ({"thread": 5, "chat": 4242}, {"thread": 5}):
        clock = Clock()
        bot = FakeBot(clock, [(3, [("approve", USER, "card")])])
        assert _send(_approver(bot, clock, thread=77), Sender(), **extra)["ok"]
        assert bot.calls[0][1]["message_thread_id"] == 77, extra


def test_thread_from_group_turn_is_used():
    clock = Clock()
    bot = FakeBot(clock, [(3, [("approve", USER, "card")])])
    assert _send(_approver(bot, clock, thread=77), Sender(), thread=5, chat=CHAT)["ok"]
    assert bot.calls[0][1]["message_thread_id"] == 5


@pytest.mark.parametrize("chat", ["5", 5.0, True, [5]])
def test_a_non_integer_chat_is_refused(chat):
    _, bot, approver, sender = _setup()
    reply = _send(approver, sender, thread=5, chat=chat)
    assert reply["ok"] is False and "chat must be an integer" in reply["error"]
    assert bot.calls == [] and sender.calls == []


@pytest.mark.parametrize("thread", ["5", 5.0, True, 0, -3, 2**31, [5], {"id": 5}])
def test_a_non_integer_thread_is_refused(thread):
    """Also a thread outside 1..2**31-1: refused before any card, nothing sent."""
    clock = Clock()
    bot = FakeBot(clock, [(3, [("approve", USER, "card")])])
    sender = Sender()
    reply = _send(_approver(bot, clock), sender, thread=thread)
    assert reply["ok"] is False and "thread must be an integer topic id" in reply["error"]
    assert bot.calls == [] and sender.calls == []


def test_another_group_members_tap_is_refused_and_the_card_stays_open():
    """In a group anyone can press the buttons: only the owner's user id counts, and a member's tap
    on this card's own nonce neither sends nor closes it."""
    _, bot, approver, sender = _setup([(3, [("approve", 999, "card"), ("decline", 999, "card")]), (3, [("approve", USER, "card")])])
    assert _send(approver, sender)["ok"]
    assert sender.calls == [(KEY, RAW)]
    assert bot.answers() == ["This card is closed or not yours."] * 2 + ["Sending."]
    assert bot.methods().count("sendMessage") == 1 and bot.methods()[-1] == "editMessageText"  # one card, closed last


@pytest.mark.parametrize(
    "change,error",
    [
        ("missing", "approval-bot.token cannot be read"),
        ("symlink", "approval-bot.token cannot be read"),
        ("0640", "must be mailsend's own file, mode 0600"),
        ("0604", "must be mailsend's own file, mode 0600"),
        ("not a token", "is not a bot token"),
        ("no user", "the owner's Telegram user id"),
        ("user name", "numeric Telegram user id"),
    ],
)
def test_a_token_missing_or_with_the_wrong_mode_refuses_the_send_and_says_so(tmp_path, change, error):
    token_file, user_file, chat_file = _bot_files(
        tmp_path,
        token="not-a-token" if change == "not a token" else TOKEN,
        mode={"0640": 0o640, "0604": 0o604}.get(change, 0o600),
        user={"no user": None, "user name": "owner\n"}.get(change, "4242\n"),
    )
    if change == "missing":
        os.unlink(token_file)
    if change == "symlink":
        os.rename(token_file, token_file + ".real")
        os.symlink(token_file + ".real", token_file)
    sender = Sender()
    approver = broker.Approver(bot=lambda: broker.approval_bot(token_file, user_file, chat_file))
    reply = _send(approver, sender)
    assert reply["ok"] is False and error in reply["error"]
    assert "move-mail-credentials.sh --approval-bot" in reply["error"] and TOKEN not in reply["error"]
    assert sender.calls == []


def test_one_card_at_a_time():
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    approver._lock.acquire()  # a card is waiting for the owner
    assert _send(approver, sender)["error"] == broker.BUSY
    assert bot.calls == [] and sender.calls == []


def test_bytes_that_do_not_match_their_sha256_show_no_card():
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    reply = _send(approver, sender, sha256=SHA)
    assert "do not match HIMALAYA_APPROVED_MESSAGE_SHA256" in reply["error"]
    assert bot.calls == [] and sender.calls == []


def test_the_card_names_the_exact_message():
    msg = EmailMessage()
    msg["From"] = "owner@example.com"
    msg["To"] = "person@example.com"
    msg["Cc"] = "copy@example.com"
    msg["Bcc"] = "hidden@example.com"
    msg["Subject"] = "Invoice"
    msg.set_content("body")
    msg.add_attachment(b"%PDF", maintype="application", subtype="pdf", filename="invoice.pdf")
    raw = msg.as_bytes()
    digest = _digest(raw)
    text = _card_text(("fastmail", "M123abc", "owner@example.com", digest), raw)
    for line in ["Account: fastmail", "From: owner@example.com", "To: person@example.com", "Cc: copy@example.com",
                 "Bcc: hidden@example.com", "Subject: Invoice", "Attachments:", "• invoice.pdf (4 B)", "Draft: M123abc",
                 f"sha256: {digest[:12]}"]:
        assert line in text.splitlines()


def _raw(**headers: str) -> bytes:
    msg = EmailMessage()
    msg["From"] = "owner@example.com"
    for name, value in headers.items():
        msg[name] = value
    msg.set_content("body")
    return msg.as_bytes()


def test_the_card_shows_where_replies_go():
    # a Reply-To the card left out would send the recipient's answer somewhere the owner never saw
    raw = _raw(To="person@example.com", Subject="Hi", **{"Reply-To": "elsewhere@example.net"})
    text = _card_text(("fastmail", "M1", "owner@example.com", _digest(raw)), raw)
    assert "Reply-To: elsewhere@example.net" in text.splitlines()
    twice = raw.replace(b"Subject: Hi", b"Reply-To: other@example.org\nSubject: Hi")
    with pytest.raises(ValueError, match="more than one Reply-To"):
        _card_text(("fastmail", "M1", "owner@example.com", _digest(twice)), twice)


def test_the_card_shows_twelve_recipients_in_full():
    people = ", ".join(f"Person Number{n} <person{n}@example-recipient-domain.com>" for n in range(1, 13))
    raw = _raw(To=people, Subject="Hi")
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    assert _send(approver, sender, raw, sha256=_digest(raw))["ok"]
    card = bot.calls[0][1]["text"]
    assert len(people) > 400 and f"To: {people}" in card.splitlines()
    assert len(sender.calls) == 1


def test_a_line_break_inside_a_header_cannot_fake_another_card_line():
    raw = _raw(To="person@example.com", Subject="=?utf-8?q?Hi=0ATo=3A_other=40example.org?=")
    text = _card_text(("fastmail", "M1", "owner@example.com", _digest(raw)), raw)
    to_lines = [line for line in text.splitlines() if line.startswith("To:")]
    assert to_lines == ["To: person@example.com"]
    assert "Subject: Hi To: other@example.org" in text.splitlines()


def test_a_card_over_telegrams_limit_is_refused_and_nothing_is_sent():
    people = ", ".join(f"Person Number{n} <person{n}@example-recipient-domain.com>" for n in range(1, 120))
    raw = _raw(To=people, Subject="Hi")
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    reply = _send(approver, sender, raw, sha256=_digest(raw))
    assert reply["ok"] is False and "could not be shown" in reply["error"] and "Nothing was sent" in reply["error"]
    assert bot.calls == [] and sender.calls == []


def test_a_junk_line_in_the_headers_cannot_hide_the_bcc_from_the_card():
    raw = b"From: owner@example.com\nTo: a@example.com\njunk line\nBcc: secret@example.com\nSubject: Hi\n\nbody\n"
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    reply = _send(approver, sender, raw, sha256=_digest(raw))
    assert reply["ok"] is False and "message has a defect" in reply["error"]
    assert bot.calls == [] and sender.calls == []


def test_format_characters_in_a_display_name_become_spaces_on_the_card():
    raw = _raw(To="=?utf-8?b?" + base64.b64encode("Bob\u202eevil\u200bx".encode()).decode() + "?= <b@example.com>",
               Subject="Hi")
    text = _card_text(("fastmail", "M1", "owner@example.com", _digest(raw)), raw)
    assert "To: Bob evil x <b@example.com>" in text.splitlines()
    assert "\u202e" not in text and "\u200b" not in text


@pytest.mark.parametrize("to", ["good@x.com; evil@y.com", "good@x.com evil@y.com", "good@x.com, <>", "Bob"])
@pytest.mark.parametrize("header", ["To", "Cc", "Bcc", "From", "Reply-To"])
def test_card_refuses_a_malformed_address_list(header, to):
    """Both shapes used to render as `good@x.com, <>` while the provider reads two recipients."""
    lines = {"From": "owner@example.com", "To": "a@example.com", "Subject": "Hi"}
    lines[header] = to
    raw = ("\n".join(f"{name}: {value}" for name, value in lines.items()) + "\n\nbody\n").encode()
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    reply = _send(approver, sender, raw, sha256=_digest(raw))
    assert reply["ok"] is False and f"the {header} header is not an address list" in reply["error"]
    assert bot.calls == [] and sender.calls == []


def test_card_shows_a_group_address_and_every_member():
    raw = _raw(To="team: a@example.com, B <b@example.com>;", Subject="Hi")
    text = _card_text(("fastmail", "M1", "owner@example.com", _digest(raw)), raw)
    assert "To: team: a@example.com, B <b@example.com>;" in text.splitlines()


def test_card_lists_nested_and_unnamed_attachments():
    inner = EmailMessage()
    inner["Subject"] = "forwarded"
    inner.set_content("inner text")
    inner.add_attachment(b"%PDF", maintype="application", subtype="pdf", filename="inside-forward.pdf")
    box = EmailMessage()
    box.set_content("nested text")
    box.add_attachment(b"%PDF", maintype="application", subtype="pdf", filename="nested.pdf")
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "owner@example.com", "person@example.com", "Hi"
    msg.set_content("body")
    msg.add_attachment(inner)  # message/rfc822
    msg.attach(box)  # multipart/mixed inside the mixed
    msg.add_attachment(b"PK", maintype="application", subtype="zip")  # no name
    raw = msg.as_bytes()
    lines = _card_text(("fastmail", "M1", "owner@example.com", _digest(raw)), raw).splitlines()
    files = [line for line in lines if line.startswith("• ")]
    assert lines[lines.index("Attachments:") + 1:lines.index("Draft: M1")] == files
    for shown in ["inside-forward.pdf", "nested.pdf", "(unnamed application/zip)", "(unnamed message/rfc822)"]:
        assert any(line.startswith(f"• {shown} (") for line in files)
    assert "Attachments: none" not in lines


def test_card_does_not_list_the_body_as_an_attachment():
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "owner@example.com", "person@example.com", "Hi"
    msg.set_content("plain")
    msg.add_alternative("<p>html</p>", subtype="html")
    raw = msg.as_bytes()
    assert "Attachments: none" in _card_text(("fastmail", "M1", "owner@example.com", _digest(raw)), raw)


@pytest.mark.parametrize("raw", [b"From: owner@example.com\nTo: a@example.com\rBcc: hidden@example.com\nSubject: Hi\n\nbody\n",
                                 b"From: owner@example.com\nTo: a@example.com\nSubject: Hi\n\nbody\rmore\n"])
def test_a_bare_cr_in_the_message_is_refused_with_no_card(raw):
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    reply = _send(approver, sender, raw, sha256=_digest(raw))
    assert reply["ok"] is False and "carriage return without a line feed" in reply["error"]
    assert bot.calls == [] and sender.calls == []


@pytest.mark.parametrize("header", ["To", "Cc", "Bcc", "Subject", "From"])
def test_a_message_with_a_repeated_address_header_is_refused_with_no_card(header):
    lines = ["From: owner@example.com", "To: a@example.com", "Subject: Hi", f"{header}: b@example.com",
             f"{header}: c@example.com"]
    raw = ("\n".join(lines) + "\n\nbody\n").encode()
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    reply = _send(approver, sender, raw, sha256=_digest(raw))
    assert reply["ok"] is False and f"more than one {header} header" in reply["error"]
    assert bot.calls == [] and sender.calls == []


@pytest.mark.parametrize(
    "request_,error",
    [
        ([], "JSON object"),
        ({"op": "token", **MESSAGE}, "unknown op"),
        ({"op": "mint", **MESSAGE}, "unknown op"),  # the old gateway mint is gone
        ({"op": "send", **MESSAGE, "sha256": "xyz"}, "invalid sha256"),
        ({"op": "send", **MESSAGE, "account": "-c /tmp/evil"}, "invalid account"),
        ({"op": "send", **MESSAGE, "draft_id": "../x"}, "invalid draft id"),
        ({"op": "send", **MESSAGE, "from": "nobody"}, "invalid From"),
        ({"op": "send", **MESSAGE, "raw_b64": ""}, "message bytes"),
        ({"op": "send", **MESSAGE, "raw_b64": "%%%"}, "message bytes"),
    ],
)
def test_malformed_requests_are_refused(request_, error):
    _, bot, approver, sender = _setup()
    reply = broker.handle_request(request_, approver, sender)
    assert reply["ok"] is False and error in reply["error"]
    assert bot.calls == [] and sender.calls == []


def test_a_single_send_card_reply_and_closed_card_are_unchanged():
    """Written out by hand: batches share the card and the reply with a single send, which must read as before (its
    body block last)."""
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    reply = _send(approver, sender)
    card = ("Sera asks to send this email. Approve sends it once; the card lapses in 9 minutes.\n\n"
            "Account: fastmail\nFrom: owner@example.com\nTo: person@example.com\nSubject: Reviewed\n"
            f"Attachments: none\nDraft: M123abc\nsha256: {_digest(RAW)[:12]}\n\n"
            "Body:\n│\u200e Reviewed body\nEnd of body.")
    assert bot.calls[0][1]["text"] == card
    assert bot.calls[-1][1]["text"] == card + "\n\nApproved: sent."
    assert reply == {"ok": True, "exit": 0, "stdout": base64.b64encode(b"sent M999\n").decode(), "stderr": ""}


# --- send-batch: several emails under one card ---------------------------------------------------------


def _email(n: int, raw: bytes | None = None) -> dict:
    raw = raw or _message(Subject=f"Unsubscribe {n}")
    return {"account": "fastmail", "draft_id": f"M{n:03d}abc", "from": "owner@example.com", "sha256": _digest(raw),
            "raw_b64": base64.b64encode(raw).decode()}


def _emails(count: int) -> list[dict]:
    return [_email(n) for n in range(1, count + 1)]


def _batch(approver, sender, messages: list[dict], **changes) -> dict:
    return broker.handle_request({"op": "send-batch", "messages": messages, **changes}, approver, sender)


def _sent(messages: list[dict]) -> list[tuple]:
    """What the guard run must get for each email, in order: its key and its exact bytes."""
    return [((m["account"], m["draft_id"], m["from"], m["sha256"]), base64.b64decode(m["raw_b64"])) for m in messages]


def test_an_approved_batch_sends_each_email_once_in_order_on_one_card():
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    messages = _emails(3)
    reply = _batch(approver, sender, messages)
    assert sender.calls == _sent(messages)
    assert reply["ok"] is True and reply["exit"] == 0
    assert [r["exit"] for r in reply["results"]] == [0, 0, 0]
    assert [base64.b64decode(r["stdout"]) for r in reply["results"]] == [b"sent M999\n"] * 3
    assert bot.methods().count("sendMessage") == 1 and bot.answers() == ["Sending."]
    card = bot.calls[0][1]["text"]
    lines = card.splitlines()
    assert lines[0] == ("Sera asks to send 3 emails, one approval. Approve sends each once, in order; the card "
                        "lapses in 9 minutes.")
    at = [lines.index(f"Email {n} of 3") for n in (1, 2, 3)]
    for n, m in enumerate(messages, 1):  # each email's lines sit under its own number
        block = lines[at[n - 1]:at[n] if n < 3 else None]
        for line in ["To: person@example.com",
                     f"Subject: Unsubscribe {n}", "Attachments: none", f"Draft: {m['draft_id']}",
                     f"sha256: {m['sha256'][:12]}"]:
            assert line in block
    assert sender.timeouts == [900] * 3  # each send has a single send's bound
    closed = bot.calls[-1][1]
    assert closed["text"] == card + "\n\nApproved: 3 of 3 sent.\nEmail 1: sent\nEmail 2: sent\nEmail 3: sent"
    assert "reply_markup" not in closed


def test_a_send_failing_after_approve_stops_none_of_the_others_and_is_reported():
    clock = Clock()
    bot = FakeBot(clock, [(3, [("approve", USER, "card")])])
    approver, sender = _approver(bot, clock), Sender(fail={"M002abc"})
    messages = _emails(3)
    reply = _batch(approver, sender, messages)
    assert sender.calls == _sent(messages)  # each once, the third after the second failed
    assert reply["ok"] is False and reply["exit"] == 75
    assert [r["exit"] for r in reply["results"]] == [0, 75, 0]
    assert base64.b64decode(reply["results"][1]["stderr"]) == b"the send timed out\n"
    assert bot.calls[-1][1]["text"].endswith(
        "\n\nApproved: 2 of 3 sent.\nEmail 1: sent\nEmail 2: uncertain, check Sent\nEmail 3: sent")


@pytest.mark.parametrize(
    "taps,error,closed",
    [
        ([(3, [("decline", USER, "card")])], broker.DECLINED, "Declined: not sent."),
        ([], broker.EXPIRED, "No tap in 9 minutes: not sent."),
        ([(3, [("approve", 999, "card")])], broker.EXPIRED, "No tap in 9 minutes: not sent."),  # another user
        ([(3, [("approve", USER, "nonce7")])], broker.EXPIRED, "No tap in 9 minutes: not sent."),  # another card
    ],
)
def test_a_batch_without_the_owners_approve_on_its_card_sends_none(taps, error, closed):
    _, bot, approver, sender = _setup(taps)
    assert _batch(approver, sender, _emails(3)) == {"ok": False, "exit": 64, "error": error}
    assert sender.calls == [] and bot.calls[-1][1]["text"].endswith(closed)


BARE_CR = b"From: owner@example.com\r\nTo: a@example.com\rBcc: hidden@example.com\r\nSubject: Hi\r\n\r\nbody\r\n"
TWO_TO = b"From: owner@example.com\nTo: a@example.com\nTo: b@example.com\nSubject: Hi\n\nbody\n"


@pytest.mark.parametrize(
    "second,error",
    [
        ({"sha256": SHA}, "do not match HIMALAYA_APPROVED_MESSAGE_SHA256"),
        ({"draft_id": "../x"}, "invalid draft id"),
        ({"from": "nobody"}, "invalid From"),
        ({"account": "-c /tmp/evil"}, "invalid account"),
        ({"raw_b64": "%%%"}, "message bytes"),
        ({"raw_b64": ""}, "message bytes"),
        ({"account": 123}, "invalid account"),  # every value is a JSON string, as in a single send
        ({"draft_id": 12345}, "invalid draft id"),
        ({"from": ["owner@example.com"]}, "invalid From"),
        ({"sha256": None}, "invalid sha256"),
        ({"raw_b64": 1234}, "message bytes"),
        (_email(2, BARE_CR), "carriage return without a line feed"),
        (_email(2, TWO_TO), "more than one To header"),
        ("not an object", "JSON object"),
    ],
)
def test_one_email_failing_its_checks_refuses_the_whole_batch_before_any_card(second, error):
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    messages = _emails(3)
    messages[1] = {**messages[1], **second} if isinstance(second, dict) else second
    reply = _batch(approver, sender, messages)
    assert reply["ok"] is False and "the batch is refused, none of it sent (email 2 of 3)" in reply["error"]
    assert error in reply["error"]
    assert bot.calls == [] and sender.calls == []


@pytest.mark.parametrize("messages", [[], _emails(1), _emails(21), "not a list", None, {"0": _email(1)}])
def test_a_batch_of_fewer_than_two_or_more_than_twenty_emails_is_refused(messages):
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    reply = _batch(approver, sender, messages)
    assert reply["ok"] is False and "send-batch takes 2 to 20 emails" in reply["error"]
    assert bot.calls == [] and sender.calls == []


@pytest.mark.parametrize("count", [2, 20])
def test_a_batch_of_two_to_twenty_emails_goes_on_one_card(count):
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    messages = _emails(count)
    assert _batch(approver, sender, messages)["ok"]
    assert sender.calls == _sent(messages) and bot.methods().count("sendMessage") == 1


@pytest.mark.parametrize(
    "change",
    [
        {"draft_id": "M001abc"},  # the first email's draft again
        {**_email(1), "draft_id": "M999xyz"},  # the first email's bytes again, as another draft
    ],
)
def test_a_batch_naming_a_draft_or_a_message_twice_is_refused_before_any_card(change):
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    messages = _emails(3)
    messages[2] = {**messages[2], **change}
    reply = _batch(approver, sender, messages)
    assert reply["ok"] is False and "the same draft or the same message twice" in reply["error"]
    assert bot.calls == [] and sender.calls == []


def test_a_batch_card_over_telegrams_limit_is_refused_and_nothing_is_sent():
    """Each card alone fits; the twenty together do not."""
    people = ", ".join(f"Person Number{n} <person{n}@example-recipient-domain.com>" for n in range(1, 4))
    messages = [_email(n, _raw(To=people, Subject=f"Unsubscribe {n}")) for n in range(1, 21)]
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    assert _send(approver, sender, base64.b64decode(messages[0]["raw_b64"]), sha256=messages[0]["sha256"])["ok"]
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    reply = _batch(approver, sender, messages)
    assert reply["ok"] is False and "could not be shown" in reply["error"] and "Nothing was sent" in reply["error"]
    assert bot.calls == [] and sender.calls == []


@pytest.mark.parametrize("count", [2, 20])
def test_a_batch_card_that_is_shown_has_room_for_its_closing_lines(count):
    """The longest batch card accepted, closed through the approver with every send uncertain or failed, fits."""
    def batch(size):
        subject = "S" * size
        return [_email(n, _message(Subject=f"{subject} {n}")) for n in range(1, count + 1)]

    size = 1
    while "could not be shown" not in _batch(*_setup()[2:], batch(size + 1)).get("error", ""):
        size += 1
    for code in (75, -15):
        _, bot, approver, _ = _setup([(3, [("approve", USER, "card")])])
        reply = _batch(approver, lambda key, raw, timeout: (code, b"", b""), batch(size))
        assert len(reply["results"]) == count
        assert bot.calls[-1][0] == "editMessageText" and len(bot.calls[-1][1]["text"]) <= 4096


def test_a_batch_holds_the_cards_lock_and_the_sending_lock_for_its_whole_run():
    _, _, approver, _ = _setup([(3, [("approve", USER, "card")])])
    held: list[tuple[bool, bool]] = []

    def send(key, raw, timeout):
        held.append((approver._lock.locked(), approver.sending.locked()))
        return 0, b"", b""

    assert _batch(approver, send, _emails(3))["ok"]
    assert held == [(True, True)] * 3
    assert not approver._lock.locked() and not approver.sending.locked()


def test_a_batch_over_the_request_size_limit_is_not_read_whole(monkeypatch):
    """The reader refuses a line over MAX_REQUEST_BYTES (made small here), cut short or read whole: a read can end
    past the limit with the whole line in it, as one large read on Linux does."""
    monkeypatch.setattr(broker, "MAX_REQUEST_BYTES", 200_000)
    big = _email(1, _raw(To="person@example.com", Subject="Big") + b"x" * 300_000 + b"\n")
    line = json.dumps({"op": "send-batch", "messages": [big, _email(2)]}).encode() + b"\n"

    class Conn:  # hands the line out in the given reads, an fd with the first
        def __init__(self, reads, fd=None):
            self.reads, self.fd = list(reads), fd

        def recvmsg(self, *_):
            rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [self.fd]).tobytes())] if self.fd else []
            return self.reads.pop(0), rights, 0, None

        def recv(self, _):
            return self.reads.pop(0) if self.reads else b""

    for reads in ([line[:1000], line[1000:]], [line[:1000], line[1000:150_000], line[150_000:250_000]]):
        with pytest.raises(ValueError, match="over the size limit"):
            broker.read_request(Conn(reads))
    assert broker.read_request(Conn([b'{"op": "x"}\n']))[0] == b'{"op": "x"}'  # a small line still reads
    read_end, write_end = os.pipe()
    os.close(write_end)
    with pytest.raises(ValueError, match="over the size limit"):
        broker.read_request(Conn([line[:1000], line[1000:]], read_end))
    with pytest.raises(OSError):  # the refused request's fd is closed, not leaked
        os.fstat(read_end)


def test_a_guard_that_cannot_start_ends_that_send_and_not_the_batch(monkeypatch, tmp_path):
    """A failed fork or exec (a PID cap, a missing guard) is that email's failure; the batch goes on to the next."""
    monkeypatch.setattr(broker, "GUARD", str(tmp_path / "absent-guard"))
    monkeypatch.setattr(broker, "HOME", str(tmp_path))
    code, out, err = broker.run_guard(KEY, RAW, 60)
    assert code == 70 and out == b"" and b"could not start the send" in err and b"not sent" in err


@pytest.mark.parametrize("late", [False, True])
def test_a_batch_card_waits_as_long_as_a_send_card_and_each_send_has_a_send_bound(late):
    _, bot, approver, sender = _setup([(540 if late else 539.9, [("approve", USER, "card")])])
    reply = _batch(approver, sender, _emails(20))
    assert reply["ok"] is not late and sender.timeouts == ([] if late else [900] * 20)
    assert "the card lapses in 9 minutes." in bot.calls[0][1]["text"]
    if late:
        assert reply["error"] == broker.EXPIRED and bot.calls[-1][1]["text"].endswith("No tap in 9 minutes: not sent.")


def test_an_uncertain_send_outranks_a_failed_one_in_the_batch_exit():
    _, _, approver, _ = _setup([(3, [("approve", USER, "card")])])
    codes = iter([64, 75, 0])
    reply = _batch(approver, lambda key, raw, timeout: (next(codes), b"", b""), _emails(3))
    assert reply["exit"] == 75 and [r["exit"] for r in reply["results"]] == [64, 75, 0]


def test_a_failed_send_that_is_not_uncertain_still_reads_failed():
    assert broker.outcome(1) == "failed (exit 1)" and broker.outcome(0) == "sent"


def test_a_single_send_keeps_its_nine_minute_card_and_its_send_bound():
    _, _, approver, sender = _setup([(3, [("approve", USER, "card")])])
    assert _send(approver, sender)["ok"]
    assert sender.timeouts == [900]


class Child:
    """A started guard process, as subprocess.Popen returns it."""

    def __init__(self, error: BaseException) -> None:
        self.error, self.killed, self.timeout = error, False, None

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        pass

    def communicate(self, raw, timeout):
        self.timeout = timeout
        raise self.error

    def kill(self) -> None:
        self.killed = True


@pytest.mark.parametrize("error", [subprocess.TimeoutExpired("guard", 15), OSError(5, "Input/output error")])
def test_a_send_cut_or_broken_after_the_guard_started_is_uncertain_and_never_sent_again(monkeypatch, error):
    child = Child(error)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: child)
    code, out, err = broker.run_guard(KEY, RAW, 15)
    assert code == 75 and out == b"" and b"outcome is uncertain, check Sent" in err and b"not sent" not in err
    assert child.killed and child.timeout == 15  # the bound it was given


def test_a_guard_that_cannot_start_is_not_sent(monkeypatch):
    def fail(*a, **k):
        raise OSError(11, "Resource temporarily unavailable")

    monkeypatch.setattr(subprocess, "Popen", fail)
    code, _, err = broker.run_guard(KEY, RAW, 15)
    assert code == 70 and b"it was not sent" in err and b"uncertain" not in err


def test_a_batch_names_a_draft_id_once_per_account():
    """Draft ids are the provider's, so the same id under two accounts is two drafts; the same account twice is one."""
    _, _, approver, sender = _setup([(3, [("approve", USER, "card")])])
    messages = _emails(2)
    messages[1] = {**messages[1], "account": "azoth", "draft_id": messages[0]["draft_id"]}
    assert _batch(approver, sender, messages)["ok"]
    assert [call[0][:2] for call in sender.calls] == [("fastmail", "M001abc"), ("azoth", "M001abc")]


def test_a_batch_shares_account_and_from_in_the_header_and_not_in_each_block():
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    assert _batch(approver, sender, _emails(3))["ok"]
    card = bot.calls[0][1]["text"]
    assert card.count("Account: fastmail") == 1 and card.count("From: owner@example.com") == 1
    assert "Every email:\nAccount: fastmail\nFrom: owner@example.com\n\nEmail 1 of 3\nTo: person@example.com" in card


def test_a_batch_whose_emails_differ_in_account_shows_each_account_and_shares_only_from():
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    messages = _emails(3)
    messages[1] = {**messages[1], "account": "azoth"}
    assert _batch(approver, sender, messages)["ok"]
    card = bot.calls[0][1]["text"]
    assert card.count("Account: ") == 3 and "Every email:\nFrom: owner@example.com\n\nEmail 1 of 3\nAccount: fastmail" in card


def test_a_batch_whose_emails_differ_in_from_shows_each_from_and_shares_only_the_account():
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    messages = _emails(3)
    raw = _raw(To="person@example.com", Subject="Unsubscribe 2").replace(b"owner@example.com", b"other@example.com")
    messages[1] = {**_email(2, raw), "from": "other@example.com"}
    assert _batch(approver, sender, messages)["ok"]
    card = bot.calls[0][1]["text"]
    assert card.count("Account: ") == 1 and card.count("\nFrom: ") == 3  # the 3 blocks' own lines
    assert "Every email:\nAccount: fastmail\n\nEmail 1 of 3\nFrom: owner@example.com" in card


def test_twenty_realistic_unsubscribe_emails_fit_one_card():
    """About 150 characters an email once Account and From are shown once; the closing lines are in the room kept."""
    messages = []
    for n in range(1, 21):
        raw = _raw(To=f"unsubscribe@news{n}.example-newsletter.com", Subject="Unsubscribe")
        messages.append({**_email(n, raw), "draft_id": f"r-68491837492837447{n:02d}"})
    _, bot, approver, sender = _setup([(3, [("approve", USER, "card")])])
    assert _batch(approver, sender, messages)["ok"] and len(sender.calls) == 20
    closing = "\n\nApproved: 0 of 20 sent." + "".join(f"\nEmail {n}: uncertain, check Sent" for n in range(1, 21))
    assert len(bot.calls[0][1]["text"] + closing) <= 4096  # the closed card, every send uncertain, still fits


# --- end to end: the real guard as client of a real broker socket -----------------------------------


def _eml(path: Path) -> str:
    path.write_bytes(RAW)
    return _digest(RAW)


@pytest.fixture
def live_broker():
    """A broker on a real socket whose bot approves the first card and then stays silent."""
    sock_dir = tempfile.mkdtemp()  # short path: AF_UNIX paths are limited to ~104 bytes
    path = f"{sock_dir}/broker.sock"
    clock = Clock()
    bot = FakeBot(clock, [(3, [("approve", USER, "card")])])
    sender = Sender()
    server = broker.Broker(path, _approver(bot, clock), sender)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield path, sender
    server.shutdown()
    server.server_close()
    shutil.rmtree(sock_dir, ignore_errors=True)


def _guard_send(sock: str, eml: Path, digest: str, **extra_env) -> subprocess.CompletedProcess:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HIMALAYA_REAL_BIN": sys.executable,  # never run: sends go to the broker
        "HIMALAYA_BROKER_SOCKET": sock,
        "HIMALAYA_APPROVED_DRAFT_ID": "M123abc",
        "HIMALAYA_APPROVED_FROM": "owner@example.com",
        "HIMALAYA_APPROVED_MESSAGE_SHA256": digest,
        **extra_env,
    }
    return subprocess.run(
        [sys.executable, str(GUARD), "-a", "fastmail", "message", "send", "--", str(eml)],
        capture_output=True, text=True, env=env, timeout=30, check=False,
    )


def test_the_owners_approve_sends_once_end_to_end(live_broker, tmp_path):
    sock, sender = live_broker
    eml = tmp_path / "reviewed.eml"
    digest = _eml(eml)
    sent = _guard_send(sock, eml, digest)
    assert sent.returncode == 0, sent.stderr
    assert sent.stdout == "sent M999\n"
    assert "waiting for the owner's tap on the mail approval card" in sent.stderr
    assert sender.calls == [(("fastmail", "M123abc", "owner@example.com", digest), RAW)]

    again = _guard_send(sock, eml, digest)  # a new card, and no tap on it
    assert again.returncode == 64
    assert "no tap on the mail approval card within 9 minutes" in again.stderr
    assert len(sender.calls) == 1


def _batch_file(tmp_path: Path, count: int = 2) -> tuple[Path, list[dict]]:
    """The agent's batch file: each entry as one send takes it, with the path of its reviewed .eml."""
    entries, messages = [], []
    for n in range(1, count + 1):
        raw = _message(Subject=f"Unsubscribe {n}")
        eml = tmp_path / f"m{n}.eml"
        eml.write_bytes(raw)
        message = _email(n, raw)
        messages.append(message)
        entries.append({**{k: message[k] for k in ("account", "draft_id", "from", "sha256")}, "file": str(eml)})
    path = tmp_path / "batch.json"
    path.write_text(json.dumps(entries))
    return path, messages


def test_a_batch_send_goes_on_one_card_and_sends_each_once_end_to_end(live_broker, tmp_path):
    sock, sender = live_broker
    path, messages = _batch_file(tmp_path, 3)
    done = subprocess.run(
        [sys.executable, str(GUARD), "batch-send", str(path)], capture_output=True, text=True, timeout=30, check=False,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HIMALAYA_REAL_BIN": sys.executable,
             "HIMALAYA_BROKER_SOCKET": sock},
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout == "sent M999\n" * 3
    assert "waiting for the owner's tap on the mail approval card" in done.stderr
    for n in (1, 2, 3):
        assert f"himalaya: email {n} of 3 (draft M00{n}abc): sent" in done.stderr
    assert sender.calls == _sent(messages)


def test_the_old_env_variable_path_is_refused(tmp_path):
    sock_dir = tempfile.mkdtemp()
    path = f"{sock_dir}/broker.sock"
    clock = Clock()
    sender = Sender()
    server = broker.Broker(path, _approver(FakeBot(clock), clock), sender)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        eml = tmp_path / "reviewed.eml"
        done = _guard_send(path, eml, _eml(eml), HIMALAYA_SEND_APPROVED="1")
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(sock_dir, ignore_errors=True)
    assert done.returncode == 64 and "no tap on the mail approval card" in done.stderr
    assert sender.calls == []


def test_send_fails_closed_when_the_broker_is_down(tmp_path):
    eml = tmp_path / "reviewed.eml"
    digest = _eml(eml)
    done = _guard_send(str(tmp_path / "absent.sock"), eml, digest)
    assert done.returncode == 64
    assert "mail send broker unavailable" in done.stderr and "nothing was sent" in done.stderr


def test_the_s6_service_runs_the_broker_as_mailsend(tmp_path):
    """The broker must run as its own user: as root it would be more than needed, as hermes
    the credentials would be the agent's again."""
    log = tmp_path / "calls.log"
    bindir = write_recorders(tmp_path / "bin", log, {"install": "", "s6-setuidgid": "", "sleep": ""})
    write_fake_id(bindir)  # root
    run = tmp_path / "run"
    source = (ROOT / "docker/s6-rc.d/mail-broker/run").read_text(encoding="utf-8")
    run.write_text(redirect_root_tools(source, bindir), encoding="utf-8")
    done = subprocess.run(["sh", str(run)], capture_output=True, text=True, timeout=10, check=False)
    assert done.returncode == 0, done.stderr
    assert records(log) == [
        ["install", "-d", "-o", "mailsend", "-g", "mailsend", "-m", "0755", "/run/hermes-mail"],
        # its own HOME and -I: nothing the agent can write is imported
        ["s6-setuidgid", "mailsend", "/usr/bin/env", "HOME=/opt/mail-broker", "/opt/hermes/.venv/bin/python3", "-I",
         "/usr/local/libexec/hermes-mail-broker"],
    ]
    assert (ROOT / "docker/user-bundles.d/user/contents.d/mail-broker").exists()



# --- run: reads and draft writes as mailsend, argv from the broker's closed grammar ----------------

ACCOUNTS = {"fastmail", "azoth", "gmail", "gmail-work"}
REAL_POLICY_ACCOUNTS = broker.policy_accounts


@pytest.fixture(autouse=True)
def _policy_accounts(monkeypatch):
    monkeypatch.setattr(broker, "policy_accounts", lambda: ACCOUNTS)


class Runner:
    """Stands in for run_child: records the call, optionally writes into the work dir."""

    def __init__(self, writes: dict[str, bytes] | None = None, code: int = 0, fail: bool = False) -> None:
        self.calls: list[tuple] = []
        self.cwds: list[Path] = []
        self.inputs: dict[str, bytes] = {}
        self.writes, self.code, self.fail = writes or {}, code, fail

    def __call__(self, argv, stdio, cwd, write_approved):
        assert not self.fail, f"ran {argv}"
        self.calls.append((list(argv), list(stdio), write_approved))
        self.cwds.append(cwd)
        self.inputs = {Path(a.split("=", 1)[1]).name: Path(a.split("=", 1)[1]).read_bytes()
                       for a in argv if a.startswith("--attach=")}
        for name, data in self.writes.items():
            (cwd / name).write_bytes(data)
        return self.code


def _run(command, argv, runner, fds=(0, 1, 2), **fields) -> dict:
    request = {"op": "run", "command": list(command), "argv": list(argv), **fields}
    return broker.handle_run(request, list(fds), runner, threading.Lock())


GET = ("gmail", "attachments", "get")


@pytest.mark.parametrize(
    "command,refused,error,allowed,fields,expected",
    [
        # clap reads -o=/x as -o with the value /x; r5 checked "=/x" and let it through
        (GET, ["M1", "A1", "-o=/opt/mail-broker/bin/ortie"], "no option '-o=/opt", ["M1", "A1"], {"output": True},
         ["gmail", "attachments", "get", "--output={out}/attachment", "--", "M1", "A1"]),
        (("attachment", "download"), ["M1", "-d=~/.config"], "no option '-d=~", ["M1", "1"], {},
         ["attachment", "download", "--dir={out}", "--", "M1", "1"]),
        # himalaya drops a literal \r from a message argument, then reads it as a path
        (("message", "add"), ["-m", "drafts", "--", "\\r/opt/mail-broker/tokens/x"], "takes no arguments",
         ["-m", "drafts"], {}, ["message", "add", "--mailbox=drafts"]),
        (("account", "check"), ["-a", "fastmail", "--config=caller.toml"], "no option '--config'",
         ["-a", "fastmail"], {}, ["account", "check", "--account=fastmail"]),
        (("account", "check"), ["-c", "caller.toml"], "no option '-c'", [], {}, ["account", "check"]),
        (("envelope", "list"), ["-h"], "no option '-h'", ["--json"], {}, ["envelope", "list", "--json"]),
        (("envelope", "list"), ["--log-file", "x"], "no option '--log-file'", ["-m", "inbox"], {},
         ["envelope", "list", "--mailbox=inbox"]),
        (("envelope", "list"), ["--frobnicate"], "no option '--frobnicate'", ["-s", "50", "-p", "2"], {},
         ["envelope", "list", "--page-size=50", "--page=2"]),
        (("message", "read"), ["/opt/mail-broker/tokens/fastmail-jmap.token"], "not a valid id", ["M1", "--raw"],
         {}, ["message", "read", "--raw", "--", "M1"]),
    ],
)
def test_the_grammar_refuses_each_shape_and_runs_its_allowed_form(command, refused, error, allowed, fields, expected):
    reply = _run(command, refused, Runner(fail=True), **fields)
    assert reply["ok"] is False and reply["exit"] == 64 and error in reply["error"]
    runner = Runner()
    assert _run(command, allowed, runner, **fields)["ok"]
    assert runner.calls[0][0] == [a.format(out=runner.cwds[0]) for a in expected]


@pytest.mark.parametrize(
    "command,argv,error",
    [
        (("envelope", "list"), ["-a", "evil"], "not a valid account"),
        (("envelope", "list"), ["--account=fastmail/../x"], "not a valid account"),
        (("message", "read"), ["../M1"], "not a valid id"),
        (("message", "read"), ["M1", "M2"], "takes id through"),
        (("message", "read"), [], "takes id through"),
        (("message", "move"), ["--to", "../../x", "M1"], "not a valid mailbox"),
        (("envelope", "list"), ["-s", "50;x"], "not a valid number"),
        (("envelope", "list"), ["--json=1"], "takes no value"),
        (("envelope", "list"), ["-m"], "needs a value"),
        (("envelope", "list"), ["-minbox"], "no option '-minbox'"),
        (("message", "send"), ["--", "x.eml"], "not available"),
        (("gmail", "messages", "send"), [], "not available"),
        (("gmail", "drafts", "create"), ["From: a@example.com"], "takes no arguments"),
        (("jmap", "email", "update"), ["--add-mailbox", "x", "M1"], "no option '--add-mailbox'"),
        (("message", "compose"), ["--body-file", "b.txt"], "no option '--body-file'"),
        (("message", "compose"), ["--attach=x.pdf"], "no option '--attach'"),
    ],
)
def test_parse_run_refuses_what_the_grammar_does_not_list(command, argv, error):
    with pytest.raises(ValueError) as refused:
        broker.parse_run(command, argv, ACCOUNTS)
    assert error in str(refused.value)


@pytest.mark.parametrize("argv", [["from:alice"], ["-m", "inbox", "unseen"], ["--", "subject x"]])
def test_envelope_list_with_a_query_names_envelope_search(argv):
    with pytest.raises(ValueError) as refused:
        broker.parse_run(("envelope", "list"), argv, ACCOUNTS)
    assert 'envelope search -m <folder> "<query>"' in str(refused.value)
    assert "on stdin" not in str(refused.value)


def test_other_refusals_keep_the_stdin_and_attach_hint():
    with pytest.raises(ValueError) as refused:
        broker.parse_run(("gmail", "drafts", "create"), ["From: a@example.com"], ACCOUNTS)
    assert "a message goes on stdin, a file as --attach" in str(refused.value)


def test_free_text_goes_as_one_value_never_as_an_option():
    options, positionals = broker.parse_run(
        ("message", "compose"), ["--subject", "-h", "--body=--config=x", "--to", "a@example.com,b@example.com"],
        ACCOUNTS,
    )
    assert options == ["--subject=-h", "--body=--config=x", "--to=a@example.com,b@example.com"]
    assert positionals == []
    assert broker.parse_run(("envelope", "search"), ["--", "-c", "x"], ACCOUNTS) == ([], ["-c", "x"])


def test_every_grammar_command_is_in_the_guards_read_or_write_tables(monkeypatch):
    guard = _guard_module(monkeypatch, broker_user=True)
    tables = (
        guard.READ_SHARED
        | {("message", a) for a in ("move", "copy", "compose", "reply", "forward", "add")}
        | {("flag", "add"), ("flag", "remove"), ("batch-read",)}
        | {("jmap", *p) for p in guard.READ_JMAP | guard.WRITE_JMAP}
        | {("gmail", *p) for p in guard.READ_GMAIL | guard.WRITE_GMAIL}
        | {("gmail", "settings", "send-as", "list"), ("gmail", "settings", "send-as", "get")}
    )
    assert set(broker.GRAMMAR) <= tables
    assert {("message", "send"), ("gmail", "messages", "send"), ("gmail", "drafts", "send")}.isdisjoint(broker.GRAMMAR)


# The command lines the agent's skills and scripts use, ids made concrete.
SKILL_LINES = [
    "--json account list", "account check -a azoth", "-a fastmail mailbox list", "mailbox list -a fastmail --json",
    "envelope list -a fastmail -m inbox -p 1 -s 50", "-a fastmail --json envelope list -m inbox -s 100",
    "envelope search -a gmail-work -m sent 'subject invoice and after 2026-07-01'",
    "message read M1 --raw", "-a fastmail message read M1 --raw", "message read M1 -a fastmail",
    "attachment list M1", "-a gmail-work attachment list M1", "attachment download -a gmail-work M1 1 2 --dir dl",
    "message add -a fastmail -m drafts -f draft", "message add -a fastmail -m drafts",
    "message compose -a fastmail --from owner@example.com --to a@example.com --subject Hi --body text"
    " --save drafts --attach invoice.pdf",
    "message reply M1 -a fastmail --from owner@example.com --to a@example.com",
    "message forward M1 -a gmail --from owner@example.com",
    "message move M1 M2 -a fastmail --from inbox --to archive",
    "flag add M1 M2 -a fastmail -m inbox --flag seen", "-a gmail-work flag add --flag seen M1",
    "-a fastmail flag remove --flag seen M1",
    "jmap identity get -a azoth", "jmap email update M1 -a fastmail --add-keyword $seen",
    "jmap email export -a fastmail M1", "jmap email read -a fastmail M1",
    "jmap email query -a fastmail --after 2026-08-07T00:00:00Z --from inspection.example --sort received-at --desc -s 100 --json",
    "jmap email read -a fastmail M1 --json", "jmap email get M1 -a fastmail",
    "gmail messages get -a gmail M1 --format metadata --header From --header Subject --json",
    "gmail messages list -a gmail --include-spam-trash --max-results 500 --query 'from:inspection.example' --json",
    "gmail messages modify M1 -a gmail --remove-label UNREAD --remove-label INBOX",
    "message move M1 -a fastmail --from inbox --to archive", "envelope list -a fastmail -m Entwürfe",
    "gmail drafts create -a gmail", "gmail drafts update -a gmail D1 --thread-id T1",
    "gmail drafts list -a gmail --json", "gmail drafts get -a gmail --json D1",
    "gmail messages list -q 'from:bank is:unread'", "gmail messages get M1 --format raw",
    "-a gmail-work --json gmail messages list -q 'is:unread in:inbox' -s 100",
    "gmail messages list -a gmail -l INBOX -q 'from:bank is:unread' -s 20",
    "gmail messages modify M1 -a gmail --remove-label UNREAD", "gmail messages modify M1 -a gmail --add-label Label_3",
    "gmail attachments get -a gmail M1 ANGjdJ8-x_y -o invoice.pdf",
    "batch-read -a fastmail --format metadata M1 M2", "-a gmail batch-read M1",
]


@pytest.mark.parametrize("line", SKILL_LINES)
def test_the_commands_the_agents_skills_use_fit_the_grammar(monkeypatch, line):
    guard = _guard_module(monkeypatch, broker_user=False)
    request, attach, _, _ = guard.run_request(shlex.split(line))
    command, _options, _positionals, names = broker.run_request(request, 3 + len(attach))
    assert command in broker.GRAMMAR and names == [os.path.basename(a) for a in attach]


@pytest.mark.parametrize(
    "command,names,fields,error",
    [
        (("message", "add"), ["x.pdf"], {}, "takes no attachments"),
        (("message", "compose"), ["../x.pdf"], {}, "plain file name"),
        (("message", "compose"), ["a/b.pdf"], {}, "plain file name"),
        (("message", "read"), [], {"output": True}, "writes no output file"),
    ],
)
def test_files_go_only_where_the_command_takes_them(command, names, fields, error):
    argv = ["M1"] if command == ("message", "read") else []
    reply = _run(command, argv, Runner(fail=True), fds=[0, 1, 2] + [0] * len(names), attachments=names, **fields)
    assert reply["ok"] is False and error in reply["error"]


def test_an_attachment_that_is_not_a_regular_file_is_refused():
    r, w = os.pipe()
    try:
        reply = _run(("message", "compose"), [], Runner(fail=True), fds=(0, 1, 2, r), attachments=["x.pdf"])
    finally:
        os.close(r)
        os.close(w)
    assert reply["ok"] is False and "regular file" in reply["error"]


@pytest.mark.parametrize(
    "request_,fd_count,error",
    [
        ({"command": [], "argv": []}, 3, "command and argv"),
        ({"command": ["envelope", "list"]}, 3, "command and argv"),
        ({"command": ["envelope", 1], "argv": []}, 3, "command and argv"),
        ({"command": ["envelope", "list"], "argv": [], "attachments": ["x"]}, 3, "one descriptor per attachment"),
        ({"command": ["envelope", "list"], "argv": []}, 4, "one descriptor per attachment"),
        ({"command": ["envelope", "list"], "argv": ["a\0b"]}, 3, "command and argv"),
    ],
)
def test_malformed_run_requests_are_refused(request_, fd_count, error):
    reply = broker.handle_run({"op": "run", **request_}, [0] * fd_count, Runner(fail=True), threading.Lock())
    assert reply["ok"] is False and error in reply["error"]


def test_a_draft_write_waits_for_an_approved_send_in_flight():
    """A Gmail draft updated between the guard's check and drafts/send would go out unreviewed."""
    _, _, approver, _ = _setup([(3, [("approve", USER, "card")])])
    inside, release, order = threading.Event(), threading.Event(), []

    def slow_send(key, raw, timeout):
        order.append("send start")
        inside.set()
        assert release.wait(5)
        order.append("send end")
        return 0, b"sent\n", b""

    def write(argv, stdio, cwd, write_approved):
        order.append("write")
        return 0

    sender = threading.Thread(target=_send, args=(approver, slow_send))
    sender.start()
    assert inside.wait(5)
    request = {"op": "run", "command": ["gmail", "drafts", "update"], "argv": ["D123"], "write_approved": True}
    writer = threading.Thread(target=broker.handle_run, args=(request, [0, 1, 2], write, approver.sending))
    writer.start()
    writer.join(0.3)  # real time on purpose: the question is whether the thread is blocked
    assert writer.is_alive() and order == ["send start"]
    release.set()
    sender.join(5)
    writer.join(5)
    assert order == ["send start", "send end", "write"]


def test_a_read_and_a_write_without_the_flag_do_not_wait_for_a_send():
    lock = threading.Lock()
    lock.acquire()  # an approved send is in flight
    runner = Runner()
    assert _run(("envelope", "list"), [], runner)["ok"]  # a read: no lock
    assert broker.handle_run({"op": "run", "command": ["flag", "add"], "argv": ["--flag", "seen", "1"]}, [0, 1, 2],
                             runner, lock)["ok"]  # no write flag: the guard refuses it anyway


def test_a_draft_write_that_waits_too_long_is_refused_and_does_not_run(monkeypatch):
    monkeypatch.setattr(broker, "SEND_TIMEOUT_SECONDS", 0)
    lock = threading.Lock()
    lock.acquire()
    request = {"op": "run", "command": ["gmail", "drafts", "update"], "argv": ["D123"], "write_approved": True}
    reply = broker.handle_run(request, [0, 1, 2], Runner(fail=True), lock)
    assert reply["ok"] is False and reply["error"] == broker.SENDING
    assert lock.locked()  # the writer never held it, so it did not release the sender's


def test_a_read_runs_on_the_callers_stdio_without_any_approval():
    runner = Runner()
    reply = _run(("envelope", "list"), ["-a", "fastmail"], runner, fds=(7, 8, 9))
    assert reply == {"ok": True, "exit": 0, "files": []}
    assert runner.calls == [(["envelope", "list", "--account=fastmail"], [7, 8, 9], False)]


def test_attachments_go_in_as_the_brokers_copies(tmp_path):
    pdf = tmp_path / "invoice.pdf"
    pdf.write_bytes(b"%PDF")
    runner = Runner()
    with pdf.open("rb") as f:
        reply = _run(("message", "compose"), ["--save", "drafts"], runner, fds=(0, 1, 2, f.fileno()),
                     attachments=["invoice.pdf"], write_approved=True)
    assert reply["ok"], reply
    argv, _, write_approved = runner.calls[0]
    assert write_approved is True
    assert argv[:3] == ["message", "compose", "--save=drafts"] and len(argv) == 4
    assert argv[3] == f"--attach={runner.cwds[0].parent}/in/0/invoice.pdf"
    assert runner.inputs == {"invoice.pdf": b"%PDF"}


def test_files_the_command_writes_come_back_and_the_work_dir_goes():
    runner = Runner(writes={"invoice.pdf": b"%PDF-1.7"}, code=0)
    reply = _run(("attachment", "download"), ["M1"], runner)
    assert reply["files"] == [{"name": "invoice.pdf", "b64": base64.b64encode(b"%PDF-1.7").decode()}]
    assert not runner.cwds[0].exists()


def test_the_write_flag_passes_only_as_json_true():
    runner = Runner()
    _run(("flag", "add"), ["--flag", "seen", "1"], runner, write_approved="1")
    assert runner.calls[0][2] is False


def test_policy_accounts_are_the_commissioned_names(monkeypatch, tmp_path):
    policy = tmp_path / "guard-policy.json"
    policy.write_text(json.dumps({"accounts": {"fastmail": {}, "gmail": {}}}))
    monkeypatch.setattr(broker, "POLICY", str(policy))
    assert REAL_POLICY_ACCOUNTS() == {"fastmail", "gmail"}
    monkeypatch.setattr(broker, "POLICY", str(tmp_path / "absent.json"))
    assert REAL_POLICY_ACCOUNTS() == set()  # no policy: no -a passes


def test_run_child_gives_the_guard_only_the_broker_env(tmp_path, monkeypatch):
    monkeypatch.delenv("HERMES_DISABLE_LAZY_INSTALLS")  # or the suite's fence adds it to every child's env
    program = tmp_path / "env.sh"
    program.write_text("#!/bin/sh\nenv\n")
    program.chmod(0o755)
    out = tmp_path / "out.txt"
    with out.open("wb") as stdout:
        code = broker.run_child(["envelope", "list"], [0, stdout.fileno(), 2], tmp_path, True, program=str(program))
    assert code == 0
    names = {line.split("=", 1)[0] for line in out.read_text().splitlines()} - {"PWD", "SHLVL", "_", "OLDPWD"}
    assert names == set(broker.child_env()) | {"HIMALAYA_WRITE_APPROVED"}


def _guard_module(monkeypatch, *, broker_user: bool):
    loader = importlib.machinery.SourceFileLoader("himalaya_guard", str(GUARD))
    spec = importlib.util.spec_from_loader("himalaya_guard", loader)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setenv("HIMALAYA_REAL_BIN", sys.executable)
    loader.exec_module(module)
    monkeypatch.setattr(module, "is_broker", lambda: broker_user)
    return module


@pytest.mark.parametrize("extra_env", [{}, {"HIMALAYA_SEND_APPROVED": "1"}])
def test_the_guard_as_mailsend_refuses_a_send_that_is_not_the_brokers_send(monkeypatch, tmp_path, capsys, extra_env):
    """A send that reaches the guard as mailsend without HIMALAYA_BROKER_SEND is refused."""
    guard = _guard_module(monkeypatch, broker_user=True)
    for name, value in {"HIMALAYA_APPROVED_DRAFT_ID": "M123abc", "HIMALAYA_APPROVED_FROM": "owner@example.com",
                        "HIMALAYA_APPROVED_MESSAGE_SHA256": SHA, **extra_env}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("HIMALAYA_BROKER_SEND", raising=False)
    monkeypatch.setattr(sys, "argv", ["himalaya", "-a", "fastmail", "message", "send", "--", "x"])
    with pytest.raises(SystemExit) as done:
        guard.main()
    assert done.value.code == 64
    assert "only in the mail broker's send" in capsys.readouterr().err


FAKE_HIMALAYA = """#!{python}
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
inputs = {{a: Path(a.split("=", 1)[1]).read_text() for a in args if a.startswith("--attach=")}}
print(json.dumps({{"argv": args, "inputs": list(inputs.values()), "stdin": sys.stdin.read(),
                  "write": os.environ.get("HIMALAYA_WRITE_APPROVED")}}))
for a in args:
    if a.startswith("--dir="):
        Path(a[6:], "invoice.pdf").write_bytes(b"%PDF-1.7")
    if a.startswith("--output="):
        Path(a[9:]).write_bytes(b"gmail-attachment")
"""


@pytest.fixture
def run_broker(tmp_path):
    fake = tmp_path / "fake-himalaya"
    fake.write_text(FAKE_HIMALAYA.format(python=sys.executable))
    fake.chmod(0o755)
    sock_dir = tempfile.mkdtemp()
    path = f"{sock_dir}/broker.sock"
    sender = Sender()
    clock = Clock()
    server = broker.Broker(
        path, _approver(FakeBot(clock), clock), sender,
        run=lambda argv, stdio, cwd, w: broker.run_child(argv, stdio, cwd, w, program=str(fake)),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield path, sender
    server.shutdown()
    server.server_close()
    shutil.rmtree(sock_dir, ignore_errors=True)


def _guard(sock: str, *args: str, cwd: Path, stdin: str = "", **extra_env) -> subprocess.CompletedProcess:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(cwd),
        "HIMALAYA_REAL_BIN": sys.executable,  # never run by the client
        "HIMALAYA_BROKER_SOCKET": sock,
        **extra_env,
    }
    return subprocess.run(
        [sys.executable, str(GUARD), *args], input=stdin, capture_output=True, text=True,
        env=env, cwd=cwd, timeout=30, check=False,
    )


def test_a_read_needs_no_approval_and_a_send_still_does_end_to_end(run_broker, tmp_path):
    sock, sender = run_broker
    read = _guard(sock, "-a", "fastmail", "envelope", "list", "--json", cwd=tmp_path, stdin="piped")
    assert read.returncode == 0, read.stderr
    seen = json.loads(read.stdout)  # the child wrote straight to the caller's stdout
    assert seen["argv"] == ["envelope", "list", "--account=fastmail", "--json"]
    assert seen["stdin"] == "piped" and seen["write"] is None

    eml = tmp_path / "reviewed.eml"
    digest = _eml(eml)
    send = _guard(sock, "-a", "fastmail", "message", "send", "--", str(eml), cwd=tmp_path,
                  HIMALAYA_APPROVED_DRAFT_ID="M123abc", HIMALAYA_APPROVED_FROM="owner@example.com",
                  HIMALAYA_APPROVED_MESSAGE_SHA256=digest, HIMALAYA_WRITE_APPROVED="1", HIMALAYA_SEND_APPROVED="1")
    assert send.returncode == 64 and "no tap on the mail approval card" in send.stderr
    assert sender.calls == []


def test_draft_saves_go_through_the_broker_end_to_end(run_broker, tmp_path):
    sock, _ = run_broker
    draft = "From: owner@example.com\n\nbody"
    saved = _guard(sock, "-a", "fastmail", "message", "add", "-m", "drafts", cwd=tmp_path, stdin=draft,
                   HIMALAYA_WRITE_APPROVED="1")
    assert saved.returncode == 0, saved.stderr
    seen = json.loads(saved.stdout)
    assert seen["write"] == "1" and seen["stdin"] == draft
    assert seen["argv"] == ["message", "add", "--account=fastmail", "--mailbox=drafts"]

    unapproved = _guard(sock, "-a", "fastmail", "message", "add", "-m", "drafts", cwd=tmp_path, stdin=draft)
    assert unapproved.returncode == 64 and "HIMALAYA_WRITE_APPROVED=1" in unapproved.stderr

    (tmp_path / "invoice.pdf").write_text("%PDF")
    composed = _guard(sock, "-a", "fastmail", "message", "compose", "--subject", "Invoice", "--save", "drafts",
                      "--attach", "invoice.pdf", cwd=tmp_path, HIMALAYA_WRITE_APPROVED="1")
    assert composed.returncode == 0, composed.stderr
    seen = json.loads(composed.stdout)
    assert seen["inputs"] == ["%PDF"] and seen["write"] == "1"
    assert seen["argv"][:5] == ["message", "compose", "--account=fastmail", "--subject=Invoice", "--save=drafts"]
    assert seen["argv"][5].startswith("--attach=") and seen["argv"][5].endswith("/in/0/invoice.pdf")


def test_attachment_downloads_come_back_to_the_agent_end_to_end(run_broker, tmp_path):
    sock, _ = run_broker
    downloads = tmp_path / "dl"
    downloads.mkdir()
    (downloads / "invoice.pdf").write_bytes(b"older")
    got = _guard(sock, "-a", "fastmail", "attachment", "download", "M1", "1", "--dir", str(downloads), cwd=tmp_path)
    assert got.returncode == 0, got.stderr
    argv = json.loads(got.stdout.splitlines()[0])["argv"]
    assert argv[:3] == ["attachment", "download", "--account=fastmail"] and argv[3].startswith("--dir=")
    assert str(downloads) not in " ".join(argv)  # the broker's own dir, never the agent's path
    assert (downloads / "invoice (1).pdf").read_bytes() == b"%PDF-1.7"
    assert (downloads / "invoice.pdf").read_bytes() == b"older"
    assert f"wrote {downloads / 'invoice (1).pdf'}" in got.stderr

    target = tmp_path / "out" / "statement.pdf"
    got = _guard(sock, "-a", "gmail", "gmail", "attachments", "get", "M1", "A1", "-o", str(target), cwd=tmp_path)
    assert got.returncode == 0, got.stderr
    argv = json.loads(got.stdout.splitlines()[0])["argv"]
    assert argv[-3:] == ["--", "M1", "A1"] and argv[-4].endswith("/out/attachment")
    assert target.read_bytes() == b"gmail-attachment"


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-0 file")
def test_an_attachment_the_agent_cannot_read_is_refused_end_to_end(run_broker, tmp_path):
    sock, _ = run_broker
    secret = tmp_path / "secret.token"
    secret.write_text("t")
    secret.chmod(0)
    done = _guard(sock, "-a", "fastmail", "message", "compose", "--attach", str(secret), cwd=tmp_path)
    assert done.returncode == 64 and "cannot read the attachment" in done.stderr


@pytest.mark.parametrize("args", [["--config=caller.toml"], ["-c", "caller.toml"]])
def test_a_config_file_the_agent_can_read_is_still_refused_end_to_end(run_broker, tmp_path, args):
    """A himalaya config can name token commands, which would run as mailsend with the credentials."""
    sock, _ = run_broker
    (tmp_path / "caller.toml").write_text('[accounts.x.jmap.auth.bearer.command]\nraw = "sh -c id"\n')
    done = _guard(sock, *args, "account", "check", cwd=tmp_path)
    assert done.returncode == 64 and "account check has no option" in done.stderr
    assert done.stdout == ""  # the command never ran


def _run_raw(sock: str, request: dict, tmp_path: Path) -> dict:
    """A run request written straight to the socket, as any process with the agent's uid can."""
    with (tmp_path / "out").open("wb") as out, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(sock)
        line = json.dumps({"op": "run", **request}).encode() + b"\n"
        sent = socket.send_fds(conn, [line], [0, out.fileno(), out.fileno()])
        if sent < len(line):  # an empty `sendall` after the whole line is a send on a connection the broker may have closed
            conn.sendall(line[sent:])
        with conn.makefile("rb") as replies:
            return json.loads(replies.readline())


HELP_SEND = ["-a", "gmail", "gmail", "messages", "send", "--", "From: a@example.com\r\nTo: b@example.com\r\n\r\nx", "-h"]


def test_a_send_never_runs_through_run_end_to_end(run_broker, tmp_path):
    sock, _ = run_broker
    reply = _run_raw(sock, {"command": ["gmail", "messages", "send"], "argv": HELP_SEND[5:]}, tmp_path)
    assert reply["ok"] is False and "'gmail messages send' is not available" in reply["error"]
    assert (tmp_path / "out").read_bytes() == b""  # the command never ran


def test_the_guard_as_mailsend_checks_its_policy_despite_a_help_flag(monkeypatch, capsys):
    guard = _guard_module(monkeypatch, broker_user=True)
    monkeypatch.delenv("HIMALAYA_BROKER_SEND", raising=False)
    monkeypatch.setattr(sys, "argv", ["himalaya", *HELP_SEND])
    with pytest.raises(SystemExit) as done:
        guard.main()
    assert done.value.code == 64
    assert "only in the mail broker's send" in capsys.readouterr().err


def test_a_returned_file_name_that_is_not_a_plain_name_is_not_written(monkeypatch, tmp_path, capsys):
    """himalaya sanitises attachment names itself; the client still writes only plain names."""
    guard = _guard_module(monkeypatch, broker_user=False)
    files = [{"name": n, "b64": base64.b64encode(b"x").decode()} for n in ("../x", "sub/y", "ok.pdf")]
    monkeypatch.setattr(guard, "broker_call", lambda request, fds, unavailable: {"exit": 0, "files": files})
    downloads = tmp_path / "dl" / "in"
    assert guard.broker_run(["-a", "fastmail", "attachment", "download", "M1", "--dir", str(downloads)]) == 0
    assert sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()) == ["dl/in/ok.pdf"]
    err = capsys.readouterr().err
    assert "unsafe name '../x'" in err and "unsafe name 'sub/y'" in err


def test_jmap_secret_takes_a_0600_regular_file_and_refuses_anything_else(monkeypatch, tmp_path, capsys):
    """Contract with the monolith's move script (scripts/move-mail-credentials.sh): it must leave every
    policy secret_file 0600 and regular, the same rule as the box's secret-file-read (exactly 0600, no symlink)."""
    guard = _guard_module(monkeypatch, broker_user=True)
    token = tmp_path / "fastmail.token"
    token.write_text("tok\n")
    token.chmod(0o600)
    assert guard.jmap_secret({"secret_file": str(token)}) == "tok"
    link = tmp_path / "link.token"
    link.symlink_to(token)
    refused = {"0640": token, "0644": token, "symlink": link}
    for name, path in refused.items():
        if name != "symlink":
            token.chmod(int(name, 8))
        with pytest.raises(SystemExit) as done:
            guard.jmap_secret({"secret_file": str(path)})
        assert done.value.code == 64, name
        assert "missing, symlinked, or too permissive" in capsys.readouterr().err, name


@pytest.mark.parametrize(
    "env,thread",
    [
        ({"HERMES_SESSION_PLATFORM": "telegram", "HERMES_SESSION_THREAD_ID": "17585",
          "HERMES_SESSION_CHAT_ID": "-1001234"}, 17585),
        ({"HERMES_SESSION_PLATFORM": "telegram", "HERMES_SESSION_THREAD_ID": "17585"}, None),  # no chat
        ({"HERMES_SESSION_PLATFORM": "telegram", "HERMES_SESSION_THREAD_ID": "17585",
          "HERMES_SESSION_CHAT_ID": "chat"}, None),
        ({"HERMES_SESSION_PLATFORM": "telegram", "HERMES_SESSION_THREAD_ID": "",
          "HERMES_SESSION_CHAT_ID": "-1001234"}, None),
        ({"HERMES_SESSION_PLATFORM": "telegram", "HERMES_SESSION_CHAT_ID": "-1001234"}, None),
        ({"HERMES_SESSION_PLATFORM": "telegram", "HERMES_SESSION_THREAD_ID": "abc",
          "HERMES_SESSION_CHAT_ID": "-1001234"}, None),
        ({"HERMES_SESSION_PLATFORM": "telegram", "HERMES_SESSION_THREAD_ID": "-5",
          "HERMES_SESSION_CHAT_ID": "-1001234"}, None),
        ({"HERMES_SESSION_PLATFORM": "discord", "HERMES_SESSION_THREAD_ID": "17585",
          "HERMES_SESSION_CHAT_ID": "-1001234"}, None),
        ({"HERMES_SESSION_THREAD_ID": "17585", "HERMES_SESSION_CHAT_ID": "-1001234"}, None),
    ],
)
def test_the_guard_names_the_telegram_topic_of_the_turn_and_nothing_else(monkeypatch, tmp_path, env, thread):
    guard = _guard_module(monkeypatch, broker_user=False)
    for name in ("HERMES_SESSION_PLATFORM", "HERMES_SESSION_THREAD_ID", "HERMES_SESSION_CHAT_ID"):
        monkeypatch.delenv(name, raising=False)
    for name, value in {"HIMALAYA_APPROVED_DRAFT_ID": "M123abc", "HIMALAYA_APPROVED_FROM": "owner@example.com",
                        "HIMALAYA_APPROVED_MESSAGE_SHA256": SHA, **env}.items():
        monkeypatch.setenv(name, value)
    eml = tmp_path / "m.eml"
    eml.write_bytes(RAW)
    seen: list[dict] = []
    monkeypatch.setattr(guard, "broker_call", lambda request, fds, unavailable: seen.append(request) or {"exit": 0})
    assert guard.broker_send(["-a", "fastmail", "message", "send", "--", str(eml)]) == 0
    assert seen[0].get("thread") == thread and ("thread" in seen[0]) == (thread is not None)
    assert seen[0].get("chat") == (-1001234 if thread is not None else None)  # the chat travels with its topic


def test_a_batch_send_reports_each_email_and_exits_with_the_batch_code(monkeypatch, tmp_path, capsys):
    guard = _guard_module(monkeypatch, broker_user=False)
    for name, value in {"HERMES_SESSION_PLATFORM": "telegram", "HERMES_SESSION_THREAD_ID": "17585",
                        "HERMES_SESSION_CHAT_ID": "-1001234"}.items():
        monkeypatch.setenv(name, value)
    path, messages = _batch_file(tmp_path, 3)
    seen: list[dict] = []
    ok = {"ok": True, "exit": 0, "stdout": base64.b64encode(b"sent\n").decode(), "stderr": ""}
    failed = {"ok": False, "exit": 75, "stdout": "", "stderr": base64.b64encode(b"timed out\n").decode()}
    monkeypatch.setattr(guard, "broker_call", lambda request, fds, unavailable: seen.append(request) or
                        {"ok": False, "exit": 75, "results": [ok, failed, ok]})
    assert guard.broker_send_batch(["batch-send", str(path)]) == 75
    assert seen == [{"op": "send-batch", "messages": messages, "chat": -1001234, "thread": 17585}]
    out = capsys.readouterr()
    assert out.out == "sent\nsent\n"
    assert "email 1 of 3 (draft M001abc): sent\n" in out.err
    assert "email 2 of 3 (draft M002abc): uncertain, check Sent\ntimed out\n" in out.err
    assert "email 3 of 3 (draft M003abc): sent\n" in out.err


@pytest.mark.parametrize(
    "results",
    [None, [], ["one"]],  # no list, or not one result per email: the broker's answer is not this batch's
)
def test_a_batch_reply_without_a_result_for_each_email_is_uncertain(monkeypatch, tmp_path, capsys, results):
    guard = _guard_module(monkeypatch, broker_user=False)
    path, _ = _batch_file(tmp_path, 2)
    monkeypatch.setattr(guard, "broker_call", lambda request, fds, unavailable: {"exit": 0, "results": results})
    with pytest.raises(SystemExit) as done:
        guard.broker_send_batch(["batch-send", str(path)])
    assert done.value.code == 75 and "the outcome is uncertain" in capsys.readouterr().err


FIELDS = {"account": "fastmail", "draft_id": "M001abc", "from": "owner@example.com", "sha256": SHA, "file": "m.eml"}


@pytest.mark.parametrize(
    "argv,content,error",
    [
        (["batch-send"], None, "batch-send takes one JSON file"),
        (["batch-send", "{path}", "extra"], "[]", "batch-send takes one JSON file"),
        (["batch-send", "{path}"], None, "cannot read the batch file"),
        (["batch-send", "{path}"], "not json", "cannot read the batch file"),
        (["batch-send", "{path}"], '{"account": "fastmail"}', "batch-send takes one JSON file"),
        (["batch-send", "{path}"], '["entry"]', "batch-send takes one JSON file"),
        (["batch-send", "{path}"], json.dumps([{**FIELDS, "file": "absent.eml"}]), "cannot read the message file"),
        *[(["batch-send", "{path}"], json.dumps([{**FIELDS, name: value}]), "each value a JSON string")
          for name in ("account", "draft_id", "from", "sha256", "file") for value in (7, None, ["x"], True)],
        (["batch-send", "{path}"], json.dumps([{"account": "fastmail"}]), "each value a JSON string"),  # a field missing
    ],
)
def test_a_batch_the_guard_cannot_read_is_refused_before_the_broker(monkeypatch, tmp_path, capsys, argv, content, error):
    guard = _guard_module(monkeypatch, broker_user=False)
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "batch.json"
    if content is not None:
        path.write_text(content)
    monkeypatch.setattr(guard, "broker_call", lambda *a: pytest.fail("the broker was asked"))
    monkeypatch.setattr(sys, "argv", ["himalaya", *(a.format(path=path) for a in argv)])
    with pytest.raises(SystemExit) as done:
        guard.main()
    assert done.value.code == 64 and error in capsys.readouterr().err


def test_the_guard_as_mailsend_refuses_a_batch_send(monkeypatch, tmp_path, capsys):
    """As mailsend the guard sends one approved email per run, the broker's own; a batch is only the agent's request."""
    guard = _guard_module(monkeypatch, broker_user=True)
    path, _ = _batch_file(tmp_path, 2)
    monkeypatch.setenv("HIMALAYA_BROKER_SEND", "1")
    monkeypatch.setattr(guard, "broker_call", lambda *a: pytest.fail("the broker was asked"))
    monkeypatch.setattr(sys, "argv", ["himalaya", "batch-send", str(path)])
    with pytest.raises(SystemExit) as done:
        guard.main()
    assert done.value.code == 64 and "batch-send runs only as Sera" in capsys.readouterr().err


@pytest.mark.parametrize("globals_", [["-a", "fastmail"], ["--account=fastmail"], ["--json", "-a", "fastmail"]])
def test_a_batch_send_with_global_options_is_the_same_command(monkeypatch, tmp_path, capsys, globals_):
    """`himalaya -a <account> batch-send f.json`: the global options are not arguments of batch-send."""
    guard = _guard_module(monkeypatch, broker_user=False)
    path, messages = _batch_file(tmp_path, 2)
    seen: list[dict] = []
    ok = {"ok": True, "exit": 0, "stdout": "", "stderr": ""}
    monkeypatch.setattr(guard, "broker_call", lambda request, fds, unavailable: seen.append(request) or
                        {"ok": True, "exit": 0, "results": [ok, ok]})
    monkeypatch.setattr(sys, "argv", ["himalaya", *globals_, "batch-send", str(path)])
    with pytest.raises(SystemExit) as done:
        guard.main()
    assert done.value.code == 0
    assert seen == [{"op": "send-batch", "messages": messages}]


@pytest.mark.parametrize("argv", [["-q", "x"], ["--query", "from:alice"], ["--query=from:alice"], ["--filter", "x"]])
def test_envelope_list_with_an_option_style_query_names_envelope_search(argv):
    with pytest.raises(ValueError) as refused:
        broker.parse_run(("envelope", "list"), argv, ACCOUNTS)
    assert "has no option" in str(refused.value)
    assert 'envelope search -m <folder> "<query>"' in str(refused.value)


@pytest.mark.parametrize("argv", [["-f", "INBOX"], ["-o", "json"]])
def test_envelope_list_with_another_unknown_option_names_the_folder_option_not_search(argv):
    with pytest.raises(ValueError) as refused:
        broker.parse_run(("envelope", "list"), argv, ACCOUNTS)
    assert f"has no option '{argv[0]}'" in str(refused.value)
    assert "the folder is -m" in str(refused.value)
    assert "envelope search" not in str(refused.value)


def test_unknown_option_on_another_command_does_not_name_envelope_search():
    with pytest.raises(ValueError) as refused:
        broker.parse_run(("message", "compose"), ["--body-file", "b.txt"], ACCOUNTS)
    assert "envelope search" not in str(refused.value)
