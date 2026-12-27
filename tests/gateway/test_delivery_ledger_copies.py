"""At most two copies of a reply may reach a chat: the first send and one marked resend.

Each case is a script of sends through the real ledger and the real first-send, timer/reconnect and boot
paths, over a scripted adapter. The expected number of copies and the final state are worked out by hand.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from gateway import delivery_ledger as dl
from gateway.config import Platform, PlatformConfig
from gateway.platforms.base import BasePlatformAdapter, SendResult
from gateway.platforms.event import MessageEvent
from gateway.run import GatewayRunner
from gateway.session import SessionSource
from persistence_assembly import profile_scope
from tests.fixtures.storage_holder import raw_holder
from tests.gateway.fixtures.storage_handles import storage_handle

TEXT = "the final answer"


class Killed(BaseException):
    """The gateway died inside the send: nothing after it runs."""


RESULTS = {
    "ok": SendResult(True, message_id="1"),
    "certain": SendResult(False, error="send_path_degraded"),
    "flood": SendResult(False, error="flood_control:300"),
    "timeout": SendResult(False, error="reset after the write", raw_response={"delivery_uncertain": True}),
    "timeout by text": SendResult(False, error="Timeout sending notification to HA"),
    "part landed": SendResult(False, error="flood_control:300", raw_response={"partial_overflow": True}),
    "refused": SendResult(False, error="account suspended", raw_response={"permanent": True}),
    "raises": RuntimeError("socket lost"), "killed": Killed(), "stopped": asyncio.CancelledError(),
}
# The outcomes after which the chat may show the text.
SHOWN = {"ok", "timeout", "timeout by text", "part landed", "raises", "killed", "stopped"}


class ScriptedAdapter(BasePlatformAdapter):
    outcome = "ok"

    def __init__(self):
        super().__init__(PlatformConfig(enabled=True, token="t"), Platform.TELEGRAM)
        self.sent: list[tuple[str, str]] = []

    async def connect(self, *, is_reconnect=False):
        return True

    async def disconnect(self):
        return None

    async def get_chat_info(self, chat_id):
        return {"id": chat_id}

    async def send(self, chat_id, content, reply_to=None, metadata=None):
        self.sent.append((self.outcome, content))
        result = RESULTS[self.outcome]
        if isinstance(result, BaseException):
            raise result
        return result

    async def _send_with_retry(self, chat_id, content, reply_to=None, metadata=None, max_retries=2, base_delay=2.0):
        return await self.send(chat_id, content, reply_to, metadata)


@pytest.fixture
def clock(monkeypatch):
    now = [1_800_000_000.0]
    monkeypatch.setattr("time.time", lambda: now[0])
    return now


@pytest.fixture
def chat(tmp_path, monkeypatch, clock):
    monkeypatch.setattr(dl, "_scope", lambda: profile_scope(home=tmp_path))
    monkeypatch.setattr(dl, "ledger_enabled", lambda config=None: True)
    return Chat(monkeypatch, clock)


class Chat:
    def __init__(self, monkeypatch, clock):
        self.monkeypatch, self.clock, self.adapter = monkeypatch, clock, ScriptedAdapter()
        self.event = MessageEvent(text="q", message_id="q1",
                                  source=SessionSource(platform=Platform.TELEGRAM, chat_id="c", chat_type="dm"))

    def execute(self, sql):
        raw_holder(storage_handle(dl._scope().profile_dir))._execute_write(lambda conn: conn.execute(sql))

    def rows(self, columns="state, attempts, possible_copies"):
        with raw_holder(storage_handle(dl._scope().profile_dir))._read_ctx() as conn:
            return [tuple(row) for row in conn.execute(f"SELECT {columns} FROM delivery_obligations ORDER BY obligation_id")]

    def runner(self):
        runner = object.__new__(GatewayRunner)
        runner.adapters = {Platform.TELEGRAM: self.adapter}
        runner._schedule_flood_redelivery = lambda platform, *, profile=None: None
        runner.session_store = None
        runner._async_session_store = MagicMock(_store=None, clear_resume_pending=AsyncMock())
        self.adapter.gateway_runner = runner
        return runner

    async def _step(self, via, outcome):
        runner, self.adapter.outcome = self.runner(), outcome
        if via == "first":
            return await self.adapter.send_final_ledgered(self.event, "s1", TEXT, {}, reply_to=None)
        if via == "stream":
            self.adapter.sent.append((outcome, TEXT))
            return await self.adapter.ledger_attempted_final(self.event, "s1", TEXT, error="the stream broke off")
        if via == "recorded":
            return dl.record_obligation(obligation_id="o1", session_key="s1", platform="telegram", chat_id="c",
                                        thread_id=None, content=TEXT)
        self.clock[0] += 1000  # past every wait and backoff
        with self.monkeypatch.context() as patch:
            if outcome == "no adapter":
                runner.adapters = {}
            elif outcome == "stopped before the send":
                patch.setattr(runner, "_clear_resume_pending_for_claimed_obligations",
                              AsyncMock(side_effect=asyncio.CancelledError))
            elif outcome == "ledger busy":
                patch.setattr(dl, "mark_attempting", MagicMock(side_effect=OSError("database is locked")))
            if via == "running":
                return await runner._redeliver_failed_obligations_for_platform(Platform.TELEGRAM)
            patch.setattr(dl, "_owner_alive", lambda *_: False)
            return await runner._redeliver_pending_obligations()

    def play(self, *script):
        for via, outcome in script:
            try:
                asyncio.run(self._step(via, outcome))
            except (Killed, asyncio.CancelledError):
                pass

    def copies(self):
        return sum(outcome in SHOWN for outcome, _content in self.adapter.sent)


def first(outcome):
    return "first", outcome


def running(outcome):
    """The retry timer, or the adapter's reconnect: both claim through the same sweep."""
    return "running", outcome


def boot(outcome):
    return "boot", outcome


CASES = {
    # script -> copies the chat may hold, final state
    "delivered": ([first("ok")], 1, "delivered"),
    "died before the first send": ([("recorded", "")], 1, "delivered"),
    "never left, then landed": ([first("certain"), running("ok")], 1, "delivered"),
    "never leaves": ([first("certain"), *[running("certain")] * 3], 0, "abandoned"),
    "flood, nothing landed": ([first("flood")], 1, "delivered"),
    "timeout, then landed": ([first("timeout"), running("ok")], 2, "delivered"),
    "two timeouts": ([first("timeout"), running("timeout")], 2, "abandoned"),
    "two timeouts over a boot": ([first("timeout"), boot("timeout")], 2, "abandoned"),
    "two timeouts told only by text": ([first("timeout by text"), running("timeout by text")], 2, "abandoned"),
    "never left, two timeouts": ([first("certain"), running("timeout"), running("timeout")], 2, "abandoned"),
    "died before sending, two timeouts": ([("recorded", ""), boot("timeout"), running("timeout")], 2, "abandoned"),
    "timeout, never left, timeout": ([first("timeout"), running("certain"), running("timeout")], 2, "abandoned"),
    "timeout, never left twice, timeout at boot":
        ([first("timeout"), running("certain"), running("certain"), boot("timeout")], 2, "abandoned"),
    "killed twice": ([first("killed"), boot("killed")], 2, "abandoned"),
    "never left, killed, timeout": ([first("certain"), boot("killed"), boot("timeout")], 2, "abandoned"),
    "timeout, stopped in the resend": ([first("timeout"), running("stopped")], 2, "abandoned"),
    "timeout, stopped before the resend": ([first("timeout"), running("stopped before the send")], 2, "delivered"),
    "timeout, no adapter, timeout": ([first("timeout"), running("no adapter"), running("timeout")], 2, "abandoned"),
    "timeout, the resend raises": ([first("timeout"), running("raises")], 2, "abandoned"),
    "stream timed out, then the resend": ([("stream", "timeout"), running("timeout")], 2, "abandoned"),
    "a part landed twice": ([first("part landed"), running("part landed")], 2, "abandoned"),
    "refused for good": ([first("refused")], 0, "abandoned"),
    "timeout, refused for good": ([first("timeout"), running("refused")], 1, "abandoned"),
    "a copy that cannot be counted is not sent": ([first("timeout"), running("ledger busy")], 2, "delivered"),
}


@pytest.mark.parametrize("name", CASES)
def test_a_chat_gets_the_reply_and_at_most_one_marked_resend(chat, name):
    script, copies, state = CASES[name]
    chat.play(*script)
    chat.play(running("ok"), boot("ok"), boot("ok"))  # what is still owed goes out; what is settled stays quiet
    assert (chat.copies(), chat.rows("state")) == (copies, [(state,)])
    resends = [content for _outcome, content in chat.adapter.sent[1:]]
    assert all(content != TEXT and content.endswith(TEXT) for content in resends)


def test_a_boot_killed_in_one_send_leaves_the_other_replies_their_copy(chat):
    chat.play(first("killed"))
    chat.event.message_id = "q2"
    chat.play(first("killed"), boot("killed"))
    assert sorted(row[2] for row in chat.rows()) == [1, 2]
    chat.play(boot("ok"), boot("ok"))
    assert sorted(chat.rows("state")) == [("abandoned",), ("delivered",)]
    assert chat.copies() == 4


@pytest.mark.parametrize("state, attempts, copies", [
    ("pending", 0, 0), ("failed", 0, 0), ("failed", 1, 1), ("attempting", 0, 1), ("attempting", 1, 1)])
def test_a_row_of_an_older_build_counts_what_it_may_have_sent(chat, state, attempts, copies):
    chat.play(("recorded", ""))
    chat.execute("ALTER TABLE delivery_obligations DROP COLUMN possible_copies")
    chat.execute(f"UPDATE delivery_obligations SET state='{state}', attempts={attempts}")
    dl.mark_delivered("no such row")  # the ledger's first write migrates the table
    assert chat.rows() == [(state, attempts, copies)]
