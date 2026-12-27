"""Voice notes that arrive while a turn runs, from the Telegram handlers to the model's input.

Real adapter, runner, session authority and turn; only the SDK objects, the transcriber and the model
are stand-ins. Each clip is transcribed once, echoed once and reaches the model once, in the order the
chat sent it, and neither the interrupt nor the finished turn's answer waits for a transcription.
"""
import asyncio
import threading
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from gateway.config import GatewayConfig, Platform, PlatformConfig
from gateway.run import GatewayRunner
from gateway.session_authority import initialize_session_authority
from persistence_assembly import close_stores_under
from tests.gateway.test_telegram_documents import _make_file_obj, _make_message
from tests.gateway.test_telegram_rich_messages import _make_adapter
from tests.waiting import async_wait_until


class _Model:
    """The external model: the first turn runs until it is interrupted or the test releases it."""

    def __init__(self):
        self.inputs, self.interrupts = [], []
        self.started, self.release = threading.Event(), threading.Event()

    def agent(self, **_kwargs):
        return _Agent(self)


class _Agent:
    tools: list = []
    model, provider = "fixture-model", "openai"
    _supports_active_turn_redirect = False

    def __init__(self, control):
        self.control, self.is_interrupted, self._interrupt_message = control, False, None

    def interrupt(self, message=None, **_kwargs):
        self.is_interrupted, self._interrupt_message = True, message
        self.control.interrupts.append(message)
        self.control.release.set()
        return True

    def get_activity_summary(self):
        return {}

    def run_conversation(self, message, conversation_history=None, **_kwargs):
        control, number = self.control, len(self.control.inputs) + 1
        control.inputs.append(message)
        if number == 1:
            control.started.set()
            assert control.release.wait(15), "the test did not end the first turn"
        interrupted, self.is_interrupted = self.is_interrupted, False
        return {"final_response": "" if interrupted else f"answer {number}", "messages": [], "api_calls": 1,
                "interrupted": interrupted}


class _Transcriber:
    """``clip bytes -> words``; a clip in ``held`` waits for the test."""

    def __init__(self):
        self.calls, self.held, self.release = [], set(), threading.Event()

    def __call__(self, path, *_args, **_kwargs):
        clip = Path(path).read_bytes().removeprefix(b"OggS").decode()
        self.calls.append(clip)
        if clip in self.held:
            assert self.release.wait(15), "the test did not release the transcription"
        return {"success": True, "transcript": f"voice {clip}", "provider": "fixture"}


@asynccontextmanager
async def _chat(monkeypatch, tmp_path, mode):
    """A Telegram chat whose first turn is running; yields what the tests drive and read."""
    (tmp_path / "config.yaml").write_text(
        "model:\n  default: fixture-model\n  provider: openai\n"
        f"display:\n  busy_input_mode: {mode}\n  busy_text_mode: {mode}\n  tool_progress: off\n"
        "session_reset:\n  mode: none\n")
    for key, value in {"HERMES_HOME": str(tmp_path), "TELEGRAM_ALLOWED_USERS": "1", "TELEGRAM_HOME_CHANNEL": "1",
                       "HERMES_GATEWAY_BUSY_ACK_ENABLED": "false", "HERMES_GATEWAY_NOTIFY_INTERVAL": "0"}.items():
        monkeypatch.setenv(key, value)
    model, stt = _Model(), _Transcriber()
    monkeypatch.setattr("gateway.run._hermes_home", tmp_path)
    monkeypatch.setattr("gateway.run._resolve_runtime_agent_kwargs", lambda **_kwargs: {"api_key": "fixture"})
    monkeypatch.setattr("run_agent.AIAgent", model.agent)
    monkeypatch.setattr("speech.transcription.transcriber.transcribe_audio", stt)
    runner = GatewayRunner(GatewayConfig(
        platforms={Platform.TELEGRAM: PlatformConfig(enabled=True, token="t")}, sessions_dir=tmp_path / "sessions",
        stt_echo_transcripts=True))
    monkeypatch.setattr(runner, "_effective_busy_input_mode", lambda _source: mode)
    monkeypatch.setattr(runner, "_effective_busy_text_mode", lambda _source: mode)
    monkeypatch.setattr(runner, "_hm_in_telegram_grace", lambda *_args: False)
    adapter = _make_adapter()
    adapter.gateway_runner, runner.adapters = runner, {Platform.TELEGRAM: adapter}
    authority = await initialize_session_authority(runner, profile_id="default", instance_id="voice")
    runner._wire_adapter_handlers(adapter)
    sent, numbers = [], iter(range(1, 99))

    async def send_message(**kwargs):
        sent.append(kwargs["text"])
        return SimpleNamespace(message_id=900 + len(sent))
    monkeypatch.setattr(adapter, "_chat_outbound_slot_remaining", lambda _chat_id: 0.0)
    adapter._bot.username, adapter._bot.id = "fixture_bot", 999
    adapter._bot.send_message = AsyncMock(side_effect=send_message)

    async def deliver(text=None, clip=None):
        msg = _make_message(caption=text if clip else None)
        msg.message_id, msg.reply_to_message, msg.text = next(numbers), None, None if clip else text
        msg.from_user.id, msg.from_user.is_bot, msg.chat.id = 1, False, 1
        msg.date, msg.edit_date = datetime(2026, 1, 1, tzinfo=timezone.utc), None
        update = SimpleNamespace(update_id=msg.message_id, message=msg, effective_message=msg, channel_post=None,
                                 business_message=None, edited_business_message=None)
        if clip is None:
            return await adapter._handle_text_message(update, MagicMock())
        voice = _make_file_obj(b"OggS" + clip.encode())
        voice.file_path = "voice/note.ogg"
        msg.voice = MagicMock(file_size=5, duration=1, mime_type="audio/ogg")
        msg.voice.get_file = AsyncMock(return_value=voice)
        await adapter._handle_media_message(update, MagicMock())
    try:
        await deliver("first task")
        await async_wait_until(lambda: any(isinstance(agent, _Agent) for _, agent in runner._running_agent_items())
                               and model.started.is_set(), what="the first turn running")
        yield SimpleNamespace(deliver=deliver, model=model, stt=stt, sent=sent, adapter=adapter)
        await async_wait_until(lambda: not adapter._background_tasks, what="every reply delivered")
    finally:
        model.release.set()
        stt.release.set()
        await asyncio.gather(*adapter._background_tasks, return_exceptions=True)
        close_stores_under(authority.persistence.scope.profile_dir)


def _words(chat):
    """What each turn's input says, without the line that names the clip's file."""
    return ["\n".join(line for line in text.splitlines() if line and not line.startswith("[User sent audio"))
            for text in chat.model.inputs]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["interrupt", "queue"])
async def test_followups_run_in_the_order_sent_with_each_clip_transcribed_once(monkeypatch, tmp_path, mode):
    async with _chat(monkeypatch, tmp_path, mode) as chat:
        chat.stt.held.add("A")  # everything after A arrives while A is still being transcribed
        await chat.deliver("typed first")
        await async_wait_until(lambda: not chat.adapter._pending_text_batches, what="the text dispatched")
        await chat.deliver(clip="A")
        await chat.deliver(clip="B")
        chat.model.release.set()
        chat.stt.release.set()
        await async_wait_until(lambda: len(chat.model.inputs) == 4, what="four turns")
    assert _words(chat) == ["first task", "typed first", '"voice A"', '"voice B"']
    assert Counter(chat.stt.calls) == {"A": 1, "B": 1}
    assert [text for text in chat.sent if text.startswith("🎙️")] == ['🎙️ "voice A"', '🎙️ "voice B"']


@pytest.mark.asyncio
@pytest.mark.parametrize("caption", [None, "/milk and eggs"], ids=["bare", "slash caption"])
async def test_the_finished_answer_does_not_wait_for_a_queued_clip(monkeypatch, tmp_path, caption):
    """A caption that starts like a command takes the adapter's pending slot instead of the shared queue."""
    async with _chat(monkeypatch, tmp_path, "queue") as chat:
        chat.stt.held.add("A")
        await chat.deliver(caption, clip="A")
        chat.model.release.set()
        await async_wait_until(lambda: chat.stt.calls, what="the clip reached the transcriber")
        await async_wait_until(lambda: "answer 1" in chat.sent, timeout=3, what="the answer during the transcription")
        chat.stt.release.set()
        await async_wait_until(lambda: len(chat.model.inputs) == 2, what="the clip's turn")
    assert _words(chat) == ["first task", "\n".join(filter(None, ['"voice A"', caption]))]
    assert chat.stt.calls == ["A"]
    assert chat.sent == ["answer 1", '🎙️ "voice A"', "answer 2"]


@pytest.mark.asyncio
async def test_a_voice_note_interrupts_before_it_is_transcribed(monkeypatch, tmp_path):
    async with _chat(monkeypatch, tmp_path, "interrupt") as chat:
        chat.stt.held.add("A")
        # Nothing else ends the first turn, and the handler itself waits for the interrupt.
        await asyncio.wait_for(chat.deliver(clip="A"), timeout=3)
        await async_wait_until(lambda: chat.stt.calls, what="the clip's own turn")
        assert len(chat.model.interrupts) == 1 and "voice A" not in chat.model.interrupts[0]
        chat.stt.release.set()
        await async_wait_until(lambda: len(chat.model.inputs) == 2, what="the clip's words")
    assert _words(chat) == ["first task", '"voice A"']


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["interrupt", "queue"])
async def test_a_voice_note_sent_right_after_a_text_joins_its_turn(monkeypatch, tmp_path, mode):
    """The text is still in Telegram's batch when the voice note arrives: one turn holds both."""
    async with _chat(monkeypatch, tmp_path, mode) as chat:
        await chat.deliver("typed first")
        assert chat.adapter._pending_text_batches
        await chat.deliver(clip="A")
        chat.model.release.set()
        await async_wait_until(lambda: len(chat.model.inputs) == 2, what="the joined turn")
    assert _words(chat) == ["first task", '"voice A"\ntyped first']
    assert chat.stt.calls == ["A"]
