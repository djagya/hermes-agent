"""Plugin display text travels through the real approval bridge, never tool args."""

import asyncio
import html
from types import SimpleNamespace

import pytest

# Bootstrap the gateway before the per-test home-I/O guard is installed.
import gateway.run
from gateway.config import PlatformConfig
from plugins.platforms.telegram.adapter import TelegramAdapter
from gateway.platforms.base import SendResult
from gateway.run_turn_runner import TurnRunner
from hermes_cli.plugins import _dispatch_pre_tool_call_hooks
from tools import approval, approval_context


@pytest.fixture(autouse=True)
def approval_bridge(monkeypatch):
    monkeypatch.setattr(approval, "get_current_session_key", lambda default="default": "preview-test")
    monkeypatch.setattr(approval_context, "get_current_session_key", lambda default="default": "preview-test")
    monkeypatch.setattr(approval, "is_approved", lambda sk, pk: False)
    monkeypatch.setattr(approval, "is_current_session_yolo_enabled", lambda: False)
    monkeypatch.setattr(approval, "_YOLO_MODE_FROZEN", False)
    monkeypatch.setattr(approval, "_is_interactive_cli", lambda: False)
    monkeypatch.setattr(approval, "_is_gateway_approval_context", lambda: True)
    monkeypatch.setattr(approval_context, "_is_gateway_approval_context", lambda: True)
    monkeypatch.setattr(approval_context, "_get_approval_mode", lambda: "manual")
    monkeypatch.setattr("tools.terminal_tool._get_approval_callback", lambda: None)
    yield
    approval.unregister_gateway_notify("preview-test")


@pytest.mark.parametrize("choice", ["once", "deny"])
def test_hook_preview_reaches_gateway_card_without_changing_args(monkeypatch, choice):
    preview = 'To: reader@example.com\nSubject: Review\n\nHello <reader> & team.\n```\n</pre><b>not markup</b>\n```\nGoodbye.'
    args = {"command": "send-mail --draft synthetic"}
    monkeypatch.setattr(
        "hermes_cli.plugins.invoke_hook",
        lambda hook_name, **kwargs: ([{
            "action": "approve", "message": "Review outbound mail", "rule_key": "mail:synthetic",
            "approval_preview": preview,
        }] if hook_name == "pre_tool_call" else []),
    )
    adapter = TelegramAdapter(PlatformConfig(enabled=True))
    prompts = []

    async def capture(prompt):
        prompts.append(prompt)
        return SendResult(success=True, message_id="synthetic-card")

    monkeypatch.setattr(adapter, "_send_exec_approval_prompt", capture)
    monkeypatch.setattr(adapter, "pause_typing_for_chat", lambda chat: None)
    runner = object.__new__(TurnRunner)
    runner._ctx = SimpleNamespace(
        _status_adapter=adapter, _status_chat_id="synthetic-chat", _status_thread_metadata={},
        session_key="preview-test", source=SimpleNamespace(chat_id="synthetic-chat", platform="telegram"))
    runner._close_native_stream_boundary = lambda why: None

    def schedule(coro, label):
        from concurrent.futures import Future
        future = Future()
        future.set_result(asyncio.run(coro))
        return future

    runner._schedule = schedule
    notified = []

    def notify(data):
        notified.append(data)
        runner._approval_notify_sync(data)
        assert approval.resolve_gateway_approval("preview-test", choice, request_id=data["request_id"]) == 1

    approval.register_gateway_notify("preview-test", notify)
    blocked, modified = _dispatch_pre_tool_call_hooks("terminal", args)
    assert (blocked is None) == (choice == "once")
    assert modified is None and args == {"command": "send-mail --draft synthetic"}
    assert notified[0]["command"] == preview
    assert notified[0]["pattern_key"] == "plugin_rule:mail:synthetic"
    assert len(prompts) == 1
    assert f"<pre>{html.escape(preview)}</pre>" in prompts[0].text
    assert "</pre><b>not markup</b>" not in prompts[0].text


@pytest.mark.parametrize("fallback", [False, True])
def test_long_plugin_preview_refuses_instead_of_arming_truncated_card(monkeypatch, fallback):
    """The native notify-failure path leaves no card or pending approval."""
    adapter = TelegramAdapter(PlatformConfig(enabled=True))
    runner = object.__new__(TurnRunner)
    runner._ctx = SimpleNamespace(_status_adapter=adapter, _status_chat_id="synthetic-chat")
    runner._close_native_stream_boundary = lambda why: None
    monkeypatch.setattr(adapter, "pause_typing_for_chat", lambda chat: None)
    runner._schedule = lambda *a, **k: pytest.fail("must refuse before scheduling any send")
    if fallback:
        monkeypatch.setattr("gateway.run_turn_runner._renders_exec_approval_buttons", lambda cls: False)
    # Raw length fits Telegram; HTML expansion does not. Text fallback has a smaller cap.
    preview = "&" * (300 if fallback else 1000)
    errors = []

    def notify(data):
        from gateway.run_turn_runner import _ExecApprovalDeclined
        try:
            runner._approval_notify_sync(data)
        except _ExecApprovalDeclined as exc:
            errors.append(str(exc))
            raise

    approval.register_gateway_notify("preview-test", notify)
    result = approval.request_tool_approval("terminal", "Review mail", approval_preview=preview)
    assert result["approved"] is False
    assert len(errors) == 1 and "budget" in errors[0]
    assert approval.resolve_gateway_approval("preview-test", "once") == 0
