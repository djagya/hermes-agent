"""dlz: a permanent ``browser_exec`` grant also covers a turn nobody typed (a Kanban wake); nothing else does."""

import pytest

from approval import context as approval_context, gate
from gateway.config import Platform
from gateway.platforms.event import MessageEvent
from gateway.session import SessionSource
from gateway.session_context import clear_session_vars, set_session_vars


@pytest.mark.parametrize("tool, granted, runs", [
    ("browser_exec", ["browser_exec"], True),
    ("browser_exec", [], False),
    ("browser_exec", ["execute_code"], False),  # another tool's grant is not this one's
    ("execute_code", ["execute_code"], False),  # upstream: a grant never covers an unattended execute_code
    ("execute_code", ["browser_exec"], False),
])
def test_script_gate_honours_permanent_grant_when_unattended(monkeypatch, tool, granted, runs):
    monkeypatch.setattr(gate, "_YOLO_MODE_FROZEN", False)
    monkeypatch.setattr(approval_context, "_get_approval_mode", lambda: "manual")
    monkeypatch.setattr(approval_context, "_get_unattended_approval_mode", lambda: "deny")
    monkeypatch.setattr(gate, "_human_decision", lambda *a, **k: pytest.fail("asked in a turn nobody can answer"))
    for var in ("HERMES_CRON_SESSION", "HERMES_GATEWAY_SESSION", "HERMES_INTERACTIVE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HERMES_EXEC_ASK", "1")
    monkeypatch.setenv("HERMES_SESSION_KEY", "kanban-wake")
    monkeypatch.setenv("HERMES_SESSION_PLATFORM", "webhook")
    monkeypatch.setattr(gate, "_permanent_approved", set(granted))
    # A grant for this session only is not the permanent one.
    monkeypatch.setitem(gate._session_approved, "kanban-wake", {tool})

    result = gate.check_execute_code_guard("print(1)", "local", tool=tool)

    assert result["approved"] is runs
    if not runs:
        assert "approvals.unattended_mode" in result["message"]


@pytest.mark.parametrize("tool, runs", [("browser_exec", True), ("execute_code", False)])
def test_the_grant_covers_a_kanban_wake_in_a_chat(monkeypatch, tool, runs):
    for var in ("HERMES_CRON_SESSION", "HERMES_SINGLE_QUERY_SESSION", "HERMES_INTERACTIVE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HERMES_GATEWAY_SESSION", "1")
    monkeypatch.setenv("HERMES_EXEC_ASK", "1")
    monkeypatch.setattr(gate, "_YOLO_MODE_FROZEN", False)
    monkeypatch.setattr(approval_context, "_get_approval_mode", lambda: "manual")
    monkeypatch.setattr(gate, "_human_decision", lambda *a, **k: pytest.fail("asked in a turn nobody can answer"))
    monkeypatch.setattr(gate, "_permanent_approved", {tool})
    event = MessageEvent(text="wake", source=SessionSource(platform=Platform.TELEGRAM, chat_id="1"), internal=True)
    event.set_turn_origin("kanban_wake")
    tokens = set_session_vars(platform="telegram", chat_id="1", session_key="agent:main:telegram:dm:1", turn_event=event)
    try:
        assert gate.check_execute_code_guard("print(1)", "local", tool=tool)["approved"] is runs
    finally:
        clear_session_vars(tokens)
