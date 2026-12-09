"""Approval preview is optional and cannot displace plugin vetoes."""

import pytest

from hermes_cli.plugins import resolve_pre_tool_block


@pytest.mark.parametrize("extra", [{}, {"approval_preview": None}, {"approval_preview": 42},
                                  {"approval_preview": {}}, {"approval_preview": " \n"}])
def test_legacy_or_invalid_preview_keeps_legacy_gate_signature(monkeypatch, extra):
    monkeypatch.setattr("hermes_cli.plugins.invoke_hook", lambda *a, **k: [
        {"action": "approve", "message": "Review mail", "rule_key": "mail:one", **extra}])
    calls = []

    def legacy_gate(tool_name, reason, *, rule_key):
        calls.append((tool_name, reason, rule_key))
        return {"approved": True}

    monkeypatch.setattr("tools.approval.request_tool_approval", legacy_gate)
    assert resolve_pre_tool_block("terminal", {"command": "synthetic-send"}) is None
    assert calls == [("terminal", "Review mail", "mail:one")]


def test_preview_does_not_override_later_veto(monkeypatch):
    monkeypatch.setattr("hermes_cli.plugins.invoke_hook", lambda *a, **k: [
        {"action": "approve", "approval_preview": "Entire body"},
        {"action": "block", "message": "No outbound mail"},
    ])
    monkeypatch.setattr("tools.approval.request_tool_approval", lambda *a, **k: pytest.fail("veto must win"))
    assert resolve_pre_tool_block("terminal", {}) == "No outbound mail"
