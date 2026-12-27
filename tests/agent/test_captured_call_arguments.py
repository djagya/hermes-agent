"""A tool call's arguments are stored once, in ``tool_calls``. The captured provider blocks keep only the call's
place in the turn, so whatever later happens to its id, no request can carry the arguments the model first wrote."""

import json
from types import SimpleNamespace as NS

import pytest

from agent.anthropic_message_convert import _convert_assistant_message
from agent.bedrock_adapter import convert_messages_to_converse, normalize_converse_response
from agent.chat_completion_helpers import build_assistant_message
from agent.message_sanitization import normalize_provider_tool_call_ids, uniquify_tool_call_ids
from agent.tool_call_batches import expand_local_tool_batches
from agent.transports.anthropic import AnthropicTransport
from agent.transports.bedrock import BedrockTransport
from run_agent import AIAgent
from tests.agent.test_bedrock_transport_replay import _FakeAgent

CODE = "042172"
ENTER = {"action": "enter_code", "code": CODE}
LOGIN = {"action": "login"}
MASKED = "«redacted-vault-secret»"


def _bedrock(calls):
    blocks = [{"reasoningContent": {"reasoningText": {"text": "x", "signature": "s"}}}]
    blocks += [{"toolUse": {"toolUseId": i, "name": name, "input": args}} for i, name, args in calls]
    return BedrockTransport().normalize_response(normalize_converse_response(
        {"output": {"message": {"role": "assistant", "content": blocks}}, "stopReason": "tool_use"}))


def _anthropic(calls):
    blocks = [NS(type="thinking", thinking="x", signature="s")]
    blocks += [NS(type="tool_use", id=i, name=name, input=args) for i, name, args in calls]
    return AnthropicTransport().normalize_response(NS(stop_reason="tool_use", content=blocks))


def _converse_calls(message):
    _system, messages = convert_messages_to_converse([{"role": "user", "content": "go"}, message])
    return [(b["toolUse"]["toolUseId"], b["toolUse"]["input"]) for b in messages[1]["content"] if "toolUse" in b]


def _anthropic_calls(message):
    return [(b["id"], b["input"]) for b in _convert_assistant_message(message)["content"] if b["type"] == "tool_use"]


ROUTES = {"bedrock": (_bedrock, _converse_calls), "anthropic": (_anthropic, _anthropic_calls),
          "anthropic-over-converse": (_anthropic, _converse_calls)}


def _taken(turn):
    uniquify_tool_call_ids(turn.tool_calls, taken={"call_0"})


def _provider_ids(turn):
    normalize_provider_tool_call_ids(turn.tool_calls)


def _one_id_for_all(turn):
    uniquify_tool_call_ids(turn.tool_calls)
    _deduplicate(turn)


def _deduplicate(turn):
    turn.tool_calls = AIAgent._deduplicate_tool_calls(turn.tool_calls)


def _expand(turn):
    turn.tool_calls = expand_local_tool_batches(turn.tool_calls, provider_data=turn.provider_data)


def _vault(*ids):
    return [(i, "browser_vault", ENTER) for i in ids]


BATCH = [("t1", "tool_call", {"calls": [{"name": "browser_vault", "arguments": args} for args in (LOGIN, ENTER)]})]


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize(("calls", "change", "sent"), [
    pytest.param(_vault("t1"), None, 1, id="plain"),
    pytest.param(_vault("call_0"), _taken, 1, id="id_reused_from_earlier_turn"),
    pytest.param([*_vault("chatcmpl-tool-a"), ("chatcmpl-tool-b", "browser_vault", LOGIN)], _provider_ids, 2,
                 id="provider_ids_normalized"),
    pytest.param(_vault("t1", "t2"), _deduplicate, 1, id="duplicate_call_dropped"),
    pytest.param(_vault("t1", "t1"), _one_id_for_all, 1, id="duplicate_call_with_the_same_id"),
    pytest.param(_vault(""), None, 1, id="blank_id"),
    pytest.param(_vault(" t1 "), None, 1, id="padded_id"),
    pytest.param(BATCH, _expand, 2, id="bridged_batch_expanded"),
])
def test_only_the_stored_arguments_are_replayed(route, calls, change, sent):
    capture, request_calls = ROUTES[route]
    turn = capture(calls)
    if change:
        change(turn)
    message = build_assistant_message(_FakeAgent(), turn, "tool_calls")

    assert CODE not in json.dumps(message)
    assert any(CODE in call.function.arguments for call in turn.tool_calls), "the tool still runs with the real code"
    replayed = request_calls(message)
    assert replayed == [(c["id"], json.loads(c["function"]["arguments"])) for c in message["tool_calls"]]
    assert len(replayed) == sent
    assert MASKED in json.dumps(replayed, ensure_ascii=False)


@pytest.mark.parametrize("route", ROUTES)
def test_a_call_pruned_from_history_is_not_replayed(route):
    capture, request_calls = ROUTES[route]
    message = build_assistant_message(_FakeAgent(), capture(_vault("t1")), "tool_calls")
    del message["tool_calls"]
    assert request_calls(message) == []


@pytest.mark.parametrize("route", ROUTES)
def test_merged_turns_replay_the_calls_of_both(route):
    from agent.agent_runtime_helpers import _merge_consecutive_assistants

    capture, request_calls = ROUTES[route]
    turns = [build_assistant_message(_FakeAgent(), capture([(i, "browser_vault", args)]), "tool_calls")
             for i, args in (("t1", ENTER), ("t2", LOGIN))]
    (merged,), _repairs = _merge_consecutive_assistants(turns)
    assert request_calls(merged) == [("t1", {"action": "enter_code", "code": MASKED}), ("t2", LOGIN)]


@pytest.mark.parametrize("repeated", [False, True])
def test_signed_blocks_keep_their_order(repeated):
    """The reason the captured blocks exist: a rebuilt turn would move the second signed block ahead of the first call."""
    signed = [NS(type="thinking", thinking=t, signature=t) for t in ("one", "two")]
    tools = [NS(type="tool_use", id=i, name=n, input={"n": 1}) for i, n in (("t1", "a"), ("t2", "b"), ("t3", "b"))]
    content = [signed[0], tools[0], signed[1], tools[1], *tools[2:][:repeated]]
    turn = AnthropicTransport().normalize_response(NS(stop_reason="tool_use", content=content))
    _deduplicate(turn)
    message = build_assistant_message(_FakeAgent(), turn, "tool_calls")
    sent = [b.get("signature") or b.get("id") for b in _convert_assistant_message(message)["content"]]
    assert sent == ["one", "t1", "two", "t2"]


@pytest.mark.parametrize(("content", "still_signed"), [
    pytest.param(["one", "t1", "two", "t2", "t2", "three", "t3"], False, id="removed_before_a_signed_block"),
    pytest.param(["one", "t1", "two", "t2", "t2"], True, id="removed_after_the_last_signed_block"),
])
def test_thinking_signed_after_a_removed_call_is_not_replayed_as_signed(content, still_signed):
    """A signature covers what stood before it. The provider refuses a signed block whose earlier call is gone."""
    from agent.anthropic_message_convert import _manage_thinking_signatures

    blocks = [NS(type="tool_use", id=f"{b}-{i}", name=b, input={}) if b.startswith("t") and b[1:].isdigit()
              else NS(type="thinking", thinking=b, signature=b) for i, b in enumerate(content)]
    turn = AnthropicTransport().normalize_response(NS(stop_reason="tool_use", content=blocks))
    _deduplicate(turn)
    sent = _convert_assistant_message(build_assistant_message(_FakeAgent(), turn, "tool_calls"))
    _manage_thinking_signatures([sent], None, "claude-opus-5")
    assert any(b.get("signature") for b in sent["content"]) is still_signed
