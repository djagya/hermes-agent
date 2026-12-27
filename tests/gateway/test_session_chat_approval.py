"""Session chat streams surface approval requests keyed by run id (#58856), and an API turn nobody can
answer refuses its prompts at once."""
import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from gateway.platforms.api_server import APIServerAdapter, _SessionEventQueue
from gateway.session_api_turn import admit_api_turn, observe_api_turn


def test_session_stream_approval_keyed_by_run_id_and_enqueued():
    async def _go():
        host = APIServerAdapter.__new__(APIServerAdapter)
        host._run_approval_sessions = {}
        events = _SessionEventQueue("sess-1", "run_1")
        notify = host._register_session_stream_approval("run_1", events, "msg_1")
        assert host._run_approval_sessions == {"run_1": "run_1"}
        with patch.object(host, "_set_run_status") as set_status:
            await asyncio.to_thread(notify, {"command": "rm -rf /", "description": "dangerous"})
        assert set_status.call_args.args == ("run_1", "waiting_for_approval")
        name, event = await asyncio.wait_for(events.queue.get(), 2)
        assert name == "approval.request"
        assert event["run_id"] == "run_1" and event["message_id"] == "msg_1"
        assert "once" in event["choices"] and "deny" in event["choices"]
    asyncio.run(_go())


APPROVAL = {'request_id': 'ap-1', 'command': '<write to AGENTS.md>'}


def _on_turn(owner, api, body, seen):
    """Run ``body(turn)`` on a real TurnRunner inside the admitted turn's execution, as the drain runs it."""
    from gateway.run_turn_runner import TurnRunner

    async def handle(event):
        from gateway.session_results import execution_result
        ctx = SimpleNamespace(source=event.source, session_id=event.source.chat_id, session_key='',
                              _status_adapter=api, _status_chat_id=event.source.chat_id,
                              _status_thread_metadata=None, _loop_for_step=None, stream_consumer_holder=[None])
        seen['value'] = await body(TurnRunner(owner.runner, ctx))
        execution_result.get()['result'] = {'final_response': 'ok'}
        return 'ok'
    owner.runner._handle_message = handle


def _pending(owner, turn):
    # The table itself: ``snapshot`` would drop a prompt no tool is waiting on, as here.
    return list(owner.sessions[turn._approval_owner[1]].controls.pending)


@pytest.mark.asyncio
async def test_session_chat_with_nobody_to_answer_refuses_approval_and_clarify_at_once(api, owner, monkeypatch):
    """POST /api/sessions/{id}/chat has no route to answer a prompt: with no approving viewer attached,
    an approval and a clarify question are refused at once instead of waiting out their timeout."""
    from approval import clarify_gateway
    from gateway.run_turn_runner import _ExecApprovalDeclined
    from gateway.run_turn_runner_clarify_delivery import UNDELIVERED_NO_SURFACE
    from gateway.session_contract import SessionActor
    from persistence.conversation.sessions import NewSession
    monkeypatch.setattr(clarify_gateway, 'get_clarify_timeout', lambda: 0)  # broken code: no 5-minute wait here
    owner.persistence.sessions.create(NewSession(session_id='peer-dm', source='api_server'))

    async def body(turn):
        def ask():
            return asyncio.to_thread(turn._approval_notify_sync, dict(APPROVAL))

        with pytest.raises(_ExecApprovalDeclined):
            await ask()
        clarify = await asyncio.to_thread(turn._ask_clarify_question, 'Which one?', ['a', 'b'], False)
        subscribers = owner.sessions[turn._approval_owner[1]].subscribers
        subscribers['reader'] = SessionActor('viewer', 'default', frozenset({'session:read'}), 'ws-1')
        with pytest.raises(_ExecApprovalDeclined):  # a viewer that only reads leaves the turn alone
            await ask()
        refused = _pending(owner, turn)
        subscribers['reader'] = SessionActor(
            'viewer', 'default', frozenset({'session:read', 'session:approve', 'session:respond'}), 'ws-1')
        await ask()
        return clarify, refused, _pending(owner, turn)
    seen = {}
    _on_turn(owner, api, body, seen)
    app = web.Application()
    app.router.add_post('/api/sessions/{session_id}/chat', api._handle_session_chat)
    async with TestClient(TestServer(app)) as client:
        response = await asyncio.wait_for(client.post('/api/sessions/peer-dm/chat', json={'message': 'hi'}), 10)
        assert response.status == 200, await response.text()
    clarify, refused, answerable = seen['value']
    assert clarify == (UNDELIVERED_NO_SURFACE, False)
    assert refused == []
    assert answerable == ['ap-1']


@pytest.mark.asyncio
async def test_run_approval_still_waits_and_is_answered_by_respond_run(api, owner):
    """A /v1/runs admission has no attached viewer either, but its client answers by polling
    POST /v1/runs/{id}/approval: the prompt registers, the run reports waiting_for_approval,
    and respond_run answers it."""
    from gateway.platforms.api_server_authority_runs import respond_run, run_projection
    admitted = admit_api_turn(api, session_id='run-session', request_id='run_poll', user_message='hello',
                              conversation_history=[], durable_approvals=True)

    async def body(turn):
        await asyncio.to_thread(turn._approval_notify_sync, dict(APPROVAL))
        answers = []
        owner.sessions[admitted[1].session_id].controls.remote_responders['ap-1'] = lambda *a: answers.append(a)
        status = run_projection(api, 'run_poll')['status']
        answered = await respond_run(api, 'run_poll', {'request_id': 'ap-1', 'choice': 'once',
                                                       'execution_generation': turn._approval_owner[2]},
                                     kind='approval')
        return status, answered['status'], answers
    seen = {}
    _on_turn(owner, api, body, seen)
    await asyncio.wait_for(observe_api_turn(admitted), timeout=10)
    assert seen['value'] == ('waiting_for_approval', 'resolved', [('approval', 'ap-1', 'once')])
