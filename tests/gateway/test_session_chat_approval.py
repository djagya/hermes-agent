"""Session chat surfaces approval requests to its stream, and refuses ones nobody can answer."""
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


def _viewer(*capabilities):
    from gateway.session_contract import SessionActor
    return SessionActor('viewer', 'default', frozenset(capabilities), 'ws-1')


def _turn(owner, api, event):
    """The real TurnRunner for the executing API admission (its ``__init__`` reads the admission)."""
    from gateway.run_turn_runner import TurnRunner
    ctx = SimpleNamespace(source=event.source, session_id=event.source.chat_id, session_key='',
                          _status_adapter=api, _status_chat_id=event.source.chat_id,
                          _status_thread_metadata=None, _loop_for_step=None, stream_consumer_holder=[None])
    return TurnRunner(owner.runner, ctx)


def _on_turn(owner, api, body, seen):
    """Run ``body(turn)`` inside the admitted turn's execution, as the drain claims and runs it."""
    async def handle(event):
        from gateway.session_results import execution_result
        seen['value'] = await body(_turn(owner, api, event))
        execution_result.get()['result'] = {'final_response': 'ok'}
        return 'ok'
    owner.runner._handle_message = handle


@pytest.mark.asyncio
async def test_unattended_session_chat_refuses_approval_and_clarify_at_once(api, owner, monkeypatch):
    """POST /api/sessions/{id}/chat (peer dm) has no route to answer a prompt: with no viewer
    attached, approval and clarify are refused at once instead of waiting out their timeout."""
    from gateway.run_turn_runner import _ExecApprovalDeclined
    from gateway.run_turn_runner_clarify_delivery import UNDELIVERED_NO_SURFACE
    from tools import clarify_gateway
    monkeypatch.setattr(clarify_gateway, 'get_clarify_timeout', lambda: 0)  # old code: no 5-minute wait here
    owner.db.create_session('peer-dm', 'api_server')

    async def body(turn):
        with pytest.raises(_ExecApprovalDeclined):
            await asyncio.to_thread(turn._approval_notify_sync, {'request_id': 'ap-1', 'command': 'rm -rf x'})
        clarify = await asyncio.to_thread(turn._ask_clarify_question, 'Which one?', ['a', 'b'], False)
        _, session_id, generation = turn._approval_owner
        live = owner.sessions[session_id]
        pending = live.controls.snapshot(session_id, generation)
        # Only an attached viewer that may answer a prompt makes it reachable (session:approve for
        # approvals, session:respond for clarify); a read-only viewer still leaves the turn alone.
        live.subscribers['reader'] = _viewer('session:read')
        read_only = (turn._prompt_unreachable('session:approve'), turn._prompt_unreachable('session:respond'))
        live.subscribers['approver'] = _viewer('session:read', 'session:approve')
        approver = (turn._prompt_unreachable('session:approve'), turn._prompt_unreachable('session:respond'))
        return clarify, pending, (read_only, approver)
    seen = {}
    _on_turn(owner, api, body, seen)
    app = web.Application()
    app.router.add_post('/api/sessions/{session_id}/chat', api._handle_session_chat)
    async with TestClient(TestServer(app)) as client:
        response = await asyncio.wait_for(client.post('/api/sessions/peer-dm/chat', json={'message': 'hi'}), 10)
        assert response.status == 200, await response.text()
    clarify, pending, (read_only, approver) = seen['value']
    assert clarify == (UNDELIVERED_NO_SURFACE, False)
    assert pending == ()
    assert read_only == (True, True)
    assert approver == (False, True)


@pytest.mark.asyncio
async def test_run_approval_still_waits_and_is_answered_by_respond_run(api, owner):
    """A /v1/runs admission has no attached viewer either, but its client answers by polling
    POST /v1/runs/{id}/approval: the prompt registers, the run reports waiting_for_approval,
    and respond_run answers it."""
    from gateway.platforms.api_server_authority_runs import respond_run, run_projection
    admitted = admit_api_turn(api, session_id='run-session', request_id='run_poll', user_message='hello',
                              conversation_history=[])

    async def body(turn):
        await asyncio.to_thread(turn._approval_notify_sync, {'request_id': 'ap-run', 'command': 'rm -rf x'})
        live = owner.sessions[admitted[1].session_id]
        answers = []
        live.controls.remote_responders['ap-run'] = lambda *answer: answers.append(answer)
        status = run_projection(api, 'run_poll')['status']
        answered = await respond_run(api, 'run_poll', {'request_id': 'ap-run', 'choice': 'once',
                                                       'execution_generation': turn._approval_owner[2]},
                                     kind='approval')
        return status, answered, answers
    seen = {}
    _on_turn(owner, api, body, seen)
    await asyncio.wait_for(observe_api_turn(admitted), timeout=10)
    status, answered, answers = seen['value']
    assert status == 'waiting_for_approval'
    assert answered['status'] == 'resolved'
    assert answers == [('approval', 'ap-run', 'once')]
