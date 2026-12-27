"""dlz: v0.23.1's approval actor model next to the fork's owner-only card-fill approval and fail-closed albums.

- Upstream binds an exec approval to the turn's actor (queued follow-ups, steers, mixed-sender turns with
  no single actor) and lets ``approvals.approvers`` narrow who answers. A card fill stays bound to
  ``approvals.payment_approver`` whatever that actor is: only the owner's own ``pa:`` press approves it,
  and no other surface (typed ``/approve`` ids, any platform's card tap with an actor) can, even when
  the actor check passes or names nobody. ``test_non_owner_tap_cannot_approve_payment_on_any_resolver_path``
  is the table of every path into the resolver.
- A ``_require_native_media_group`` set never falls back to loose photos on upstream's album sender.
"""

import os
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from tests.gateway.test_approval_requester_binding import DEFAULT, write_approvers
from approval import gate as approval

SESSION = "agent:main:telegram:group:-1001:5"
OWNER_ID = "111"
OWNER = f"telegram:{OWNER_ID}"


@pytest.fixture(autouse=True)
def _clean():
    approval._gateway_queues.clear()
    yield
    approval._gateway_queues.clear()


def _queue(data, actor_id, actor_name=""):
    """Enqueue an approval raised inside a turn whose actor is *actor_id* (``""``: mixed senders)."""
    from gateway.session_context import clear_session_vars, set_session_vars
    from approval.gateway_wait import _ApprovalEntry

    tokens = set_session_vars(platform="telegram", user_id=actor_id or "bob", user_name=actor_name, session_key=SESSION,
                              chat_type="group", actor_id=actor_id, actor_name=actor_name)
    try:
        entry = _ApprovalEntry(data)
    finally:
        clear_session_vars(tokens)
    entry.card_deny_only = True  # as ``_await_gateway_decision`` publishes every request
    with approval._lock:
        approval._gateway_queues.setdefault(SESSION, []).append(entry)
    return entry


@pytest.mark.parametrize("approvers", [DEFAULT, []])
@pytest.mark.parametrize("actor", ["bob", OWNER_ID, ""])  # another member, the owner, no single actor
def test_card_fill_is_bound_to_the_owner_whatever_the_turn_actor(approvers, actor):
    from gateway.approval_actor import answerable_request_ids

    write_approvers(approvers)
    entry = _queue({"command": "fill", "exact_request": True, "approver": OWNER}, actor)
    rid = entry.data["request_id"]
    # Any platform's card tap carrying a clicker (the requester, the owner by id, an admin): never approves.
    for clicker in ("bob", OWNER_ID):
        assert approval.resolve_gateway_approval_card(SESSION, "once", rid, actor_id=clicker, admin_ids=(clicker,)) == 0
    # Typed /approve resolves exactly the ids the actor check returned: still nothing.
    ids, _ = answerable_request_ids(SESSION, OWNER_ID, admin_ids=(OWNER_ID,), resolve_all=True)
    assert sum(approval.resolve_gateway_approval(SESSION, "always", request_id=i) for i in ids) == 0
    assert entry.result is None and approval.has_blocking_approval(SESSION)
    # Only the owner's own payment-card press (``pa:`` -> resolve_gateway_approval with the principal).
    assert approval.resolve_gateway_approval(SESSION, "once", request_id=rid, approver="telegram:222") == 0
    assert approval.resolve_gateway_approval(SESSION, "once", request_id=rid, approver=OWNER) == 1
    assert entry.result == "once"


def _make_adapter():
    from tests.gateway.test_telegram_approval_buttons import _make_adapter as make
    return make()


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["timeout", "split"])
async def test_a_required_native_album_never_falls_back_to_loose_photos(tmp_path, outcome):
    from telegram.error import TimedOut

    photos = []
    for i in range(2):
        path = tmp_path / f"p{i}.png"
        path.write_bytes(b"png")
        photos.append((path.resolve().as_uri(), ""))
    adapter = _make_adapter()
    receipts = [SimpleNamespace(media_group_id="g1"), SimpleNamespace(media_group_id="g2")]
    adapter._bot.send_media_group = AsyncMock(side_effect=TimedOut("t") if outcome == "timeout" else None,
                                              return_value=receipts)
    adapter.send_image_file = AsyncMock()
    adapter.send_image = AsyncMock()
    with patch.object(adapter, "_compress_image_to_jpeg", return_value=None):
        result = await adapter.send_multiple_images("1", photos, metadata={"_require_native_media_group": True})
        assert not result.success
        assert adapter._bot.send_media_group.await_count == 1
        adapter.send_image_file.assert_not_awaited()
        adapter.send_image.assert_not_awaited()
        # Control: without the mark the same refusal-free split album is upstream's success.
        adapter._bot.send_media_group = AsyncMock(return_value=receipts)
        assert (await adapter.send_multiple_images("1", photos)).success
    assert os.path.exists(photos[0][0][7:])


@pytest.mark.asyncio
@pytest.mark.parametrize("presser", ["222", OWNER_ID])
async def test_a_payment_card_tap_on_an_expired_query_never_raises(monkeypatch, presser):
    """Telegram refusing the answer of an expired query must not escape the ``pa:`` handler: a stranger's
    press still leaves the card pending, the owner's press still settles it and drops the buttons."""
    from telegram.error import BadRequest

    monkeypatch.setenv("TELEGRAM_ALLOWED_USERS", f"{OWNER_ID},222")
    entry = _queue({"command": "fill", "exact_request": True, "approver": OWNER}, "bob")
    adapter = _make_adapter()
    adapter._arm_payment_card("p1", SimpleNamespace(chat_id=int(OWNER_ID), message_id=9), chat_id=OWNER_ID,
                              session_key=SESSION, request_id=entry.data["request_id"], approver=OWNER, text="card",
                              approved="Approved")
    query = AsyncMock(data="pa:once:p1")
    query.message = SimpleNamespace(chat_id=int(OWNER_ID), message_id=9, message_thread_id=None, text_html="card",
                                    chat=SimpleNamespace(type="private"))
    query.from_user = SimpleNamespace(id=int(presser), first_name="U")
    query.answer.side_effect = BadRequest("Query is too old and response timeout expired or query id is invalid")
    await adapter._handle_callback_query(MagicMock(callback_query=query), MagicMock())
    if presser == OWNER_ID:
        assert entry.result == "once" and "p1" not in adapter._payment_cards
        query.edit_message_text.assert_awaited()
    else:
        assert entry.result is None and "p1" in adapter._payment_cards


def _tap(data, presser):
    query = AsyncMock(data=data)
    query.message = SimpleNamespace(chat_id=int(OWNER_ID), message_id=9, message_thread_id=None, text_html="card",
                                    chat=SimpleNamespace(type="private"))
    query.from_user = SimpleNamespace(id=int(presser), first_name="U")
    return MagicMock(callback_query=query)


async def _stranger_taps_the_payment_card(rid, choice):
    adapter = _make_adapter()
    adapter._arm_payment_card("p1", SimpleNamespace(chat_id=int(OWNER_ID), message_id=9), chat_id=OWNER_ID,
                              session_key=SESSION, request_id=rid, approver=OWNER, text="card", approved="Approved")
    await adapter._handle_callback_query(_tap(f"pa:{choice}:p1", "222"), MagicMock())


async def _command_card_button(rid, choice):
    """The owner's own tap, but on an ordinary command card pointing at the payment."""
    approval.restrict_gateway_approval_card_to_deny(SESSION, rid, False)
    adapter = _make_adapter()
    adapter._approval_state[1], adapter._approval_request_ids[1] = SESSION, rid
    await adapter._handle_callback_query(_tap(f"ea:{choice}:1", OWNER_ID), MagicMock())


async def _any_platform_card(rid, choice):
    approval.restrict_gateway_approval_card_to_deny(SESSION, rid, False)
    approval.resolve_gateway_approval_card(SESSION, choice, rid, actor_id=OWNER_ID, admin_ids=(OWNER_ID,))


async def _typed(choice, *args):
    from dataclasses import replace
    from tests.gateway.test_approve_deny_commands import _make_event, _make_runner

    runner = _make_runner()
    runner._session_key_for_source = lambda source: SESSION
    if choice == "deny":
        event, handler = _make_event(" ".join(("/deny", *args))), runner._handle_deny_command
    else:
        event = _make_event(" ".join(("/approve", *args, *([choice] if choice != "once" else []))))
        handler = runner._handle_approve_command
    event.source = replace(event.source, user_id=OWNER_ID)
    await handler(event)


async def _typed_approve(rid, choice):
    await _typed(choice)


async def _typed_approve_all(rid, choice):
    await _typed(choice, "all")


async def _api(choice, **body):
    from aiohttp.test_utils import TestClient, TestServer
    from tests.gateway.test_api_server_runs import _claim_run, _create_runs_app, _make_adapter as make_api

    adapter = make_api()
    _claim_run(adapter, "run-1")
    adapter._set_run_status("run-1", "running")
    adapter._run_approval_sessions["run-1"] = SESSION
    async with TestClient(TestServer(_create_runs_app(adapter))) as client:
        reply = await client.post("/v1/runs/run-1/approval", json={"choice": choice, **body})
        assert reply.status == (200 if choice == "deny" else 409), await reply.text()


async def _api_one(rid, choice):
    await _api(choice, request_id=rid)


async def _api_all(rid, choice):
    await _api(choice, all=True)


async def _attached_viewer(rid, choice):
    from gateway.session_events import SessionEvents
    from gateway.session_pending_controls import PendingControls
    from persistence.core.errors import AuthorityRefusal

    controls = PendingControls(SessionEvents())
    controls.register("viewer", SESSION, 1, approval.list_gateway_approvals(SESSION)[0])
    try:
        controls.respond("viewer", 1, rid, {"choice": choice})
    except AuthorityRefusal:
        assert choice != "deny"


async def _tui(rid, choice, **params):
    from tui_gateway import server

    server._sessions["ui-1"] = {"session_key": SESSION, "history": []}
    try:
        server.handle_request({"id": "r", "method": "approval.respond", "params": {
            "session_id": "ui-1", "choice": choice, **(params or {"request_id": rid})}})
    finally:
        server._sessions.pop("ui-1")


async def _tui_all(rid, choice):
    await _tui(rid, choice, all=True)


async def _managed_worker(rid, choice):
    approval.resolve_gateway_approval(SESSION, choice, request_id=rid)


@pytest.mark.asyncio
@pytest.mark.parametrize("choice", ["once", "session", "always"])
@pytest.mark.parametrize("path, denies", [
    (_stranger_taps_the_payment_card, False),  # the payment card's own buttons are the owner's alone
    (_command_card_button, True),
    (_any_platform_card, True),
    (_typed_approve, True),
    (_typed_approve_all, True),
    (_api_one, True),
    (_api_all, True),
    (_attached_viewer, True),
    (_tui, True),
    (_tui_all, True),
    (_managed_worker, True),
])
async def test_non_owner_tap_cannot_approve_payment_on_any_resolver_path(monkeypatch, path, denies, choice):
    """Every way into the resolver but the owner's own payment-card press leaves the payment pending, even when
    the sender is the owner or the turn's own actor. The same path's deny then settles it: the path was real."""
    monkeypatch.setenv("TELEGRAM_ALLOWED_USERS", f"{OWNER_ID},222")
    entry = _queue({"command": "fill", "exact_request": True, "approver": OWNER}, OWNER_ID)
    rid = entry.data["request_id"]
    await path(rid, choice)
    assert entry.result is None and approval.has_blocking_approval(SESSION)
    await path(rid, "deny")
    assert entry.result == ("deny" if denies else None)
