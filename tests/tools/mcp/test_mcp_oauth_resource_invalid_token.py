"""A 401 from the MCP server that rejects the access token is answered with one refresh. Every other 401 is
left to the SDK, whose answer is a full sign-in; a background process cannot do that and says so."""

import asyncio

import pytest

pytest.importorskip("mcp.client.auth.oauth2")
from mcp.client.auth import OAuthTokenError

from tools.mcp.auth import OAuthNonInteractiveError
from tools.mcp.auth.coordinator import MCPRefreshError, get_manager
from tools.mcp.connection import sdk_httpx

http = sdk_httpx()
REFRESHED = ["mcp 1", "refresh 1", "mcp 2"]
SIGN_IN = ["mcp 1", "prm", "asm"]


@pytest.mark.asyncio
@pytest.mark.parametrize("challenge", [
    'Bearer error="invalid_token"',
    "bearer error=invalid_token",
    'Bearer realm="mcp", error="invalid_token", error_description="The access token expired"',
    # Todoist answers a rejected token without an error code.
    'Bearer resource_metadata="https://mcp.example/.well-known/oauth-protected-resource/mcp", scope="read"',
])
async def test_rejected_access_token_is_refreshed_once(signed_in, challenge):
    signed_in.save()
    signed_in.rejects, signed_in.challenge = {"1"}, challenge
    assert await signed_in.post() == 200
    assert signed_in.events == REFRESHED
    assert (signed_in.saved["access_token"], signed_in.saved["refresh_token"]) == ("SECRET-access-2", "SECRET-refresh-2")


@pytest.mark.asyncio
async def test_second_rejection_goes_to_the_caller(signed_in):
    signed_in.save()
    signed_in.rejects = {"1", "2"}
    assert await signed_in.post() == 401
    assert signed_in.events == REFRESHED


@pytest.mark.asyncio
@pytest.mark.parametrize("saved, challenge, events", [
    ({}, None, SIGN_IN),
    ({}, 'Bearer error="insufficient_scope", scope="write"', SIGN_IN),
    ({}, 'Basic realm="mcp"', SIGN_IN),
    ({"refresh": False}, 'Bearer error="invalid_token"', SIGN_IN),
    ({"issuer": "https://other.example"}, 'Bearer error="invalid_token"', SIGN_IN),
    ({"left": -5}, 'Bearer error="invalid_token"', ["refresh 1", "mcp 2", "prm", "asm"]),
], ids=["no challenge", "scope", "other scheme", "no refresh token", "refresh token of another issuer",
        "just refreshed"])
async def test_a_refresh_cannot_cure_it_so_a_sign_in_is_asked_for(signed_in, saved, challenge, events):
    signed_in.save(**saved)
    signed_in.rejects, signed_in.challenge = {"1", "2"}, challenge
    with pytest.raises(OAuthNonInteractiveError):
        await signed_in.post()
    assert signed_in.events == events


@pytest.mark.asyncio
@pytest.mark.parametrize("answer, error", [
    ((400, b'{"error": "invalid_grant"}'), OAuthTokenError),
    ((400, b'{"error": "invalid_client"}'), OAuthTokenError),
    ((400, b'{"error": "invalid_scope"}'), OAuthTokenError),
    ((500, b"down"), MCPRefreshError),
    (http.ReadError, http.ReadError),
    (asyncio.CancelledError, asyncio.CancelledError),
], ids=["invalid_grant", "invalid_client", "invalid_scope", "500", "dropped connection", "cancelled"])
async def test_failed_refresh_after_a_rejection_is_not_repeated(signed_in, answer, error):
    signed_in.save()
    signed_in.rejects, signed_in.token_answers = {"1"}, [answer]
    with pytest.raises(error):
        await signed_in.post()
    assert signed_in.events == ["mcp 1", "refresh 1"]
    assert signed_in.saved["refresh_token"] == "SECRET-refresh-1"


@pytest.mark.asyncio
async def test_pair_another_process_rotated_meanwhile_replaces_the_refresh(signed_in):
    signed_in.save()

    async def peer_rotates():
        signed_in.save(number=7)

    signed_in.before_answer["mcp 1"] = peer_rotates
    signed_in.rejects = {"1"}
    assert await signed_in.post() == 200
    assert signed_in.events == ["mcp 1", "mcp 7"]


@pytest.mark.asyncio
async def test_rejection_after_a_failed_early_refresh_asks_for_no_sign_in(signed_in):
    signed_in.save(left=40)
    signed_in.rejects, signed_in.token_answers = {"1"}, [(500, b"down")]
    with pytest.raises(MCPRefreshError):
        await signed_in.post()
    assert signed_in.events == ["refresh 1", "mcp 1"]
    assert get_manager().refresh_owed("srv")
    assert await signed_in.post() == 200  # the endpoint is back: the same grant works
    assert signed_in.events == ["refresh 1", "mcp 1", "mcp 1", "refresh 1", "mcp 2"]
