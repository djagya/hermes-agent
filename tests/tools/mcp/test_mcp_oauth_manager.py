"""What the answer to a token refresh does to the saved sign-in: an outage leaves it alone, a refusal is an
authentication failure, and callers that need a refresh at the same time share one."""

import asyncio

import pytest

pytest.importorskip("mcp.client.auth.oauth2")
from mcp.client.auth import OAuthTokenError

from tools.mcp.auth.coordinator import MCPRefreshError
from tools.mcp.connection import sdk_httpx

http = sdk_httpx()
DOWN = b"<html>SECRET-refresh-1: try later</html>"


@pytest.mark.asyncio
@pytest.mark.parametrize("answers, error, waits", [
    ([(500, DOWN)], MCPRefreshError, []),
    ([(429, DOWN, {"retry-after": "600"})], MCPRefreshError, []),
    ([(429, DOWN, {"retry-after": "10"})] * 2, MCPRefreshError, [10.0]),
    ([(503, DOWN)] * 3, MCPRefreshError, [1.0, 2.0]),
    ([(418, DOWN)], MCPRefreshError, []),
    ([(400, b'{"error": "temporarily_unavailable"}')], MCPRefreshError, []),
    ([(400, b'["invalid_grant"]')], MCPRefreshError, []),
    ([(200, DOWN)], MCPRefreshError, []),
    ([http.ReadTimeout], http.ReadTimeout, []),
    ([http.ConnectError], http.ConnectError, []),
    ([http.RemoteProtocolError], http.RemoteProtocolError, []),
    ([asyncio.CancelledError], asyncio.CancelledError, []),
], ids=["500", "429 for too long", "429 past the deadline", "503 three times", "odd status", "transient OAuth error",
        "odd body", "unreadable 200", "timeout", "no connection", "dropped connection", "cancelled"])
async def test_outage_during_a_refresh_keeps_the_saved_sign_in(signed_in, answers, error, waits):
    signed_in.save(left=-5)
    signed_in.token_answers = list(answers)
    with pytest.raises(error):
        await signed_in.post()
    assert signed_in.events == ["refresh 1"] * len(answers)  # no sign-in was started
    assert signed_in.waits == waits
    assert (signed_in.saved["access_token"], signed_in.saved["refresh_token"]) == ("SECRET-access-1", "SECRET-refresh-1")

    signed_in.events.clear()
    assert await signed_in.post() == 200  # the endpoint is back: the same grant works
    assert signed_in.events == ["refresh 1", "mcp 2"]


@pytest.mark.asyncio
@pytest.mark.parametrize("answers, waits", [
    ([(502, DOWN)], [1.0]),
    ([(503, DOWN)] * 2, [1.0, 2.0]),
    ([(429, DOWN, {"retry-after": "2"})], [2.0]),
    ([(429, DOWN, {"retry-after": "Fri, 01 Jan 2027 12:00:07 GMT"})], [7.0]),
    ([(429, DOWN, {"retry-after": "soon"})], [1.0]),
], ids=["502", "503 twice", "429 with seconds", "429 with a date", "429 with nonsense"])
async def test_short_outage_is_waited_out(signed_in, answers, waits):
    signed_in.save(left=-5)
    signed_in.token_answers = list(answers)
    assert await signed_in.post() == 200
    assert signed_in.events == ["refresh 1"] * (len(answers) + 1) + ["mcp 2"]
    assert signed_in.waits == waits
    assert signed_in.saved["refresh_token"] == "SECRET-refresh-2"


@pytest.mark.asyncio
@pytest.mark.parametrize("code", ["invalid_grant", "invalid_client", "invalid_scope"])
async def test_refused_refresh_is_an_authentication_failure(signed_in, code):
    signed_in.save(left=-5)
    signed_in.token_answers = [(400, b'{"error": "%s", "error_description": "SECRET-refresh-1"}' % code.encode())]
    with pytest.raises(OAuthTokenError, match=code):
        await signed_in.post()
    assert signed_in.events == ["refresh 1"]


@pytest.mark.asyncio
async def test_refused_refresh_uses_the_pair_another_process_rotated_meanwhile(signed_in):
    signed_in.save(left=-5)

    async def peer_rotates():
        signed_in.save(number=7)

    signed_in.before_answer["refresh 1"] = peer_rotates
    signed_in.token_answers = [(400, b'{"error": "invalid_grant"}')]
    assert await signed_in.post() == 200
    assert signed_in.events == ["refresh 1", "mcp 7"]


@pytest.mark.asyncio
@pytest.mark.parametrize("pair", [{"refresh": False}, {"left": -5}, {"issuer": "https://other.example"}],
                         ids=["no refresh token", "expired", "another issuer"])
async def test_refused_refresh_does_not_take_a_pair_it_cannot_use(signed_in, pair):
    signed_in.save(left=-5)

    async def file_is_replaced():
        signed_in.save(number=7, **pair)

    signed_in.before_answer["refresh 1"] = file_is_replaced
    signed_in.token_answers = [(400, b'{"error": "invalid_grant"}')]
    with pytest.raises(OAuthTokenError):
        await signed_in.post()
    assert signed_in.events == ["refresh 1"]


@pytest.mark.asyncio
async def test_two_callers_that_need_a_refresh_share_one(signed_in):
    signed_in.save(left=30)

    async def let_the_other_caller_start():
        for _ in range(50):
            await asyncio.sleep(0)

    signed_in.before_answer["refresh 1"] = let_the_other_caller_start
    assert await asyncio.gather(signed_in.post(), signed_in.post()) == [200, 200]
    assert signed_in.events == ["refresh 1", "mcp 2", "mcp 2"]


@pytest.mark.asyncio
async def test_two_callers_rejected_with_the_same_token_share_one_refresh(signed_in):
    signed_in.save()
    signed_in.rejects = {"1"}
    signed_in.before_answer["mcp 1"] = asyncio.Barrier(2).wait  # both are out before either is answered
    assert await asyncio.gather(signed_in.post(), signed_in.post()) == [200, 200]
    assert signed_in.events == ["mcp 1", "mcp 1", "refresh 1", "mcp 2", "mcp 2"]
