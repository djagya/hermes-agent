"""When a stored access token is refreshed: shortly before it expires, and never at the cost of the token
that still works."""

import pytest

pytest.importorskip("mcp.client.auth.oauth2")
from tools.mcp.connection import sdk_httpx

http = sdk_httpx()
DOWN = (500, b"<html>down</html>")
REFUSED = (400, b'{"error": "invalid_grant", "error_description": "SECRET-refresh-1 is not valid"}')


@pytest.mark.asyncio
@pytest.mark.parametrize("issued, left, refresh, events", [
    (3600, 61, True, ["mcp 1"]),
    (3600, 59, True, ["refresh 1", "mcp 2"]),
    (3600, -5, True, ["refresh 1", "mcp 2"]),
    (30, 4, True, ["mcp 1"]),                  # a short-lived token: the margin is a tenth of its lifetime
    (30, 2, True, ["refresh 1", "mcp 2"]),
    (3600, 2, False, ["mcp 1"]),               # nothing to refresh with: used until it expires
])
async def test_stored_token_is_refreshed_shortly_before_it_expires(signed_in, issued, left, refresh, events):
    signed_in.save(issued=issued, left=left, refresh=refresh)
    assert await signed_in.post() == 200
    assert signed_in.events == events


@pytest.mark.asyncio
async def test_token_from_a_refresh_gets_the_same_margin(signed_in):
    signed_in.save(left=30)
    assert await signed_in.post() == 200
    signed_in.clock.advance(3530)
    assert await signed_in.post() == 200
    signed_in.clock.advance(15)
    assert await signed_in.post() == 200
    assert signed_in.events == ["refresh 1", "mcp 2", "mcp 2", "refresh 2", "mcp 3"]


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [DOWN, REFUSED, (200, b"<html>")], ids=["outage", "refused", "unreadable"])
async def test_failed_early_refresh_keeps_the_token_that_still_works(signed_in, answer):
    signed_in.save(left=40)
    before = signed_in.saved
    signed_in.token_answers = [answer]
    assert [await signed_in.post(), await signed_in.post()] == [200, 200]
    assert signed_in.events == ["refresh 1", "mcp 1", "mcp 1"]  # and no second try before it expires
    assert signed_in.saved["refresh_token"] == before["refresh_token"]


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", [http.ReadTimeout, http.ConnectError], ids=["timeout", "dropped connection"])
async def test_early_refresh_without_an_answer_keeps_the_token_that_still_works(signed_in, fault):
    """The HTTP client gives the request that carried the refresh its transport error; the next one goes out
    with the live token, and the refresh is tried again once that token expired."""
    signed_in.save(left=40)
    signed_in.token_answers = [fault]
    with pytest.raises(fault):
        await signed_in.post()
    assert await signed_in.post() == 200
    signed_in.clock.advance(41)
    assert await signed_in.post() == 200
    assert signed_in.events == ["refresh 1", "mcp 1", "refresh 1", "mcp 2"]
