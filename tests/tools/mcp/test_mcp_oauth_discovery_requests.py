"""The auth flow around the caller's own request."""

import asyncio

import pytest

pytest.importorskip("mcp.client.auth.oauth2")
from tests.tools.mcp.fixtures.oauth_provider import URL
from tools.mcp.connection import sdk_httpx


@pytest.mark.asyncio
async def test_closing_the_flow_mid_request_leaves_the_sdk_lock_usable(signed_in):
    """The lock is free while the MCP request itself is out. A caller that gives up then must leave it at
    one: at zero every later request hangs, at two the guard against parallel refreshes is gone."""
    signed_in.save()
    provider = signed_in.provider
    request = sdk_httpx().Request("POST", URL)
    flow = provider.async_auth_flow(request)
    assert await flow.__anext__() is request
    await flow.aclose()
    await asyncio.wait_for(provider.context.lock.acquire(), timeout=1.0)
    provider.context.lock.release()
    assert provider.context.lock.value == 1
