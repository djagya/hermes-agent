"""The sign-in on disk: what release 0.23.1 saved is found again, and whether a sign-in lasts."""

import json

import pytest

pytest.importorskip("mcp.client.auth.oauth2")
from tests.tools.mcp.fixtures.oauth_provider import URL
from tools.mcp.auth import HermesTokenStorage


@pytest.mark.asyncio
@pytest.mark.parametrize("configured", [
    {},
    {"client_id": "client-9"},
    {"client_id": "client-9", "client_secret": "configured-value"},
], ids=["registered client", "configured client", "configured client with a secret"])
async def test_sign_in_saved_by_the_previous_release_is_used_and_refreshed(signed_in, configured):
    """Tokens are tied to the server's URL now. A file from before that belongs to the server configured under
    its name, and the first use records the URL: no new login."""
    signed_in.oauth_config = configured
    method = {"token_endpoint_auth_method": "client_secret_post"} if "client_secret" in configured else {}
    signed_in.save(client={**configured, **method})
    assert await signed_in.post() == 200
    assert signed_in.saved["hermes_resource"] == URL
    signed_in.clock.advance(3601)
    assert await signed_in.post() == 200
    assert signed_in.events == ["mcp 1", "refresh 1", "mcp 2"]
    assert json.loads(signed_in.files[".client.json"].read_text())["client_id"] == configured.get("client_id", "client-1")


@pytest.mark.parametrize("record, durable", [
    ({"access_token": "a", "expires_in": 3600}, False),
    ({"access_token": "a", "expires_at": 9999999999}, False),
    ({"access_token": "a", "expires_in": 3600, "refresh_token": "r"}, True),
    ({"access_token": "a"}, True),
    ({"expires_in": 3600, "refresh_token": "r"}, False),
    ("{not json", False),
    (None, False),
], ids=["expires", "expires at a date", "refreshable", "no expiry", "no access token", "corrupt", "missing"])
def test_whether_a_saved_sign_in_outlives_its_access_token(tmp_path, record, durable):
    storage = HermesTokenStorage("srv", hermes_home=tmp_path)
    if record is not None:
        storage._tokens_path().parent.mkdir(parents=True)
        storage._tokens_path().write_text(record if isinstance(record, str) else json.dumps(record))
    assert storage.has_durable_tokens() is durable
