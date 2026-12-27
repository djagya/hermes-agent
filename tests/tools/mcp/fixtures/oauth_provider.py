"""An MCP server signed in by an earlier process, its OAuth provider, and the endpoints behind it.

The provider is the one a background process gets from ``get_manager()``, driven by the SDK's real HTTP
client; only the transport answers from a script. The clock and the waits between retries are stubbed.
Every request checks that it left the provider's lock and refresh fence free, and the ``signed_in``
fixture checks at the end that no token reached a log, the terminal or an error text.
"""

from __future__ import annotations

import json
import logging
import re
import traceback
from urllib.parse import parse_qs

import pytest

from tools.mcp.auth import coordinator, storage, suppress_interactive_oauth
from tools.mcp.connection import sdk_httpx

URL = "https://mcp.example/mcp"
ISSUER = "https://idp.example"
_TOKEN = re.compile(r"SECRET-(?:access|refresh)-\d")


class SignedInServer:
    """Tokens are numbered. ``events`` lists every request as ``mcp <access token>`` (``-`` for none),
    ``refresh <refresh token>``, ``prm`` or ``asm`` (the discovery that opens a full sign-in)."""

    def __init__(self, home, clock) -> None:
        self.clock = clock
        self.files = {part: home / "mcp-tokens" / f"srv{part}" for part in (".json", ".client.json", ".meta.json")}
        self.oauth_config: dict = {}
        self.events: list[str] = []
        self.waits: list[float] = []
        self.errors: list[BaseException] = []
        # What the token endpoint does next: an exception type, or (status, body[, headers]), where a body that
        # is an exception type breaks off while it is read. When empty it rotates the pair.
        self.token_answers: list = []
        self.discovery_down = False
        self.lifetime = 3600
        self.rejects: set[str] = set()  # access tokens the MCP server answers with 401
        self.challenge: str | None = 'Bearer error="invalid_token"'
        self.before_answer = {}  # event -> async callable run before that request is answered
        self._in_flight = 0

    def save(self, *, number=1, left=3600, issued=3600, refresh=True, issuer=ISSUER, client=None) -> None:
        """Write the files as release 0.23.1 wrote them, *left* seconds before the access token expires:
        no ``hermes_resource``, ``hermes_configured`` or ``hermes_server`` key."""
        tokens = {"access_token": f"SECRET-access-{number}", "token_type": "Bearer", "expires_in": issued,
                  "scope": "read", "expires_at": self.clock.wall_now.timestamp() + left, "hermes_issuer": issuer}
        if refresh:
            tokens["refresh_token"] = f"SECRET-refresh-{number}"
        registration = {"redirect_uris": ["http://127.0.0.1:9999/callback"], "token_endpoint_auth_method": "none",
                        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                        "client_name": "Hermes Agent", "client_id": "client-1", **(client or {})}
        self.files[".json"].parent.mkdir(parents=True, exist_ok=True)
        for part, record in ((".json", tokens), (".client.json", registration), (".meta.json", self._metadata())):
            self.files[part].write_text(json.dumps(record))

    @property
    def saved(self) -> dict:
        return json.loads(self.files[".json"].read_text())

    @property
    def provider(self):
        with suppress_interactive_oauth():
            return coordinator.get_manager().get_or_build_provider("srv", URL, self.oauth_config)

    async def post(self, provider=None) -> int:
        """Send one MCP request and return its status."""
        provider = provider or self.provider
        self._in_flight += 1
        try:
            with suppress_interactive_oauth():
                async with sdk_httpx().AsyncClient(
                        transport=sdk_httpx().MockTransport(self._answer), auth=provider) as client:
                    return (await client.post(URL, json={"id": 1})).status_code
        except BaseException as exc:
            self.errors.append(exc)
            raise
        finally:
            self._in_flight -= 1
            if not self._in_flight:
                assert provider.context.lock.value == 1, "the SDK context lock leaked"
                assert provider._hermes_fence is None, "the refresh fence leaked"

    @staticmethod
    def _metadata() -> dict:
        return {"issuer": ISSUER, "authorization_endpoint": f"{ISSUER}/authorize",
                "token_endpoint": f"{ISSUER}/token", "response_types_supported": ["code"]}

    async def _answer(self, request):
        path, response = request.url.path, sdk_httpx().Response
        if self.discovery_down and ".well-known" in path:
            return response(404)
        if "oauth-protected-resource" in path:
            self.events.append("prm")
            return response(200, json={"resource": URL, "authorization_servers": [ISSUER]})
        if "oauth-authorization-server" in path:
            self.events.append("asm")
            return response(200, json=self._metadata())
        if path == "/mcp":
            number = request.headers.get("authorization", "-").rpartition("-")[2] or "-"
            event = f"mcp {number}"
        else:
            assert path == "/token", path
            form = parse_qs(request.content.decode())
            assert form["grant_type"] == ["refresh_token"]
            number = form["refresh_token"][0].rpartition("-")[2]
            event = f"refresh {number}"
        self.events.append(event)
        if event in self.before_answer:
            await self.before_answer[event]()
        if path == "/mcp":
            if number not in self.rejects and number != "-":
                return response(200, json={"ok": True})
            return response(401, headers={"www-authenticate": self.challenge} if self.challenge else {})
        if not self.token_answers:
            return response(200, json={
                "access_token": f"SECRET-access-{int(number) + 1}", "refresh_token": f"SECRET-refresh-{int(number) + 1}",
                "token_type": "Bearer", "expires_in": self.lifetime, "scope": "read"})
        step = self.token_answers.pop(0)
        if isinstance(step, type):
            raise step("no answer", request=request) if issubclass(step, Exception) else step()
        status, body, *headers = step
        if isinstance(body, type):
            body = self._broken_body(body)
        return response(status, content=body, headers=headers[0] if headers else {})

    @staticmethod
    async def _broken_body(error):
        yield b'{"access'
        raise error("the answer broke off")


@pytest.fixture
def signed_in(hermes_home, fake_clock, monkeypatch, caplog, capsys):
    from mcp.client.auth import oauth2 as sdk_oauth
    from mcp.shared import auth_utils

    fake_clock.freeze("2027-01-01T12:00:00+00:00")
    fake_clock.install(coordinator, storage, sdk_oauth, auth_utils)
    server = SignedInServer(hermes_home.path, fake_clock)

    async def wait(seconds):
        server.waits.append(seconds)
        fake_clock.advance(seconds)

    monkeypatch.setattr(coordinator, "_sleep", wait)
    caplog.set_level(logging.DEBUG)
    coordinator.reset_manager_for_tests()
    yield server
    coordinator.reset_manager_for_tests()
    logged = [logging.Formatter().format(record) for record in caplog.get_records("call")]
    assert logged, "nothing was logged, so the check below proves nothing"
    seen = [*logged, *capsys.readouterr(), *("".join(traceback.format_exception(e)) for e in server.errors)]
    assert not _TOKEN.search("\n".join(seen)), "a token value reached a log or an error text"
