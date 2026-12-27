"""A server parked because its OAuth sign-in was refused stays away from the server until something it could
sign in with changes: the token or client file, or its config.yaml entry. With the same files a timed probe
can only replay the refused grant. A park for any other reason keeps probing."""

import asyncio
import json
import time
from contextlib import contextmanager

import pytest

pytest.importorskip("mcp.client.auth.oauth2")
from mcp.client.auth import OAuthTokenError

from tests.tools.mcp.fixtures import RunningFakeHttpMcpServer, RunningFakeOAuthServer, reset_mcp_state
from tests.waiting import async_wait_until, wait_until
from tools.mcp import connection, models, runtime, transport
from tools.mcp.auth import HermesTokenStorage, OAuthNonInteractiveError
from tools.mcp.auth.coordinator import MCPRefreshError
from tools.mcp.manager import register_mcp_servers
from tools.registry import registry

REFUSED = OAuthNonInteractiveError("MCP OAuth requires browser authorization")


@pytest.fixture
def probe_clock(monkeypatch):
    """Timed probes run at once instead of after minutes; ``wakes`` counts them."""
    wakes = []
    wait = connection.MCPServerTask._wait_for_reconnect_or_shutdown

    async def counted(self, timeout=None):
        outcome = await wait(self, timeout)
        wakes.extend([outcome] if outcome == "self-probe" else [])
        return outcome

    monkeypatch.setattr(connection.MCPServerTask, "_wait_for_reconnect_or_shutdown", counted)
    monkeypatch.setattr(models, "_PARKED_RETRY_INTERVAL", 0.01)
    monkeypatch.setattr(models, "_PARKED_PROBE_BACKOFF_MAX", 0.01)
    monkeypatch.setattr(connection, "_jittered", lambda seconds: 0)
    return wakes


class ParkedServer:
    """Server ``srv`` whose transport is a script: ``failures`` in order, the last one repeated."""

    def __init__(self, monkeypatch, failures) -> None:
        self.config = {"url": "https://mcp.example/mcp", "auth": "oauth", "skip_preflight": True}
        self.failures = list(failures)
        self.attempts = 0
        self.on_attempt = {}  # attempt number -> called while that attempt runs
        monkeypatch.setattr(transport, "_load_mcp_config", lambda: {"srv": dict(self.config)})
        self.save("1")

        async def attempt(task, config):
            self.attempts += 1
            self.on_attempt.get(self.attempts, lambda: None)()
            raise self.failures[min(self.attempts, len(self.failures)) - 1]

        monkeypatch.setattr(connection.MCPServerTask, "_run_http", attempt)

    @staticmethod
    def save(number: str) -> None:
        path = HermesTokenStorage("srv")._tokens_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"access_token": f"A{number}", "token_type": "Bearer", "refresh_token": f"R{number}"}))

    def run(self, scenario) -> None:
        async def main():
            self.task = connection.MCPServerTask("srv")
            running = asyncio.ensure_future(self.task.run(dict(self.config)))
            try:
                await scenario()
            finally:
                self.task._shutdown_event.set()
                await asyncio.wait_for(running, timeout=15)

        asyncio.run(main())


@pytest.mark.parametrize("failure", [REFUSED, OAuthTokenError("MCP OAuth token refresh refused: invalid_grant")],
                         ids=["login needed", "refresh refused"])
@pytest.mark.parametrize("change", ["login", "config"])
def test_refused_sign_in_sleeps_until_it_has_something_new(hermes_home, monkeypatch, probe_clock, failure, change):
    server = ParkedServer(monkeypatch, [failure])

    async def scenario():
        await async_wait_until(lambda: len(probe_clock) >= 5, what="five timed probes")
        assert server.attempts == 1
        if change == "login":
            server.save("2")  # the same size: only the file's timestamps and inode tell
        else:
            server.config["url"] = "https://mcp.example/v2/mcp"
        await async_wait_until(lambda: server.attempts > 1, what="an attempt with the change")

    server.run(scenario)


def test_login_that_lands_during_the_failing_attempt_is_picked_up(hermes_home, monkeypatch, probe_clock):
    """A stamp taken after the failure would already hold the new file and never see it change."""
    server = ParkedServer(monkeypatch, [REFUSED])
    server.on_attempt[1] = lambda: server.save("2")

    async def scenario():
        await async_wait_until(lambda: server.attempts > 1, what="an attempt with the new login")

    server.run(scenario)


def test_stamping_an_old_token_file_is_not_a_new_sign_in(hermes_home, monkeypatch, probe_clock):
    """A file from before tokens named their server gets the URL written on first use."""
    server = ParkedServer(monkeypatch, [REFUSED])
    server.on_attempt[1] = lambda: HermesTokenStorage("srv", server_url=server.config["url"])._stamp_resource()

    async def scenario():
        await async_wait_until(lambda: len(probe_clock) >= 5, what="five timed probes")
        assert server.attempts == 1

    server.run(scenario)


@pytest.mark.parametrize("failures, sleeping_first", [
    ([MCPRefreshError("MCP OAuth token refresh failed: HTTP 503")], False),
    ([REFUSED, ConnectionError("connection refused")], True),
], ids=["token endpoint down", "requested reconnect hits a dead network"])
def test_park_that_is_not_about_the_sign_in_keeps_probing(hermes_home, monkeypatch, probe_clock, failures, sleeping_first):
    server = ParkedServer(monkeypatch, failures)
    monkeypatch.setattr(connection.MCPServerTask, "_backoff_sleep", lambda self, budget: asyncio.sleep(0))
    before_the_park = 1 + models._MAX_INITIAL_CONNECT_RETRIES + models._MAX_RECONNECT_RETRIES

    async def scenario():
        if sleeping_first:
            await async_wait_until(lambda: len(probe_clock) >= 2, what="the sign-in park")
            assert server.attempts == 1
            server.task._reconnect_event.set()
        await async_wait_until(lambda: server.attempts > before_the_park + 3, what="attempts from timed probes")

    server.run(scenario)


def save_tokens(storage, idp, token):
    """The token file of a sign-in at *idp*."""
    storage._tokens_path().parent.mkdir(parents=True, exist_ok=True)
    storage._tokens_path().write_text(json.dumps({
        "access_token": token, "refresh_token": f"rt-{token}", "token_type": "Bearer",
        "expires_in": 3600, "expires_at": time.time() + 3600, "hermes_issuer": idp.issuer}))


def save_client(storage):
    storage._client_info_path().write_text(json.dumps({
        "client_id": "fake-client-1", "redirect_uris": ["http://127.0.0.1:9999/callback"],
        "token_endpoint_auth_method": "none"}))


def test_refused_refresh_on_a_tool_call_asks_for_one_login_and_then_stays_quiet(hermes_home, probe_clock, caplog):
    """The whole path over real sockets: the server stops accepting the token, the refresh is refused."""
    with reset_mcp_state(), RunningFakeHttpMcpServer() as mcp, RunningFakeOAuthServer() as idp:
        idp.config.resource_url = mcp.url
        mcp.faults.resource_metadata_url = idp.protected_resource_metadata_url
        mcp.faults.require_bearer = "tok-initial-1"
        config = {"url": mcp.url, "auth": "oauth", "trust": "full"}
        hermes_home.write_config({"mcp_servers": {"srv": config}})
        storage = HermesTokenStorage("srv", hermes_home=hermes_home.path)

        def save(token):
            save_tokens(storage, idp, token)

        def refreshes():
            return [r for r in idp.config.requests if r["body"].get("grant_type") == "refresh_token"]

        save("tok-initial-1")
        save_client(storage)
        assert register_mcp_servers({"srv": config})
        read = registry.get_entry("mcp__srv__read_item").handler
        assert "error" not in json.loads(read({"item_id": "before"}))

        mcp.faults.require_bearer, idp.config.reject_refresh = "tok-second-2", True
        answer = json.loads(read({"item_id": "refused"}))
        assert answer["needs_reauth"] is True and "hermes mcp login srv" in answer["error"]

        wait_until(lambda: len(probe_clock) >= 3, what="the server parked and its timer ran")
        seen = len(mcp.faults.auth_headers_seen), len(mcp.faults.methods_seen), len(idp.config.requests)
        more = len(probe_clock) + 5
        wait_until(lambda: len(probe_clock) >= more, what="five more timed probes")
        assert (len(mcp.faults.auth_headers_seen), len(mcp.faults.methods_seen), len(idp.config.requests)) == seen
        assert len(refreshes()) == 1
        assert caplog.text.count("parking until its credentials change") == 1

        save("tok-second-2")  # `hermes mcp login srv` in another process
        wait_until(lambda: registry.get_entry("mcp__srv__read_item"), what="the tools are back")
        assert "error" not in json.loads(registry.get_entry("mcp__srv__read_item").handler({"item_id": "after"}))


@contextmanager
def signed_in_server(hermes_home, monkeypatch):
    """``(mcp server, OAuth server, answer of a tool call)`` over real sockets, with one good call behind it."""
    wait = runtime._signal_reconnect_and_wait
    monkeypatch.setattr(runtime, "_signal_reconnect_and_wait",
                        lambda *args, **kwargs: wait(*args, **{**kwargs, "timeout": 0.2}))
    with reset_mcp_state(), RunningFakeHttpMcpServer() as mcp, RunningFakeOAuthServer() as idp:
        idp.config.resource_url = mcp.url
        mcp.faults.resource_metadata_url = idp.protected_resource_metadata_url
        config = {"url": mcp.url, "auth": "oauth", "trust": "full"}
        hermes_home.write_config({"mcp_servers": {"srv": config}})
        storage = HermesTokenStorage("srv", hermes_home=hermes_home.path)
        save_tokens(storage, idp, "tok-initial-1")
        save_client(storage)
        assert register_mcp_servers({"srv": config})
        read = registry.get_entry("mcp__srv__read_item").handler

        def call():
            return json.loads(read({"item_id": "1"}))

        assert "error" not in call()
        yield mcp, idp, call


@pytest.mark.parametrize("fault", [500, "drop"], ids=["500", "dropped connection"])
def test_an_outage_of_the_token_endpoint_never_asks_for_a_new_sign_in(hermes_home, monkeypatch, fault):
    with signed_in_server(hermes_home, monkeypatch) as (mcp, idp, call):
        mcp.faults.require_bearer, idp.config.refresh_fault = "tok-second-2", fault
        answer = call()
        assert "needs_reauth" not in answer and "transport is down" in answer["error"]
        assert "login" not in answer["error"]


@pytest.mark.parametrize("everything", [False, True], ids=["tool calls", "every request"])
def test_a_server_that_rejects_fresh_tokens_asks_for_a_new_sign_in(hermes_home, monkeypatch, everything):
    """The refresh works, so it is no outage: only a new sign-in can help."""
    with signed_in_server(hermes_home, monkeypatch) as (mcp, _idp, call):
        if everything:
            mcp.faults.require_bearer = "tok-never-issued"
        else:
            mcp.faults.fail_all_tool_calls_with_401 = True
        answer = call()
        assert answer["needs_reauth"] is True and "hermes mcp login srv" in answer["error"]
