"""What stopping the MCP event loop (``/reload-mcp``, a TUI reload, the clean-up after a probe) releases.
A cached OAuth provider holds locks and a flow that belong to the loop it ran on, so the next loop needs a
new one; a stop that leaves the loop running must keep it, or two providers would refresh one grant."""

import json

import pytest

pytest.importorskip("mcp.client.auth.oauth2")
from tests.tools.mcp.fixtures import reset_mcp_state
from tools.mcp import runtime, transport
from tools.mcp.auth import HermesTokenStorage
from tools.mcp.auth.coordinator import get_manager
from tools.mcp.models import get_runtime_store


@pytest.fixture(autouse=True)
def signed_in_server(hermes_home):
    tokens = HermesTokenStorage("srv")._tokens_path()
    tokens.parent.mkdir(parents=True, exist_ok=True)
    tokens.write_text(json.dumps({"access_token": "A1", "token_type": "Bearer"}))
    with reset_mcp_state():
        yield


def _provider():
    runtime._ensure_mcp_loop()
    return get_manager().get_or_build_provider("srv", "https://mcp.example/mcp", {})


@pytest.mark.parametrize("stop", [runtime.shutdown_mcp_servers, runtime._stop_mcp_loop_if_idle])
def test_the_next_loop_gets_a_new_provider(stop):
    first = _provider()
    stop()
    assert _provider() is not first


def test_a_scoped_stop_that_leaves_the_loop_running_keeps_the_provider():
    first = _provider()
    store = get_runtime_store()
    with store.lock:
        store.connecting.add(("other-profile", "other"))  # another profile's server still needs the loop
    runtime.shutdown_mcp_servers(scope="this-profile")
    assert store.loop is not None
    assert _provider() is first


def test_stderr_log_is_closed_by_a_full_stop_but_not_when_one_server_is_removed():
    log = transport._get_mcp_stderr_log()
    runtime.shutdown_mcp_servers(names={"srv"})  # the profile's other servers still write to it
    assert not log.closed
    runtime.shutdown_mcp_servers()
    assert log.closed
