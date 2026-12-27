"""The gateway start loads each served profile's memory provider: discovery skips its kind (``exclusive``),
so its slash commands used to be unknown until the first chat turn built an agent."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

import gateway.run as gateway_run
from gateway.run_startup import GatewayStartupMixin
from hermes_cli.commands import is_gateway_known_command
from hermes_cli.plugins import discover_plugins, get_plugin_manager

_PROVIDER = '''
from pathlib import Path
from agent.memory_provider import MemoryProvider

class Provider(MemoryProvider):
    name = "{name}"
    def is_available(self): return True
    def initialize(self, session_id, **kwargs): raise AssertionError("boot only loads")
    def get_tool_schemas(self): return []

def register(ctx):
    with Path(__file__).with_name("loads").open("a") as log:
        log.write("load;")
    {fail}
    ctx.register_memory_provider(Provider())
    ctx.register_command("{name}-status", lambda args: "ok", description="invented")
'''


def _profile(home: Path, name: str, fail: str = "pass") -> Path:
    plugin = home / "plugins" / name
    plugin.mkdir(parents=True)
    (plugin / "__init__.py").write_text(_PROVIDER.format(name=name, fail=fail))
    (home / "config.yaml").write_text(f"memory:\n  provider: {name}\n")
    return plugin / "loads"


async def _boot(monkeypatch, tmp_path, **config) -> None:
    monkeypatch.setattr("agent.subagents.background.restore_undelivered_completions", lambda queue: None)
    monkeypatch.setattr(gateway_run, "_hermes_home", tmp_path)
    runner = MagicMock()
    runner.config = SimpleNamespace(**config)
    runner._recover_process_checkpoints.return_value = 0
    runner._recover_unclean_sessions = AsyncMock(return_value=(0, 0))
    runner._suspend_stuck_loop_sessions.return_value = 0
    await GatewayStartupMixin._start_recover_previous_run(runner)


@pytest.fixture
def homes(tmp_path, monkeypatch):
    default, work = tmp_path / "home", tmp_path / "home" / "profiles" / "work"
    monkeypatch.setenv("HERMES_HOME", str(default))
    monkeypatch.setenv("HERMES_BUNDLED_PLUGINS", str(tmp_path / "no-bundled"))
    yield default, work
    for home in (default, work):
        with gateway_run._profile_runtime_scope(home):
            get_plugin_manager().unload()


@pytest.mark.asyncio
async def test_memory_provider_commands_registered_at_gateway_boot(homes, tmp_path, monkeypatch):
    default, work = homes
    loads = _profile(default, "homemem"), _profile(work, "workmem")

    await _boot(monkeypatch, tmp_path, multiplex_profiles=True,
                _runtime_profile_homes=[("default", default), ("work", work)])

    for home, own, other in ((default, "homemem-status", "workmem-status"), (work, "workmem-status", "homemem-status")):
        with gateway_run._profile_runtime_scope(home):
            assert is_gateway_known_command(own) and not is_gateway_known_command(other)
            discover_plugins()  # a secondary's own discovery runs after this boot step
            assert is_gateway_known_command(own)
    assert [path.read_text() for path in loads] == ["load;", "load;"]


@pytest.mark.asyncio
async def test_a_single_profile_gateway_loads_its_own_provider(homes, tmp_path, monkeypatch):
    default, work = homes
    loads = _profile(default, "homemem"), _profile(work, "workmem")

    await _boot(monkeypatch, tmp_path, multiplex_profiles=False)

    assert is_gateway_known_command("homemem-status")
    assert loads[0].read_text() == "load;" and not loads[1].exists()


@pytest.mark.asyncio
async def test_a_provider_that_fails_to_load_stops_neither_the_boot_nor_the_next_profile(homes, tmp_path, monkeypatch):
    default, work = homes
    _profile(default, "homemem", fail="raise SystemError('invented')")
    _profile(work, "workmem")

    await _boot(monkeypatch, tmp_path, multiplex_profiles=True,
                _runtime_profile_homes=[("default", default), ("work", work)])

    with gateway_run._profile_runtime_scope(work):
        assert is_gateway_known_command("workmem-status")
