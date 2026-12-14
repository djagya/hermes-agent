"""A memory provider's ``ctx.register_telegram_handler`` reaches adapters that connected before it loaded.

A memory provider is kind ``exclusive``: general discovery never imports it, so its ``register()`` runs
only through ``load_memory_provider`` (in the gateway: first on an inbound message, after the adapters
connected) and never as part of the discovery sweep that fires ``on_plugin_loaded``. Invariants:

* the provider's first load fires ``on_plugin_loaded`` with its activation summary, so the runner
  re-wires the live adapters and the factory runs on the already-connected native client;
* repeated loads (every agent build) neither stack factory entries nor wire twice or fire again;
* a forced re-discovery (``unload()`` clears the factories) loses nothing for good: the next provider
  load registers and announces the factory again, so a rebuilt native client gets it;
* a general-discovery plugin still wires at connect.
"""

from __future__ import annotations

import asyncio
import os
import textwrap
from pathlib import Path

import pytest

from gateway.config import Platform, PlatformConfig
from gateway.run_plugin_rewire import GatewayPluginRewireMixin
from hermes_cli.plugins import discover_plugins, get_plugin_manager
from plugins.memory import load_memory_provider
from plugins.platforms.telegram.adapter import TelegramAdapter

_PROVIDER = '''
from agent.memory_provider import MemoryProvider

class Provider(MemoryProvider):
    name = "cardmem"
    def is_available(self): return True
    def initialize(self, session_id, **kwargs): pass
    def get_tool_schemas(self): return []

def review_buttons(native, adapter):
    native.append("cardmem")

def register(ctx):
    ctx.register_memory_provider(Provider())
    ctx.register_telegram_handler(review_buttons)
'''

_LATE_RAISE = '''
from agent.memory_provider import MemoryProvider

class Provider(MemoryProvider):
    name = "latemem"
    def is_available(self): return True
    def initialize(self, session_id, **kwargs): pass
    def get_tool_schemas(self): return []

def late_buttons(native, adapter):
    native.append("latemem")

def register(ctx):
    ctx.register_memory_provider(Provider())
    ctx.register_telegram_handler(late_buttons)
    raise RuntimeError("later setup failed")
'''

_GENERAL = '''
def mail_buttons(native, adapter):
    native.append("general")

def register(ctx):
    ctx.register_platform_handler("telegram", mail_buttons)
'''


@pytest.fixture
def home(monkeypatch) -> Path:
    home = Path(os.environ["HERMES_HOME"])
    monkeypatch.setenv("HERMES_BUNDLED_PLUGINS", str(home / "no-bundled"))
    monkeypatch.delenv("HERMES_ENABLE_PROJECT_PLUGINS", raising=False)
    for name, source in (("cardmem", _PROVIDER), ("latemem", _LATE_RAISE), ("general", _GENERAL)):
        plugin = home / "plugins" / name
        plugin.mkdir(parents=True)
        (plugin / "__init__.py").write_text(textwrap.dedent(source))
    (home / "plugins" / "general" / "plugin.yaml").write_text("name: general\nversion: '0.1'\n")
    (home / "config.yaml").write_text("plugins:\n  enabled: [general]\nmemory:\n  provider: cardmem\n")
    yield home
    get_plugin_manager().unload()


class _Runner(GatewayPluginRewireMixin):
    def __init__(self, adapter):
        self.adapters = {Platform.TELEGRAM: adapter}


def _connected_adapter(native: list) -> TelegramAdapter:
    adapter = TelegramAdapter(PlatformConfig(enabled=True, token="t", extra={}))
    adapter._wire_plugin_handlers(native)  # connect(): wires what the registry holds now
    return adapter


async def _load_provider_on_the_loop(times: int = 1) -> None:
    for _ in range(times):
        assert load_memory_provider("cardmem", register_skills=False) is not None
    await asyncio.sleep(0)  # the runner's re-wire was scheduled with call_soon_threadsafe


def test_first_provider_load_wires_its_handler_on_an_already_connected_adapter(home):
    discover_plugins()  # boot sweep: the general plugin only; the provider is not general-discovery kind
    native: list = []
    adapter = _connected_adapter(native)
    assert native == ["general"]
    events: list = []
    get_plugin_manager().on_plugin_loaded(events.append)

    async def scenario():
        _Runner(adapter)._subscribe_plugin_rewire(get_plugin_manager())
        await _load_provider_on_the_loop()

    asyncio.run(scenario())
    assert native == ["general", "cardmem"]
    assert events == [[{"name": "cardmem", "key": "cardmem", "activated_now": {"callbacks": ["telegram"]},
                        "deferred": {}}]]


def test_repeated_provider_loads_keep_one_factory_and_wire_it_once(home):
    discover_plugins()
    native: list = []
    adapter = _connected_adapter(native)
    events: list = []
    get_plugin_manager().on_plugin_loaded(events.append)

    async def scenario():
        _Runner(adapter)._subscribe_plugin_rewire(get_plugin_manager())
        await _load_provider_on_the_loop(times=3)

    asyncio.run(scenario())
    assert [name for _f, name in get_plugin_manager().get_platform_handler_factories("telegram")] == [
        "general", "cardmem"]
    assert native == ["general", "cardmem"]
    assert len(events) == 1  # only the load that added the factory announces it


def test_force_rediscovery_then_next_provider_load_wires_a_rebuilt_native(home):
    discover_plugins()
    assert load_memory_provider("cardmem", register_skills=False) is not None
    discover_plugins(force=True)  # unload() clears every factory; the sweep brings back general only
    native: list = []
    adapter = _connected_adapter(native)  # a reconnect in between: a new native client
    assert native == ["general"]

    async def scenario():
        _Runner(adapter)._subscribe_plugin_rewire(get_plugin_manager())
        await _load_provider_on_the_loop()

    asyncio.run(scenario())
    assert native == ["general", "cardmem"]


def test_general_discovery_plugin_wires_at_connect_and_not_again_on_provider_load(home):
    discover_plugins()
    assert load_memory_provider("cardmem", register_skills=False) is not None
    native: list = []
    adapter = _connected_adapter(native)
    assert native == ["general", "cardmem"]
    adapter.rewire_plugin_handlers()
    assert native == ["general", "cardmem"]


def test_provider_that_raises_after_registering_its_handler_still_gets_it_wired(home):
    """The loader keeps a provider whose register() raised after register_memory_provider(); the
    handler it registered before raising still reaches the connected adapter, once."""
    discover_plugins()
    native: list = []
    adapter = _connected_adapter(native)

    async def scenario():
        _Runner(adapter)._subscribe_plugin_rewire(get_plugin_manager())
        for _ in range(2):
            assert load_memory_provider("latemem", register_skills=False) is not None
        await asyncio.sleep(0)  # the runner's re-wire was scheduled with call_soon_threadsafe

    asyncio.run(scenario())
    assert native == ["general", "latemem"]
