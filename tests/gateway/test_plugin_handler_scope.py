"""A plugin's native Telegram handler (``ctx.register_platform_handler``) runs in the profile scope
the adapter gives its own messages, so a secret read in its callback resolves instead of raising
``UnscopedSecretError`` (a plugin's callback-button tap failed that way under multiplexing).

The factory adds PTB handlers to the ``Application`` itself; the adapter wraps each added
handler's callback at wiring time, so no plugin has to bind the scope on its own.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from agent import secret_scope
from agent.secret_scope import UnscopedSecretError, get_secret
from gateway.config import GatewayConfig, PlatformConfig
from gateway.run import GatewayRunner
from hermes_cli.plugins import PluginContext, PluginManager, PluginManifest
from plugins.platforms.telegram.adapter import TelegramAdapter
from tui_gateway import launch_profile_policy

KEY = "PLUGIN_SCOPE_TEST_KEY"


class _PtbApp:
    """``Application.add_handler`` (tests/gateway mocks the real SDK): a new group is keyed on the
    current dict, then PTB replaces ``handlers`` with a new sorted one."""

    def __init__(self):
        self.handlers: dict = {}

    def add_handler(self, handler, group: int = 0):
        if group not in self.handlers:
            self.handlers[group] = []
            self.handlers = dict(sorted(self.handlers.items()))
        self.handlers[group].append(handler)


@pytest.fixture
def launch(monkeypatch):
    home = Path(os.environ["HERMES_HOME"])
    (home / ".env").write_text(f"{KEY}=launch-key\n", encoding="utf-8")
    roomie = home / "profiles" / "roomie"
    roomie.mkdir(parents=True)
    (roomie / ".env").write_text(f"{KEY}=roomie-key\n", encoding="utf-8")
    monkeypatch.delenv(KEY, raising=False)
    monkeypatch.setattr(launch_profile_policy, "_snapshot", None)
    secret_scope.set_multiplex_active(False)
    yield home
    secret_scope.set_multiplex_active(False)


def _runner(multiplex: bool) -> GatewayRunner:
    runner = GatewayRunner.__new__(GatewayRunner)
    runner.config = GatewayConfig(multiplex_profiles=multiplex)
    return runner


def _adapter(runner, owner=None) -> TelegramAdapter:
    adapter = TelegramAdapter(PlatformConfig(enabled=True, token="t", extra={}))
    adapter.gateway_runner = runner
    if owner:
        adapter.set_owner_profile(owner)
    return adapter


def _ctx(adapter):
    """The PTB context a bot's update carries: ``TelegramApplication`` keeps its adapter."""
    return SimpleNamespace(application=SimpleNamespace(adapter=adapter))


def _wired_callback(adapter, callback):
    """Wire one plugin factory that adds a handler with ``callback``; the callback PTB will call."""
    mgr = PluginManager()
    ctx = PluginContext(manifest=PluginManifest(name="p", version="0", description=""), manager=mgr)
    handler = SimpleNamespace(callback=callback)
    ctx.register_platform_handler("telegram", lambda app, _adapter: app.add_handler(handler))
    with patch("hermes_cli.plugins.get_plugin_manager", return_value=mgr):
        adapter._wire_plugin_handlers(_PtbApp())
    return handler.callback


async def _read_key(_update=None, _context=None):
    return get_secret(KEY)


def test_plugin_callback_runs_in_the_launch_profile_scope_when_multiplexed(launch):
    secret_scope.set_multiplex_active(True)
    runner = _runner(multiplex=True)

    async def _self_scoped(update, context):  # a plugin that binds the launch scope itself still works
        with launch_profile_policy.launch_body(), launch_profile_policy.launch_profile_scope_if_multiplexed():
            return get_secret(KEY)

    for callback_under_test, owner, expected in ((_read_key, None, "launch-key"),
                                                 (_self_scoped, None, "launch-key"),
                                                 # A secondary's own bot binds that profile, never the launch profile's.
                                                 (_read_key, "roomie", "roomie-key")):
        adapter = _adapter(runner, owner)
        assert asyncio.run(_wired_callback(adapter, callback_under_test)(None, _ctx(adapter))) == expected
    with pytest.raises(UnscopedSecretError):  # the guard itself is not weakened
        get_secret(KEY)


def test_plugin_callback_runs_in_the_standalone_launch_scope(launch):
    runner = _runner(multiplex=False)
    adapter = _adapter(runner)
    callback = _wired_callback(adapter, _read_key)
    launch_profile_policy.activate_multi_profile_hosting()  # a hosted room flipped the guard mid-run
    assert asyncio.run(callback(None, _ctx(adapter))) == "launch-key"
    with pytest.raises(UnscopedSecretError):
        get_secret(KEY)


def test_a_task_started_by_a_plugin_callback_keeps_the_scope(launch):
    secret_scope.set_multiplex_active(True)

    async def _starts_work(update, context):
        task = asyncio.ensure_future(_read_key())
        return await task, await asyncio.to_thread(get_secret, KEY)

    adapter = _adapter(_runner(multiplex=True))
    callback = _wired_callback(adapter, _starts_work)
    assert asyncio.run(callback(None, _ctx(adapter))) == ("launch-key", "launch-key")


def test_a_rewired_plugin_handler_is_scoped(launch):
    secret_scope.set_multiplex_active(True)
    app = _PtbApp()
    adapter = _adapter(_runner(multiplex=True))
    mgr = PluginManager()
    ctx = PluginContext(manifest=PluginManifest(name="late", version="0", description=""), manager=mgr)
    with patch("hermes_cli.plugins.get_plugin_manager", return_value=mgr):
        adapter._wire_plugin_handlers(app)  # connect(): no plugin yet, then core registers
        adapter._register_handlers(app)
        ctx.register_platform_handler("telegram", lambda a, _adapter: a.add_handler(SimpleNamespace(callback=_read_key)))
        adapter.rewire_plugin_handlers()
    late = app.handlers[0][0]  # hoisted ahead of core's catch-alls
    assert asyncio.run(late.callback(None, _ctx(adapter))) == "launch-key"


def test_a_factory_registered_once_runs_scoped_on_every_reconnect_until_unload(launch):
    """What an outside plugin relies on: ``ctx.register_telegram_handler(factory)`` once at load, the
    factory runs for each new connection's app (its own handler groups included) in the plugin's
    profile scope, and ``ctx.on_unload`` runs at unload, after which a new connection gets nothing."""
    secret_scope.set_multiplex_active(True)
    adapter = _adapter(_runner(multiplex=True))
    mgr = PluginManager()
    ctx = PluginContext(manifest=PluginManifest(name="p", version="0", description=""), manager=mgr)
    unloaded = []
    ctx.on_unload(lambda: unloaded.append(True))

    def factory(app, _adapter):
        app.add_handler(SimpleNamespace(callback=_read_key))
        app.add_handler(SimpleNamespace(callback=_read_key), group=-7)

    ctx.register_telegram_handler(factory)
    with patch("hermes_cli.plugins.get_plugin_manager", return_value=mgr):
        for _ in range(2):  # connect, then a reconnect with a rebuilt app
            app = _PtbApp()
            adapter._wire_plugin_handlers(app)
            assert [len(app.handlers[g]) for g in sorted(app.handlers)] == [1, 1]
            for group in (-7, 0):
                assert asyncio.run(app.handlers[group][0].callback(None, _ctx(adapter))) == "launch-key"
        assert unloaded == []
        mgr.unload()
        assert unloaded == [True]
        app = _PtbApp()
        adapter._wire_plugin_handlers(app)
    assert app.handlers == {}


def test_a_conversation_handlers_inner_callbacks_are_scoped(launch):
    """A ``ConversationHandler`` has no callback of its own (wiring must not crash on it); the
    callbacks of its entry, state and fallback handlers are what PTB runs."""
    secret_scope.set_multiplex_active(True)
    inner = [SimpleNamespace(callback=_read_key) for _ in range(3)]
    conversation = SimpleNamespace(entry_points=[inner[0]], states={1: [inner[1]]}, fallbacks=[inner[2]])
    mgr = PluginManager()
    ctx = PluginContext(manifest=PluginManifest(name="p", version="0", description=""), manager=mgr)
    ctx.register_platform_handler("telegram", lambda app, _adapter: app.add_handler(conversation))
    with patch("hermes_cli.plugins.get_plugin_manager", return_value=mgr):
        adapter = _adapter(_runner(multiplex=True))
        adapter._wire_plugin_handlers(_PtbApp())
    assert not hasattr(conversation, "callback")
    assert [asyncio.run(h.callback(None, _ctx(adapter))) for h in inner] == ["launch-key"] * 3


def _wire(adapter, app, handler):
    """Run one plugin factory that adds ``handler`` to ``app`` through ``adapter``'s wiring."""
    mgr = PluginManager()
    ctx = PluginContext(manifest=PluginManifest(name="p", version="0", description=""), manager=mgr)
    ctx.register_platform_handler("telegram", lambda native, _adapter: native.add_handler(handler))
    with patch("hermes_cli.plugins.get_plugin_manager", return_value=mgr):
        adapter._wire_plugin_handlers(app)


def test_a_handler_shared_by_two_bots_runs_each_tap_in_its_own_bots_profile(launch):
    secret_scope.set_multiplex_active(True)
    runner = _runner(multiplex=True)
    primary, secondary = _adapter(runner), _adapter(runner, "roomie")
    shared = SimpleNamespace(callback=_read_key)  # one handler object added to both bots' apps
    _wire(primary, _PtbApp(), shared)
    _wire(secondary, _PtbApp(), shared)
    taps = [asyncio.run(shared.callback(None, _ctx(adapter))) for adapter in (primary, secondary, primary)]
    assert taps == ["launch-key", "roomie-key", "launch-key"]


def test_rewiring_the_same_handler_does_not_nest_scopes(launch):
    secret_scope.set_multiplex_active(True)
    adapter = _adapter(_runner(multiplex=True))
    handler = SimpleNamespace(callback=_read_key)
    for _ in range(3):  # reconnects wire the same handler object into a rebuilt app
        _wire(adapter, _PtbApp(), handler)
    assert handler.callback.__wrapped__ is _read_key
    assert asyncio.run(handler.callback(None, _ctx(adapter))) == "launch-key"


def test_a_callback_whose_adapter_cannot_be_resolved_binds_no_scope(launch):
    secret_scope.set_multiplex_active(True)
    adapter = _adapter(_runner(multiplex=True))
    callback = _wired_callback(adapter, _read_key)
    for context in (None, SimpleNamespace(), SimpleNamespace(application=SimpleNamespace())):
        with pytest.raises(UnscopedSecretError):  # fail closed, as main does
            asyncio.run(callback(None, context))


def test_a_handler_without_a_callback_is_skipped_and_telegram_still_connects(launch):
    secret_scope.set_multiplex_active(True)
    adapter = _adapter(_runner(multiplex=True))
    bare, good = SimpleNamespace(), SimpleNamespace(callback=_read_key)
    mgr = PluginManager()
    ctx = PluginContext(manifest=PluginManifest(name="p", version="0", description=""), manager=mgr)
    ctx.register_platform_handler("telegram", lambda native, _adapter: (native.add_handler(bare), native.add_handler(good)))
    with patch("hermes_cli.plugins.get_plugin_manager", return_value=mgr):
        adapter._wire_plugin_handlers(_PtbApp())  # must not raise
    assert not hasattr(bare, "callback")
    assert asyncio.run(good.callback(None, _ctx(adapter))) == "launch-key"
