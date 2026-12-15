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
    """``Application.add_handler``: append to ``handlers[group]`` (tests/gateway mocks the real SDK)."""

    def __init__(self):
        self.handlers: dict = {}

    def add_handler(self, handler, group: int = 0):
        self.handlers.setdefault(group, []).append(handler)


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

    assert asyncio.run(_wired_callback(_adapter(runner), _read_key)(None, None)) == "launch-key"
    assert asyncio.run(_wired_callback(_adapter(runner), _self_scoped)(None, None)) == "launch-key"
    # A secondary's own bot binds that profile, never the launch profile's.
    assert asyncio.run(_wired_callback(_adapter(runner, "roomie"), _read_key)(None, None)) == "roomie-key"
    with pytest.raises(UnscopedSecretError):  # the guard itself is not weakened
        get_secret(KEY)


def test_plugin_callback_runs_in_the_standalone_launch_scope(launch):
    runner = _runner(multiplex=False)
    callback = _wired_callback(_adapter(runner), _read_key)
    launch_profile_policy.activate_multi_profile_hosting()  # a hosted room flipped the guard mid-run
    assert asyncio.run(callback(None, None)) == "launch-key"
    with pytest.raises(UnscopedSecretError):
        get_secret(KEY)


def test_a_task_started_by_a_plugin_callback_keeps_the_scope(launch):
    secret_scope.set_multiplex_active(True)

    async def _starts_work(update, context):
        task = asyncio.ensure_future(_read_key())
        return await task, await asyncio.to_thread(get_secret, KEY)

    callback = _wired_callback(_adapter(_runner(multiplex=True)), _starts_work)
    assert asyncio.run(callback(None, None)) == ("launch-key", "launch-key")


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
    assert asyncio.run(late.callback(None, None)) == "launch-key"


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
        _adapter(_runner(multiplex=True))._wire_plugin_handlers(_PtbApp())
    assert not hasattr(conversation, "callback")
    assert [asyncio.run(h.callback(None, None)) for h in inner] == ["launch-key"] * 3
