"""Profile scope and ordering for the native Telegram handlers a plugin's factory adds."""

from __future__ import annotations

import functools
import logging
from typing import Any, Awaitable, Callable

logger = logging.getLogger(__name__)


def plugin_scoped(callback: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
    """``callback`` under the runner's ``_plugin_callback_scope`` for the bot that received the update
    (``context.application.adapter``, resolved per call like the admission wrapper does, since a
    plugin may add one handler object to several apps). Unresolvable: bind nothing, fail closed.
    Asyncio tasks and ``asyncio.to_thread`` workers it starts copy the bound context; a raw thread does not."""
    @functools.wraps(callback)
    async def _scoped(*args: Any, **kwargs: Any) -> Any:
        context = args[1] if len(args) > 1 else None  # PTB calls callback(update, context)
        adapter = getattr(getattr(context, "application", None), "adapter", None)
        runner = getattr(adapter, "gateway_runner", None)
        if runner is None:
            return await callback(*args, **kwargs)
        async with runner._plugin_callback_scope(adapter._owner_transport_profile()):  # ty: ignore[missing-union-attribute]
            return await callback(*args, **kwargs)
    _scoped._plugin_scope_of = callback  # ty: ignore[missing-attribute]
    return _scoped


def scope_plugin_handler(handler: Any, name: str) -> None:
    """Scope ``handler``'s callback; a ``ConversationHandler`` has none of its own and
    dispatches to its inner handlers, so those are scoped instead. Matching is untouched.
    A callback scoped before (a handler reused across apps or reconnects) is re-wrapped, not nested."""
    states = getattr(handler, "states", None)
    if isinstance(states, dict):
        for inner in (*handler.entry_points, *(h for hs in states.values() for h in hs), *handler.fallbacks):
            scope_plugin_handler(inner, name)
        return
    callback = getattr(handler, "callback", None)
    if not callable(callback):
        logger.warning("[%s] Plugin handler %r has no callback; not scoped", name, handler)
        return
    handler.callback = plugin_scoped(getattr(callback, "_plugin_scope_of", callback))


def wire_scoped(adapter: Any, native: Any, wire: Callable[[Any], None]) -> None:
    """``wire(native)`` (the base wiring), then every callback a factory added runs in the profile
    scope the adapter gives its own messages, so a plugin's secret read resolves without the plugin
    binding a scope itself. PTB dispatches the FIRST matching handler per group and core registers
    catch-alls (``filters.COMMAND``, ``CallbackQueryHandler``), so a plugin handler appended after
    connect would never fire: move whatever a late factory added ahead of the first core handler of
    its group, keeping the plugin handlers' own relative order."""
    handlers = getattr(native, "handlers", None)
    if not isinstance(handlers, dict):
        wire(native)
        return
    core_ids = getattr(adapter, "_core_handler_ids", None) or set()  # first wire runs before core registers
    before = {g: list(hs) for g, hs in handlers.items()}
    wire(native)
    for group, current in native.handlers.items():  # re-read: PTB swaps the dict per new group
        prior_ids = {id(h) for h in before.get(group, ())}
        kept = [h for h in current if id(h) in prior_ids]
        added = [h for h in current if id(h) not in prior_ids]
        for handler in added:
            scope_plugin_handler(handler, adapter.name)
        first_core = next((i for i, h in enumerate(kept) if id(h) in core_ids), None)
        if added and first_core is not None:
            current[:] = kept[:first_core] + added + kept[first_core:]
