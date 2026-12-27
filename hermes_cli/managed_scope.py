"""Managed scope — IT-pushed config seeds and a locked env layer.

A managed config leaf is a seed: it fills a leaf the user did not set, and the user's own value wins.
A managed ``.env`` value stays immutable. DISTINCT from ``hermes_cli.config.is_managed()`` /
``HERMES_MANAGED`` (a coarse package-manager write-lock that blocks all mutation); the two are
independent and may coexist. v1 enforcement is filesystem permissions only (see
``docs/design/managed-scope.md`` §7); ``get_managed_dir()`` is the single seam for adding
macOS / Windows native locations later.
"""
from __future__ import annotations

import copy
import logging
import os
import threading
from pathlib import Path
from typing import Dict, Optional


# Stale-module bridge: this module binds ``utils`` names at import time, so a fresh
# import in a post-pull updater process (pre-handoff purge keeps root modules cached) dies
# unless the stale ``utils`` is dropped first. See hermes_cli.stale_modules.
from hermes_cli.stale_modules import drop_stale_root_modules

drop_stale_root_modules()

from utils import fast_safe_load, file_cache_version, file_signature  # file_signature: bound for the bridge above
from hermes_cli.profile_env import load_env_file
from hermes_platform.host.facts import os_family

logger = logging.getLogger(__name__)


def default_managed_dir(platform: str) -> Optional[Path]:
    """``/etc/hermes`` on POSIX. None on Windows (``platform`` is ``sys.platform``'s value): there
    that path is ``<drive>:\\etc\\hermes``, a folder any local account may create, so it says nothing
    about who wrote it; IT sets ``HERMES_MANAGED_DIR`` instead. Other-platform locations belong ONLY here."""
    return None if platform == "win32" else Path("/etc/hermes")


_DEFAULT_MANAGED_DIR = default_managed_dir(os_family())

_CACHE_LOCK = threading.Lock()
# path_key -> (*file_cache_version, parsed)
_CONFIG_CACHE: dict[str, tuple] = {}
_ENV_CACHE: dict[str, tuple] = {}


def _under_pytest() -> bool:
    """True inside the test suite: ignore the system ``/etc/hermes`` so a real managed scope on a
    dev/CI box can't leak policy into the suite. An explicit ``HERMES_MANAGED_DIR`` still wins."""
    return "PYTEST_CURRENT_TEST" in os.environ


def get_managed_dir() -> Optional[Path]:
    """Resolve the managed-scope directory, or None when no scope is present.

    Priority: ``$HERMES_MANAGED_DIR`` (IT-only bootstrap override; never persisted to any .env;
    honored only when non-empty AND the directory exists), then ``/etc/hermes`` when it exists
    (``default_managed_dir``: none on Windows). A missing directory resolves to None — the common
    case, so it must be cheap + side-effect-free.
    """
    override = os.environ.get("HERMES_MANAGED_DIR", "").strip()
    if override:
        p = Path(override)
    elif _under_pytest() or _DEFAULT_MANAGED_DIR is None:
        return None
    else:
        p = _DEFAULT_MANAGED_DIR
    return p if p.is_dir() else None


def _raise_if_managed_dir_unreadable() -> None:
    """For strict loads that found no scope: ``Path.is_dir`` also says False when the stat fails,
    which must not read as "no managed scope"."""
    override = os.environ.get("HERMES_MANAGED_DIR", "").strip()
    path = Path(override) if override else _DEFAULT_MANAGED_DIR
    if path is None or (not override and _under_pytest()):
        return
    try:
        path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return


def invalidate_managed_cache() -> None:
    """Drop cached managed config/env. For tests and post-edit reloads."""
    with _CACHE_LOCK:
        _CONFIG_CACHE.clear()
        _ENV_CACHE.clear()


def _cached_read(path: Path, cache: dict[str, tuple], parse, *, strict: bool = False):
    """Shared stat-signature-keyed read; returns a deepcopy of the parsed value.

    ``None`` when the file is absent or fails to parse (fail-open). A parse failure is logged
    LOUDLY — the admin needs to know their policy isn't applied — but never raises, so a malformed
    managed file can't brick startup. *strict* re-raises read/parse failures (only a missing file is
    absent) for a security gate that must fail closed instead.
    """
    try:
        st = path.stat()
    except FileNotFoundError:
        return None  # absent
    except OSError:
        if strict:
            raise
        return None
    key = file_cache_version(path, st)
    path_key = str(path)
    from hermes_cli.config_backend import versioned_cache_value

    with _CACHE_LOCK:
        cached = versioned_cache_value(cache, path_key, key)
        if cached is not None:
            return copy.deepcopy(cached)
    try:
        parsed = parse(path)
    except Exception as exc:
        if strict:
            raise
        logger.warning(
            "managed scope: failed to parse %s: %s — IGNORING this managed file. "
            "Admin policy from this file is NOT being applied. Fix and restart.",
            path, exc)
        return None
    with _CACHE_LOCK:
        cache[path_key] = (*key, copy.deepcopy(parsed))
    return parsed


def _load_managed_file(name: str, cache: dict[str, tuple], parse, *, strict: bool = False) -> dict:
    managed_dir = get_managed_dir()
    if managed_dir is None:
        if strict:
            _raise_if_managed_dir_unreadable()
        return {}
    parsed = _cached_read(managed_dir / name, cache, parse, strict=strict)
    if isinstance(parsed, dict):
        return parsed
    if strict and parsed is not None:
        raise ValueError(f"managed {name}: the top level must be a mapping")
    return {}


def load_managed_config(*, strict: bool = False) -> dict:
    """Parsed managed config.yaml, or {} when absent/malformed (fail-open). Always {} under a config
    backend that takes config and locks from elsewhere (remote mode, D18; boot warns about the file).
    *strict* raises on an unreadable or malformed file instead of returning {}."""
    from hermes_cli.config_backend import get_config_backend

    if not get_config_backend().honors_managed_config():
        return {}
    return _load_managed_file("config.yaml", _CONFIG_CACHE, _parse_managed_config, strict=strict)


def _parse_managed_config(path: Path):
    doc = fast_safe_load(path.read_text(encoding="utf-8-sig"))
    return {} if doc is None else doc  # an empty file is an empty layer; `[]` or `false` is malformed


def load_managed_env() -> dict[str, str]:
    """Parsed managed .env (KEY=VALUE), or {} when absent (fail-open)."""
    return _load_managed_file(".env", _ENV_CACHE, _parse_managed_env)


def _parse_managed_env(path: Path) -> dict[str, str]:
    path.read_text(encoding="utf-8-sig")  # load_env_file swallows decode errors; an admin file must fail LOUD
    return load_env_file(path)


def promote_bare_models(config: dict, managed: dict) -> tuple[dict, dict]:
    """Promote bare root ``model: x`` strings to ``{"default": x}`` before the deep merge: always on
    the managed side, and on the user side when the managed model is a mapping, so a managed
    ``model.provider`` keeps the user's model. A promoted side is a shallow copy; the other is
    returned as passed."""
    if isinstance(managed.get("model"), str):
        managed = {**managed, "model": {"default": managed["model"]}}
    if isinstance(config.get("model"), str) and isinstance(managed.get("model"), dict):
        config = {**config, "model": {"default": config["model"]}}
    return config, managed


def _user_presence(user: dict) -> dict:
    """*user* (a raw ``config.yaml``) in the shape a load gives it, so a leaf written under an alias (root
    ``max_turns``, ``model.name``, a bare ``model: x``) counts as set by the user."""
    # Imported lazily to avoid an import cycle (config imports managed_scope).
    from hermes_cli.config import _normalize_root_model_keys

    presence, _ = promote_bare_models(_normalize_root_model_keys(user), {"model": {}})
    if "max_turns" in presence:
        agent = presence.get("agent") if isinstance(presence.get("agent"), dict) else {}
        if agent.get("max_turns") is None:  # ty: ignore[missing-union-attribute]
            agent = {**agent, "max_turns": presence["max_turns"]}  # ty: ignore[invalid-argument-type]
        presence = {**presence, "agent": agent}
    return presence


def _omit_present_leaves(managed: dict, user: dict) -> dict:
    """The managed leaves *user* does not set. YAML ``null`` counts as not set."""
    out: dict = {}
    for key, value in managed.items():
        user_value = user.get(key)
        if user_value is None:
            out[key] = value
        elif isinstance(value, dict) and isinstance(user_value, dict):
            if nested := _omit_present_leaves(value, user_value):
                out[key] = nested
    return out


def _seeds(user: dict, *, strict: bool = False, expand: bool = True) -> dict:
    """The managed leaves a load fills in for *user*, a raw or expanded user ``config.yaml``."""
    managed = load_managed_config(strict=strict)
    if not managed:
        return {}
    from hermes_cli.config import _expand_env_vars, _normalize_root_model_keys

    normalized = _normalize_root_model_keys(_expand_env_vars(managed) if expand else managed)
    return _omit_present_leaves(promote_bare_models({}, normalized)[1], _user_presence(user))


def apply_managed_overlay(
    config: dict, *, user_raw: Optional[dict] = None, strict: bool = False, expand: bool = True,
) -> dict:
    """Fill the leaves the user did not set with the managed config's values.

    The managed config is a seed, not a lock: a leaf the user set wins, per leaf. When *config* already
    holds the schema defaults, pass the user's own document as *user_raw*, or the defaults would pass
    for the user's values. ``${VAR}`` refs in the managed config expand against the PROCESS env only; a
    bare root ``model: x/y`` string is promoted to ``model.default``. Returns ``config`` unchanged when
    there is nothing to fill in; an error also returns it unchanged, or raises under *strict*. Otherwise
    returns a merged copy. Use ``expand=False`` only for provenance reads that must retain the original
    templates in both layers.
    """
    try:
        seeds = _seeds(config if user_raw is None else user_raw, strict=strict, expand=expand)
        if not seeds:
            return config
        from hermes_cli.config import _deep_merge
        return _deep_merge(*promote_bare_models(config, seeds))
    except Exception:
        if strict:
            raise
        logger.warning("managed scope: failed to apply config overlay", exc_info=True)
        return config


def drop_unwritten_seeds(config: dict, user_raw: dict, keep: set) -> dict:
    """*config* without the seeds a load put there, so that load -> save leaves a seed a seed and a later
    managed change still applies. Dropped: a leaf *user_raw* (the file on disk) does not set and whose
    value is still the seed. A changed value, or a path in *keep*, is the user's and stays."""
    def drop(target: dict, seeds: dict, path: tuple) -> dict:
        out = dict(target)
        for key, seed in seeds.items():
            here = (*path, key)
            if key not in out or here in keep:
                continue
            if seed and isinstance(seed, dict) and isinstance(out[key], dict):
                out[key] = drop(out[key], seed, here)
                if not out[key]:  # the section was the seed's alone
                    del out[key]
            elif out[key] == seed:
                del out[key]
        return out

    try:
        return drop(config, _seeds(user_raw), ())
    except Exception:
        logger.warning("managed scope: failed to leave the seeds out of a save", exc_info=True)
        return config


def _flatten_keys(d: dict, prefix: str = "") -> set:
    keys: set = set()
    for k, v in d.items():
        dotted = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict) and v:
            keys |= _flatten_keys(v, dotted)
        else:
            keys.add(dotted)
    return keys


def managed_config_keys() -> set:
    """Dotted leaf keys pinned by the managed config (e.g. {'model.default'})."""
    return _flatten_keys(load_managed_config())


def is_key_managed(dotted_key: str) -> bool:
    """True if the exact dotted config key is pinned by the managed layer."""
    return dotted_key in managed_config_keys()


def is_env_managed(name: str) -> bool:
    """True if the env var name is pinned by the managed .env layer."""
    return name in load_managed_env()


def pinned_terminal_backend() -> Optional[str]:
    """The non-empty ``terminal.backend`` the managed config pins, or None. An empty or null value
    names no backend to run, so it pins nothing."""
    terminal = apply_managed_overlay({}).get("terminal")
    backend = terminal.get("backend") if isinstance(terminal, dict) else None
    return (backend.strip() or None) if isinstance(backend, str) else None
