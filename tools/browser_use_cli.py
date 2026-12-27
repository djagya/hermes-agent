"""``browser_exec``: drive a real browser through the Browser Use CLI engine (browser-harness,
https://browser-use.com), Hermes' only core browser tool.

The harness speaks CDP to whatever ``browser.session`` resolved for the call: an operator
``BU_CDP_*`` endpoint, a ``/browser connect`` override, a cloud provider's session, or a local browser
(real profile, Lightpanda, or the packaged Chromium started by ``browser.launcher``).
"""

import contextlib
import contextvars
import functools
import importlib
import importlib.util
import json
import logging
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional
from urllib.parse import urlsplit

from hermes_cli import browser_connect
from hermes_cli.process_identity import (
    own_process_groups, register_child, release_process_group_once_empty, spawn_env, spawned_by_this_process)
from hermes_constants import get_hermes_home, hermes_home_key
from pm.environments import site_import_paths
from tools import browser_harness_lease as harness_lease
from tools.browser_harness_dirs import (
    daemon_env, daemon_identity, harness_current_target, harness_endpoint, harness_owner, harness_pid_file,
    namespace_harness_dirs, sidecar_daemon_name)
from browser.lightpanda import merge_sane_path
from browser import session_lifecycle
from browser.session import REAL_PROFILE_SUFFIX, keeps_sign_ins, register_real_profile_session
from browser.session_lifecycle import record_session_created_targets
from browser.session_real_profile import superseded_copy_endpoints
from terminal_backends.local import served_profile_child_env
from tools.browser_use_shot import ACTIVATE_NEVER, CREATED_TARGETS_ENV, harness_command
from utils import is_truthy_value
from approval.gate import check_execute_code_guard
from browser.exec_workspace import UnshowableWorkspaceFile, WorkspaceSnapshot
from tools.context import clear_current_thread_interrupt
from tools.registry import tool_error

logger = logging.getLogger(__name__)

_BROWSER_USE_PROVIDER = "browser-use"
# The one credential the harness itself reads (BU_AUTOSPAWN of a Browser Use cloud browser).
_HARNESS_PASSTHROUGH_KEYS: tuple[str, ...] = ("BROWSER_USE_API_KEY",)

# Cloud daemon names become the BU_NAME env var
_SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")

# Set on the env dict by the CDP resolvers when the resolved browser is EXCLUSIVE to this named session
# (per-name provider / named BU cloud / Lightpanda). Popped before the subprocess launches — never exported.
_PRIVATE_BROWSER_SENTINEL = "_HERMES_BU_PRIVATE_BROWSER"
# Internal route provenance: this exec resolved to a browser on the Bot Desktop display and must use
# the same human-control lease fence as the built-in browser tools. Popped before launching the CLI.
_BOT_DESKTOP_BROWSER_SENTINEL = "_HERMES_BU_BOT_DESKTOP_BROWSER"
# The note when the consented real profile could not load (the route fell back). Popped before launch.
_REAL_PROFILE_FALLBACK_SENTINEL = "_HERMES_BU_REAL_PROFILE_FALLBACK"
# local=True whose real profile could not load: run on the local sidecar browser. Popped before launch.
_LOCAL_FALLBACK_SENTINEL = "_HERMES_BU_LOCAL_FALLBACK"
# The session key the real-profile route registered its browser under. Popped before launch.
_REAL_PROFILE_KEY_SENTINEL = "_HERMES_BU_REAL_PROFILE_KEY"
# Where new/hidden tabs may be brought to the front: a browser_use_shot.ACTIVATE_* mode. Popped before launch.
_CLOUD_BROWSER_SENTINEL = "_HERMES_BU_CLOUD_BROWSER"

# Prepended in monolith managed mode. browser_harness opens every tab in the
# background (new_tab() and a named daemon's own tab use Target.createTarget background=True) and
# switch_tab() attaches without activating, so the page the agent drives is `hidden` and unfocused: sites
# see a page nobody is looking at, Chrome throttles its timers, and a human handoff opened on whatever tab
# happened to be in front. A managed slot belongs to one lease, so bringing the agent's tab forward
# displaces nobody: switch_tab() activates by default, and each call starts with the attached tab in front.
# Target.activateTarget (switch_tab(activate=True)) makes the tab visible but leaves the window without
# keyboard focus (document.hasFocus() false, measured on a slot); Page.bringToFront also focuses it.
_MANAGED_FRONT_TAB_PREAMBLE = """\
# hermes: managed slot works in the front, focused tab
def _hermes_front_tab():
    try:
        import browser_harness.helpers as _bh
        if not getattr(_bh, "_hermes_front_tab_patched", False):
            _switch = _bh.switch_tab

            def switch_tab(target, activate=True):
                sid = _switch(target, activate=activate)
                if activate:
                    try:
                        _bh.cdp("Page.bringToFront")
                    except Exception:
                        pass
                return sid

            _bh.switch_tab = switch_tab
            _bh._hermes_front_tab_patched = True
        globals()["switch_tab"] = _bh.switch_tab
        _bh.cdp("Page.bringToFront")
    except Exception:
        pass
_hermes_front_tab()
del _hermes_front_tab
"""

# The harness reports any 403 from the CDP endpoint as Chrome's "Allow remote debugging" popup. Behind
# monolith browser-control a 403 is the gate refusing a lease token; say that instead.
_GATE_REFUSED_HINT = (
    "managed browser gate refused the lease (HTTP 403): it expired, was released or recycled, or a "
    "human holds the browser. Retry the call; there is no Chrome popup to accept."
)
# dlz: The harness prints this when control's gate accepted the lease but could not reach the
# slot's Chrome in time; its "click Allow in Chrome" advice is wrong for a managed slot.
_HANDSHAKE_MARKERS = ("CDP WS handshake failed", "timed out during opening handshake")
_SLOT_UNREACHABLE_HINT = (
    "the browser slot did not answer (control could not reach its Chrome); retry once, then report. "
    "There is no Chrome popup to accept."
)


# dlz: 104 of 193 evaluate timeouts fell right after a memcg OOM kill of the slot's renderer,
# and the model was only ever told "timed out".
_RENDERER_OOM_HINT = (
    "the browser slot's Chrome was killed for memory (OOM) during this call, so the page or tab is gone: "
    "reload it and keep the page lighter (close extra tabs, extract in smaller pieces). This is not a page bug."
)
_CRASH_MARKERS = ("timed out", "Target crashed", "targetCrashed", "Inspected target navigated or closed")


def _slot_oom_hint(env: dict, started: float) -> str:
    """The OOM hint when control saw an oom_kill on this call's slot since ``started`` (epoch), else ''."""
    slot_id = str(env.get("HERMES_BROWSER_SLOT_ID") or "")
    if not slot_id:
        return ""
    try:
        from tools.browser_control_route import slot_status
        last = float(slot_status(slot_id).get("last_oom_at") or 0)
    except Exception:  # health: allow BLE001 -- advisory only; the exec result stands without it
        return ""
    return _RENDERER_OOM_HINT if last >= started - 1.0 else ""


# dlz: harness 0.1.13 run.py runs ensure_daemon() (the CDP connect) before
# exec(code): a connect failure exits 1 before any of the code ran. The first line of the piped code
# writes one byte to an inherited pipe whose read end only this process holds: once written, user code
# cannot take it back (a marker file could be unlinked). The write is not guarded, so a
# failure to record raises before any user code runs. "No byte" is therefore the structured proof that
# execution never started; stderr text alone is not (user code can print the same phrase).
_EXEC_STARTED_FD_ENV = "HERMES_BU_EXEC_STARTED_FD"
# The child's write end is closed right after the byte (user code could otherwise reopen
# /proc/self/fd/<n> read-only and drain it). The preamble is sent only when a pipe was armed.
_EXEC_STARTED_PREAMBLE = (
    f'(lambda _o, _f: (_o.write(_f, b"1"), _o.close(_f)))'
    f'(__import__("os"), int(__import__("os").environ.pop("{_EXEC_STARTED_FD_ENV}")))\n'
)


def _arm_exec_start(env: dict) -> Optional[tuple[int, int]]:
    """A non-blocking pipe for the start byte; None (no retry ever: fail closed) when one cannot be made."""
    if os.name == "nt":
        return None
    try:
        read_fd, write_fd = os.pipe()
        os.set_blocking(read_fd, False)
    except OSError:
        return None
    env[_EXEC_STARTED_FD_ENV] = str(write_fd)
    return read_fd, write_fd


def _exec_start_seen(env: dict, pipe: Optional[tuple[int, int]]) -> bool:
    """Close the pipe; True when the code's first line ran (or the pipe could not be read: fail closed)."""
    env.pop(_EXEC_STARTED_FD_ENV, None)
    if pipe is None:
        return True
    read_fd, write_fd = pipe
    with contextlib.suppress(OSError):
        os.close(write_fd)
    try:
        return bool(os.read(read_fd, 1))
    except BlockingIOError:
        return False
    except OSError:
        return True
    finally:
        with contextlib.suppress(OSError):
            os.close(read_fd)


def _managed_connect_failure(stderr: str) -> str:
    """'gate' (403 on the lease), 'handshake' (slot Chrome did not answer) or '' for a managed harness stderr.
    Both fail at daemon connect, before any of the code ran, so one re-route retry is safe."""
    text = stderr or ""
    if "permission-blocked" in text:
        return "gate"
    if any(marker in text for marker in _HANDSHAKE_MARKERS):
        return "handshake"
    return ""


# Prepended whenever a workspace is set: the description calls the workspace dir `workspace`, and models use
# it as a bare name.
_WORKSPACE_PREAMBLE = 'workspace = __import__("os").environ.get("BH_AGENT_WORKSPACE", "")\n'

# A JS SyntaxError from js() is almost always Python escaping: in a plain (even triple-quoted) Python string,
# \n turns into a real newline inside a JS string literal and \" or \/ lose their backslash. A bad CSS
# selector also reports a SyntaxError ("Failed to execute 'querySelector…'"); that one is a real selector bug.
_JS_SYNTAX_RE = re.compile(r"JavaScript evaluation failed[^\n]*SyntaxError")
_JS_SYNTAX_HINT = (
    "browser_exec: the JavaScript did not parse, most likely because Python rewrote it first (in a plain "
    "Python string \\n becomes a real newline and \\\" or \\/ lose their backslash). Pass the JS as a raw "
    "string r'''…''' or build it with json.dumps, then retry."
)
_STDERR_TRUNCATED = "\n… (stderr truncated) …\n"
_STDERR_HEAD_CHARS = 1000

# Prepended to the model's code for named sessions on SHARED browsers (a /browser connect CDP override): the
# harness daemon attaches to the first existing page at startup, so two fresh named daemons can land on the
# SAME tab. Steering each onto a tab it created prevents clobbering. Runs once per daemon (marker keyed by
# BU_NAME + daemon pid).
_OWN_TAB_PREAMBLE = """\
# hermes: pin this named session to its own tab (once per daemon process)
def _hermes_ensure_own_tab():
    import os as _os, tempfile as _tf
    _name = _os.environ.get("BU_NAME", "default")
    try:
        # Key the marker by the daemon's pid so a daemon restart (which
        # re-attaches to the first shared page) re-pins automatically,
        # while agent-driven tab switches mid-session are left alone.
        from browser_harness import _ipc as _bipc
        _dpid = _bipc.pid_path(_name).read_text().strip() or "0"
    except Exception:
        _dpid = "0"
    _uid = _os.getuid() if hasattr(_os, "getuid") else 0
    _marker = _os.path.join(
        _tf.gettempdir(), "hermes-bu-owntab-%s-%s-%s" % (_uid, _name, _dpid)
    )
    if _os.path.exists(_marker):
        return
    try:
        # Force a fresh target: new_tab() would REUSE a blank current tab,
        # which is exactly the tab a sibling daemon may also hold.
        _tid = cdp("Target.createTarget", url="about:blank").get("targetId")
        if _tid:
            switch_tab(_tid)
    except Exception:
        pass  # best-effort: worst case is pre-fix behavior
    try:
        # Shared temp root + predictable name: never truncate through a planted symlink.
        _os.close(_os.open(_marker, _os.O_WRONLY | _os.O_CREAT | getattr(_os, "O_NOFOLLOW", 0), 0o600))
    except OSError:
        pass
_hermes_ensure_own_tab()
del _hermes_ensure_own_tab
"""

_DEFAULT_TIMEOUT_S = 300
_MIN_TIMEOUT_S = 5
_MAX_TIMEOUT_S = 1800
_STDERR_CAP_CHARS = 4000  # total, including the truncation marker

_TASK_ID_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")  # filesystem-safe task ids
# Screenshot paths printed by capture_screenshot(): POSIX or Windows drive-letter absolute.
_IMAGE_PATH_RE = re.compile(r"((?:[A-Za-z]:[\\/]|/)[^\s\"']+?\.(?:png|jpe?g|webp))", re.IGNORECASE)
# Any printed image path, relative ones included (the PIN window's backstop; ``/a/b.png``, ``C:\\a.png``, ``p/x.png``).
_PRINTED_IMAGE_RE = re.compile(r"(?<![\w./\\-])[\w./\\:-]+?\.(?:png|jpe?g|webp)", re.IGNORECASE)
# http(s) URL literals in exec code, checked against the browser URL policy
_URL_RE = re.compile(r"https?://[^\s'\"\\)]+", re.IGNORECASE)


def _quiet(fn: Callable[[], Any], default: Any, log_prefix: str = "") -> Any:
    """``fn()``, or ``default`` on any exception (debug-logged when ``log_prefix`` is set)."""
    try:
        return fn()
    except Exception as e:
        if log_prefix:
            logger.debug("%s: %s", log_prefix, e)
    return default


def _lazy_call(module: str, name: str, default: Any, log_prefix: str) -> Any:
    """Call ``module.name()`` resolved at call time (tests stub the module / patch the
    attribute); on any failure log ``log_prefix`` and return ``default``."""
    return _quiet(lambda: getattr(importlib.import_module(module), name)(), default, log_prefix)


def _real_profile_consented() -> bool:
    return _lazy_call("browser.session_cloud", "use_real_profile", False, "real-profile consent lookup failed")


def _set_cdp_env(env: dict, cdp: str) -> None:
    """Export a CDP endpoint under the BU_CDP_* contract (http(s) → URL, else WS)."""
    env["BU_CDP_URL" if cdp.startswith(("http://", "https://")) else "BU_CDP_WS"] = cdp


def _has_cdp_env(env: dict) -> bool:
    return bool(env.get("BU_CDP_WS") or env.get("BU_CDP_URL"))


def _export_session_cdp(env: dict, get_session_info: Callable[[str], Any], cache_key: str,
                        fail_msg: Callable[[Exception], str], no_cdp_msg: str) -> Optional[str]:
    """Export the CDP endpoint from ``get_session_info(cache_key)``; error string on failure / no CDP."""
    try:
        cdp = str((get_session_info(cache_key) or {}).get("cdp_url") or "")
    except browser_connect.RealProfileSettingsUnreadable:
        raise  # not a browser that failed to start: _route_exec stops the call
    except Exception as e:
        return fail_msg(e)
    if not cdp:
        return no_cdp_msg
    _set_cdp_env(env, cdp)
    return None


class _CodeUrlVerdict(NamedTuple):
    """What one pass over a code blob's URL literals decided (see ``_code_url_verdict``)."""

    blocked: Optional[str]
    local_sidecar: bool


def _code_url_verdict(code: str) -> _CodeUrlVerdict:
    """One pass over the code's URL literals: the blocking error, if any, and whether the call must run on
    the hybrid LOCAL sidecar. Each URL's routing predicate is evaluated ONCE and feeds both answers: it
    resolves DNS unmemoised, so a rebinding host evaluated twice could relax the private-address floor and
    still route to the cloud provider."""
    from tools.browser_url_policy import evaluate_url_safety, hybrid_routes_locally
    local_sidecar = False
    for url in _URL_RE.findall(code or ""):
        routes_local = hybrid_routes_locally(url)
        local_sidecar = local_sidecar or routes_local
        err = evaluate_url_safety(url, auto_local=routes_local)
        if err:
            return _CodeUrlVerdict(err.get("error", "Blocked: unsafe URL"), local_sidecar)
    return _CodeUrlVerdict(None, local_sidecar)


def _harness_credentials() -> dict:
    """The harness's own credential from the active profile's secret scope, never ``os.environ``: under
    multiplex that holds the LAUNCH profile's key, and a served profile's browser runs on its own (or none)."""
    from agent.secret_scope import current_secret_scope, get_secret, serves_routed_profile
    routed = serves_routed_profile()
    scope = (current_secret_scope() or {}) if routed else {}
    values = {key: (scope.get(key) if routed else get_secret(key)) for key in _HARNESS_PASSTHROUGH_KEYS}
    return {key: value for key, value in values.items() if value is not None}


def _base_subprocess_env() -> dict:
    from browser.session import build_browser_env
    env = build_browser_env()
    env.update(_harness_credentials())
    # The harness runs on Hermes's own interpreter, but a bundled Desktop install boots that
    # interpreter with no venv to activate, and the harness's daemon re-runs sys.executable.
    # Point PYTHONPATH at the harness's site dir plus its .pth entries (e.g. _hermes_hpkg.pth
    # for cdp_use.hpkg), replacing whatever the agent process inherited, so both the CLI and
    # its daemon import the same packages.
    env.pop("PYTHONHOME", None)
    site_dir = _harness_site_dir()
    if site_dir:
        env["PYTHONPATH"] = _harness_pythonpath(site_dir)
    else:
        env.pop("PYTHONPATH", None)
    # Profile workers can inherit a version-manager-only PATH; the CLI's shell helpers need /usr/bin.
    env["PATH"] = merge_sane_path(env.get("PATH", ""))
    env.setdefault("ANONYMIZED_TELEMETRY", "false")
    # Hermes pins the harness. Keep its update instructions out of model-visible stderr (#163485).
    env.setdefault("BH_UPDATE_CHECK", "0")
    # A Hermes session names a daemon, not an owner on the default daemon. Without this, the CLI
    # aliases an absent name to default even during --reload, stopping the wrong browser.
    env["BH_NAMED_LOCAL_DAEMON"] = "1"
    # Pin the same tab owner the vault asks for before the CLI reads the workspace's .env.
    env["BH_OWNER"] = harness_owner(env)
    # The harness reuses any live daemon of a BU_NAME in its runtime dir, and that dir is per OS user:
    # every profile (served, CLI, cron) gets its own, or one drives another's attached browser (#149829).
    # The Bot Desktop merges its sandbox XDG_CONFIG_HOME into the env: the dirs resolve against the profile's own
    # (the env before that merge, so no second read of the publication), or starting or stopping the screen
    # renames every daemon and orphans the live ones.
    profile_xdg = served_profile_child_env(inherit_credentials=False).get("XDG_CONFIG_HOME", "")
    namespace_harness_dirs(env, hermes_home_key(), {**env, "XDG_CONFIG_HOME": profile_xdg})
    # A daemon the CLI starts inherits this tag; _own_harness_daemon owns only one that names us.
    env.update(spawn_env("browser-harness-daemon"))
    # dlz: harness auto-recording screenshots every action outside the payment capture guard.
    # BH_RECORD=0 outranks the harness config file and refuses start_recording(); always forced.
    env["BH_RECORD"] = "0"
    # dlz: the controller key stays in Hermes (browser_control does control calls for the model); no
    # harness child, nor the model code it runs, ever inherits it, whatever the backend.
    env.pop("HERMES_BROWSER_CONTROL_KEY", None)
    env.pop("HERMES_BROWSER_CONTROL_KEY_FILE", None)
    return env


def _read_browser_cfg() -> dict:
    """Return the ``browser:`` config section, or {} on any failure."""
    try:
        from browser.session_cloud import browser_section
        return browser_section()
    except Exception as e:
        logger.debug("Could not read browser config section: %s", e)
        return {}


def _use_gateway(browser_cfg: dict) -> bool:
    """True when the browser section selects the Nous Tool Gateway — by the current ``hermes tools``
    picker row (``cloud_provider: nous``) or the pre-picker ``use_gateway: true`` flag. Reading only
    the legacy flag missed every picker-configured gateway, and the direct-API branch it fell into
    holds no credentials in managed mode (#108310)."""
    if is_truthy_value(browser_cfg.get("use_gateway"), default=False):
        return True
    try:
        from tools.tool_backend_helpers import NOUS_MANAGED_PROVIDER
    except Exception:  # pragma: no cover — helper ships with the package
        return False
    return str(browser_cfg.get("cloud_provider") or "").strip().lower() == NOUS_MANAGED_PROVIDER


def is_legacy_browser_use_cloud_config(browser_cfg: dict) -> bool:
    """True for pre-CLI direct-API Browser Use cloud configs: no cloud_provider (or ``browser-use``), not the
    Nous gateway, and BROWSER_USE_API_KEY set; the CLI then reaches Browser Use cloud natively."""
    if not isinstance(browser_cfg, dict):
        return False
    provider = str(browser_cfg.get("cloud_provider") or "").strip().lower()
    if provider not in {"browser-use", ""} or _use_gateway(browser_cfg):
        return False
    return _browser_use_api_key_set()


def _browser_use_api_key_set() -> bool:
    """BROWSER_USE_API_KEY for the served profile: the only credential Hermes autospawns BU cloud with.
    Profile-scoped so a multiplexed secondary never inherits the default's cloud mode."""
    from agent.secret_scope import get_secret
    return bool(get_secret("BROWSER_USE_API_KEY", ""))


def _harness_site_dir() -> Optional[str]:
    """The site dir Hermes's interpreter imports ``browser_harness`` from, or None."""
    spec = importlib.util.find_spec("browser_harness")
    if spec is None or not spec.origin:
        return None
    return str(Path(spec.origin).resolve().parent.parent)


def _harness_pythonpath(site_dir: str) -> str:
    """``site_dir`` plus plain-path entries from its ``.pth`` files (e.g. ``_hermes_hpkg.pth``
    for bundled ``cdp_use.hpkg``), since Python does not process ``.pth`` files on ``PYTHONPATH``."""
    paths: list[str] = []
    for entry in (part for part in site_dir.split(os.pathsep) if part):
        paths.append(entry)
        site_path = Path(entry)
        if site_path.is_dir():
            with contextlib.suppress(OSError, ValueError):
                paths.extend(site_import_paths(site_path)[1:])
    return os.pathsep.join(dict.fromkeys(paths))


def _find_cli() -> Optional[list[str]]:
    """The Browser Use CLI's engine (browser-harness) is a core dependency of Hermes's own venv,
    so every install, the Desktop bundle included, runs it on the current interpreter."""
    if _harness_site_dir() is None:
        return None
    return [sys.executable, "-m", "browser_harness.run"]


def browser_exec_available() -> bool:
    """check_fn: browser-harness is importable (a core dependency). Never launches or opens sockets."""
    return _find_cli() is not None


# The user's code runs as its own compiled unit after Hermes' preambles, so its tracebacks name this file
# with the user's own line numbers (the stacked preambles pushed them about 40 lines down).
_USER_CODE_FILE = "<browser_exec>"


def _piped_script(prelude: str, code: str) -> str:
    """What browser_exec pipes to the harness. Without a prelude the code goes as is: the harness reads
    its first line (start_remote_daemon / stop_remote_daemon) to tell cloud admin calls apart."""
    if not prelude:
        return code
    return prelude + f"exec(compile({code!r}, {_USER_CODE_FILE!r}, 'exec'), globals())\n"


def _syntax_error_text(e: SyntaxError) -> str:
    """The user's line, a caret under the fault and one sentence; nothing was sent to the browser."""
    head = f"browser_exec: your Python does not compile ({type(e).__name__}: {e.msg})"
    if not e.lineno:  # no line to point at (a NUL byte in the code)
        return f"{head}.\nNothing ran and the browser was not touched; fix the code and retry."
    line = (e.text or "").rstrip("\n")
    caret = " " * max((e.offset or 1) - 1, 0) + "^"
    return (f"{head} at line {e.lineno}:\n"
            f"{line}\n{caret}\nNothing ran and the browser was not touched; fix that line and retry.")


def _cap_stderr(stderr: str) -> str:
    """Cap stderr at _STDERR_CAP_CHARS keeping head AND tail: a traceback's final exception line is last."""
    if len(stderr) <= _STDERR_CAP_CHARS:
        return stderr
    tail = _STDERR_CAP_CHARS - _STDERR_HEAD_CHARS - len(_STDERR_TRUNCATED)
    return stderr[:_STDERR_HEAD_CHARS] + _STDERR_TRUNCATED + stderr[-tail:]


def _control_is_managed() -> bool:
    """dlz: monolith browser-control mode (``tools/browser_control_route.py``). An unimportable route module
    fails closed: browser_exec then refuses instead of launching a local or cloud browser."""
    try:
        from tools.browser_control_route import is_managed
        return is_managed()
    except Exception:  # health: allow BLE001 -- a broken import or probe must not mean "unmanaged"
        logger.exception("browser_exec: managed-browser probe failed; refusing unmanaged fallback")
        return True


def _workspace_dir(task_id: Optional[str]) -> Optional[str]:
    """Stable per-task scratch dir that persists across browser_exec calls"""
    if os.environ.get("BH_AGENT_WORKSPACE"):
        return os.environ["BH_AGENT_WORKSPACE"]
    try:
        safe = _TASK_ID_SAFE_RE.sub("_", str(task_id or "default"))[:80] or "default"
        path = Path(get_hermes_home()) / "cache" / "browser-use" / "workspace" / safe
        path.mkdir(parents=True, exist_ok=True)
        return str(path)
    except Exception as e:
        logger.debug("browser_exec workspace unavailable: %s", e)
        return None


def _is_fresh_file(path: str, since: float) -> bool:
    try:
        return os.path.isfile(path) and os.path.getmtime(path) >= since - 1
    except OSError:
        return False


def _fresh_screenshots(stdout: str, since: float) -> list[str]:
    """The screenshot paths printed during this exec that exist and were written after the exec started."""
    return [path for path in dict.fromkeys(_IMAGE_PATH_RE.findall(stdout or "")) if _is_fresh_file(path, since)]


# While a customer PIN (browser_vault set_pin) may be on the page, a capture is refused before the code runs (the
# image would show the PIN as pixels, which no text mask reaches). The backstop below catches an image the code made
# without naming a capture call: it is deleted and its path replaced in the result, so no file or vision tool opens it.
_PIN_SCREENSHOT_NOTE = ("[screenshot withheld: a customer PIN was filled in this profile in the last 15 minutes; "
                        "text snapshots stay available (masked)]")
# On top of the payment guard's capture words (browser_payment_privacy._wants_capture).
_PIN_CAPTURE_EXTRA = ("capturesnapshot", "beginframe")


def _pin_capture_refusal(code: str, task_id: Optional[str]) -> Optional[str]:
    """browser_exec, before anything runs: a capture call while a customer PIN is held is refused."""
    from agent.redact_vault import browser_task_holds_pin
    from tools.browser_payment_privacy import _wants_capture

    if (_wants_capture(code) or any(t in (code or "").lower() for t in _PIN_CAPTURE_EXTRA)) \
            and browser_task_holds_pin(task_id or "default"):
        return json.dumps({"success": False, "error_type": "pin_screenshot_blocked",
                           "error": f"{_PIN_SCREENSHOT_NOTE} Nothing ran."})
    return None


def _written_images(printed: str, since: float) -> dict[str, str]:
    """``{printed text: file}`` for every image this exec printed (a relative path is the exec's working directory's)
    and, unprinted, every image file it left in that directory."""
    here = os.getcwd()
    found = {t: os.path.join(here, t) for t in dict.fromkeys(_PRINTED_IMAGE_RE.findall(printed))}
    try:
        with os.scandir(here) as entries:
            found.update({e.path: e.path for e in entries if _PRINTED_IMAGE_RE.fullmatch(e.name)})
    except OSError:
        pass
    return {text: path for text, path in found.items() if _is_fresh_file(path, since)}


def _withhold_pin_images(stdout: str, stderr: str, started: float, task_id: Optional[str]):
    """``(stdout, stderr, withheld)``: while a customer PIN is held (browser_vault set_pin: the task's mask, and
    15 minutes for the profile) every image file this call wrote is deleted and its printed path leaves both
    texts. Runs on the raw texts, before the vault mask, which can change a path's digits; ``withheld`` is
    None outside that window."""
    from agent.redact_vault import browser_task_holds_pin

    if not browser_task_holds_pin(task_id or "default"):
        return stdout, stderr, None
    written = _written_images(f"{stdout}\n{stderr}", started)
    for path in dict.fromkeys(written.values()):
        try:
            os.unlink(path)
        except OSError:
            logger.warning("browser_exec: could not delete a withheld screenshot")
    for text in sorted(written, key=len, reverse=True):  # a longer path first
        stdout, stderr = stdout.replace(text, _PIN_SCREENSHOT_NOTE), stderr.replace(text, _PIN_SCREENSHOT_NOTE)
    return stdout, stderr, bool(written)


def _with_screenshot(result: dict[str, Any], proc: Any, started: float, withheld: Optional[bool]):
    """The tool result with this call's last stdout screenshot: attached for a native-vision model, else its path.
    While a customer PIN is held (``withheld`` not None) nothing is attached. Outside that window a stderr path
    is neither attached nor touched."""
    from tools.registry import tool_result

    if withheld is not None:
        if withheld:
            result["screenshot_withheld"] = _PIN_SCREENSHOT_NOTE
        return tool_result(result)
    screenshots = _fresh_screenshots(proc.stdout, started)
    if screenshots:
        result["screenshot_path"] = screenshots[-1]
        native = _native_screenshot_result(result, screenshots[-1])
        if native is not None:
            return native
    return tool_result(result)


def _native_screenshot_result(result: dict[str, Any], path: str) -> Optional[dict[str, Any]]:
    """Build a multimodal tool result attaching path for vision models"""
    try:
        from tools.vision_tools import (_EMBED_MAX_DIMENSION,
                                        _resize_image_for_vision, _should_use_native_vision_fast_path)
        from tools.vision_tools_history_budget import resolve_embed_target_bytes
        if not _should_use_native_vision_fast_path():
            return None
        # History-reuse cap: this data URL bakes into the tool result and is re-sent every later turn —
        # same policy as the vision_analyze native embed.
        data_url = _resize_image_for_vision(Path(path), mime_type="image/png",
                                            max_base64_bytes=resolve_embed_target_bytes(),
                                            max_dimension=_EMBED_MAX_DIMENSION, force_jpeg=True)
        text = json.dumps(result, ensure_ascii=False)
        attached = text + "\n\nThe screenshot from this call is attached — inspect it with your native vision."
        return {"_multimodal": True, "text_summary": text, "meta": {"screenshot_path": path, "native_vision": True},
                "content": [{"type": "text", "text": attached}, {"type": "image_url", "image_url": {"url": data_url}}]}
    except Exception as e:
        logger.debug("Native screenshot attach failed (falling back to text): %s", e)
        return None


def _served_profile_tag() -> str:
    """``""`` outside a served-profile scope (every legacy key stays byte-identical); under a
    multiplexed turn, the routed profile's home key — one profile's browser must never be handed
    to another that happens to use the same session name or task id (#110032)."""
    from hermes_constants import get_hermes_home_override, hermes_home_key
    return "" if get_hermes_home_override() is None else hermes_home_key()


def _backend_cache_key(task_id: Optional[str], session_name: str = "", sidecar: bool = False) -> str:
    """Session-cache key for a backend browser: named sessions get their own; served profiles get their own.
    ``sidecar`` appends the hybrid ``::local`` suffix, which makes ``_get_session_info`` build local Chromium
    even when a cloud provider is configured."""
    key = f"bu-named-{session_name}" if session_name else (task_id or "browser-exec-default")
    tag = _served_profile_tag()
    key = f"{key}@{tag}" if tag else key
    return f"{key}::local" if sidecar else key


def _export_real_profile_note(env: dict, key: str) -> None:
    """The session layer decides real profile vs fresh browser once per key; carry its note (if it fell
    back) so the result reports the browser this call actually drives."""
    from browser.session import real_profile_note
    note = real_profile_note(key)
    if note:
        env.setdefault(_REAL_PROFILE_FALLBACK_SENTINEL, note)


def _mark_local_browser(env: dict, session: dict, key: str) -> None:
    """Flags for a LOCAL session browser: it runs on the Bot Desktop display (lease fence), and unless a
    persistent profile / the real-profile browser is shared by every key, it is exclusive to this key (no
    own-tab preamble: nothing to share a tab with)."""
    features = session.get("features") or {}
    env[_BOT_DESKTOP_BROWSER_SENTINEL] = "lightpanda" if features.get("lightpanda") else "local"
    if not session.get("shared_profile") and not features.get("real_profile"):
        env[_PRIVATE_BROWSER_SENTINEL] = "1"
    _export_real_profile_note(env, key)


def _resolve_local_cdp(env: dict, task_id: Optional[str], session_name: str = "",
                       sidecar: bool = False) -> Optional[str]:
    """Local browser for this cache key through the session layer: the consented real profile, Lightpanda
    (``browser.engine: lightpanda``), or the packaged Chromium. Never the harness's own discovery of the
    user's installed Chrome (chrome://inspect toggle + Allow popup per run, blocked on Chrome >=136)."""
    from browser.lightpanda import using_lightpanda_engine
    from browser.session import get_session_info
    key = _backend_cache_key(task_id, session_name, sidecar)
    session: dict = {}

    def _session_info(cache_key: str) -> dict:
        session.update(get_session_info(cache_key) or {})
        return session

    if _quiet(using_lightpanda_engine, False):
        fail = lambda e: (f"Lightpanda could not be started: {e} Set browser.engine to auto "
                          "to use local Chrome, or switch backends via `hermes tools` → Browser Automation.")
    else:
        fail = lambda e: (f"The local browser could not be started: {e} "
                          "Run `hermes tools` → Browser Automation to (re)install Chromium, or switch backends.")
    err = _export_session_cdp(env, _session_info, key, fail, "The local browser session returned no CDP endpoint.")
    if err is None:
        _mark_local_browser(env, session, key)
    return err


def _resolve_backend_cdp(
    env: dict,
    task_id: Optional[str],
    session_name: str = "",
    mode: str = "",
    identity: str = "",
    qa_targets: Optional[list[str]] = None,
    force_local_sidecar: bool = False,
    wait_s: Optional[float] = None,
) -> Optional[str]:
    """Point the harness at the configured backend's CDP endpoint; error string on failure.

    Precedence: (1) ``BU_CDP_WS``/``BU_CDP_URL`` already in env (operator override); (2) ``BROWSER_CDP_URL``
    env / ``browser.cdp_url`` (``/browser connect``); (3) a cloud provider via ``browser_session.get_session_info``
    (per-key cache, expiry, reaper, atexit; a provider failure falls back to a local browser);
    (4) the local engine — ``browser.engine: lightpanda`` or Hermes' packaged Chromium via the launcher
    (never the harness's own discovery of the user's installed Chrome); (5) BU direct-API configs WITH
    ``BROWSER_USE_API_KEY`` → None (checked before (3)): the CLI reaches BU cloud natively (BU_AUTOSPAWN); a
    keyless ``browser-use`` provider (managed-gateway autodetect, or a selection missing its key) takes (3).
    ``session_name`` (BU_NAME) keys the session cache so each name gets its OWN browser — what makes named
    sessions concurrent-safe.

    ``force_local_sidecar`` skips step (3): the call runs on the local engine under the ``::local`` cache
    key (hybrid routing; see ``browser_url_policy.hybrid_routes_locally``). It sits BELOW the two operator overrides,
    and the sidecar verdict never fires while a CDP override is set.

    dlz: when ``HERMES_BROWSER_CONTROL_URL`` or ``browser.control_url`` is set (monolith managed mode), this
    function does not consult ambient CDP overrides or local/cloud fallbacks, and ``force_local_sidecar`` is
    ignored: the managed slot is the only browser. See ``tools/browser_control_route.py``.
    """
    if _control_is_managed():
        try:
            from tools.browser_control_route import resolve_managed_cdp
        except Exception:  # health: allow BLE001 -- fail closed, never fall through to a local browser
            return "unavailable: managed browser route import failed; refusing local/cloud fallback"
        return resolve_managed_cdp(
            env,
            task_id,
            session_name,
            mode=mode,
            identity=identity,
            qa_targets=qa_targets,
            wait_s=wait_s,
        )
    if _has_cdp_env(env):
        return None
    from browser.session import get_session_info
    from browser.session_cdp import get_cdp_override
    from browser.session_cloud import get_cloud_provider
    override = _quiet(get_cdp_override, "")
    if override:
        _set_cdp_env(env, override)
        return None
    if force_local_sidecar:
        return _resolve_local_cdp(env, task_id, session_name, sidecar=True)
    provider = _quiet(get_cloud_provider, None, "Cloud provider lookup failed")
    if provider is None:
        return _resolve_local_cdp(env, task_id, session_name)

    # Browser Use direct-API configs: the CLI talks to BU cloud natively (BU_AUTOSPAWN) — the
    # legacy provider would create a second, redundant session. Nous-gateway configs (cloud_provider: nous
    # from the picker, or the pre-picker use_gateway: true) DO resolve through the provider: the gateway
    # provisions the browser server-side and returns its CDP URL. Without BROWSER_USE_API_KEY the CLI cannot
    # autospawn, and the provider is either the managed gateway (autodetect on a never-configured install) or
    # a selection missing its key; both go through the session path (gateway CDP, or the session layer's
    # local-Chromium fallback) instead of leaving the harness to hunt for an installed Chrome.
    provider_key = str(getattr(provider, "name", "") or "").strip().lower()
    if provider_key == _BROWSER_USE_PROVIDER and not _use_gateway(_read_browser_cfg()) and _browser_use_api_key_set():
        env[_PRIVATE_BROWSER_SENTINEL] = "1"  # named BU cloud browsers are exclusive to their daemon
        # Only intent: the harness attaches to a local Chrome already listening instead of autospawning, so
        # the live daemon's own report decides.
        from tools.browser_use_shot import ACTIVATE_IF_CLOUD
        env[_CLOUD_BROWSER_SENTINEL] = ACTIVATE_IF_CLOUD
        return None

    provider_name = type(provider).__name__
    session: dict = {}

    def _session_info(key: str) -> dict:
        session.update(get_session_info(key) or {})
        return session

    key = _backend_cache_key(task_id, session_name)
    err = _export_session_cdp(
        env, _session_info, key,
        lambda e: (f"Cloud browser provider {provider_name} failed to provide a session: {e}. "
                   "Fix the provider configuration or switch backends via `hermes tools` → Browser Automation."),
        f"Cloud browser provider {provider_name} returned no CDP endpoint, so browser_exec "
        "cannot drive it. Pick a CDP-capable provider via `hermes tools` → Browser Automation.",
    )
    if session.get("fallback_from_cloud"):
        # The provider failed (rate limit, quota, outage) and the session layer fell back to a LOCAL
        # browser for this key; it already carries its CDP URL.
        logger.warning("browser_exec: %s failed (%s); using local Chromium for this session",
                       provider_name, session.get("fallback_reason"))
        if err is None:
            _mark_local_browser(env, session, key)
        return err
    if err is None:
        from tools.browser_use_shot import ACTIVATE_ALWAYS
        env[_CLOUD_BROWSER_SENTINEL] = ACTIVATE_ALWAYS  # the provider's own session: the harness connects only there
    # A provider browser keyed bu-named-<name> is exclusive to this session — the
    # own-tab preamble would just leak a blank tab into it.
    if err is None and session_name:
        env[_PRIVATE_BROWSER_SENTINEL] = "1"
    return err


def _resolve_real_profile_cdp(env: dict, force_local: bool, cache_key: str = "") -> Optional[str]:
    """Point the harness at the user's real-profile copy-browser (a SNAPSHOT of their default Chromium
    profile, hermes_cli.browser_connect) when consented. Two ways in: the effective backend is already local
    (no provider, CDP override, or legacy BU cloud config) → silent upgrade; or ``force_local`` (consent-gated
    ``local`` arg) → the user's browser even under a cloud backend. Operator overrides (BU_CDP_* env,
    /browser connect, ``browser.cdp_url``) own the session either way. A launch error is returned;
    ``_route_backend`` then falls back to the normal backend and reports it, never silently."""
    if not _real_profile_consented() or _has_cdp_env(env):
        return None
    from browser.session_cdp import get_cdp_override_raw
    from browser.session_cloud import get_cloud_provider
    from browser.session_real_profile import real_profile_cdp
    if _quiet(get_cdp_override_raw, ""):
        return None
    # Only auto-upgrade genuinely-local attaches; any cloud path (provider, provider lookup failure, or
    # legacy BU cloud config) stays on its backend unless the model passes local=true.
    cloud = (_quiet(get_cloud_provider, object()) is not None
             or is_legacy_browser_use_cloud_config(_read_browser_cfg()))
    if not force_local and cloud:
        return None
    cdp, err = real_profile_cdp()
    if cdp and not err:
        _set_cdp_env(env, cdp)
        env[_BOT_DESKTOP_BROWSER_SENTINEL] = "local"  # the user's real Chromium, whatever browser.engine says
        if cache_key:  # a session record, so teardown and the janitor close this route's tabs
            rp_key = f"{cache_key}{REAL_PROFILE_SUFFIX}" if cloud else cache_key
            session_lifecycle.start_cleanup_thread()
            session_lifecycle.update_session_activity(rp_key)
            register_real_profile_session(rp_key, cdp)
            env[_REAL_PROFILE_KEY_SENTINEL] = rp_key
    return err or None


# task id -> the browser its last exec drove: {"cdp", "lease", "error"}. The vault tools re-attach to
# exactly this browser (managed mode never re-routes, a fresh lease is a different browser) and report a
# failed attach by its cause instead of as a missing page.
_VAULT_ROUTES: dict[str, dict[str, str]] = {}
_VAULT_ROUTES_MAX = 256  # the gateway is long-lived; keep the most recently used tasks
# dlz: A supervisor that failed to attach to this exact endpoint (same lease URL) is not
# retried for this long: every exec on a slot with hung tabs re-paid the 15 s start budget (48-54 s execs).
_ATTACH_FAILURE_CACHE_S = 60.0
_attach_failures: dict[tuple[str, str], tuple[float, str]] = {}
_SUPERVISOR_UNAVAILABLE_NOTE = (
    "unavailable: the page supervisor could not attach to this browser (page dialogs are not answered "
    "and browser_vault cannot fill on this page); the code still ran. Retry later; report it if it persists."
)


def vault_route(task_id: Optional[str]) -> dict[str, str]:
    return dict(_VAULT_ROUTES.get(task_id or "default") or {})


def _attach_vault_supervisor(env: dict, task_id: Optional[str]) -> None:
    """Attach the per-task CDP supervisor to the browser this exec drives so ``browser_vault`` fill has
    a secret-capable WebSocket (never argv) into the SAME browser. Only CDP-routed backends expose an
    endpoint; BU direct-cloud (BU_AUTOSPAWN) does not, and the vault tools report ``supervisor_required``."""
    cdp = env.get("BU_CDP_WS") or env.get("BU_CDP_URL")
    if not cdp:
        return
    route = {"cdp": cdp, "lease": str(env.get("HERMES_BROWSER_LEASE_ID") or ""), "error": "",
             "slot_id": str(env.get("HERMES_BROWSER_SLOT_ID") or ""),
             "browser_generation": str(env.get("HERMES_BROWSER_GENERATION") or ""),
             "wipe_count": str(env.get("HERMES_BROWSER_WIPE_COUNT") or ""),
             "profile_kind": str(env.get("HERMES_BROWSER_PROFILE_KIND") or ""),
             # Gateway memory only (never in a tool result): card fill sets control's capture guard.
             "token": str(env.get("HERMES_BROWSER_COMMAND_TOKEN") or "")}
    # dlz: the lease's daemon name, so a released lease stops its supervisor too.
    route["bu_name"] = str(env.get("BU_NAME") or "")
    failure_key = (task_id or "default", cdp)
    cached = _attach_failures.get(failure_key)
    if cached and cached[0] > time.monotonic():
        route["error"] = cached[1]
    else:
        _attach_failures.pop(failure_key, None)
        try:
            from browser.session_cdp import get_dialog_policy_config, resolve_cdp_override
            from browser.supervisor import SUPERVISOR_REGISTRY
            policy, timeout_s = get_dialog_policy_config()
            supervisor = SUPERVISOR_REGISTRY.get_or_start(
                task_id=task_id or "default", cdp_url=resolve_cdp_override(cdp),
                dialog_policy=policy, dialog_timeout_s=timeout_s)
            route["supervisor_url"] = str(getattr(supervisor, "cdp_url", "") or "")
        except Exception as exc:
            from browser.supervisor import _redact_cdp_error_text
            # dlz: the type too; str() of a bare timeout was an empty cause in the log.
            route["error"] = f"{type(exc).__name__}: {_redact_cdp_error_text(exc)}"[:300]
            # Non-fatal for the exec, but the vault tools are blind until it succeeds: log the cause.
            logger.warning("browser_exec: CDP supervisor attach failed: %s", route["error"])
            for key in [k for k, (until, _) in _attach_failures.items() if until <= time.monotonic()]:
                _attach_failures.pop(key, None)
            _attach_failures[failure_key] = (time.monotonic() + _ATTACH_FAILURE_CACHE_S, route["error"])
    _VAULT_ROUTES.pop(task_id or "default", None)
    _VAULT_ROUTES[task_id or "default"] = route
    while len(_VAULT_ROUTES) > _VAULT_ROUTES_MAX:
        _VAULT_ROUTES.pop(next(iter(_VAULT_ROUTES)))


def _record_driven_tab(env: dict, task_id: Optional[str]) -> None:
    """Tell the task's vault supervisor which tab this exec's daemon drives, so a later
    ``browser_vault`` fill lands in that tab rather than the first one on the origin."""
    if not (env.get("BU_CDP_WS") or env.get("BU_CDP_URL")):
        return
    from browser.supervisor import SUPERVISOR_REGISTRY
    supervisor = SUPERVISOR_REGISTRY.get(task_id or "default")
    if supervisor is not None:
        supervisor.set_driven_target(harness_current_target(env))


def _create_targets_log() -> Optional[str]:
    try:
        with tempfile.NamedTemporaryFile(prefix="hermes-bu-tabs-", suffix=".log", delete=False) as fh:
            return fh.name
    except OSError:
        return None


def _consume_created_targets(log_path: Optional[str]) -> list[str]:
    if not log_path:
        return []
    try:
        raw = Path(log_path).read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        raw = ""
    finally:
        with contextlib.suppress(OSError):
            os.unlink(log_path)
    return list(dict.fromkeys(line.strip() for line in raw.splitlines() if line.strip()))


def _route_backend(
    env: dict,
    session: str,
    task_id: Optional[str],
    local: bool,
    mode: str = "",
    identity: str = "",
    qa_targets: Optional[list[str]] = None,
    force_local_sidecar: bool = False,
    real_profile: bool = True,
    wait_s: Optional[float] = None,
) -> Optional[str]:
    """Resolve where the harness connects; returns an error string or None. Real-profile consent runs
    BEFORE provider resolution so a hit short-circuits the cloud path via the BU_CDP_* env contract. Named
    sessions compose with the backend: BU_NAME namespaces the harness daemon (IPC socket, log, pid) and on
    provider backends additionally keys its own cloud browser.

    ``force_local_sidecar`` (a call carrying a private URL) declines the cloud provider for the hybrid local
    sidecar; unlike ``local`` (the consent-gated real-profile browser) it never touches the user's profile.
    Managed mode ignores it: the leased slot is the only browser."""
    if _control_is_managed():
        if local:
            return "scope_denied: managed browser mode refuses local=true / real-profile"
        return _resolve_backend_cdp(
            env, task_id, session_name=session, mode=mode, identity=identity, qa_targets=qa_targets,
            wait_s=wait_s,
        )
    # ``real_profile=False``: this route already fell back, so it stays on its fresh browser instead
    # of swapping browsers mid-task once the profile frees up.
    rp_err = (_resolve_real_profile_cdp(env, force_local=local, cache_key=_backend_cache_key(task_id, session))
              if real_profile else None)
    # local=True is only served by the real-profile route; consent off must not pretend.
    if local and not _has_cdp_env(env) and not _real_profile_consented():
        return ("local=true was requested but browser.use_real_profile is off. Enable it in config.yaml "
                "(browser.use_real_profile: true) or the desktop Settings → Browser section, then retry.")
    # local=True promised the user's own machine: a profile that can't load runs on a fresh LOCAL browser
    # (the sidecar, which never loads the profile), never the cloud one. Without ``local`` the session
    # layer makes the one real-profile-or-fresh decision and reports it (_resolve_local_cdp).
    if local and not _has_cdp_env(env) and (rp_err or not real_profile):
        if keeps_sign_ins(_backend_cache_key(task_id, session, sidecar=True)):
            return (f"{rp_err or 'The chosen browser profile could not be used.'} Nothing was run: the only other local "
                    "browser keeps its own sign-ins (browser.user_data_dir or the bot's screen), so it is not a fresh one. "
                    "Tell the user, or call again without local=true.")
        if rp_err:
            from browser.session_real_profile import real_profile_fallback_note
            env[_REAL_PROFILE_FALLBACK_SENTINEL] = real_profile_fallback_note(rp_err)
        env[_LOCAL_FALLBACK_SENTINEL] = "1"
        force_local_sidecar = True
    return _resolve_backend_cdp(
        env, task_id, session_name=session, mode=mode, identity=identity, qa_targets=qa_targets,
        force_local_sidecar=force_local_sidecar,
    )


def _group_popen_kwargs() -> dict:
    """Popen kwargs starting the CLI in its own process group (a new session on POSIX) so a
    timeout can take down every process that inherited the capture pipes, not just the CLI
    child. Windows also hides the console window."""
    def _flags() -> dict:
        if sys.platform != "win32":
            return {}
        from hermes_cli._subprocess_compat import windows_hide_flags
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        return {"creationflags": windows_hide_flags() | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
                "startupinfo": si}
    # detached-spawn: ok — awaited CLI; a timeout kills its whole group (_run_cli_killing_process_group)
    return _quiet(_flags, {}, "Windows hide-flags unavailable") if os.name == "nt" else {"start_new_session": True}


def _clamp_timeout(timeout_s: Any) -> int:
    try:
        return max(_MIN_TIMEOUT_S, min(int(timeout_s), _MAX_TIMEOUT_S))
    except (TypeError, ValueError):
        return _DEFAULT_TIMEOUT_S


# After a whole-group SIGKILL, every pipe holder is dead, so the drain below is normally
# instant; the deadline only guards against a process outside the group still holding a pipe.
_POST_KILL_DRAIN_S = 10.0


def _kill_cli_process_group(proc) -> None:
    """SIGKILL the CLI's whole process group (POSIX; ``start_new_session`` made pgid == pid) or,
    on Windows, its process tree via ``taskkill /T /F`` — the only group-wide kill it offers."""
    if os.name == "nt":
        from hermes_cli._subprocess_compat import windows_hide_flags
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10,
                           check=False, creationflags=windows_hide_flags())
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)  # windows-footgun: ok — POSIX only, the nt branch returned above


def _run_cli_killing_process_group(cmd, code, env, timeout):
    """Run the CLI in its own process group and kill the whole group on timeout.

    ``subprocess.run`` only kills the direct child on ``TimeoutExpired``; a grandchild that
    inherited the stdout/stderr pipes (browser_harness daemon / Chrome helper) is orphaned
    still holding them, and on Windows ``run()``'s unbounded post-kill ``communicate()`` then
    blocks on pipe EOF forever — so the tool call, plus its activity heartbeat, wedges (#106244).
    """
    start_fd = str((env or {}).get(_EXEC_STARTED_FD_ENV) or "")
    proc = subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace", env=env, **_group_popen_kwargs(),
        # dlz: only the exec-start pipe's write end is inherited (see _EXEC_STARTED_PREAMBLE).
        **({"pass_fds": (int(start_fd),)} if start_fd.isdecimal() else {}),
    )
    try:
        stdout, stderr = proc.communicate(input=code, timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_cli_process_group(proc)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.communicate(timeout=_POST_KILL_DRAIN_S)
        raise
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


# How often a running browser_exec re-checks for the daemon its first call starts.
_OWN_DURING_CALL_S = 0.5
# Harness daemons this process drove: each latches BU_CDP_* at start and outlives every call, so a backend
# swap (/browser connect|disconnect) leaves later calls in the old browser until these are stopped.
_driven_daemons: dict[tuple[str, ...], str] = {}  # daemon identity -> home
_driven_daemons_lock = threading.Lock()
# Owners select tabs, not daemons. Keep them beside the identity used for leases and reloads.
_daemon_owners: dict[tuple[str, ...], set[str]] = {}
# Per driven daemon: calls driving it now, and when the last one started or ended (monotonic), for the
# idle expiry of named daemons (``expire_idle_daemon`` / ``session_lifecycle._stop_idle_named_daemons``). Guarded by ``_driven_daemons_lock``.
_daemon_calls_in_flight: dict[tuple[str, ...], int] = {}
_daemon_last_use: dict[tuple[str, ...], float] = {}
_live_generation = functools.partial(_lazy_call, "browser.session_cdp", "live_cdp_generation", 0,
                                     "live CDP generation lookup failed")  # this profile's publish count
# Route cache key -> whether its last browser_exec ran on the hybrid local sidecar.
_exec_route_is_sidecar: dict[str, bool] = {}
# Route cache key -> the note from its real-profile fallback; that route stays on the fallback browser until the
# user chooses another browser or profile than the one that failed (_real_profile_fallback_choice).
_real_profile_fallback: dict[str, str] = {}
_real_profile_fallback_choice: dict[str, Any] = {}
_real_profile_note_delivered: set = set()


def stop_harness_daemons(home_key: Optional[str] = None) -> None:
    """Stop every harness daemon this process drove (only ``home_key``'s when given), through the
    harness's own identity-checked ``--reload``; the next browser_exec respawns one on the endpoint
    it resolves then."""
    with _driven_daemons_lock:
        daemons = sorted(key for key, home in _driven_daemons.items() if home_key in (None, home))
        for key in daemons:
            _forget_daemon_locked(key)
    _reload_daemons(daemons)


def named_harness_daemons(name: str, home_key: Optional[str] = None) -> list[tuple[str, ...]]:
    """Driven harness daemons whose BU_NAME is ``name`` (only ``home_key``'s when given)."""
    with _driven_daemons_lock:
        return [d for d, home in _driven_daemons.items() if d and d[-1] == name and home_key in (None, "", home)]


def driven_daemon_owners(daemon: tuple[str, ...]) -> tuple[str, ...]:
    """Snapshot the owners this process drove; never hold the registry lock over IPC."""
    with _driven_daemons_lock:
        return tuple(_daemon_owners.get(daemon, ("default",)))


def _forget_daemon_locked(daemon: tuple[str, ...]) -> bool:
    _daemon_last_use.pop(daemon, None)
    _daemon_owners.pop(daemon, None)
    return _driven_daemons.pop(daemon, None) is not None


def forget_driven_daemons(daemons) -> list[tuple[str, ...]]:
    """Untrack these driven harness daemons; returns the ones that were still tracked."""
    with _driven_daemons_lock:
        return [d for d in daemons if _forget_daemon_locked(d)]


# Striped locks a teardown's stop and a call's registration of the same daemon share: a fixed pool, so a
# long-lived gateway does not keep one per session name it ever saw.
_DAEMON_LOCKS = tuple(threading.Lock() for _ in range(64))


def _daemon_lock(daemon: tuple[str, ...]) -> threading.Lock:
    return _DAEMON_LOCKS[hash(daemon) % len(_DAEMON_LOCKS)]


def register_driven_daemon(daemon: tuple[str, ...], owner: str) -> None:
    """Track ``daemon`` for the call about to drive it; waits out a teardown stopping it (the call's CLI then
    starts a fresh one)."""
    with _daemon_lock(daemon), _driven_daemons_lock:
        _driven_daemons[daemon] = hermes_home_key()
        _daemon_owners.setdefault(daemon, set()).add(owner)
        _daemon_calls_in_flight[daemon] = _daemon_calls_in_flight.get(daemon, 0) + 1
        _daemon_last_use[daemon] = time.monotonic()


def release_driven_daemon(daemon: tuple[str, ...]) -> None:
    """The call ``register_driven_daemon`` started is over: its daemon's idle clock starts now."""
    with _driven_daemons_lock:
        left = _daemon_calls_in_flight.get(daemon, 0) - 1
        if left > 0:
            _daemon_calls_in_flight[daemon] = left
        else:
            _daemon_calls_in_flight.pop(daemon, None)
        if daemon in _driven_daemons:
            _daemon_last_use[daemon] = time.monotonic()


# Daemon names no idle expiry stops: the unnamed ``default`` daemon (and its sidecar) is one per profile,
# shared by every unnamed call, so it stays bounded without one.
_UNEXPIRED_DAEMON_NAMES = frozenset({"default", sidecar_daemon_name("")})


def _expires_when_idle(name: str) -> bool:
    """dlz: a slot's daemon lives as long as its lease (``browser_control_route._retire_daemon`` stops it): a payment
    card or a person on the slot can wait far longer than the idle limit, and the agent must find its tab again."""
    return name not in _UNEXPIRED_DAEMON_NAMES and not name.startswith("bu-ctrl-")


def idle_named_daemon_candidates(keep=frozenset()) -> list[tuple[tuple[str, ...], str, float]]:
    """``(daemon, home, seconds since this process last used it)`` for named harness daemons this process
    tracks and is not driving now: the candidates for idle expiry (#121095).

    A named session on a route with no session record (an operator ``BU_CDP_URL``/``BU_CDP_WS``, a
    ``/browser connect`` override, Browser Use native cloud) never reaches a teardown, so without expiry its
    daemon lived until gateway exit. ``keep`` holds ``(home, name)`` pairs a live session record still maps
    to (their teardown stops them); a ``(None, name)`` pair, a record without a home, keeps that name in
    every home."""
    wildcard = {name for home, name in keep if not home}
    now = time.monotonic()
    with _driven_daemons_lock:
        return [(d, home, now - _daemon_last_use.get(d, now)) for d, home in _driven_daemons.items()
                if d and _expires_when_idle(d[-1]) and d[-1] not in wildcard
                and (home, d[-1]) not in keep and not _daemon_calls_in_flight.get(d)]


def _pid_file_gone(pid_file: Path) -> bool:
    """True only when ``pid_file`` is proved absent (ENOENT); existing files or other stat errors return False."""
    try:
        pid_file.stat()
        return False
    except FileNotFoundError:
        return True
    except OSError:
        return False


def expire_idle_daemon(daemon: tuple[str, ...], idle_s: float) -> bool:
    """Stop ``daemon`` if no call in ANY process has used it for ``idle_s`` seconds; True when stopped.

    Run under the daemon owner's profile scope, with ``idle_s`` that owner's own inactivity timeout. This
    process's view is checked under the daemon's lock (which registration takes); other processes' use is
    seen through the daemon's leases and shared activity stamp (``browser_harness_lease``), whose window no
    new call can enter until the stop is done."""
    pid_file = harness_pid_file(daemon_env(_base_subprocess_env(), daemon))  # the env --reload stops it with
    with _daemon_lock(daemon):
        now = time.monotonic()
        with _driven_daemons_lock:
            if (daemon not in _driven_daemons or _daemon_calls_in_flight.get(daemon)
                    or now - _daemon_last_use.get(daemon, now) <= idle_s):
                return False
        with harness_lease.expiry_window(pid_file, idle_s) as idle:
            if not idle:
                return False
            # Keep tracking until --reload exits cleanly (or pid_file is proved ENOENT), so a transient
            # CLI or stat failure retries on a later eligible sweep instead of leaking. Pushing
            # _daemon_last_use forward backs off the janitor by one idle_s so persistent failures do not
            # hammer --reload and hold the expiry gate every 30 s.
            if _reload_daemons([daemon]) is False and not _pid_file_gone(pid_file):
                with _driven_daemons_lock:
                    if daemon in _driven_daemons:
                        _daemon_last_use[daemon] = time.monotonic()
                return False
            with _driven_daemons_lock:
                _forget_daemon_locked(daemon)
            return True


def stop_released_daemons(daemons) -> None:
    """``--reload``-stop daemons a teardown already untracked (``forget_driven_daemons``), except any a new call
    registered again since: that check and the stop hold the daemon's lock, which registration takes too."""
    for daemon in daemons:
        with _daemon_lock(daemon):
            with _driven_daemons_lock:
                reused = daemon in _driven_daemons
            if not reused:
                _reload_daemons([daemon])


def stop_driven_daemons(daemons) -> None:
    """Forget and ``--reload``-stop these driven harness daemons."""
    forget_driven_daemons(daemons)
    _reload_daemons(daemons)


def _published_daemon_pid(env: dict) -> Optional[int]:
    """The pid the harness published for the daemon ``env`` drives (``harness_pid_file``: JSON
    ``{"pid", "started"}`` or a bare pid), or None when there is none."""
    try:
        raw = harness_pid_file(env).read_text(encoding="utf-8-sig").strip()
        return int(json.loads(raw)["pid"]) if raw.startswith("{") else int(raw.split()[0])
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        return None


def _own_harness_daemon_until_owned(env: dict) -> Optional[bool]:
    """Periodic check while browser_exec runs: own the daemon as soon as it publishes its pid, then
    stop (False). It also stops once the daemon can never be ours (Windows, a managed worker, a daemon
    another Hermes started), instead of re-checking every tick for the whole call."""
    return None if _own_harness_daemon(env) is None else False


def _reload_daemons(daemons) -> bool:  # each ``daemon_identity`` daemon, with its own dirs
    cmd = _find_cli() if daemons else None
    if not cmd:
        return not daemons
    env = _base_subprocess_env()
    all_ok = True
    for daemon in daemons:
        # The CLI imports the helpers, which load a workspace's agent_helpers.py and .env: --reload runs no approved
        # code, so it gets an empty workspace instead of the harness's default one (#157913).
        stopped = False
        with contextlib.suppress(OSError, subprocess.SubprocessError), tempfile.TemporaryDirectory() as empty:
            proc = _run_cli_killing_process_group(
                [*cmd, "--reload"], "", {**daemon_env(env, daemon), "BH_AGENT_WORKSPACE": empty}, 15,
            )
            stopped = proc is None or proc.returncode == 0
        if not stopped:
            all_ok = False
        with _owned_daemon_groups_lock:
            pgid = _owned_daemon_groups.pop(daemon, None)
        if pgid is not None:
            release_process_group_once_empty(pgid)  # a daemon --reload failed to stop stays covered
    return all_ok


# Daemon identity (``daemon_identity``: its dirs + BU_NAME) -> process group of the harness daemon this
# process owns. The harness starts its daemon with start_new_session so it outlives each CLI call (that
# is how a session persists across browser_exec calls), which also means it outlives a SIGKILLed or
# OOM-killed Hermes forever (#121095). Its group goes to this process's owner-death supervisor, so it
# dies with us however we die.
_owned_daemon_groups: dict[tuple[str, ...], int] = {}
_owned_daemon_groups_lock = threading.Lock()


# dlz: pids of hardened (undumpable) daemons this process drove but could not hand to the owner-death
# supervisor: their /proc environ is root-owned, so the spawn tag cannot be read. Per-lease retire
# (browser_control_route._retire_daemon) still stops them on a normal lease end; after a hard kill they
# stay until the container restarts, so each one is logged once for the box's daemon leak count.
_unowned_hardened_pids: set[int] = set()


def _hardened_harness(env: dict) -> bool:
    return any(Path(part).name == "hardening-site" for part in str(env.get("PYTHONPATH") or "").split(os.pathsep))


def _note_unowned_hardened(daemon: tuple[str, ...], pid: int) -> None:
    if pid in _unowned_hardened_pids:
        return
    _unowned_hardened_pids.add(pid)
    logger.info("browser_exec: harness daemon %s (pid %s) is undumpable, so its owner cannot be proven; "
                "not owner-death supervised (retired with its lease)", daemon[-1], pid)


def _own_harness_daemon(env: dict) -> Optional[bool]:
    """Hand the daemon behind ``env``'s BU_NAME to the owner-death supervisor.

    The harness publishes its daemon pid in its runtime dir (``harness_pid_file``: JSON
    ``{"pid", "started"}`` or a bare pid). The daemon is accepted only while it is this user's live
    ``browser_harness.daemon`` leading its own session and its spawn tag names this process, so a
    stale or planted pid file, or a daemon another Hermes started, never reaches the supervisor.
    Runs after every browser_exec (and while a long one runs, until the daemon is owned): a pid
    already owned for this daemon costs one file read.

    Returns True once the daemon is owned, False when it can never be (Windows, a managed worker, a
    daemon another Hermes started), None when there is nothing to own yet."""
    if os.name != "posix":
        return False  # Windows: the harness daemon is outside this process's job; nothing to register.
    from agent.runtime_session_store import is_worker_process
    if is_worker_process():
        # A managed per-turn worker never owns it, so a killed worker does not take the browser the
        # next turn's worker drives along (its clean exit still runs the atexit browser cleanup).
        return False
    import psutil

    daemon = daemon_identity(env)
    pid = _published_daemon_pid(env)
    if pid is None:
        logger.debug("browser_exec: no harness daemon pid published for %s", daemon[-1])
        return None
    try:
        with _owned_daemon_groups_lock:
            if _owned_daemon_groups.get(daemon) == pid:
                return True
        proc = psutil.Process(pid)
        argv = proc.cmdline()
        if (os.getsid(pid) != pid or proc.uids().real != os.getuid()  # windows-footgun: ok — posix-only, returned above
                or argv[argv.index("-m") + 1] != "browser_harness.daemon"):
            return None
        if not spawned_by_this_process(pid):
            if _hardened_harness(env):
                _note_unowned_hardened(daemon, pid)
            return False  # another Hermes on the same BU_NAME started it: that Hermes owns it
    except (OSError, ValueError, IndexError, psutil.Error) as exc:
        logger.debug("browser_exec: no harness daemon to supervise for %s: %s", daemon[-1], exc)
        return None
    with _owned_daemon_groups_lock:
        replaced = _owned_daemon_groups.get(daemon)
        _owned_daemon_groups[daemon] = pid
    own_process_groups([pid])
    register_child(pid, "browser-harness-daemon")
    if replaced is not None:
        release_process_group_once_empty(replaced, timeout=0)  # the daemon it replaced; a survivor stays covered
    return True


def _saved_real_profile_choice() -> Optional[tuple]:
    """The chosen browser and profile; None when the settings can't be read, which matches no choice."""
    try:
        return browser_connect.real_profile_choice()
    except browser_connect.RealProfileSettingsUnreadable:
        return None


def _route_exec(env: dict, session: str, task_id: Optional[str], local: bool, local_sidecar: bool,
                route_key: str, **route_kw) -> tuple[Optional[str], bool]:
    """``_route_backend`` for one browser_exec call; returns ``(error, runs on the local sidecar)``.
    A real-profile fallback is remembered per route: the route keeps its fresh browser and the note
    waits until a result carries it (``_take_real_profile_note``). A new browser or profile choice is tried again."""
    choice = _saved_real_profile_choice()
    if _real_profile_fallback_choice.get(route_key, choice) != choice:
        _real_profile_fallback_choice.pop(route_key, None)
        _real_profile_fallback.pop(route_key, None)
        _real_profile_note_delivered.discard(route_key)
    try:
        route_err = _route_backend(env, session, task_id, local, force_local_sidecar=local_sidecar,
                                   real_profile=route_key not in _real_profile_fallback, **route_kw)
    except browser_connect.RealProfileSettingsUnreadable as exc:  # changed while this call was being routed
        route_err = f"The user's browser profile can't be used: {exc} Nothing was run."
    note = env.pop(_REAL_PROFILE_FALLBACK_SENTINEL, None)
    if note:
        _real_profile_fallback.setdefault(route_key, note)
        # One saved meanwhile may be the one that failed: then the next call tries again.
        _real_profile_fallback_choice.setdefault(route_key, choice if choice == _saved_real_profile_choice() else None)
    return route_err, local_sidecar or bool(env.pop(_LOCAL_FALLBACK_SENTINEL, None))


def _route_exec_current(env: dict, session: str, task_id: Optional[str], local: bool,
                        local_sidecar: bool, route_key: str, **route_kw) -> tuple[dict, Optional[str], bool, int]:
    """``_route_exec`` on a copy of ``env`` -> ``(routed env, error, sidecar, generation)``, re-routed (at
    most 3 tries) when /browser connect published meanwhile; ``_reload_if_republished`` covers dispatch."""
    managed = _control_is_managed()
    for _attempt in range(3):
        routed = dict(env)
        generation = _live_generation()
        route_err, sidecar = _route_exec(routed, session, task_id, local, local_sidecar, route_key, **route_kw)
        # dlz: a managed acquire runs once per call: a live-endpoint publish never moves a lease, and a
        # re-route would queue for (or hold) a second slot.
        if route_err or managed or _live_generation() == generation:
            break
    return routed, route_err, sidecar, generation


def _reload_if_republished(env: dict, generation: int) -> None:
    """Stop this call's daemon if the profile published a new endpoint while it spawned on the old one."""
    if _live_generation() == generation:
        return
    stop_driven_daemons([daemon_identity(env)])


def _replace_superseded_daemon(env: dict) -> None:
    """Stop this call's daemon when it still drives the real-profile copy of an earlier choice, which another Hermes
    process keeps running: the harness would refuse every call for the browser now chosen. The check and the stop
    share the gate calls start through, so of two calls after a switch the later never stops the earlier's daemon."""
    # A crashed browser leaves its endpoint file behind, and the port may since be this call's own browser's.
    superseded = (_quiet(superseded_copy_endpoints, set(), "Superseded real-profile lookup failed")
                  - {urlsplit(env.get("BU_CDP_WS") or env.get("BU_CDP_URL") or "").netloc})
    if not superseded or harness_endpoint(env) not in superseded:
        return
    daemon = daemon_identity(env)
    with _daemon_lock(daemon), harness_lease.replace_window(harness_pid_file(env)) as held:
        if held and harness_endpoint(env) in superseded:
            logger.info("browser_exec: the chosen browser profile changed; restarting browser helper %s", daemon[-1])
            _reload_daemons([daemon])


def _take_real_profile_note(route_key: str) -> dict:
    """The fallback note for the first result this route returns after falling back, then nothing."""
    if route_key not in _real_profile_fallback or route_key in _real_profile_note_delivered:
        return {}
    _real_profile_note_delivered.add(route_key)
    return {"real_profile_unavailable": _real_profile_fallback[route_key]}


def stop_harness_daemon(name: str, home_key: Optional[str] = None) -> None:
    """dlz: stop what this process drove under ``BU_NAME`` ``name`` (only profile ``home_key``'s when given: served
    profiles with their own controllers can mint the same lease name). Called when a managed lease ends
    (``browser_control_route._retire_daemon``)."""
    _stop_lease_supervisors(name)
    stop_driven_daemons(named_harness_daemons(name, home_key))


def _stop_lease_supervisors(name: str) -> None:
    """dlz: A released lease's supervisor used to redial the dead lease until its retry
    budget ran out (658 "invalid HTTP response" warnings); stop the ones attached through this lease."""
    tasks = [(task, route.get("supervisor_url", "")) for task, route in list(_VAULT_ROUTES.items())
             if route.get("bu_name") == name and route.get("supervisor_url")]
    if not tasks:
        return
    from browser.supervisor import SUPERVISOR_REGISTRY
    for task, url in tasks:
        supervisor = SUPERVISOR_REGISTRY.get(task)
        if supervisor is not None and supervisor.cdp_url == url:
            SUPERVISOR_REGISTRY.stop(task)


def _managed_busy_wait(timeout_s: Any) -> Optional[float]:
    """Fair-queue wait budget for a managed acquire: at most half this call's timeout."""
    try:
        from tools.browser_control_route import busy_wait_budget
    except ImportError:
        return None
    return busy_wait_budget(_clamp_timeout(timeout_s))


def _managed_waited_s(managed: bool) -> float:
    if not managed:
        return 0.0
    from tools.browser_control_route import last_busy_wait_s
    return last_busy_wait_s()


def _arm_dialogs(managed: bool, task_id: Optional[str], env: dict, on_dialog: str, identity: str) -> None:
    """Managed slots: this call's page-dialog policy on the task's supervisor (``tools.browser_exec_dialogs``)."""
    if managed:
        from tools import browser_exec_dialogs
        browser_exec_dialogs.arm(task_id, env, on_dialog=on_dialog, identity=identity)


def _managed_dialogs(managed: bool, task_id: Optional[str], env: dict, started: float,
                     identity: str) -> Optional[dict]:
    """Dialogs this call left pending or answered (``tools.browser_exec_dialogs``); never fails the exec."""
    if not managed:
        return None
    try:
        from tools import browser_exec_dialogs
        found = browser_exec_dialogs.collect(task_id, started)
        browser_exec_dialogs.disarm(task_id, env, identity=identity)
        return found
    except Exception as e:  # health: allow BLE001 -- dialog reporting is advisory
        logger.debug("browser_exec dialog report failed: %s", e)
        return None


# CDP error message prefix browser-control uses when its capture guard refuses a method.
_CONTROL_CAPTURE_REFUSAL = "payment_screenshot_blocked"


def _apply_control_capture_refusal(result: dict, managed: bool) -> None:
    """browser-control answered a capture method with its guard error (card-filled slot)."""
    if managed and _CONTROL_CAPTURE_REFUSAL in str(result.get("stderr") or ""):
        from tools.browser_payment_privacy import screenshot_refusal

        result.update(screenshot_refusal())


def _with_dialogs(result_json: str, dialogs: Optional[dict]) -> str:
    if not dialogs:
        return result_json
    try:
        data = json.loads(result_json)
    except ValueError:
        return result_json
    if isinstance(data, dict):
        data["dialogs"] = dialogs
        return json.dumps(data, ensure_ascii=False)
    return result_json


def _bridge_or_usage_error(code: str, **bridge_args) -> Optional[str]:
    """A pinned bridge call's result, the usage error for a call with no code or code that does not
    compile (nothing ran: no lease, daemon or dialog arming), or None for code."""
    from agent.redact import redact_sensitive_text
    from tools.browser_managed_bridge import dispatch_browser_exec
    from tools.registry import tool_result

    bridge_result = dispatch_browser_exec(code=code, default_timeout_s=_DEFAULT_TIMEOUT_S, **bridge_args)
    if bridge_result is not None:
        return redact_sensitive_text(tool_result(bridge_result), force=True, vault="browser")
    if refusal := _no_code_error(code):
        return tool_error(refusal)
    try:
        compile(code, _USER_CODE_FILE, "exec")
    except SyntaxError as e:
        return tool_error(_syntax_error_text(e))
    return None


def _no_code_error(code: str) -> Optional[str]:
    if not code or not code.strip():
        return ("No code provided. Pass Python that uses the pre-imported helpers, e.g. "
                "new_tab(\"https://example.com\") then print(page_info()).")
    return None


def _exec_refusal(code: str, verdict: _CodeUrlVerdict,
                  task_id: Optional[str]) -> tuple[Optional[str], Optional[dict[str, Optional[str]]]]:
    """``(refusal, pins)``: the tool error refusing ``code`` (a blocked URL, an unshowable workspace file, or no
    approval), else None; and, for a script a person or the smart approver reviewed, the digests of the workspace
    files they saw (``WorkspaceSnapshot.digests()``), which the harness and its daemon are held to
    (``browser/harness_launcher.py``). browser_exec spawns a local Python harness (never sandboxed by
    terminal.backend, whichever browser it drives) that imports the workspace ``agent_helpers.py`` and loads its
    ``.env`` before the code, so all of it passes execute_code's whole-script approval guard, under its own approval
    key so an answer for one tool never covers the other (#157913)."""
    if verdict.blocked:
        return tool_error(verdict.blocked), None
    shown: Optional[WorkspaceSnapshot] = None

    def script() -> str:
        nonlocal shown
        shown = WorkspaceSnapshot.read(_workspace_dir(task_id))
        return code + shown.listing()

    try:
        guard = check_execute_code_guard(script, "local", tool="browser_exec")
    except UnshowableWorkspaceFile as exc:
        return tool_error(f"browser_exec was not run: {exc}, so the approval could not show everything "
                          "this call would run. Remove or fix that file and retry."), None
    if not guard.get("approved", False):
        return tool_error(guard.get("message") or "browser_exec blocked by approval guard.",
                          user_summary=guard.get("user_summary")), None
    if guard.get("user_approved"):  # a stale interrupt from the approval wait must not kill the approved run
        clear_current_thread_interrupt()
    # Configured decisions that review nothing (YOLO, mode off, cron/unattended policy, a session grant) stay as
    # they were: no pin.
    reviewed = shown is not None and (guard.get("user_approved") or guard.get("smart_approved"))
    return None, (shown.digests() if reviewed else None)


def browser_exec(code: str, session: str = "", timeout_s: int = _DEFAULT_TIMEOUT_S,
                 task_id: Optional[str] = None, local: bool = False,
                 mode: str = "", identity: str = "", qa_targets: Optional[list[str]] = None,
                 on_dialog: str = "auto", bridge: str = "", action: str = ""):
    """Run Python code through the browser-use CLI, and return its output"""
    from agent.redact import redact_sensitive_text
    from tools.context import hosted_tool_refusal
    from tools.registry import tool_error, tool_result
    from tools.browser_payment_privacy import exec_capture_refusal, exec_slot_capture_refusal, reconcile_payment_windows

    # A direct (non-dispatch) entry meets the same allowlist, before any setup.
    if refusal := hosted_tool_refusal("browser_exec"):
        return tool_error(refusal)
    early = _bridge_or_usage_error(
        code, binding_id=bridge, action=action, session=session, timeout_s=timeout_s,
        local=local, mode=mode, identity=identity, qa_targets=qa_targets, on_dialog=on_dialog,
        task_id=task_id,
    )
    if early is not None:
        return early

    # Unmanaged: a card fill blocks capture for the whole profile. Managed: the slot control
    # grants this call is checked in dispatch(), so a re-route is checked too.
    refused = exec_capture_refusal(code, task_id)
    if refused:
        return refused
    if (refused := _pin_capture_refusal(code, task_id)) is not None:
        return refused

    # The verdict is carried into the route, never re-derived: the predicate resolves DNS, so a second
    # evaluation could relax the floor and still pick the cloud for a rebinding host.
    verdict = _code_url_verdict(code)
    refusal, pins = _exec_refusal(code, verdict, task_id)
    if refusal:
        return refusal

    # One endpoint per call: any private URL sends the whole call to the local sidecar. A call with no URL
    # literal stays on the route the previous call took.
    route_key = _backend_cache_key(task_id, session)
    local_sidecar = verdict.local_sidecar if _URL_RE.search(code) else _exec_route_is_sidecar.get(route_key, False)
    if local_sidecar:
        # dlz: a managed slot lease is the only browser; never rename its daemon to the sidecar's.
        if _control_is_managed():
            local_sidecar = False

    cmd = _find_cli()
    if not cmd:
        return tool_error("browser-harness is missing from Hermes's Python environment. "
                          "Run `hermes update` to re-sync it.")

    env = _base_subprocess_env()
    if session:
        if not _SESSION_RE.match(session):
            return tool_error(f"Invalid session name {session!r}: use 1-64 letters, digits, "
                              "dashes, or underscores (e.g. 'r7k2').")
        env["BU_NAME"] = session
    env, route_err, local_sidecar, generation = _route_exec_current(
        env, session, task_id, bool(local), local_sidecar, route_key,
        mode=mode, identity=identity, qa_targets=qa_targets, wait_s=_managed_busy_wait(timeout_s),
    )
    if route_err:
        # A managed ``busy`` carries its queue ticket / position / retry hint.
        return tool_error(route_err, **getattr(route_err, "fields", {}))
    if local_sidecar:
        env["BU_NAME"] = sidecar_daemon_name(session)
    _exec_route_is_sidecar[route_key] = local_sidecar
    local_engine = env.pop(_BOT_DESKTOP_BROWSER_SENTINEL, None)
    bot_desktop_browser = bool(local_engine)
    _exec_local_engine.set(local_engine)  # only local browsers carry the sentinel

    # SHARED browser (/browser connect CDP override): pin each named session to its own tab (see
    # _OWN_TAB_PREAMBLE). Private per-name browsers skip this — nothing to collide with.
    private_browser = env.pop(_PRIVATE_BROWSER_SENTINEL, None)  # always pop: never exported to the CLI
    prelude = _OWN_TAB_PREAMBLE if session and not private_browser else ""
    managed = _control_is_managed()
    if managed:
        prelude = _MANAGED_FRONT_TAB_PREAMBLE + prelude
        # Harness processes carry the slot's command token: make them undumpable (Linux). Runs after
        # _base_subprocess_env replaced PYTHONPATH, so the hardening site dir goes first.
        from tools.browser_process_hardening import harden_harness_env
        harden_harness_env(env)
    # Every backend: capture_screenshot() falls back to jpeg instead of hanging on a png a hidden tab never
    # renders; only on a cloud browser does it (and new_tab) bring the tab to the front (tools/browser_use_shot.py).
    # dlz: managed slots keep the front-tab preamble above (one lease per slot, nobody displaced).
    cmd = harness_command(cmd, activate=env.pop(_CLOUD_BROWSER_SENTINEL, None) or ACTIVATE_NEVER,
                          pins=pins)
    session_cache_key = (env.pop(_REAL_PROFILE_KEY_SENTINEL, None)
                         or _backend_cache_key(task_id, session, sidecar=local_sidecar))

    workspace = _workspace_dir(task_id)
    if workspace:
        env["BH_AGENT_WORKSPACE"] = workspace
        prelude = _WORKSPACE_PREAMBLE + prelude
    # dlz: ux_capture helpers (tools/browser_capture.py), loaded only when the code names them.
    from tools.browser_capture import prepare_exec as _ux_capture_prepare
    script = _piped_script(_ux_capture_prepare(code, env, task_id) + prelude, code)

    # BU_AUTOSPAWN makes the CLI start a Browser Use cloud browser when no local
    # Chrome/CDP endpoint is reachable (their API key authenticates it)
    if (
        not _control_is_managed()
        and "BU_AUTOSPAWN" not in env
        and is_legacy_browser_use_cloud_config(_read_browser_cfg())
    ):
        env["BU_AUTOSPAWN"] = "1"

    # The time spent waiting in control's queue comes out of this call's budget.
    timeout = max(_MIN_TIMEOUT_S, _clamp_timeout(timeout_s) - int(_managed_waited_s(managed)))
    started = time.time()
    exec_start = {"never_started": False}

    def dispatch() -> dict[str, Any]:
        refused = exec_slot_capture_refusal(code, env)
        if refused:
            return {"error_result": refused}
        if bot_desktop_browser and _real_profile_consented():
            _replace_superseded_daemon(env)
        _attach_vault_supervisor(env, task_id)
        reconcile_payment_windows()  # dlz: a payment lock that ended elsewhere stops masking this profile
        _arm_dialogs(managed, task_id, env, on_dialog, identity)
        daemon = daemon_identity(env)
        try:
            lease = harness_lease.acquire(harness_pid_file(env))  # other processes' expiry sees this call
        except harness_lease.GateBusy as exc:
            return {"error_result": tool_error(
                f"Nothing was run: {exc}. Retry the same call in a few seconds.", retryable=True)}
        try:  # from here on the lease and this call's registration are released however setup ends
            register_driven_daemon(daemon, harness_owner(env))
            if _expires_when_idle(daemon[-1]):  # its idle expiry runs on the janitor, on every route
                session_lifecycle.start_cleanup_thread()
            # dlz: only the tabs of a browser Hermes started are closed later; a slot is not one, and the log
            # costs two more round trips per CDP call.
            targets_log = None if managed else _create_targets_log()
            if targets_log:
                env[CREATED_TARGETS_ENV] = targets_log
            # The first call starts the daemon and may run long (navigation, user code): own it as soon as
            # it publishes its pid, so a Hermes killed mid-call takes it along (the call's end owns it too).
            from agent.periodic_scheduler import schedule
            owning = schedule(lambda: _own_harness_daemon_until_owned(env), _OWN_DURING_CALL_S)
            # dlz: without a pipe there is no preamble and never a retry (fail closed).
            start_pipe = _arm_exec_start(env) if managed else None
            proc = None
            try:
                proc = _run_cli_killing_process_group(
                    cmd, _EXEC_STARTED_PREAMBLE + script if start_pipe else script, env, timeout)
                return {"proc": proc}
            except subprocess.TimeoutExpired:
                oom = _slot_oom_hint(env, started) if managed else ""
                return {"error_result": tool_error(
                    (oom + " " if oom else "")
                    + f"browser-use exec timed out after {timeout}s. Clicks, typing or submits may already have taken "
                    "effect, and the daemon may still be working. Check the page for confirmation; an unchanged page "
                    "does not prove failure. Do not repeat an action that could have a second effect while its outcome is unknown. For "
                    f"longer work use a larger timeout_s (max {_MAX_TIMEOUT_S}), or split it into several calls that "
                    "append to workspace files — anything already written to the workspace is preserved."
                )}
            except OSError as e:
                return {"error_result": tool_error(f"Failed to launch browser-use CLI: {e}")}
            finally:
                seen = _exec_start_seen(env, start_pipe)  # closes the pipe on every way out
                exec_start["never_started"] = not seen and proc is not None and proc.returncode != 0
                env.pop(CREATED_TARGETS_ENV, None)
                owning.cancel(wait=5)  # an in-flight check finishes before the post-call one runs
                if created := _consume_created_targets(targets_log):
                    record_session_created_targets(
                        session_cache_key, created,
                        cdp_url=env.get("BU_CDP_WS") or env.get("BU_CDP_URL") or "",
                    )
                _record_driven_tab(env, task_id)  # only a call that ran: the supervisor is this call's browser's
        finally:
            release_driven_daemon(daemon)
            harness_lease.release(lease)

    if bot_desktop_browser:
        from browser.session import run_fenced
        dispatched = run_fenced({"features": {"local": True}}, dispatch)
    else:
        dispatched = dispatch()
    connect_failure = (
        _managed_connect_failure(dispatched["proc"].stderr or "")
        if managed and "proc" in dispatched and exec_start["never_started"] else ""
    )
    if connect_failure:
        # The harness fails at daemon connect, before running any of the code, so one retry is
        # safe. Re-resolving checks the held lease with control and re-acquires if it died.
        # dlz: a handshake timeout retries once even on the same live lease: the slot was slow, not gone.
        before = env.get("BU_CDP_URL", "")
        rerouted = dict(env)
        rerouted.pop("BU_CDP_URL", None)
        rerouted.pop("BU_CDP_WS", None)
        if not _route_backend(
            rerouted, session, task_id, False, mode=mode, identity=identity, qa_targets=qa_targets, wait_s=0,
        ) and rerouted.get("BU_CDP_URL") and (
            connect_failure == "handshake" or rerouted.get("BU_CDP_URL") != before
        ):
            rerouted.pop(_PRIVATE_BROWSER_SENTINEL, None)
            rerouted.pop(_BOT_DESKTOP_BROWSER_SENTINEL, None)
            env.clear()
            env.update(rerouted)
            dispatched = dispatch()
    never_started = "proc" in dispatched and exec_start["never_started"]
    # dlz: undo ux_capture overrides a killed/failed call left on the tab (tools/browser_capture.py).
    from tools.browser_capture import reset_after_failed_exec as _ux_capture_reset
    _ux_capture_reset(code, env, dispatched, cmd, _run_cli_killing_process_group, task_id,
                      fenced=bot_desktop_browser)
    dialogs = _managed_dialogs(managed, task_id, env, started, identity)
    _reload_if_republished(env, generation)
    _own_harness_daemon(env)
    if "proc" not in dispatched:
        if "error_result" in dispatched:
            return _with_dialogs(dispatched["error_result"], dialogs)
        return tool_result(dispatched)
    proc = dispatched["proc"]

    # browser_vault fill registers injected values with this forced model-egress
    # boundary. Preserve raw stdout only for screenshot-path detection below.
    # dlz: the output is the slot's own (the route this call ran on): a payment window released on
    # another slot does not mask it.
    from agent.redact_vault import browser_result_slot

    result_slot = str(env.get("HERMES_BROWSER_SLOT_ID") or "")
    raw_stdout, raw_stderr, withheld = _withhold_pin_images(proc.stdout or "", proc.stderr or "", started, task_id)
    with browser_result_slot(result_slot):
        output = redact_sensitive_text(raw_stdout, force=True, vault="browser")
    result = {
        "success": proc.returncode == 0,
        "exit_code": proc.returncode,
        "output": output,
    }
    if workspace:
        result["workspace"] = workspace
    if session:
        result["session"] = session
    result.update(_take_real_profile_note(route_key))
    result.update({"dialogs": dialogs} if dialogs else {})
    with browser_result_slot(result_slot):
        stderr = redact_sensitive_text(raw_stderr.strip(), force=True, vault="browser")
    failure = _managed_connect_failure(stderr) if managed and never_started else ""
    if failure == "gate":
        stderr = _GATE_REFUSED_HINT + "\n" + stderr
    elif failure == "handshake":
        stderr = _SLOT_UNREACHABLE_HINT + "\n" + re.sub(r"\s*--\s*click Allow in Chrome if prompted", "", stderr)
    if _JS_SYNTAX_RE.search(stderr) and "Failed to execute 'querySelector" not in stderr:
        stderr = _JS_SYNTAX_HINT + "\n" + stderr
    if managed and proc.returncode != 0 and any(marker in stderr for marker in _CRASH_MARKERS):
        oom = _slot_oom_hint(env, started)
        stderr = oom + "\n" + stderr if oom else stderr
    stderr = _cap_stderr(stderr)
    if stderr:
        result["stderr"] = stderr
    if managed and (_VAULT_ROUTES.get(task_id or "default") or {}).get("error"):
        result["supervisor"] = _SUPERVISOR_UNAVAILABLE_NOTE
    _apply_control_capture_refusal(result, managed)
    return _with_screenshot(result, proc, started, withheld)


_HEADER_BASE = (
    "Drive a real browser for JS pages, logins, forms and clicks (Browser Use CLI). `code` runs as full "
    "Python (stdlib available); print(...) any data you need back. Start `code` with a one-line "
    "comment describing the step for the user in plain language, max 60 chars "
    "(e.g. `# Searching Amazon for paper towels`) — the UI shows it as the step label.\n\n"
    "STATE: the browser session and workspace persist across calls; Python variables do NOT (fresh "
    "interpreter each call). The workspace dir is the pre-bound `workspace` variable (= $BH_AGENT_WORKSPACE, "
    "also `workspace` in every result); "
    "functions defined in agent_helpers.py there are auto-imported into every call. For multi-item tasks "
    "('all N products / every entry'), append each batch to a JSON/CSV file in the workspace, then read it "
    "back and aggregate in code — dedupe/count/sort with Python, not in your head — and verify the "
    "collected count against what was asked before answering.\n\n"
    "Batch each sub-procedure (navigate, wait, extract, act) into one call, but for long extractions "
    "prefer several medium calls that append to workspace files over "
    "one giant call, so progress survives timeouts."
)

_HEADER_VISION = (
    " Screenshots are attached to your context automatically: when the exec output contains a "
    "capture_screenshot() path, the image arrives with this tool's result and you inspect it directly "
    "with your own vision — never send browser screenshots to a separate vision tool."
)

_TEXT_FIRST = (
    "page_info() for state, js() for reading/extracting DOM text, fill_input(selector, text) for inputs, and "
    "js(\"document.querySelector('…').click()\") for clicks."
)

# The non-native header states a transport fact (screenshots do not ride back inside THIS
# tool's results: routing is not ``native`` — e.g. an explicit ``auxiliary.vision`` pin — or
# the route rejects tool-result media), never a verdict on the model's own vision: models
# quote "your model cannot view images" against themselves and skip user images (#131568).
# tools.schemas.get_tool_definitions() appends the vision_analyze pointer after
# SCREENSHOTS_DETACHED when the session actually has that tool.
SCREENSHOTS_DETACHED = " Screenshots are not attached to this tool's results."

_HEADER_TEXT_ONLY = SCREENSHOTS_DETACHED + " Work text-first: " + _TEXT_FIRST

# Lightpanda: no graphical renderer, and one CDP connection holds one page — a second
# Target.createTarget fails with TargetAlreadyLoaded (drop the new_tab() sentence once
# lightpanda-io/browser#1962 lands).
_HEADER_LIGHTPANDA = (
    " The local engine is Lightpanda (no graphical renderer, one page per session): capture_screenshot() "
    "is unavailable, so work text-first: " + _TEXT_FIRST + " Navigate with new_tab(url) exactly once, then "
    "goto_url(url) for every later navigation — a second new_tab() fails with TargetAlreadyLoaded."
)

# Pinned quick-reference for the CLI's pre-imported helpers, replacing the live
# ``browser-use skill`` fetch (uncontrolled third-party text in every schema: version
# drift, supply-chain exposure, byte-unstable prompt). A/B benchmarked ~equal.
_HELPERS_DIGEST = (
    "\n\nHELPERS (pre-imported): new_tab(url) opens/navigates (use for the FIRST navigation), goto_url(url) "
    "navigates the current tab, wait_for_load() after navigation, page_info() summarizes the current page "
    "state, js(expr) evaluates a JS expression and returns its value (js('document.title'); wrap function "
    "bodies as js('(() => {...})()') — a bare '() => {...}' returns the function itself, uncalled), "
    "fill_input(selector, text) types into inputs, click_at_xy(x, y) clicks viewport coordinates, "
    "capture_screenshot() saves and prints a screenshot path, cdp('Domain.method', **kwargs) is raw CDP — "
    "cdp('Accessibility.getFullAXTree')['nodes'] lists every element's role/name/backendDOMNodeId (filter "
    "in Python before printing; it is thousands of nodes), then cdp('DOM.getBoxModel', backendNodeId=n) "
    "gives click coordinates. ensure_real_tab() recovers from a stale/internal tab. Login walls: never guess "
    "credentials; see the vault note below if present, otherwise stop and ask the user."
)


def _description_header() -> str:
    """Header tailored to whether screenshots ride back natively in this tool's results."""
    if _lazy_call("browser.lightpanda", "lightpanda_engine_status", (False, ""),
                  "lightpanda engine status unavailable")[0]:  # no screenshots, whatever the model sees
        return _HEADER_BASE + _HEADER_LIGHTPANDA
    if _lazy_call("tools.vision_tools", "_should_use_native_vision_fast_path", False, ""):
        return _HEADER_BASE + _HEADER_VISION
    return _HEADER_BASE + _HEADER_TEXT_ONLY


def _dynamic_schema_overrides() -> dict:
    overrides: dict = {"description": _description_header() + _HELPERS_DIGEST}
    # ``local`` exists ONLY when the user consented to real-profile browsing — everyone
    # else's schema carries zero extra surface. The caller memoizes on config.yaml mtime,
    # so toggling consent applies next session, not mid-chat.
    if _real_profile_consented():
        props = dict(BROWSER_EXEC_SCHEMA["parameters"]["properties"])
        props["local"] = {
            "type": "boolean", "default": False,
            "description": ("Drive the user's own local browser (a Hermes-managed copy of their real "
                            "default-Chromium profile, logins/cookies included) instead of the configured "
                            "cloud browser backend. Use when the user asks to act as themselves — their "
                            "accounts, their sessions. No-op when the backend is already local."),
        }
        overrides["parameters"] = {**BROWSER_EXEC_SCHEMA["parameters"], "properties": props}
    if _control_is_managed():
        props = dict(
            (overrides.get("parameters") or BROWSER_EXEC_SCHEMA["parameters"])["properties"]
        )
        props["mode"] = {
            "type": "string",
            "enum": ["research", "qa"],
            "description": (
                "Slot mode. research = ephemeral isolated Chrome. qa = "
                "registered-app grant only. Default research."
            ),
            "default": "research",
        }
        props["identity"] = {
            "type": "string",
            "description": (
                "Persistent slot identity chosen from the task, not the site: "
                "work:<org>, shopping:<site> (the shop's domain), accounts, or sensitive. Omit for research slots."
            ),
        }
        props["on_dialog"] = {
            "type": "string",
            "enum": ["auto", "accept", "dismiss"],
            "default": "auto",
            "description": (
                "Page dialogs (alert/confirm/prompt/leave-page) that open during this call. auto: alerts "
                "close, confirm/prompt are dismissed, leave-page is accepted. accept/dismiss: answer them so. "
                "On payment, order, deletion or sensitive pages dialogs are never auto-answered: they stay "
                "pending in the result's `dialogs` until answered explicitly."
            ),
        }
        props["qa_targets"] = {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                # dlz: control admits registry names only (grant.py admit), never hostnames.
                "Registered QA app names from the operator's registry (not hostnames or URLs). "
                "Shared proxies are refused. Public sites need no QA grant: use mode=research."
            ),
        }
        props["bridge"] = {
            "type": "string",
            "description": (
                "Operator-installed pinned bridge id. Supply bridge and action only: the bridge runs on the held "
                "lease. `session`, `timeout_s` and the binding's own `identity` are ignored; any other field (code, mode, "
                "local, qa_targets, on_dialog, a different identity) is refused with "
                "bridge_usage_error and a `drop` list naming the fields to remove."
            ),
        }
        props["action"] = {
            "type": "string",
            "enum": ["verify", "fill", "route", "capture", "archive"],
            "description": "Action exposed by the pinned bridge binding.",
        }
        overrides["parameters"] = {
            **BROWSER_EXEC_SCHEMA["parameters"], "properties": props, "required": [],
        }
    return overrides


BROWSER_EXEC_SCHEMA: dict[str, Any] = {
    "name": "browser_exec",
    # Static fallback description, used only when the managed CLI is unavailable
    "description": (_HEADER_BASE + _HELPERS_DIGEST
                    + "\n\n(The browser-use CLI is not installed yet. Install it with `hermes tools` (Browser Automation → Browser Use).)"),
    "parameters": {
        "type": "object",
        "properties": {
            "code": {"type": "string", "description": "Python using the pre-imported browser helpers."},
            "session": {"type": "string", "description": "Named isolated browser session — its own daemon and (on cloud backends) own browser, so concurrent tasks don't share tabs. Reuse the same name on every related call; omit for the shared default session."},
            "timeout_s": {"type": "integer", "default": _DEFAULT_TIMEOUT_S,
                          "description": "Max seconds to wait for the code to finish.", "maximum": _MAX_TIMEOUT_S},
        },
        "required": ["code"],
    },
}


# browser_exec is additionally gated at tool-definition time — sessions whose toolsets
# lack ``terminal`` never see it (tools.schemas._compute_tool_definitions). check_fn only
# answers "is browser-harness importable"; surface policy lives with the session.
from agent.redact_vault import for_browser_task
from tools.registry import registry


# The LOCAL browser this context's browser_exec call ran on ("local" Chromium or "lightpanda", from its session),
# else None: a configured cloud provider did not serve a hybrid ::local sidecar, cloud-fallback or real-profile
# call, and browser.engine read afterwards may name another engine than the session's, so neither labels it.
_exec_local_engine: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("browser_exec_local_engine",
                                                                                   default=None)


def _handle_browser_exec(args: dict, **kw):
    """Registry handler; each call counts against the backend that served it (shared metrics, opt-in)."""
    from hermes_cli.observability.shared_metrics_loop import record_browser_call
    from browser.session_cloud import browser_backend_name
    token = _exec_local_engine.set(None)
    try:
        return record_browser_call(lambda: browser_exec(
            code=args.get("code", ""), session=args.get("session", "") or "",
            timeout_s=args.get("timeout_s", _DEFAULT_TIMEOUT_S), task_id=kw.get("task_id"),
            local=bool(args.get("local", False)),
            # dlz: managed-slot routing and the pinned-bridge/dialog surface (schema via _dynamic_schema_overrides);
            # dropping them would send a work:<org> call to a research slot.
            mode=args.get("mode", "") or "",
            identity=args.get("identity", "") or "",
            qa_targets=args.get("qa_targets"),
            on_dialog=str(args.get("on_dialog") or "auto"),
            bridge=str(args.get("bridge", "") or ""),
            action=str(args.get("action", "") or ""),
        ), lambda: browser_backend_name(local_engine=_exec_local_engine.get()))
    finally:
        _exec_local_engine.reset(token)


registry.register(
    name="browser_exec",
    toolset="browser-use",
    schema=BROWSER_EXEC_SCHEMA,
    handler=for_browser_task(_handle_browser_exec),
    check_fn=browser_exec_available,
    dynamic_schema_overrides=_dynamic_schema_overrides,
    emoji="🌐",
    compat_args=("local",),  # advertised only when a local browser is on offer
)
