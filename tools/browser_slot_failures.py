"""dlz: what a failed ``browser_exec`` call on a managed slot tells the model, instead of the harness's own advice."""
import re

# The harness prints this when control's gate accepted the lease but could not reach the slot's Chrome in time.
_HANDSHAKE_MARKERS = ("CDP WS handshake failed", "timed out during opening handshake")
# It reports any 403 from the CDP endpoint as Chrome's "Allow remote debugging" popup. Behind browser-control a
# 403 is the gate refusing a lease token. A slot has no popup to accept in either case.
_CONNECT_HINTS = {
    "gate": "managed browser gate refused the lease (HTTP 403): it expired, was released or recycled, or a "
            "human holds the browser. Retry the call; there is no Chrome popup to accept.",
    "handshake": "the browser slot did not answer (control could not reach its Chrome); retry once, then report. "
                 "There is no Chrome popup to accept.",
}
# 104 of 193 evaluate timeouts fell right after a memcg OOM kill of the slot's renderer,
# and the model was only ever told "timed out".
_RENDERER_OOM_HINT = (
    "the browser slot's Chrome was killed for memory (OOM) during this call, so the page or tab is gone: "
    "reload it and keep the page lighter (close extra tabs, extract in smaller pieces). This is not a page bug."
)
_CRASH_MARKERS = ("timed out", "Target crashed", "targetCrashed", "Inspected target navigated or closed")


def connect_failure(stderr: str) -> str:
    """'gate' (403 on the lease), 'handshake' (slot Chrome did not answer) or '' for a managed harness stderr.
    Both fail at daemon connect, before any of the code ran, so one re-route retry is safe."""
    text = stderr or ""
    if "permission-blocked" in text:
        return "gate"
    return "handshake" if any(marker in text for marker in _HANDSHAKE_MARKERS) else ""


def slot_oom_hint(env: dict, started: float) -> str:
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


def explain(stderr: str, env: dict, started: float, *, never_started: bool, failed: bool) -> str:
    """``stderr`` of a slot call with the slot's own explanation in front, where there is one."""
    if failure := connect_failure(stderr) if never_started else "":
        stderr = re.sub(r"\s*--\s*click Allow in Chrome if prompted", "", stderr)
        return f"{_CONNECT_HINTS[failure]}\n{stderr}"
    if failed and any(marker in stderr for marker in _CRASH_MARKERS) and (oom := slot_oom_hint(env, started)):
        return f"{oom}\n{stderr}"
    return stderr
