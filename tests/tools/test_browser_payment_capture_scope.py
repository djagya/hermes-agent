"""Post-card-fill capture guard scoped to the managed slot control granted.

Synthetic leases only: no Chrome, no card data. The vault fill path itself is
covered by test_browser_vault_payment_live.py / _split.py.
"""

import json
import os
import subprocess
import sys

import pytest

from tools import browser_control_route, browser_payment_privacy as guard, browser_use_cli

PNG = "\x89PNG\r\n\x1a\n-synthetic"


def _lease(slot, gen="g1"):
    return {"slot_id": slot, "browser_generation": gen, "ownership_epoch": 1,
            "command_token": "tok-" + slot, "lease_id": "lease-" + slot}


@pytest.fixture
def managed(monkeypatch):
    """browser_exec on a fake control that grants the queued slots in order."""
    grants, runs = [], []

    def route_backend(env, session, task_id, local, **kw):
        lease = grants.pop(0) if len(grants) > 1 else grants[0]
        return browser_control_route._apply_lease(env, lease, "http://control.invalid")

    def run(cmd, code, env, timeout):
        runs.append(env.get("HERMES_BROWSER_SLOT_ID"))
        return subprocess.CompletedProcess(cmd, 0, PNG if "screenshot" in code else "Example Domain\n", "")

    monkeypatch.setattr(browser_control_route, "is_managed", lambda: True)
    monkeypatch.setattr(browser_use_cli, "_route_backend", route_backend)
    monkeypatch.setattr(browser_use_cli, "_find_cli", lambda: ["browser-use"])
    monkeypatch.setattr(browser_use_cli, "_run_cli_killing_process_group", run)
    monkeypatch.setattr(browser_use_cli, "_attach_vault_supervisor", lambda env, task_id: None)
    yield grants, runs


def _exec(code, task="t"):
    return json.loads(browser_use_cli.browser_exec(code, task_id=task))


def test_fill_blocks_its_slot_and_leaves_an_independent_research_slot_capturable(managed):
    grants, runs = managed
    guard.mark_payment_session("checkout", {"slot_id": "shopping", "browser_generation": "g1"})

    grants[:] = [_lease("research-1")]
    ok = _exec("capture_screenshot('page.png')")
    assert ok["success"] is True and ok["output"].startswith("\x89PNG")

    grants[:] = [_lease("shopping")]
    assert _exec("capture_screenshot('page.png')")["error_type"] == "payment_screenshot_blocked"
    # Text inspection of the payment slot is not a capture.
    assert _exec("print(page_info())")["success"] is True
    assert runs == ["research-1", "shopping"]


def test_aliases_and_generation_changes_keep_the_slot_blocked(managed):
    grants, _ = managed
    guard.mark_payment_session("checkout", {"slot_id": "shopping", "browser_generation": "g1"})
    for task, gen in (("other-task", "g1"), ("renamed-session", "g2"), ("checkout", "g9")):
        grants[:] = [_lease("shopping", gen)]
        assert _exec("cdp('Page.printToPDF')", task)["error_type"] == "payment_screenshot_blocked"


def test_reroute_to_the_payment_slot_is_rechecked(managed, monkeypatch):
    grants, runs = managed
    guard.mark_payment_session("checkout", {"slot_id": "shopping", "browser_generation": "g1"})
    grants[:] = [_lease("research-1"), _lease("shopping")]
    real_run = browser_use_cli._run_cli_killing_process_group

    def first_call_blocked(cmd, code, env, timeout):
        if not runs:
            runs.append(env.get("HERMES_BROWSER_SLOT_ID"))
            return subprocess.CompletedProcess(cmd, 1, "", "permission-blocked")
        return real_run(cmd, code, env, timeout)

    monkeypatch.setattr(browser_use_cli, "_run_cli_killing_process_group", first_call_blocked)
    assert _exec("capture_screenshot('x.png')")["error_type"] == "payment_screenshot_blocked"
    assert runs == ["research-1"]


def test_unknown_surface_profile_marks_and_unreadable_state_fail_closed(managed):
    grants, _ = managed
    assert guard.capture_blocked_for_surface("", "") is False  # no marks at all
    guard.mark_payment_session("unmanaged-fill")  # no slot identity: whole profile
    assert guard.capture_blocked_for_surface("research-1", "g1") is True
    grants[:] = [_lease("research-1")]
    assert _exec("capture_screenshot('x.png')")["error_type"] == "payment_screenshot_blocked"

    assert guard.clear_payment_surface("profile", confirmed_by="test") == 1
    guard.mark_payment_session("checkout", {"slot_id": "shopping", "browser_generation": ""})
    assert guard.capture_blocked_for_surface("research-1", "g1") is True  # partial identity = profile

    guard.clear_payment_surface("profile", confirmed_by="test")
    guard.mark_payment_session("checkout", {"slot_id": "shopping", "browser_generation": "g1"})
    assert guard.capture_blocked_for_surface("", "g1") is True
    guard._state_path().write_text("{not json", encoding="utf-8")
    assert guard.capture_blocked_for_surface("research-1", "g1") is True
    assert guard.payment_session_sensitive(None) is True
    with pytest.raises(OSError):
        guard.mark_payment_session("checkout", {"slot_id": "shopping", "browser_generation": "g1"})


def test_tools_without_a_slot_identity_stay_profile_wide():
    guard.mark_payment_session("checkout", {"slot_id": "shopping", "browser_generation": "g1"})
    # browser_cdp, browser_vision, built-in screenshot/record/pdf and desktop capture
    # call this; it must not narrow to the slot.
    assert guard.payment_session_sensitive("an-unrelated-research-task") is True
    from tools.computer_use.tool import handle_computer_use

    assert json.loads(handle_computer_use({"action": "capture"}))["error_type"] == "payment_screenshot_blocked"


def test_marks_survive_a_gateway_restart_and_clear_only_by_operator(tmp_path):
    guard.mark_payment_session("checkout", {"slot_id": "shopping", "browser_generation": "g1"})
    probe = ("from tools.browser_payment_privacy import capture_blocked_for_surface as b;"
             "print(b('shopping', 'g2'), b('research-1', 'g1'))")
    fresh = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, encoding="utf-8",
                           env=dict(os.environ), cwd=os.getcwd(), check=True)
    assert fresh.stdout.split() == ["True", "False"]
    assert oct(guard._state_path().stat().st_mode & 0o777) == "0o600"

    with pytest.raises(ValueError):
        guard.clear_payment_surface("shopping", confirmed_by="")
    assert guard.main(["clear", "shopping", "--confirmed-by", "operator: tab closed"]) == 0
    assert guard.capture_blocked_for_surface("shopping", "g2") is False
    audit = [json.loads(line) for line in guard._state_path().with_suffix(".log").read_text(encoding="utf-8-sig").splitlines()]
    assert audit[-1]["slot_id"] == "shopping" and audit[-1]["confirmed_by"] == "operator: tab closed"


def test_exec_ends_a_window_control_unlocked_and_keeps_masking_that_slots_browser_output(managed, monkeypatch):
    # dlz 11-12: the payment tab was closed outside Hermes and nothing read that slot's status again, so every
    # output of the profile (a name, a count, a status id) came back masked for hours. After the unlock the
    # terminal is not masked. dlz (D-0367 b, 11-18): browser_exec output stays masked only on the payment slot
    # itself (and browser results that name no slot); another slot's output no longer is (was: Codex r1 P1-2).
    from agent import redact, redact_vault

    grants, _ = managed
    page = "Ada Testperson posted 731 times: /status/" + "7" * 19 + "\n"
    monkeypatch.setattr(browser_use_cli, "_run_cli_killing_process_group",
                        lambda cmd, code, env, timeout: subprocess.CompletedProcess(cmd, 0, page, ""))
    view = {"locked": True, "tabs": ["TAB"], "unverified": False}
    monkeypatch.setattr(browser_control_route, "capture_guard_view",
                        lambda slot_id: {"slot_id": slot_id, "capture_blocked": True, "payment_surface": dict(view)})
    redact_vault.register_card_window("shopping", digits=("0" * 16, "000"), words=("Ada Testperson",))
    try:
        grants[:] = [_lease("research-1")]
        assert _exec("print(page_info())")["output"] != page  # control still reports the lock: every slot masked
        view.update(locked=False, tabs=[])
        assert _exec("print(page_info())")["output"] == page  # D-0367 b: another slot's own result
        grants[:] = [_lease("shopping")]
        own = _exec("print(page_info())")["output"]
        assert "Ada Testperson" not in own and "731" not in own and "7" * 19 not in own
        assert redact.redact_sensitive_text(page, force=True, vault="browser") != page  # no slot declared
        assert redact_vault.card_window_keys(unreleased=True) == []
        assert redact.redact_sensitive_text(page, force=True) == page
    finally:
        redact.clear_vault_redaction_values()


def test_a_click_with_capture_after_in_the_pin_window_says_the_click_did_not_run(monkeypatch):
    """A refused capture_after must not read as "the click ran, only the image was withheld"."""
    from types import SimpleNamespace

    from agent import redact_vault
    from tools.computer_use.tool import handle_computer_use

    monkeypatch.setattr(redact_vault, "time", SimpleNamespace(monotonic=lambda: 1000.0))
    try:
        redact_vault.mask_browser_task_digits("pin-task", 4)
        reply = json.loads(handle_computer_use({"action": "click", "x": 1, "y": 1, "capture_after": True}))
        assert reply["error_type"] == "pin_screenshot_blocked" and reply["action_performed"] is False
        assert reply["error"].startswith("The click was NOT performed") and "without capture_after" in reply["error"]
    finally:
        redact_vault.clear_vault_redaction_values()


def test_a_desktop_capture_is_refused_while_a_customer_pin_may_be_on_screen(monkeypatch):
    """vault-pin r8: computer_use capture (explicit or capture_after) mirrors the payment refusal, for the profile's
    15-minute window after a PIN fill and while any task holds its PIN mask; and a click's follow-up capture too."""
    from types import SimpleNamespace

    from agent import redact_vault
    from tools.computer_use.tool import handle_computer_use

    clock = [1000.0]
    monkeypatch.setattr(redact_vault, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    try:
        redact_vault.mask_browser_task_digits("pin-task", 4)
        for args in ({"action": "capture"}, {"action": "click", "x": 1, "y": 1, "capture_after": True}):
            assert json.loads(handle_computer_use(args))["error_type"] == "pin_screenshot_blocked"
        redact_vault.forget_browser_task("pin-task")
        assert json.loads(handle_computer_use({"action": "capture"}))["error_type"] == "pin_screenshot_blocked"
        clock[0] += redact_vault.LOGIN_MASK_S + 1
        assert "error_type" not in (handle_computer_use({"action": "capture"}) or "")  # reaches the backend again
    finally:
        redact_vault.clear_vault_redaction_values()
