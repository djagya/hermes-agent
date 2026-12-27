"""Explicit signup intent, synthetic controls and mocked native core only."""
import json
import re
import shutil
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent.vault_login_classifier import (
    _REGISTER_JS, LoginControl, build_fill_js, classify_login_control, registry_name,
)
from agent.vault_signup_form import SIGNUP_OUTCOMES, SignupTargets, build_signup_fill_js, select_signup_targets
from tools import browser_vault_signup as signup
from tools import browser_vault_tool as vault
from approval.prompt import request_elicitation_consent as REAL_CONSENT

ORIGIN = "https://app.example.test"
SECRET = "synthetic-signup-password-__FILL__-__BOUND__"
HANDLE = "synthetic-login"
TOKENS = {outcome: f"hv-test-{n:02d}" for n, outcome in enumerate(SIGNUP_OUTCOMES)}


def field(**changes):
    return dict({"autocomplete": "new-password", "formIndex": 0, "index": 1,
                 "name": "password password", "label": "Password", "type": "password",
                 "pageUrl": ORIGIN + "/register", "formAction": ORIGIN + "/register", "rendered": True}, **changes)


@pytest.fixture
def core(monkeypatch):
    events = []
    meta = SimpleNamespace(kind="login", label="Synthetic shop", origin=ORIGIN,
                           allowed_origins=[ORIGIN], has_otp=False, identifier="", identifier_type="")
    backend = SimpleNamespace(name="synthetic", needs_unlock=False, get_meta=Mock(return_value=meta),
                              resolve_password=Mock(side_effect=lambda h: events.append("resolve") or SECRET))
    monkeypatch.setattr("agent.vault_backends.backend_for_handle", Mock(return_value=backend))
    origin = Mock(return_value=ORIGIN)
    monkeypatch.setattr(vault, "_focus_bound_origin",
                        lambda task, origins, kind: vault._CheckedPage(origin()))
    monkeypatch.setattr(vault, "_current_page_origin", Mock(return_value=ORIGIN))
    inspect = Mock(return_value={"success": True, "result": json.dumps([field()])})
    monkeypatch.setattr(vault, "_eval_js", inspect)
    consent = Mock(side_effect=lambda *a, **kw: events.append("consent") or "accept")
    monkeypatch.setattr("approval.prompt.request_elicitation_consent", consent)
    redaction = Mock(side_effect=lambda s: events.append("redact"))
    monkeypatch.setattr("agent.redact.register_vault_redaction_value", redaction)
    monkeypatch.setattr(signup, "new_signup_outcome_tokens", lambda: dict(TOKENS))
    monkeypatch.setattr(signup, "SIGNUP_SETTLE_S", 0)
    monkeypatch.setattr(vault, "_FILL_VERIFY_INTERVAL_S", 0)
    monkeypatch.setattr(vault, "_FILL_VERIFY_STABLE_S", 0)
    write = Mock(side_effect=lambda task, script: events.append(_step(script)) or
                 {"success": True, "result": _honest(script)})
    monkeypatch.setattr(vault, "_eval_js_secret", write)
    return SimpleNamespace(**locals())


def _step(script):
    return "read back" if "const readBack = true" in script or "let landed" in script else "write"


def _honest(script):
    """What an unchanged page answers: a sign-up script with one of its outcome tokens (every approved field
    written, then held); the login scripts with their counts."""
    indices = re.search(r'"indices": \[([^\]]*)\]', script)
    if indices is None:
        return {"landed": 1, "reverted": 0} if _step(script) == "read back" else {"filled": 1}
    return TOKENS["mask:" + "1" * len(indices.group(1).split(","))
                  if _step(script) == "read back" else "written"]


def confirm(**changes):
    """An explicit confirmation field: the role comes from id/placeholder only, as on real sign-up forms."""
    return field(**dict({"index": 2, "name": " confirm-password-signup", "label": " Confirm password"}, **changes))


def fill(**kw):
    return json.loads(vault.browser_vault_fill(HANDLE, purpose="signup", **kw))


def test_signup_explicit_native_consent_before_resolve_and_redaction_before_write(core):
    result = fill()
    assert result["success"] and result["purpose"] == "signup"
    assert core.events == ["consent", "resolve", "redact", "write", "read back"]
    message, description = core.consent.call_args.args
    assert HANDLE in message and ORIGIN in message and "Create account" in message
    assert "new-password" in description and "Nothing will be submitted" in description
    assert core.consent.call_args.kwargs["surface"] == "vault-signup"
    assert SECRET not in json.dumps(result)
    assert SECRET not in core.inspect.call_args.args[1]
    assert SECRET in core.write.call_args.args[1]
    assert "new-password" in core.write.call_args.args[1]


@pytest.mark.parametrize("choice", ["decline", "cancel", "timeout", None, "once", "session"])
def test_no_explicit_accept_means_zero_secret_resolution_or_writes(core, choice):
    core.consent.side_effect = None
    core.consent.return_value = choice
    assert fill()["error_type"] == "signup_declined"
    core.backend.resolve_password.assert_not_called()
    core.write.assert_not_called()


def test_unavailable_confirmation_fails_closed(core):
    core.consent.side_effect = RuntimeError("unavailable")
    assert fill()["error_type"] == "signup_declined"
    core.backend.resolve_password.assert_not_called()
    core.write.assert_not_called()


@pytest.mark.parametrize("gateway", [True, False])
def test_real_consent_with_nobody_to_answer_refuses_before_resolution(core, monkeypatch, gateway):
    # The real routing: a gateway session with no approval callback, or a cron/-q/unattended worker.
    monkeypatch.setattr("approval.prompt.request_elicitation_consent", REAL_CONSENT)
    monkeypatch.setattr("approval.context._is_gateway_approval_context", lambda: gateway)
    monkeypatch.setattr("approval.context._get_session_platform", lambda: "cron")
    monkeypatch.setattr("approval.context._no_user_can_answer", lambda: True)
    monkeypatch.setattr("approval.gate._gateway_notify_cb", lambda key: None)
    assert fill()["error_type"] == "signup_declined"
    core.backend.resolve_password.assert_not_called()
    core.write.assert_not_called()


@pytest.mark.parametrize("purpose", ["login", "signup"])
def test_typed_backend_errors_keep_their_advice(core, purpose):
    from agent.vault_backends.base import BackendRateLimited

    core.backend.resolve_password.side_effect = BackendRateLimited("synthetic")
    if purpose == "login":
        core.inspect.return_value["result"] = json.dumps([field(autocomplete="current-password")])
    # Raised, not swallowed: _fenced_page_op turns a typed failure into its own result and advice.
    with pytest.raises(BackendRateLimited):
        vault.browser_vault_fill(HANDLE, purpose=purpose)
    core.write.assert_not_called()


def test_wrong_origin_before_consent_or_resolution(core):
    core.origin.return_value = "https://wrong.test"
    assert fill()["error_type"] == "origin_mismatch"
    core.consent.assert_not_called()
    core.backend.resolve_password.assert_not_called()
    core.write.assert_not_called()


def test_changed_origin_during_confirmation(core, monkeypatch):
    monkeypatch.setattr(vault, "_current_page_origin", lambda tid: "https://wrong.test")
    assert fill()["error_type"] == "origin_changed"
    core.backend.resolve_password.assert_not_called()
    core.write.assert_not_called()


BAD_CONTROLS = [
    [], [field(), field(index=2)],
    [field(), field(index=2, autocomplete="current-password")],
    [field(), field(index=2, autocomplete="one-time-code", type="text")],
    [field(), field(index=2, autocomplete="", name="otp", type="text")],
    [field(autocomplete="current-password")], [field(type="text")],
    [field(label="Confirm password")], [field(pageUrl=ORIGIN + "/reset-password")],
    [field(pageUrl=ORIGIN + "/account-recovery")],
    [field(pageUrl=ORIGIN + "/change-password")],
    [field(pageUrl=ORIGIN + "/forgot-password")],
    [field(formAction=ORIGIN + "/reset-password")],
    [field(formAction="https://other.test/register")],
    [field(pageUrl=ORIGIN + "/login", formAction=ORIGIN + "/login")],
    [field(pageUrl=ORIGIN + "/login?next=/signup", formAction=ORIGIN + "/login?next=/signup")],
    [field(pageUrl=ORIGIN + "/signup/resetpassword", formAction=ORIGIN + "/signup/resetpassword")],
    [field(pageUrl=ORIGIN + "/register/changepassword", formAction=ORIGIN + "/register/changepassword")],
    [field(name="password_confirmation")], [field(label="Retype password")],
    [field(pageUrl="http://app.example.test/register", formAction="http://app.example.test/register")],
    # A confirmation pair is admitted only in its one explicit shape (see PAIRS below).
    [field(label="Confirm password"), confirm()], [field(), confirm(formIndex=1)],
    [field(), confirm(formAction=ORIGIN + "/register/other")],
    [field(), confirm(), field(index=3, name="pw3")],
    [field(), confirm(), field(index=3, autocomplete="current-password")],
    [field(), confirm(type="text")],
    [field(label="Current password"), confirm()], [field(), confirm(name="change-password-confirm")],
    [field(pageUrl=ORIGIN + "/reset-password"), confirm(pageUrl=ORIGIN + "/reset-password")],
    [field(), confirm(), field(index=3, autocomplete="one-time-code", type="text")],
    # change/old/update intent in any spelling; a target the inspection did not see rendered.
    [field(name="updatePassword"), confirm(name="confirmPassword", label="")], [field(name="oldpassword")],
    [field(name="changepassword")], [field(label="Existing password")], [field(), confirm(rendered=False)],
    [{k: v for k, v in field().items() if k != "rendered"}],
    # A password-edit form, by field intent or by route.
    [field(name="editPassword"), confirm(name="confirmPassword", label="")],
    [field(pageUrl=ORIGIN + "/register/password/edit", formAction=ORIGIN + "/register/password/edit"),
     confirm(pageUrl=ORIGIN + "/register/password/edit", formAction=ORIGIN + "/register/password/edit")],
]


# Sign-up reach, widened under the same approval: these shapes were refused
# before and now fill after the signup approval: an identifier in another form, a form-less (SPA) field, a page
# whose path names both login and signup, a confirmation without autocomplete=new-password.
NOW_SUPPORTED = [
    [field(), field(index=2, autocomplete="email", type="email", formIndex=1)], [field(formIndex=None)],
    [field(pageUrl=ORIGIN + "/login/after-signup", formAction=ORIGIN + "/login/after-signup")],
    [field(), confirm(autocomplete="")],
    [field(), confirm(), field(index=3, autocomplete="email", type="email", formIndex=1)],
]


@pytest.mark.parametrize("controls", NOW_SUPPORTED)
def test_widened_signup_shapes_fill_after_the_approval(core, controls):
    core.inspect.return_value["result"] = json.dumps(controls)
    assert fill()["success"] is True
    assert core.events[0] == "consent"


@pytest.mark.parametrize("controls", BAD_CONTROLS)
def test_unsupported_controls_never_resolve_or_write(core, controls):
    core.inspect.return_value["result"] = json.dumps(controls)
    assert fill()["error_type"] == "signup_target_unsupported"
    core.consent.assert_not_called()
    core.backend.resolve_password.assert_not_called()
    core.write.assert_not_called()


@pytest.mark.parametrize("kind", ["payment", "address", "unknown"])
def test_non_login_items_rejected(core, kind):
    core.meta.kind = kind
    assert fill()["error_type"] == "signup_login_required"
    core.consent.assert_not_called()
    core.backend.resolve_password.assert_not_called()
    core.write.assert_not_called()


@pytest.mark.parametrize("purpose", ["recover", "", None, 1, ["signup"]])
def test_unknown_purpose_rejected(core, purpose):
    assert json.loads(vault.browser_vault_fill(HANDLE, purpose=purpose))["error_type"] == "invalid_purpose"
    core.backend.get_meta.assert_not_called()
    core.write.assert_not_called()


def test_login_default_still_excludes_new_password(core):
    assert classify_login_control(LoginControl.from_dict(field())) is None
    assert not json.loads(vault.browser_vault_fill(HANDLE))["success"]
    core.consent.assert_not_called()
    core.write.assert_not_called()


def test_login_default_still_fills_current_password_without_signup_consent(core):
    core.inspect.return_value["result"] = json.dumps([field(autocomplete="current-password")])
    assert json.loads(vault.browser_vault_fill(HANDLE))["success"]
    core.consent.assert_not_called()
    assert core.events == ["resolve", "redact", "write", "read back"]


@pytest.mark.parametrize("stage", ["resolve", "redact", "write", "write_result"])
def test_errors_never_return_secret(core, stage):
    if stage == "resolve":
        core.backend.resolve_password.side_effect = RuntimeError(SECRET)
    elif stage == "redact":
        core.redaction.side_effect = RuntimeError(SECRET)
    elif stage == "write":
        core.write.side_effect = RuntimeError(SECRET)
    else:
        core.write.side_effect = None
        core.write.return_value = {"success": False, "error": SECRET}
    result = fill()
    assert not result["success"] and SECRET not in json.dumps(result)
    if stage in ("resolve", "redact"):
        core.write.assert_not_called()


@pytest.mark.parametrize("answer", [
    json.dumps({"refused": "signup_target_changed", "filled": 0}), json.dumps({"refused": "origin_changed", "found": SECRET}),
    json.dumps({"filled": 1}), "hv-forged", [TOKENS["mask:1"]], None,
])
def test_page_forged_answers_are_never_trusted(core, answer):
    """Only this fill's own outcome token counts: a page that rewrote JSON/Promise built-ins cannot fake a
    "nothing written" refusal or a success, and no page string is echoed."""
    core.write.side_effect = None
    core.write.return_value = {"success": True, "result": answer}
    result = fill()
    assert result["error_type"] == "signup_fill_uncertain" and "Nothing was written" not in result["error"]
    assert SECRET not in json.dumps(result)


@pytest.mark.parametrize("purpose", ["signup", "login", None])
def test_schema_and_handler_preserve_purpose_and_fence(monkeypatch, purpose):
    spec = vault.BROWSER_VAULT_SCHEMA["parameters"]["properties"]["purpose"]
    assert spec["enum"] == ["login", "signup", "reset"] and spec["default"] == "login"
    fence = Mock(side_effect=lambda tid, fn: fn())
    target = Mock(return_value='{"success": false}')
    monkeypatch.setattr(vault, "_fenced_page_op", fence)
    monkeypatch.setattr(vault, "browser_vault_fill", target)
    args = {"action": "fill", "handle": HANDLE}
    if purpose is not None:
        args["purpose"] = purpose
    vault._handle_vault(args, task_id="synthetic-task")
    fence.assert_called_once()
    assert target.call_args.kwargs == {"handle": HANDLE, "task_id": "synthetic-task",
                                      "merchant_origin": "", "purpose": purpose or "login"}


def test_signup_handler_cannot_bypass_human_ownership_fence(monkeypatch):
    target = Mock()
    monkeypatch.setattr(vault, "browser_vault_fill", target)
    monkeypatch.setattr(vault, "_fenced_page_op", lambda tid, fn: '{"success": false, "error_type": "human_owned"}')
    result = json.loads(vault._handle_vault({"action": "fill", "handle": HANDLE, "purpose": "signup"}))
    assert result["error_type"] == "human_owned"
    target.assert_not_called()


# ── Paired signup: new password + ONE explicit confirmation field ─────────────────────────────────────────

PAIR = [field(), confirm()]


@pytest.mark.parametrize("controls", [
    [field(), confirm()], [field(), confirm(name="passwordRepeat", label="")],
    [field(), confirm(name="password_confirmation", label="")], [field(), confirm(name="", label="Re-enter password")],
    [field(), confirm(name="", label="Verify password")], [field(), confirm(name="", label="Enter the password again")],
    [confirm(index=1), field(index=2)],  # either DOM order: the roles are explicit
])
def test_explicit_confirmation_pairs_with_the_new_password(controls):
    targets = select_signup_targets([LoginControl.from_dict(c) for c in controls])
    by_role = {c["name"] + c["label"]: c["index"] for c in controls}
    assert targets is not None and targets.primary.index == by_role["password passwordPassword"]
    assert targets.confirm.index == next(i for k, i in by_role.items() if k != "password passwordPassword")
    assert select_signup_targets([LoginControl.from_dict(field())]).confirm is None  # one field: unchanged


@pytest.mark.parametrize("name", ["passwordConfirm", "retypePassword", "confirmpassword", "password_again",
                                  "newPassword", "verifyPassword"])
def test_default_login_never_takes_a_confirmation_password(name):
    assert classify_login_control(LoginControl.from_dict(field(autocomplete="", name=name, label=""))) is None
    assert classify_login_control(LoginControl.from_dict(field(autocomplete="", name="password", label=""))) is not None


def test_pair_consent_names_both_fields_then_one_resolution_and_one_write(core):
    core.inspect.return_value["result"] = json.dumps(PAIR)
    result = fill()
    assert result["success"] and result["filled_fields"] == 2 and result["retention_verified"]
    assert result["fields"] == ["new-password", "confirm-password"]
    assert core.events == ["consent", "resolve", "redact", "write", "read back"]
    description = core.consent.call_args.args[1]
    assert "TWO fields" in description and "confirm-password" in description and "Nothing will be submitted" in description
    assert SECRET not in json.dumps(result)


def test_single_field_consent_does_not_claim_two_fields(core):
    assert fill()["success"]
    assert "exactly one new-password field" in core.consent.call_args.args[1]
    assert "TWO" not in core.consent.call_args.args[1]


def test_declined_pair_resolves_nothing(core):
    core.inspect.return_value["result"] = json.dumps(PAIR)
    core.consent.side_effect = None
    core.consent.return_value = "decline"
    assert fill()["error_type"] == "signup_declined"
    core.backend.resolve_password.assert_not_called()
    core.write.assert_not_called()


@pytest.mark.parametrize("answer,error_type,extra", [
    ({"success": True, "result": TOKENS["none"]}, "signup_target_changed", {}),
    ({"success": True, "result": TOKENS["origin"]}, "origin_changed", {}),
    ({"success": True, "result": TOKENS["partial:1"]}, "signup_fill_partial", {"fields_possibly_written": 1}),
    ({"success": True, "result": TOKENS["partial:2"]}, "signup_fill_partial", {"fields_possibly_written": 2}),
    ({"success": True, "result": TOKENS["changed"]}, "signup_form_changed", {}),
    ({"success": True, "result": TOKENS["mask:10"]}, "signup_fields_not_retained",
     {"filled_fields": 1, "field_retention": {"new-password": "held", "confirm-password": "lost"}}),
    ({"success": True, "result": TOKENS["mask:01"]}, "signup_fields_not_retained", {"filled_fields": 1}),
    ({"success": True, "result": TOKENS["mask:1"]}, "signup_fill_uncertain", {}),  # a one-field answer to a pair
    ({"success": True, "result": json.dumps({"filled": 2, "retained": [True, True]})}, "signup_fill_uncertain", {}),
    ({"success": False, "error_type": "eval_failed", "error": SECRET}, "signup_fill_uncertain", {}),
    (RuntimeError(SECRET), "signup_fill_uncertain", {}),
])
def test_pair_outcomes_are_typed_and_only_full_retention_succeeds(core, answer, error_type, extra):
    core.inspect.return_value["result"] = json.dumps(PAIR)
    core.write.side_effect = answer if isinstance(answer, Exception) else None
    core.write.return_value = answer
    result = fill()
    assert result["success"] is False and result["error_type"] == error_type
    assert all(result[k] == v for k, v in extra.items())
    # "Nothing was written" only for the two proven pre-write tokens; every other answer says do not retry.
    assert ("Nothing was written" in result["error"]) is (error_type in ("signup_target_changed", "origin_changed"))
    assert error_type in ("signup_target_changed", "origin_changed") or "do not retry" in result["error"]
    assert SECRET not in json.dumps(result)
    assert core.write.call_count == 1  # no hidden retry


# ── The real generated scripts against a synthetic DOM in Node ───────────────────────────────────────────

BIND = "bindsecret"
_DOM = r'''
const spec = @@SPEC@@;
const expected = @@EXPECTED@@;
const slot = 'data-hermes-vault-slot-' + spec.nonce;
const writes = [];
let focusEvents = 0;
const window = { location: { origin: spec.origin, href: spec.url }, innerWidth: 1280, innerHeight: 800, scrollY: 0 };
class Event { constructor(type) { this.type = type; } }
class InputEvent extends Event {}
// The getters the writer captures live on the same prototypes as in a browser.
class EventTarget { dispatchEvent(ev) { for (const f of this.listeners[ev.type] || []) f(ev); return true; } }
class Node extends EventTarget { get isConnected() { return this.connected; } }
class HTMLFormElement {
  constructor(action) { this.tagName = 'FORM'; this.action = action; this.elements = []; }
  get action() { return this._action; }
  set action(v) { this._action = v; }
}
const Form = HTMLFormElement;
class HTMLInputElement extends Node {
  constructor(c) {
    super();
    Object.assign(this, { tagName: c.type === 'select' ? 'SELECT' : 'INPUT', type: c.type, autocomplete: c.autocomplete || '',
      name: c.name || '', id: '', idx: c.index, disabled: false, readOnly: false, labels: [], connected: true, held: '',
      listeners: {}, form: null, shown: true, transparent: false, rect: { left: 10, top: 10 + 40 * c.index, width: 200, height: 30 },
      attrs: { placeholder: c.label || '', autocomplete: c.autocomplete || '', [slot]: String(c.index) } });
  }
  get value() { return this.held; }
  set value(v) { if (this.throws) throw new Error('setter'); writes.push(this.idx); this.held = v; }
  get form() { return this._form; }
  set form(f) { this._form = f; }
  getAttribute(n) { return n in this.attrs ? this.attrs[n] : null; }
  hasAttribute(n) { return n in this.attrs; }
  removeAttribute(n) { delete this.attrs[n]; }
  setAttribute(n, v) { this.attrs[n] = String(v); }
  getClientRects() { return this.shown ? [this.rect] : []; }
  getBoundingClientRect() { const r = this.rect; return { ...r, right: r.left + r.width, bottom: r.top + r.height }; }
  checkVisibility() { return !this.transparent; }
  getRootNode() { return this.root || document; }
  focus() { focusEvents += 1; (this.listeners.focus || []).forEach((f) => f()); }
  on(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
}
const forms = [];
const formFor = (c) => {
  if (c.formIndex === null || c.formIndex === undefined) return null;
  if (!forms[c.formIndex]) forms[c.formIndex] = new Form(c.formAction);
  return forms[c.formIndex];
};
const make = (c) => { const e = new HTMLInputElement(c); e.form = formFor(c); if (e.form) e.form.elements.push(e); return e; };
const clone = (e) => { const c = make({ index: e.idx, type: e.type, autocomplete: e.autocomplete, name: e.name,
  label: e.attrs.placeholder }); c.attrs = { ...e.attrs }; c.form = e.form; return c; };  // attributes (stamp
// included) copy exactly
let light = [], shadow = [];
const byIdx = {};
for (const c of spec.controls) { const e = make(c); byIdx[c.index] = e; (c.shadow ? shadow : light).push(e); }
const select = (list, s) => {
  if (s === '*') return list;
  const m = /^\[([^=\]]+)(?:="(.*)")?\]$/.exec(s);
  return m ? list.filter((e) => e.attrs && (m[2] === undefined ? m[1] in e.attrs : e.attrs[m[1]] === m[2])) : [];
};
const host = { tagName: 'DIV', shadowRoot: { querySelectorAll: (s) => select(shadow, s), getElementById: () => null } };
const getComputedStyle = () => ({ display: 'block', visibility: 'visible' });
const document = {
  URL: spec.url,
  documentElement: { scrollHeight: 2000 },
  querySelectorAll: (s) => select([...forms.filter(Boolean), ...light, ...(shadow.length ? [host] : [])], s),
  getElementById: () => null,
};
const pending = [];  // what the page does while it settles
const later = (f) => pending.push(f);
if (spec.register) {  // what the inspection leaves behind (the real registration code), by control index
  const inspected = [];
  for (const k in byIdx) inspected[k] = byIdx[k];
  (@@REGISTER@@)(spec.registry, spec.bind, inspected, forms);
}
@@MUTATE@@
shadow.forEach((e) => { e.root = host.shadowRoot; });
let raw = @@SCRIPT@@;
const readBack = () => (@@READ_BACK@@);
if (raw === @@WRITTEN@@ || raw?.filled) { pending.forEach((f) => f()); raw = readBack(); }
process.stdout.write(JSON.stringify({ raw, writes, focusEvents,
  held: Object.fromEntries(Object.entries(byIdx).map(([k, e]) => [k, e.held === expected])),
  stamped: [...light, ...shadow].some((e) => slot in e.attrs) }));
'''


def _run(script, controls, mutate="", expected=SECRET, nonce="nonce", register=True):
    """``script``: one page script, or the ``(write, read_back)`` pair of a fill (the read-back runs only after an
    answer that says something was written, once the page settled)."""
    script, read_back = script if isinstance(script, tuple) else (script, "raw")
    node = shutil.which("node")
    if not node:
        pytest.skip("Node required for synthetic JS probe")
    spec = {"controls": controls, "origin": ORIGIN, "url": ORIGIN + "/register", "nonce": nonce, "bind": BIND,
            "registry": registry_name(nonce), "register": register}
    values = {"@@SPEC@@": json.dumps(spec), "@@EXPECTED@@": json.dumps(expected), "@@MUTATE@@": mutate,
              "@@REGISTER@@": _REGISTER_JS, "@@SCRIPT@@": script, "@@READ_BACK@@": read_back,
              "@@WRITTEN@@": json.dumps(TOKENS["written"])}
    harness = re.sub("|".join(values), lambda m: values[m.group(0)], _DOM)  # one pass: never rescans values
    run = subprocess.run([node], input=harness, text=True, capture_output=True, timeout=20, check=False)
    assert run.returncode == 0, run.stderr.replace(expected, "[redacted]")
    assert expected not in run.stdout and json.dumps(expected)[1:-1] not in run.stdout
    observed = json.loads(run.stdout)
    raw = observed["raw"]
    observed["outcome"] = {t: o for o, t in TOKENS.items()}.get(raw, raw) if isinstance(raw, str) else raw
    return observed


def _signup_script(controls, value=SECRET, targets=None, purpose="signup"):
    """The ``(write, read_back)`` scripts of one sign-up (or reset) fill."""
    targets = targets or select_signup_targets([LoginControl.from_dict(c) for c in controls])
    fills = [{"index": c.index, "token": "x", "value": value} for c in targets.controls]
    return tuple(build_signup_fill_js(fills, ORIGIN, "nonce", targets, bind=BIND, tokens=TOKENS,
                                      purpose=purpose, read_back=again)
                 for again in (False, True))


ADD = "light.push(make({index: 3, formIndex: 0, formAction: spec.url, %s}));"


@pytest.mark.parametrize("mutate,outcome", [
    ("", "mask:11"),
    ("window.location.origin = 'https://wrong.example.test';", "origin"),
    ("window.location.href += '/reset';", "none"),
    # A readonly(-until-focus) password is listed and written; a disabled one never.
    ("byIdx[2].readOnly = true;", "mask:11"), ("byIdx[2].disabled = true;", "none"), ("byIdx[2].shown = false;", "none"),
    ("byIdx[2].rect.width = 0;", "none"), ("byIdx[2].rect.left = -9999;", "none"), ("byIdx[2].transparent = true;", "none"),
    (ADD % "type: 'password', autocomplete: 'new-password', name: 'pw3', label: 'Password'", "none"),
    ("shadow.push(make({index: 3, formIndex: 0, formAction: spec.url, type: 'password', name: 'pw3'}));", "none"),
    (ADD % "type: 'text', autocomplete: '', name: 'otp', label: ''", "none"),
    # An identifier in another form does not refuse (it holds no password or code field).
    ("light.push(make({index: 3, formIndex: 1, formAction: spec.url, type: 'email', autocomplete: 'email', name: 'email'}));", "mask:11"),
    ("byIdx[2].name = 'pw'; byIdx[2].attrs.placeholder = 'Password'; byIdx[1].attrs.placeholder = 'Confirm password';", "none"),
    ("const f = new Form(spec.url); byIdx[1].form = f; byIdx[2].form = f;", "none"),  # re-parented, same action
    ("light = light.map(clone);", "none"),  # clones carrying the unique stamps
    ("shadow.push(clone(byIdx[2]));", "none"),  # duplicate stamp inside a shadow root
    ("forms[0].elements.push({ hasAttribute: (a) => a === 'formaction' });", "none"),
    ("byIdx[2].on('focus', () => { byIdx[2].type = 'text'; });", "mask:11"),  # no focus(): handler never runs
    # First write's events (the only page code between writes): the second write never happens.
    ("byIdx[1].on('input', () => { byIdx[2].type = 'text'; });", "partial:1"),
    ("byIdx[1].on('input', () => { forms[0].action = 'https://evil.example.test/x'; });", "partial:1"),
    ("byIdx[1].on('input', () => { byIdx[2].attrs.placeholder = 'Password'; byIdx[2].name = 'pw'; });", "partial:1"),
    ("byIdx[1].on('input', () => { light = light.map((e) => e === byIdx[2] ? clone(e) : e); });", "partial:1"),
    ("byIdx[1].on('input', () => { %s });" % (ADD % "type: 'text', autocomplete: '', name: 'otp'"), "partial:1"),
    ("byIdx[2].throws = true;", "partial:2"),
    # After the last write and after the settle the whole set is checked again.
    ("byIdx[2].on('input', () => { byIdx[2].type = 'text'; });", "changed"),
    ("byIdx[2].on('change', () => { %s });" % (ADD % "type: 'password', name: 'pw3'"), "changed"),
    ("byIdx[2].on('change', () => later(() => { forms[0].action = 'https://evil.example.test/x'; }));", "changed"),
    # Retention.
    ("byIdx[2].on('change', () => later(() => { byIdx[2].held = ''; }));", "mask:10"),
    ("byIdx[2].on('input', () => { byIdx[1].held = ''; });", "mask:01"),
])
def test_pair_script_against_synthetic_dom(mutate, outcome):
    observed = _run(_signup_script(PAIR), PAIR, mutate)
    assert observed["outcome"] == outcome
    written = {"none": [], "origin": [], "partial:1": [1], "partial:2": [1]}.get(outcome, [1, 2])
    assert observed["writes"] == written  # a changed or substituted second field is never written
    assert observed["focusEvents"] == 0
    assert observed["stamped"] is (outcome == "origin")  # stamps are cleared unless the page already navigated


@pytest.mark.parametrize("controls", [
    [dict(c, shadow=True) for c in PAIR],  # a pair inside an open shadow root works end to end
    [confirm(index=1), field(index=2)],  # confirmation first in the markup
    [field()],  # one field
])
def test_supported_shapes_fill_end_to_end_in_the_page(controls):
    observed = _run(_signup_script(controls), controls)
    assert observed["outcome"] == "mask:" + "1" * len(controls)
    assert all(observed["held"].values())


@pytest.mark.parametrize("extra", [
    field(index=3, name="pw3"), field(index=3, autocomplete="current-password"),
    field(index=3, type="text", autocomplete="", name="otp", label=""),
    field(index=3, type="text", autocomplete="one-time-code", name="code", label=""),
])
def test_page_census_refuses_what_the_classifier_refuses(extra):
    """Parity: a shape Python refuses is refused by the page gate on its own, before any write."""
    controls = PAIR + [extra]
    assert select_signup_targets([LoginControl.from_dict(c) for c in controls]) is None
    forced = SignupTargets(LoginControl.from_dict(field()), LoginControl.from_dict(confirm()))
    observed = _run(_signup_script(controls, targets=forced), controls)
    assert observed["outcome"] == "none" and observed["writes"] == []


@pytest.mark.parametrize("shadow", [False, True])
def test_real_inspection_then_real_writer_on_one_page(shadow):
    """The inspection's stamps, identity registry and rendered flag are what the writer checks: inspect, select
    in Python, then (same DOM, inspection re-run first) write."""
    controls = [dict(c, shadow=shadow) for c in PAIR]
    inspection, targets = _inspected(controls)
    observed = _run(_signup_script(None, targets=targets), controls, mutate=inspection + ";", register=False)
    assert observed["outcome"] == "mask:11" and all(observed["held"].values())
    clone = _run(_signup_script(None, targets=targets), controls,
                 mutate=inspection + "; light = light.map(clone); shadow = shadow.map(clone);", register=False)
    assert clone["outcome"] == "none" and clone["writes"] == []


def _inspected(controls):
    """The real inspection script and the targets Python selects from what it reported."""
    from agent.vault_login_classifier import build_inspection_js

    inspection = build_inspection_js("nonce", BIND)
    inspected = json.loads(_run(inspection, controls, register=False)["raw"])
    assert all(c["rendered"] for c in inspected)
    targets = select_signup_targets([LoginControl.from_dict(c) for c in inspected])
    assert targets is not None and len(targets.controls) == len(controls)
    return inspection, targets


# Copies every own property (non-enumerable ones included) of the inspected inputs and form onto clones and a
# replacement form: whatever an inspection put ON a node travels with the copy.
_COPY_IDENTITY = """
const copyOwn = (from, to) => { for (const k of Object.getOwnPropertyNames(from)) if (!(k in to) || k.startsWith('hermesVault'))
  Object.defineProperty(to, k, Object.getOwnPropertyDescriptor(from, k)); };
const twin = new Form(spec.url); copyOwn(forms[0], twin); twin.elements = []; forms[0] = twin;
light = light.map((e) => { const c = clone(e); copyOwn(e, c); c.form = twin; twin.elements.push(c); return c; });
"""


def test_identity_is_the_inspected_object_not_a_copyable_property():
    inspection, targets = _inspected(PAIR)
    observed = _run(_signup_script(None, targets=targets), PAIR, mutate=inspection + ";" + _COPY_IDENTITY,
                    register=False)
    assert observed["outcome"] == "none" and observed["writes"] == []


# The confirmation's input handler clears the primary and makes Array iteration yield the confirmation twice
# for the approved-set array: a for...of read-back would certify both fields.
_ITERATOR_SWAP = """
byIdx[2].on('input', () => {
  byIdx[1].held = '';
  const iter = Array.prototype[Symbol.iterator];
  Array.prototype[Symbol.iterator] = function () {
    const target = this !== light && this.length === 2 && this[0] === byIdx[1] && this[1] === byIdx[2];
    return iter.call(target ? [byIdx[2], byIdx[2]] : this);
  };
});
"""


def test_retention_reads_each_approved_field_by_index():
    inspection, targets = _inspected(PAIR)
    observed = _run(_signup_script(None, targets=targets), PAIR, mutate=inspection + ";" + _ITERATOR_SWAP,
                    register=False)
    assert observed["outcome"] == "mask:01" and observed["held"] == {"1": False, "2": True}


def test_login_writer_rechecks_its_target_after_focus():
    controls = [field(autocomplete="current-password")]
    script = build_fill_js([{"index": 1, "token": "current-password", "value": SECRET}], ORIGIN, "nonce")
    observed = _run(script, controls, "byIdx[1].on('focus', () => { byIdx[1].type = 'text'; });")
    assert observed["writes"] == [] and observed["raw"] == {"filled": 0, "reasons": ["not_password"]}


@pytest.mark.parametrize("value", [
    'q"uo\'te`s', "back\\slash\\\\", "ünï©ødé 密码   ", "new\nline\r\ttab",
    "__VALUE__ __BOUND__ __TOKENS__ __ORIGIN__ __READ_BACK__ __PATTERNS__ ${x} </script>",
])
def test_pair_through_the_tool_round_trips_tricky_passwords_and_never_returns_them(core, monkeypatch, value):
    """Real gate, consent, redaction, generated JS and the secret wrapper end to end; the page is a synthetic
    DOM in Node."""
    monkeypatch.setattr(vault, "secrets", SimpleNamespace(token_hex=lambda n: BIND))  # nonce/bind; tokens stay random
    monkeypatch.setattr(vault, "_inspect_fill_controls", lambda task, nonce, kind, bind: (PAIR, [], None))
    core.backend.resolve_password.side_effect = lambda h: core.events.append("resolve") or value
    seen = {}
    monkeypatch.setattr(signup, "build_signup_fill_js", lambda *a, read_back, **kw: build_signup_fill_js(
        *a, read_back=True, **kw) if read_back else (build_signup_fill_js(*a, read_back=False, **kw),
                                                     build_signup_fill_js(*a, read_back=True, **kw)))

    def write(task_id, script):
        if isinstance(script, tuple):  # one page for both scripts: the read-back's answer is kept for its own call
            seen.update(_run(tuple(map(vault._secret_wrapped, script)), PAIR, expected=value, nonce=BIND))
            return {"success": True, "result": TOKENS["written"]}
        return {"success": True, "result": seen["raw"]}

    core.write.side_effect = write
    result = fill()
    assert result["success"] and result["filled_fields"] == 2, result
    assert all(seen["held"].values()) and seen["writes"] == [1, 2]
    assert value not in json.dumps(result) and json.dumps(value) not in json.dumps(result)
    core.redaction.assert_called_once_with(value)


def test_secret_wrapper_answers_a_throw_in_page():
    """A page handler can make a script throw the value it read; the wrapper catches it in-page, so no backend
    (some log err.message) ever sees the message."""
    throwing = "(() => { throw new Error(" + json.dumps(SECRET) + "); })()"
    observed = _run(vault._secret_wrapped(throwing), [])
    assert observed["raw"] == vault._PAGE_FILL_FAILED


# Page hooks on builtins the scripts call directly: in sloppy code ``hook.caller`` is the calling function, whose
# source embeds the value. A hook that sees it throws, so the write path visibly fails.
_CALLER_SNOOP = """
const snoop = (hook) => { const c = hook.caller; if (c && String(c).includes(expected)) throw new Error('source read'); };
const hookOn = (proto, key) => { const f = proto[key]; proto[key] = function hook(...a) { snoop(hook); return f.apply(this, a); }; };
hookOn(EventTarget.prototype, 'dispatchEvent'); hookOn(HTMLInputElement.prototype, 'getAttribute');
hookOn(Array.prototype, 'filter'); hookOn(Array.prototype, 'map');
"""


@pytest.mark.parametrize("writer", ["signup", "login"])
def test_page_hooks_cannot_read_the_script_source_through_caller(writer):
    if writer == "signup":
        observed = _run(tuple(map(vault._secret_wrapped, _signup_script(PAIR))), PAIR, _CALLER_SNOOP)
        assert observed["outcome"] == "mask:11"
    else:
        controls = [field(autocomplete="current-password")]
        script = build_fill_js([{"index": 1, "token": "current-password", "value": SECRET}], ORIGIN, "nonce")
        observed = _run(vault._secret_wrapped(script), controls, _CALLER_SNOOP)
        assert observed["raw"] == {"filled": 1, "reasons": ["written"]}


@pytest.mark.parametrize("primary,accepted", [
    (field(name="householdPassword"), True),
    (field(label="New password (do not reuse an existing password)"), True),
    (field(label="New password, must differ from your old password"), True),
    (field(name="editPassword"), False), (field(name="updatePassword"), False), (field(name="oldpassword"), False),
    (field(name="password_reset"), False), (field(label="Current password"), False),
    (field(label="Change your password"), False),
])
def test_field_intent_is_read_in_context_by_python_and_the_page_gate(primary, accepted):
    controls = [primary, confirm()]
    assert (select_signup_targets([LoginControl.from_dict(c) for c in controls]) is not None) is accepted
    forced = SignupTargets(LoginControl.from_dict(primary), LoginControl.from_dict(confirm()))
    observed = _run(_signup_script(controls, targets=forced), controls)
    assert observed["outcome"] == ("mask:11" if accepted else "none")


@pytest.mark.parametrize("route", ["page", "supervisor"])
def test_every_secret_transport_gets_the_wrapper(monkeypatch, route):
    seen = []
    failed = dict(vault._PAGE_FILL_FAILED)
    page = SimpleNamespace(name="fakepage", evaluate=lambda task, expr, secret: seen.append(expr) or failed)
    sup = SimpleNamespace(evaluate_runtime=lambda expr, **_: seen.append(expr) or {"ok": True, "result": failed})
    monkeypatch.setattr(vault, "_is_managed", lambda: False)
    monkeypatch.setattr(vault, "_page_backend", lambda task: page if route == "page" else None)
    monkeypatch.setattr(vault, "_ensure_supervisor", lambda task: sup)
    monkeypatch.setattr(vault, "_bot_desktop_browser_session", lambda task: False)
    out = vault._eval_js_secret("t", "fill()")
    assert seen == [vault._secret_wrapped("fill()")] and "return (fill());" in seen[0]
    assert out["success"] is False and out["error_type"] == "eval_failed"
