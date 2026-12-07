"""browser_vault set_pin (D-1989 a): a permanent customer PIN that 1Password keeps. The page's one customer-PIN
field is recognised from metadata; the owner approves a card naming item, origin and field BEFORE a PIN is made;
the PIN is saved to the item, read back and only then written (masked) into the page; retention is checked by
length inside the page; the PIN never reaches a result or a log line. Fake backend and page; synthetic sites."""

from __future__ import annotations

import json
import logging
import re
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agent.vault_backends.base import BackendError, BackendNetwork
from agent.vault_login_classifier import LoginControl, build_fill_js
from tests.tools.test_browser_vault_signup import ORIGIN as PAGE_ORIGIN, _run
from tools import browser_vault_pin as pin_step
from tools import browser_vault_tool as vault
from tools.registry import registry

ORIGIN = "https://shop.example"
HANDLE = "op:vault-h:abc"
NEW_HANDLE = "op:vault-h:new"
NEW_PIN = "3907"  # what the generator makes in these tests (a real run uses secrets)


def pin_field(**changes):
    """Shaped like the field of the 2026-12-07 incident: a short tel input with an opaque id, here with a label
    that says the PIN is chosen here."""
    return dict({"autocomplete": "", "formIndex": 0, "index": 4, "name": " InputSecurityPKK",
                 "label": "Persönliche Kundenkennzahl (4-stellig, frei wählbar)", "type": "tel", "maxLength": 4,
                 "pageUrl": ORIGIN + "/order", "rendered": True, "visible": True}, **changes)


EMAIL = {"autocomplete": "email", "formIndex": 0, "index": 1, "name": "email", "label": "E-Mail", "type": "email",
         "pageUrl": ORIGIN + "/order", "rendered": True}
PASSWORD = {"autocomplete": "new-password", "formIndex": 0, "index": 2, "name": "password", "label": "Passwort",
            "type": "password", "pageUrl": ORIGIN + "/order", "rendered": True}


def person(index, name, label, **changes):
    return {"autocomplete": "", "formIndex": 0, "index": index, "name": name, "label": label, "type": "text",
            "pageUrl": ORIGIN + "/order", "rendered": True, **changes}


# A checkout's personal-data form (r5); CHOSEN_PIN's own label says the customer chooses it.
CHECKOUT = [EMAIL, person(3, "vorname", "Vorname"),
            person(4, "nachname", "Nachname"), person(5, "strasse", "Straße"), person(6, "plz", "PLZ"),
            person(7, "ort", "Ort"), person(8, "geburtsdatum", "Geburtsdatum", type="date")]
CHOSEN_PIN = pin_field(index=2, name="kennzahl", label="Kundenkennzahl (4-stellig, frei wählbar)")


@pytest.fixture
def shop(monkeypatch):
    """A fake 1Password item store and page. ``shop.events`` records the order of approval, generation, redaction,
    save, read-back and page write; ``shop.store`` is what 1Password holds per handle."""
    events, written, consents, redacted, redact_kw = [], [], [], [], []
    store: dict[str, str] = {}
    meta = SimpleNamespace(id=HANDLE, kind="login", label="Shop", origin=ORIGIN, allowed_origins=[ORIGIN],
                           has_otp=False)

    def save(handle, pin, *, origin, title=""):
        events.append("save")
        store[handle or NEW_HANDLE] = pin
        return handle or NEW_HANDLE

    backend = SimpleNamespace(
        name="onepassword", display_name="1Password", needs_unlock=False, get_meta=Mock(return_value=meta),
        generate_login=Mock(), save_customer_pin=Mock(side_effect=save),
        customer_pin=Mock(side_effect=lambda handle: events.append("read") or store.get(handle)))
    monkeypatch.setattr("agent.vault_backends.backend_for_handle", Mock(return_value=backend))
    monkeypatch.setattr("agent.vault_backends.enabled_backends", Mock(return_value=[backend]))
    monkeypatch.setattr("tools.browser_use_cli.vault_route", Mock(return_value={"slot_id": "shopping"}))
    monkeypatch.setattr(vault, "_fill_page_origin", Mock(return_value=ORIGIN))
    monkeypatch.setattr(vault, "_focus_bound_origin", Mock(return_value=None))
    monkeypatch.setattr(vault, "_current_page_origin", Mock(return_value=ORIGIN))
    state = SimpleNamespace(controls=[EMAIL, PASSWORD, pin_field()], verdict="accept", reason=None, later=None,
                            answer={"filled": 1, "reasons": ["written"], "retained": 1})
    # ``state.later``: what the page shows on the inspection after the approval (None: the same controls)
    monkeypatch.setattr(vault, "_eval_js", Mock(side_effect=lambda task, script: {
        "success": True, "result": json.dumps(state.later if state.later is not None and "consent" in events
                                              else state.controls)}))

    def write(task, script):
        events.append("write")
        written.append(script)
        answer = state.answer(script) if callable(state.answer) else state.answer
        return answer if "success" in answer else {"success": True, "result": json.dumps(answer)}
    monkeypatch.setattr(vault, "_eval_js_secret", Mock(side_effect=write))

    def consent(message, description, *, surface, title, outcome=None, **kw):
        events.append("consent")
        consents.append(SimpleNamespace(message=message, description=description, surface=surface, title=title))
        if state.reason and outcome is not None:
            outcome["reason"] = state.reason
        return state.verdict
    monkeypatch.setattr("tools.approval_prompt.request_elicitation_consent", consent)
    monkeypatch.setattr(pin_step, "_new_pin", lambda length: events.append(f"generate:{length}") or NEW_PIN[:length]
                        .ljust(length, "1"))
    monkeypatch.setattr("agent.redact.register_vault_redaction_value",
                        lambda value, **kw: events.append("redact") or redacted.append(value) or redact_kw.append(kw))
    monkeypatch.setattr(vault, "_fenced_page_op", lambda tid, fn: vault.typed_page_op(fn))
    monkeypatch.setattr(vault, "_outside_payment_lock", lambda tid, op: op())
    return SimpleNamespace(events=events, written=written, consents=consents, redacted=redacted, store=store,
                           redact_kw=redact_kw,
                           backend=backend, meta=meta, state=state)


def call(**args):
    """The tool as the agent calls it: registry dispatch of browser_vault."""
    return json.loads(registry.dispatch("browser_vault", {"action": "set_pin", **args}, task_id="t1"))


def nothing_done(shop):
    assert not any(e.startswith("generate") or e in ("save", "write") for e in shop.events), shop.events
    vault._eval_js_secret.assert_not_called()


# ── field recognition ──────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("changes,kind", [
    ({}, "pin"),                                                                         # the incident's shape
    ({"name": "pin", "label": "Sicherheitskennzahl"}, "pin"),
    ({"name": "kkz", "label": "Kundenkennzahl", "type": "text", "maxLength": 5}, "pin"),
    ({"name": "wkz", "label": "Wunschkennzahl", "type": "number", "maxLength": None}, "pin"),
    ({"name": "pin", "label": "PIN", "type": "password"}, "pin"),
    ({"name": "secCode", "label": "Security code", "type": "text", "maxLength": None, "pattern": "[0-9]{6}"}, ""),
    ({"name": "sicherheitscode", "label": "Sicherheitscode", "maxLength": 4}, ""),   # a card's name too: no PIN word
    ({"name": "customerPin", "label": "Customer PIN", "maxLength": 6}, "pin"),
    ({"name": "wunschPin", "label": "Wunsch-PIN (4-6 Ziffern)", "maxLength": 6, "pattern": "\\d{4,6}"}, "pin"),
    ({"autocomplete": "one-time-code", "label": "PIN"}, "one_time_code"),
    ({"name": "code", "label": "SMS code"}, "one_time_code"),
    ({"name": "code", "label": "Bestätigungscode"}, "one_time_code"),
    ({"name": "code", "label": "Enter the verification code"}, "one_time_code"),
    ({"name": "cvc", "label": "Security code"}, "card_code"),
    ({"name": "kartenPin", "label": "Kreditkarten-PIN"}, "card_code"),                # card words in its own label
    ({"autocomplete": "cc-csc", "name": "sc", "label": "Security code"}, "card_code"),
    ({"name": "password", "label": "PIN", "type": "password"}, "password"),
    ({"autocomplete": "current-password", "name": "pin", "label": "PIN", "type": "password"}, "password"),
    ({"autocomplete": "new-password", "name": "pin", "label": "PIN", "type": "password"}, "password"),
    ({"name": "password", "label": "Passwort", "type": "password", "maxLength": None}, ""),  # no PIN look-alike
    ({"name": "pin", "label": "PIN", "maxLength": 3}, "length"),
    ({"name": "pin", "label": "PIN", "maxLength": 12}, "pin"),                      # no usable maxlength: default 4
    ({"name": "pin", "label": "PIN", "maxLength": 12, "pattern": "\\d{12}"}, "length"),  # a digit pattern decides
    ({"name": "expiry", "label": "Expiry date", "maxLength": 5}, "card_code"),
    ({"autocomplete": "postal-code", "name": "pin", "label": "PIN", "maxLength": 6}, ""),
    ({"autocomplete": "street-address", "name": "pin", "label": "PIN"}, ""),
    ({"name": "pincode", "label": "PIN code", "maxLength": 6}, ""),
    ({"name": "plz", "label": "Postleitzahl (PIN)", "maxLength": 5}, ""),
    ({"name": "pin", "label": "PIN", "rendered": False}, ""),                              # a hidden decoy
    ({"name": "pin", "label": "PIN", "type": "email"}, ""),
    ({"name": "customerNumber", "label": "Kundennummer", "maxLength": 8}, ""),
    ({"name": "zip", "label": "Postleitzahl", "maxLength": 5}, ""),
    ({"name": "spin", "label": "Spin"}, ""),
])
def test_field_recognition(changes, kind):
    assert pin_step.field_kind(LoginControl.from_dict(pin_field(**changes))) == kind


@pytest.mark.parametrize("max_length,pattern,length", [
    (4, "", 4), (6, "", 6), (None, "", 4), (8, "", 8), (3, "", 0), (9, "", 4), (12, "", 4),
    (None, "[0-9]{5}", 5), (None, "\\d{4,6}", 6), (5, "\\d{4,6}", 5), (None, "^\\d{6}$", 6),
    (6, "\\d{4,}", 6), (None, "[A-Z0-9]{8}", 4), (2, "\\d{4}", 0), (None, "\\d{2,3}", 0),
])
def test_the_pin_length_comes_from_pattern_and_maxlength(max_length, pattern, length):
    assert pin_step.pin_length(LoginControl.from_dict(pin_field(maxLength=max_length, pattern=pattern))) == length


@pytest.mark.parametrize("controls,reason", [
    ([EMAIL, PASSWORD, pin_field()], ""),
    ([pin_field(), pin_field(index=5, name="pinRepeat", label="Kundenkennzahl wiederholen")], "several_pin_fields"),
    ([EMAIL, pin_field(index=5, name="cardNumber", label="Card number", maxLength=19, autocomplete="cc-number"),
      pin_field(name="pin", label="PIN")], "card_code"),                            # a PIN beside a card in a form
    ([pin_field(index=5, formIndex=None, name="cardNumber", label="Card number", maxLength=19),
      pin_field(formIndex=None, name="securityCode", label="Security code")], "card_code"),  # no <form> at all
    ([pin_field(index=5, formIndex=1, name="cc", label="Card number", autocomplete="cc-number"),
      pin_field()], "card_code"),                                                   # the card in another form
    ([pin_field(index=5, pageUrl="https://pay.example/frame", name="cardNumber", label="Card number"),
      pin_field()], "card_code"),                                                   # the card in a frame
    ([pin_field(name="securityCode", label="Security code", context="Visa ending in 4242 Security code")],
     "no_pin_field"),                                                               # a lone card CVC
    ([pin_field(context="Visa ending in 4242 Kundenkennzahl")], ""),                 # card words only in its form text
    ([EMAIL, PASSWORD, pin_field(context="Zahlungsart: Rechnung PayPal Kreditkarte Credit card Kundenkennzahl")],
     ""),                                                                           # a one-page checkout's payment radios
    ([EMAIL, pin_field(index=5, name="cc-exp", label="Gültig bis", maxLength=5), pin_field()], "card_code"),  # card input
    ([pin_field(name="code", label="SMS code")], "one_time_code"),
    ([EMAIL, PASSWORD], "no_pin_field"),
    ([], "no_pin_field"),
    ([*CHECKOUT, CHOSEN_PIN], ""),                                                  # r5: the checkout form's chosen PIN
])
def test_exactly_one_pin_field_is_chosen(controls, reason):
    field, why = pin_step.choose_pin_field([LoginControl.from_dict(c) for c in controls])
    assert why == reason and (field is not None) == (reason == "")


# ── approval, then generation, then save, then fill ────────────────────────────────────────────────────────

def test_a_new_pin_is_approved_then_generated_saved_and_read_back_before_it_is_written(shop, caplog):
    caplog.set_level(logging.DEBUG)
    out = call(label="Shop")
    assert out["success"] is True and out["saved"] and out["created"] and out["generated"]
    assert out["handle"] == NEW_HANDLE and out["retention_verified"] is True and out["filled_fields"] == 1
    assert shop.events == ["consent", "generate:4", "redact", "save", "read", "redact", "write"]
    assert shop.backend.save_customer_pin.call_args.kwargs == {"origin": ORIGIN, "title": "Shop"}
    assert shop.store[NEW_HANDLE] == NEW_PIN and json.dumps(NEW_PIN) in shop.written[0]
    assert NEW_PIN not in json.dumps(out) and NEW_PIN not in caplog.text
    assert re.findall(r"browser_vault set_pin purpose=- success=True", caplog.text)


def test_the_approval_card_names_the_item_the_origin_and_the_field(shop):
    call(handle=HANDLE)
    (card,) = shop.consents
    assert card.surface == "vault-pin" and "'Shop' (handle: op:vault-h:abc)" in card.message
    assert ORIGIN in card.message and "'Persönliche Kundenkennzahl (4-stellig, frei wählbar)'" in card.message
    assert "never enters the conversation" in card.description and "1Password" in card.description
    shop.consents.clear()
    call()
    assert "new 1Password item" in shop.consents[0].message and ORIGIN in shop.consents[0].message


@pytest.mark.parametrize("verdict,reason,outcome", [
    ("decline", None, "refused"), ("cancel", None, "timeout"), ("decline", "unavailable", "unavailable")])
def test_no_approval_means_no_pin_is_made_saved_or_written(shop, verdict, reason, outcome):
    shop.state.verdict, shop.state.reason = verdict, reason
    out = call(handle=HANDLE)
    assert out["error_type"] == "pin_declined" and out["consent_outcome"] == outcome
    assert shop.events == ["consent"]
    nothing_done(shop)


def test_an_item_that_holds_a_pin_gets_the_same_pin_and_no_new_one(shop):
    shop.store[HANDLE] = "4821"
    out = call(handle=HANDLE)
    assert out["success"] is True and out["generated"] is False and out["created"] is False
    assert shop.events == ["consent", "read", "read", "redact", "write"]
    assert json.dumps("4821") in shop.written[0] and "4821" not in json.dumps(out)


def test_rotate_replaces_the_saved_pin_with_a_new_one(shop):
    shop.store[HANDLE] = "4821"
    out = call(handle=HANDLE, rotate=True)
    assert out["success"] is True and out["generated"] is True and shop.store[HANDLE] == NEW_PIN
    assert "replacing the one saved" in shop.consents[0].message
    assert shop.events.index("save") < shop.events.index("write") and json.dumps(NEW_PIN) in shop.written[0]


def test_an_item_without_a_pin_gets_one_saved_on_that_item(shop):
    out = call(handle=HANDLE)
    assert out["success"] is True and out["handle"] == HANDLE and shop.store == {HANDLE: NEW_PIN}
    assert shop.backend.save_customer_pin.call_args.args == (HANDLE, NEW_PIN)


def test_the_length_comes_from_the_field(shop):
    shop.state.controls = [pin_field(maxLength=6, pattern="\\d{6}")]
    call()
    assert "generate:6" in shop.events and "6-digit" in shop.consents[0].message


def test_the_write_is_masked_and_checked_by_length_after_the_settle(shop):
    call()
    script = shop.written[0]
    assert '"mask": true' in script and '"retain": "length"' in script and "settleMs = 1000" in script


def _tag(script):
    return re.search(r'tag: "([0-9a-f]{16})"', script).group(1)


_AFTER_SAVE = {
    "not_retained": ({"filled": 1, "reasons": ["written"], "retained": 0}, "pin_not_retained"),
    "not_written": ({"filled": 0, "reasons": ["value_rejected"]}, "pin_not_written"),
    "transport": ({"success": False, "error": "cdp closed"}, "fill_result_unverified"),
    "garbled": ({"filled": "4821"}, "fill_result_unverified"),
    "moved": (lambda script: {"refused": "origin_changed", "tag": _tag(script)}, "origin_changed"),
}


@pytest.mark.parametrize("case", list(_AFTER_SAVE))
def test_a_page_that_does_not_hold_the_pin_answers_saved_true_success_false(shop, caplog, case):
    caplog.set_level(logging.DEBUG)
    shop.state.answer, error_type = _AFTER_SAVE[case]
    out = call()
    assert out["success"] is False and out["saved"] is True and out["handle"] == NEW_HANDLE
    assert out["error_type"] == error_type and "set_pin once more with this handle" in out["next"]
    assert NEW_PIN not in json.dumps(out) and NEW_PIN not in caplog.text


def test_a_retry_with_the_handle_after_a_lost_fill_fills_the_same_pin(shop):
    shop.state.answer = {"filled": 1, "reasons": ["written"], "retained": 0}
    handle = call()["handle"]
    shop.state.answer = {"filled": 1, "reasons": ["written"], "retained": 1}
    assert call(handle=handle)["success"] is True
    assert shop.backend.save_customer_pin.call_count == 1 and json.dumps(NEW_PIN) in shop.written[1]


def test_a_saved_pin_longer_than_the_field_is_not_written(shop):
    shop.store[HANDLE] = "123456"
    out = call(handle=HANDLE)
    assert out["error_type"] == "pin_length_mismatch" and out["saved"] is True and "rotate=true" in out["next"]
    vault._eval_js_secret.assert_not_called()


@pytest.mark.parametrize("failure,saved", [(BackendError("1Password", "op failed"), False),
                                           (BackendNetwork("1Password", "op timed out"), "unknown"),
                                           (RuntimeError("op: 3907"), False)])
def test_a_failed_save_writes_nothing_to_the_page(shop, caplog, failure, saved):
    shop.backend.save_customer_pin.side_effect = failure
    out = call()
    assert out["success"] is False and out["saved"] == saved and "Nothing was filled" in out["error"]
    vault._eval_js_secret.assert_not_called()
    assert "3907" not in json.dumps(out) + caplog.text


# ── refusals: nothing written ──────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("controls,reason", [
    ([EMAIL, PASSWORD], "no_pin_field"),
    ([pin_field(), pin_field(index=5, name="pin2", label="Kundenkennzahl wiederholen")], "several_pin_fields"),
    ([pin_field(name="otp", label="SMS code", maxLength=6)], "one_time_code"),
    ([pin_field(name="password", label="PIN", type="password", autocomplete="current-password")], "password"),
    ([pin_field(name="cvv", label="Security code", maxLength=4)], "card_code"),
])
def test_a_page_without_exactly_one_pin_field_is_refused_before_the_approval(shop, controls, reason):
    shop.state.controls = controls
    out = call(handle=HANDLE)
    assert out["error_type"] == "pin_field_not_found" and out["reason"] == reason and "Nothing was saved" in out["error"]
    assert shop.consents == []
    nothing_done(shop)


@pytest.mark.parametrize("slot", ["sensitive-bank", ""])
def test_a_bank_or_unknown_slot_is_refused_before_anything_is_read(shop, monkeypatch, slot):
    monkeypatch.setattr("tools.browser_use_cli.vault_route", Mock(return_value={"slot_id": slot}))
    out = call(handle=HANDLE)
    assert out["error_type"] == "bank_account_refused"
    vault._eval_js.assert_not_called()
    nothing_done(shop)


def test_an_item_for_another_site_is_refused(shop):
    shop.meta.allowed_origins = ["https://other.example"]
    out = call(handle=HANDLE)
    assert out["error_type"] == "origin_mismatch" and "without a handle" in out["next"]
    assert shop.consents == []
    nothing_done(shop)


def test_a_page_that_moves_during_the_approval_gets_nothing(shop):
    vault._current_page_origin.side_effect = lambda tid: ORIGIN if "consent" not in shop.events else "https://evil.example"
    out = call()
    assert out["error_type"] == "origin_changed" and "Nothing was saved" in out["error"]
    nothing_done(shop)


def test_an_inspection_of_another_page_than_the_bound_one_is_refused(shop):
    shop.state.controls = [pin_field(pageUrl="https://evil.example/order")]
    out = call()
    assert out["error_type"] == "origin_changed"
    assert shop.consents == []
    nothing_done(shop)


# ── r2 review findings ─────────────────────────────────────────────────────────────────────────────────────

CUSTOMER_NO = {"autocomplete": "username", "formIndex": 0, "index": 1, "name": "kundennummer", "label": "Kundennummer",
               "type": "text", "pageUrl": ORIGIN + "/meinkonto", "rendered": True}


def held_pin(**changes):
    """A PIN field whose own label gives no sign that the PIN is chosen here."""
    return pin_field(**{"index": 2, "name": "pin", "label": "PIN", **changes})


# approach review 2 + r9 (vault-pin): only the PIN field's own label may let set_pin make a new PIN (a hint is never
# read), and a sign-in control (autocomplete username / current-password) in its form blocks it; the form's other
# words, its links and its other inputs never grant it.
def in_form(form, **changes):
    return {**CUSTOMER_NO, "formIndex": form, **changes}


HINTS = [  # r5 finding 1: sign-in hints beside a field labelled "PIN" or "Kennzahl" (the hint is no longer read)
    "Lost your PIN? Set a new PIN in your account settings.", "Can't remember your PIN? Create a new PIN under Settings.",
    "Haben Sie Ihre PIN verloren? Legen Sie sie unter Mein Konto neu fest.",
    "Sie können Ihre PIN jederzeit unter 'Mein Konto' neu festlegen.",
    "PIN nicht zur Hand? Unter Einstellungen können Sie eine neue PIN festlegen.",
    "Die PIN können Sie im Online-Kundencenter festlegen.", "Trouble signing in? Set a new PIN",
    "Don't have a PIN yet? Choose a PIN in My Account.", "PIN vergessen? Neue PIN anfordern",
    "Forgot your PIN? Request a new PIN", "Set a new PIN in the app", "Wählen Sie 'PIN vergessen'",
    "Legen Sie sie im Kundenportal fest", "Bei Vertragsabschluss frei wählbar", "Reset your PIN", "PIN zurücksetzen",
    "Neue PIN", "Wunschkennzahl, die Sie bei Bestellung angegeben haben", "Create your PIN",
    "Legen Sie eine 4-stellige Zahl fest",
]


@pytest.mark.parametrize("controls,create", [
    ([CUSTOMER_NO, held_pin(context="Kundennummer PIN Anmelden Noch kein Kunde? Jetzt registrieren")], False),
    ([CUSTOMER_NO, person(3, "geb", "Geburtsdatum", type="date"), held_pin()], False),
    ([dict(EMAIL, index=1), held_pin(label="Enter the PIN you set")], False),
    ([CUSTOMER_NO, held_pin(label="Ihre bei der Registrierung gewählte PIN")], False),
    ([person(1, "telefon", "Telefonnummer", type="tel"), held_pin(name="kkz", label="Kundenkennzahl")], False),
    ([held_pin(name="skz", label="Sicherheitskennzahl")], False),
    ([CUSTOMER_NO, held_pin(label="Ihre festgelegte Kennzahl")], False),
    ([dict(EMAIL, index=1), held_pin(label="The PIN you chose")], False),
    ([dict(EMAIL, index=1), held_pin(label="Kennzahl (angegeben bei der Bestellung)")], False),
    ([dict(EMAIL, index=1), held_pin(name="wunschPin")], False),                        # an id never counts
    ([*CHECKOUT, held_pin(name="kkz", label="Kundenkennzahl", context="Kundenkennzahl frei wählbar")], False),  # form text
    ([held_pin(name="skz", label="Sicherheitskennzahl / Wunschkennzahl")], True),
    ([*CHECKOUT, held_pin(name="kkz", label="Kundenkennzahl (4-stellig, frei wählbar)")], True),
    ([dict(EMAIL, index=1), held_pin(label="Bitte wählen Sie eine 4-stellige Kennzahl")], True),
    # r9: a hint (aria-describedby text) is never read, so no hint wording makes a PIN field creatable
    *[([CUSTOMER_NO, held_pin(label=label, describedBy=hint)], False) for hint in HINTS for label in ("PIN", "Kennzahl")],
    *[([dict(EMAIL, index=1), held_pin(label=label, describedBy=hint)], False)
      for hint in HINTS for label in ("PIN", "Kennzahl")],
    # the accepted cost of reading only the label: a real "frei wählbar" hint beside a bare "Kennzahl" label
    ([dict(EMAIL, index=1), held_pin(label="Kennzahl", describedBy="frei wählbar")], False),
    # r8 L3: plain checkout wording in the label
    *[([dict(EMAIL, index=1), held_pin(label=label)], True) for label in [
        "Kennzahl (frei wählbare Zahl)", "Kennzahl wählen", "Bitte vergeben Sie eine Kennzahl", "Kennzahl vergeben",
        "Create PIN", "Choose PIN", "Set PIN", "Neue PIN", "Choose a 4-digit PIN", "Neue PIN festlegen", "Wunsch-PIN",
        "Wunschkennzahl", "Legen Sie Ihre persönliche Kennzahl fest", "Create your PIN", "Choose a PIN"]],
    # r9: a sign-in control in the PIN field's form (or on the page, for a formless field) blocks creation
    ([CUSTOMER_NO, held_pin(label="Wählen Sie Ihre Wunsch-PIN")], False),
    ([CUSTOMER_NO, held_pin(label="Neue PIN festlegen")], False),
    ([dict(CUSTOMER_NO, autocomplete="current-password"), held_pin(label="Choose a PIN")], False),
    ([dict(CUSTOMER_NO, autocomplete="section-a username"), held_pin(label="Choose a PIN")], False),
    ([dict(CUSTOMER_NO, formIndex=-1), held_pin(label="Choose a PIN", formIndex=-1)], False),
    ([in_form(1), held_pin(label="Choose a PIN", formIndex=0)], True),                  # a sign-in form elsewhere
    ([dict(EMAIL, index=1), held_pin(label="Choose a PIN", autocomplete="username")], True),  # its own value is no signal
])
def test_only_the_pin_fields_own_label_lets_set_pin_make_a_new_pin(controls, create):
    parsed = [LoginControl.from_dict(c) for c in controls]
    field, reason = pin_step.choose_pin_field(parsed)
    assert reason == "" and field.index == 2 and pin_step.may_create_pin(field, parsed) is create


# r10 M1: a label that sends the customer elsewhere for the code, or names one they hold, never creates -- on a sign-in
# form whose other input has no autocomplete attribute (common in the wild) and on a formless page alike.
SIGN_IN_PLAIN = dict(CUSTOMER_NO, autocomplete="")
NOT_HERE_LABELS = [
    "Neue PIN anfordern", "PIN Neue PIN anfordern", "PIN vergessen? Neue PIN anfordern",
    "PIN (Forgot your PIN? Request a new PIN)", "Wählen Sie 'PIN vergessen'", "Ihre neue PIN aus dem Brief",
    "Neue PIN wird per Post zugeschickt", "Wunschkennzahl (bei Bestellung angegeben)", "Reset PIN: set a new PIN",
    "PIN zurücksetzen und neue PIN festlegen", "Haben Sie Ihre PIN verloren? Neue PIN festlegen", "Your new PIN was sent by mail",
    "New PIN received by letter", "Ihre bei der Anmeldung gewählte Wunsch-PIN", "Ihre vergebene Wunsch-PIN",
    "Neue PIN wurde zugesandt", "Neue PIN per E-Mail erhalten", "Lost PIN? Set a new PIN",
]
CREATE_LABELS = [
    "Sicherheitskennzahl / Wunschkennzahl", "Kundenkennzahl (4-stellig, frei wählbar)", "Wählen Sie Ihre Wunsch-PIN",
    "Create your PIN", "Neue PIN festlegen", "Wählen Sie Ihre Wunsch-PIN für die App", "Bitte vergeben Sie eine Kennzahl",
    "Kennzahl vergeben",
    "Set a new PIN in the app",  # no veto word: a wording that names the app is no sign the customer holds the PIN
]


@pytest.mark.parametrize("sign_in", [[SIGN_IN_PLAIN], []], ids=["sign-in form without autocomplete", "formless page"])
@pytest.mark.parametrize("label,create", [*[(label, False) for label in NOT_HERE_LABELS],
                                          *[(label, True) for label in CREATE_LABELS]])
def test_a_label_that_sends_the_customer_elsewhere_or_names_a_held_pin_never_lets_set_pin_make_one(sign_in, label,
                                                                                                    create):
    formless = {"formIndex": -1} if not sign_in else {}
    parsed = [LoginControl.from_dict(c) for c in [*sign_in, held_pin(label=label, **formless)]]
    field, reason = pin_step.choose_pin_field(parsed)
    assert reason == "" and pin_step.may_create_pin(field, parsed) is create


def test_a_checkout_form_that_asks_for_a_chosen_pin_gets_one_made_and_filled(shop):
    shop.state.controls = [*CHECKOUT, CHOSEN_PIN]
    out = call()
    assert out["success"] is True and out["created"] and out["filled_fields"] == 1 and len(shop.consents) == 1
    assert shop.store[NEW_HANDLE] == NEW_PIN and NEW_PIN not in json.dumps(out)


NO_EVIDENCE = [CUSTOMER_NO, held_pin(label="Ihre bei der Registrierung gewählte PIN", maxLength=5)]


def test_a_field_without_choose_evidence_gets_the_saved_pin_after_the_approval(shop):
    shop.state.controls = NO_EVIDENCE
    shop.store[HANDLE] = "4821"
    out = call(handle=HANDLE)
    assert out["success"] is True and out["generated"] is False and json.dumps("4821") in shop.written[0]
    assert shop.events[0] == "read" and "consent" in shop.events
    assert not any(e.startswith("generate") or e == "save" for e in shop.events)
    assert "if it holds none" not in shop.consents[0].message


@pytest.mark.parametrize("handle,stored,rotate", [(HANDLE, None, False), ("", None, False), (HANDLE, "4821", True)])
def test_a_field_without_choose_evidence_never_gets_a_new_pin(shop, handle, stored, rotate):
    shop.state.controls = NO_EVIDENCE
    if stored:
        shop.store[HANDLE] = stored
    out = call(handle=handle, rotate=rotate)
    assert out["error_type"] == "pin_field_not_found" and out["reason"] == "no_choose_evidence"
    assert "Nothing was saved" in out["error"] and shop.consents == []
    nothing_done(shop)
    assert shop.store == ({HANDLE: stored} if stored else {})


def test_a_forgot_pin_hint_never_lets_rotate_overwrite_the_saved_pin(shop):
    shop.state.controls = [CUSTOMER_NO, held_pin(describedBy="PIN vergessen? Neue PIN anfordern")]  # no create label
    shop.store[HANDLE] = "4821"
    out = call(handle=HANDLE, rotate=True)
    assert out["error_type"] == "pin_field_not_found" and out["reason"] == "no_choose_evidence"
    nothing_done(shop)
    assert shop.store == {HANDLE: "4821"} and shop.consents == []


def test_a_sign_in_form_never_lets_rotate_overwrite_the_saved_pin(shop):
    # r9: even a label that says "choose a PIN" creates nothing beside a sign-in control
    shop.state.controls = [CUSTOMER_NO, held_pin(label="Wählen Sie Ihre Wunsch-PIN")]
    shop.store[HANDLE] = "4821"
    out = call(handle=HANDLE, rotate=True)
    assert out["error_type"] == "pin_field_not_found" and out["reason"] == "no_choose_evidence"
    nothing_done(shop)
    assert shop.store == {HANDLE: "4821"} and shop.consents == []


def test_a_saved_pin_gone_during_the_approval_is_not_replaced_by_a_new_one(shop):
    shop.state.controls = NO_EVIDENCE
    shop.store[HANDLE] = "4821"
    shop.backend.customer_pin.side_effect = lambda handle: shop.events.append("read") or (
        None if "consent" in shop.events else shop.store.get(handle))
    out = call(handle=HANDLE)
    assert out["error_type"] == "pin_field_not_found" and out["reason"] == "no_choose_evidence"
    assert out["saved"] is False
    nothing_done(shop)


def _browser_result(text, task):
    """``text`` scrubbed as a browser result of ``task`` (as the browser tools' registry handlers declare it)."""
    from agent import redact, redact_vault
    return redact_vault.for_browser_task(
        lambda args, **kw: redact.redact_registered_vault_values(text, audience="browser"))({}, task_id=task)


def test_the_pin_is_registered_like_any_digit_value_and_its_task_masks_its_length(shop):
    # approach review r1: no exact mask; the filling task's browser results mask runs of the PIN's length
    from agent import redact
    try:
        call(label="Shop")
        assert shop.redact_kw == [{}, {}]                     # the made PIN and its read-back: the usual registration
        assert _browser_result("Kennzahl 2026", "t1") == "Kennzahl ••••"
        assert _browser_result("Kennzahl 2026", "t2") == "Kennzahl 2026"
    finally:
        redact.clear_vault_redaction_values()


@pytest.fixture
def real_redaction(shop, monkeypatch):
    """The shop with the real vault registry (no stub) and a stub clock: ``set_clock(seconds after the fill)``."""
    from agent import redact, redact_vault

    clock = [1000.0]
    monkeypatch.setattr(redact_vault.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr("agent.redact.register_vault_redaction_value", redact_vault.register_vault_redaction_value)
    redact.clear_vault_redaction_values()
    assert call(label="Shop")["success"] is True
    yield lambda elapsed: clock.__setitem__(0, 1000.0 + elapsed)
    redact.clear_vault_redaction_values()


AGES = (0.0, 901.0, 86400.0)  # in the 15-minute window, just after it, a day on


def test_after_set_pin_no_audience_tells_a_guess_from_the_pin_at_any_age(real_redaction):
    # approach review r1 (vault-pin): head 5d089a5 dotted only the PIN after 15 minutes, in model and log output, so
    # printing every candidate gave it away. Every audience at every age masks all 10^4 candidates or none of them.
    from agent import redact

    candidates = " ".join(f"{n:04d}" for n in range(10_000))
    for audience in ("model", "log", "authored", "browser"):
        for elapsed in AGES:
            real_redaction(elapsed)
            for task in ("t1", "t2", None):
                out = (_browser_result(candidates, task) if task and audience == "browser"
                       else redact.redact_registered_vault_values(candidates, audience=audience)).split(" ")
                masked = sum("•" in o for o in out)
                assert masked in (0, len(out)), (elapsed, audience, task, masked)


def test_after_set_pin_log_lines_get_no_exact_digit_scrub(real_redaction):
    # approach review r1 (c): RedactingFormatter's rule "a terminal can read logs: no exact digit scrub" holds for the
    # PIN too: inside its window every run of its length is masked, afterwards nothing is
    from agent import redact

    log = redact.RedactingFormatter("%(message)s")
    for elapsed in AGES:
        real_redaction(elapsed)
        record = logging.LogRecord("x", logging.INFO, __file__, 1, f"pin {NEW_PIN} year 2026", None, None)
        assert log.format(record) == ("pin •••• year ••••" if elapsed == 0 else f"pin {NEW_PIN} year 2026")


def test_a_locked_vault_on_the_read_before_the_approval_answers_unlock_required(shop):
    # r2 Low: UnlockRequired from the read before the approval came back as vault_internal_error
    from agent.vault_backends.base import UnlockRequired
    shop.state.controls = NO_EVIDENCE
    shop.backend.customer_pin.side_effect = UnlockRequired(shop.backend)
    out = call(handle=HANDLE)
    assert out["error_type"] == "unlock_required" and "action=unlock" in out["error"] and "Nothing was saved" in out["error"]
    assert shop.consents == []
    nothing_done(shop)


@pytest.mark.parametrize("tool,module,inner", [
    ("browser_vault", "tools.browser_vault_tool", "_handle_vault_inner"),
    ("browser_exec", "tools.browser_use_cli", "browser_exec"),
    ("browser_cdp", "tools.browser_cdp_tool", "browser_cdp"),
    ("browser_dialog", "tools.browser_dialog_tool", "browser_dialog"),
])
def test_every_browser_tool_result_is_scrubbed_as_its_tasks_own(monkeypatch, tool, module, inner):
    import importlib

    from agent import redact_vault

    importlib.import_module(module)
    seen = []
    monkeypatch.setattr(f"{module}.{inner}", lambda *a, **kw: seen.append(redact_vault._BROWSER_TASK.get()) or "{}")
    registry.dispatch(tool, {"action": "list"}, task_id="t7")
    registry.dispatch(tool, {"action": "list"})
    assert seen == ["t7", "default"] and redact_vault._BROWSER_TASK.get() is None


@pytest.mark.parametrize("stored,field,fits", [
    ("4821", {}, True), ("123", {"pattern": "\\d{5,6}", "maxLength": 6}, False),     # shorter than the pattern minimum
    ("1234567", {"pattern": "\\d{5,6}", "maxLength": 6}, False), ("12345", {"pattern": "\\d{5,6}", "maxLength": None}, True),
    ("123456", {"maxLength": 4}, False), ("12ab", {"pattern": "\\d{4}"}, False), ("12ab", {}, True),
])
def test_a_saved_pin_must_fit_the_field_length_and_digit_pattern(stored, field, fits):
    assert pin_step.pin_fits(LoginControl.from_dict(pin_field(**field)), stored) is fits


def test_a_saved_pin_shorter_than_the_pattern_minimum_is_not_written(shop):
    shop.state.controls = [pin_field(maxLength=6, pattern="\\d{5,6}")]
    shop.store[HANDLE] = "482"
    out = call(handle=HANDLE)
    assert out["error_type"] == "pin_length_mismatch" and out["saved"] is True and out["success"] is False
    vault._eval_js_secret.assert_not_called()


_CHANGED = {
    "gone": ([EMAIL, PASSWORD], "pin_field_not_found", "no_pin_field"),
    "another_field": ([pin_field(name="InputOther", label="Wunschkennzahl")], "pin_field_not_found", "page_changed"),
    "two_fields": ([pin_field(), pin_field(index=5, name="pin2", label="Kundenkennzahl")], "pin_field_not_found",
                   "several_pin_fields"),
    "other_page": ([pin_field(pageUrl="https://evil.example/order")], "origin_changed", None),
}


@pytest.mark.parametrize("case", list(_CHANGED))
def test_a_page_that_changes_after_the_approval_is_inspected_again_before_the_write(shop, case):
    shop.state.later, error_type, reason = _CHANGED[case]
    out = call(handle=HANDLE)
    assert out["success"] is False and out["error_type"] == error_type and out["reason" if reason else "saved"] in (reason, True)
    assert out["saved"] is True and out["handle"] == HANDLE and "nothing was filled" in out["error"]
    assert "set_pin once more with this handle" in out["next"]
    vault._eval_js_secret.assert_not_called()
    assert shop.events.index("save") < len(shop.events) and "write" not in shop.events


def test_the_write_uses_the_fresh_inspections_stamps(shop):
    call()
    first, second = (c.args[1] for c in vault._eval_js.call_args_list)
    nonce = lambda script: re.search(r'"([0-9a-f]{16})"', script).group(1)
    assert nonce(first) != nonce(second) and nonce(second) in shop.written[0]


def test_the_first_read_of_the_item_timing_out_says_nothing_was_saved(shop, caplog):
    shop.backend.customer_pin.side_effect = BackendNetwork("1Password", "op timed out")
    out = call(handle=HANDLE)
    assert out["success"] is False and out["saved"] is False and "nothing was saved" in out["error"]
    assert "MAY" not in out["error"] and "save" not in shop.events
    vault._eval_js_secret.assert_not_called()


# ── the writer's length check, on a synthetic page ─────────────────────────────────────────────────────────

_DOTS = "byIdx[2].on('change', () => later(() => { byIdx[2].held = '••••'; }));"
_CLEARED = "byIdx[2].on('change', () => later(() => { byIdx[2].held = ''; }));"
_SHORT = "byIdx[2].on('change', () => later(() => { byIdx[2].held = '39'; }));"
_CSS = ("globalThis.CSS = { supports: (p, v) => p === '-webkit-text-security' && v === 'disc' };"
        "byIdx[2].style = { p: {}, setProperty(k, v) { this.p[k] = v; }, getPropertyValue(k) { return this.p[k] || ''; } };")


@pytest.mark.parametrize("mutate,by_length,retained", [
    ("", True, 1), (_DOTS, True, 1), (_CLEARED, True, 0), (_SHORT, True, 0),
    (_DOTS, False, 0),  # the login writer's exact check would call a dotted PIN widget lost
])
def test_the_writer_checks_retention_by_length_without_returning_the_value(mutate, by_length, retained):
    fill = {"index": 2, "token": "customer-pin", "value": NEW_PIN, "mask": True, **({"retain": "length"} if by_length else {})}
    script = build_fill_js([fill], PAGE_ORIGIN, "nonce", settle_ms=20)
    control = {"autocomplete": "", "formIndex": 0, "index": 2, "label": "PIN", "name": "pin", "type": "tel",
               "rendered": True, "visible": True}
    observed = _run(script, [control], _CSS + mutate, expected=NEW_PIN)
    assert json.loads(observed["raw"]) == {"filled": 1, "reasons": ["written"], "retained": retained}
