"""browser_vault set_pin: a permanent customer PIN that 1Password keeps. The page's one customer-PIN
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
from agent.vault_login_classifier import LoginControl, build_fill_js, build_fill_verify_js
from tests.tools.test_browser_vault_signup import ORIGIN as PAGE_ORIGIN, _run, _step
from tools import browser_vault_pin as pin_step
from tools import browser_vault_tool as vault
from tools.registry import registry

ORIGIN = "https://shop.example"
HANDLE = "op:vault-h:abc"
NEW_HANDLE = "op:vault-h:new"
NEW_PIN = "3907"  # what the generator makes in these tests (a real run uses secrets)


def pin_field(**changes):
    """Shaped like a real shop's field: a short tel input with an opaque id and its label."""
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


# A checkout's personal-data form.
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
    monkeypatch.setattr(vault, "_focus_bound_origin", lambda task, origins, kind: vault._CheckedPage(ORIGIN))
    monkeypatch.setattr(vault, "_ensure_supervisor", lambda task: None)
    for name in ("_FILL_VERIFY_INTERVAL_S", "_FILL_VERIFY_CEILING_S", "_FILL_VERIFY_STABLE_S"):
        monkeypatch.setattr(vault, name, 0)
    monkeypatch.setattr(vault, "_current_page_origin", Mock(return_value=ORIGIN))
    state = SimpleNamespace(controls=[EMAIL, PASSWORD, pin_field()], verdict="accept", reason=None, later=None,
                            answer={"filled": 1, "reasons": ["written"]}, kept={"landed": 1, "reverted": 0},
                            documents=[7, 7])  # the page's document at the write and at the read-back
    # ``state.answer`` / ``state.kept``: what the page says to the write and to the read-back. ``state.later``: what the page shows on the inspection after the approval (None: the same controls)
    monkeypatch.setattr(vault, "_eval_js", Mock(side_effect=lambda task, script: {
        "success": True, "result": json.dumps(state.later if state.later is not None and "consent" in events
                                              else state.controls)}))

    def write(task, script):
        events.append(_step(script))
        written.append(script)
        answer = state.answer if _step(script) == "write" else state.kept
        document = state.documents[_step(script) != "write"]
        return answer if "success" in answer else {"success": True, "result": answer, "document": document}
    monkeypatch.setattr(vault, "_eval_js_secret", Mock(side_effect=write))

    def consent(message, description, *, surface, title, outcome=None, **kw):
        events.append("consent")
        consents.append(SimpleNamespace(message=message, description=description, surface=surface, title=title))
        if state.reason and outcome is not None:
            outcome["reason"] = state.reason
        return state.verdict
    monkeypatch.setattr("approval.prompt.request_elicitation_consent", consent)
    monkeypatch.setattr(pin_step, "_new_pin", lambda length: events.append(f"generate:{length}") or NEW_PIN[:length]
                        .ljust(length, "1"))
    monkeypatch.setattr("agent.redact.register_vault_redaction_value",
                        lambda value, **kw: events.append("redact") or redacted.append(value) or redact_kw.append(kw))
    monkeypatch.setattr(vault, "_fenced_page_op", lambda tid, fn: vault.typed_page_op(fn))
    monkeypatch.setattr(vault, "outside_payment_lock", lambda tid, op: op())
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
    ([*CHECKOUT, CHOSEN_PIN], ""),                                                  # the checkout form's chosen PIN
])
def test_exactly_one_pin_field_is_chosen(controls, reason):
    field, why = pin_step.choose_pin_field([LoginControl.from_dict(c) for c in controls])
    assert why == reason and (field is not None) == (reason == "")


# ── approval, then generation, then save, then fill ────────────────────────────────────────────────────────

def test_a_new_pin_is_approved_then_generated_saved_and_read_back_before_it_is_written(shop, caplog):
    caplog.set_level(logging.DEBUG)
    out = call(label="Shop")
    assert out["success"] is True and out["saved"] and out["created"] and out["generated"]
    assert out["handle"] == NEW_HANDLE and out["filled_fields"] == 1
    assert shop.events == ["consent", "generate:4", "redact", "save", "read", "redact", "write", "read back"]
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
    assert "a new item for this site" in shop.consents[0].message and ORIGIN in shop.consents[0].message


@pytest.mark.parametrize("verdict,reason,outcome", [
    ("decline", None, "refused"), ("cancel", None, "timeout"), ("decline", "unavailable", "unavailable")])
def test_no_approval_means_no_pin_is_made_saved_or_written(shop, verdict, reason, outcome):
    shop.state.verdict, shop.state.reason = verdict, reason
    out = call(handle=HANDLE)
    assert out["error_type"] == "pin_declined" and out["consent_outcome"] == outcome
    assert shop.events == ["read", "consent"]  # the item's saved PIN is read only to word the card
    nothing_done(shop)


def test_an_item_that_holds_a_pin_gets_the_same_pin_and_no_new_one(shop):
    shop.store[HANDLE] = "4821"
    out = call(handle=HANDLE)
    assert out["success"] is True and out["generated"] is False and out["created"] is False
    assert shop.events == ["read", "consent", "read", "read", "redact", "write", "read back"]
    assert json.dumps("4821") in shop.written[0] and "4821" not in json.dumps(out)


def test_a_saved_pin_is_never_replaced(shop):
    shop.store[HANDLE] = "4821"  # the default field's label says the customer chooses it: no matter
    out = call(handle=HANDLE)
    assert out["success"] is True and out["generated"] is False and json.dumps("4821") in shop.written[0]
    assert shop.store == {HANDLE: "4821"} and "replacing" not in shop.consents[0].message
    assert not any(e.startswith("generate") or e == "save" for e in shop.events)
    assert "rotate" not in registry.get_schema("browser_vault")["description"].split("set_pin (")[1]
    assert "never replaced" in registry.get_schema("browser_vault")["description"]


def test_an_item_without_a_pin_gets_one_saved_on_that_item(shop):
    out = call(handle=HANDLE)
    assert out["success"] is True and out["handle"] == HANDLE and shop.store == {HANDLE: NEW_PIN}
    assert shop.backend.save_customer_pin.call_args.args == (HANDLE, NEW_PIN)


def test_the_length_comes_from_the_field(shop):
    shop.state.controls = [pin_field(maxLength=6, pattern="\\d{6}")]
    call()
    assert "generate:6" in shop.events and "6-digit" in shop.consents[0].message


def test_the_write_is_masked_and_read_back_by_length(shop):
    call()
    write, read_back = shop.written
    assert '"mask": true' in write and '"retain": "length"' in read_back


_WRITTEN, _KEPT = {"filled": 1, "reasons": ["written"]}, {"landed": 1, "reverted": 0}
_AFTER_SAVE = {  # case: (answer to the write, answer to the read-back, error_type)
    "reverted": (_WRITTEN, {"landed": 0, "reverted": 1}, "fill_reverted"),
    "not_written": ({"filled": 0, "reasons": ["value_rejected"]}, _KEPT, "fill_not_written"),
    "transport": ({"success": False, "error": f"cdp closed {NEW_PIN}"}, _KEPT, "eval_failed"),
    "no_read_back": (_WRITTEN, {"success": False, "error": "cdp closed"}, "fill_unverified"),
    "moved": ({"refused": "origin_changed", "found": "https://other.example"}, _KEPT, "origin_changed"),
}


@pytest.mark.parametrize("case", list(_AFTER_SAVE))
def test_a_page_that_does_not_hold_the_pin_answers_saved_true_success_false(shop, caplog, case):
    caplog.set_level(logging.DEBUG)
    shop.state.answer, shop.state.kept, error_type = _AFTER_SAVE[case]
    out = call()
    assert out["success"] is False and out["saved"] is True and out["handle"] == NEW_HANDLE
    assert out["error_type"] == error_type and "set_pin once more with this handle" in out["next"]
    assert NEW_PIN not in json.dumps(out) and NEW_PIN not in caplog.text


@pytest.mark.parametrize("next_page", [
    {"landed": 0, "reverted": 1}, {"refused": "origin_changed", "found": "https://account.example"}])
def test_a_page_that_submits_itself_on_the_last_digit_took_the_pin(shop, next_page):
    """Never "nothing is filled, call set_pin again": the PIN was sent, and a repeat can lock the account."""
    shop.state.kept, shop.state.documents = next_page, [7, 8]
    out = call()
    assert out["success"] is True and out["navigated_after_write"] is True and out["saved"] is True
    assert "moved on by itself" in out["next"] and "set_pin" not in out["next"]
    assert NEW_PIN not in json.dumps(out)


def test_a_retry_with_the_handle_after_a_lost_fill_fills_the_same_pin(shop):
    shop.state.kept = {"landed": 0, "reverted": 1}
    handle = call()["handle"]
    shop.state.kept = _KEPT
    assert call(handle=handle)["success"] is True
    assert shop.backend.save_customer_pin.call_count == 1 and json.dumps(NEW_PIN) in shop.written[-1]


def test_a_saved_pin_longer_than_the_field_is_not_written(shop):
    shop.store[HANDLE] = "123456"
    out = call(handle=HANDLE)
    assert out["error_type"] == "pin_length_mismatch" and out["saved"] is True and "rotate" not in out["next"]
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
    ([pin_field(maxLength=3)], "length"),
    ([pin_field(name="plz", label="Postleitzahl", maxLength=5)], "no_pin_field"),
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


# ── the card is the decision: what 1Password holds sets what it asks ────────────────────────

def test_a_saved_pin_is_named_on_the_card_and_filled_and_none_is_made(shop):
    shop.store[HANDLE] = "4821"
    out = call(handle=HANDLE)
    assert out["success"] is True and out["generated"] is False and out["created"] is False
    (card,) = shop.consents
    assert "Enter the customer PIN saved on 1Password item 'Shop' (handle: op:vault-h:abc)" in card.message
    assert ORIGIN in card.message and "'Persönliche Kundenkennzahl (4-stellig, frei wählbar)'" in card.message
    assert "Create a NEW" not in card.message
    assert shop.events == ["read", "consent", "read", "read", "redact", "write", "read back"]  # read before the card
    assert shop.store == {HANDLE: "4821"} and json.dumps("4821") in shop.written[0]


@pytest.mark.parametrize("handle,where", [(HANDLE, "item 'Shop' (handle: op:vault-h:abc)"), ("", "a new item for this site")])
def test_no_saved_pin_asks_to_create_a_new_one_then_generates_saves_and_fills(shop, handle, where):
    out = call(handle=handle)
    assert out["success"] is True and out["generated"] is True
    (card,) = shop.consents
    assert card.message.startswith(f"Create a NEW 4-digit PIN for {ORIGIN}, save it to 1Password ({where})")
    assert "Decline if this site asks for a code you already have." in card.message
    after = shop.events[shop.events.index("consent") + 1:]
    assert after[after.index("generate:4"):] == ["generate:4", "redact", "save", "read", "redact", "write", "read back"]


def test_a_pin_saved_during_the_approval_is_the_one_filled_and_none_is_made(shop):
    shop.backend.customer_pin.side_effect = lambda handle: shop.events.append("read") or (
        "5555" if "consent" in shop.events else None)
    out = call(handle=HANDLE)
    assert "Create a NEW" in shop.consents[0].message
    assert out["success"] is True and out["generated"] is False and json.dumps("5555") in shop.written[0]
    assert not any(e.startswith("generate") or e == "save" for e in shop.events)


def test_a_saved_pin_gone_during_the_approval_is_not_replaced_by_a_new_one(shop):
    shop.store[HANDLE] = "4821"
    shop.backend.customer_pin.side_effect = lambda handle: shop.events.append("read") or (
        None if "consent" in shop.events else shop.store.get(handle))
    out = call(handle=HANDLE)
    assert out["error_type"] == "saved_pin_gone" and out["saved"] is False and "Nothing was saved" in out["error"]
    nothing_done(shop)


@pytest.mark.parametrize("case", ["another_field", "two_fields", "other_page"])
def test_a_new_pin_is_not_made_when_the_page_changed_during_the_approval(shop, case):
    shop.state.later, error_type, _reason = _CHANGED[case]
    out = call(handle=HANDLE)
    assert out["error_type"] == error_type and out["saved"] is False and "nothing was filled" in out["error"]
    nothing_done(shop)
    assert shop.store == {}


INCIDENT_FORMS = {  # 2026-12-07 and approach review 3's probe: refused by the page-wording rule before r12
    "incident": [EMAIL, PASSWORD, pin_field()],
    "wunschkennzahl beside a username email": [dict(EMAIL, autocomplete="username"),
                                                pin_field(name="wkz", label="Wunschkennzahl")],
    "bare kundenkennzahl beside new-password": [EMAIL, PASSWORD, pin_field(name="kkz", label="Kundenkennzahl")],
    "sicherheitskennzahl": [EMAIL, pin_field(name="skz", label="Sicherheitskennzahl (4 Ziffern)")],
}


@pytest.mark.parametrize("form", list(INCIDENT_FORMS))
def test_a_sign_up_pin_field_reaches_the_card_and_gets_a_new_pin(shop, form):
    shop.state.controls = INCIDENT_FORMS[form]
    out = call()
    assert len(shop.consents) == 1 and "Create a NEW 4-digit PIN" in shop.consents[0].message
    assert out["success"] is True and shop.store == {NEW_HANDLE: NEW_PIN} and NEW_PIN not in json.dumps(out)


def test_a_checkout_form_that_asks_for_a_chosen_pin_gets_one_made_and_filled(shop):
    shop.state.controls = [*CHECKOUT, CHOSEN_PIN]
    out = call()
    assert out["success"] is True and out["created"] and out["filled_fields"] == 1 and len(shop.consents) == 1
    assert shop.store[NEW_HANDLE] == NEW_PIN and NEW_PIN not in json.dumps(out)


# ── two creations for one item: the second refuses while the first waits for its approval ────────────────────

@pytest.mark.parametrize("handle,second_handle", [(HANDLE, HANDLE), ("", ""), (HANDLE, "op:abc")],
                         ids=["one item", "one site without a handle", "one item by two handle forms"])
def test_a_second_creation_for_the_same_item_while_one_is_in_flight_refuses(shop, monkeypatch, handle, second_handle):
    import threading

    from approval import prompt as approval_prompt

    entered, release, first = threading.Event(), threading.Event(), []
    stub = approval_prompt.request_elicitation_consent  # the shop's card stub

    def blocking(message, description, **kw):
        if not first:  # the first card waits until the second call has answered
            first.append(True)
            entered.set()
            assert release.wait(10), "the second call never answered: a lock is held across the approval"
        return stub(message, description, **kw)
    monkeypatch.setattr("approval.prompt.request_elicitation_consent", blocking)

    results = []
    worker = threading.Thread(target=lambda: results.append(call(handle=handle)))
    worker.start()
    try:
        assert entered.wait(10)
        second = call(handle=second_handle)
    finally:
        release.set()
        worker.join(10)
    assert second["error_type"] == "pin_creation_in_progress" and "Nothing was saved" in second["error"]
    assert len(shop.consents) == 1 and shop.backend.save_customer_pin.call_count == 1
    assert results[0]["success"] is True and pin_step._CREATING == set()
    assert call(handle=handle)["success"] is True  # the mark is gone once the first call ends


def test_a_declined_creation_leaves_no_mark(shop):
    shop.state.verdict = "decline"
    assert call(handle=HANDLE)["error_type"] == "pin_declined" and pin_step._CREATING == set()


def _browser_result(text, task):
    """``text`` scrubbed as a browser result of ``task`` (as the browser tools' registry handlers declare it)."""
    from agent import redact, redact_vault
    return redact_vault.for_browser_task(
        lambda args, **kw: redact.redact_registered_vault_values(text, audience="browser"))({}, task_id=task)


def test_the_pin_is_registered_like_any_digit_value_and_its_task_masks_its_length(shop):
    # no exact mask; the filling task's browser results mask runs of the PIN's length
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
    # an earlier version dotted only the PIN after 15 minutes, in model and log output, so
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
    # RedactingFormatter's rule "a terminal can read logs: no exact digit scrub" holds for the
    # PIN too: inside its window every run of its length is masked, afterwards nothing is
    from agent import redact

    log = redact.RedactingFormatter("%(message)s")
    for elapsed in AGES:
        real_redaction(elapsed)
        record = logging.LogRecord("x", logging.INFO, __file__, 1, f"pin {NEW_PIN} year 2026", None, None)
        assert log.format(record) == ("pin •••• year ••••" if elapsed == 0 else f"pin {NEW_PIN} year 2026")


def test_a_locked_vault_on_the_read_before_the_approval_answers_unlock_required(shop):
    # UnlockRequired from the read before the approval came back as vault_internal_error
    from agent.vault_backends.base import UnlockRequired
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
    shop.store[HANDLE] = "4821"  # a held PIN: the page is read again just before the write (a new PIN: below)
    out = call(handle=HANDLE)
    assert out["success"] is False and out["error_type"] == error_type and out["reason" if reason else "saved"] in (reason, True)
    assert out["saved"] is True and out["handle"] == HANDLE and "nothing was filled" in out["error"]
    assert "set_pin once more with this handle" in out["next"]
    vault._eval_js_secret.assert_not_called()
    assert "save" not in shop.events and "write" not in shop.events


def test_the_write_uses_the_fresh_inspections_stamps(shop):
    call()
    scripts = [c.args[1] for c in vault._eval_js.call_args_list if "formText" in c.args[1]]  # the inspections
    first, second = scripts[0], scripts[-1]  # before the approval, and just before the write
    nonce = lambda script: re.search(r'"([0-9a-f]{16})"', script).group(1)
    assert nonce(first) != nonce(second) and nonce(second) in shop.written[0]


def test_the_first_read_of_the_item_timing_out_says_nothing_was_saved(shop, caplog):
    shop.backend.customer_pin.side_effect = BackendNetwork("1Password", "op timed out")
    out = call(handle=HANDLE)
    assert out["success"] is False and out["saved"] is False and "nothing was saved" in out["error"]
    assert "MAY" not in out["error"] and "save" not in shop.events and shop.consents == []
    vault._eval_js_secret.assert_not_called()


# ── the read-back's length check, on a synthetic page ─────────────────────────────────────────────────────────

_DOTS = "byIdx[2].on('change', () => later(() => { byIdx[2].held = '••••'; }));"
_CLEARED = "byIdx[2].on('change', () => later(() => { byIdx[2].held = ''; }));"
_SHORT = "byIdx[2].on('change', () => later(() => { byIdx[2].held = '39'; }));"
_CSS = ("globalThis.CSS = { supports: (p, v) => p === '-webkit-text-security' && v === 'disc' };"
        "byIdx[2].style = { p: {}, setProperty(k, v) { this.p[k] = v; }, getPropertyValue(k) { return this.p[k] || ''; } };")


@pytest.mark.parametrize("mutate,by_length,retained", [
    ("", True, 1), (_DOTS, True, 1), (_CLEARED, True, 0), (_SHORT, True, 0),
    (_DOTS, False, 0),  # the login writer's exact check would call a dotted PIN widget lost
])
def test_the_read_back_checks_retention_by_length_without_returning_the_value(mutate, by_length, retained):
    fill = {"index": 2, "token": "customer-pin", "value": NEW_PIN, "mask": True, **({"retain": "length"} if by_length else {})}
    scripts = (build_fill_js([fill], PAGE_ORIGIN, "nonce"),
               build_fill_verify_js([fill], "nonce", expected_origin=PAGE_ORIGIN))
    control = {"autocomplete": "", "formIndex": 0, "index": 2, "label": "PIN", "name": "pin", "type": "tel",
               "rendered": True, "visible": True}
    assert _run(scripts, [control], _CSS + mutate, expected=NEW_PIN)["raw"]["landed"] == retained
