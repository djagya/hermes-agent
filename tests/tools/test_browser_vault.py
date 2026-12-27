"""Tests for the vault-backed password-blind browser autofill feature.

Covers:
- VaultStore: encrypt/decrypt round-trip, file perms, identifier-as-metadata
  (login secret payload is password-only)
- login-control classifier: scoring + new-password/one-time-code exclusion,
  password-only fill selection
- origin-binding refusal (pre-check + in-script TOCTOU assert)
- fail-closed secret eval (no argv fallback)
- vault-value redaction registry (browser_cdp read-back regression)
- tool gating: check_fn False when the vault is empty
"""

from __future__ import annotations

import json
import re
import os
import shutil
import stat
import sys
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from agent.vault_login_classifier import (
    ClassifiedLoginControl,
    LoginControl,
    build_fill_js,
    classify_login_control,
    select_password_fill,
)
from agent.vault_store import (
    VaultError,
    VaultStore,
    normalize_origin,
    scrub_secret_from_text,
)


@pytest.fixture()
def store(tmp_path):
    return VaultStore(base_dir=tmp_path / "vault")


# The identifier box of an identifier-first step: the trusted-typing tests drive their keystrokes
# through it, since the password never goes through Input.insertText.
_EMAIL_BOX = {"autocomplete": "email", "formIndex": 0, "index": 1, "label": "", "name": "email", "type": "email"}


def _add_login(store, origin="https://example.com", password="s3cret-pw"):
    return store.add_item(
        kind="login",
        label="Example login",
        origin=origin,
        secret={
            "identifier_type": "email",
            "identifier": "user@example.com",
            "password": password,
            "origin": origin,
        },
    )


# ---------------------------------------------------------------------------
# VaultStore
# ---------------------------------------------------------------------------

class TestVaultStore:
    def test_roundtrip_encrypt_decrypt(self, store):
        meta = _add_login(store)
        secret = store.resolve_secret(meta.id)
        # Design: login secret payload is password-only; identifier is metadata.
        assert secret == {"password": "s3cret-pw"}
        assert meta.identifier == "user@example.com"
        assert meta.identifier_type == "email"

    def test_vault_file_never_contains_password(self, store, tmp_path):
        _add_login(store)
        blob = (tmp_path / "vault" / "vault.json.enc").read_bytes()
        assert b"s3cret-pw" not in blob

    def test_file_permissions_0600(self, store, tmp_path):
        _add_login(store)
        for name in ("vault.json.enc", "vault.key"):
            mode = stat.S_IMODE(os.stat(tmp_path / "vault" / name).st_mode)
            assert mode == 0o600, f"{name} has mode {oct(mode)}"

    def test_listing_is_password_free(self, store):
        meta = _add_login(store)
        items = store.list_items()
        assert len(items) == 1
        dumped = json.dumps(items[0].to_dict())
        assert "s3cret-pw" not in dumped
        assert "password" not in dumped
        # Identifier IS visible metadata now.
        assert items[0].identifier == "user@example.com"
        assert items[0].identifier_type == "email"
        assert items[0].id == meta.id
        assert items[0].origin == "https://example.com"

    def test_remove_item(self, store):
        meta = _add_login(store)
        assert store.remove_item(meta.id) is True
        assert store.remove_item(meta.id) is False
        assert store.list_items() == []

    def test_login_requires_origin(self, store):
        with pytest.raises(VaultError):
            store.add_item(
                kind="login",
                label="x",
                secret={
                    "identifier_type": "email",
                    "identifier": "a@b.c",
                    "password": "p",
                },
            )

    def test_all_kinds_supported(self, store):
        store.add_item(kind="payment", label="Card", origin="https://shop.test", secret=_CARD)
        store.add_item(kind="address", label="Home", secret=_ADDRESS)
        kinds = {m.kind for m in store.list_items()}
        assert kinds == {"payment", "address"}

    def test_checkout_kinds_keep_only_canonical_fields(self, store):
        """The fill maps canonical names → autocomplete tokens; a stray ad-hoc key would be stored (secret!)
        yet unfillable, and a missing required field would make the item dead on every checkout."""
        meta = store.add_item(kind="payment", label="Card", secret={**_CARD, "note": "personal"})
        assert "note" not in store.resolve_secret(meta.id)
        with pytest.raises(VaultError, match="cvc"):
            store.add_item(kind="payment", label="Card", secret={k: v for k, v in _CARD.items() if k != "cvc"})

    def test_unknown_kind_rejected(self, store):
        with pytest.raises(VaultError):
            store.add_item(kind="totp", label="x", secret={})

    def test_has_items(self, store):
        assert store.has_items() is False
        _add_login(store)
        assert store.has_items() is True

    def test_normalize_origin(self):
        assert normalize_origin("https://Example.com:443/login?x=1") == "https://example.com"
        assert normalize_origin("http://localhost:8931/") == "http://localhost:8931"
        assert normalize_origin("http://site.test:80") == "http://site.test"
        assert normalize_origin("http://[fd00:db8::1]/login") == "http://[fd00:db8::1]"
        assert normalize_origin("http://[FD00:DB8::1]:8080/") == "http://[fd00:db8::1]:8080"
        assert normalize_origin("http://[::1]:80") == "http://[::1]"
        # the browser's serialization: zero groups compressed, an IPv4-mapped tail in hex
        assert normalize_origin("http://[FD00:0DB8:0:0::1]/") == "http://[fd00:db8::1]"
        assert normalize_origin("http://[::ffff:127.0.0.1]:8080/") == "http://[::ffff:7f00:1]:8080"
        assert normalize_origin("http://[2001:db8:0:0:1:0:0:1]/") == "http://[2001:db8::1:0:0:1]"
        with pytest.raises(VaultError):
            normalize_origin("example.com")

    def test_scrub_secret_from_text(self):
        secret = {"password": "hunter22x", "identifier": "me@x.io"}
        out = scrub_secret_from_text("boom hunter22x at me@x.io", secret)
        assert "hunter22x" not in out
        assert "me@x.io" not in out


# ---------------------------------------------------------------------------
# Classifier
# ---------------------------------------------------------------------------

_CARD = {"card_number": "4111111111111111", "cardholder_name": "A User", "exp_month": "7", "exp_year": "2029",
         "cvc": "123", "billing_postal_code": "94110"}
_ADDRESS = {"address_line1": "1 Main St", "city": "Springfield", "postal_code": "12345", "country": "US"}


def _ctrl(**kw):
    base = dict(autocomplete="", form_index=0, index=0, label="", name="", type="text")
    base.update(kw)
    return LoginControl(**base)


class TestClassifier:
    def test_autocomplete_exact_match_maps_token(self):
        for token in ("username", "email", "tel", "current-password"):
            res = classify_login_control(_ctrl(autocomplete=token))
            assert res is not None and res.token == token

    def test_new_password_autocomplete_excluded(self):
        assert classify_login_control(
            _ctrl(autocomplete="new-password", type="password")
        ) is None

    def test_one_time_code_excluded(self):
        assert classify_login_control(_ctrl(autocomplete="one-time-code")) is None

    def test_label_new_password_excluded(self):
        for label in ("New password", "Confirm Password", "create-password", "Repeat  password"):
            assert classify_login_control(_ctrl(type="password", label=label)) is None, label

    def test_a_declared_login_token_outranks_the_label_exclusion(self):
        # The label regex excludes controls that declare nothing; a page's own autocomplete token wins.
        for label in ("Confirm password", "Password  Forgot it? Set a new password"):
            res = classify_login_control(_ctrl(type="password", autocomplete="current-password", label=label))
            assert res is not None and (res.token, res.score) == ("current-password", 100), label

    def test_an_excluded_autocomplete_token_wins_over_a_declared_login_token(self):
        # one-time-code / new-password are checked before any login token the same attribute declares.
        for autocomplete in ("tel one-time-code", "current-password new-password"):
            assert classify_login_control(_ctrl(type="tel", autocomplete=autocomplete)) is None, autocomplete

    def test_password_type_maps_current_password(self):
        res = classify_login_control(_ctrl(type="password"))
        assert res.token == "current-password"

    def test_email_tel_types_map_tokens(self):
        assert classify_login_control(_ctrl(type="email")).token == "email"
        res = classify_login_control(_ctrl(type="tel"))
        assert res.token == "tel"

    def test_label_heuristics(self):
        assert classify_login_control(_ctrl(label="E-mail address")).token == "email"
        assert classify_login_control(_ctrl(name="mobile_number")).token == "tel"
        res = classify_login_control(_ctrl(label="Username or account"))
        assert res.token == "username"

    def test_unmatched_returns_none(self):
        assert classify_login_control(_ctrl(label="Search the docs")) is None

    def test_select_password_fill_picks_best_password(self):
        user = ClassifiedLoginControl(_ctrl(index=0, form_index=0, autocomplete="username"), 100, "username")
        pw_heur = ClassifiedLoginControl(_ctrl(index=1, form_index=0, type="password"), 90, "current-password")
        pw_exact = ClassifiedLoginControl(_ctrl(index=3, form_index=0, autocomplete="current-password"), 100, "current-password")
        fills = select_password_fill([user, pw_heur, pw_exact], "p")
        # Password only — the identifier field is never filled by the vault.
        assert [(f["index"], f["token"]) for f in fills] == [(3, "current-password")]

    def test_select_password_fill_requires_password_field(self):
        user = ClassifiedLoginControl(_ctrl(index=0, autocomplete="username"), 100, "username")
        assert select_password_fill([user], "p") == []

    def test_select_password_fill_single_field_only(self):
        pw1 = ClassifiedLoginControl(_ctrl(index=1, type="password"), 90, "current-password")
        pw2 = ClassifiedLoginControl(_ctrl(index=2, type="password"), 90, "current-password")
        fills = select_password_fill([pw1, pw2], "p")
        assert len(fills) == 1 and fills[0]["index"] == 1


    def test_build_fill_js_leaves_no_dom_marker_and_binds_target_to_inspection(self):
        # P1-1: no persistent selector for filled controls. The fill targets the input by the
        # <nonce>:<index> stamp ITS OWN inspection wrote (a bare index is re-resolved by position,
        # and a second inspection in between would re-stamp — either way the password could land in
        # another field); stamps carry no secret and the fill script strips every one before returning.
        js = build_fill_js(
            [{"index": 0, "token": "current-password", "value": "x"}],
            expected_origin="https://example.com",
        )
        assert "vaultSecret" not in js
        assert "data-vault-secret" not in js
        assert "elements[f.index]" not in js
        assert '"data-hermes-vault-slot-" + nonce' in js and """'="' + f.index""" in js
        assert 'f.token === "current-password" && el.type !== "password"' in js  # a password fill never lands in a text box
        # unmasking moved to build_fill_verify_js: the fill cannot know what the page kept
        assert "removeAttribute(" not in js

    def test_build_fill_js_carries_the_value_in_the_input_event(self):
        # A framework-controlled input (React/Vue/MUI) reverts a value written without an `input`
        # event that carries `data`: React reads `event.data` and treats an event without it as
        # irrelevant. Without this the field reads filled in the DOM and empty to the page.
        js = build_fill_js(
            [{"index": 0, "token": "current-password", "value": "x"}],
            expected_origin="https://example.com",
        )
        assert 'new InputEvent("input", { bubbles: true, composed: true, data: f.value, inputType: "insertText" })' in js

    # The read-back and focus scripts are executed against a synthetic DOM in
    # tests/agent/test_vault_fill_scripts.py.

    def test_build_fill_js_asserts_origin_before_any_write(self):
        # P1-2: the origin assert must run inside the SAME script, before
        # any element write.
        js = build_fill_js(
            [{"index": 0, "token": "current-password", "value": "x"}],
            expected_origin="https://example.com",
        )
        assert '"https://example.com"' in js
        assert "window.location.origin" in js
        assert "origin_changed" in js
        assert js.index("origin_changed") < js.index("querySelectorAll")


# ---------------------------------------------------------------------------
# Browser tool: origin binding + gating
# ---------------------------------------------------------------------------

class TestBrowserVaultTools:
    def test_check_fn_follows_the_browser_not_the_item_count(self, tmp_path):
        """The vault tools ride with the browser toolset: an empty vault must still expose
        browser_vault_save_login (that is how the first login gets saved), and no browser means no tools."""
        from tools import browser_vault_tool

        empty = VaultStore(base_dir=tmp_path / "empty-vault")
        with patch("agent.vault_store.get_vault_store", return_value=empty), \
             patch("browser.session_cdp.get_cdp_override_raw", return_value=""):
            with patch("tools.browser_use_cli.browser_exec_available", return_value=True):
                assert browser_vault_tool._check_vault_available() is True
            with patch("tools.browser_use_cli.browser_exec_available", return_value=False):
                assert browser_vault_tool._check_vault_available() is False
        # A configured CDP endpoint is a browser too: the vault rides along even without browser-harness
        with patch("tools.browser_use_cli.browser_exec_available", return_value=False), \
             patch("browser.session_cdp.get_cdp_override_raw", return_value="ws://127.0.0.1:9222/devtools/browser/x"):
            assert browser_vault_tool._check_vault_available() is True

    def test_list_returns_identifier_never_password(self, store):
        from tools import browser_vault_tool

        _add_login(store)
        with patch("agent.vault_store.get_vault_store", return_value=store):
            out = json.loads(browser_vault_tool.browser_vault_list())
        assert out["success"] is True
        assert out["items"][0]["handle"].startswith("vault_")
        # Design change: identifier is agent-visible metadata.
        assert out["items"][0]["identifier"] == "user@example.com"
        assert out["items"][0]["identifier_type"] == "email"
        assert "s3cret-pw" not in json.dumps(out)

    def test_fill_refused_on_origin_mismatch(self, store):
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_current_page_origin", return_value="https://evil.com"):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
        assert out["success"] is False
        assert out["error_type"] == "origin_mismatch"
        assert "s3cret-pw" not in json.dumps(out)

    @staticmethod
    def _manager_meta():
        from agent.vault_store import VaultItemMeta

        return VaultItemMeta(
            id="op:multi", kind="login", label="Amazon", origin="https://amazon.co.uk",
            created_at="2026-01-01T00:00:00Z", identifier_type="username", identifier="jane@example.com",
            allowed_origins=("https://amazon.co.uk", "https://www.amazon.co.uk",
                             "https://eu.account.amazon.com"))

    def test_fill_allowed_on_every_saved_origin_of_a_multi_website_item(self):
        """A manager item with several saved websites fills on each of them
        (exact match only), and the in-page origin assert pins the origin
        actually being filled — not just the first saved one."""
        from tools import browser_vault_tool

        meta = self._manager_meta()

        class _ManagerBackend:
            name, display_name, needs_unlock = "onepassword", "1Password", False

            def is_unlocked(self):
                return True

            def get_meta(self, handle):
                return meta if handle == meta.id else None

            def fill_context(self):
                return nullcontext()

            def resolve_password(self, handle):
                return "s3cret-pw"

        controls = [
            {"autocomplete": "email", "formIndex": 0, "index": 0, "label": "", "name": "email", "type": "email"},
            {"autocomplete": "current-password", "formIndex": 0, "index": 1, "label": "", "name": "pw", "type": "password"},
        ]
        secret_exprs = []

        def fake_eval(task_id, expression):
            return {"success": True, "result": json.dumps(controls)}

        def fake_eval_secret(task_id, expression):
            secret_exprs.append(expression)
            if "reverted" in expression:  # read-back pass (build_fill_verify_js)
                return {"success": True, "result": json.dumps({"landed": 1, "reverted": 0, "missing": []})}
            return {"success": True, "result": json.dumps({"filled": 1})}

        with patch("agent.vault_backends.backend_for_handle", return_value=_ManagerBackend()), \
             patch.object(browser_vault_tool, "_current_page_origin", return_value="https://www.amazon.co.uk"), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret):
            raw = browser_vault_tool.browser_vault_fill("op:multi", with_identifier=False)
        out = json.loads(raw)
        assert out["success"] is True
        assert out["origin"] == "https://www.amazon.co.uk"
        # the synchronous in-page check is bound to the origin actually matched
        assert "https://www.amazon.co.uk" in secret_exprs[0]
        assert "s3cret-pw" not in raw
        assert out["filled_fields"] == 1

    def test_fill_still_refused_on_origin_not_saved_on_the_item(self):
        """Multi-website items widen nothing: an unsaved origin — even a sibling
        subdomain — is still refused (fail-closed regression)."""
        from tools import browser_vault_tool

        meta = self._manager_meta()

        class _ManagerBackend:
            name, display_name, needs_unlock = "onepassword", "1Password", False

            def is_unlocked(self):
                return True

            def get_meta(self, handle):
                return meta if handle == meta.id else None

            def resolve_password(self, handle):
                return "s3cret-pw"

        with patch("agent.vault_backends.backend_for_handle", return_value=_ManagerBackend()), \
             patch.object(browser_vault_tool, "_current_page_origin", return_value="https://payments.amazon.co.uk"):
            out = json.loads(browser_vault_tool.browser_vault_fill("op:multi"))
        assert out["success"] is False
        assert out["error_type"] == "origin_mismatch"
        assert "s3cret-pw" not in json.dumps(out)

    def test_fill_unknown_handle(self, store):
        from tools import browser_vault_tool

        with patch("agent.vault_store.get_vault_store", return_value=store):
            out = json.loads(browser_vault_tool.browser_vault_fill("vault_nope"))
        assert out["success"] is False

    def test_fill_success_returns_counts_only(self, store):
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [
            {"autocomplete": "email", "formIndex": 0, "index": 0, "label": "", "name": "email", "type": "email"},
            {"autocomplete": "current-password", "formIndex": 0, "index": 1, "label": "", "name": "pw", "type": "password"},
        ]

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        secret_exprs = []

        def fake_eval_secret(task_id, expression):
            secret_exprs.append(expression)
            if "reverted" in expression:  # read-back pass (build_fill_verify_js)
                return {"success": True, "result": json.dumps({"landed": 1, "reverted": 0, "missing": []})}
            return {"success": True, "result": json.dumps({"filled": 1})}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret):
            raw = browser_vault_tool.browser_vault_fill(meta.id, with_identifier=False)
        out = json.loads(raw)
        # Password-only fill: exactly one field.
        out.pop("next", None)  # workflow hint, not data
        assert out == {
            "success": True,
            "filled_fields": 1,
            "backend": "local",
            "kind": "login",
            "origin": "https://example.com",
            "identifier_filled": False,
        }
        assert "s3cret-pw" not in raw
        # The secret expression only ever goes through the secret eval path,
        # and it targets only the password field (index 1).
        # the fill, then the read-back that proves the page kept the value
        assert "s3cret-pw" in secret_exprs[0]
        assert secret_exprs[1:] and all("reverted" in e for e in secret_exprs[1:])
        assert '"index": 0' not in secret_exprs[0]
        assert "user@example.com" not in secret_exprs[0]

    def _trusted_harness(self, controls, *, focus_result, verify_result, typed, secret_exprs):
        """Patch set for the trusted-typing path: a supervisor that records keystrokes."""
        from tools import browser_vault_tool

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        def fake_eval_secret(task_id, expression):
            secret_exprs.append(expression)
            if "ok: true" in expression:  # the in-page origin assert (build_origin_check_js)
                return {"success": True, "result": json.dumps({"ok": True})}          # in-page origin assert
            if 'refused: "focus_lost"' in expression:
                return {"success": True, "result": json.dumps(focus_result)}          # focus assert
            if "reverted" in expression:
                return {"success": True, "result": json.dumps(verify_result)}         # read-back
            if "unstamped" in expression:
                return {"success": True, "result": json.dumps({"unstamped": True})}   # cleanup
            return {"success": True, "result": json.dumps({"filled": 1})}

        class _Sup:
            def current_page_session(self):
                return "S1"

            def insert_text(self, text, **kwargs):
                typed.append(text)
                return {"ok": True}

            def focus_page(self, origin, accept=None):
                return {"ok": True, "url": "https://example.com/login", "session_id": "S1"}

        return [
            patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval),
            patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret),
            patch.object(browser_vault_tool, "_ensure_supervisor", return_value=_Sup()),
            patch.object(browser_vault_tool, "_page_backend", return_value=None),
        ]

    def test_trusted_typing_types_the_secret_once_when_focus_holds(self, store):
        """A controlled input accepts a TRUSTED keystroke: the identifier goes in through the browser,
        not through a JS value write, and the read-back is what reports the fill."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [_EMAIL_BOX]  # an identifier step: the identifier is the only typed value
        typed, secret_exprs = [], []
        patches = self._trusted_harness(controls, focus_result={"focused": 1},
                                        verify_result={"landed": 1, "reverted": 0, "missing": []},
                                        typed=typed, secret_exprs=secret_exprs)
        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patches[0], patches[1], patches[2], patches[3]:
            raw = browser_vault_tool.browser_vault_fill(meta.id)
        out = json.loads(raw)
        assert out["success"] is True and out["filled_fields"] == 1
        assert typed == ["user@example.com"]  # one keystroke per text field
        assert "s3cret-pw" not in raw

    def test_trusted_typing_aborts_on_focus_drift_and_types_nothing(self, store):
        """Input.insertText hits whatever holds focus. If the target does not hold it, the value is
        never typed — the fill refuses instead of gambling on the focused element."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [_EMAIL_BOX]  # an identifier step: the identifier is the only typed value
        typed, secret_exprs = [], []
        patches = self._trusted_harness(controls,
                                        focus_result={"refused": "focus_lost", "tag": "INPUT", "found": "BODY"},
                                        verify_result={"landed": 1, "reverted": 0, "missing": []},
                                        typed=typed, secret_exprs=secret_exprs)
        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patches[0], patches[1], patches[2], patches[3]:
            raw = browser_vault_tool.browser_vault_fill(meta.id)
        out = json.loads(raw)
        assert out["success"] is False and out["error_type"] == "focus_lost"
        assert typed == []             # not one keystroke reached the page
        assert "s3cret-pw" not in raw

    def test_trusted_typing_reports_a_reverted_value_as_failure(self, store):
        """A trusted keystroke the page still rejects must not be reported as a fill."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [_EMAIL_BOX]  # an identifier step: the identifier is the only typed value
        typed, secret_exprs = [], []
        patches = self._trusted_harness(controls, focus_result={"focused": 1},
                                        verify_result={"landed": 0, "reverted": 1, "missing": []},
                                        typed=typed, secret_exprs=secret_exprs)
        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patches[0], patches[1], patches[2], patches[3]:
            raw = browser_vault_tool.browser_vault_fill(meta.id)
        out = json.loads(raw)
        assert out["success"] is False and out["error_type"] == "fill_reverted"
        # The bulk insert, then one retype key by key: still rejected, so the fill aborts
        assert typed[0] == "user@example.com"
        assert typed[1:] == list("user@example.com")

    def _per_key_harness(self, store, sup, *, focus_answers, verify_answers):
        """An identifier step whose bulk insert reads back wrong, so the fill retypes key by key.
        ``focus_answers`` / ``verify_answers`` are consumed one per check (the last repeats); a callable
        focus answer gets the supervisor and the focus script."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [_EMAIL_BOX]

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        def take(answers):
            return answers.pop(0) if len(answers) > 1 else answers[0]

        def fake_eval_secret(task_id, expression):
            if "ok: true" in expression:  # the in-page origin assert (build_origin_check_js)
                return {"success": True, "result": json.dumps({"ok": True})}
            if 'refused: "focus_lost"' in expression:
                answer = take(focus_answers)
                return {"success": True, "result": json.dumps(answer(sup, expression) if callable(answer) else answer)}
            if "reverted" in expression:
                return {"success": True, "result": json.dumps(take(verify_answers))}
            if "cleared" in expression:
                return {"success": True, "result": json.dumps({"cleared": 1})}
            return {"success": True, "result": json.dumps({"unstamped": True})}

        patches = (patch("agent.vault_store.get_vault_store", return_value=store),
                   patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval),
                   patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret),
                   patch.object(browser_vault_tool, "_ensure_supervisor", return_value=sup),
                   patch.object(browser_vault_tool, "_page_backend", return_value=None),
                   patch.object(browser_vault_tool, "_TYPE_PER_KEY_DELAY_S", 0))
        return meta, patches

    class _SessionSup:
        """A supervisor whose page session another tool can move. ``insert_text`` behaves like the
        real one: a ``session_id`` that is no longer current is refused."""

        def __init__(self):
            self.sid = "S1"
            self.typed: list[tuple[str, str]] = []

        def current_page_session(self):
            return self.sid

        def insert_text(self, text, *, session_id, **kwargs):
            if session_id != self.sid:
                return {"ok": False, "error": "page session changed"}
            self.typed.append((text, self.sid))
            return {"ok": True}

        def focus_page(self, origin, accept=None):
            return {"ok": True, "url": "https://example.com/login", "session_id": self.sid}

    def test_focus_is_reasserted_before_every_retyped_key(self, store):
        """On the key-by-key retype the page can move focus after the first character; the next
        character must not follow it into another input."""
        from tools import browser_vault_tool

        sup = self._SessionSup()
        lost = {"refused": "focus_lost", "tag": "INPUT", "found": "INPUT"}
        meta, patches = self._per_key_harness(
            store, sup,
            focus_answers=[{"focused": 1}, {"focused": 1}, lost],
            verify_answers=[{"landed": 0, "reverted": 1, "missing": []}])
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5]:
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
        assert out["success"] is False and out["error_type"] == "focus_lost"
        # the bulk insert, then the first retyped key; focus was gone before the second
        assert [t for t, _ in sup.typed] == ["user@example.com", "u"]

    def test_keystrokes_never_follow_the_supervisor_to_another_session(self, store):
        """The focus check validated the page on session S1; when another tool retargets the
        supervisor before the keystroke, the value is not typed into the new session."""
        from tools import browser_vault_tool

        sup = self._SessionSup()

        def focused_then_retargeted(s, _expression):
            s.sid = "S2"  # e.g. focus_page from a concurrent browser call
            return {"focused": 1}

        meta, patches = self._per_key_harness(
            store, sup, focus_answers=[focused_then_retargeted, {"focused": 1}],
            verify_answers=[{"landed": 1, "reverted": 0, "missing": []}])
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5]:
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
        assert out["success"] is False
        assert [sid for _, sid in sup.typed if sid == "S2"] == []

    def test_only_the_first_retyped_key_may_pull_focus_back(self, store):
        """A page that steals focus after every key is refused on the second key: the between-keys
        check asserts and does not re-focus, or it would hide the theft and keep typing into a page
        that redirects input."""
        from agent.vault_login_classifier import build_focus_js
        from tools import browser_vault_tool

        sup = self._SessionSup()
        page = {"focused": True}
        steal = sup.insert_text

        def insert_and_steal(text, *, session_id, **kwargs):
            page["focused"] = False  # the page moves focus away after each keystroke
            return steal(text, session_id=session_id, **kwargs)

        sup.insert_text = insert_and_steal

        def focus_check(_sup, expression):
            nonce = re.search(r'const nonce = "([0-9a-f]+)"', expression).group(1)
            fill = [{"index": 1, "token": "email"}]
            if expression == build_focus_js(fill, nonce, expected_origin="https://example.com"):
                page["focused"] = True  # this check focuses the field first
            return {"focused": 1} if page["focused"] else {"refused": "focus_lost", "tag": "INPUT", "found": "INPUT"}

        meta, patches = self._per_key_harness(
            store, sup, focus_answers=[focus_check],
            verify_answers=[{"landed": 0, "reverted": 1, "missing": []}])
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5]:
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
        assert out["success"] is False and out["error_type"] == "focus_lost"
        assert [t for t, _ in sup.typed] == ["user@example.com", "u"]

    def test_every_secret_script_is_pinned_to_the_session_the_fill_started_on(self, store):
        """The read-back carries the expected values and runs while the page may move on: it, the
        write and every focus/clear check go to the page session the fill validated, never to
        whatever page the supervisor points at by then."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [{"autocomplete": "current-password", "formIndex": 0, "index": 1,
                     "label": "", "name": "pw", "type": "password"}]
        sessions = []

        class _Sup:  # the JS write path: no trusted typing
            sid = "S1"

            def current_page_session(self):
                return self.sid

            def focus_page(self, origin, accept=None):
                return {"ok": True, "url": "https://example.com/login", "session_id": self.sid}

            def evaluate_runtime(self, expression, *, session_id=None, **kwargs):
                if "location.href" in expression:
                    return {"ok": True, "result": "https://example.com/login"}
                if "s3cret-pw" not in expression:
                    return {"ok": True, "result": json.dumps(controls)}
                sessions.append(session_id)
                if session_id is not None and session_id != self.sid:
                    return {"ok": False, "error": "the page session changed since it was validated"}
                if "reverted" in expression:
                    return {"ok": True, "result": json.dumps({"landed": 1, "reverted": 0, "missing": []})}
                self.sid = "S2"  # another tool retargets the supervisor right after the write
                return {"ok": True, "result": json.dumps({"filled": 1})}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_ensure_supervisor", return_value=_Sup()), \
             patch.object(browser_vault_tool, "_page_backend", return_value=None), \
             patch.object(browser_vault_tool, "_bot_desktop_browser_session", return_value=False):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id, task_id="t", with_identifier=False))
        assert out["success"] is False
        assert sessions and all(s == "S1" for s in sessions)

    class _RecordingSup:
        """A JS-path supervisor (no ``insert_text``) that refuses a pinned session it no longer holds,
        as the real ``evaluate_runtime`` does, and records the session of every script it is sent."""

        def __init__(self, controls, sid="S1"):
            self.sid, self.controls, self.sent = sid, controls, []

        def current_page_session(self):
            return self.sid

        def focus_page(self, origin, accept=None):
            return {"ok": True, "url": origin + "/login", "session_id": self.sid}

        def evaluate_runtime(self, expression, *, session_id=None, **kwargs):
            self.sent.append((expression, session_id))
            if self.sid is None or (session_id is not None and session_id != self.sid):
                return {"ok": False, "error": "the page session changed since it was validated"}
            if "location.href" in expression:
                return {"ok": True, "result": "https://example.com/login"}
            if "unstamped" in expression:
                return {"ok": True, "result": json.dumps({"unstamped": True})}
            if "reverted" in expression:
                return {"ok": True, "result": json.dumps({"landed": 1, "reverted": 0, "missing": []})}
            if "filled" in expression:
                return {"ok": True, "result": json.dumps({"filled": expression.count('"index"')})}
            return {"ok": True, "result": json.dumps(self.controls)}

    def _supervised(self, store, sup):
        from tools import browser_vault_tool

        return (patch("agent.vault_store.get_vault_store", return_value=store),
                patch.object(browser_vault_tool, "_ensure_supervisor", return_value=sup),
                patch.object(browser_vault_tool, "_page_backend", return_value=None),
                patch.object(browser_vault_tool, "_bot_desktop_browser_session", return_value=False))

    def test_inspection_and_cleanup_go_to_the_pinned_session_too(self, store):
        """Not only the secret-bearing scripts: the inspection that picks the fields and the unstamp
        that clears them run on the session the fill pinned, never on whatever is current."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        sup = self._RecordingSup([{"autocomplete": "current-password", "formIndex": 0, "index": 1,
                                   "label": "", "name": "pw", "type": "password"}])
        p = self._supervised(store, sup)
        with p[0], p[1], p[2], p[3]:
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id, task_id="t", with_identifier=False))
        assert out["success"] is True
        inspection = [sid for expr, sid in sup.sent if 'setAttribute("data-hermes-vault-slot-" + nonce' in expr]
        unstamp = [sid for expr, sid in sup.sent if "unstamped" in expr]
        assert inspection == ["S1"] and unstamp == ["S1"]

    def test_a_supervisor_without_a_page_session_refuses_the_fill(self, store):
        """A supervisor that is reconnecting has no page session to pin. The fill refuses instead of
        running unpinned, where every script would follow whichever tab the reconnect lands on."""
        from tools import browser_vault_tool

        class _Reconnecting(self._RecordingSup):
            def evaluate_runtime(self, expression, **kwargs):
                self.sid = self.sid or "S2"  # the reconnect lands on some tab once the fill is underway
                return super().evaluate_runtime(expression, **kwargs)

        meta = _add_login(store, origin="https://example.com")
        sup = _Reconnecting([{"autocomplete": "current-password", "formIndex": 0, "index": 1,
                              "label": "", "name": "pw", "type": "password"}], sid=None)
        p = self._supervised(store, sup)
        with p[0], p[1], p[2], p[3], \
             patch.object(browser_vault_tool, "_bound_page_origin",
                          return_value=browser_vault_tool._CheckedPage("https://example.com")):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id, task_id="t", with_identifier=False))
        assert out["success"] is False and out["error_type"] == "supervisor_required"
        assert sup.sent == []

    def test_a_reconnect_after_the_origin_check_does_not_move_the_fill(self, store):
        """The origin was checked on the tab ``focus_page`` attached. When the supervisor moves to
        another tab before the fill starts (a reconnect lands on the first page target), the fill
        stays on the checked session and is refused there, rather than running on the new tab."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        sup = self._RecordingSup([{"autocomplete": "current-password", "formIndex": 0, "index": 1,
                                   "label": "", "name": "pw", "type": "password"}])
        checked = browser_vault_tool._bound_page_origin

        def checked_then_reconnected(*args, **kwargs):
            out = checked(*args, **kwargs)
            sup.sid = "S2"
            return out

        p = self._supervised(store, sup)
        with p[0], p[1], p[2], p[3], \
             patch.object(browser_vault_tool, "_bound_page_origin", side_effect=checked_then_reconnected):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id, task_id="t", with_identifier=False))
        assert out["success"] is False and out["error_type"] == "supervisor_required"
        assert sup.sent == []  # nothing, not even the inspection, reaches the new tab

    def test_a_current_page_check_pins_the_session_it_read(self, store):
        """No tab was focused, so the origin came from reading the current page. The fill pins the
        session that read answered on, not whichever one the supervisor holds once the fill starts."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")

        class _NoFocus(self._RecordingSup):
            def focus_page(self, origin, accept=None):
                return {"ok": False, "error": "no open page"}

            def evaluate_runtime(self, expression, **kwargs):
                out = super().evaluate_runtime(expression, **kwargs)
                if "location.href" in expression:
                    self.sid = "S2"  # the reconnect lands right after the origin read
                return out

        sup = _NoFocus([{"autocomplete": "current-password", "formIndex": 0, "index": 1,
                         "label": "", "name": "pw", "type": "password"}])
        p = self._supervised(store, sup)
        with p[0], p[1], p[2], p[3]:
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id, task_id="t", with_identifier=False))
        assert out["success"] is False and out["error_type"] == "supervisor_required"
        assert [(expr, sid) for expr, sid in sup.sent if "location.href" not in expr] == []
        assert [sid for _expr, sid in sup.sent] == ["S1"]  # the origin read itself was pinned

    def test_the_fill_pins_the_session_focus_page_attached_not_a_later_read(self, store):
        """``focus_page`` probed and attached S1, then something moved the supervisor to S2 before
        the fill read it again (a concurrent focus, a reconnect's first attach). The fill pins S1,
        the tab that was probed, so it is refused rather than run on S2."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")

        class _MovedAfterFocus(self._RecordingSup):
            def focus_page(self, origin, accept=None):
                out = super().focus_page(origin, accept)
                self.sid = "S2"
                return out

        sup = _MovedAfterFocus([{"autocomplete": "current-password", "formIndex": 0, "index": 1,
                                 "label": "", "name": "pw", "type": "password"}])
        p = self._supervised(store, sup)
        with p[0], p[1], p[2], p[3]:
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id, task_id="t", with_identifier=False))
        assert out["success"] is False and out["error_type"] == "supervisor_required"
        assert sup.sent == []

    def test_a_supervisor_that_vanished_after_the_origin_check_refuses_the_fill(self, store):
        """The origin was checked on a supervisor that is gone from the registry by the time the fill
        starts. A fresh supervisor that turns up later never inherits the fill unpinned."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        sup = self._RecordingSup([{"autocomplete": "current-password", "formIndex": 0, "index": 1,
                                   "label": "", "name": "pw", "type": "password"}])
        fresh = self._RecordingSup(sup.controls, sid="S9")
        answers = iter([sup, None])

        p = self._supervised(store, sup)
        with p[0], p[2], p[3], \
             patch.object(browser_vault_tool, "_ensure_supervisor", side_effect=lambda t: next(answers, fresh)):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id, task_id="t", with_identifier=False))
        assert out["success"] is False and out["error_type"] == "supervisor_required"
        assert [e for e, _sid in sup.sent + fresh.sent if "s3cret-pw" in e] == []

    def test_a_read_back_on_another_origin_stops_at_once(self):
        """The read-back carries the values: once the page has left the bound origin, it is not
        polled again until the ceiling, and the result names the cause."""
        from tools import browser_vault_tool

        sent = []

        def page(_task_id, expression):
            sent.append(expression)
            return {"success": True, "result": json.dumps({"refused": "origin_changed", "found": "https://evil.test"})}

        with patch.object(browser_vault_tool, "_eval_js_secret", side_effect=page), \
             patch.object(browser_vault_tool, "_eval_js", return_value={"success": True}), \
             patch.object(browser_vault_tool.time, "sleep"):
            out = browser_vault_tool._read_back("t", [{"index": 1, "value": "x"}], "n", "https://example.com")
        assert out["success"] is False and out["error_type"] == "origin_changed"
        assert "https://evil.test" in out["error"] and len(sent) == 1

    def test_a_focus_check_on_another_origin_is_origin_changed_not_focus_lost(self, store):
        from tools import browser_vault_tool

        sup = self._SessionSup()
        meta, patches = self._per_key_harness(
            store, sup, focus_answers=[{"refused": "origin_changed", "found": "https://evil.test"}],
            verify_answers=[{"landed": 1, "reverted": 0, "missing": []}])
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5]:
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
        assert out["success"] is False and out["error_type"] == "origin_changed"
        assert "https://evil.test" in out["error"] and sup.typed == []

    def test_a_value_reverted_after_the_first_good_read_is_not_a_fill(self, store):
        """The read-back is a claim the page KEPT the value: a framework that accepts it for one
        frame and reverts it on the next commit must fail the fill, not pass on the first sample."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [{"autocomplete": "current-password", "formIndex": 0, "index": 1,
                     "label": "", "name": "pw", "type": "password"}]
        samples = [{"landed": 1, "reverted": 0, "missing": []}]

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        def fake_eval_secret(task_id, expression):
            if "reverted" in expression:
                answer = samples[0]
                samples[0] = {"landed": 0, "reverted": 1, "missing": []}  # reverted from now on
                return {"success": True, "result": json.dumps(answer)}
            return {"success": True, "result": json.dumps({"filled": 1})}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id, with_identifier=False))
        assert out["success"] is False and out["error_type"] == "fill_reverted"

    def test_a_revert_lasting_a_frame_or_two_is_seen(self):
        """The read-back samples; a revert shorter than its sampling gap passes unseen. A framework
        that reverts for a frame or two (20 ms) in every 200 ms must not read as a kept value. The
        clock is simulated: each sample reads the page at the read-back's own sleep schedule."""
        from tools import browser_vault_tool

        clock = {"now": 0.0}
        ms = lambda: round(clock["now"] * 1000)

        def page(_task_id, _expression):
            kept = not 10 <= ms() % 200 < 30  # reverted 10-30 ms into every 200 ms
            return {"success": True, "result": json.dumps(
                {"landed": int(kept), "reverted": int(not kept), "missing": []})}

        def sleep(seconds):
            clock["now"] += seconds

        with patch.object(browser_vault_tool, "_eval_js_secret", side_effect=page), \
             patch.object(browser_vault_tool, "_eval_js", return_value={"success": True}), \
             patch.object(browser_vault_tool.time, "sleep", side_effect=sleep), \
             patch.object(browser_vault_tool.time, "monotonic", side_effect=lambda: clock["now"]):
            out = browser_vault_tool._read_back("t", [{"index": 1, "value": "x"}], "n", "https://example.com")
        assert out["success"] is False and out["error_type"] == "fill_reverted"

    def test_a_value_that_settles_after_a_mask_rewrite_is_a_fill(self, store):
        """The other half of stability: a mask that writes twice reads wrong first, then holds."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [{"autocomplete": "current-password", "formIndex": 0, "index": 1,
                     "label": "", "name": "pw", "type": "password"}]
        reads = []

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        def fake_eval_secret(task_id, expression):
            if "reverted" in expression:
                reads.append(1)
                ok = len(reads) > 1
                return {"success": True, "result": json.dumps(
                    {"landed": int(ok), "reverted": int(not ok), "missing": []})}
            return {"success": True, "result": json.dumps({"filled": 1})}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id, with_identifier=False))
        assert out["success"] is True and out["filled_fields"] == 1

    @pytest.mark.parametrize("failing", ["fill", "read-back"])
    def test_a_transport_error_quoting_the_script_never_carries_the_secret_out(self, store, caplog, failing):
        """Every secret-bearing script (the write AND the read-back, which carries the expected
        values) goes over the supervisor. A transport that raises with the expression in its message
        must not surface it in the tool result or the logs."""
        from tools import browser_vault_tool
        from tools.registry import registry

        meta = _add_login(store, origin="https://example.com")
        controls = [{"autocomplete": "current-password", "formIndex": 0, "index": 1,
                     "label": "", "name": "pw", "type": "password"}]

        class _Sup:  # no insert_text: the JS write path
            def current_page_session(self):
                return "S1"

            def focus_page(self, origin, accept=None):
                return {"ok": True, "url": "https://example.com/login", "session_id": "S1"}

            def evaluate_runtime(self, expression, *, session_id=None, **kwargs):
                if "location.href" in expression:
                    return {"ok": True, "result": "https://example.com/login"}
                if "s3cret-pw" not in expression:
                    return {"ok": True, "result": json.dumps(controls)}
                if ("reverted" in expression) == (failing == "read-back"):
                    raise RuntimeError(f"socket closed while sending {expression}")
                return {"ok": True, "result": json.dumps({"filled": 1})}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_ensure_supervisor", return_value=_Sup()), \
             patch.object(browser_vault_tool, "_page_backend", return_value=None), \
             patch.object(browser_vault_tool, "_bot_desktop_browser_session", return_value=False), \
             patch.object(browser_vault_tool, "_fenced_page_op", lambda tid, fn: fn()), \
             caplog.at_level("DEBUG"):
            raw = registry.dispatch("browser_vault", {"action": "fill", "handle": meta.id}, task_id="t")
        assert json.loads(raw)["success"] is False
        assert "s3cret-pw" not in raw
        assert "s3cret-pw" not in caplog.text

    def test_identifier_falls_back_to_a_single_unlabelled_text_box(self, store):
        """A framework login form can expose a phone box with no autocomplete, name, id, label or
        placeholder — nothing to classify. When the password's form holds exactly one other text
        box, that is the identifier; when it holds several, the fill writes none of them."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [
            {"formIndex": 0, "index": 0, "label": "", "name": "", "type": "text", "autocomplete": ""},
            {"autocomplete": "current-password", "formIndex": 0, "index": 1, "label": "", "name": "pw", "type": "password"},
        ]

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        secret_exprs = []

        def fake_eval_secret(task_id, expression):
            secret_exprs.append(expression)
            if "reverted" in expression:
                return {"success": True, "result": json.dumps(
                    {"landed": expression.count('"index"'), "reverted": 0, "missing": []})}
            if "cleared" in expression:
                return {"success": True, "result": json.dumps({"cleared": 1})}
            return {"success": True, "result": json.dumps({"filled": expression.count('"index"')})}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret):
            raw = browser_vault_tool.browser_vault_fill(meta.id)
        out = json.loads(raw)
        assert out["success"] is True and out["filled_fields"] == 2
        assert '"index": 0' in secret_exprs[0]      # the unlabelled box was included
        assert "user@example.com" in secret_exprs[0]

    @pytest.mark.parametrize("autocomplete", ["one-time-code", "new-password", "off one-time-code"])
    def test_the_identifier_fallback_never_takes_a_box_the_classifier_excludes(self, store, autocomplete):
        """A password step with a code box and no username box: the single other text box is the
        one-time code (or a new-password box), which the login classifier excludes outright. The
        fallback must not undo that and write the identifier over the code."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [
            {"formIndex": 0, "index": 0, "label": "", "name": "", "type": "text", "autocomplete": autocomplete,
             "maxLength": 6},
            {"autocomplete": "current-password", "formIndex": 0, "index": 1, "label": "", "name": "pw", "type": "password"},
        ]

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        secret_exprs = []

        def fake_eval_secret(task_id, expression):
            secret_exprs.append(expression)
            if "reverted" in expression:
                return {"success": True, "result": json.dumps(
                    {"landed": expression.count('"index"'), "reverted": 0, "missing": []})}
            return {"success": True, "result": json.dumps({"filled": expression.count('"index"')})}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
        assert out["success"] is True and out["filled_fields"] == 1, out
        assert any("s3cret-pw" in e for e in secret_exprs)
        assert not any("user@example.com" in e or '"index": 0' in e for e in secret_exprs)

    @pytest.mark.parametrize("box, expected", [
        ({"label": "", "name": "verification_code", "type": "text"}, None),
        ({"label": "Security code", "name": "token", "type": "tel"}, 2),
        ({"label": "Enter your phone number to receive a verification code", "name": "phone", "type": "tel",
          "autocomplete": "tel"}, 0),
    ], ids=["fallback-code-name", "classified-tel-code", "declared-tel-identifier"])
    def test_a_code_box_the_otp_classifier_claims_is_never_the_identifier(self, store, box, expected):
        """A password step with a code box that carries no autocomplete: enter_code's classifier knows it
        by its name or label, so the identifier must not land there (a type=tel box would otherwise be
        classified as a phone identifier and outscore a labelled username box). A box the page declares
        as a login field keeps the identifier whatever its label says."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [
            {"formIndex": 0, "index": 0, "autocomplete": "", "maxLength": 6, **box},
            {"autocomplete": "current-password", "formIndex": 0, "index": 1, "label": "", "name": "pw", "type": "password"},
        ]
        if expected == 2:
            controls.append({"autocomplete": "", "formIndex": 0, "index": 2, "label": "Username", "name": "user",
                             "type": "text"})

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        secret_exprs = []

        def fake_eval_secret(task_id, expression):
            secret_exprs.append(expression)
            if "reverted" in expression:
                return {"success": True, "result": json.dumps(
                    {"landed": expression.count('"index"'), "reverted": 0, "missing": []})}
            return {"success": True, "result": json.dumps({"filled": expression.count('"index"')})}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
        assert out["success"] is True, out
        written = {i for i in (0, 2) if any(f'"index": {i}' in e and "user@example.com" in e for e in secret_exprs)}
        assert written == ({expected} if expected is not None else set()), (written, out)
        assert out["filled_fields"] == (1 if expected is None else 2)

    @pytest.mark.parametrize("form", [0, None], ids=["in-a-form", "formless"])
    def test_the_identifier_stays_in_the_password_form(self, store, form):
        """An unlabelled username box beside the password and a newsletter email box elsewhere: the
        newsletter box is classified (type=email) and the username box is not, but only a box in the
        password's form (formless beside formless) is the identifier, so the fallback takes it."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [
            {"formIndex": form, "index": 0, "label": "", "name": "", "type": "text", "autocomplete": ""},
            {"autocomplete": "current-password", "formIndex": form, "index": 1, "label": "", "name": "pw",
             "type": "password"},
            {"autocomplete": "", "formIndex": 1, "index": 2, "label": "Get our newsletter", "name": "news",
             "type": "email"},
        ]

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        secret_exprs = []

        def fake_eval_secret(task_id, expression):
            secret_exprs.append(expression)
            if "reverted" in expression:
                return {"success": True, "result": json.dumps(
                    {"landed": expression.count('"index"'), "reverted": 0, "missing": []})}
            return {"success": True, "result": json.dumps({"filled": expression.count('"index"')})}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
        assert out["success"] is True and out["filled_fields"] == 2, out
        assert not any('"index": 2' in e for e in secret_exprs)
        assert any('"index": 0' in e and "user@example.com" in e for e in secret_exprs)

    @pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
    @pytest.mark.parametrize("box", [{"label": "", "name": ""}, {"label": "Login", "name": "login"}],
                             ids=["unlabelled-fallback", "classified-username"])
    def test_a_phone_in_a_masked_box_reads_back_as_a_phone(self, store, box):
        """A saved phone number goes into the box beside the password (unlabelled: the fallback; or
        labelled "Login": classified as a username), whose mask shows it as "+48 600 100 200". The
        real read-back script (run in node) accepts that only for a phone (tel), so the fill must
        carry the login's identifier type, not the box's guess or ``username``."""
        from tests.agent.test_vault_fill_scripts import NONCE, _run
        from tools import browser_vault_tool

        meta = store.add_item(kind="login", label="Phone login", origin="https://example.com",
                              secret={"identifier_type": "phone", "identifier": "+48600100200", "password": "s3cret-pw"})
        controls = [
            {"formIndex": 0, "index": 0, "type": "text", "autocomplete": "", **box},
            {"autocomplete": "current-password", "formIndex": 0, "index": 1, "label": "", "name": "pw", "type": "password"},
        ]
        page = ('stamp(add(document, "input", { type: "text", value: "+48 600 100 200" }), 0);'
                'stamp(add(document, "input", { type: "password", value: "s3cret-pw" }), 1);')

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        def fake_eval_secret(task_id, expression):
            if "reverted" in expression:
                return {"success": True, "result": json.dumps(_run(page, expression))}
            return {"success": True, "result": json.dumps({"filled": expression.count('"index"')})}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool.secrets, "token_hex", return_value=NONCE), \
             patch.object(browser_vault_tool, "_FILL_VERIFY_STABLE_S", 0), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
        assert out["success"] is True and out["filled_fields"] == 2, out

    @pytest.mark.parametrize("boxes, filled", [
        ([{"autocomplete": "email", "formIndex": 0, "index": 0, "label": "", "name": "email", "type": "email"}], True),
        ([{"autocomplete": "", "formIndex": 0, "index": i, "label": "", "name": "", "type": "text"} for i in (0, 2)],
         False),
    ], ids=["identifier-filled", "identifier-skipped"])
    def test_the_result_says_whether_the_identifier_was_filled(self, store, boxes, filled):
        """Two unlabelled boxes beside the password are ambiguous, so the fill skips the identifier.
        The model must then type it itself: the result says so, and ``next`` asks for it instead of
        telling the model to submit a form with an empty username."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = boxes + [{"autocomplete": "current-password", "formIndex": 0, "index": 1, "label": "",
                             "name": "pw", "type": "password"}]

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        def fake_eval_secret(task_id, expression):
            if "reverted" in expression:
                return {"success": True, "result": json.dumps(
                    {"landed": expression.count('"index"'), "reverted": 0, "missing": []})}
            return {"success": True, "result": json.dumps({"filled": expression.count('"index"')})}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
        assert out["success"] is True and out["identifier_filled"] is filled, out
        assert out["filled_fields"] == (2 if filled else 1)
        asks = "type the identifier" in out["next"].lower()
        assert asks is not filled, out["next"]
        assert "user@example.com" not in out["next"]

    def test_an_unlabelled_identifier_box_is_typed_not_written_by_js(self, store):
        """The fallback's box is unclassified, but it is a text field: with a working supervisor it
        is typed (trusted input), not written by the JS path a controlled form re-renders empty."""
        from tools import browser_vault_tool

        sup = self._SessionSup()
        meta, patches = self._per_key_harness(
            store, sup, focus_answers=[lambda _s, e: {"focused": int(re.search(r'"index": (\d+)', e).group(1))}],
            verify_answers=[{"landed": 1, "reverted": 0, "missing": []}, {"landed": 2, "reverted": 0, "missing": []}])
        controls = [{"formIndex": 0, "index": 0, "label": "", "name": "", "type": "text", "autocomplete": ""},
                    {"autocomplete": "current-password", "formIndex": 0, "index": 1, "label": "", "name": "pw",
                     "type": "password"}]

        def fake_eval(_task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        with patches[0], patches[2], patches[3], patches[4], patches[5], \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval):
            out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
        assert out["success"] is True, out
        assert [t for t, _ in sup.typed] == ["user@example.com"]  # the password goes by the JS write

    def test_fill_writes_the_identifier_by_default(self, store):
        """A login fill covers both fields of a login. The identifier is typed as trusted input (the
        password goes by the guarded JS write): a normal input tool writes the value into the DOM without the
        framework accepting it, and a controlled form then re-renders the field empty."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [
            {"autocomplete": "email", "formIndex": 0, "index": 0, "label": "", "name": "email", "type": "email"},
            {"autocomplete": "current-password", "formIndex": 0, "index": 1, "label": "", "name": "pw", "type": "password"},
        ]
        typed, secret_exprs = [], []

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        def fake_eval_secret(task_id, expression):
            secret_exprs.append(expression)
            if "ok: true" in expression:  # the in-page origin assert (build_origin_check_js)
                return {"success": True, "result": json.dumps({"ok": True})}
            if 'refused: "focus_lost"' in expression:
                match = re.search(r'"index":\s*(\d+)', expression)
                index = int(match.group(1)) if match else -1
                return {"success": True, "result": json.dumps({"focused": index})}
            if "reverted" in expression:
                return {"success": True, "result": json.dumps(
                    {"landed": expression.count('"index"'), "reverted": 0, "missing": []})}
            if "cleared" in expression:
                return {"success": True, "result": json.dumps({"cleared": 1})}
            return {"success": True, "result": json.dumps({"filled": expression.count('"index"')})}

        class _Sup:
            def current_page_session(self):
                return "S1"

            def insert_text(self, text, **kwargs):
                typed.append(text)
                return {"ok": True}

            def focus_page(self, origin, accept=None):
                return {"ok": True, "url": "https://example.com/login", "session_id": "S1"}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret), \
             patch.object(browser_vault_tool, "_ensure_supervisor", return_value=_Sup()), \
             patch.object(browser_vault_tool, "_page_backend", return_value=None):
            raw = browser_vault_tool.browser_vault_fill(meta.id)
        out = json.loads(raw)
        assert out["success"] is True
        assert typed == ["user@example.com"]
        assert any("s3cret-pw" in e and "filled }" in e for e in secret_exprs)
        assert out["filled_fields"] == 2
        assert "s3cret-pw" not in raw

    def test_a_masked_field_is_retyped_key_by_key(self, store):
        """A bulk insert loses characters in a masked field (a phone number, a date). The fill reads
        the mismatch, clears the field, retypes it one character at a time, and only then reports
        success — the value that survives is the value that was verified."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [_EMAIL_BOX]  # an identifier step: the identifier is the only typed value
        typed = []
        verifies = []

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        def fake_eval_secret(task_id, expression):
            if "ok: true" in expression:  # the in-page origin assert (build_origin_check_js)
                return {"success": True, "result": json.dumps({"ok": True})}
            if 'refused: "focus_lost"' in expression:
                return {"success": True, "result": json.dumps({"focused": 1})}
            if "reverted" in expression:
                verifies.append(expression)
                first = len(verifies) == 1
                return {"success": True, "result": json.dumps(
                    {"landed": 0, "reverted": 1, "missing": []} if first
                    else {"landed": 1, "reverted": 0, "missing": []})}
            if "cleared" in expression:
                return {"success": True, "result": json.dumps({"cleared": 1})}
            return {"success": True, "result": json.dumps({"filled": 1})}

        class _Sup:
            def current_page_session(self):
                return "S1"

            def insert_text(self, text, **kwargs):
                typed.append(text)
                return {"ok": True}

            def focus_page(self, origin, accept=None):
                return {"ok": True, "url": "https://example.com/login", "session_id": "S1"}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret), \
             patch.object(browser_vault_tool, "_ensure_supervisor", return_value=_Sup()), \
             patch.object(browser_vault_tool, "_page_backend", return_value=None):
            raw = browser_vault_tool.browser_vault_fill(meta.id)
        out = json.loads(raw)
        assert out["success"] is True
        assert typed[0] == "user@example.com"              # the bulk insert
        assert typed[1:] == list("user@example.com")       # the retype, one key at a time
        assert out["filled_fields"] == 1

    def test_fill_toctou_navigation_writes_nothing(self, store):
        """P1-2 schedule regression: inspection passes on the allowed origin,
        the page navigates before the fill script runs, the in-script origin
        assert refuses, and zero credential bytes are written."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [
            {"autocomplete": "current-password", "formIndex": 0, "index": 0, "label": "", "name": "pw", "type": "password"},
        ]

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                # Pre-check sees the allowed origin.
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        def fake_eval_secret(task_id, expression):
            # The evaluated script itself must carry the origin assert.
            assert "window.location.origin" in expression
            assert '"https://example.com"' in expression
            # Simulate the page having navigated cross-origin by the time
            # the fill script executes: the script's own assert fires.
            return {
                "success": True,
                "result": json.dumps(
                    {"refused": "origin_changed", "found": "https://evil.com"}
                ),
            }

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret):
            raw = browser_vault_tool.browser_vault_fill(meta.id)
        out = json.loads(raw)
        assert out["success"] is False
        assert out["error_type"] == "origin_changed"
        assert out.get("filled_fields", 0) == 0
        assert "s3cret-pw" not in raw

    def test_secret_eval_fails_closed_without_supervisor(self, store):
        """P1-1: the secret-bearing eval NEVER falls back to the argv path."""
        from tools import browser_vault_tool

        meta = _add_login(store, origin="https://example.com")
        controls = [
            {"autocomplete": "current-password", "formIndex": 0, "index": 0, "label": "", "name": "pw", "type": "password"},
        ]

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        # No supervisor registered and the task's session exposes no CDP endpoint → the fill refuses.
        # There is no other path the password could take (argv, a subprocess eval): nothing is attached
        # and nothing evaluates the secret-bearing script.
        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch("browser.session.session_for_task", return_value={}), \
             patch("browser.supervisor.SUPERVISOR_REGISTRY") as reg:
            reg.get.return_value = None
            raw = browser_vault_tool.browser_vault_fill(meta.id)
        out = json.loads(raw)
        assert out["success"] is False
        assert out["error_type"] == "supervisor_required"
        reg.get_or_start.assert_not_called()
        assert "s3cret-pw" not in json.dumps([str(c) for c in reg.mock_calls]) and "s3cret-pw" not in raw


    def test_vault_canary_redacted_from_browser_cdp_results(self, store):
        """P1-1 regression: a filled, non-token-shaped canary password must be
        unrecoverable through a model-facing browser_cdp-style result."""
        from agent import redact
        from agent.redact import redact_sensitive_text
        from tools import browser_vault_tool
        from tools.browser_cdp_tool import _redact_cdp_output

        canary = "plain sentence nobody would flag 7"
        meta = _add_login(store, origin="https://example.com", password=canary)
        controls = [
            {"autocomplete": "current-password", "formIndex": 0, "index": 0, "label": "", "name": "pw", "type": "password"},
        ]

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            return {"success": True, "result": json.dumps(controls)}

        def fake_eval_secret(task_id, expression):
            if "reverted" in expression:  # read-back pass (build_fill_verify_js)
                return {"success": True, "result": json.dumps({"landed": 1, "reverted": 0, "missing": []})}
            return {"success": True, "result": json.dumps({"filled": 1})}

        try:
            with patch("agent.vault_store.get_vault_store", return_value=store), \
                 patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
                 patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret):
                out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
            assert out["success"] is True

            # Simulate a browser_cdp Runtime.evaluate sibling read echoing
            # the canary back (e.g. reading the input's value from the DOM).
            cdp_result = {
                "result": {"type": "string", "value": canary},
                "description": f"input value is {canary}",
            }
            scrubbed = _redact_cdp_output(cdp_result)
            assert canary not in json.dumps(scrubbed)
            assert "«redacted-vault-secret»" in json.dumps(scrubbed, ensure_ascii=False)

            # And the generic browser-result scrub catches it too, even with
            # user-level redaction preferences irrelevant (unconditional).
            assert canary not in redact_sensitive_text(f"page text: {canary}")
        finally:
            redact.clear_vault_redaction_values()

    def test_payment_fill_requires_confirmation_then_fills_card_fields(self, store):
        """A card is written only after the user confirms (a prompt injection reaching a checkout must not be
        able to spend); the secret eval then targets the classified card controls and the result carries
        the field tokens but never a value."""
        from tools import browser_vault_tool
        from agent import redact

        meta = store.add_item(kind="payment", label="Visa", origin="https://shop.test", secret=_CARD)
        controls = [
            {"autocomplete": "cc-number", "index": 0, "type": "text"},
            {"label": "Expiry (MM/YY)", "index": 1, "type": "text"},
            {"label": "CVC", "index": 2, "type": "text"},
            {"autocomplete": "email", "index": 3, "type": "email"},
        ]

        def fake_eval(task_id, expression):
            if "location.href" in expression:
                return {"success": True, "result": "https://shop.test/checkout"}
            return {"success": True, "result": json.dumps(controls)}

        secret_exprs = []

        def fake_eval_secret(task_id, expression):
            secret_exprs.append(expression)
            if "reverted" in expression:  # read-back pass
                return {"success": True, "result": json.dumps({"landed": 3, "reverted": 0, "missing": []})}
            return {"success": True, "result": json.dumps({"filled": 3})}

        try:
            with patch("agent.vault_store.get_vault_store", return_value=store), \
                 patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
                 patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret), \
                 patch("approval.prompt.request_elicitation_consent", return_value="decline"):
                declined = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
            assert declined["success"] is False and declined["error_type"] == "payment_declined"
            assert secret_exprs == []

            with patch("agent.vault_store.get_vault_store", return_value=store), \
                 patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
                 patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_eval_secret), \
                 patch("approval.prompt.request_elicitation_consent", return_value="accept"):
                raw = browser_vault_tool.browser_vault_fill(meta.id)
            out = json.loads(raw)
            assert out["success"] is True and out["fields"] == ["cc-csc", "cc-exp", "cc-number"]
            assert _CARD["card_number"] not in raw and _CARD["cvc"] not in raw
            # the fill, then the read-back that proves the page kept it
            assert _CARD["card_number"] in secret_exprs[0] and "07/29" in secret_exprs[0]
            assert secret_exprs[1:] and all("reverted" in e for e in secret_exprs[1:])
            assert '"index": 3' not in secret_exprs[0]  # the email box is never a card target
            assert _CARD["card_number"] not in redact.redact_sensitive_text(f"dom says {_CARD['card_number']}")
        finally:
            redact.clear_vault_redaction_values()


class TestVaultHardening:
    """Read-deny, backup perms-tightening, canonical dir securing.

    Mirrors the browser-profile snapshot hardening (f1d05c): the vault dir
    holds key + ciphertext side by side, so it gets the same treatment.
    """

    def test_read_block_vault_dir_and_contents(self, tmp_path, monkeypatch):
        import agent.file_safety as fs

        home = tmp_path / "hermes_home"
        vault = home / "vault"
        vault.mkdir(parents=True)
        (vault / "vault.key").write_text("k", encoding="utf-8")
        (vault / "vault.json.enc").write_text("blob", encoding="utf-8")
        monkeypatch.setattr(fs, "_hermes_home_path", lambda: home)

        for target in (vault, vault / "vault.key", vault / "vault.json.enc"):
            err = fs.get_read_block_error(str(target))
            assert err is not None, f"expected read deny for {target}"

    def test_read_block_leaves_sibling_dirs_alone(self, tmp_path, monkeypatch):
        import agent.file_safety as fs

        home = tmp_path / "hermes_home"
        other = home / "vaults-notes"
        other.mkdir(parents=True)
        f = other / "notes.txt"
        f.write_text("hi", encoding="utf-8")
        monkeypatch.setattr(fs, "_hermes_home_path", lambda: home)
        assert fs.get_read_block_error(str(f)) is None

    def test_backup_secret_names_include_vault_files(self):
        from hermes_cli.backup import _SECRET_FILE_NAMES

        assert "vault.key" in _SECRET_FILE_NAMES
        assert "vault.json.enc" in _SECRET_FILE_NAMES

    def test_vault_dir_is_owner_only(self, store, tmp_path):
        old_umask = os.umask(0o022)
        try:
            _add_login(store)
        finally:
            os.umask(old_umask)
        mode = stat.S_IMODE(os.stat(tmp_path / "vault").st_mode)
        assert not mode & 0o077, oct(mode)




def test_every_registered_tool_schema_declares_openai_style_parameters():
    """The registry emits ``parameters`` (OpenAI function shape) and every provider adapter converts from
    it; a schema that spells it ``input_schema`` (Anthropic shape) ships with NO parameters, so the model is
    told the tool takes nothing and calls browser_vault_fill without a handle."""
    import tools.schemas
    from tools.registry import registry

    missing = [entry.name for entry in registry.get_all_entries()
               if "parameters" not in entry.schema or "input_schema" in entry.schema]
    assert not missing, missing


class TestSaveLoginPrompt:
    """browser_vault_save_login: the surface prompt supplies the login, the tool stores it bound to the page
    origin and fills. The password must never come back in the tool result."""

    def test_saves_to_page_origin_and_never_echoes_the_password(self, store, monkeypatch):
        from agent.vault_backends import unlock as unlock_mod
        from tools import browser_vault_tool

        seen = {}

        def prompt(origin, site):
            seen["origin"], seen["site"] = origin, site
            return {"identifier": "tek@acme.test", "password": "hunter2-very-secret"}

        unlock_mod.set_save_login_prompt_callback(prompt)
        monkeypatch.setattr(browser_vault_tool, "_current_page_origin", lambda task_id: "https://acme.test")
        monkeypatch.setattr(browser_vault_tool, "browser_vault_fill",
                            lambda handle, task_id=None: json.dumps({"success": True, "filled_fields": 1}))
        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch("agent.vault_backends.unlock.can_prompt_here", return_value=True):
            out = json.loads(browser_vault_tool.browser_vault_save_login(task_id="t1"))
        unlock_mod.set_save_login_prompt_callback(None)

        assert out["success"] is True and out["identifier"] == "tek@acme.test"
        assert "hunter2" not in json.dumps(out)
        assert seen == {"origin": "https://acme.test", "site": "acme.test"}
        [meta] = store.list_items()
        assert meta.origin == "https://acme.test" and meta.identifier == "tek@acme.test"

    @pytest.mark.parametrize("fill", [
        {"success": True, "filled_fields": 2, "identifier_filled": True, "next": "Submit."},
        {"success": True, "filled_fields": 1, "identifier_filled": False,
         "next": "Type the identifier into the username field if the form has one, then submit."},
        {"success": False, "error_type": "focus_lost", "filled_fields": 0, "error": "focus moved"},
    ], ids=["filled", "identifier-skipped", "not-filled"])
    def test_next_follows_the_fill(self, store, monkeypatch, fill):
        """The fill knows whether it typed the identifier: a model told to type it again would write it a
        second time into a field the vault just filled, and one told only to submit would leave a skipped
        username empty. A failed fill says the login is saved and how to retry."""
        from agent.vault_backends import unlock as unlock_mod
        from tools import browser_vault_tool

        unlock_mod.set_save_login_prompt_callback(lambda origin, site: {"identifier": "tek@acme.test", "password": "pw-x"})
        monkeypatch.setattr(browser_vault_tool, "_current_page_origin", lambda task_id: "https://acme.test")
        monkeypatch.setattr(browser_vault_tool, "browser_vault_fill", lambda handle, task_id=None: json.dumps(fill))
        try:
            with patch("agent.vault_store.get_vault_store", return_value=store), \
                 patch("agent.vault_backends.unlock.can_prompt_here", return_value=True):
                out = json.loads(browser_vault_tool.browser_vault_save_login(task_id="t1"))
        finally:
            unlock_mod.set_save_login_prompt_callback(None)
        assert out["success"] is True and out["fill"] == fill
        if fill["success"]:
            assert out["next"] == fill["next"]
        else:
            assert "saved" in out["next"] and "handle" in out["next"] and "action=fill" in out["next"]
            assert "Type the identifier" not in out["next"]

    def test_declined_or_headless_stores_nothing(self, store, monkeypatch):
        from agent.vault_backends import unlock as unlock_mod
        from tools import browser_vault_tool

        monkeypatch.setattr(browser_vault_tool, "_current_page_origin", lambda task_id: "https://acme.test")
        with patch("agent.vault_store.get_vault_store", return_value=store):
            unlock_mod.set_save_login_prompt_callback(lambda origin, site: None)
            with patch("agent.vault_backends.unlock.can_prompt_here", return_value=True):
                declined = json.loads(browser_vault_tool.browser_vault_save_login())
            with patch("agent.vault_backends.unlock.can_prompt_here", return_value=False):
                headless = json.loads(browser_vault_tool.browser_vault_save_login())
            unlock_mod.set_save_login_prompt_callback(None)
        assert declined["error_type"] == "save_declined"
        assert headless["error_type"] == "prompt_unavailable"
        assert store.list_items() == []


class TestManagerAutoDetection:
    def test_installed_manager_is_a_source_without_config_and_config_can_opt_out(self):
        from agent.vault_backends import base

        with patch.object(base, "is_installed", return_value=True):
            with patch.object(base, "_cfg", return_value={}):
                assert {b.name for b in base.enabled_backends()} == {"local", "onepassword", "bitwarden"}
            with patch.object(base, "_cfg", return_value={"bitwarden": {"enabled": False}}):
                assert {b.name for b in base.enabled_backends()} == {"local", "onepassword"}
        with patch.object(base, "is_installed", return_value=False), patch.object(base, "_cfg", return_value={}):
            assert [b.name for b in base.enabled_backends()] == ["local"]


def test_every_vault_tool_is_in_the_browser_toolset():
    """toolsets.py is a hand-maintained list; a tool registered here but missing there is invisible to the model
    (live: browser_vault_save_login was registered, tested, and never offered)."""
    from tools import toolsets
    from tools import browser_vault_tool
    from tools.registry import registry

    registered = {e.name for e in registry.get_all_entries() if e.name.startswith("browser_vault_")}
    assert registered <= set(toolsets.TOOLSETS["browser"]["tools"]), registered - set(toolsets.TOOLSETS["browser"]["tools"])


class TestTwoFactor:
    def test_totp_matches_rfc6238_vector_and_seed_normalisation(self):
        from agent.vault_store import VaultError, normalize_otp_secret, totp_now

        seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890"
        assert totp_now(seed, digits=8, at=59) == "94287082"
        assert totp_now(seed, at=1111111109) == "081804"
        assert normalize_otp_secret("otpauth://totp/GitHub:tek?secret=jbsw y3dp ehpk3pxp&issuer=GitHub") == "JBSWY3DPEHPK3PXP"
        with pytest.raises(VaultError):
            normalize_otp_secret("not base32!")
        # Non-default otpauth parameters are kept and honoured (RFC 6238 SHA-256 / 8-digit vector at T=59).
        stored = normalize_otp_secret(f"otpauth://totp/x?secret={'GEZDGNBVGY3TQOJQ' * 2}&digits=8&period=30&algorithm=SHA256")
        assert stored.endswith("|8|30|SHA256")
        sha256_seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"  # "1234567890" * 3.2 -> RFC 32-byte seed
        assert totp_now(sha256_seed + "|8|30|SHA256", at=59) == "46119246"
        assert totp_now("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ|6|60|SHA1", at=119) == totp_now("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", period=60, at=119)
        with pytest.raises(VaultError):
            normalize_otp_secret("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1")

    def test_saved_authenticator_key_mints_codes_without_asking(self, store, monkeypatch):
        """The whole point: with a seed on the login, enter_code never prompts and the code never comes back."""
        from agent.vault_backends import unlock as unlock_mod
        from tools import browser_vault_tool

        meta = store.add_item("login", "gh", {"identifier_type": "username", "identifier": "tek", "password": "pw",
                                              "otp_secret": "JBSWY3DPEHPK3PXP"}, origin="https://github.com")
        assert store.get_meta(meta.id).has_otp is True
        asked = []
        unlock_mod.set_code_prompt_callback(lambda site, hint: asked.append(site) or "000000")
        controls = [{"index": 0, "type": "text", "name": "otp", "label": "Authentication code", "autocomplete": "one-time-code"}]
        seen = {}

        def fake_eval(task_id, expr):
            return {"success": True, "result": json.dumps(controls) if "querySelectorAll" in expr else "https://github.com/sessions/two-factor"}

        def fake_secret(task_id, expr):
            seen["expr"] = expr
            if "reverted" in expr:  # read-back pass (build_fill_verify_js)
                return {"success": True, "result": json.dumps({"landed": 1, "reverted": 0, "missing": []})}
            return {"success": True, "result": json.dumps({"filled": 1})}

        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_secret):
            raw = browser_vault_tool.browser_vault_enter_code(meta.id, task_id="t")
        unlock_mod.set_code_prompt_callback(None)
        out = json.loads(raw)
        assert out["success"] and out["source"] == "local" and asked == []
        code = re.search(r'"value": "(\d{6})"', seen["expr"]).group(1)
        assert code not in raw  # the code went to the page, not to the model

    @pytest.mark.parametrize("path", ["enter_code", "fill_not_written"])
    def test_no_inspection_stamp_is_left_on_the_page(self, store, path):
        """The fill script leaves its stamps for a read-back. enter_code has no read-back, and a fill no
        field accepted stops before it: both must still remove the stamps, or a later model-driven
        read can address the very control the vault targeted."""
        from agent.vault_backends import unlock as unlock_mod
        from tools import browser_vault_tool

        page = {"stamped": False}
        if path == "enter_code":
            controls = [{"index": 0, "type": "text", "name": "otp", "label": "Code", "autocomplete": "one-time-code"}]
        else:
            controls = [{"autocomplete": "current-password", "formIndex": 0, "index": 1, "label": "", "name": "pw",
                         "type": "password"}]

        def run(expression):
            if 'setAttribute("data-hermes-vault-slot-"' in expression:
                page["stamped"] = True
                return {"success": True, "result": json.dumps(controls)}
            if "removeAttribute(slot)" in expression and "unstamped" in expression:
                page["stamped"] = False
                return {"success": True, "result": {"unstamped": True}}
            if "location.href" in expression:
                return {"success": True, "result": "https://example.com/login"}
            if "filled }" in expression:
                return {"success": True, "result": {"filled": 1 if path == "enter_code" else 0}}
            return {"success": True, "result": False}

        meta = _add_login(store, origin="https://example.com")
        unlock_mod.set_code_prompt_callback(lambda site, hint: "246810")
        try:
            with patch("agent.vault_store.get_vault_store", return_value=store), \
                 patch("agent.vault_backends.unlock.can_prompt_here", return_value=True), \
                 patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None), \
                 patch.object(browser_vault_tool, "_eval_js", side_effect=lambda t, e: run(e)), \
                 patch.object(browser_vault_tool, "_eval_js_secret", side_effect=lambda t, e: run(e)):
                if path == "enter_code":
                    out = json.loads(browser_vault_tool.browser_vault_enter_code(task_id="t"))
                else:
                    out = json.loads(browser_vault_tool.browser_vault_fill(meta.id, task_id="t"))
        finally:
            unlock_mod.set_code_prompt_callback(None)
        assert out["success"] is (path == "enter_code"), out
        if path == "fill_not_written":
            assert out["error_type"] == "fill_not_written"
        assert page["stamped"] is False

    def test_without_a_key_the_user_is_asked_and_split_boxes_get_one_digit_each(self, store):
        from agent.vault_backends import unlock as unlock_mod
        from tools import browser_vault_tool

        unlock_mod.set_code_prompt_callback(lambda site, hint: "246 810")
        boxes = [{"index": i, "type": "tel", "name": f"digit{i}", "label": "", "autocomplete": "one-time-code",
                  "formIndex": 0, "maxLength": 1} for i in range(6)]
        seen = {}
        fake_eval = lambda t, e: {"success": True, "result": json.dumps(boxes) if "querySelectorAll" in e else "https://acme.test/2fa"}

        def fake_secret(t, e):
            seen["expr"] = e
            return {"success": True, "result": json.dumps({"filled": 6})}

        with patch("agent.vault_backends.unlock.can_prompt_here", return_value=True), \
             patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=fake_secret):
            out = json.loads(browser_vault_tool.browser_vault_enter_code(task_id="t"))
            unlock_mod.set_code_prompt_callback(lambda site, hint: "")
            declined = json.loads(browser_vault_tool.browser_vault_enter_code(task_id="t"))
        unlock_mod.set_code_prompt_callback(None)
        assert out["success"] and out["source"] == "user" and out["filled_fields"] == 6
        assert re.findall(r'"value": "(\d)"', seen["expr"]) == list("246810")
        assert declined["error_type"] == "code_declined"

    def test_the_code_goes_to_the_session_its_field_was_found_on(self, store):
        """enter_code pins the page session like a password fill: when another tool moves the
        supervisor between the inspection and the write, the code is not typed into the new page."""
        from agent.vault_backends import unlock as unlock_mod
        from tools import browser_vault_tool

        controls = [{"index": 0, "type": "text", "name": "otp", "label": "Code", "autocomplete": "one-time-code"}]
        sup = TestBrowserVaultTools._RecordingSup(controls)
        inspect = sup.evaluate_runtime

        def retarget_after_inspection(expression, **kw):
            out = inspect(expression, **kw)
            if 'setAttribute("data-hermes-vault-slot-" + nonce' in expression:
                sup.sid = "S2"  # e.g. focus_page from a concurrent browser call
            return out

        sup.evaluate_runtime = retarget_after_inspection
        unlock_mod.set_code_prompt_callback(lambda site, hint: "246810")
        try:
            with patch("agent.vault_backends.unlock.can_prompt_here", return_value=True), \
                 patch.object(browser_vault_tool, "_ensure_supervisor", return_value=sup), \
                 patch.object(browser_vault_tool, "_page_backend", return_value=None), \
                 patch.object(browser_vault_tool, "_bot_desktop_browser_session", return_value=False):
                out = json.loads(browser_vault_tool.browser_vault_enter_code(task_id="t"))
        finally:
            unlock_mod.set_code_prompt_callback(None)
        assert out["success"] is False
        writes = [sid for expr, sid in sup.sent if "246810" in expr]
        assert writes == ["S1"]

    def test_a_reconnecting_supervisor_refuses_the_code(self, store):
        """enter_code with no page session to pin refuses before the inspection and before anyone is
        asked for a code: an unpinned write would follow whichever tab the reconnect lands on."""
        from agent.vault_backends import unlock as unlock_mod
        from tools import browser_vault_tool

        controls = [{"index": 0, "type": "text", "name": "otp", "label": "Code", "autocomplete": "one-time-code"}]
        sup = TestBrowserVaultTools._RecordingSup(controls, sid=None)
        asked = []
        unlock_mod.set_code_prompt_callback(lambda site, hint: asked.append(site) or "246810")
        try:
            with patch("agent.vault_backends.unlock.can_prompt_here", return_value=True), \
                 patch.object(browser_vault_tool, "_ensure_supervisor", return_value=sup), \
                 patch.object(browser_vault_tool, "_page_backend", return_value=None), \
                 patch.object(browser_vault_tool, "_bot_desktop_browser_session", return_value=False), \
                 patch.object(browser_vault_tool, "_current_page_origin", return_value="https://acme.test"):
                out = json.loads(browser_vault_tool.browser_vault_enter_code(task_id="t"))
        finally:
            unlock_mod.set_code_prompt_callback(None)
        assert out["success"] is False and out["error_type"] == "supervisor_required"
        assert sup.sent == [] and asked == []

    @pytest.mark.parametrize("with_handle", [True, False])
    def test_a_reconnect_after_the_origin_check_does_not_move_the_code(self, store, with_handle):
        """The code's origin was checked on S1 (a saved login's bound-origin check, or the current
        page read). When the supervisor moves to S2 before the code is entered, enter_code is
        refused on the checked session: nothing reaches S2 and nobody is asked for a code."""
        from agent.vault_backends import unlock as unlock_mod
        from tools import browser_vault_tool

        handle = ""
        if with_handle:
            handle = store.add_item("login", "ex", {"identifier_type": "username", "identifier": "u", "password": "pw",
                                                    "otp_secret": "JBSWY3DPEHPK3PXP"}, origin="https://example.com").id
        controls = [{"index": 0, "type": "text", "name": "otp", "label": "Code", "autocomplete": "one-time-code"}]
        sup = TestBrowserVaultTools._RecordingSup(controls)
        check = "_bound_page_origin" if with_handle else "_current_page_check"
        checked = getattr(browser_vault_tool, check)

        def checked_then_reconnected(*args, **kwargs):
            out = checked(*args, **kwargs)
            sup.sid = "S2"
            return out

        asked = []
        unlock_mod.set_code_prompt_callback(lambda site, hint: asked.append(site) or "246810")
        try:
            with patch("agent.vault_store.get_vault_store", return_value=store), \
                 patch("agent.vault_backends.unlock.can_prompt_here", return_value=True), \
                 patch.object(browser_vault_tool, "_ensure_supervisor", return_value=sup), \
                 patch.object(browser_vault_tool, "_page_backend", return_value=None), \
                 patch.object(browser_vault_tool, "_bot_desktop_browser_session", return_value=False), \
                 patch.object(browser_vault_tool, check, side_effect=checked_then_reconnected):
                out = json.loads(browser_vault_tool.browser_vault_enter_code(handle, task_id="t"))
        finally:
            unlock_mod.set_code_prompt_callback(None)
        assert out["success"] is False and out["error_type"] == "supervisor_required"
        assert [sid for _expr, sid in sup.sent if sid != "S1"] == [] and asked == []
        assert [e for e, _sid in sup.sent if "location.href" not in e] == []

    def test_several_code_like_inputs_that_are_not_a_digit_widget_get_one_field(self):
        """Reviewer case: a page with 4+ code-ish inputs (promo code, zip code, a real OTP box...) must never
        get a digit sprayed across them. Only an unmistakable maxlength=1 same-form adjacent group splits."""
        from agent.vault_login_classifier import ClassifiedLoginControl, LoginControl, build_otp_fills

        def ctl(i, form=0, maxlen=None, score=70):
            return ClassifiedLoginControl(LoginControl("", form, i, "", f"code{i}", "text", maxlen), score, "one-time-code")

        scattered = [ctl(0), ctl(3), ctl(7), ctl(9, form=1), ctl(12, score=100)]
        assert build_otp_fills(scattered, "246810") == [{"index": 12, "token": "one-time-code", "value": "246810"}]
        # maxlength=1 but different forms / non-adjacent: still one field
        assert len(build_otp_fills([ctl(i, form=i % 2, maxlen=1) for i in range(6)], "246810")) == 1
        assert len(build_otp_fills([ctl(i * 2, maxlen=1) for i in range(6)], "246810")) == 1
        # five boxes for a six-digit code: one field
        assert len(build_otp_fills([ctl(i, maxlen=1) for i in range(5)], "246810")) == 1
        # the real widget
        assert [f["value"] for f in build_otp_fills([ctl(i + 4, maxlen=1) for i in range(6)], "246810")] == list("246810")

    def test_no_code_field_points_at_passkey_or_device_approval(self):
        from tools import browser_vault_tool

        fake_eval = lambda t, e: {"success": True, "result": json.dumps([{"index": 0, "type": "text", "name": "q", "label": "Search", "autocomplete": ""}]) if "querySelectorAll" in e else "https://acme.test/approve"}
        with patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=fake_eval):
            out = json.loads(browser_vault_tool.browser_vault_enter_code(task_id="t"))
        assert out["error_type"] == "no_code_field"


class TestExplicitCodeMode:
    """code + expected_origin: Hermes supplies the code it obtained through its own
    authorized mail workflow; no TOTP lookup, no interactive prompt (Telegram-shaped
    sessions have neither)."""

    OTP_PAGE = "https://c818518.easybill.de/login"
    PAGE_ORIGIN = "https://c818518.easybill.de"

    def test_valid_supplied_code_fills_without_totp_or_prompt(self):
        from tools import browser_vault_tool

        controls = [{"index": 0, "type": "text", "name": "otp", "label": "Code",
                     "autocomplete": "one-time-code"}]
        seen = {}
        with patch("agent.vault_backends.unlock.can_prompt_here", return_value=False), \
             patch("agent.vault_backends.unlock.get_code_prompt_callback", return_value=None), \
             patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=lambda t, e: {"success": True, "result": json.dumps(controls) if "querySelectorAll" in e else self.OTP_PAGE}), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=lambda t, e: seen.update(expr=e) or {"success": True, "result": json.dumps({"filled": 1})}):
            raw = browser_vault_tool.browser_vault_enter_code(
                task_id="t", code="042172", expected_origin=self.PAGE_ORIGIN
            )
        out = json.loads(raw)
        assert out["success"] and out["source"] == "supplied" and out["filled_fields"] == 1
        assert "042172" not in raw  # the code never echoes back
        assert '042172' in seen["expr"]  # but it did reach the page fill

    def test_leading_zeros_alphanumerics_and_hyphens_preserved(self):
        from tools import browser_vault_tool

        controls = [{"index": 0, "type": "text", "name": "otp", "label": "Code",
                     "autocomplete": "one-time-code"}]
        for supplied, want in (("0a7Z9", '"value": "0a7Z9"'), ("123-456", '"value": "123-456"'),
                                ("  042172  ", '"value": "042172"')):
            seen = {}
            with patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None), \
                 patch.object(browser_vault_tool, "_eval_js", side_effect=lambda t, e: {"success": True, "result": json.dumps(controls) if "querySelectorAll" in e else self.OTP_PAGE}), \
                 patch.object(browser_vault_tool, "_eval_js_secret", side_effect=lambda t, e: seen.update(expr=e) or {"success": True, "result": json.dumps({"filled": 1})}):
                browser_vault_tool.browser_vault_enter_code(
                    task_id="t", code=supplied, expected_origin=self.PAGE_ORIGIN
                )
            assert want in seen["expr"], supplied

    def test_malformed_codes_fail_closed_without_leaking(self):
        from tools import browser_vault_tool

        # An empty/whitespace code is "not supplied" → the legacy path (no
        # error_type guarantee); every malformed NON-EMPTY shape must be a
        # typed refusal that never echoes the input.
        for bad in ("12 34", "12345678901234567", "abc\x00def", "ab\ncd", "   ", "0", "a1", "123"):
            out = json.loads(
                browser_vault_tool.browser_vault_enter_code(
                    task_id="t", code=bad, expected_origin=self.PAGE_ORIGIN
                )
            )
            assert out["success"] is False, bad
            assert out.get("error_type") == "invalid_code", (bad, out)
            stripped = bad.strip()
            if stripped and len(stripped) > 3:  # short inputs are substrings of the message itself
                assert stripped not in out.get("error", ""), bad

    def test_only_codes_the_handler_accepts_are_registered_for_redaction(self):
        """A 1-3 character or malformed value is refused before any fill; registering it early would
        scrub that text (a "0", an "a1") from every later tool output and transcript row."""
        from agent.tool_executor import _register_supplied_otp_for_redaction

        registered = []
        with patch("agent.redact.register_vault_redaction_value", lambda value, **kw: registered.append(value)):
            for bad in ("0", "a1", "123", "12 34", "ab\ncd", "12345678901234567", ""):
                _register_supplied_otp_for_redaction("browser_vault_enter_code", {"code": bad})
            _register_supplied_otp_for_redaction("browser_vault_enter_code", {"code": " 0421-72 "})
            _register_supplied_otp_for_redaction("browser_type", {"code": "999999"})
        assert registered == ["0421-72"]

    def test_expected_origin_is_mandatory_and_exact(self):
        from tools import browser_vault_tool

        controls = [{"index": 0, "type": "text", "name": "otp", "label": "Code",
                     "autocomplete": "one-time-code"}]
        common = [
            patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None),
            patch.object(browser_vault_tool, "_eval_js", side_effect=lambda t, e: {"success": True, "result": json.dumps(controls) if "querySelectorAll" in e else self.OTP_PAGE}),
        ]
        with patch.object(browser_vault_tool, "_eval_js_secret") as secret_eval:
            with common[0], common[1]:
                out = json.loads(browser_vault_tool.browser_vault_enter_code(
                    task_id="t", code="123456", expected_origin=""))
                assert out["error_type"] == "origin_required"
                assert secret_eval.call_count == 0
            with common[0], common[1]:
                out = json.loads(browser_vault_tool.browser_vault_enter_code(
                    task_id="t", code="123456", expected_origin="https://evil.example"))
                assert out["error_type"] == "origin_mismatch"
                assert secret_eval.call_count == 0

    def test_handle_origin_must_agree(self, store):
        from tools import browser_vault_tool

        meta = store.add_item("login", "gh", {"identifier_type": "username",
                                              "identifier": "tek", "password": "pw"},
                              origin="https://github.com")
        controls = [{"index": 0, "type": "text", "name": "otp", "label": "Code",
                     "autocomplete": "one-time-code"}]
        with patch("agent.vault_backends.backend_for_handle", return_value=None), \
             patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=lambda t, e: {"success": True, "result": json.dumps(controls) if "querySelectorAll" in e else self.OTP_PAGE}), \
             patch.object(browser_vault_tool, "_eval_js_secret",
                          return_value={"success": True, "result": json.dumps({"filled": 1})}) as secret_eval:
            out = json.loads(browser_vault_tool.browser_vault_enter_code(
                handle=meta.id, task_id="t", code="123456", expected_origin=self.PAGE_ORIGIN))
        # backend_for_handle patched to None → no meta lookup; the origin gate alone governs.
        assert out["success"] and secret_eval.call_count == 1
        # Now the real backend disagrees with the page origin:
        from agent.vault_backends import enabled_backends
        real = [b for b in enabled_backends() if b.name == "local"]
        assert real, "local backend expected"
        with patch("agent.vault_backends.backend_for_handle", return_value=real[0]), \
             patch.object(real[0], "get_meta", return_value=store.get_meta(meta.id)), \
             patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=lambda t, e: {"success": True, "result": json.dumps(controls) if "querySelectorAll" in e else self.OTP_PAGE}), \
             patch.object(browser_vault_tool, "_eval_js_secret") as secret_eval2:
            out = json.loads(browser_vault_tool.browser_vault_enter_code(
                handle=meta.id, task_id="t", code="123456", expected_origin=self.PAGE_ORIGIN))
        assert out["error_type"] == "origin_mismatch"
        assert secret_eval2.call_count == 0

    def test_navigation_during_fill_refuses(self):
        from tools import browser_vault_tool

        controls = [{"index": 0, "type": "text", "name": "otp", "label": "Code",
                     "autocomplete": "one-time-code"}]
        with patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=lambda t, e: {"success": True, "result": json.dumps(controls) if "querySelectorAll" in e else self.OTP_PAGE}), \
             patch.object(browser_vault_tool, "_eval_js_secret", return_value={"success": True, "result": json.dumps({"refused": "origin_changed", "found": "https://other.example"})}):
            out = json.loads(browser_vault_tool.browser_vault_enter_code(
                task_id="t", code="123456", expected_origin=self.PAGE_ORIGIN))
        assert out["error_type"] == "origin_changed" and out["success"] is False

    def test_supplied_code_split_across_digit_boxes(self):
        from tools import browser_vault_tool

        boxes = [{"index": i, "type": "tel", "name": f"d{i}", "label": "",
                  "autocomplete": "one-time-code", "formIndex": 0, "maxLength": 1}
                 for i in range(6)]
        seen = {}
        with patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=lambda t, e: {"success": True, "result": json.dumps(boxes) if "querySelectorAll" in e else self.OTP_PAGE}), \
             patch.object(browser_vault_tool, "_eval_js_secret", side_effect=lambda t, e: seen.update(expr=e) or {"success": True, "result": json.dumps({"filled": 6})}):
            out = json.loads(browser_vault_tool.browser_vault_enter_code(
                task_id="t", code="042172", expected_origin=self.PAGE_ORIGIN))
        assert out["filled_fields"] == 6
        assert re.findall(r'"value": "(\d)"', seen["expr"]) == list("042172")

    def test_without_code_totp_and_prompt_paths_unchanged(self, store, monkeypatch):
        """No code supplied → the pre-existing behavior (TOTP, else prompt) is intact."""
        from agent.vault_backends import unlock as unlock_mod
        from tools import browser_vault_tool

        meta = store.add_item("login", "gh", {"identifier_type": "username",
                                              "identifier": "tek", "password": "pw",
                                              "otp_secret": "JBSWY3DPEHPK3PXP"},
                              origin="https://github.com")
        asked = []
        monkeypatch.setattr(unlock_mod, "set_code_prompt_callback",
                            lambda cb: asked.append(cb))
        controls = [{"index": 0, "type": "text", "name": "otp", "label": "Code",
                     "autocomplete": "one-time-code"}]
        with patch("agent.vault_store.get_vault_store", return_value=store), \
             patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=lambda t, e: {"success": True, "result": json.dumps(controls) if "querySelectorAll" in e else "https://github.com/2fa"}), \
             patch.object(browser_vault_tool, "_eval_js_secret", return_value={"success": True, "result": json.dumps({"filled": 1})}):
            out = json.loads(browser_vault_tool.browser_vault_enter_code(meta.id, task_id="t"))
        assert out["success"] and out["source"] == "local"

    def test_supplied_code_registered_for_redaction_and_scrubbed_from_persistence(self):
        """The pre-dispatch hook registers the code; redact_sensitive_text then scrubs
        it from request dumps, logs and any tool_calls row projection. r9: a pure-digit code the model
        typed is never registered (masking it would answer "is my guess the PIN?")."""
        from agent.redact import clear_vault_redaction_values, redact_sensitive_text
        from agent.tool_executor import _register_supplied_otp_for_redaction

        try:
            for code in ("A7K2Q9", "042172"):
                _register_supplied_otp_for_redaction(
                    "browser_vault_enter_code", {"code": code, "expected_origin": "https://x.example"})
            payload = json.dumps({
                "tool_calls": [{"function": {"name": "browser_vault_enter_code",
                                             "arguments": "{\"code\": \"A7K2Q9\", \"pin\": \"042172\"}"}}]
            })
            scrubbed = redact_sensitive_text(payload, force=True)
            assert "A7K2Q9" not in scrubbed and "042172" in scrubbed
            # other tools' args are untouched by the registration itself
            _register_supplied_otp_for_redaction("browser_type", {"text": "042172"})
            # (same value already registered; the point is the hook ignores other tools)
        finally:
            clear_vault_redaction_values()

    def test_durable_tool_calls_row_scrubs_registered_code(self):
        from agent.redact import clear_vault_redaction_values, register_vault_redaction_value
        from agent.session_persistence import _durable_tool_calls

        try:
            register_vault_redaction_value("A7K2Q9")
            register_vault_redaction_value("042172")  # r9: pure digits stay as the model wrote them (valid JSON)
            row = [{"function": {"name": "browser_vault_enter_code",
                                 "arguments": "{\"code\": \"A7K2Q9\", \"pin\": \"042172\", \"expected_origin\": \"https://x\"}"}}]
            out = _durable_tool_calls(row)
            assert "A7K2Q9" not in out[0]["function"]["arguments"]
            assert "042172" in out[0]["function"]["arguments"]
            assert "expected_origin" in out[0]["function"]["arguments"]  # structure kept
        finally:
            clear_vault_redaction_values()

    CODE_ARGS = {"action": "enter_code", "code": "042172", "expected_origin": "https://github.com"}

    @pytest.mark.parametrize("name, raw, kept", [
        ("browser_vault", json.dumps(CODE_ARGS), {**CODE_ARGS, "code": "«redacted-vault-secret»"}),
        ("browser_vault", json.dumps({**CODE_ARGS, "code": "A7K2Q9"}), {**CODE_ARGS, "code": "«redacted-vault-secret»"}),
        ("browser_vault", json.dumps({**CODE_ARGS, "code": 42172}), {**CODE_ARGS, "code": "«redacted-vault-secret»"}),
        ("browser_vault_enter_code", '{"otp": "042172"}', {"otp": "«redacted-vault-secret»"}),
        ("tool_call", json.dumps({"calls": [{"name": "browser_vault", "arguments": CODE_ARGS},
                                            {"name": "execute_code", "arguments": {"code": "print(1)"}}]}),
         {"calls": [{"name": "browser_vault", "arguments": {**CODE_ARGS, "code": "«redacted-vault-secret»"}},
                    {"name": "execute_code", "arguments": {"code": "print(1)"}}]}),
        ("tool_call", json.dumps({"calls": json.dumps([{"name": "browser_vault", "arguments": json.dumps(CODE_ARGS)}])}),
         {"calls": json.dumps([{"name": "browser_vault", "arguments": json.dumps(
             {**CODE_ARGS, "code": "«redacted-vault-secret»"}, ensure_ascii=False)}], ensure_ascii=False)}),
        ("tool_call", json.dumps({"name": "browser_vault", "arguments": CODE_ARGS}),
         {"name": "browser_vault", "arguments": {**CODE_ARGS, "code": "«redacted-vault-secret»"}}),
        ("tool_call", '{"calls": [{"name": "\\u0062rowser_vault", "arguments": {"code": "042172"}}]}',
         {"calls": [{"name": "browser_vault", "arguments": {"code": "«redacted-vault-secret»"}}]}),
        # The code one level too high, or under another key: the call is refused, and stored all the same.
        ("tool_call", '{"calls": [{"name": "browser_vault", "code": "042172", "arguments": {"action": "enter_code"}}]}',
         {"calls": [{"name": "browser_vault", "code": "«redacted-vault-secret»", "arguments": {"action": "enter_code"}}]}),
        ("tool_call", json.dumps({"name": "browser_vault", **CODE_ARGS}),
         {"name": "browser_vault", **CODE_ARGS, "code": "«redacted-vault-secret»"}),
        ("tool_call", '{"calls": [{"name": "browser_vault", "input": {"code": "042172"}}, '
                      '{"name": "browser_vault", "args": "{\\"otp\\": 42172}"}]}',
         {"calls": [{"name": "browser_vault", "input": {"code": "«redacted-vault-secret»"}},
                    {"name": "browser_vault", "args": '{"otp": "«redacted-vault-secret»"}'}]}),
        ("tool_call", '{"calls": [{"name": "browser_vault"}], "code": "042172"}',
         {"calls": [{"name": "browser_vault"}], "code": "«redacted-vault-secret»"}),
        ("tool_call", '{"calls": [{"name": "browser_vault"}], "arguments": "{\\"code\\": \\"042172\\"}"}',
         {"calls": [{"name": "browser_vault"}], "arguments": '{"code": "«redacted-vault-secret»"}'}),
        # The tool named under a wrong key, or inside an entry with another name.
        ("tool_call", '{"calls": [{"tool": "browser_vault", "arguments": "{\\"code\\": \\"042172\\"}"}]}',
         {"calls": [{"tool": "browser_vault", "arguments": '{"code": "«redacted-vault-secret»"}'}]}),
        ("tool_call", '{"browser_vault": "{\\"code\\": \\"042172\\"}"}',
         {"browser_vault": '{"code": "«redacted-vault-secret»"}'}),
        ("tool_call", '{"calls": [{"name": "call_1", "function": {"name": "browser_vault", "arguments": "{\\"code\\": \\"042172\\"}"}}]}',
         {"calls": [{"name": "call_1", "function": {"name": "browser_vault", "arguments": '{"code": "«redacted-vault-secret»"}'}}]}),
        # The argument by another spelling.
        ("browser_vault", '{"Code": "042172", "oneTimeCode": "042172"}',
         {"Code": "«redacted-vault-secret»", "oneTimeCode": "«redacted-vault-secret»"}),
        ("tool_call", '{"calls": [{"name": "tool_call", "arguments": {"calls": [{"name": "browser_vault", '
                      '"arguments": {"code": "042172"}}]}}]}',
         {"calls": [{"name": "tool_call", "arguments": {"calls": [
             {"name": "browser_vault", "arguments": {"code": "«redacted-vault-secret»"}}]}}]}),
        ("browser_vault", '{"arguments": {"code": "042172"}}', {"arguments": {"code": "«redacted-vault-secret»"}}),
        # Another spelling of the tool: refused too.
        ("functions.browser_vault", '{"code": "042172"}', {"code": "«redacted-vault-secret»"}),
        ("BrowserVault", '{"code": "042172"}', {"code": "«redacted-vault-secret»"}),
        ("functions.tool_call", '{"calls": [{"name": "browser-vault", "arguments": {"code": "042172"}}]}',
         {"calls": [{"name": "browser-vault", "arguments": {"code": "«redacted-vault-secret»"}}]}),
        ("tool_call", '{"calls": [{"name": "\\u0062rowser_vault", "arguments": {"code": "042172"}}, {}]}',
         {"calls": [{"name": "browser_vault", "arguments": {"code": "«redacted-vault-secret»"}}, {}]}),
        # Text that does not parse, or names an argument twice, is dropped: only a parsed value can be masked.
        ("browser_vault", '{"action": "enter_code", "code": "042172"', {}),
        ("browser_vault", '{"code": "042172", "code": ""}', {}),
        ("browser_vault", 'action=enter_code code=042172', {}),
        ("browser_vault", '{"action": "enter_code",\\ncode: 042172', {}),
        ("browser_vault", '<arg_key>code</arg_key><arg_value>042172</arg_value>', {}),
        ("tool_call", json.dumps({"calls": [{"name": "browser_vault", "arguments": "action: enter_code\ncode: 042172"}]}),
         {"calls": [{"name": "browser_vault", "arguments": "«redacted-vault-secret»"}]}),
        ("browser_vault", '<parameter name="code">042172</parameter>', {}),
        ("tool_call", '{"calls": [{"name": "browser_vault", "arguments": "{\\"code\\": \\"042172"}]}',
         {"calls": [{"name": "browser_vault", "arguments": "«redacted-vault-secret»"}]}),
        ("tool_call", '{"calls": "[{\\"name\\": \\"\\\\u0062rowser_vault\\", \\"arguments\\": {\\"code\\": \\"042172"}',
         {"calls": "«redacted-vault-secret»"}),
    ])
    def test_transcript_keeps_the_placeholder_for_a_supplied_code(self, name, raw, kept):
        from agent.redact_vault import mask_supplied_otps

        assert json.loads(mask_supplied_otps(name, raw)) == kept

    @pytest.mark.parametrize("name, raw", [
        ("browser_vault", '{ "action":"list" }'),
        ("tool_call", '{"calls": [ {"name":"browser_vault","arguments":{"action":"list"}} ]}'),
        ("tool_call", '{"calls": [{"name": "terminal", "arguments": {"command": "echo 042172"}}]}'),
        ("execute_code", '{"code": "print(42172)"}'),
        ("tool_call", '{"calls": [{"name": "execute_code", "arguments": {"code": "print(1)"}'),
        ("terminal", '{"command": "PIN=042172"'),
        ("browser_vault", '{ }'),
        ("tool_call", '{"calls":[{"name":"tool_describe","arguments":{"name":"browser_vault"}}, {}]}'),
        ("browser_vault", '{"action":"enter_code", "code_source":"otp","handle":"h"}'),
        ("browser_vault", '{"action":"enter_code", "code":"","handle":"h"}'),
        ("browser_vault", '{"action":"letter_login", "handle":"h","secret_field":"Access code:"}'),
        ("tool_call", '{"calls":[{"name":"browser_vault","arguments":{"action":"list"}}, {"name":"write_file",'
                      '"arguments":{"path":"t.json","content":"{\\"name\\": \\"browser_vault\\", \\"code\\": \\"1234\\"}"}}]}'),
        ("tool_call", '{"name":"execute_code", "arguments":"{\\"code\\": \\"browser_vault(code=1234)\\"}"}'),
        ("tool_call", '{"calls":[{"name":"cronjob_manage","arguments":{"name":"Browser vault login check",'
                      '"prompt":"Log in with browser_vault. If the page asks for a code: message the owner."}}]}'),
        ("tool_call", '{"calls":[{"name":"browser_vault","arguments":{"action":"list"}}, '
                      '{"name":"terminal","arguments":{"command":"grep \'code\' browser_vault.py"}},'
                      '{"name":"execute_code","arguments":{"code":"print(1)"}}]}'),
    ])
    def test_transcript_keeps_other_arguments_byte_for_byte(self, name, raw):
        from agent.redact_vault import mask_supplied_otps

        assert mask_supplied_otps(name, raw) is raw

    def test_code_is_masked_in_the_staged_row_and_live_in_the_call(self, monkeypatch):
        """The row run_tool_round flushes BEFORE dispatch, and replays later, holds the placeholder;
        the call object the tool runs from still holds the code."""
        from types import SimpleNamespace

        import agent.turn_tool_round as round_module
        import hermes_cli.observability.shared_metrics_model as metrics
        from run_agent import AIAgent

        class _Staged(Exception):
            pass

        staged, stage = {}, round_module.stage_tool_call_message

        def _capture(agent, *, assistant_message, **kwargs):
            staged["row"], _ = stage(agent, assistant_message=assistant_message, **kwargs)
            staged["live"] = assistant_message.tool_calls[0].function.arguments
            raise _Staged

        monkeypatch.setattr(metrics, "record_tool_call_quality", lambda *a, **k: None)
        monkeypatch.setattr(round_module, "stage_tool_call_message", _capture)
        agent = AIAgent.__new__(AIAgent)
        agent.provider, agent.model, agent.session_id, agent.tools = "nous", "m", "s1", []
        agent.base_url, agent.api_mode = "https://api.example", "chat_completions"
        agent.valid_tool_names = {"browser_vault"}
        agent.log_prefix, agent.quiet_mode, agent.verbose_logging = "", True, False
        agent.reasoning_callback = agent.stream_delta_callback = agent._stream_callback = None
        agent._invalid_tool_retries = agent._invalid_json_retries = 0
        tool_call = SimpleNamespace(id="call_0", type="function", function=SimpleNamespace(
            name="browser_vault", arguments=json.dumps(self.CODE_ARGS)))
        with pytest.raises(_Staged):
            round_module.run_tool_round(
                agent, assistant_message=SimpleNamespace(content="", tool_calls=[tool_call]),
                finish_reason="tool_calls", messages=[], conversation_history=[], api_call_count=1,
                effective_task_id="t", user_message="log in", system_message="", active_system_prompt="",
                compression_attempts=0, max_compression_attempts=1, final_response=None, failed=False,
                _turn_exit_reason=None, truncated_tool_call_retries=0, current_turn_user_idx=0,
            )
        assert "042172" not in json.dumps(staged["row"], default=str)
        assert json.loads(staged["live"])["code"] == "042172"

    @pytest.mark.parametrize("site", ["chat", "responses", "batch"])
    def test_a_derived_call_id_does_not_confirm_a_guessed_code(self, site):
        """A call without a provider id gets a stored hash id. Hashing the live arguments would let anyone
        who reads the row try every six-digit code against it."""
        from types import SimpleNamespace

        def minted(code):
            args = {**self.CODE_ARGS, "code": code}
            if site == "chat":
                from agent.chat_completion_helpers import _assistant_tool_call_dict
                from run_agent import AIAgent
                call = SimpleNamespace(id=None, type="function", function=SimpleNamespace(
                    name="browser_vault", arguments=json.dumps(args)))
                return _assistant_tool_call_dict(AIAgent.__new__(AIAgent), call, 0)["id"]
            if site == "responses":
                from agent.codex_responses_adapter import _resolve_call_id
                return _resolve_call_id(None, None, "browser_vault", json.dumps(args), 0, canonicalize_fc=False)
            from agent.tool_call_batches import expand_local_tool_batches
            entries = [{"name": "terminal", "arguments": {}}, {"name": "browser_vault", "arguments": args}]
            batch = SimpleNamespace(id="parent", type="function", function=SimpleNamespace(
                name="tool_call", arguments=json.dumps({"calls": entries})))
            _first, second = expand_local_tool_batches([batch])
            assert json.loads(second.function.arguments)["calls"][0]["arguments"]["code"] == code
            return second.id

        assert minted("042172") == minted("731904")

    def test_handler_passes_code_through_the_page_fence(self):
        from tools import browser_vault_tool

        seen = {}
        with patch.object(browser_vault_tool, "browser_vault_enter_code", side_effect=lambda **kw: seen.update(kw) or "{}"), \
             patch.object(browser_vault_tool, "_fenced_page_op", side_effect=lambda tid, fn: fn()) as fence:
            browser_vault_tool._handle_vault(
                {"action": "enter_code", "handle": "h", "code": "042172", "expected_origin": self.PAGE_ORIGIN}, task_id="t")
        assert fence.call_count == 1
        assert seen == {"handle": "h", "task_id": "t", "code": "042172", "expected_origin": self.PAGE_ORIGIN,
                        "code_source": "", "field": ""}

    def test_handler_passes_merchant_origin_to_card_fill(self):
        from tools import browser_vault_tool

        seen = {}
        with patch.object(browser_vault_tool, "browser_vault_fill", side_effect=lambda **kw: seen.update(kw) or "{}"), \
             patch.object(browser_vault_tool, "_fenced_page_op", side_effect=lambda tid, fn: fn()):
            browser_vault_tool._handle_vault(
                {"action": "fill", "handle": "op:card", "merchant_origin": "https://shop.example",
                 "cart": {"items": []}, "approve_origins": ["https://psp.example"]}, task_id="t")
        # dlz (Track B): the stated cart and approve_origins go through unchanged; fill_payment validates them.
        assert seen == {"handle": "op:card", "task_id": "t", "merchant_origin": "https://shop.example", "purpose": "login",
                        "cart": {"items": []}, "approve_origins": ["https://psp.example"]}

    def test_handle_bound_to_several_origins_accepts_any_of_them(self):
        from types import SimpleNamespace

        from tools import browser_vault_tool

        backend = SimpleNamespace(get_meta=lambda h: SimpleNamespace(
            origin="https://easybill.de", allowed_origins=("https://easybill.de", self.PAGE_ORIGIN)))
        controls = [{"index": 0, "type": "text", "name": "otp", "label": "Code", "autocomplete": "one-time-code"}]
        with patch("agent.vault_backends.backend_for_handle", return_value=backend), \
             patch.object(browser_vault_tool, "_focus_bound_origin", lambda *a, **k: None), \
             patch.object(browser_vault_tool, "_eval_js", side_effect=lambda t, e: {"success": True, "result": json.dumps(controls) if "querySelectorAll" in e else self.OTP_PAGE}), \
             patch.object(browser_vault_tool, "_eval_js_secret", return_value={"success": True, "result": json.dumps({"filled": 1})}):
            out = json.loads(browser_vault_tool.browser_vault_enter_code(
                handle="op:x", task_id="t", code="123456", expected_origin=self.PAGE_ORIGIN))
        assert out["success"] and out["source"] == "supplied"

    def test_progress_preview_never_shows_the_supplied_code(self):
        from agent.display import build_tool_preview, redact_tool_args_for_display

        args = {"code": "042172", "expected_origin": self.PAGE_ORIGIN}
        args = {"action": "enter_code", **args}
        shown = redact_tool_args_for_display("browser_vault", args)
        assert "042172" not in json.dumps(shown) and shown["expected_origin"] == self.PAGE_ORIGIN
        assert "042172" not in (build_tool_preview("browser_vault", args) or "")
        assert "042172" not in str(redact_tool_args_for_display("tool_call", {"calls": [{"name": "browser_vault", **args}]}))
        other = {"calls": [{"code": "print(1)"}]}
        assert redact_tool_args_for_display("tool_call", other) is other
        assert args["code"] == "042172"  # the dispatched args are untouched
