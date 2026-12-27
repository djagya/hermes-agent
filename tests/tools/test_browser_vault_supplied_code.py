"""browser_vault enter_code with a code the agent was given (``code`` + ``expected_origin``): the exact site it is
for, one write, and no trace of the code in what is stored, replayed or shown."""

from __future__ import annotations

import json
import re
from unittest.mock import patch

import pytest

from agent.vault_store import VaultStore


@pytest.fixture()
def store(tmp_path):
    return VaultStore(base_dir=tmp_path / "vault")


class TestExplicitCodeMode:
    """code + expected_origin: Hermes supplies the code it obtained through its own
    authorized mail workflow; no TOTP lookup, no interactive prompt (Telegram-shaped
    sessions have neither)."""

    OTP_PAGE = "https://billing.example.test/login"
    PAGE_ORIGIN = "https://billing.example.test"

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
        from agent.redact_vault import register_call_otps

        registered = []
        with patch("agent.redact_vault.register_vault_redaction_value", lambda value, **kw: registered.append(value)):
            for bad in ("0", "a1", "123", "12 34", "ab\ncd", "12345678901234567", ""):
                register_call_otps("browser_vault_enter_code", {"code": bad})
            register_call_otps("browser_vault_enter_code", {"code": " 0421-72 "})
            register_call_otps("browser_type", {"code": "999999"})
        assert registered == ["0421-72"]

    def test_a_registered_code_lapses(self):
        """An ordinary word under a code-like name is registered too, so none may stay scrubbed for good."""
        from types import SimpleNamespace

        from agent import redact_vault
        from agent.redact import clear_vault_redaction_values

        now = [1000.0]
        try:
            with patch.object(redact_vault, "time", SimpleNamespace(monotonic=lambda: now[0])):
                redact_vault.register_call_otps("browser_vault", {"language_code": "de-DE"})
                assert "de-DE" not in redact_vault.redact_registered_vault_values("lang de-DE")
                now[0] += 301
                assert redact_vault.redact_registered_vault_values("lang de-DE") == "lang de-DE"
        finally:
            clear_vault_redaction_values()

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
        it from request dumps, logs and any tool_calls row projection. a pure-digit code the model
        typed is never registered (masking it would answer "is my guess the PIN?")."""
        from agent.redact import clear_vault_redaction_values, redact_sensitive_text
        from agent.redact_vault import register_call_otps

        try:
            for code in ("A7K2Q9", "042172"):
                register_call_otps(
                    "browser_vault_enter_code", {"code": code, "expected_origin": "https://x.example"})
            payload = json.dumps({
                "tool_calls": [{"function": {"name": "browser_vault_enter_code",
                                             "arguments": "{\"code\": \"A7K2Q9\", \"pin\": \"042172\"}"}}]
            })
            scrubbed = redact_sensitive_text(payload, force=True)
            assert "A7K2Q9" not in scrubbed and "042172" in scrubbed
            # other tools' args are untouched by the registration itself
            register_call_otps("browser_type", {"text": "042172"})
            # (same value already registered; the point is the hook ignores other tools)
        finally:
            clear_vault_redaction_values()

    def test_durable_tool_calls_row_scrubs_registered_code(self):
        from agent.redact import clear_vault_redaction_values, register_vault_redaction_value
        from agent.session_persistence import _durable_tool_calls

        try:
            register_vault_redaction_value("A7K2Q9")
            register_vault_redaction_value("042172")  # pure digits stay as the model wrote them (valid JSON)
            row = [{"function": {"name": "browser_vault_enter_code",
                                 "arguments": "{\"code\": \"A7K2Q9\", \"pin\": \"042172\", \"expected_origin\": \"https://x\"}"}}]
            out = _durable_tool_calls(row)
            assert "A7K2Q9" not in out[0]["function"]["arguments"]
            assert "042172" in out[0]["function"]["arguments"]
            assert "expected_origin" in out[0]["function"]["arguments"]  # structure kept
        finally:
            clear_vault_redaction_values()

    @pytest.mark.parametrize("args", [
        {"action": "enter_code code=A7K2Q9"},
        {"action": "fill", "handle": "h code=A7K2Q9"},
        {"action": "unlock", "backend": "local code=A7K2Q9"},
    ])
    def test_a_refusal_never_repeats_what_the_call_put_into_an_argument(self, args, monkeypatch):
        import tools.browser_vault_tool as vault
        from tools.browser_vault_account import _login_meta

        out = vault._handle_vault(args)
        assert json.loads(out)["success"] is False and "A7K2Q9" not in out
        monkeypatch.setattr(vault, "_meta_relisted", lambda backend, handle: None)
        _meta, refused = _login_meta(None, "h code=A7K2Q9")
        assert json.loads(refused)["error_type"] == "vault_item_not_found" and "A7K2Q9" not in refused

    CODE_ARGS = {"action": "enter_code", "code": "042172", "expected_origin": "https://github.com"}

    @pytest.mark.parametrize("name, raw, kept", [
        ("browser_vault", json.dumps(CODE_ARGS), {**CODE_ARGS, "code": "«redacted-vault-secret»"}),
        ("browser_vault", json.dumps({**CODE_ARGS, "code": "A7K2Q9"}), {**CODE_ARGS, "code": "«redacted-vault-secret»"}),
        ("browser_vault", json.dumps({**CODE_ARGS, "code": 42172}), {**CODE_ARGS, "code": "«redacted-vault-secret»"}),
        ("browser_vault_enter_code", '{"otp": "042172"}', {"otp": "«redacted-vault-secret»"}),
        # A misspelt name is refused, and stored all the same.
        ("browser_valut", '{"code": "042172"}', {"code": "«redacted-vault-secret»"}),
        ("browser_vaul", '{"code": "042172"}', {"code": "«redacted-vault-secret»"}),
        ("tool_call", '{"calls": [{"name": "browser_valut", "arguments": {"code": "042172"}}]}',
         {"calls": [{"name": "browser_valut", "arguments": {"code": "«redacted-vault-secret»"}}]}),
        ("tool_call", '{"calls": [{"name": "browser_vaul", "arguments": "code=042172"}]}',
         {"calls": [{"name": "browser_vaul", "arguments": "«redacted-vault-secret»"}]}),
        # Text under an argument the tool does not know may be a whole call.
        ("browser_vault", '{"action": "enter_code", "payload": "code: 042172"}',
         {"action": "enter_code", "payload": "«redacted-vault-secret»"}),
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
        # A garbled call: the code's own markup or JSON ran into the argument before it. Masked in part, never kept.
        ("browser_vault", json.dumps({"action": "enter_code", "expected_origin":
                                      'https://x.example</parameter>\n<parameter name="code">042172'}),
         {"action": "enter_code", "expected_origin": "«redacted-vault-secret»"}),
        ("browser_vault", json.dumps({"action": 'enter_code</parameter>\n<parameter name="code">042172'}),
         {"action": "«redacted-vault-secret»"}),
        ("browser_vault", json.dumps({"expected_origin": 'https://x.example", "code": "042172'}),
         {"expected_origin": "«redacted-vault-secret»"}),
        ("browser_vault", '{"handle": "code=042172", "label": "otp: 042172"}',
         {"handle": "«redacted-vault-secret»", "label": "«redacted-vault-secret»"}),
        ("tool_call", json.dumps({"calls": [{"name": "browser_vault", "arguments": json.dumps(
            {"cart": 'x</parameter><parameter name="code">042172'})}]}),
         {"calls": [{"name": "browser_vault", "arguments": '{"cart": "«redacted-vault-secret»"}'}]}),
        # A name the tool does not take.
        ("browser_vault", '{"action": "enter_code", "passcode": "A7K2Q9", "verification_code": "042172", "smsCode": 42172}',
         {"action": "enter_code", "passcode": "«redacted-vault-secret»", "verification_code": "«redacted-vault-secret»",
          "smsCode": "«redacted-vault-secret»"}),
        ("browser_vault", '{"handle": "sms_code=A7K2Q9", "label": "TOTP: 042172"}',
         {"handle": "«redacted-vault-secret»", "label": "«redacted-vault-secret»"}),
        # The tool's old name ends like a code: the call under it keeps its other arguments.
        ("tool_call", '{"calls": [{"browser_vault_enter_code": {"action": "enter_code", "handle": "h", "code": "042172"}}]}',
         {"calls": [{"browser_vault_enter_code": {"action": "enter_code", "handle": "h", "code": "«redacted-vault-secret»"}}]}),
        # Without a call under it, a name that holds the tool's is a code argument like any other.
        ("tool_call", '{"calls": [{"browser_vault_enter_code": "042172"}, {"browser_vault_enter_code": ["A7K2Q9"]}]}',
         {"calls": [{"browser_vault_enter_code": "«redacted-vault-secret»"}, {"browser_vault_enter_code": "«redacted-vault-secret»"}]}),
        ("browser_vault", '{"action": "enter_code", "browser_vault_code": "042172", "browser_vault_otp": "A7K2Q9"}',
         {"action": "enter_code", "browser_vault_code": "«redacted-vault-secret»", "browser_vault_otp": "«redacted-vault-secret»"}),
        # A postcode is one name: a value that happens to end in "Post" does not excuse the code after it.
        ("tool_call", r'{"calls":[{"name":"browser_vault","arguments":"label: Deutsche Post\ncode: A7K2Q9"}', {}),
        ("tool_call", json.dumps({"calls": [{"name": "browser_vault",
                                             "arguments": "action: enter_code\nlabel: Deutsche Post\ncode: A7K2Q9"}]}),
         {"calls": [{"name": "browser_vault", "arguments": "«redacted-vault-secret»"}]}),
        ("browser_vault", "label=Post,code=A7K2Q9", {}),
        # The price of that: a field's name that reads like a code argument goes too. The tool gets the real one.
        ("browser_vault", '{"action":"letter_login","secret_field":"Access code: PIN"}',
         {"action": "letter_login", "secret_field": "«redacted-vault-secret»"}),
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
        ("browser_vault", '{"action":"fill", "billing_postal_code":"10115","postcode": "10115","zipCode": 10115,"country_code":"DE"}'),
        ("browser_vault", '{"action":"fill", "label":"postal_code: 10115, Zip code = 10115"}'),
        ("browser_back", '{"code": "042172"}'),
        ("browser_navigate", '{"url": "https://x.example/cb?code=9"}'),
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

    def test_code_is_masked_in_the_staged_row_and_live_in_the_call(self, monkeypatch, caplog):
        """The row run_tool_round flushes BEFORE dispatch, and replays later, holds the placeholder;
        the call object the tool runs from still holds the code. The verbose log shows the placeholder too."""
        import logging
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
        agent.log_prefix, agent.quiet_mode, agent.verbose_logging = "", True, True
        agent.reasoning_callback = agent.stream_delta_callback = agent._stream_callback = None
        agent._invalid_tool_retries = agent._invalid_json_retries = 0
        tool_call = SimpleNamespace(id="call_0", type="function", function=SimpleNamespace(
            name="browser_vault", arguments=json.dumps(self.CODE_ARGS)))
        with pytest.raises(_Staged), caplog.at_level(logging.DEBUG):
            round_module.run_tool_round(
                agent, assistant_message=SimpleNamespace(content="", tool_calls=[tool_call]),
                finish_reason="tool_calls", messages=[], conversation_history=[], api_call_count=1,
                effective_task_id="t", user_message="log in", system_message="", active_system_prompt="",
                compression_attempts=0, max_compression_attempts=1, final_response=None, failed=False,
                _turn_exit_reason=None, truncated_tool_call_retries=0, current_turn_user_idx=0,
            )
        assert "042172" not in json.dumps(staged["row"], default=str)
        assert "Tool call: browser_vault with args" in caplog.text and "042172" not in caplog.text
        assert json.loads(staged["live"])["code"] == "042172"

    def test_a_run_of_backslashes_is_read_once(self):
        """Tried from every backslash of a run, the pattern takes minutes on a long one."""
        from agent.redact_vault import _JSON_ESCAPE

        assert _JSON_ESCAPE.match("\\\\n", 0) and _JSON_ESCAPE.match("\\\\n", 1) is None

    @pytest.mark.parametrize("site", ["chat", "responses", "batch", "received"])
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
            if site == "received":
                from agent.turn_tool_validation import _fill_missing_call_ids
                call = SimpleNamespace(id=None, function=SimpleNamespace(name="browser_vault", arguments=json.dumps(args)))
                _fill_missing_call_ids([call])
                return call.id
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
        # dlz: the stated cart and approve_origins go through unchanged; fill_payment validates them.
        assert seen == {"handle": "op:card", "task_id": "t", "merchant_origin": "https://shop.example", "purpose": "login",
                        "cart": {"items": []}, "approve_origins": ["https://psp.example"]}

    def test_handle_bound_to_several_origins_accepts_any_of_them(self):
        from types import SimpleNamespace

        from tools import browser_vault_tool

        backend = SimpleNamespace(get_meta=lambda h: SimpleNamespace(
            origin="https://example.test", allowed_origins=("https://example.test", self.PAGE_ORIGIN)))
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


def test_the_model_reads_that_a_code_may_come_from_chat_and_a_password_never():
    from tools.browser_vault_schema import BROWSER_VAULT_SCHEMA
    from tools.schemas import _VAULT_NO_PASSWORD_NOTE

    assert "browser_vault" in _VAULT_NO_PASSWORD_NOTE
    for text in (_VAULT_NO_PASSWORD_NOTE, BROWSER_VAULT_SCHEMA["description"],
                 BROWSER_VAULT_SCHEMA["parameters"]["properties"]["code"]["description"]):
        assert "one-time code the user sent" in text and "in chat" in text
        assert "Never ask the user for a code in chat" not in text and "or accept one in chat" not in text
    for text in (_VAULT_NO_PASSWORD_NOTE, BROWSER_VAULT_SCHEMA["description"]):
        assert "never accept a password, card data, API key or token" in text
