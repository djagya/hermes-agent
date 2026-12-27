"""Vault-value registry redaction: digit values leave no oracle; short-lived codes expire (agent.redact_vault)."""

import pytest


class TestVaultDigitValuesLeaveNoOracle:
    """Card values never reach the model: a pure-digit vault value is masked by length,
    never where it matches, so printing candidates tells nothing; a payment window closes on release."""

    CANDIDATES = " ".join(str(n) for n in range(730, 745)) + "; pin 4711, code 042172"

    def test_same_output_whatever_the_registered_digits_are(self):
        from agent import redact, redact_vault

        outs = []
        try:
            for cvc, pin in (("737", "4711"), ("738", "4712")):
                redact.clear_vault_redaction_values()
                redact_vault.register_card_window("shopping", digits=("4000056655665556", cvc), words=("Li",))
                redact.register_vault_redaction_value(pin)
                redact.register_vault_redaction_value("042172", known_to_model=True)  # the model typed it
                outs.append((redact.redact_sensitive_text(self.CANDIDATES, force=True),
                             redact.redact_terminal_output("x 737 y 4000 0566 5566 5556 z Li", force=True)))
            assert outs[0] == outs[1], outs
            assert not any(ch.isdigit() for ch in outs[0][0].split(";")[0]), outs[0]
            assert "4711" not in outs[0][0] and "code 042172" in outs[0][0]  # a model-typed code: not registered
            assert outs[0][1] == "x ••• y •••• •••• •••• •••• z Li"  # holder in browser/log only
            assert redact.redact_sensitive_text("z Li", force=True, vault="browser") == "z «redacted-card»"
            assert redact_vault.release_card_window("shopping")
            assert redact.redact_sensitive_text("printed 737, Li", force=True) == "printed 737, Li"
        finally:
            redact.clear_vault_redaction_values()

    def test_a_one_time_code_stops_masking_once_its_ttl_passes(self, monkeypatch):
        from agent import redact, redact_vault

        clock = [1000.0]
        monkeypatch.setattr(redact_vault.time, "monotonic", lambda: clock[0])
        try:
            redact.clear_vault_redaction_values()
            redact.register_vault_redaction_value("042172", ttl_s=300)  # a code the vault generated
            assert redact.redact_sensitive_text("order 123456", force=True) == "order ••••••"
            clock[0] += 301
            assert redact.redact_sensitive_text("order 123456", force=True) == "order 123456"
        finally:
            redact.clear_vault_redaction_values()


class TestVaultRedactionByAudience:
    """Length masking only where the model reads text it did not write, for a bounded time; exact scrub in
    logs; persisted model-authored arguments keep their digits; TTLs never shorten permanent values."""

    def test_a_pin_and_a_model_typed_guess_print_the_same(self):
        # a known (model-typed) guess equal to the PIN used to print dots, any other
        # guess the placeholder
        from agent import redact

        try:
            outs = []
            for guess in ("4711", "4712"):
                redact.clear_vault_redaction_values()
                redact.register_vault_redaction_value("4711")  # a login PIN the vault filled
                redact.register_vault_redaction_value(guess, known_to_model=True)
                outs.append(redact.redact_sensitive_text(f"echo {guess}", force=True))
            assert outs == ["echo ••••", "echo ••••"], outs
        finally:
            redact.clear_vault_redaction_values()

    def test_an_expiring_registration_never_shortens_a_permanent_one(self, monkeypatch):
        # the same bytes as a one-time code (ttl 300) dropped the permanent password
        from agent import redact, redact_vault

        clock = [1000.0]
        monkeypatch.setattr(redact_vault.time, "monotonic", lambda: clock[0])
        try:
            redact.clear_vault_redaction_values()
            for value in ("hunter-42", "4711"):
                redact.register_vault_redaction_value(value)
                redact.register_vault_redaction_value(value, ttl_s=300)
            clock[0] += 301
            assert redact.redact_sensitive_text("pw hunter-42 pin 4711", force=True) == \
                "pw «redacted-vault-secret» pin ••••"
        finally:
            redact.clear_vault_redaction_values()

    def test_a_login_pin_masks_for_fifteen_minutes_and_logs_never_scrub_it_exactly(self, monkeypatch):
        # length masking only for 15 minutes; logs mask by length in that window too. (
        # P2-1): afterwards logs do not scrub a pure-digit value at all (an exact scrub is a PIN oracle)
        import logging

        from agent import redact, redact_vault

        clock = [1000.0]
        monkeypatch.setattr(redact_vault.time, "monotonic", lambda: clock[0])
        record = logging.LogRecord("x", logging.INFO, __file__, 1, "pin 4711 HTTP 404 after 1234 ms", None, None)
        log = redact.RedactingFormatter("%(asctime)s %(message)s")
        try:
            redact.clear_vault_redaction_values()
            redact.register_vault_redaction_value("4711")
            assert redact.redact_sensitive_text("port 8080", force=True) == "port ••••"
            assert log.format(record).endswith(" pin •••• HTTP 404 after •••• ms")
            assert any(ch.isdigit() for ch in log.format(record).split(" pin ")[0])  # the timestamp is kept
            clock[0] += redact_vault.LOGIN_MASK_S + 1
            assert redact.redact_sensitive_text("port 8080 pin 4711", force=True) == "port 8080 pin 4711"
            assert log.format(record).endswith(" pin 4711 HTTP 404 after 1234 ms")
            redact.register_vault_redaction_value("1234567890", length_mask=False)  # a numeric username
            assert redact.redact_sensitive_text("ts 1762862047", force=True) == "ts 1762862047"
        finally:
            redact.clear_vault_redaction_values()

    def test_a_pin_filling_browser_task_masks_its_length_in_its_own_browser_results_until_cleanup(self, monkeypatch):
        # instead of an exact mask (an oracle), the task that filled a customer PIN
        # masks every digit run of its length in its OWN browser results, amounts spared, until its browser cleanup;
        # another task's browser results, and every other audience, follow only the usual 15-minute window
        from agent import redact, redact_vault
        from browser import session_lifecycle as lifecycle

        clock = [1000.0]
        monkeypatch.setattr(redact_vault.time, "monotonic", lambda: clock[0])
        page = "Kennzahl 4711, Bestellung 2026-12, Summe 1.234,56 € und 99 EUR, Tel 0301234567"

        def browser(task):
            return redact_vault.for_browser_task(
                lambda args, **kw: redact.redact_registered_vault_values(page, audience="browser"))({}, task_id=task)
        try:
            redact.clear_vault_redaction_values()
            redact.register_vault_redaction_value("4711")
            redact_vault.mask_browser_task_digits("t1", 4)
            clock[0] += redact_vault.LOGIN_MASK_S + 1
            masked = "Kennzahl ••••, Bestellung ••••-12, Summe 1.234,56 € und 99 EUR, Tel 0301234567"
            assert browser("t1") == masked
            assert redact.redact_registered_vault_values(page, audience="browser") == masked  # no task declared
            assert browser("t2") == page
            for audience in ("model", "log", "authored"):
                assert redact.redact_registered_vault_values(page, audience=audience) == page
            lifecycle.cleanup_browser("t2")
            assert browser("t1") == masked
            lifecycle.cleanup_browser("t1")
            assert browser("t1") == page
            assert redact.redact_registered_vault_values(page, audience="browser") == page
            redact_vault.mask_browser_task_digits(None, 4)  # no task id is the "default" task, as cleanup names it
            assert browser(None) == browser("default") != page
            lifecycle.cleanup_browser(None)
            assert browser("default") == page
        finally:
            redact.clear_vault_redaction_values()

    def test_screenshots_are_withheld_for_every_task_until_the_cleanup_and_15_minutes_have_passed(self, monkeypatch):
        # the headless per-turn cleanup ends the task's mask while the PIN may still be on the page
        from agent import redact, redact_vault
        from browser import session_lifecycle as lifecycle

        clock = [1000.0]
        monkeypatch.setattr(redact_vault.time, "monotonic", lambda: clock[0])
        home = ["/profiles/a"]
        monkeypatch.setattr(redact_vault, "vault_scope", lambda: home[0])
        holds = redact_vault.browser_task_holds_pin
        try:
            redact.clear_vault_redaction_values()
            assert not holds("t1") and not holds("t2") and not holds()
            redact_vault.mask_browser_task_digits("t1", 4)
            assert holds("t1") and holds("t2") and holds()  # the window covers every task of the profile
            home[0] = "/profiles/b"
            assert not holds("t1") and not holds("t2") and not holds()  # another profile is unaffected
            home[0] = "/profiles/a"
            clock[0] += 60
            lifecycle.cleanup_browser("t1")
            assert holds("t1") and holds("t2") and holds()
            clock[0] += redact_vault.LOGIN_MASK_S - 60 - 1
            assert holds("t2")  # 1 s before the window ends
            clock[0] += 2
            assert not holds("t1") and not holds("t2") and not holds()
            redact_vault.mask_browser_task_digits("t1", 4)  # no cleanup: the task mask outlasts the window
            clock[0] += redact_vault.LOGIN_MASK_S + 1
            assert holds("t1") and holds() and not holds("t2")
            redact.clear_vault_redaction_values()
            assert not holds("t1") and not holds()
            redact_vault.mask_browser_task_digits("t3", 4)
            redact.clear_vault_redaction_values()  # a clear drops the window too
            assert not holds("t3")
        finally:
            redact.clear_vault_redaction_values()

    def test_the_task_mask_is_per_profile_and_a_clear_drops_it(self, monkeypatch):
        from agent import redact, redact_vault

        home = ["/profiles/a"]
        monkeypatch.setattr(redact_vault, "vault_scope", lambda: home[0])
        try:
            redact_vault.mask_browser_task_digits("t1", 4)
            assert redact.redact_registered_vault_values("x 1234", audience="browser") == "x ••••"
            home[0] = "/profiles/b"
            assert redact.redact_registered_vault_values("x 1234", audience="browser") == "x 1234"
            home[0] = "/profiles/a"
            redact.clear_vault_redaction_values()
            assert redact.redact_registered_vault_values("x 1234", audience="browser") == "x 1234"
        finally:
            redact.clear_vault_redaction_values()

    def test_persisted_tool_calls_keep_the_digits_the_model_wrote(self):
        # length masking turned JSON numbers into dots; the reload then dropped the arguments
        import json

        from agent import redact, redact_vault
        from agent.session_persistence import _durable_tool_calls

        args = json.dumps({"timeout": 1200, "x": 737, "ref": "e123", "command": "echo 4711"})
        try:
            redact.clear_vault_redaction_values()
            redact.register_vault_redaction_value("4711")
            redact_vault.register_card_window("shopping", digits=("4000056655665556", "737"), words=("Li",))
            out = _durable_tool_calls([{"id": "c", "type": "function",
                                        "function": {"name": "terminal", "arguments": args}}])
            assert json.loads(out[0]["function"]["arguments"]) == json.loads(args)
        finally:
            redact.clear_vault_redaction_values()

    def test_persisted_tool_call_arguments_stay_valid_json_whatever_a_secret_is(self):
        # a registered password "true" turned {"background": true} into invalid JSON
        import json

        from agent import redact
        from agent.session_persistence import _durable_tool_calls

        def persisted(args):
            out = _durable_tool_calls([{"id": "c", "type": "function",
                                        "function": {"name": "terminal", "arguments": args}}])
            return out[0]["function"]["arguments"]

        try:
            redact.clear_vault_redaction_values()
            redact.register_vault_redaction_value("true")
            redact.register_vault_redaction_value("pw\\")  # ends in a backslash
            out = json.loads(persisted(json.dumps({"background": True, "command": "echo true", "k": "pw\\"})))
            assert out == {"background": True, "command": "echo «redacted-vault-secret»",
                           "k": "«redacted-vault-secret»"}
            assert persisted("not json true") == "not json «redacted-vault-secret»"  # old behaviour
        finally:
            redact.clear_vault_redaction_values()

    def test_serialized_json_callers_get_valid_json_during_a_mask_window(self):
        # kanban metadata (and trace upload, request dumps) re-parsed redacted JSON
        import json

        from agent import redact
        from tools.kanban_tools import _redact_metadata

        try:
            redact.clear_vault_redaction_values()
            redact.register_vault_redaction_value("true")
            redact.register_vault_redaction_value("4711")
            text = redact.redact_json_text(json.dumps({"ok": True, "n": 4711, "m": 12, "s": "x true"}), "model")
            assert json.loads(text) == {"ok": True, "n": "••••", "m": 12, "s": "x «redacted-vault-secret»"}
            assert _redact_metadata({"ok": True, "n": 4711, "s": "true"}) == \
                {"ok": True, "n": "••••", "s": "«redacted-vault-secret»"}
        finally:
            redact.clear_vault_redaction_values()

    def test_a_pin_with_a_trailing_newline_is_the_digit_value(self):
        # "4711\n" was also kept as an exact non-digit value: an oracle for "is it 4711?"
        from agent import redact

        outs = []
        try:
            for shown in ("4711", "4712"):
                redact.clear_vault_redaction_values()
                redact.register_vault_redaction_value("4711\n")
                outs.append(redact.redact_sensitive_text(f"{shown}\n", force=True))  # what print(...) writes
            assert outs == ["••••\n", "••••\n"], outs
        finally:
            redact.clear_vault_redaction_values()

    def test_a_numeric_leaf_of_the_vault_preview_is_masked(self):
        # preview reads masked strings only; a number of a masked length leaked a PIN
        import json

        from agent import redact
        from tools.browser_vault_preview import redact_preview_result

        try:
            redact.clear_vault_redaction_values()
            redact.register_vault_redaction_value("4711")
            assert json.loads(redact_preview_result(json.dumps({"count": 4711, "rows": 3}))) == \
                {"count": "••••", "rows": 3}
        finally:
            redact.clear_vault_redaction_values()

    def test_duplicate_keys_and_padded_pins_leave_nothing_unscrubbed(self):
        # a duplicate key hid the first value from the parsed comparison; "4711 " was an
        # exact non-digit value (an oracle for "is it 4711?")
        import json

        from agent import redact

        try:
            redact.clear_vault_redaction_values()
            redact.register_vault_redaction_value("hunter-42-pw")
            out = redact.redact_json_text('{"command":"hunter-42-pw","command":"safe"}', "authored")
            assert "hunter-42-pw" not in out
            redact.clear_vault_redaction_values()
            redact.register_vault_redaction_value("4711 ")
            assert redact.redact_sensitive_text("4711 4712", force=True) == "•••• ••••"
            assert json.loads(redact.redact_json_text('{"a": 1}', "authored")) == {"a": 1}
        finally:
            redact.clear_vault_redaction_values()

    def test_an_escaped_duplicate_key_value_is_scrubbed_too(self):
        # the duplicate-key fallback scrubbed the raw text, missing a \u-escaped secret
        from agent import redact

        try:
            redact.clear_vault_redaction_values()
            redact.register_vault_redaction_value("hunter-42-pw")
            out = redact.redact_json_text('{"command":"\\u0068unter-42-pw","command":"safe"}', "authored")
            assert "unter-42-pw" not in out, out
        finally:
            redact.clear_vault_redaction_values()


@pytest.mark.parametrize("page", [
    'scan <a href="otpauth://totp/Shop:jane?secret=JBSWY3DPEHPK3PXP&issuer=Shop">link</a> or type it',
    "OTPAUTH://TOTP/SHOP:JANE?SECRET=JBSWY3DPEHPK3PXP",  # upper case
    '<img src="https://qr.example/c?data=otpauth%3A%2F%2Ftotp%2FShop%3Ajane%3Fsecret%3DJBSWY3DPEHPK3PXP">',
    "data=otpauth%3a%2f%2ftotp%2fShop%3fsecret%3dJBSWY3DPEHPK3PXP",  # URL-encoded, lower-case escapes
    '{"uri": "otpauth:\\/\\/totp\\/Shop:jane?secret=JBSWY3DPEHPK3PXP"}',  # JSON-escaped slashes
    "otpauth%3A//totp/Shop?secret=JBSWY3DPEHPK3PXP",  # only the colon encoded
    "data=otpauth%253A%252F%252Ftotp%252FShop%253Fsecret%253DJBSWY3DPEHPK3PXP",  # double-encoded
    '<a href="otpauth&#58;//totp/Shop?secret=JBSWY3DPEHPK3PXP">',  # HTML entity colon
    '<a href="otpauth&#x3a;//totp/Shop?secret=JBSWY3DPEHPK3PXP">',  # hex entity colon, both cases, and the named one
    '<a href="otpauth&#x3A;//totp/Shop?secret=JBSWY3DPEHPK3PXP">',
    '<a href="otpauth&colon;//totp/Shop?secret=JBSWY3DPEHPK3PXP">',
], ids=["link", "upper-case", "url-encoded", "url-encoded-lower", "json-escaped", "colon-encoded", "double-encoded",
        "html-entity", "hex-entity", "hex-entity-upper", "named-entity"])
def test_an_authenticator_setup_link_is_never_shown_even_unregistered(page):
    """A setup page read before enroll_totp must not hand the model the seed."""
    from agent.redact import redact_sensitive_text

    for audience in ("browser", "model", "log"):
        out = redact_sensitive_text(page, force=True, vault=audience)
        assert "JBSWY3DPEHPK3PXP" not in out and "otpauth://[REDACTED]" in out



@pytest.mark.parametrize("page", [
    "otpauth://totp/ACME Co:jane?secret=JBSWY3DPEHPK3PXP&issuer=ACME Co",  # a label with a space cuts the link
    "otpauth://totp/ACME Co:jane?issuer=ACME Co&Secret=jbswy3dpehpk3pxp",
    "data=otpauth%3A%2F%2Ftotp%2FACME Co%3Ajane%3Fsecret%253DJBSWY3DPEHPK3PXP",
    "https://qr.example/c?x=1&secret%3DJBSWY3DPEHPK3PXP",
    "otpauth://totp/ACME Co:jane?secret&#61;JBSWY3DPEHPK3PXP&issuer=ACME Co",  # "=" as an HTML entity
    "otpauth://totp/ACME Co:jane?secret&#x3d;JBSWY3DPEHPK3PXP&issuer=ACME Co",
    "otpauth://totp/ACME Co:jane?secret&equals;JBSWY3DPEHPK3PXP&issuer=ACME Co",
    "otpauth://totp/ACME Co:jane?secret&#061;JBSWY3DPEHPK3PXP&issuer=ACME Co",
    "otpauth://totp/ACME Co:jane?secret&#61JBSWY3DPEHPK3PXP&issuer=ACME Co",
    '{"u": "otpauth\\u003a//totp/ACME Co:jane?secret\\u003dJBSWY3DPEHPK3PXP"}',
], ids=["space-in-label", "lower-case-seed", "encoded-with-space", "bare-encoded-secret", "equals-decimal",
        "equals-hex", "equals-named", "equals-zero-padded", "equals-no-semicolon", "json-unicode-escape"])
def test_a_seed_is_never_shown_when_a_space_cuts_the_setup_link(page):
    from agent.redact import redact_sensitive_text

    for audience in ("browser", "model", "log"):
        assert "jbswy3dpehpk3pxp" not in redact_sensitive_text(page, force=True, vault=audience).lower()


@pytest.mark.parametrize("code", [
    'import * as OTPAuth from "otpauth";',
    "const uri = otpauth_uri(secret, issuer);",
    "require('otpauth').TOTP",
], ids=["import", "function-name", "require"])
def test_source_code_that_only_names_the_otpauth_library_is_left_alone(code):
    from agent.redact import redact_sensitive_text

    assert redact_sensitive_text(code, force=True, vault="model") == code


class TestReleasedWindowLogScope:
    """Once the payment lock is released, a payment window masks log output only where it is
    the payment stack's own; cron and gateway lines (e.g. 'HTTP Error 503', 'SHA-256', a Discord id) read normally.
    While the lock is held (window not released) every log line stays masked, as before."""

    LINE = "HTTP Error 503: SHA-256 of 18 files, channel 1180512345678901234"

    def _window(self):
        from agent import redact, redact_vault

        redact.clear_vault_redaction_values()
        redact_vault.register_card_window("shopping", digits=("4111111111111111", "737"), words=("Ada Lovelace",))

    def test_a_held_window_masks_every_log_line(self):
        from agent import redact

        try:
            self._window()
            with redact.log_source("cron.scheduler"):
                out = redact.redact_sensitive_text(self.LINE, force=True, vault="log")
            assert "503" not in out and "256" not in out and "1180512345678901234" not in out
        finally:
            redact.clear_vault_redaction_values()

    @pytest.mark.parametrize("logger", ["cron.scheduler", "gateway.run", "agent.tool_executor", "browsers", ""])
    def test_a_released_window_leaves_other_log_lines_readable(self, logger):
        from agent import redact, redact_vault

        try:
            self._window()
            assert redact_vault.release_card_window("shopping", keep_for_browser=True)
            with redact.log_source(logger):
                assert redact.redact_sensitive_text(self.LINE + ", Ada Lovelace", force=True,
                                                    vault="log") == self.LINE + ", Ada Lovelace"
        finally:
            redact.clear_vault_redaction_values()

    @pytest.mark.parametrize("logger", ["tools.browser_payment_surface", "tools.browser_supervisor_dialogs",
                                        "tools.payment_consent_prompt", "browser.desktop_profile",
                                        "agent.browser_registry", "agent.vault_payment_card",
                                        "gateway.payment_approval", "plugins.browser.browserbase.provider",
                                        "hermes.cdp.transport", "hermes_agent.tools.browser_vault_tool"])
    def test_a_released_window_keeps_masking_the_payment_stacks_log_lines(self, logger):
        from agent import redact, redact_vault

        try:
            self._window()
            assert redact_vault.release_card_window("shopping", keep_for_browser=True)
            with redact.log_source(logger):
                out = redact.redact_sensitive_text("cvc 737 card 4111 1111 1111 1111 Ada Lovelace", force=True,
                                                   vault="log")
            assert out == "cvc ••• card •••• •••• •••• •••• «redacted-card»", out
        finally:
            redact.clear_vault_redaction_values()

    def test_a_released_window_masks_log_text_written_inside_a_browser_tool_call(self):
        from agent import redact, redact_vault

        try:
            self._window()
            assert redact_vault.release_card_window("shopping", keep_for_browser=True)
            inside = redact_vault.for_browser_task(
                lambda args, **kw: redact.redact_sensitive_text("cvc 737", force=True, vault="log"))
            assert inside({}, task_id="t1") == "cvc •••"
            with redact_vault.browser_result_slot("research"):
                assert redact.redact_sensitive_text("cvc 737", force=True, vault="log") == "cvc •••"
            assert redact.redact_sensitive_text("cvc 737", force=True, vault="log") == "cvc 737"
        finally:
            redact.clear_vault_redaction_values()

    def test_the_log_formatter_scopes_a_released_window_by_the_records_logger(self):
        import logging

        from agent import redact, redact_vault

        log = redact.RedactingFormatter("%(message)s")

        def record(name):
            return logging.LogRecord(name, logging.INFO, __file__, 1, "cvc 737, Ada Lovelace", None, None)

        try:
            self._window()
            assert log.format(record("cron.scheduler")) == "cvc •••, «redacted-card»"  # held: masked everywhere
            assert redact_vault.release_card_window("shopping", keep_for_browser=True)
            assert log.format(record("cron.scheduler")) == "cvc 737, Ada Lovelace"
            assert log.format(record("tools.browser_vault_tool")) == "cvc •••, «redacted-card»"
        finally:
            redact.clear_vault_redaction_values()


@pytest.mark.parametrize("value", ["N3w-pass word/42", "abcd-1234"])  # a new password, a recovery code
def test_fork_registered_value_masked_by_upstream_scrubbers(value):
    """One registry: what a vault action registers before it writes is masked by the stream scrubber (also cut in
    two chunks), by the cut-site pass and by the structured redactor, on a plain leaf and inside embedded JSON."""
    import json

    from agent import redact
    from agent.redact_structured import redact_structured
    from agent.redaction.exact_stream import ExactValueStreamScrubber, redact_exact_values
    from tools import browser_vault_tool

    try:
        redact.clear_vault_redaction_values()
        assert browser_vault_tool._register_redactions([value]) is None
        text = f"the page shows {value} now"
        cut = text.index(value) + 4
        scrubber = ExactValueStreamScrubber()
        streamed = scrubber.feed(text[:cut]) + scrubber.feed(text[cut:]) + scrubber.flush()
        shown = redact_structured({"note": text, "body": json.dumps({"field": value}), "n": 7})
        assert value not in streamed and streamed.startswith("the page shows ") and streamed.endswith(" now")
        assert value not in redact_exact_values(text)
        assert value not in json.dumps(shown) and shown["n"] == 7
    finally:
        redact.clear_vault_redaction_values()
