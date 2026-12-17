"""Real isolated Chromium: a payment fill against an older browser control (dlz, 12-17).

HERMES_E2E_BROWSER=1 scripts/run_tests.sh -m integration this file. The record the other live files fake
(``tests/tools/browser_control_record_fake.py``) is here refused, as an older control refuses it.
"""

from __future__ import annotations

import os

import pytest

from tests.tools import test_browser_vault_payment_live as live
from tests.tools.browser_control_record_fake import managed_seams
from tests.tools.test_browser_vault_payment_live import _fa_fill, _fa_setup, _fa_top, navigate

payment_browser = live.payment_browser  # the fixture: one isolated Chromium and two synthetic HTTPS origins

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("HERMES_E2E_BROWSER") != "1", reason="explicit isolated browser opt-in required"),
]


def test_an_older_control_that_refuses_the_record_fails_closed(payment_browser, tmp_path, monkeypatch, caplog):
    """Browser control answers the record's method with an error (an older control): the fill is refused as
    payment_lock_orphaned (the owner is asked, never "go on as before") and writes nothing."""
    sup, origins, card = _fa_setup(payment_browser, tmp_path, monkeypatch)
    control = managed_seams(sup, monkeypatch, refuse=True)
    monkeypatch.setattr("tools.browser_vault_payment.destination_policy", lambda: (True, "live", False))
    navigate(sup, origins["merchant"] + "/fa/retain")
    out = _fa_fill(sup, origins, card, caplog)
    assert out["success"] is False and out["error_type"] == "payment_lock_orphaned", out
    assert "older browser control" in out["error"], out
    assert set(_fa_top(sup)[0].values()) == {"empty"} and control.notes == []
    assert set(control.methods) == {"Hermes.paymentSurfaceOwner"}  # refused there; nothing was closed or answered
