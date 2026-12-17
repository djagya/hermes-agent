"""Browser control's lock record for the live payment tests, answered the way live control does (control-v1
``Hermes.paymentSurfaceOwner``): a real Chromium refuses those methods, so a managed-mode
fill on it fails closed as ``payment_lock_orphaned``."""

from __future__ import annotations


class ControlRecord:
    """Browser control's lock record, answered at the supervisor's ``_cdp`` seam the way live control answers
    ``Hermes.paymentSurfaceOwner`` for an unlocked slot (so ``browser_payment_orphan.meet`` goes on). These tests
    claim no lock and press nothing, so no other ``Hermes.*`` method is answered (a note on an unlocked slot is
    refused by live control too). ``refuse``: an older control, which refuses every ``Hermes.*`` method. Everything
    else goes to Chromium."""

    UNLOCKED = {"locked": False, "native_connected": False, "claimed_at": 0.0, "own": False, "presses": 0, "known": True,
                "ordered": False, "settled": False, "human_had": False, "asks": False, "closes": 0, "ended": []}

    def __init__(self, sup, refuse=False):
        self.refuse, self.methods, self._cdp = refuse, [], sup._cdp

    async def __call__(self, method, params=None, **kwargs):
        if not method.startswith("Hermes."):
            return await self._cdp(method, params, **kwargs)
        self.methods.append(method)
        if self.refuse or method != "Hermes.paymentSurfaceOwner":
            raise RuntimeError("CDP error on id=0: {'message': 'cdp_method_blocked'}")
        return {"result": dict(self.UNLOCKED)}


def managed_seams(sup, monkeypatch, refuse=False):
    """The managed-mode seams (lease route, capture guard, A9 claim) faked around a real Chromium page, and control's
    lock record on ``sup``'s socket (:class:`ControlRecord`, returned)."""
    control = ControlRecord(sup, refuse)
    monkeypatch.setattr(sup, "_cdp", control)
    monkeypatch.setattr("tools.browser_vault_tool._is_managed", lambda: True)
    monkeypatch.setattr("tools.browser_vault_tool._managed_supervisor", lambda task_id, admit=False: sup)
    monkeypatch.setattr("tools.browser_vault_tool._bot_desktop_browser_session", lambda task_id: False)
    monkeypatch.setattr("tools.browser_use_cli.vault_route", lambda task_id: {"lease": "live", "token": "t"})
    monkeypatch.setattr("tools.browser_control_route.set_capture_guard", lambda lease, token: (True, ""))
    monkeypatch.setattr("tools.browser_payment_surface.claim_payment_surface", lambda s, i: None)
    return control
