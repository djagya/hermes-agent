"""Browser control's lock record for the live payment tests, answered the way live control does (control-v1
``Hermes.paymentSurfaceOwner`` and ``Hermes.notePayment``): a real Chromium refuses those methods, so a managed-mode
fill on it fails closed as ``payment_lock_orphaned``."""

from __future__ import annotations


class ControlRecord:
    """Browser control's lock record, answered the way live control does (control-v1 ``Hermes.paymentSurfaceOwner``
    and ``Hermes.notePayment``) on the real supervisor's socket: bare Chromium refuses those methods. The slot is
    unlocked (so ``browser_payment_orphan.meet`` goes on); a note is acknowledged and kept in ``notes`` (the "no
    acknowledgement, no press" rule: a press is noted here before it goes out). ``refuse``: an older control, which
    answers every Hermes.* method with an error. Everything else goes to Chromium."""

    UNLOCKED = {"locked": False, "native_connected": False, "claimed_at": 0, "own": False, "presses": 0, "known": True,
                "ordered": False, "settled": False, "human_had": False, "asks": False, "closes": 0, "ended": []}

    def __init__(self, sup, refuse=False):
        self.refuse, self.methods, self.notes, self._cdp = refuse, [], [], sup._cdp

    async def __call__(self, method, params=None, **kwargs):
        if not method.startswith("Hermes."):
            return await self._cdp(method, params, **kwargs)
        self.methods.append(method)
        if self.refuse or method not in ("Hermes.paymentSurfaceOwner", "Hermes.notePayment"):
            raise RuntimeError("CDP error on id=0: {'message': 'cdp_method_blocked'}")
        if method == "Hermes.paymentSurfaceOwner":
            return {"result": dict(self.UNLOCKED)}
        self.notes.append(params["kind"])
        return {"result": {"noted": params["kind"], "claimed_at": params["claimed_at"]}}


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
