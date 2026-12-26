"""D-0878 a (owner 2026-11-24): Sera takes a card payment back after the owner took the tab and pressed Return to
Sera. The real CDPSupervisor (its ``_run`` loop, the 403 exit, the registry, the real attach) on a fake
browser-control socket that also serves the payment tab's page, entered through the vault tool
(``_payment_surface_action``). The fake control keeps the contract the monolith side builds: a ticket from the lock's
native connection, an adoption with that ticket on a later connection, every other connection refused while locked.
D-0942 a, D-0961 (owner 2026-11-25): after the return only the owner's tap on a fresh approval card lets Sera
press, and then she presses what the checkout needs; the card says what one read of the page showed (that read never
decides a press) and how often she already pressed Pay. The fresh card goes through the real ``fill_payment``
(facts, card text, claim, binding); the inspection and the commit are faked.
No real Chrome; synthetic data."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import errno
import itertools
import json
import re
import secrets
import threading
import time
from types import SimpleNamespace

import pytest
import websockets

from hermes_constants import hermes_home_key, reset_hermes_home_override, set_hermes_home_override
from tests.tools import test_browser_payment_detect as shop
from tests.tools.test_browser_payment_done import STRIPE
from tests.tools.test_browser_payment_native_recovery import FakeWS
from tests.tools.test_browser_payment_surface_honesty import _row
from tests.tools.test_browser_vault_payment_destination import _CARD_FORM, _KPS_URL, _PAGE, _desc
from tests.tools.test_browser_vault_payment_destination_frames import _BadFrame
from tests.waiting import wait_until
from tools import browser_payment_detect as detect
from tools import browser_payment_done as done
from tools import browser_payment_orphan as record
from tools import browser_payment_return as ret
from tools import browser_payment_surface as surface
from tools import browser_supervisor as bs
from tools import browser_supervisor_payment as sp
from tools import browser_vault_payment as bvp
from tools import browser_vault_tool as vault_tool
from tools import payment_consent_prompt as prompt

TICKET, ADOPT = "Hermes.paymentSurfaceTicket", "Hermes.adoptPaymentSurface"  # control-v1 ``cdp_methods``
LEASE = "ws://127.0.0.1:9/devtools/browser/lease-%d"
INSPECTED = SimpleNamespace(page_id="TAB", merchant_origin=shop.SHOP, tree=shop.CHECKOUT, unreviewed_origins=(),
                            documents=(SimpleNamespace(frame_id="CARD", origin=STRIPE,
                                                       controls=(SimpleNamespace(token="cc-number"),)),))
PAID = {"page": shop.THANKS, "rows": [_row("Weiter einkaufen", role="link"), _row("Jetzt kaufen", role="link", i=1)]}
CART = {"items": [{"description": "16 Pakete", "quantity": 1}], "total": "22.66", "currency": "EUR"}
APPROVE = "Approve confirms you have not already paid this purchase. Sera fills the card and presses Pay for 22.66 EUR."
PRESS_ONLY = ("Approve confirms you have not already paid this purchase. Sera presses Pay for 22.66 EUR (the card is "
              "already entered on the page).")
PRESSED = "<b>Sera already pressed Pay or another checkout button %s in this payment; check your e-mail or bank before you approve.</b>"
META = SimpleNamespace(id="h", kind="payment", label="Card", allowed_origins=(shop.SHOP,), origin=None,
                       payment_scope="bound", payment_frame_origins=())
BACKEND = SimpleNamespace(name="local", get_meta=lambda h: META, resolve_secret=lambda h: {"n": "synthetic"})
_ids = itertools.count(1)


class Refused(Exception):
    """The WebSocket upgrade's 403: control refuses a lease that ended."""

    status_code = 403


class Control:
    """browser-control as the fork sees it over CDP: one live agent lease, the lock with its native connection and
    its adoption ticket; every other call is answered by the payment tab's page (the detection tests' shop)."""

    def __init__(self):
        self.page = shop.ShopSup([shop.CHECKOUT])
        self.page.page.update(shop.CART)
        self.lease, self.sockets, self.calls = 1, [], []
        self.lock, self.native, self.ticket, self.adopts = set(), None, None, True
        # control's lock record (control-v1 Hermes.paymentSurfaceOwner): the current lock's key and facts, the slot's
        # unanswered ended rows; ``own``: whether the asking lease runs the claiming task (control computes it; a
        # Flow's leases all run its task, so True unless a test lets another task ask)
        self.claimed_at, self.facts, self.ended, self.own, self.stamps = 0.0, {}, [], True, itertools.count(1)
        self.gone, self.slow = set(), False  # closed owning tabs not yet seen destroyed; its watcher is slow
        self.silent, self.refuse = set(), set()  # methods control does not answer (unreachable) / refuses (older)
        self.fault, self.fired = None, False  # (index in ``calls``, "fail" | "slow" | "never"): that call's reply
        self.adopt_reply = None  # what a granted adoption answers instead
        self.tabs = {}  # target id -> (opener id or None, url): other tabs of the browser

    async def connect(self, url, **_kwargs):
        if url != LEASE % self.lease:
            raise Refused()
        self.sockets.append(FakeWS(self))
        return self.sockets[-1]

    def handle(self, ws, msg):
        at = len(self.calls)
        self.calls.append((ws, msg.get("method"), msg.get("params") or {}))
        if msg.get("method") in self.silent:  # nothing changes, nothing comes back
            return None
        if msg.get("method") in self.refuse:  # an older control: the method is not forwarded
            return {"id": msg["id"], "error": {"message": "cdp_method_blocked: not forwarded"}}
        try:
            reply = {"id": msg["id"], "result": self.answer(ws, *self.calls[-1][1:], msg.get("sessionId"))}
        except RuntimeError as exc:
            reply = {"id": msg["id"], "error": {"message": str(exc)}}
        if self.fault and self.fault[0] == at:  # control did its part; the answer is what goes wrong
            self.fired = True
            if self.fault[1] == "fail":
                return {"id": msg["id"], "error": {"message": "injected"}}
            if self.fault[1] == "slow":
                ws.loop.call_later(0.6, ws.queue.put_nowait, json.dumps(reply))
            return None
        return reply

    def answer(self, ws, method, params, sid):
        if self.native is not None and self.native.closed:  # the lock's native connection ended; the lock stays
            self.native = None
        locked = bool(self.lock)
        record_method = {surface.CLAIM_METHOD: self.claim, record.NOTE_METHOD: self.note,
                         record.ANSWER_METHOD: self.answer_lock, record.CLOSE_METHOD: self.close,
                         record.OWNER_METHOD: lambda _ws, _params: self.owner()}.get(method)
        if record_method is not None:
            return record_method(ws, params)
        if method == surface.STATUS_METHOD:
            return {"locked": locked, "native": locked and ws is self.native, "tabs": sorted(self.lock),
                    "unverified": False}
        if method == TICKET:
            if not (self.adopts and locked and ws is self.native):
                raise RuntimeError("cdp_method_blocked" if not self.adopts else "payment_surface_unavailable")
            self.ticket = secrets.token_hex(32)
            return {"ticket": self.ticket}
        if method == ADOPT:
            if not (self.adopts and locked and self.native is None and self.ticket
                    and params.get("ticket") == self.ticket):
                raise RuntimeError("cdp_method_blocked" if not self.adopts else "payment_surface_unavailable")
            self.native, self.ticket = ws, None
            return self.adopt_reply or {"adopted": True, "locked": True, "tabs": sorted(self.lock),
                                        **({"claimed_at": self.claimed_at} if params.get("notes") is True else {})}
        if locked and ws is not self.native and method != "Target.getTargets":
            raise RuntimeError("payment_surface_locked")  # the splice's filter on every connection but the native
        if method == "Target.attachToTarget":
            tab = params["targetId"]
            return {"sessionId": "S-page" if tab == "TAB" else "S-other"}
        if method == "Target.closeTarget" and params.get("targetId") == "TAB":
            self.release("auto:tab-destroyed")
        out = self.page.answer(method, params, sid)
        if method == "Target.getTargets":
            out["targetInfos"] += [{"targetId": tab, "type": "page", "url": url, **({"openerId": opener} if opener else {})}
                                   for tab, (opener, url) in self.tabs.items()]
        if method == "Page.getFrameTree":  # as Chrome answers it: every frame with its origin
            origins = {row[0]: row[3] for row in self.page.tree}
            nodes = [out["frameTree"]]
            for node in nodes:
                node["frame"]["securityOrigin"] = origins[node["frame"]["id"]]
                nodes.extend(node["childFrames"])
        return out


    def claim(self, ws, params):
        locked = bool(self.lock)
        if locked and ws is not self.native or set(params) - {"tabs", "notes"} or params.get("notes", True) is not True:
            raise RuntimeError("payment_surface_unavailable")
        if not locked:
            self.claimed_at = 1.8e9 + next(self.stamps)
            self.facts = dict(presses=0, known=True, ordered=False, settled=False, human_had=False)
        self.facts["known"] = self.facts["known"] and params.get("notes") is True
        self.lock, self.native = self.lock | set(params["tabs"]), ws
        return {"claimed": True, "locked": True, "tabs": sorted(self.lock),
                **({"claimed_at": self.claimed_at} if params.get("notes") else {})}

    def note(self, ws, params):
        if not (self.lock and ws is self.native and set(params) == {"kind", "claimed_at"}
                and params["kind"] in ("press", "ordered", "settled") and params["claimed_at"] == self.claimed_at):
            raise RuntimeError("payment_surface_unavailable: the note")
        kind = params["kind"]
        if kind == "press":
            self.facts["presses"] += 1
        else:
            self.facts[kind] = True
        if kind != "settled":
            self.facts["settled"] = False
        return {"noted": kind, "claimed_at": self.claimed_at,
                **{k: self.facts[k] for k in ("presses", "known", "ordered", "settled", "human_had")}}

    def close(self, ws, params):
        if not self.lock or self.native is not None:
            raise RuntimeError("payment_surface_unavailable: a native connection is open")
        return {"slot_id": "s1", "closed": self.close_owning()}

    @staticmethod
    def asks(facts):
        return not facts["settled"] and (facts["presses"] > 0 or not facts["known"] or facts["ordered"]
                                         or facts["human_had"])

    def _facts(self, facts):
        return {"own": self.own, **{k: facts[k] for k in ("presses", "known", "ordered", "settled", "human_had")},
                "asks": self.asks(facts), "closes": facts.get("closes", 0)}

    def owner(self):
        locked = bool(self.lock)
        facts = self.facts if locked else dict(presses=0, known=True, ordered=False, settled=False, human_had=False)
        return {"locked": locked, "native_connected": self.native is not None,
                "claimed_at": self.claimed_at if locked else 0.0, **self._facts(facts),
                "ended": [{"claimed_at": row["claimed_at"], **self._facts(row), "ended_by": row["ended_by"],
                           "ended_at": 1.9e9} for row in self.ended]}

    def answer_lock(self, ws, params):
        at = params.get("claimed_at")
        rows = [row for row in self.ended if row["claimed_at"] == at]
        if set(params) != {"claimed_at"} or not rows:  # the current lock has no row to answer
            raise RuntimeError("payment_lock_answer_refused: no unanswered ended record of that lock")
        if self.asks(rows[0]) and not (self.lock and ws is self.native):
            raise RuntimeError("payment_lock_answer_refused: the record asks the owner; only a native connection answers it")
        self.ended.remove(rows[0])
        return {"answered": True, "claimed_at": at}

    def human_take(self):
        """The owner takes the slot (a human lease): a lock that holds records it."""
        if self.lock:
            self.facts.update(human_had=True, settled=False)

    def close_owning(self):
        """control's close (its auto-clear after the payment hold, an operator, the board, a task): the owning tabs
        that are still open closed; its watcher sees them destroyed and releases the lock (later when ``slow``)."""
        targets = sorted(self.lock - self.gone)
        self.gone |= set(targets)
        if targets:  # control's close row of the lock
            self.facts["closes"] = self.facts.get("closes", 0) + 1
        if not self.slow:
            self.release("auto:tab-destroyed")
        return targets

    def release(self, by="auto:tab-destroyed"):
        """Every release moves the lock's record into an ended row."""
        if self.lock:
            self.ended.append({"claimed_at": self.claimed_at, **self.facts, "ended_by": by})
        self.lock, self.native, self.ticket, self.gone = set(), None, None, set()

    def closes(self):
        return [c for c in self.calls if c[1] == record.CLOSE_METHOD]

    def adoptions(self):
        return [c for c in self.calls if c[1] == ADOPT]

_KUSTOM, _PAYPAL = "https://js.live.kustom.co", "https://www.paypal.com"  # a reviewed wrapper; a provider that is off
_WIDGET = "https://widget.example"  # an origin the registry does not know


def _frame(fid, url, parent="top"):
    return fid, "L-" + fid, url, "/".join(url.split("/")[:3]), parent


class _ShopPage(_BadFrame):
    """What both inspection passes read after a return, for real: the shop's page and ``frames`` (a frame "covered" is
    shown but not exposed) holding the card fields ``controls``; one frame cannot be read (``_BadFrame``). ``later``:
    what changes once the discovery starts; ``budget``: the discovery's, in seconds; ``strict``: its strict rule."""

    def __init__(self, *frames, controls=None, how="", bad="other", later=None, budget=None, strict=False):
        super().__init__((_PAGE[0], *frames), controls or {}, how, bad)
        self.shown, self.later, self.budget, self.strict = {"covered"}, later or {}, budget, strict

    async def _inspect_payment(self, *args, unreviewed=False, **kwargs):
        if unreviewed:
            vars(self).update(self.later)
            kwargs.update(budget=self.budget, strict_exposure=self.strict)
        return await super()._inspect_payment(*args, unreviewed=unreviewed, **kwargs)


_CVC = [_desc(0, "cc-csc")]


def _past_card():
    """A page past its card step: the provider's frame in its checkout frame is still there, without a card field."""
    return _ShopPage(_frame("wrap", _KUSTOM + "/checkout"), _frame("other", STRIPE + "/v3/helper", "wrap"))


class Flow:
    """One purchase of one task: Sera's fill, the owner's take and return, Sera's payment calls."""

    def __init__(self, env):
        self.ctl, self.monkeypatch = Control(), env.monkeypatch
        env.ctl = self.ctl
        self.task = f"t-return-{next(_ids)}"
        env.tasks.append(self.task)

    def sup(self):
        return vault_tool._managed_supervisor(self.task)

    def fill(self):
        """A card fill the owner approved with the total on its card: the claim, and the total bound to it."""
        sup = self.sup()
        assert surface.claim_payment_surface(sup, INSPECTED) is None
        assert surface.record_approved_total(sup, 2266, "EUR", ("TOP", "L0"), shop.SHOP) is True
        return sup

    def take(self):
        """The owner takes the tab: control fences Sera's lease and closes its sockets; her supervisor's redial is
        refused and it ends."""
        first = self.ended = bs.SUPERVISOR_REGISTRY.get(self.task)
        self.ctl.lease, self.ctl.native = 0, None
        self.ctl.human_take()
        for ws in self.ctl.sockets:
            if not ws.closed:
                ws.drop()
        wait_until(lambda: not first._thread.is_alive(), what="the fenced supervisor ended")
        assert bs.SUPERVISOR_REGISTRY.get(self.task) is None

    def give_back(self):
        self.ctl.lease = 2  # Return to Sera: a new agent lease on the same slot, the lock kept

    def act(self, ref=None, **kwargs):
        return json.loads(vault_tool._payment_surface_action(self.task, ref, **kwargs))

    def press(self, caption, **kwargs):
        """payment_controls, then payment_click on the top document's control ``caption`` (a refusal of either)."""
        listed = self.act()
        if not listed.get("success"):
            return listed
        with surface._LOCK:
            issued = dict(surface._ISSUED.get(self.sup()) or {})
        key = "|".join(self.ctl.page.tree[0][:2])
        refs = [r for r, spec in issued.items() if spec[0] == key and spec[3] == caption]
        assert len(refs) == 1, (caption, sorted(issued.values()), listed)
        return self.act(refs[0], **kwargs)

    def presses(self):
        return [c for c in self.ctl.calls if c[1] == "Input.dispatchMouseEvent" and c[2].get("type") == "mousePressed"]

    def close(self):
        return json.loads(vault_tool._payment_close_action(self.task))

    def card_fill(self, answer="accept", commit=True, cart=CART, during=None, past=False, shows="matched"):
        """Sera fills the card (again) through the real ``fill_payment``: ``(its result, the approval card as the
        owner saw it or None)``. ``answer``: the owner's (accept, decline, cancel: no answer in time); ``during``: runs
        while the card waits; ``commit``: whether the fill itself then succeeds; ``past``: the page has no card form
        (a ``_ShopPage``, which both real passes inspect; True: ``_past_card``; "bank": a bank's 3-D Secure page in the
        payment tab, another origin than the shop's); ``shows``: the page check of the stated total on the card page
        ("not_found": the card is fill-only)."""
        sup, cards = self.sup(), []
        inspected = SimpleNamespace(
            **vars(INSPECTED), consumed=False, owner=sup, frame_origin=STRIPE, operation_id="f" * 32,
            expires_at=time.monotonic() + 120, target_origins=(STRIPE,), page_match=(shows, "the merchant page"),
            merchant_match=shows, prompt=lambda: {"merchant_origin": shop.SHOP, "target_origin": STRIPE,
                                                      "fields": ["cc-number"], "checks": []})

        def inspect(*a, unreviewed=False, **k):
            if not sup.snapshot().active:  # as the real inspection: it reads the attached payment tab
                raise bvp.PaymentPolicyError("Supervised browser required")
            if past == "bank":
                raise bvp.PaymentPolicyError("Merchant origin mismatch")
            if past:
                page = _past_card() if past is True else past
                return asyncio.run(page._inspect_payment("", (), (STRIPE,), unreviewed=unreviewed))
            return inspected

        sup.inspect_payment, sup.payment_is_current = inspect, lambda i: True
        sup.arm_payment_auto, sup.discard_payment = lambda i: False, lambda i: None
        sup.commit_payment = lambda i, f, strict=False: {"success": commit}

        def consent(message, description, **kwargs):
            cards.append(prompt.render_html(prompt.PaymentPromptFacts.from_dict(kwargs["payment"]), budget_utf16=4096))
            if during:
                during(inspected)
            return answer

        self.monkeypatch.setattr("tools.approval_prompt.request_elicitation_consent", consent)
        out = json.loads(bvp.fill_payment(BACKEND, META, self.task, cart=cart))
        return out, (cards[0] if cards else None)


@pytest.fixture
def env(monkeypatch):
    env = SimpleNamespace(ctl=None, tasks=[], monkeypatch=monkeypatch)
    real_sleep = asyncio.sleep

    async def connect(url, **kwargs):
        return await env.ctl.connect(url, **kwargs)

    monkeypatch.setattr(websockets, "connect", connect)
    monkeypatch.setattr(asyncio, "sleep", lambda delay, *a: real_sleep(min(delay, 0.02), *a))  # the redial backoff
    monkeypatch.setattr(bs, "PAYMENT_RECOVERY_POLL_S", 0.05)
    monkeypatch.setattr(surface, "_SETTLE_S", 0.02)
    monkeypatch.setattr(surface, "_SETTLE_POLL_S", 0.01)
    monkeypatch.setattr(done, "_WAIT_S", 2.0)
    monkeypatch.setattr(done, "_POLL_S", 0.05)
    monkeypatch.setattr(vault_tool, "_is_managed", lambda: True)
    # the live config (monolith hermes/identity/config.yaml: vault.payment_destination_consent: true)
    monkeypatch.setattr(bvp, "destination_policy", lambda: (True, "gen", False))
    monkeypatch.setattr("tools.browser_use_cli.vault_route",
                        lambda task_id: {"lease": "l", "cdp": LEASE % env.ctl.lease, "token": "t"})
    monkeypatch.setattr("tools.browser_control_route._lease_alive", lambda url, lease: True)
    monkeypatch.setattr("tools.browser_control_route.control_url", lambda: "http://control.invalid")
    monkeypatch.setattr("tools.browser_session_cdp.resolve_cdp_override", lambda url: url)
    monkeypatch.setattr("tools.browser_session_cdp.get_dialog_policy_config",
                        lambda: (bs.DEFAULT_DIALOG_POLICY, bs.DEFAULT_DIALOG_TIMEOUT_S))
    # the fill's other steps (test_browser_payment_surface's ``fill`` fixture): the card read and its guards
    monkeypatch.setattr(vault_tool, "_bot_desktop_browser_session", lambda task_id: False)
    monkeypatch.setattr(prompt, "payment_pay_once_enabled", lambda: True)
    monkeypatch.setattr(bvp, "validate_card", lambda secret: secret)
    monkeypatch.setattr(bvp, "effective_frame_origins", lambda origins: origins)
    monkeypatch.setattr(bvp, "_register_card_redaction", lambda secret, supervisor=None: None)
    monkeypatch.setattr(bvp, "_document_fills", lambda i, s: [{"index": 0, "token": "cc-number", "document": 0}])
    monkeypatch.setattr("tools.browser_control_route.set_capture_guard", lambda lease, token: (True, ""))
    monkeypatch.setattr("tools.browser_payment_privacy.mark_payment_session", lambda *a, **k: None)
    monkeypatch.setattr(record, "_ASKED", set())  # the locks this process already put to the owner: memory per test
    monkeypatch.setattr(record, "window_key", lambda sup: "s1")  # one fake slot: a supervisor made later is its own
    yield env
    for task in env.tasks:
        bs.SUPERVISOR_REGISTRY.stop(task)


def _returned(env, pressed=False, shows=None):
    """Fill, (Sera's own Pay press, after which the checkout still shows its Pay control,) take, (what the page
    shows when the owner is done with it: ``shows``,) Return to Sera."""
    flow = Flow(env)
    flow.fill()
    if pressed:
        assert flow.press("JETZT KAUFEN")["pay_pressed"] is True
    flow.take()
    for key, value in (shows or {}).items():
        flow.ctl.page.page.update(value) if key == "page" else setattr(flow.ctl.page, key, value)
    flow.give_back()
    return flow


def test_after_a_return_only_the_fresh_cards_approval_presses_and_then_what_the_checkout_needs(env):
    flow = _returned(env)
    first = bs.SUPERVISOR_REGISTRY.get(flow.task)
    listed = flow.act()  # Sera's next payment call: her new connection adopted the lock and its record
    assert listed["success"] is True and listed["returned"] is True and "payment_detected" not in listed
    assert "fill the card again" in listed["next"] and listed["presses_in_lock"] == 0
    sup, sockets = flow.sup(), flow.ctl.sockets
    assert flow.ctl.native is sockets[1] and len(sockets) == 2 and sup.snapshot().active is True
    attached = [c for c in flow.ctl.calls if c[0] is sockets[1] and c[1] == "Target.attachToTarget"]
    assert [c[2]["targetId"] for c in attached] == ["TAB"], "the payment tab, and no dialog bridge on a locked slot"
    assert not [c for c in flow.ctl.calls if c[0] is sockets[1] and c[1] == "Fetch.enable"]
    # the approval from before the take does not count, and his word in chat does not either (D-0922 a)
    stale = flow.press("JETZT KAUFEN")
    assert stale["error_type"] == surface.GO_REQUIRED and "No approval from before counts" in stale["error"]
    told = flow.press("JETZT KAUFEN", owner_go=True)
    assert told["error_type"] == surface.GO_REQUIRED and "fill the card again" in told["error"]
    assert "himself" not in told["error"] and flow.presses() == []
    # the fresh card (D-0942 a): what the page showed, and what his tap confirms
    scans = len([c for c in flow.ctl.calls if c[1] == "Runtime.evaluate"])
    out, card = flow.card_fill()
    assert out["success"] is True
    assert APPROVE in card and "<b>No order wording seen on the checked page.</b> This check only advises" in card
    assert "Sera presses through its steps" in card and "already pressed Pay" not in card
    assert "go in chat" not in card and "yourself" not in card
    assert len([c for c in flow.ctl.calls if c[1] == "Runtime.evaluate"]) == scans + 1, "one read of the page"
    assert "next" not in flow.act(), "a fresh approval is bound"
    # D-0961: then Sera presses what the checkout needs: Pay, the shop's own confirm step, Pay once more
    assert flow.press("JETZT KAUFEN")["pay_pressed"] is True
    assert flow.press("BESTÄTIGEN")["success"] is True
    assert flow.press("JETZT KAUFEN")["pay_pressed"] is True and len(flow.presses()) == 3
    listed = flow.act()
    assert listed["returned"] is True and listed["presses_in_lock"] == 3, "the lock stays a returned one"
    assert surface.record_approved_total(first, 2266, "EUR", ("TOP", "L0"), shop.SHOP) is False, "the ended connection"


def test_returned_card_names_earlier_press(env):
    """Opus M1: Sera pressed Pay before the take, and its order went unseen (another tab, an e-mail later, an
    uncertain press). The fresh card says so, and payment_controls counts it; a re-fill and a second return keep
    counting. A second return also voids the fresh approval, and owner_go never counts again in this lock."""
    flow = _returned(env, pressed=True)
    assert flow.act()["presses_in_lock"] == 1
    out, card = flow.card_fill()
    assert out["success"] is True and APPROVE in card and PRESSED % "1 time" in card
    assert flow.press("JETZT KAUFEN")["pay_pressed"] is True
    assert PRESSED % "2 times" in flow.card_fill()[1], "a re-fill in the same lock"
    flow.take()
    flow.ctl.lease = 3  # Return to Sera again, the re-fill's approval unused
    assert flow.act()["presses_in_lock"] == 2 and flow.ctl.native is flow.ctl.sockets[2]
    assert flow.press("JETZT KAUFEN")["error_type"] == surface.GO_REQUIRED and len(flow.presses()) == 2
    assert PRESSED % "2 times" in flow.card_fill()[1] and flow.press("JETZT KAUFEN")["pay_pressed"] is True
    assert surface.claim_payment_surface(flow.sup(), INSPECTED) is None  # a later fill that bound no total
    assert flow.press("JETZT KAUFEN", owner_go=True)["error_type"] == surface.GO_REQUIRED and len(flow.presses()) == 3


def test_press_only_card_offered_on_a_page_without_any_frame(env):
    out, card = _returned(env).card_fill(past=_ShopPage())
    assert out["success"] is True and out["press_only"] is True and PRESS_ONLY in card


def test_press_only_card_offered_with_discovery_on(env):
    """D-0961, with the live config (discovery on: it finds no card control at all on this page): after the return
    the page is past the card step (no card form; the total and Pay on the shop's page). The fill gives the same card
    without the fill: declined, nothing is bound; approved, Pay is pressed. A page with no Pay-like control (the
    thank-you page after the owner paid), one that does not show the total, and a lock that was never returned get no
    such card: the fill's refusal stands."""
    flow = _returned(env, pressed=True)
    out, card = flow.card_fill("decline", past=True)
    assert out["error_type"] == "payment_declined" and PRESS_ONLY in card
    assert flow.press("JETZT KAUFEN")["error_type"] == surface.GO_REQUIRED and len(flow.presses()) == 1
    # a second return while the card waits, adopted before the tap: that tap binds nothing
    out, card = flow.card_fill(past=True, during=lambda _i: (flow.take(), flow.give_back(), flow.act()))
    assert out["error_type"] == "payment_browser_changed" and PRESS_ONLY in card
    assert flow.press("JETZT KAUFEN")["error_type"] == surface.GO_REQUIRED and len(flow.presses()) == 1
    out, card = flow.card_fill(past=True)
    assert out["success"] is True and out["press_only"] is True and "payment_controls" in out["message"]
    assert PRESS_ONLY in card and PRESSED % "1 time" in card and "<b>No order wording seen on the checked page." in card
    assert "One tap covers one purchase at this checkout (Sera presses through its steps)" in card
    assert "Card fields go to" not in card and "Card: " not in card and "fills the card" not in card
    assert "next" not in flow.act(), "the tap bound the total"
    assert flow.press("JETZT KAUFEN")["pay_pressed"] is True and len(flow.presses()) == 2
    for shows in (THANKS, {"pin": NO_TOTAL}, None):
        other = _returned(env, shows=shows) if shows else Flow(env)
        if not shows:  # never returned
            other.fill()
        out, card = other.card_fill(past=True)
        assert card is None and out["error_type"] == "payment_fields_unsupported" and other.presses() == [], out


_NOT_PAST = {  # the page after the return, the refusal's error_type
    "complete form, its unknown wrapper unread": (
        lambda: _ShopPage(_frame("wrap", _WIDGET + "/checkout"), _frame("card", _KPS_URL, "wrap"),
                          controls={"card": _CARD_FORM}, how="unreadable", bad="wrap"), "payment_policy_refused"),
    "reviewed form complete only since the reviewed pass": (
        lambda: _ShopPage(_frame("card", STRIPE + "/v3/card"), later={"controls": {"card": _CARD_FORM}}),
        "payment_policy_refused"),
    "shop's page unread in the discovery": (
        lambda: _ShopPage(bad="top", later={"how": "unreadable"}), "payment_policy_refused"),
    "shop's frame unread under an unknown frame": (
        lambda: _ShopPage(_frame("wrap", _WIDGET + "/ad"), _frame("other", _PAGE[0][3] + "/pay", "wrap"),
                          how="unreadable"), "payment_policy_refused"),
    "covered form, no time for the shown pass": (
        lambda: _ShopPage(_frame("covered", _KPS_URL), controls={"covered": _CARD_FORM},
                          budget=sp._INSPECT_CLEANUP_RESERVE_S), "payment_fields_unsupported"),
    "covered form, a hung provider frame took the time": (
        lambda: _ShopPage(_frame("other", _PAYPAL + "/smart/buttons"), _frame("covered", _KPS_URL), how="raw",
                          controls={"covered": _CARD_FORM}, budget=sp._INSPECT_CLEANUP_RESERVE_S),
        "payment_fields_unsupported"),
    "covered form, the strict rule leaves it out": (
        lambda: _ShopPage(_frame("covered", _KPS_URL), controls={"covered": _CARD_FORM}, strict=True),
        "payment_fields_unsupported"),
    "covered CVC, seen by the shown pass": (
        lambda: _ShopPage(_frame("covered", _KPS_URL), controls={"covered": _CVC}), "payment_fields_unsupported"),
    "card page of a provider that is off, unread": (
        lambda: _ShopPage(_frame("other", _PAYPAL + "/smart/card-field"), how="unreadable"),
        "payment_page_unverifiable"),
    "CVC-only frame of a provider that is off": (
        lambda: _ShopPage(_frame("other", _PAYPAL + "/smart/card-field"), controls={"other": _CVC}),
        "payment_fields_unsupported"),
    "holder and postcode in a reviewed wrapper": (
        lambda: _ShopPage(_frame("other", _KUSTOM + "/checkout"),
                          controls={"other": [_desc(0, "cc-name"), _desc(1, "postal-code")]}),
        "payment_fields_unsupported"),
    **{f"{how} frame": (lambda how=how: _ShopPage(_frame("other", _KUSTOM + "/checkout"), how=how), error)
       for how, error in (("unjudgeable", "payment_page_unverifiable"), ("oversized", "payment_page_too_large"),
                          ("raw", "payment_page_unverifiable"))},
}
_DISCOVERY_OFF = {
    "no card field": _past_card,
    "holder name in a reviewed wrapper": lambda: _ShopPage(
        _frame("other", _KUSTOM + "/checkout"), controls={"other": [_desc(0, "cc-name")]}),
    "complete form in an unknown frame": lambda: _ShopPage(_frame("card", _WIDGET + "/pay"), controls={"card": _CARD_FORM}),
}


def _no_press_only_card(env, page, error):
    flow = _returned(env)
    out, card = flow.card_fill(past=page)
    assert card is None and out["error_type"] == error, out
    assert "takes no card fill" in out["error"] and "payment_close" in out["error"]  # what was seen, the next step
    assert "secret" not in out["error"] and not _HANDS_OFF.search(out["error"])  # no raw error, no step for the owner
    assert flow.press("JETZT KAUFEN")["error_type"] == surface.GO_REQUIRED and flow.presses() == []


@pytest.mark.parametrize("case", list(_NOT_PAST))
def test_a_frame_that_may_be_a_card_step_after_a_return_offers_no_press_only_card(env, case):
    """The page is past its card step only when the last pass read every shown frame it looks at and none holds a card
    field, whatever origin it is on."""
    page, error = _NOT_PAST[case]
    _no_press_only_card(env, page(), error)


@pytest.mark.parametrize("case", list(_DISCOVERY_OFF))
def test_no_press_only_card_with_discovery_off(env, case):
    """The reviewed pass does not read unknown frames, so it never says the page is past its card step."""
    env.monkeypatch.setattr(bvp, "destination_policy", lambda: (False, "gen", False))
    _no_press_only_card(env, _DISCOVERY_OFF[case](), "payment_policy_refused")


def test_a_refused_fill_after_a_fill_only_tap_is_not_repeated(env):
    """The owner moved the page on to the total and Pay, but with the discovery off no Pay-only card comes: every text
    she can ask for says that a refused fill means a new checkout."""
    flow = _returned(env, shows=CARD_STEP)
    assert flow.card_fill(shows="not_found")[0]["success"] is True
    _page_is(flow, REVIEW)
    env.monkeypatch.setattr(bvp, "destination_policy", lambda: (False, "gen", False))
    out, card = flow.card_fill(past=True)
    for text in (out["error"], flow.act()["next"], json.loads(vault_tool._payment_done_action(flow.task, ""))["error"]):
        assert card is None and "when this page already refused that fill" in text and "payment_close" in text, text


def _reload(flow):
    """The shop's page loads again as a new top document (same frame, new loader)."""
    old = flow.ctl.page.tree
    flow.ctl.page.tree = ((old[0][0], "L9", *old[0][2:]),) + tuple(old[1:])


def test_press_only_after_reload_before_press_gets_new_card(env):
    """Opus r6 L2: the press-only approval binds the top document it was read in. That document reloads before the
    first press: the press is refused and Sera is sent to fill again, which gives a fresh press-only card; after its
    tap she presses. Once a press of an approval was admitted, no further press-only card replaces it."""
    flow = _returned(env, pressed=True)
    assert flow.card_fill(past=True)[0]["press_only"] is True
    _reload(flow)
    first = flow.press("JETZT KAUFEN")
    assert first["error_type"] == surface.TOTAL_CHANGED and "payment_close" in first["error"], first
    assert len(flow.presses()) == 1
    out, card = flow.card_fill(past=True)
    assert out["press_only"] is True and PRESS_ONLY in card and PRESSED % "1 time" in card, out
    assert flow.press("JETZT KAUFEN")["pay_pressed"] is True and len(flow.presses()) == 2
    out, card = flow.card_fill(past=True)
    assert card is None and out["error_type"] == "payment_fields_unsupported", out


_HANDS_OFF = re.compile(r"tell (him|the owner)|himself|yourself|by hand|go in chat|unless danil|ask the owner",
                        re.IGNORECASE)
PIN = {"state": "matched", "labelled": [2266], "stated": 1, "unclear": False}  # the page shows the stated total
NO_TOTAL = {"state": "not_found", "labelled": [], "stated": 0, "unclear": False}
SHIPPING = {"page": {"title": "Versand", "text": "Lieferadresse"}, "rows": [_row("Weiter zur Zahlung")], "pin": NO_TOTAL}
THANKS = {"page": shop.THANKS, "rows": [_row("Weiter einkaufen", role="link")], "tree": shop.SAME_DOC}  # no card frame
CARD_STEP = {"rows": [_row("Weiter")], "pin": NO_TOTAL}  # a card page that shows no total, "Weiter" to the review
REVIEW = {"tree": (("TOP", "L1", shop.SHOP + "/checkout/review", shop.SHOP, ""),), "rows": [_row("JETZT KAUFEN")],
          "pin": dict(PIN)}  # the review page (a new document): the total and the purchase button


def _page_is(flow, page):
    """What the payment tab shows now (the owner moved it on: Sera presses nothing after a fill-only tap)."""
    for key, value in page.items():
        setattr(flow.ctl.page, key, value)


def test_a_returned_checkout_whose_card_page_shows_no_total_goes_on_through_a_new_checkout(env):
    """D-2156 b (2026-12-11), D-2320 c (2026-12-15): after the return the card page shows no total, so the fresh card
    covers only the fill. Before its tap nothing is pressed, owner_go too (D-0878 a). After it owner_go presses
    nothing either on this checkout, a step included, and ``next`` sends Sera to payment_close and a new checkout,
    never to hand this one to the owner. The card says so."""
    flow = _returned(env, shows=CARD_STEP)
    told = flow.press("Weiter", owner_go=True)
    assert told["error_type"] == surface.GO_REQUIRED and "fill the card again" in told["error"] and not flow.presses()
    out, card = flow.card_fill(shows="not_found")
    assert out["success"] is True and out["one_tap"]["covered"] is False, out
    assert "Approve confirms you have not already paid this purchase. Sera fills the card only" in card, card
    assert "after a return your go in chat covers no press on this checkout" in card and "Sera opens a new checkout" in card
    assert "yourself" not in card
    listed = flow.act()
    assert listed["returned"] is True and listed["next"] == ret.RETURNED_FILL_ONLY, "his tap answered the return"
    for owner_go in (True, False):
        out = flow.press("Weiter", owner_go=owner_go)
        assert out["error"] == "Nothing was pressed. " + ret.RETURNED_FILL_ONLY and not flow.presses(), out
    out, card = flow.card_fill(past=True)  # the page has no press-only card: a new checkout, not a fill here
    assert card is None and out["error"].endswith(ret.RETURNED_FILL_ONLY) and not flow.presses(), out
    out = json.loads(vault_tool._payment_done_action(flow.task, ""))  # no confirmation: a new checkout
    assert out["error"] == done._NOT_REACHED + ret.RETURNED_FILL_ONLY and ret.RETURNED_REFILL not in out["error"], out
    closed = flow.close()  # and closing the tab points to the new checkout's card
    assert closed["lock_released"] is True and closed["note"] == ret.RETURNED_CLOSED, closed


def test_a_returned_fill_only_checkout_on_a_page_with_the_total_pays_after_the_amount_card(env):
    """D-2156 b: a page that shows the total and a Pay-like control gets the press-only card; owner_go presses nothing
    before its tap, and after it Pay is pressed against the total it bound (B1); a second return voids it."""
    flow = _returned(env, shows=CARD_STEP)
    assert flow.card_fill(shows="not_found")[0]["success"] is True
    _page_is(flow, REVIEW)
    for owner_go in (True, False):
        out = flow.press("JETZT KAUFEN", owner_go=owner_go)
        assert out["error_type"] == surface.GO_REQUIRED and "fill" in out["error"] and not flow.presses(), out
    assert surface.approved_total(flow.sup()) is None
    out, card = flow.card_fill(past=True)
    assert out["press_only"] is True and PRESS_ONLY in card, out
    assert surface.approved_total(flow.sup()) == (2266, "EUR")
    assert flow.press("JETZT KAUFEN")["pay_pressed"] is True and len(flow.presses()) == 1
    flow.take()
    flow.ctl.lease = 3  # Return to Sera again: no approval from before counts, and her Pay press asks him (D-0984 a)
    assert flow.act()["next"] == ret.RETURNED_ASKED
    assert flow.press("JETZT KAUFEN", owner_go=True)["error_type"] == surface.GO_REQUIRED and len(flow.presses()) == 1


@pytest.mark.parametrize("answer", ["decline", "cancel"])
def test_after_a_return_a_later_card_not_approved_voids_the_fill_only_tap(env, answer):
    """r1 review Low 2: after the fresh fill-only tap, the press-only card on the review page is declined (or not
    answered in time): the record waits for a fresh approval again, so payment_controls sends Sera to fill again."""
    flow = _returned(env, shows=CARD_STEP)
    assert flow.card_fill(shows="not_found")[0]["success"] is True
    _page_is(flow, REVIEW)
    out, card = flow.card_fill(past=True, answer=answer)
    assert card is not None and out["success"] is False, out
    assert flow.act()["next"] == ret.RETURNED_NEXT
    out = flow.press("JETZT KAUFEN", owner_go=True)
    assert out["error_type"] == surface.GO_REQUIRED and "fill the card again" in out["error"] and not flow.presses()


def _reopen(flow):
    """After payment_close Sera's turn ends (its supervisor with it) and she opens the checkout again: the card form."""
    bs.SUPERVISOR_REGISTRY.stop(flow.task)
    page = flow.ctl.page
    page.tab_open, page.tree, page.rows, page.pin = True, shop.CHECKOUT, list(shop.SUNDAY_ROWS), dict(PIN)
    page.page.update(shop.CART)


def _walk(flow, out, card, past=False, order=False, pressed=False):
    """Sera carries out the step each answer names. Within three calls (``out`` is the first one's answer) she holds
    a fresh approval card that names the return and her Pay press, or payment_done handed the order over, or (once
    an order was detected or she pressed Pay in the lock) she asks the owner whether the order went through (D-0984 a);
    no answer comes twice and none hands a step to the owner (never "by hand")."""
    seen = []
    for call in range(3):
        if out.get("order_evidence"):
            return "payment_done"
        if card is not None:
            assert (EARLIER if NEW_CHECKOUT in card else "came back to Sera") in card, card
            assert APPROVE in card or PRESS_ONLY in card, card
            assert (PRESSED % "1 time" in card) is pressed and ("already pressed" in card) is pressed, card
            return "card"
        text = out.get("error") or out["next"]
        if text.endswith(ret.RETURNED_ASKED):
            return "user"  # D-0984 a: after a Pay press in the lock (or a detected order) she asks him
        assert text not in seen and not _HANDS_OFF.search(text) and call < 2, (call, seen, text)
        seen.append(text)
        if "Retry this call" in text:
            out = flow.act()
        elif order and "payment_done" in text:
            out = json.loads(vault_tool._payment_done_action(flow.task, ""))
        elif "payment_close" in text:
            closed = flow.close()
            assert closed["lock_released"] is True and "fill" in closed["note"] and "tell the" not in closed["note"]
            _reopen(flow)
            out, card = flow.card_fill("decline")  # the walk ends at the card: his answer is his
        else:
            assert "fill the card again" in text, (call, text)
            out, card = flow.card_fill("decline", past=past)


def _total_gone(flow, monkeypatch):
    """Her approved press went out; the shop then shows a page without the total, and she presses again."""
    assert flow.card_fill(past=True)[0]["press_only"] is True and flow.press("JETZT KAUFEN")["pay_pressed"] is True
    flow.ctl.page.pin = NO_TOTAL
    out = flow.press("JETZT KAUFEN")
    assert out["error_type"] == surface.TOTAL_CHANGED and len(flow.presses()) == 1, out
    return out


def _done_tried(flow, monkeypatch):
    out = json.loads(vault_tool._payment_done_action(flow.task, ""))
    assert out["error_type"] == "payment_confirmation_not_reached" and "otherwise ask the user" not in out["error"], out
    return out


BUY_AGAIN = {"page": shop.THANKS, "rows": [_row("JETZT KAUFEN")], "tree": shop.THANKS_NEW_DOC}  # "buy again" on it
DETECTED = "<b>Sera detected an order in this payment before; check your e-mail or bank.</b>"


def _detected_not_reached(flow, monkeypatch):
    """Opus r9 HIGH: her approved press opens a thank-you page that still offers a purchase button: the order is
    detected, and payment_done does not reach the confirmation (purchase_button_shown)."""
    assert flow.card_fill()[0]["success"] is True
    flow.ctl.page.after = dict(BUY_AGAIN)
    assert flow.press("JETZT KAUFEN")["payment_detected"] is True
    out = json.loads(vault_tool._payment_done_action(flow.task, ""))
    assert out["error_type"] == "payment_confirmation_not_reached", out
    return out


def _second_return(flow, monkeypatch, reading=False):
    """The owner takes the tab again and returns it while the card waits, or (``reading``) after its claim."""
    again = lambda _i: (flow.take(), flow.give_back(), flow.act())
    if reading:
        monkeypatch.setattr(bvp, "validate_card", lambda secret: (again(None), secret)[1])
    out = flow.card_fill(during=None if reading else again)[0]
    monkeypatch.setattr(bvp, "validate_card", lambda secret: secret)
    assert out["error_type"] == "payment_browser_changed" and out["returned"] is True, out
    return out


@contextlib.contextmanager
def _unparked(flow):
    """The window before the record is parked: the ended supervisor still holds it (``ret.park`` moves it in one
    step, so a payment call meets it held or parked, never nobody's)."""
    with surface._LOCK:
        gen, payments = ret._PARKED.pop(flow.task)
        surface._GENS[flow.ended] = gen
        surface._HELD.add(flow.ended)
    try:
        yield
    finally:
        with surface._LOCK:
            surface._GENS.pop(flow.ended, None)
            surface._HELD.discard(flow.ended)
            ret._PARKED[flow.task] = gen, payments


def _late_adoption(flow, monkeypatch):
    """A supervisor that dialled before the record was parked meets the lock as another connection's."""
    with _unparked(flow):
        assert flow.act()["error_type"] == surface.LOCK_FOREIGN, "nothing parked yet: a foreign lock, as before"
    out = surface.native_lost_refusal(bs.SUPERVISOR_REGISTRY.get(flow.task))
    assert out["error_type"] == surface.LOCK_FOREIGN, out
    return out


_STATES = {  # what the tab shows at the return, Sera pressed Pay before it, the fill's ``past``, her first call (None: the fill)
    "card form": (None, False, False, None),
    "Pay page": (None, True, True, None),
    "thank-you page": (THANKS, False, True, None),
    "shipping step": (SHIPPING, True, True, None),
    "discovery off": (SHIPPING, False, True, None),
    "CVC-only form": (None, False, _ShopPage(_frame("other", STRIPE + "/v3/cvc"), controls={"other": _CVC}), None),
    "total changed after a press": (None, False, True, _total_gone),
    "payment_done tried on the shipping step": (SHIPPING, True, True, _done_tried),
    "second return while a card waits": (None, False, False, _second_return),
    "second return while the card is read": (None, False, False, lambda f, m: _second_return(f, m, reading=True)),
    "lock met before the take back": (None, False, False, _late_adoption),
    "order detected, then payment_done not reached": (None, False, False, _detected_not_reached),
}


@pytest.mark.parametrize("state", list(_STATES))
def test_every_page_a_returned_payment_can_be_on_leads_to_a_fresh_card_or_payment_done(env, monkeypatch, state):
    """D-0961 (owner 2026-11-25: "i don't want to do amy manual work at all"), approach r8: whatever the payment tab
    shows after the return, and whenever a second return or a late adoption cuts in, the answers lead Sera to a
    fresh approval card or to payment_done (``_walk``); the way out of a page that takes neither a fill nor a
    press-only card is the base one (payment_close, the checkout again, fill), and its card still warns."""
    if state == "discovery off":
        monkeypatch.setattr(bvp, "destination_policy", lambda: (False, "gen", False))
    shows, pressed, past, first = _STATES[state]
    flow = _returned(env, pressed=pressed, shows=shows)
    out, card = (first(flow, monkeypatch), None) if first else flow.card_fill("decline", past=past)
    end = _walk(flow, out, card, past, order=shows is THANKS, pressed=bool(flow.presses()))
    asked = first in (_detected_not_reached, _total_gone) or (pressed and shows is SHIPPING)  # no press-only card
    assert end == ("payment_done" if shows is THANKS else "user" if asked else "card")
    if shows is THANKS:
        _reopen(flow)  # the purchase is finished: the task's next one is no returned payment
        out, card = flow.card_fill()
        assert card is not None and "came back" not in card, out


def test_detected_order_in_returned_lock_never_leads_to_close_and_refill(env):
    """Opus r9 HIGH: after a return an order was detected after Sera's approved press, and payment_done did not reach
    the confirmation. Her texts ask the owner whether the order went through (D-0984 a), never close and fill again
    first; a fill on that page is refused with the same text. If the checkout is opened again all the same, its card names the detected
    order instead of the page read (a fresh checkout reads as none), and Pay goes out only after his tap on it, which
    answers it (D-2320 c: the new lock is then an ordinary one)."""
    flow = _returned(env)
    out = _detected_not_reached(flow, env.monkeypatch)
    assert out["error"] == done._NOT_REACHED + ret.RETURNED_ASKED, out
    out, card = flow.card_fill(past=True)
    assert card is None and ret.RETURNED_REFILL not in out["error"], out
    closed = flow.close()
    assert closed["lock_released"] is True and closed["note"] == ret.RETURNED_CLOSED_ASKED, closed  # r2 fix 1
    _reopen(flow)
    out, card = flow.card_fill("decline")
    assert out["error_type"] == "payment_declined" and DETECTED in card and "order wording" not in card, card
    assert PRESSED % "1 time" in card and APPROVE in card and len(flow.presses()) == 1
    out, card = flow.card_fill()
    assert out["success"] is True and DETECTED in card
    assert "came back" not in flow.card_fill("decline")[1], "his tap on the new checkout's card answered it"
    assert flow.press("JETZT KAUFEN")["pay_pressed"] is True and len(flow.presses()) == 2


def test_returned_fill_on_bank_page_keeps_the_base_refusal(env):
    """Opus r9 M: after a return the payment tab is on a bank's 3-D Secure page (another origin): the fill's refusal
    is the base one, as on a lock never returned (never payment_close). A shop page that takes no fill after Sera's
    Pay press since the take back asks the owner first (D-0984 a: never the base "by hand" refusal)."""
    flow = _returned(env, pressed=True)
    out, card = flow.card_fill(past="bank")
    assert card is None and out["error"] == "Merchant origin mismatch; inspect the checkout and request fresh consent."
    assert flow.card_fill(past=True)[0]["press_only"] is True and flow.press("JETZT KAUFEN")["pay_pressed"] is True
    flow.ctl.page.page.update(SHIPPING["page"])
    flow.ctl.page.rows, flow.ctl.page.pin = list(SHIPPING["rows"]), NO_TOTAL
    out, card = flow.card_fill(past=True)
    assert card is None and out["error"].endswith(ret.RETURNED_ASKED) and "by hand" not in out["error"], out
    assert len(flow.presses()) == 2


def test_never_returned_total_changed_keeps_base_text(env):
    """Opus r9 M: on a lock that never came back, payment_total_changed after a Pay press keeps base's text (tell
    the owner), and a fill on a page without a card form keeps its refusal."""
    flow = Flow(env)
    flow.fill()
    assert flow.press("JETZT KAUFEN")["pay_pressed"] is True
    flow.ctl.page.pin = NO_TOTAL
    out = flow.press("JETZT KAUFEN")
    assert out["error_type"] == surface.TOTAL_CHANGED and out["error"] == surface._TOTAL_CHANGED_TEXT
    assert "tell the owner (Danil) what you see" in out["error"] and "open the checkout again" not in out["error"]
    out, card = flow.card_fill(past=True)
    assert card is None and bvp._RETURNED_STOP not in out["error"], out


def test_unconfirmed_press_after_return_asks_the_user_not_refill(env):
    """D-0984 a ("984 - a"): after a return Sera pressed Pay (the fresh approval) and the confirmation did not come:
    payment_done not reached answers "ask the user", and payment_close says to open the checkout again only if he says
    the order did not go through (r2 fix 1; the base note told her never to pay again, whatever he said).
    If he then says it did not go through and she opens the checkout again, her next card still says it came back
    and that she pressed Pay once."""
    flow = _returned(env)
    assert flow.card_fill(past=True)[0]["press_only"] is True and flow.press("JETZT KAUFEN")["pay_pressed"] is True
    out = json.loads(vault_tool._payment_done_action(flow.task, ""))
    assert out["error"] == done._NOT_REACHED + ret.RETURNED_ASKED and ret.RETURNED_REFILL not in out["error"], out
    closed = flow.close()
    assert closed["lock_released"] is True and closed["note"] == ret.RETURNED_CLOSED_ASKED, closed  # r2 fix 1
    _reopen(flow)
    out, card = flow.card_fill("decline")
    assert out["error_type"] == "payment_declined" and EARLIER in card and PRESSED % "1 time" in card, card


def test_returned_total_changed_after_press_asks_the_owner(env):
    """After a return, payment_total_changed before any press of the fresh approval: payment_close and the checkout
    again; after its Pay press went out: she asks the owner whether the order went through (D-0984 a)."""
    flow = _returned(env)
    assert flow.card_fill(past=True)[0]["press_only"] is True
    _reload(flow)
    out = flow.press("JETZT KAUFEN")
    assert out["error_type"] == surface.TOTAL_CHANGED and ret.RETURNED_REFILL in out["error"], out
    assert flow.card_fill(past=True)[0]["press_only"] is True and flow.press("JETZT KAUFEN")["pay_pressed"] is True
    flow.ctl.page.pin = NO_TOTAL
    out = flow.press("JETZT KAUFEN")
    assert out["error_type"] == surface.TOTAL_CHANGED and out["error"].endswith(ret.RETURNED_ASKED), out
    assert ret.RETURNED_REFILL not in out["error"] and len(flow.presses()) == 1


NEW_CHECKOUT = "<b>This is a new checkout; Hermes did not see the page Sera pressed Pay on.</b>"
EARLIER = prompt.EARLIER_LINE  # a new checkout's card: an earlier checkout of the task ended unconfirmed


def test_card_after_reopen_does_not_reassure_about_fresh_checkout(env):
    """Opus r10 Low 1: after payment_close and the checkout again the page read is of a new page, so its "no order
    wording" is no comfort: the card says so beside it (r2 fix 4). Inside the returned lock it is still the page read. The
    detected-order line stands alone (no "only advises" after it)."""
    flow = _returned(env, pressed=True, shows=SHIPPING)
    assert flow.card_fill(past=True)[1] is None
    assert flow.close()["lock_released"] is True
    _reopen(flow)
    out, card = flow.card_fill()
    assert out["success"] is True and NEW_CHECKOUT in card, card  # r2 fix 4: said beside the page read, whatever it saw
    assert "<b>No order wording seen on the checked page.</b>" in card
    assert EARLIER in card and PRESSED % "1 time" in card
    out, card = _returned(env).card_fill()
    assert "<b>No order wording seen on the checked page.</b>" in card and "new checkout" not in card
    flow = _returned(env)
    _detected_not_reached(flow, env.monkeypatch)
    assert flow.close()["lock_released"] is True
    _reopen(flow)
    card = flow.card_fill("decline")[1]
    assert DETECTED in card and "only advises" not in card and NEW_CHECKOUT in card, card


def test_no_press_only_card_after_detected_order(env):
    """Opus r10 Low 3: a lock whose order was detected gets no press-only card (the fill's base refusal stands),
    though a fill started a new approval and the page still shows the total and an enabled Pay."""
    flow = _returned(env, pressed=True)
    assert PRESS_ONLY in flow.card_fill("decline", past=True)[1]
    with surface._LOCK:
        ret._record(flow.sup()).paid = True
    out, card = flow.card_fill(past=True)
    assert card is None and out["error_type"] == "payment_fields_unsupported" and len(flow.presses()) == 1, out


def test_close_then_refill_after_return_keeps_warning_lines_until_his_tap(env):
    """Approach r8 Medium, D-2320 c: Sera pressed Pay once, the owner took the tab and returned it on a page that
    takes no fill. payment_close and the checkout again, as often as it takes: every card until his tap still asks him
    to confirm he has not already paid and names her press (D-0942 a). His tap on a new checkout's card answers it:
    from then on the task's payment is an ordinary one (also its next checkout), and a lock that never came back starts
    as before."""
    flow = _returned(env, pressed=True, shows=SHIPPING)
    assert flow.card_fill(past=True)[1] is None
    assert flow.close()["lock_released"] is True
    _reopen(flow)
    out, card = flow.card_fill("decline")
    assert out["error_type"] == "payment_declined" and PRESSED % "1 time" in card and NEW_CHECKOUT in card, card
    _reopen(flow)  # the checkout once more: the count goes on until his tap
    out, card = flow.card_fill(cart=None)  # a fill-only card: no total bound
    assert out["success"] is True and EARLIER in card and PRESSED % "1 time" in card, card
    assert "Pay needs your go in chat" in card and "covers no press" not in card
    listed = flow.act()
    assert "returned" not in listed and listed["presses_in_lock"] == 0, "an ordinary lock, its own presses"
    out = flow.press("JETZT KAUFEN")
    assert out["error"] == surface._GO_REQUIRED_TEXT and len(flow.presses()) == 1, out
    assert flow.press("JETZT KAUFEN", owner_go=True)["pay_pressed"] is True and len(flow.presses()) == 2
    assert flow.close()["lock_released"] is True
    _reopen(flow)
    flow.ctl.page.after = dict(PAID)
    out, card = flow.card_fill()  # control's record of that ordinary lock asks too: her press, no confirmation
    assert out["success"] is True and EARLIER in card and PRESSED % "1 time" in card, card
    assert flow.press("JETZT KAUFEN")["payment_detected"] is True
    assert json.loads(vault_tool._payment_done_action(flow.task, ""))["success"] is True
    assert flow.ctl.ended == [], "his tap answered that lock; the settled one was answered by payment_done"
    other = Flow(env)  # a payment that never came back: payment_close after a press, a re-fill names that press
    other.fill()
    assert other.press("JETZT KAUFEN")["pay_pressed"] is True and other.close()["lock_released"] is True
    _reopen(other)
    card = other.card_fill()[1]
    assert "came back" not in card and EARLIER in card and PRESSED % "1 time" in card, card


@pytest.mark.parametrize("shows, tabs, line", [
    # the owner paid: thank-you and order number inline, next to the still enabled Pay button
    ({"page": {"text": shop.CART["text"] + " Vielen Dank für Ihre Bestellung! Bestellnummer 10023"}}, {},
     "Order wording seen on the checked page."),
    # the owner paid: the confirmation is in a tab he opened himself, or a noopener tab; the checkout looks untouched
    ({}, {"DANKE": (None, shop.SHOP + "/danke")}, "No order wording seen on the checked page."),
    # nobody paid: the checkout's own service text reads as order wording
    ({"page": {"text": shop.CART["text"] + " Once your order has been placed you will receive an email."}}, {},
     "Order wording seen on the checked page."),
])
def test_what_the_page_shows_after_a_return_only_changes_the_cards_line(env, shows, tabs, line):
    """D-0942 a: inline confirmation next to an enabled Pay, a manual or noopener confirmation tab and ordinary
    checkout service wording neither permit nor refuse a press: without the owner's tap nothing is pressed, with it
    Pay is pressed."""
    flow = _returned(env, shows=shows)
    flow.ctl.tabs.update(tabs)
    assert flow.press("JETZT KAUFEN")["error_type"] == surface.GO_REQUIRED
    out, card = flow.card_fill("decline")
    assert out["error_type"] == "payment_declined" and f"<b>{line}</b>" in card and APPROVE in card
    assert flow.press("JETZT KAUFEN")["error_type"] == surface.GO_REQUIRED and flow.presses() == []
    out, card = flow.card_fill()
    assert out["success"] is True and f"<b>{line}</b>" in card
    assert flow.press("JETZT KAUFEN")["pay_pressed"] is True and len(flow.presses()) == 1
    assert {c[2]["targetId"] for c in flow.ctl.calls if c[1] == "Target.attachToTarget"} == {"TAB"}


@pytest.mark.parametrize("how", ["decline", "cancel", "unshown", "expired", "fill_failed", "fill_only", "card_from_before"])
def test_after_a_return_a_card_that_was_not_approved_shown_or_filled_presses_nothing(env, how):
    """Declined, not answered in time, not shown, answered after its window, a fill that failed after the tap, a
    fill-only card (no stated total), and a card shown before the take and approved after the return: nothing is
    bound, so Pay is refused, owner_go too."""
    flow = _returned(env, pressed=True) if how != "card_from_before" else Flow(env)
    if how == "card_from_before":
        flow.fill()

    def boom(inspected):
        raise RuntimeError("no card could be sent")

    def late(inspected):
        inspected.expires_at = time.monotonic() - 1

    def taken(inspected):
        flow.take()
        flow.give_back()

    out, card = flow.card_fill(
        answer=how if how in ("decline", "cancel") else "accept", commit=how != "fill_failed",
        cart=None if how == "fill_only" else CART,
        during={"unshown": boom, "expired": late, "card_from_before": taken}.get(how))
    assert out.get("error_type") == {
        "decline": "payment_declined", "cancel": "payment_consent_missing", "unshown": "payment_consent_missing",
        "expired": "payment_consent_expired", "card_from_before": "payment_browser_changed"}.get(how), out
    if how == "fill_only":
        assert "Pay needs a new card that covers it" in card and APPROVE not in card
        assert "after a return your go in chat covers no press" in card
    if how == "card_from_before":  # middle r8 L3: not adopted yet, he may still have the tab
        assert "Retry this call" in out["error"] and "came back" not in out["error"], out
    for owner_go in (False, True):
        refused = flow.press("JETZT KAUFEN", owner_go=owner_go)
        assert refused["error_type"] == surface.GO_REQUIRED and "fill the card again" in refused["error"]
    assert len(flow.presses()) == (0 if how == "card_from_before" else 1), "only Sera's press before the take"


@pytest.mark.parametrize("returned", [True, False])
def test_an_order_detected_in_a_lock_is_still_known_after_a_re_fill(env, returned):
    """Sera's approved Pay press shows the thank-you: detected. The page then goes back to the checkout and the card
    is filled again in the same lock (a new approval): Pay is still refused as already made."""
    flow = _returned(env) if returned else Flow(env)
    assert flow.card_fill()[0]["success"] is True
    flow.ctl.page.after = dict(PAID)
    assert flow.press("JETZT KAUFEN")["payment_detected"] is True
    flow.ctl.page.page.update(shop.CART)
    flow.ctl.page.rows = list(shop.SUNDAY_ROWS)
    out, card = flow.card_fill()
    assert out["success"] is True and (APPROVE in card) is returned
    assert flow.press("JETZT KAUFEN")["error_type"] == detect.SPENT and len(flow.presses()) == 1
    assert detect.detected(flow.sup())["evidence"] == "confirmation_text"


def _confirm(flow):
    """The shop's own "Place order?" confirm on the payment tab's top document, held for an answer: its id."""
    sup, ws = flow.sup(), flow.ctl.native
    event = {"method": "Page.javascriptDialogOpening", "sessionId": "S-page",
             "params": {"type": "confirm", "message": "Bestellung absenden?", "url": shop.SHOP + "/checkout/",
                        "frameId": "TOP", "defaultPrompt": ""}}
    ws.loop.call_soon_threadsafe(ws.queue.put_nowait, json.dumps(event))
    wait_until(lambda: sup.snapshot().pending_dialogs, what="the confirm is held")
    return sup.snapshot().pending_dialogs[0].id


def _answer(flow, dialog_id, accept):
    return json.loads(vault_tool._payment_dialog_action(flow.task, dialog_id, accept))


def _answered(flow):
    return [c[2] for c in flow.ctl.calls if c[1] == "Page.handleJavaScriptDialog"]


def test_after_a_return_a_shops_confirm_dialog_is_accepted_only_after_the_fresh_approval(env):
    """A shop's own "Place order?" confirm waits on the payment tab after the return. Accepting it could place the
    order without the owner's tap: refused (Sera dismisses it and fills the card again, nothing is left to him);
    dismissing works. After his tap on the fresh card a confirm is accepted as on a lock never returned."""
    flow = _returned(env)
    assert flow.act()["returned"] is True
    sup = flow.sup()
    dialog_id = _confirm(flow)
    out = _answer(flow, dialog_id, True)
    assert out["error_type"] == "payment_dialog_returned" and "fill the card again" in out["error"]
    assert "himself" not in out["error"] and _answered(flow) == []
    assert _answer(flow, dialog_id, False)["answered"] == "dismiss" and _answered(flow) == [{"accept": False}]
    assert flow.card_fill("decline")[0]["error_type"] == "payment_declined"
    assert _answer(flow, _confirm(flow), True)["error_type"] == "payment_dialog_returned", "a declined card binds nothing"
    assert flow.card_fill()[0]["success"] is True
    assert _answer(flow, sup.snapshot().pending_dialogs[0].id, True)["answered"] == "accept"
    assert _answered(flow)[-1] == {"accept": True} and flow.presses() == []


def test_after_a_returned_fill_only_tap_a_shops_confirm_dialog_waits_for_the_amount_card(env):
    """D-2156 b (approach r2 item 4): the fresh card covered only the fill (its card page shows no total). A shop's
    confirm may place the order, so his fill-only tap does not cover it: accepting is refused with the text that
    sends Sera to the press-only card. After that card's tap binds the total the review page shows, it is accepted."""
    flow = _returned(env, shows=CARD_STEP)
    assert flow.card_fill(shows="not_found")[0]["success"] is True
    _page_is(flow, REVIEW)
    dialog_id = _confirm(flow)
    out = _answer(flow, dialog_id, True)
    assert out["error_type"] == "payment_dialog_returned" and out["error"].endswith(ret.RETURNED_FILL_ONLY), out
    assert _answered(flow) == []
    assert _answer(flow, dialog_id, False)["answered"] == "dismiss"
    out, card = flow.card_fill(past=True)
    assert out["press_only"] is True and PRESS_ONLY in card and surface.approved_total(flow.sup()) == (2266, "EUR")
    assert _answer(flow, _confirm(flow), True)["answered"] == "accept"
    assert _answered(flow) == [{"accept": False}, {"accept": True}] and not flow.presses()


def test_without_the_adoption_in_control_the_returned_payment_is_lost_not_foreign(env):
    """An older control (no ticket, no adoption): the record still moves to the new supervisor, so Sera is told to
    have the owner check the order, and nothing is pressed; once the lock ends the supervisor attaches as usual."""
    flow = Flow(env)
    flow.ctl.adopts = False
    flow.fill()
    flow.take()
    flow.give_back()
    out = flow.press("JETZT KAUFEN", owner_go=True)  # control's record: the owner had its tab, so he is asked
    assert out["error_type"] == record.ORPHANED and out["error"] == record._ASK_TEXT
    assert flow.presses() == [] and flow.sup().snapshot().active is False
    sent = [c[1] for c in flow.ctl.calls if c[0] is flow.ctl.sockets[1]]
    assert "Target.attachToTarget" not in sent and ADOPT not in sent, "no ticket: nothing to ask control for"
    flow.ctl.page.tab_open, flow.ctl.lock = False, set()  # the payment tab closed
    wait_until(lambda: flow.sup().snapshot().active, what="attach after the unlock")


@pytest.mark.parametrize("reply", [{"adopted": True, "locked": True, "tabs": ["OTHER"]},
                                   {"adopted": False, "locked": True, "tabs": ["TAB"]}])
def test_an_adoption_control_does_not_confirm_exactly_leaves_the_payment_lost_for_good(env, reply):
    flow = Flow(env)
    flow.ctl.adopt_reply = reply
    flow.fill()
    flow.take()
    flow.give_back()
    assert flow.act()["error_type"] == surface.NATIVE_LOST
    bs.SUPERVISOR_REGISTRY.stop(flow.task)  # her supervisor is replaced once more: the lost record stays lost
    flow.ctl.adopt_reply = None
    out = flow.press("JETZT KAUFEN", owner_go=True)  # its lock is orphaned now: control's record asks the owner
    assert out["error_type"] == record.ORPHANED and out["error"] == record._ASK_TEXT, out
    assert [c[1] for c in flow.ctl.calls].count(ADOPT) == 1 and flow.presses() == []


def _spans(monkeypatch, ctl_of):
    """Which calls (indexes in the control's log) each adoption, each read for the card and each click sent."""
    spans = {"take_back": [], "_wording": [], "_click": []}
    for module, name in ((ret, "take_back"), (ret, "_wording"), (surface, "_click")):
        def spy(*args, _real=getattr(module, name), _name=name):
            async def run():
                start = len(ctl_of().calls)
                try:
                    return await _real(*args)
                finally:
                    spans[_name].append(range(start, len(ctl_of().calls)))
            return run()
        monkeypatch.setattr(module, name, spy)
    return spans


def _strand(flow):
    """The task's registered supervisor dialled before the record was parked (a lost start race, a late park): it
    found no record and serves the lock as another connection's."""
    with _unparked(flow):
        assert flow.act()["error_type"] == surface.LOCK_FOREIGN


@pytest.mark.parametrize("stranded", [False, True])
def test_any_failed_slow_or_unanswered_call_after_a_return_never_hides_a_press(env, monkeypatch, stranded):
    """Whole input: fill, Sera's Pay press (the checkout stays), take, return, the fresh card, the owner's tap, Pay.
    ``stranded``: the adoption is made from that payment action (the card's fill), on the supervisor that replaces
    a registered one which dialled before the record was parked.
    Then each call of the adoption, of the card's read of the page and of the approved click, one at a time, fails,
    answers late or never answers. A fault in the adoption: the payment is lost, no card, nothing pressed. A fault in
    the read: the card says it could not check (the read is not repeated), still names Sera's earlier press, and the
    owner's tap decides. A fault in the click's dispatch: answered as on a lock never returned (uncertain), and the
    press is counted in the lock, so a later card names it."""
    monkeypatch.setattr(ret, "_CALL_TIMEOUT_S", 0.2)
    monkeypatch.setattr(bs, "PAGE_ATTACH_TIMEOUT_S", 0.2)
    monkeypatch.setattr(ret, "_OBSERVE_TIMEOUT_S", 0.2)
    monkeypatch.setattr(surface, "_ACTION_TIMEOUT_S", 1.2)
    monkeypatch.setattr(surface, "_PRESS_MARGIN_S", 0.4)
    monkeypatch.setattr(detect, "_BEFORE_SCAN_S", 0.2)
    spans = _spans(monkeypatch, lambda: env.ctl)

    def run(fault=None):
        for found in spans.values():
            found.clear()
        flow = _returned(env, pressed=True)
        if stranded:
            _strand(flow)
        flow.ctl.fault = fault
        out, card = flow.card_fill()
        return flow, out, card, flow.press("JETZT KAUFEN")

    flow, out, card, first = run()
    assert first["pay_pressed"] is True and len(flow.presses()) == 2 and PRESSED % "1 time" in card
    adoption, read, click = spans["take_back"][-1], spans["_wording"][0], spans["_click"][1]
    assert len(spans["_wording"]) == 1 and [flow.ctl.calls[at][1] for at in adoption] == [
        ADOPT, "Target.attachToTarget", "Page.enable", "Runtime.enable", "Target.setAutoAttach", TICKET]
    assert [flow.ctl.calls[at][1] for at in read] == ["Page.getFrameTree", "Page.createIsolatedWorld", "Runtime.evaluate"]
    dispatch = [at for at in click if flow.ctl.calls[at][1] == "Input.dispatchMouseEvent"][-2:]
    assert [flow.ctl.calls[at][2]["type"] for at in dispatch] == ["mousePressed", "mouseReleased"]
    faults = [(at, kind) for at in (*adoption, *(() if stranded else (*read, *dispatch)))
              for kind in ("fail", "slow", "never")]
    faults += [(at, "fail") for at in click if at not in dispatch and not stranded]
    for at, kind in faults:
        flow, out, card, first = run((at, kind))
        where = f"call {at} ({flow.ctl.calls[at][1]}) {kind}"
        assert flow.ctl.fired, where
        assert len(flow.presses()) <= 2, where  # Sera's press before the take, and the one after the fresh tap
        if at in adoption:
            assert card is None and out["success"] is False and len(flow.presses()) == 1, where
            assert first["error_type"] == surface.NATIVE_LOST and "check the order" in first["error"], where
        elif at in read:
            assert "<b>Hermes could not check the page for order wording.</b>" in card and APPROVE in card, where
            assert PRESSED % "1 time" in card and len(spans["_wording"]) == 1, where
            assert out["success"] is True and first["pay_pressed"] is True, where
        elif at in dispatch:  # booked at its dispatch: counted, whatever its outcome
            if kind != "slow":  # a late answer may still arrive inside the action's time
                assert first["error_type"] == "payment_click_uncertain" and "Do NOT click again" in first["error"], where
            assert first.get("pay_pressed") is True or first["error_type"] == "payment_click_uncertain", where
            assert flow.act()["presses_in_lock"] == 2, where


def test_replacement_during_403_cleanup_adopts_parked_record(env, monkeypatch):
    """Codex M2: the owner takes the tab; Sera's fenced supervisor meets the 403 and leaves the registry, and is held
    right there (by the test) while Return to Sera and her next call start the replacement. The record was parked
    before the supervisor left, so the replacement takes it back."""
    flow = Flow(env)
    first = flow.fill()
    left, go_on = threading.Event(), threading.Event()
    real_pop = bs.SUPERVISOR_REGISTRY._pop

    def pop(task_id):
        out = real_pop(task_id)
        if threading.current_thread() is first._thread:
            left.set()
            go_on.wait(10)
        return out

    monkeypatch.setattr(bs.SUPERVISOR_REGISTRY, "_pop", pop)
    flow.ctl.lease, flow.ctl.native = 0, None
    for ws in flow.ctl.sockets:
        ws.drop()
    try:
        assert left.wait(10) and bs.SUPERVISOR_REGISTRY.get(flow.task) is None and first._thread.is_alive()
        flow.give_back()
        listed = flow.act()
        assert listed["success"] is True and listed["returned"] is True, listed
        assert flow.sup() is not first and flow.ctl.native is flow.ctl.sockets[1]
    finally:
        go_on.set()
    wait_until(lambda: not first._thread.is_alive(), what="the fenced supervisor ended")
    assert flow.task not in ret._PARKED and flow.act()["returned"] is True


def test_a_stop_that_outlives_its_join_still_parks_the_record(env, monkeypatch):
    """Opus L1: the supervisor is replaced and its thread outlives stop()'s join (held in its exit by the test): the
    record is parked when stop() returns, so the next supervisor takes it back."""
    flow = Flow(env)
    first, go_on = flow.fill(), threading.Event()
    real_active = first._set_active
    monkeypatch.setattr(first, "_set_active", lambda value: (
        threading.current_thread() is not first._thread or go_on.wait(10), real_active(value)))
    flow.ctl.lease, flow.ctl.native = 2, None  # the connection is replaced; the old lease's sockets are gone
    try:
        bs.SUPERVISOR_REGISTRY._pop(flow.task)
        first.stop(timeout=0.2)
        assert first._thread.is_alive() and flow.task in ret._PARKED
        assert flow.act()["returned"] is True and flow.sup() is not first
    finally:
        go_on.set()


def test_concurrent_get_or_start_loser_park_is_adopted_on_next_payment_action(env, monkeypatch):
    """Round-5 open question 3: two starts for the task at once after the return. The one that dials first takes the
    record back; the other registers first, finds no record and serves the lock as another connection's; the first is
    then stopped as the loser and parks the record. Sera's next payment action adopts it."""
    flow = Flow(env)
    flow.fill()
    flow.take()
    flow.give_back()
    real_start, started = bs.CDPSupervisor.start, []

    def start(self, *args, **kwargs):
        real_start(self, *args, **kwargs)
        started.append(self)
        if len(started) == 1:  # the adopter; before it registers, a concurrent call starts and registers another
            assert self in surface._HELD and flow.task not in ret._PARKED
            bs.SUPERVISOR_REGISTRY.get_or_start(self.task_id, self.cdp_url)

    monkeypatch.setattr(bs.CDPSupervisor, "start", start)
    raced = flow.act()
    loser, winner = started
    assert raced["error_type"] == surface.LOCK_FOREIGN and bs.SUPERVISOR_REGISTRY.get(flow.task) is winner
    assert flow.task in ret._PARKED and not loser._thread.is_alive()
    listed = flow.act()
    assert listed["success"] is True and listed["returned"] is True, listed
    assert flow.sup() not in (loser, winner) and flow.ctl.native is flow.ctl.sockets[-1]
    assert flow.card_fill()[0]["success"] is True and flow.press("JETZT KAUFEN")["pay_pressed"] is True


def test_park_after_registry_stop_is_adopted_on_next_payment_action(env, monkeypatch):
    """Round-5 open question 3: the connection is replaced (a registry stop) while Sera's next call starts the
    replacement. It dials before stop() has parked the record, finds none and serves the lock as another
    connection's. Once the record is parked, her next payment action adopts it."""
    flow = Flow(env)
    first, parking, go_on = flow.fill(), threading.Event(), threading.Event()
    real_park = first._park_payment
    monkeypatch.setattr(first, "_park_payment", lambda: (parking.set(), go_on.wait(10), real_park()))
    flow.ctl.lease = 2  # the connection is replaced: the old lease's dials are refused from now
    stopper = threading.Thread(target=bs.SUPERVISOR_REGISTRY.stop, args=(flow.task,))
    stopper.start()
    try:
        assert parking.wait(10) and flow.task not in ret._PARKED
        assert flow.act()["error_type"] == surface.LOCK_FOREIGN
    finally:
        go_on.set()
        stopper.join(10)
    assert flow.task in ret._PARKED
    listed = flow.act()
    assert listed["success"] is True and listed["returned"] is True, listed
    assert flow.ctl.native is flow.ctl.sockets[-1] and flow.task not in ret._PARKED


def _card(returned, cart=True, receiving=(prompt.ReceivingOrigin(STRIPE, "reviewed", ("cc-number",)),), **kwargs):
    facts = prompt.PaymentPromptFacts(
        ref="f" * 32, card_label="Card", merchant_origin=shop.SHOP, expires_in_s=300, returned=returned,
        receiving=receiving,
        cart=prompt.StatedCart((prompt.CartItem("16 Pakete", 1),), "22.66", "EUR") if cart else None,
        page_match=prompt.PageMatch("matched" if cart else "not_checked"), **kwargs)
    return prompt.render_html(prompt.PaymentPromptFacts.from_dict(facts.to_dict()), budget_utf16=4096), facts


def test_the_approval_card_after_a_return(monkeypatch):
    monkeypatch.setattr(prompt, "payment_pay_once_enabled", lambda: True)
    for state, line in prompt.RETURNED_LINES.items():
        card, facts = _card(state)
        assert APPROVE in card and f"<b>{line}</b>" in card and "pays once" not in card
        assert ("This check only advises" in card) is (state != "ordered")
        assert prompt.scope_line(facts) == APPROVE and APPROVE in prompt.render_plain(facts)
        assert "Sera presses through its steps" in card and "already pressed" not in card
    assert PRESSED % "3 times" in _card("seen", pay_presses=3)[0]
    assert ("<b>Hermes does not know whether Sera already pressed Pay or another checkout button in this payment"
            in _card("seen", pay_presses=None)[0])
    # r17 fix check (GLM): another session's detected order is named as that earlier payment's, not "this payment"
    other = _card("ordered", new_checkout=True, other_task=True)[0]
    assert f"<b>{prompt.ORDERED_EARLIER}</b>" in other and "order in this payment" not in other
    card, facts = _card("")  # no return: the card as it was
    assert "pays once for 22.66 EUR" in card and "already paid" not in card and "came back" not in card
    payload = facts.to_dict()
    payload.pop("returned"), payload.pop("pay_presses"), payload.pop("new_checkout")  # a payload from before them
    assert prompt.PaymentPromptFacts.from_dict(payload) == facts
    assert prompt.approved_toast(_card("seen", cart=False)[1]) == ("Approved: Sera fills the card. Pay needs a new "
                                                                    "card that covers it.")
    for fill_only in (_card("seen", cart=False)[0], _card("not_seen", pay_once_on=False)[0]):  # D-2156 b, D-2320 c
        assert "<b>Approve confirms you have not already paid this purchase. Sera fills the card only" in fill_only
        assert ("this does not cover pressing Pay: Pay needs a new card that covers it, and after a return your go in "
                "chat covers no press on this checkout (where the page shows no total, Sera opens a new checkout, "
                "whose card you answer again).") in fill_only
        assert APPROVE not in fill_only and "yourself" not in fill_only
    for bad in ({"returned": "paid"}, {"returned": "seen", "pay_presses": -1}, {"returned": "seen", "pay_presses": True},
                {"returned": "seen", "press_only": True}, {"returned": "", "press_only": True, "receiving": ()},
                {"returned": "seen", "press_only": True, "receiving": (), "cart": False}):
        with pytest.raises(prompt.FactsInvalid):
            _card(**bad)
    card, facts = _card("not_seen", pay_presses=1, press_only=True, receiving=())  # D-0961: past the card step
    assert PRESS_ONLY in card and "<b>No order wording seen" in card and PRESSED % "1 time" in card
    assert "One tap covers one purchase" in card and "Card fields go to" not in card and "Card: " not in card
    assert prompt.render_plain(facts).startswith("No card field is filled.") and prompt.summary(facts).startswith("Press Pay on")
    assert prompt.approve_label(facts) == "Approve: Pay" and prompt.pays_once(facts)
    assert prompt.approved_toast(facts) == "Approved: Sera presses Pay for this purchase."
    returned = _card("seen")[1]  # a returned fill + Pay: purchase-scoped, no "once"; never returned: as it was
    assert prompt.approve_label(returned) == "Approve: fill + Pay"
    assert prompt.approved_toast(returned) == "Approved: Sera fills the card and presses Pay for this purchase."
    assert prompt.approve_label(_card("")[1]) == "Approve: fill + Pay once"
    assert prompt.approved_toast(_card("")[1]) == "Approved: Sera fills the card and presses Pay once."


# D-2320 c (owner 2026-12-15, "2320 c"): after a payment ends and Sera opens a NEW checkout, his tap on the new card
# ("you have not already paid this") makes it a normal purchase again; the checkout that was taken back stays strict.
GO_IN_CHAT = "this does not cover pressing Pay: Pay needs your go in chat."
_HAND_OVER = re.compile(r"himself|yourself|handoff|hand (him|it|over|the checkout)|by hand|finish", re.IGNORECASE)


def _first_attempt(env, returned=True):
    """The first checkout: the card filled with its total bound, one Buy press and no confirmation, so payment_done
    tells Sera to ask the owner (D-0984 a); (``returned``) the owner took the tab and returned it, and her next call
    took the payment back. He says the order did not go through: payment_close, and a new checkout of a shop whose
    card page shows no total ("Weiter" to the review, which shows the total and the Buy button)."""
    flow = Flow(env)
    flow.fill()
    assert flow.press("JETZT KAUFEN")["pay_pressed"] is True
    out = json.loads(vault_tool._payment_done_action(flow.task, ""))
    assert out["error"] == done._NOT_REACHED + done._NOT_REACHED_ASK, out
    if returned:
        flow.take()
        flow.give_back()
        assert flow.act()["returned"] is True
    assert flow.close()["lock_released"] is True
    _reopen(flow)
    _page_is(flow, CARD_STEP)
    return flow


def _rest_of_checkout(flow):
    """After the new checkout's fill-only tap: the step without and with owner_go, Buy on the review with owner_go
    (the order is detected), Buy once more: what each press answered."""
    answers = [flow.press("Weiter").get("error"), flow.press("Weiter", owner_go=True).get("success")]
    _page_is(flow, REVIEW)
    flow.ctl.page.after = dict(PAID)
    answers.append(flow.press("JETZT KAUFEN", owner_go=True).get("payment_detected"))
    _page_is(flow, {"rows": [_row("JETZT KAUFEN")]})
    answers.append(flow.press("JETZT KAUFEN", owner_go=True).get("error_type"))
    return answers


@pytest.mark.parametrize("returned", [True, False])
def test_a_new_checkout_after_a_take_back_buys_on_the_owners_go_once_he_tapped_its_fill_only_card(env, returned):
    """D-2320 c, the sequence seen live on 2026-12-14 (a shop whose card page shows no total): one Buy press without a
    confirmation, the take back, payment_close, a new checkout. Its card names the return and the press and says his
    Approve confirms he has not already paid; after his tap the step and Buy go out on owner_go and a detected order
    spends the approval. A payment that never came back (``returned`` False) gets the same card: browser control's
    record of its lock asks (the press, no confirmation), answer for answer."""
    flow = _first_attempt(env, returned)
    out, card = flow.card_fill(shows="not_found")
    assert out["success"] is True and out["one_tap"]["covered"] is False, out
    assert "<b>Approve confirms you have not already paid this purchase. Sera fills the card only" in card, card
    assert EARLIER in card and NEW_CHECKOUT in card and PRESSED % "1 time" in card and "came back" not in card
    assert GO_IN_CHAT in card and "pressing Pay needs your go in chat" in card and "covers no press" not in card
    listed = flow.act()
    assert "returned" not in listed and "next" not in listed and listed["presses_in_lock"] == 0, listed
    assert _rest_of_checkout(flow) == [surface._GO_REQUIRED_TEXT, True, True, detect.SPENT]
    assert len(flow.presses()) == 3, "the first checkout's Buy, the step and Buy"
    with surface._LOCK:
        assert flow.task not in ret._RETURNED, "its next checkout starts as any other"


def _late(inspected):
    inspected.expires_at = time.monotonic() - 1


def _unshown(inspected):
    raise RuntimeError("no card could be sent")


@pytest.mark.parametrize("how", ["decline", "cancel", "unshown", "expired"])
def test_a_new_checkouts_lock_stays_returned_until_the_owners_own_tap_on_its_card(env, how):
    """D-2320 c: the new checkout's lock carries the return (its Pay count and texts) until an approval is bound by
    his own tap on that lock's card. His tap whose fill then failed bound nothing, and a later card he declined, did
    not answer in time, that was not shown or that he answered too late binds nothing: every press is refused, owner_go
    too, and Sera is sent to fill again. Then his tap on the next card makes the lock an ordinary one."""
    flow = _first_attempt(env)
    out, card = flow.card_fill(shows="not_found", commit=False)  # claimed, the fill failed: nothing bound
    assert out["success"] is False and GO_IN_CHAT in card, (out, card)

    def refused():
        listed = flow.act()
        assert listed["returned"] is True and listed["next"] == ret.RETURNED_NEW, listed  # r2 fix 3
        for owner_go in (False, True):
            out = flow.press("Weiter", owner_go=owner_go)
            assert out["error_type"] == surface.GO_REQUIRED and ret.RETURNED_NEW in out["error"], out
        assert len(flow.presses()) == 1, "the first checkout's Buy press only"

    refused()
    out, card = flow.card_fill(answer=how if how in ("decline", "cancel") else "accept", shows="not_found",
                               during={"unshown": _unshown, "expired": _late}.get(how))
    assert out["success"] is False and card is not None and GO_IN_CHAT in card and PRESSED % "1 time" in card, out
    refused()
    out, card = flow.card_fill(shows="not_found")
    assert out["success"] is True and PRESSED % "1 time" in card, out
    assert "returned" not in flow.act()
    assert flow.press("Weiter", owner_go=True)["success"] is True and len(flow.presses()) == 2


def test_a_detected_order_carried_to_a_new_checkout_is_on_its_card_and_refuses_until_his_tap(env):
    """D-0984 a, D-2320 c: an order was detected after the return and payment_done did not reach the confirmation;
    the checkout is opened again all the same. Its card states the detected order (his tap is an informed answer);
    before that tap binds, nothing is pressed; after it the new lock is ordinary, and its own detected order spends
    the approval (payment_already_made)."""
    flow = _returned(env)
    _detected_not_reached(flow, env.monkeypatch)
    assert flow.close()["lock_released"] is True
    _reopen(flow)
    _page_is(flow, CARD_STEP)
    out, card = flow.card_fill(shows="not_found", commit=False)
    assert out["success"] is False and DETECTED in card and GO_IN_CHAT in card, card
    for owner_go in (False, True):
        assert flow.press("Weiter", owner_go=owner_go)["error_type"] == surface.GO_REQUIRED
    assert len(flow.presses()) == 1
    out, card = flow.card_fill(shows="not_found")
    assert out["success"] is True and DETECTED in card, card
    assert _rest_of_checkout(flow) == [surface._GO_REQUIRED_TEXT, True, True, detect.SPENT]


def test_a_pay_press_before_the_take_back_asks_the_owner_on_every_page_read(env):
    """(D-0984 a, D-0961): Sera pressed Pay, then the owner took the tab and returned it on a page that takes no
    fill (``take_back`` clears ``pay_at``, keeps the count). Every read of that lock tells her to ask him whether the
    order went through and, only if it did not, to open a new checkout: payment_controls and a refused press (owner_go
    too), the fill on a page with no card form (never "the card has to be entered by hand"), payment_done not reached
    and payment_close. Nothing is pressed again."""
    flow = _returned(env, pressed=True, shows=SHIPPING)
    listed = flow.act()
    assert listed["returned"] is True and listed["next"] == ret.RETURNED_ASKED, listed
    for owner_go in (False, True):
        out = flow.press("Weiter zur Zahlung", owner_go=owner_go)
        assert out["error"] == "Nothing was pressed. " + ret.RETURNED_ASKED, out
    out, card = flow.card_fill(past=True)
    assert card is None and out["error"].endswith(ret.RETURNED_ASKED) and "by hand" not in out["error"], out
    out = json.loads(vault_tool._payment_done_action(flow.task, ""))
    assert out["error"] == done._NOT_REACHED + ret.RETURNED_ASKED, out
    closed = flow.close()
    assert closed["lock_released"] is True and closed["note"] == ret.RETURNED_CLOSED_ASKED, closed
    assert len(flow.presses()) == 1, "only her Pay press before the take back"


def test_the_way_out_of_a_returned_lock_is_a_new_checkout_never_the_user():
    """(D-0961, D-2320 c): the refill way out sends Sera to payment_close and a new checkout whose card his tap
    answers; no "a second time, stop and tell the user" and no other step left to anyone."""
    text = ret.RETURNED_REFILL
    assert "payment_close" in text and "open the checkout again" in text and "ordinary purchase" in text, text
    assert not re.search(r"second time|tell the user|stop", text, re.IGNORECASE), text


@pytest.mark.parametrize("name", ["RETURNED_ASKED", "RETURNED_FILL_ONLY", "RETURNED_REFILL"])
def test_every_way_to_a_new_checkout_reaches_the_card_form_before_it_fills(name):
    """Final review 3 (M1): each text that sends Sera to a new checkout gives the order that works on a checkout whose
    card form comes a step later (close, open again, take the steps with the browser tools, only then fill). Filling
    on the first page of the new checkout meets "the card has to be entered by hand": a manual step for the owner."""
    text = getattr(ret, name)
    assert "card form shows" in text and "only then fill" in text and "fill once more" not in text, text


def test_the_refill_order_works_on_a_checkout_that_shows_the_card_form_one_step_later(env):
    """(D-0961, D-2320 c): follow ``RETURNED_REFILL`` to the letter on a checkout whose first page after the close has
    no card form. Closing and filling on that first page again meets the same text (one order, never a second text
    that forbids the close, the only thing that releases the lock); the order itself works: payment_close, open the
    checkout again, take the step with the browser tools (no lock is held), reach the card form, fill: the card is
    offered."""
    assert "card form shows" in ret.RETURNED_REFILL and not hasattr(ret, "RETURNED_REFILL_AGAIN")
    flow = _returned(env, shows=SHIPPING)
    out, card = flow.card_fill(past=True)
    assert card is None and out["error"].endswith(ret.RETURNED_REFILL), out
    assert flow.close()["lock_released"] is True
    _reopen(flow)
    assert flow.card_fill(shows="not_found", commit=False)[0]["success"] is False  # claimed, nothing bound: it carries
    _page_is(flow, SHIPPING)  # the return; the checkout moved on to a page with no card form and no total
    out, card = flow.card_fill(past=True)  # the second fill on that page: the same text, which still works
    assert card is None and out["error"].endswith(ret.RETURNED_REFILL), out
    assert flow.close()["lock_released"] is True
    _reopen(flow)
    _page_is(flow, SHIPPING)  # the checkout opens on its shipping page again
    held = flow.act()  # no lock is held: the payment tools send her to the browser tools for the step
    assert held["error_type"] == "payment_surface_none" and "use the browser tools as usual" in held["error"], held
    _page_is(flow, CARD_STEP)  # she took the step there: the card form shows
    out, card = flow.card_fill(shows="not_found")
    assert card is not None and EARLIER in card and out["success"] is True, (out, card)


def _restart(monkeypatch):
    """A gateway restart: this process's carry is gone; what is left is browser control's record."""
    monkeypatch.setattr(ret, "_RETURNED", {})


def _pressed_after_the_take_back(env):
    flow = _returned(env)
    assert flow.card_fill()[0]["success"] is True and flow.press("JETZT KAUFEN")["pay_pressed"] is True
    assert json.loads(vault_tool._payment_done_action(flow.task, ""))["error"].endswith(ret.RETURNED_ASKED)
    return flow


def _detected_after_the_take_back(env):
    flow = _returned(env)
    _detected_not_reached(flow, env.monkeypatch)
    return flow


@pytest.mark.parametrize("first, line", [
    (_first_attempt, PRESSED % "1 time"), (_pressed_after_the_take_back, PRESSED % "1 time"),
    (_detected_after_the_take_back, DETECTED)])
def test_a_restart_before_the_next_checkout_names_the_earlier_payment_on_its_card_until_his_tap(env, first, line):
    """(D-2320 c, approach review 2): Hermes restarts between payment_close and the task's next checkout (the
    session's task id stays): the memory-only carry is gone, and browser control's ended row of the earlier lock
    (her Pay press, the owner had the tab, a detected order) is what the new checkout's card names: it says the
    payment came back and what was seen, and his tap answers exactly that row."""
    flow = first(env)
    if first is not _first_attempt:
        assert flow.close()["lock_released"] is True
        _reopen(flow)
        _page_is(flow, CARD_STEP)
    _restart(env.monkeypatch)
    (row,) = flow.ctl.ended
    out, card = flow.card_fill(shows="not_found")
    assert out["success"] is True and EARLIER in card and NEW_CHECKOUT in card and line in card, card
    assert flow.ctl.ended == [] and [c[2] for c in flow.ctl.calls if c[1] == record.ANSWER_METHOD] == [
        {"claimed_at": row["claimed_at"]}], "his tap answered the row his card named"
    assert "returned" not in flow.act()


@pytest.mark.parametrize("how", ["decline", "cancel", "unshown", "expired"])
def test_after_a_restart_an_asking_row_lets_nothing_fill_or_press_before_his_tap_on_the_card_naming_it(env, how):
    """Coordinator 2026-12-16 (the strict next checkout of D-2320 c is gone after a restart, accepted only because
    the fill needs his tap on a card naming the earlier payment): with browser control's asking row of the task's
    earlier lock on the slot, a card he declines, does not answer, that is not shown or that he answers too late fills
    nothing, and no press goes out after it (owner_go included); the row stays. His tap on the next card fills and
    answers exactly the row that card named."""
    flow = _first_attempt(env)
    _restart(env.monkeypatch)
    (row,) = flow.ctl.ended
    fills, presses = [], len(flow.presses())
    env.monkeypatch.setattr(bvp, "_document_fills",
                            lambda i, s: fills.append(i) or [{"index": 0, "token": "cc-number", "document": 0}])
    out, card = flow.card_fill(answer=how if how in ("decline", "cancel") else "accept", shows="not_found",
                               during={"unshown": _unshown, "expired": _late}.get(how))
    assert out["success"] is False and card is not None and EARLIER in card and PRESSED % "1 time" in card, out
    assert fills == [] and flow.ctl.ended == [row], "nothing filled, the row stays"
    for caption in ("Weiter", "JETZT KAUFEN"):
        for owner_go in (False, True):
            assert not flow.press(caption, owner_go=owner_go).get("success"), (caption, owner_go)
    assert len(flow.presses()) == presses and [c for c in flow.ctl.calls if c[1] == record.ANSWER_METHOD] == []
    out, card = flow.card_fill(shows="not_found")
    assert out["success"] is True and EARLIER in card and len(fills) == 1, out
    assert flow.ctl.ended == [] and [c[2] for c in flow.ctl.calls if c[1] == record.ANSWER_METHOD] == [
        {"claimed_at": row["claimed_at"]}], "his tap answered exactly the row his card named"


@pytest.mark.parametrize("control", ["records", "refuses", "silent"])
def test_every_press_is_noted_in_controls_record_before_it_goes_out_and_an_unconfirmed_note_presses_nothing(
        env, monkeypatch, control):
    """Approach review 2: browser control's record of the lock is the one record, so every press (a "Continue" step as
    much as Pay) is noted there first (``Hermes.notePayment {press}`` with the lock's claimed_at) and goes out only on
    control's confirmation: a refusal (an older control) or no answer presses nothing and says to tell the owner."""
    monkeypatch.setattr(record, "_NOTE_TIMEOUT_S", 0.2)
    flow = Flow(env)
    flow.fill()
    before = len(flow.presses())
    if control == "refuses":
        flow.ctl.refuse = {record.NOTE_METHOD}
    elif control == "silent":
        flow.ctl.silent = {record.NOTE_METHOD}
    out = flow.press("JETZT KAUFEN")
    notes = [c[2] for c in flow.ctl.calls if c[1] == record.NOTE_METHOD]
    assert notes[0] == {"kind": "press", "claimed_at": flow.ctl.claimed_at}, notes
    if control == "records":
        assert out["pay_pressed"] is True and len(flow.presses()) == before + 1 and flow.ctl.facts["presses"] == 1, out
    else:
        assert len(flow.presses()) == before and out["error_type"] == ret.PRESS_UNRECORDED, out
        assert "tell the owner Hermes cannot record presses with browser control and press nothing" in out["error"]


@pytest.mark.parametrize("pressed, nxt", [(False, ret.RETURNED_NEXT), (True, ret.RETURNED_ASKED)])
def test_a_new_checkout_he_answered_and_taken_back_asks_only_for_its_own_pay_press(env, pressed, nxt):
    """D-2320 c, D-0984 a: his tap on a new checkout's card made it ordinary (its count still holds the earlier
    checkout's Pay press). The owner takes that checkout's tab and returns it: before any Pay press on it, Sera fills
    again for a fresh card as on any lock that came back (no extra question to him); after one, she asks him."""
    flow = _first_attempt(env)
    assert flow.card_fill(shows="not_found")[0]["success"] is True
    if pressed:
        _page_is(flow, REVIEW)
        assert flow.press("JETZT KAUFEN", owner_go=True)["pay_pressed"] is True
    flow.take()
    flow.give_back()
    listed = flow.act()
    assert listed["returned"] is True and listed["next"] == nxt, listed


def _claimed(who):
    """``who``'s task claims a new lock: :func:`resume` runs on its record."""
    rec = surface._LockGen(known=True)
    _held(who, rec)
    with surface._LOCK:
        ret.resume(who, rec)
    return rec


def test_the_lock_taken_back_never_hands_the_checkout_to_the_owner():
    """D-0961, D-2320 c: where the checkout that came back cannot go on, its texts never leave a step to the owner:
    they send Sera to payment_close and a new checkout (after asking him whether the order went through, when an
    order was detected or she pressed Pay since the return)."""
    for text in (ret.RETURNED_NEXT, ret.RETURNED_NEW, ret.RETURNED_FILL_ONLY, ret.RETURNED_ASKED, ret.RETURNED_REFILL,
                 ret.RETURNED_CLOSED, ret.RETURNED_CLOSED_ASKED, prompt.RETURNED_NO_GO):
        assert not _HAND_OVER.search(text), text
    for text in (ret.RETURNED_FILL_ONLY, ret.RETURNED_ASKED):
        assert "payment_close" in text and "open the checkout again" in text and "ordinary purchase" in text, text
    assert "ask the owner (Danil) in chat whether the order went through." in ret.RETURNED_ASKED
    assert "Only if he says it did not, call" in ret.RETURNED_ASKED


class _Sup:
    """A supervisor as the lock records see it (weak-keyed): its task."""

    def __init__(self, task_id):
        self.task_id = task_id


def _carries(_sup):
    """The task carries of this process."""
    return ret._RETURNED


def _held(sup, rec):
    with surface._LOCK:
        surface._GENS[sup], surface._HELD = rec, surface._HELD | {sup}


@pytest.fixture
def records(monkeypatch):
    monkeypatch.setattr(ret, "_RETURNED", {})
    monkeypatch.setattr(surface, "_managed", lambda: False)  # no browser control: no record to read
    monkeypatch.setattr(surface, "_HELD", set())
    monkeypatch.setattr(surface, "_GENS", __import__("weakref").WeakKeyDictionary())


def test_resume_marks_a_new_lock_carried_and_answered_makes_only_that_one_ordinary(records):
    """D-2320 c, the unit that owns the carry: a lock the task's returned payment carries on into is ``carried``; his
    tap on a new checkout's card ends the carry (returned, the detected order of an earlier lock, the task's entry),
    its own detection stays. A tap on a card that was not a new checkout's, and the lock taken back, stay strict."""
    old = surface._LockGen(known=True)
    old.returned, old.pay_presses, old.paid = True, 1, True
    sup = _Sup("t-unit")
    _carries(sup)["t-unit"] = old
    rec = surface._LockGen(known=True)
    rec.paid = True  # its own detection (a re-fill keeps it): never answered by a tap
    _held(sup, rec)
    with surface._LOCK:
        ret.resume(sup, rec)
    assert (rec.returned, rec.carried, rec.pay_presses, rec.ordered) == (True, True, 1, True)
    assert _carries(sup)["t-unit"] is rec
    ret.answered(sup, False)  # his tap on a card that said this is the checkout that came back
    assert rec.returned is True and rec.carried is True and _carries(sup)["t-unit"] is rec
    ret.answered(sup, True)
    assert (rec.returned, rec.carried, rec.ordered, rec.paid) == (False, False, False, True)
    assert "t-unit" not in _carries(sup) and ret.report(sup) == {}
    taken = surface._LockGen(known=True)
    taken.returned = True  # what take_back leaves: returned, not carried
    other = _Sup("t-unit-2")
    _held(other, taken)
    _carries(other)["t-unit-2"] = taken
    ret.answered(other, True)
    assert taken.returned is True and _carries(other)["t-unit-2"] is taken
    assert ret.pending(taken, surface.FILL_ONLY) == ret.RETURNED_FILL_ONLY


def test_observe_names_a_new_checkout_for_a_carried_lock_and_not_for_the_lock_taken_back(records):
    """D-2320 c: the card's ``new_checkout`` follows the lock the fill is on: none held (the claim comes after the
    tap) or a carried one is a new checkout; the lock taken back is not. Read with a detected order, so no page read."""
    sup, old = _Sup("t-observe"), surface._LockGen(known=True)
    old.returned, old.ordered = True, True
    _carries(sup)["t-observe"] = old
    assert ret.observe(sup) == {"returned": "ordered", "pay_presses": 0, "new_checkout": True}
    _held(sup, old)
    assert ret.observe(sup)["new_checkout"] is False, "the lock taken back"
    old.carried = True
    assert ret.observe(sup)["new_checkout"] is True


def test_a_new_checkouts_card_confirms_he_has_not_paid_and_leaves_pay_to_his_go(monkeypatch):
    """D-0942 a, D-2320 c: a new checkout's fill-only card leads with "Approve confirms you have not already paid this
    purchase" and leaves Pay to his go in chat, as on any purchase; its fill + Pay card reads as the returned one."""
    monkeypatch.setattr(prompt, "payment_pay_once_enabled", lambda: True)
    for state, line in prompt.RETURNED_LINES.items():  # r2 fix 4: the new-checkout statement stands beside every read
        card, facts = _card(state, cart=False, new_checkout=True)
        assert "<b>Approve confirms you have not already paid this purchase. Sera fills the card only" in card, card
        assert GO_IN_CHAT in card and f"<b>{line}</b>" in card and "covers no press" not in card
        assert f"<b>{prompt.NEW_CHECKOUT_LINE}</b>" in card and prompt.NEW_CHECKOUT_LINE not in _card(state, cart=False)[0]
        assert ("One tap covers one fill only: pressing Pay needs your go in chat, given after this card and for this "
                "checkout (a go for the earlier checkout does not count).") in card  # r2 fix 5
        assert "a go for the earlier checkout" not in _card(state, cart=False)[0]
        assert prompt.approved_toast(facts) == "Approved: Sera fills the card. Pay needs your go in chat."
        assert prompt.PaymentPromptFacts.from_dict(facts.to_dict()) == facts
    card, facts = _card("not_seen", new_checkout=True)
    assert prompt.scope_line(facts) == APPROVE and prompt.approve_label(facts) == "Approve: fill + Pay"
    with pytest.raises(prompt.FactsInvalid):
        _card("", new_checkout=True)


# r2 review Lows (fix 1, 3, 4, 5), each on the unit that owns the text.
@pytest.mark.parametrize("seen, note", [
    ({}, "RETURNED_CLOSED"), ({"pay_at": ("frame", 1.0)}, "RETURNED_CLOSED_ASKED"),
    ({"paid": True}, "RETURNED_CLOSED_ASKED"), ({"ordered": True}, "RETURNED_CLOSED_ASKED")])
def test_payment_close_after_a_return_names_the_checkout_again_and_asks_first_once_pay_was_pressed(records, seen, note):
    """D-0984 a, r2 fix 1: closing a lock that came back says to open the checkout again; once Sera pressed Pay since the
    take back or an order was detected, it says to do so only if the owner said the order did not go through, never
    "do not pay again" whatever he says (the base note). A lock that never came back keeps the base note."""
    sup, gen = _Sup("t-close"), surface._LockGen(known=True)
    assert ret.close_note(sup) == "", "no record: the base note"
    gen.returned = True
    for name, value in seen.items():
        setattr(gen, name, value)
    _held(sup, gen)
    text = ret.close_note(sup)
    assert text == getattr(ret, note)
    assert "open the checkout again" in text.lower() and "approval card" in text and "do not pay again" not in text.lower()
    assert ("if the owner" in text.lower() or "until the owner" in text.lower()) is (note == "RETURNED_CLOSED_ASKED")
    gen.returned = False
    assert ret.close_note(sup) == "", "a lock that never came back"


def test_a_carried_locks_text_is_a_new_checkouts_not_a_connections_return():
    """r2 fix 3: before his tap a new checkout's lock says so: an earlier payment came back, this is a new checkout,
    fill, his tap on its card makes it ordinary. The "new browser connection" text is for the lock that came back."""
    new, came = ret.RETURNED_NEW, ret.RETURNED_NEXT
    assert "new checkout" in new and "ordinary purchase" in new and "new browser connection" not in new
    assert "new browser connection" in came and "ordinary purchase" not in came
    gen = surface._LockGen(known=True)
    gen.returned = True
    assert ret.pending(gen, None) == came
    gen.carried = True
    assert ret.pending(gen, None) == new


@pytest.mark.parametrize("state", ["seen", "not_seen", "unread", "ordered"])
def test_a_new_checkouts_card_says_so_beside_every_page_read(monkeypatch, state):
    """r2 fix 4: the new-checkout statement depends on ``new_checkout`` alone (it was said only for a "new" read);
    the page read's line stands beside it, and a card of the checkout taken back does not say it."""
    monkeypatch.setattr(prompt, "payment_pay_once_enabled", lambda: True)
    said = "<b>This is a new checkout; Hermes did not see the page Sera pressed Pay on.</b>"
    card, _facts = _card(state, new_checkout=True)
    assert said in card and f"<b>{prompt.RETURNED_LINES[state]}</b>" in card, card
    assert "new checkout" not in _card(state)[0]
    with pytest.raises(prompt.FactsInvalid):
        _card("new")


def test_his_go_for_pay_counts_only_when_given_after_the_new_checkouts_card():
    """r2 fix 5, text only: a go he gave in chat for the earlier checkout (before its unconfirmed Buy) must not be
    reused as owner_go on the new one: its fill-only card and the go-required text Sera gets say the go comes after
    the card, for this checkout."""
    card, _facts = _card("seen", cart=False, new_checkout=True)
    assert "your go in chat, given after this card and for this checkout (a go for the earlier checkout does not count)" in card
    assert "given after this checkout's card (a go for an earlier checkout does not count)" in surface._GO_REQUIRED_TEXT
    assert "given after that card" in ret.RETURNED_NEW


def test_the_returned_ask_closes_the_lock_after_either_answer():
    """D-0984 a: whatever the owner answers, the returned lock is closed; only "it did not" leads to a new purchase."""
    went, did_not = ret.RETURNED_ASKED.split("Only if he says it did not")
    assert "If he says it went through, call browser_vault payment_close" in went, went
    assert "do not buy it again" in went and "tell him it is done" in went, went
    assert did_not.lstrip(", ").startswith("call browser_vault payment_close"), did_not
