"""Document-pinned payment operations on the existing supervisor socket.

No whole-checkout transaction is claimed. Card controls sit in one document, or are split
across documents on the merchant and at most ONE reviewed PSP origin with every card field
exactly once (Datatrans Secure Fields, Stripe split elements); secrets never go through CLI
eval or a model tool argument.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from agent.vault_payment_policy import (
    PAYMENT_PSP_ORIGINS,
    PaymentDestinationError,
    PaymentPolicyError,
    coverage_hint,
    https_origin,
    provider_for_origin,
)
from tools.browser_supervisor_payment_admission import (  # re-exported: callers import these from this module
    _MAX_FRAME_DEPTH,
    _frame_admitted,
    frame_review,
    misplaced,
    wrapper_frames,
)
from tools.browser_supervisor_payment_amount import (  # re-exported: callers import these from this module
    _AMOUNT_WITNESS,
    _page_match,
    _valid_pin,
)
from tools.browser_supervisor_payment_auto import AUTO_BUDGET_SECONDS, PaymentAutoMixin
from tools.browser_supervisor_payment_closure import _DRAWN, _INSPECT_TEMPLATE
from tools.browser_supervisor_payment_repin import MAX_REPINS, located, repin_pins, valid_check, valid_pause
from tools import browser_supervisor_payment_results as _results
from tools.browser_supervisor_payment_stop import admission_strict as _admission_strict
from tools.browser_supervisor_payment_stop import strict_exposure as _strict_exposure
from tools.browser_supervisor_payment_stop import await_cleanup, release_object, strict_then_shown


logger = logging.getLogger(__name__)

_MAX_CARD_DOCUMENTS = 4
# dlz (build C6): more than one tab on the merchant origin (typed, so Sera is told the one way on)
MERCHANT_TAB_AMBIGUOUS = "payment_merchant_tab_ambiguous"
# dlz (design v2 B3): global traversal bounds, both paths: frames in the whole tree, nesting depth below the top
# document (``_MAX_FRAME_DEPTH``, in ``_admission``), and out-of-process iframe targets expanded into this page's tree.
_MAX_FRAMES = 64
_MAX_OOPIF_TARGETS = 32
# dlz (Codex B r1 #9): iframe targets browser-wide that the ownership search may consider, and DOM.getFrameOwner
# probes per tree walk: both bounded before traversal, so unrelated or unresolvable targets cannot stall a checkout.
_MAX_IFRAME_TARGETS = 128
_MAX_OWNER_PROBES = 512
# dlz (v1 §3.3, v2 B1-B4): the unreviewed-destination discovery. Shown frames that are not reviewed (any provider's or
# nested ones too) and get the inspect closure; card documents on the ONE unreviewed origin (the PAYONE shape: number,
# CVC, month, year, holder); pinned card-free admissible frames (the nesting bound: ``_admission``).
_MAX_UNREVIEWED_FRAMES = 16
_MAX_UNREVIEWED_DOCUMENTS = 5
_MAX_ABSENCE_WITNESSES = 8
_MAX_DESCRIBE_BYTES = 256 * 1024
_DISCOVERY_LIMITS = {"inputs": 300, "shadow": 16, "text": 200, "bytes": _MAX_DESCRIBE_BYTES}
# dlz (Codex B r1 #5): the exact shape of one discovery descriptor (describeOne in _INSPECT_TEMPLATE).
_DESCRIPTOR_KEYS = frozenset({"index", "autocomplete", "name", "label", "type", "formIndex", "maxLength"})
_SELECT_TYPES = ("select", "select-multiple")

PAGE_TOO_LARGE = ("This checkout page has more frames, frame nesting or form fields than Hermes inspects for a card "
                  "fill, so nothing was read or written. Open the checkout again in a fresh tab and fill once more; if "
                  "it refuses again, choose another payment method or shop and tell the user why.")
FIELDS_UNSUPPORTED = ("No complete card form (number, CVC and expiry, each exactly once) is shown on this checkout, in "
                      "any payment frame. Nothing was read or written. Choose payment by card and open its form on "
                      "the page, then fill again; if none is found again, choose another payment method or shop and "
                      "tell the user why. Never type card values yourself.")
FIELDS_AMBIGUOUS = ("The card fields on this checkout are ambiguous (a field appears more than once, the fields are "
                    "spread over more than one payment form, there are too many payment frames, or a card form is "
                    "not fully visible), so Hermes will not guess. Nothing was read or written. Leave one card form "
                    "open and in view on the page, then fill once more; if it refuses again, choose another payment "
                    "method or shop and tell the user why.")


PAGE_UNVERIFIABLE = ("Hermes could not verify part of this checkout (a frame or form it checks answered in an "
                     "unexpected shape, did not answer, or uses a clipping it cannot judge), so nothing was read or "
                     "written. Reload the checkout and fill once more; if it refuses again, choose another payment "
                     "method or shop and tell the user why.")


def _page_too_large() -> PaymentDestinationError:
    return PaymentDestinationError("payment_page_too_large", PAGE_TOO_LARGE)


def _unverifiable() -> PaymentDestinationError:
    """dlz (Codex B r1 #4/#5/#7): unknown, malformed or unjudgeable page data never counts as a safe negative."""
    return PaymentDestinationError("payment_page_unverifiable", PAGE_UNVERIFIABLE)
# Refusals that mean "no complete reviewed card document": these get coverage_hint's reason, and may lead to the
# owner-approved discovery.
_COVERAGE_REFUSALS = frozenset({
    "Missing, ambiguous or split payment documents",
    "Incomplete or ambiguous card fields",
    "Missing card expiry fields",
})
# Bounded wait between the last document's write and the all-documents retention check: long enough
# for a provider's deferred re-render, validation or brand detection to land, short enough to stay
# well inside commit_payment's 20 s budget. Never a retry window. dlz: 2 s, not 1 s: a reset that
# lands between 1 and 2 s after the last write was still reported as success.
_SETTLE_SECONDS = 2.0
# dlz: commit_payment's whole budget; no write lands in a renderer after it (see _renderer_deadline_ms).
_COMMIT_BUDGET_SECONDS = 20.0
# dlz: one inspection's life, and so the owner's approval window (owner 2026-11-13: 5 min, was 120 s).
INSPECTION_WINDOW_S = 300
# r9: discovery's wrapper; cleanup bound (``discard_payment``'s); r10: what a pass's cleanup leaves the wrapper
_INSPECT_WRAPPER_S, _INSPECT_CLEANUP_RESERVE_S, _INSPECT_MARGIN_S = 25, 12, 2
_RETENTION_STATES = frozenset({"held", "empty", "changed", "replaced"})
# Card fields a saved card may lack: left empty for the user instead of refusing the whole fill.
OPTIONAL_CARD_TOKENS = frozenset({"cc-name", "postal-code"})


@dataclass
class PaymentDocument:
    """One document holding card controls, pinned by frame, session and isolated-world object."""

    frame_id: str
    frame_session: str
    object_id: str
    origin: str
    controls: tuple
    # dlz: host monotonic time just after this document's closure was created (its renderer clock anchor).
    clock_anchor: float | None = None
    # dlz (D-0358 a, 11-18): inspection indexes of its exposed fields the fill does not write (``_left_for_user``), and
    # those of its exposed fields that held no value at inspection (None: unknown, every such field counts as empty).
    left_for_user: tuple = ()
    blank: Any = None
    # dlz (B final): empty fields exposed after the fill that were not exposed at inspection (counted, not written).
    revealed: int = 0


@dataclass
class PaymentInspection:
    operation_id: str
    page_session: str
    page_id: str
    merchant_origin: str
    documents: tuple
    tree: tuple
    expires_at: float
    consumed: bool = False
    owner: Any = field(default=None, repr=False)
    child_sessions: dict = field(default_factory=dict, repr=False)
    # dlz: parent frame id -> (session, [(frame id, pinned owner <iframe> handle)]) for every frame from a card
    # document up to the page, all handles of one parent in one isolated world (one call checks them all).
    frame_owners: dict = field(default_factory=dict, repr=False)
    # dlz: the one release pass (asyncio task) shared by commit and discard.
    release_task: Any = field(default=None, repr=False, compare=False)
    # dlz (Track B): the receiving origins with a card document that is not reviewed (``frame_review``: judged by
    # document, so a reviewed provider's origin too), in document order; empty = a reviewed fill, and none of the
    # fields below changes how it is checked.
    unreviewed_origins: tuple = ()
    # The reviewed hosted origins the inspection admitted (re-admission of new frames, B4).
    allowed_frames: tuple = ()
    # (session, object id) of each pinned card-free admissible document: it must stay card-free (B4).
    absence: tuple = field(default=(), repr=False)
    # dlz (Codex B r1 #2): their frame ids, and those of the frames the inspection could not read (skipped). With the
    # card chains these are the frames the freshness check leaves alone while unchanged; any other admissible frame on
    # an approved origin, new or present but hidden at inspection, must stay unexposed.
    absence_frames: tuple = ()
    # dlz (fill-auto): the frame ids of every admissible document this inspection looked into and found without a card
    # field (the reviewed pass releases them at once, discovery keeps them as absence witnesses): the armed fill's
    # approval records them, and such a document may not become card-bearing in a re-inspection.
    free_frames: tuple = ()
    # dlz (Codex B r1, switch/write race): a callable answering whether the destination policy still holds (set by
    # fill_payment for an unreviewed fill); re-read between documents and on every paced resume.
    policy_check: Any = field(default=None, repr=False, compare=False)
    # (session, object id) of each pinned amount witness (B5), and the page-check result shown to the owner.
    witnesses: tuple = field(default=(), repr=False)
    page_match: tuple = ("not_checked", "")
    # dlz (fill-auto): the stated cart this inspection was read with and each witnessed document's reading; set by
    # arm_payment_auto: ``auto`` (this fill may be continued on a re-inspection), ``approval`` (what the owner's
    # approval binds: tab, top document, card field tokens per origin, unreviewed origins, cart readings), and the
    # name shared by every inspection of the approval (their isolated world, the role record in it).
    cart: Any = None
    cart_pins: tuple = ()
    auto: bool = False
    # the caller stopped waiting for the arming (it runs the base fill): a late finish never arms (r3 G6)
    arm_abandoned: bool = False
    # r3 G2: a re-inspection an armed fill continues on (before the card read or under the fill). Its fields were not in
    # the reading the approval card was built from: before each setter they get the exposure/hit test and, in a frame,
    # the paced owner-chain check, whichever generation writes them.
    adopted: bool = False
    approval: Any = field(default=None, repr=False, compare=False)
    approval_id: str = ""
    # approval-qol r4 C6: the result of the documents Pay is gated on (the merchant page, and a reviewed wrapper's
    # checkout frame: ``wrapper_frames``), without the payment forms'
    merchant_match: str = "not_checked"
    stale: str = ""  # dlz (11-14): the part of the approved page the last freshness check found changed (a fixed code)
    # dlz (11-15, D-0094 "b"): config ``vault.payment_consent_strict_exposure`` at the discovery inspection (a re-inspection
    # carries it over). False (the default): the frames of an unreviewed fill are judged with the reviewed providers'
    # visibility rule (``_OWNER_VISIBLE``); True: with the strict exposure rule (``_EXPOSED``, ``_OWNER_HIT``). Only
    # read when ``unreviewed_origins`` is set (``_strict_exposure``). That rule judges the frames bound after approval.
    strict_exposure: bool = False
    # dlz (11-15 r8): the rule that chose its frames, "strict" or "shown_fallback" (the strict pass found no complete
    # card form): its end check and new-frame checks (``_relevant_unchanged``) use the same (``_admission_strict``).
    admission: str = "strict"
    # dlz (D-0358 a, 11-18): hosted frames on a card document's origin with fields but no card field, holding an empty
    # field; and what the inspection saw (``_summary``: counts and tokens only).
    cardless_frames: int = 0
    summary: dict = field(default_factory=dict)
    # dlz (D-0358 a): set by an armed commit on the inspection it was given: ``(inspection, fills)`` of the generation
    # that finished it (a re-inspection after a re-render), the one the result's form report describes.
    settled: Any = field(default=None, repr=False, compare=False)

    @property
    def controls(self) -> tuple:
        return tuple(c for d in self.documents for c in d.controls)

    @property
    def target_origins(self) -> tuple:
        """Every origin that receives card fields, once each, in document order."""
        return tuple(dict.fromkeys(d.origin for d in self.documents))

    @property
    def wrapper_origins(self) -> tuple:
        """An unreviewed fill's third origins whose frames hold a card document (``wrapper_frames``): they receive no
        field, and the approval names them."""
        rows = wrapper_frames(self.tree, [d.frame_id for d in self.documents]) if self.unreviewed_origins else ()
        return tuple(dict.fromkeys(r[3] for r in rows if r[3] not in self.target_origins))

    @property
    def approval_origins(self) -> tuple:
        """Every origin the owner's approval names and binds: the receiving ones, then the wrappers."""
        return self.target_origins + self.wrapper_origins

    @property
    def frame_origin(self) -> str:
        """The hosted PSP origin when one receives fields, else the merchant."""
        by_name_last = sorted(self.documents, key=lambda d: all(c.token == "cc-name" for c in d.controls))
        return next((d.origin for d in by_name_last if d.origin != self.merchant_origin), self.merchant_origin)

    @property
    def frame_session(self) -> str:
        """The card document's session (the first one of a split checkout)."""
        return self.documents[0].frame_session

    def prompt(self) -> dict:
        n = len(self.documents)
        return {
            "operation_id": self.operation_id,
            "merchant_origin": self.merchant_origin,
            "target_origin": ", ".join(self.target_origins),
            "target_origins": list(self.target_origins),
            "fields": sorted(c.token for c in self.controls),
            "checks": [
                "HTTPS origins",
                "exact document and field references",
                f"card fields split across {n} documents, each field once" if n > 1 else "single card document",
            ],
            "merchant_reputation": "not established; verify the seller independently",
        }


def _card_documents(candidates: list, merchant: str, unreviewed: frozenset = frozenset(), tree: tuple = ()) -> tuple:
    """The documents to fill: one, or a split checkout where every card field appears exactly once
    across documents and the fields reach at most the merchant plus ONE hosted PSP origin. Anything
    else is ambiguous and refused. ``candidates`` holds ``(frame_id, session, object_id, origin,
    controls)`` for each allowed document that has card controls. ``unreviewed``: hosted origins the
    discovery admitted; one of them is bounded by ``_MAX_UNREVIEWED_DOCUMENTS``. A checkout frame around the form
    (``wrapper_frames`` of ``tree``) may also hold the holder name, and only that: it is not a second PSP."""
    holder_only = {c[0] for c in candidates if {control.token for control in c[4]} == {"cc-name"}}
    around = {row[0] for row in wrapper_frames(tree, [c[0] for c in candidates if c[0] not in holder_only])}
    hosted = {c[3] for c in candidates if c[0] not in holder_only & around} - {merchant}
    if len(hosted) > 1:
        raise PaymentPolicyError("Card fields split across payment providers")
    origin = next(iter(hosted)) if hosted else None
    provider = provider_for_origin(origin) if origin else None
    limit = (_MAX_UNREVIEWED_DOCUMENTS if origin in unreviewed
             else provider.max_documents if provider else _MAX_CARD_DOCUMENTS)
    if not candidates or len(candidates) > limit:
        raise PaymentPolicyError("Missing, ambiguous or split payment documents")
    tokens = [control.token for c in candidates for control in c[4]]
    if len(tokens) != len(set(tokens)) or not {"cc-number", "cc-csc"} <= set(tokens):
        raise PaymentPolicyError("Incomplete or ambiguous card fields")
    if not ("cc-exp" in tokens or {"cc-exp-month", "cc-exp-year"} <= set(tokens)):
        raise PaymentPolicyError("Missing card expiry fields")
    if "cc-exp" in tokens and ("cc-exp-month" in tokens or "cc-exp-year" in tokens):
        raise PaymentPolicyError("Ambiguous card expiry fields")
    return tuple(PaymentDocument(*c) for c in candidates)


def _explained_card_documents(candidates: list, merchant: str, tree: tuple, allowed: tuple,
                              summary: dict | None = None) -> tuple:
    """``_card_documents``, with a coverage refusal naming the provider-level cause it can see in the
    frame tree (an unsupported PSP, a reviewed one not enabled, a non-card-field page). dlz (11-18): a refusal
    carries ``summary`` (``_summary``: counts and tokens) for the re-inspection's stop record."""
    try:
        return _card_documents(candidates, merchant)
    except PaymentPolicyError as exc:
        hint = coverage_hint(tree, merchant, allowed) if str(exc) in _COVERAGE_REFUSALS else ""
        if hint:
            explained = PaymentPolicyError(f"{exc} ({hint})")
            # dlz (Codex B r1 #8): the same cause without page-controlled paths, for typed results.
            explained.coverage = f"{exc} ({coverage_hint(tree, merchant, allowed, paths=False)})"
            explained.summary = summary or {}
            raise explained from None
        exc.summary = summary or {}
        raise


def _receiving(candidates: list, merchant: str, unreviewed: frozenset) -> list:
    """Each origin holding card controls, in document order: ``reviewed`` is False (a document there is not reviewed),
    "merchant" or True; field tokens only (never a label, name, option or URL)."""
    out: dict = {}
    for c in candidates:
        origin = c[3]
        entry = out.setdefault(origin, {"origin": origin, "reviewed": origin not in unreviewed and (
            "merchant" if origin == merchant else True), "fields": set()})
        entry["fields"].update(control.token for control in c[4])
    return [dict(e, fields=sorted(e["fields"])) for e in out.values()]


def _discovery_documents(candidates: list, merchant: str, unreviewed: frozenset, inspected_frames: int,
                         summary: dict | None = None, tree: tuple = ()) -> tuple:
    """``_card_documents`` for the discovery inspection, with its refusals typed: nothing complete is
    ``payment_fields_unsupported`` (a count only: ad origins are never implied as destinations; ``no_card_controls``
    when no document holds a card control at all); duplicates, two
    hosted origins, too many documents or mixed expiry shapes are ``payment_fields_ambiguous`` (origins and tokens).
    The exact-once rules are ``_card_documents``' own, not weakened. ``unreviewed``: the candidates' origins with a
    document that is not reviewed."""
    try:
        return _card_documents(candidates, merchant, unreviewed, tree)
    except PaymentPolicyError as exc:
        tokens = [control.token for c in candidates for control in c[4]]
        incomplete = str(exc) in ("Incomplete or ambiguous card fields", "Missing card expiry fields")
        if not candidates or (incomplete and len(tokens) == len(set(tokens))):
            # dlz (11-18): with what the inspection saw (counts and card field tokens only, ``_summary``).
            refused = PaymentDestinationError("payment_fields_unsupported", FIELDS_UNSUPPORTED,
                                              {"unreviewed_frames_inspected": inspected_frames,
                                               **({"inspection": summary} if summary else {})})
            refused.no_card_controls = not candidates
            raise refused from None
        raise PaymentDestinationError("payment_fields_ambiguous", FIELDS_AMBIGUOUS,
                                      {"receiving_origins": _receiving(candidates, merchant, unreviewed)}) from None


def _bounded_description(raw: Any) -> list:
    """dlz (B3): the discovery closure's description, or ``payment_page_too_large`` when it overflowed its element
    or shadow-depth limit, exceeds the payload limit or has more than ``inputs`` rows. dlz (Codex B r1 #5): every
    row must be a complete descriptor of the exact shape (``_valid_descriptor``) with strictly increasing indexes;
    anything else, and the closure's ``unknown`` marker (a field whose exposure it cannot judge), is
    ``payment_page_unverifiable``: a malformed reading never becomes a card-free document."""
    if isinstance(raw, dict) and raw == {"overflow": True}:
        raise _page_too_large()
    if not isinstance(raw, list):
        raise _unverifiable()
    if len(raw) > _DISCOVERY_LIMITS["inputs"] or len(json.dumps(raw)) > _MAX_DESCRIBE_BYTES:
        raise _page_too_large()
    previous = -1
    for row in raw:
        if not _valid_descriptor(row, previous):
            raise _unverifiable()
        previous = row["index"]
    return raw


def _valid_descriptor(row: Any, previous: int) -> bool:
    """One ``describeOne`` row: exactly its keys (``options`` only on a select), exact types, the text limit, and an
    index above ``previous`` and inside the element limit."""
    if not isinstance(row, dict) or not isinstance(row.get("type"), str) or len(row["type"]) > 32:
        return False
    select = row["type"] in _SELECT_TYPES
    if set(row) - {"hint"} != (_DESCRIPTOR_KEYS | {"options"} if select else _DESCRIPTOR_KEYS):
        return False
    index, form, length = row["index"], row["formIndex"], row["maxLength"]
    text = _DISCOVERY_LIMITS["text"]
    return (type(index) is int and previous < index < _DISCOVERY_LIMITS["inputs"]
            and all(type(row[k]) is str and len(row[k]) <= text for k in ("autocomplete", "name", "label", "hint") if k in row)
            and (form is None or (type(form) is int and form >= -1))
            and (length is None or (type(length) is int and length > 0))
            and (not select or _valid_options(row["options"])))


def _valid_options(options: Any) -> bool:
    return isinstance(options, list) and len(options) <= 400 and all(
        isinstance(o, list) and len(o) == 3 and type(o[0]) is str and type(o[1]) is str and len(o[1]) <= 64
        and type(o[2]) is bool for o in options)


def _take_probe(owner_nodes: dict, key: tuple) -> bool:
    """dlz (Codex B r1 #9): whether ``(target, session)`` may be asked (False: it already answered that it does not
    own the target); a new key spends one probe of ``_MAX_OWNER_PROBES`` and is held at None until it answers."""
    if key in owner_nodes:
        return owner_nodes[key] is not None
    if len(owner_nodes) >= _MAX_OWNER_PROBES:
        raise _page_too_large()
    owner_nodes[key] = None
    return True


def _card_controls(raw: list, merchant_doc: bool = False) -> tuple:
    return _results._card_of(_results._classified(raw), merchant_doc)


def _relevant_frames(i: PaymentInspection) -> set:
    """The top document plus every card document and its whole ancestor chain (B4)."""
    by_id = {f[0]: f for f in i.tree}
    out = {i.tree[0][0]} if i.tree else set()
    for d in i.documents:
        fid, hops = d.frame_id, 0
        while fid in by_id and hops <= _MAX_FRAME_DEPTH:
            out.add(fid)
            fid, hops = by_id[fid][4], hops + 1
        out.add(fid)  # a chain that does not reach a known top stays relevant, and then fails the comparison
    return out


def _fills_by_document(i: PaymentInspection, fills: list) -> list:
    """Group fills by their ``document`` index (default 0); every card document needs its fields."""
    groups: list = [[] for _ in i.documents]
    for f in fills:
        k = f.get("document", 0) if isinstance(f, dict) else None
        if type(k) is not int or not 0 <= k < len(groups):
            raise PaymentPolicyError("Fill targets an unknown document")
        groups[k].append({key: v for key, v in f.items() if key != "document"})
    # A document may go unwritten only when everything in it is optional (a holder-only frame and a
    # saved card without a holder name); a document with a required card field always needs its fill.
    if not any(groups) or any(not g and any(c.token not in OPTIONAL_CARD_TOKENS for c in d.controls)
                              for d, g in zip(i.documents, groups)):
        raise PaymentPolicyError("Every card document needs its fields")
    return groups


def _value(reply: dict) -> Any:
    payload = reply.get("result", {})
    if payload.get("exceptionDetails"):
        raise PaymentPolicyError("Payment document unavailable")
    return payload.get("result", {}).get("value")


class PaymentSupervisionMixin(PaymentAutoMixin):
    def inspect_payment(
        self,
        merchant_origin: str = "",
        *,
        bound_origins: tuple = (),
        frame_origins: tuple = PAYMENT_PSP_ORIGINS,
        unreviewed: bool = False,
        cart: tuple | None = None,
        strict_exposure: bool = False,
    ) -> PaymentInspection:
        """``unreviewed``: the discovery inspection (v1 §3, v2 B1-B5) that also admits unreviewed hosted frames by
        structure. ``cart``: ``(cents, currency)`` of the stated total, for the page check (B5). ``strict_exposure``
        (discovery only; config ``vault.payment_consent_strict_exposure``): the strict exposure rule for its frames."""
        from tools.browser_supervisor import _schedule

        return _schedule(
            self._inspect_payment(merchant_origin, bound_origins, frame_origins, unreviewed, cart,
                                  strict_exposure=strict_exposure, budget=_INSPECT_WRAPPER_S),
            self._loop,
            timeout=_INSPECT_WRAPPER_S,
        )

    async def _payment_tree(
        self, sid: str, child_sessions: dict | None = None
    ) -> tuple:
        child_sessions = child_sessions if child_sessions is not None else {}
        response = await self._cdp("Page.getFrameTree", session_id=sid)
        frames = []
        depth: dict = {}
        expanded = 0

        def walk(node, parent=""):
            frame = node["frame"]
            # dlz (B3): bounded while walking, not after: frames in the whole tree and depth below the top.
            level = depth.get(parent, 0) + 1 if parent else 0
            if level > _MAX_FRAME_DEPTH or len(frames) >= _MAX_FRAMES:
                raise _page_too_large()
            depth[frame["id"]] = level
            frames.append((
                frame["id"],
                frame.get("loaderId", ""),
                frame.get("url", ""),
                frame.get("securityOrigin", ""),
                parent,
            ))
            for child in node.get("childFrames", []):
                walk(child, frame["id"])

        walk(response["result"]["frameTree"])
        # Page.getFrameTree is renderer-scoped: OOPIF documents must be
        # read from their own sessions, then anchored with DOM.getFrameOwner.
        targets = (await self._cdp("Target.getTargets"))["result"]["targetInfos"]
        pending = [t for t in targets if t.get("type") == "iframe"]
        if len(pending) > _MAX_IFRAME_TARGETS:
            raise _page_too_large()
        # dlz (Codex B r1 #9): one DOM.getFrameOwner per (target, session), at most _MAX_OWNER_PROBES per walk; a
        # session that does not own the target is not asked again for its other frames or in a later round.
        owner_nodes: dict = {}
        while pending:
            progress = False
            for target in list(pending):
                fid = target["targetId"]
                parent = None
                # Discover ownership from the current DOM, including frames that
                # existed before this supervisor attached. Event history is not proof.
                for record in frames:
                    parent_sid = child_sessions.get(record[0], sid)
                    key = (fid, parent_sid)
                    if not _take_probe(owner_nodes, key):
                        continue
                    obj = None
                    try:
                        if owner_nodes[key] is None:
                            owner_nodes[key] = (await self._cdp(
                                "DOM.getFrameOwner", {"frameId": fid}, session_id=parent_sid))["result"]
                        owner = owner_nodes[key]
                        context = (
                            await self._cdp(
                                "Page.createIsolatedWorld",
                                {
                                    "frameId": record[0],
                                    "worldName": "hermes-payment-ancestry",
                                },
                                session_id=parent_sid,
                            )
                        )["result"]["executionContextId"]
                        obj = (
                            await self._cdp(
                                "DOM.resolveNode",
                                {
                                    "backendNodeId": owner["backendNodeId"],
                                    "executionContextId": context,
                                },
                                session_id=parent_sid,
                            )
                        )["result"]["object"]["objectId"]
                        belongs = _value(
                            await self._cdp(
                                "Runtime.callFunctionOn",
                                {
                                    "objectId": obj,
                                    "functionDeclaration": "function(){return this.ownerDocument===document && this.isConnected}",
                                    "returnByValue": True,
                                },
                                session_id=parent_sid,
                            )
                        )
                        if belongs is True:
                            parent = record[0]
                            break
                    except Exception:
                        continue
                    finally:
                        if obj:
                            await release_object(self, parent_sid, obj)
                if not parent:
                    continue
                expanded += 1
                if expanded > _MAX_OOPIF_TARGETS:
                    raise _page_too_large()
                parent_sid = child_sessions.get(parent, sid)
                fsid = child_sessions.get(fid)
                if not fsid:
                    fsid = (
                        await self._cdp(
                            "Target.attachToTarget", {"targetId": fid, "flatten": True}
                        )
                    )["result"]["sessionId"]
                    child_sessions[fid] = fsid
                    await self._enable_page_domains(fsid, timeout=5)
                child = (await self._cdp("Page.getFrameTree", session_id=fsid))[
                    "result"
                ]["frameTree"]
                # Replace the parent's placeholder with the child's authoritative loader/origin.
                frames[:] = [f for f in frames if f[0] != fid]
                known = {f[0] for f in frames}
                walk(child, parent)
                # Same-origin frames inside this OOPIF (PayPal's guest card form inside /smart/buttons)
                # are in its process: they are reached through its session, never the page's.
                for f in frames:
                    if f[0] not in known:
                        child_sessions.setdefault(f[0], fsid)
                pending.remove(target)
                progress = True
            if not progress:
                break
        return (frames[0], *sorted(frames[1:]))

    async def _inspect_payment(
        self, origin: str, bound: tuple, allowed_frames: tuple, unreviewed: bool = False,
        cart: tuple | None = None, prior: PaymentInspection | None = None, strict_exposure: bool = False,
        budget: float | None = None,
    ) -> PaymentInspection:
        """``prior`` (dlz, fill-auto): a re-inspection inside ``prior``'s approval: the same page session (never a
        tab search), its frame sessions reused, its approval window and bindings carried over; the inspect closures
        go into the approval's isolated world, where the role record of the earlier inspections lives.
        ``strict_exposure`` (11-15): the strict exposure rule for every frame (a re-inspection: ``prior``'s). Else (r8,
        Opus P2-1) an unreviewed inspection, a re-inspection too, chooses its frames by the strict rule first (a hidden
        copy beside the shown form stays out), by the shown rule only when that finds no complete card form."""
        strict = unreviewed and (strict_exposure is True if prior is None else prior.strict_exposure is True)
        end = None if budget is None else time.monotonic() + budget - _INSPECT_MARGIN_S  # r10: see await_cleanup
        if not unreviewed or strict:
            return await self._inspect_pass(origin, bound, allowed_frames, unreviewed, cart, prior, strict, "strict", end)
        return await strict_then_shown(
            lambda adm: self._inspect_pass(origin, bound, allowed_frames, True, cart, prior, False, adm, end),
            budget, _INSPECT_CLEANUP_RESERVE_S)

    async def _inspect_pass(self, origin: str, bound: tuple, allowed_frames: tuple, unreviewed: bool, cart: tuple | None,
                            prior: PaymentInspection | None, strict: bool, admission: str,
                            end: float | None = None) -> PaymentInspection:
        if origin:
            https_origin(origin)
        with self._state_lock:
            sid = self._page_session_id if self._active else None
        if not sid or (prior is not None and (sid != prior.page_session or prior.owner is not self)):
            raise PaymentPolicyError("Supervised browser required")
        if origin:
            sid = await self._merchant_tab_session(origin, sid)
        page = (await self._cdp("Target.getTargetInfo", session_id=sid))["result"][
            "targetInfo"
        ]
        child_sessions = {} if prior is None else dict(prior.child_sessions)
        operation = secrets.token_hex(16)
        world = operation if prior is None else prior.approval_id
        # dlz: what this inspection pins; released on any refusal below.
        # dlz (Codex B r3 #4): "pending" holds each closure from the moment it exists until it is classified.
        found = {"candidates": [], "anchors": {}, "absence": [], "witnesses": [], "owners": {}, "pending": [], "free": [],
                 "skipped": [], "misplaced": []}
        try:
            tree = await self._payment_tree(sid, child_sessions)
            merchant = https_origin(tree[0][3])
            if (origin and merchant != origin) or (bound and merchant not in bound):
                raise PaymentPolicyError("Merchant origin mismatch")
            unreviewed_frames = await self._inspect_frames(tree, merchant, allowed_frames, unreviewed, sid,
                                                           child_sessions, world, found, admission == "strict")
            candidates, absence = found["candidates"], found["absence"]
            left = found.get("left") or {}
            for key in _results._one_postcode(candidates):  # a dropped postcode is left for the user: counted, not lost
                rows, blank, where = left[key[:2]]
                left[key[:2]] = ((*rows, key[2]), blank, where)
            summary = _results._summary(tree, candidates, found)
            not_reviewed = frozenset(c[3] for c in candidates if c[0] in unreviewed_frames)
            skipped = found["skipped"]
            if unreviewed:
                try:
                    documents = _discovery_documents(candidates, merchant, not_reviewed, len(unreviewed_frames),
                                                     summary, tree)
                except PaymentDestinationError as exc:
                    # No complete form: say what could not be read. The strict pass keeps its own answer while the
                    # shown-rule pass is still to come (``strict_then_shown`` starts on that one).
                    if skipped and exc.error_type == "payment_fields_unsupported" and (strict or admission != "strict"):
                        raise skipped[0][1] from None
                    raise
                # dlz (B4): card-free documents on the merchant, a receiving or a wrapper origin stay pinned as absence
                # witnesses; those on other origins (ads, widgets) are released: they may churn freely.
                receiving = {merchant, *(d.origin for d in documents),
                             *(r[3] for r in wrapper_frames(tree, [d.frame_id for d in documents]))}
                for fsid, obj, _origin, _fid in [a for a in absence if a[2] not in receiving]:
                    await self._release_payment_object(fsid, obj)
                absence[:] = [a for a in absence if a[2] in receiving]
                if len(absence) > _MAX_ABSENCE_WITNESSES:
                    raise _page_too_large()
            else:
                if candidates and await self._second_card_form(tree, sid, child_sessions, world, found):
                    # A second card form in a wrong place: the discovery pass judges every form and will not choose.
                    raise PaymentPolicyError("Incomplete or ambiguous card fields")
                documents = _explained_card_documents(candidates, merchant, tree, allowed_frames, summary)
            for d in documents:
                d.clock_anchor = found["anchors"].get((d.frame_session, d.object_id))
                d.left_for_user, d.blank = left.get((d.frame_session, d.object_id), ((), None))[:2]
            pinned = {(d.frame_session, d.object_id) for d in documents}
            hosted_origins = {d.origin for d in documents if d.origin != merchant}
            cardless = sum(1 for key, (rows, blank, where) in left.items() if key not in pinned and rows
                           and where in hosted_origins and (blank is None or any(n in blank for n in rows)))
            if await self._payment_tree(sid, child_sessions) != tree:
                raise PaymentPolicyError("Payment page changed during inspection")
            found["owners"] = await self._pin_frame_owners(documents, tree, sid, child_sessions, found["owners"])
            inspection = PaymentInspection(
                operation,
                sid,
                page["targetId"],
                merchant,
                documents,
                tree,
                time.monotonic() + INSPECTION_WINDOW_S if prior is None else prior.expires_at,
                owner=self,
                child_sessions=child_sessions,
                frame_owners=found["owners"],
                unreviewed_origins=tuple(dict.fromkeys(d.origin for d in documents if d.origin in not_reviewed)),
                allowed_frames=tuple(allowed_frames),
                absence=tuple((fsid, obj) for fsid, obj, _origin, _fid in absence),
                absence_frames=tuple(fid for _fsid, _obj, _origin, fid in absence),
                free_frames=tuple(found["free"]),
                approval_id=world,
                strict_exposure=strict,
                admission=admission,
                cardless_frames=cardless,
                summary=summary,
            )
            if prior is not None:
                inspection.auto, inspection.approval, inspection.policy_check = \
                    prior.auto, prior.approval, prior.policy_check
            if skipped:
                # An unrelated frame is left out, now and by the freshness check; the form's and its wrappers' are not.
                chain = _relevant_frames(inspection)
                for fid, error in skipped:
                    if fid in chain:
                        raise error
                inspection.absence_frames += tuple(fid for fid, _error in skipped)
            if inspection.unreviewed_origins and \
                    await self._shown_documents(inspection, admission=True) != {d.frame_id for d in documents}:
                # v1 §3.2: a card form the user cannot see, over the whole owner chain, by the rule that chose it.
                raise PaymentDestinationError("payment_fields_ambiguous", FIELDS_AMBIGUOUS,
                                              {"receiving_origins": _receiving(candidates, merchant, not_reviewed)})
            if cart is not None:
                await self._bind_amount_witnesses(inspection, cart, found["witnesses"])
            return inspection
        except BaseException:  # health: allow BLE001 -- released, then re-raised unchanged (cancellation too)
            # dlz (Codex B r3 #4): one release pass of everything pinned so far, as its own task: a cancellation
            # (the caller's timeout) cannot cut it short; r10: waited for only until ``end``, then tracked.
            # dlz (fill-auto): a re-inspection shares the earlier inspection's frame sessions; only its own go.
            # By session, not by frame: a new child frame can share its parent frame's session.
            held = set() if prior is None else set(prior.child_sessions.values())
            own = {k: v for k, v in child_sessions.items() if v not in held}
            # dlz (Codex B r4 #4): a cancellation while waiting propagates, the release pass goes on; that pass's own
            # outcome (cancelled after attempting every release) never replaces the original exception.
            await await_cleanup(self, asyncio.ensure_future(self._release_found(found, own)), end)
            raise

    async def _release_found(self, found: dict, child_sessions: dict) -> None:
        """dlz (Codex B r4 #4): every release is attempted, a cancelled one included; a cancellation of this pass is
        re-raised only after the last."""
        objects = ([(fsid, obj) for _, fsid, obj, _, _ in found["candidates"]] + found["pending"]
                   + [a[:2] for a in found["absence"]] + found["witnesses"]
                   + [(psid, obj) for psid, items in found["owners"].values() for _fid, obj in items])
        await self._release_all(objects, child_sessions)

    async def _release_all(self, objects: list, sessions: dict) -> None:
        """Release each ``(session, object)`` and detach each session once, every one attempted even when an earlier
        one is cancelled; a cancellation is re-raised only after the last (Codex B r4 #4, r5 #3)."""
        cancelled = False
        for sid, obj in objects:
            try:
                await self._release_payment_object(sid, obj)
            except asyncio.CancelledError:
                cancelled = True
        for sid in dict.fromkeys(sessions.values()):
            try:
                await self._release_payment_sessions({"s": sid})
            except asyncio.CancelledError:
                cancelled = True
        if cancelled:
            raise asyncio.CancelledError

    async def _merchant_tab_session(self, origin: str, sid: str) -> str:
        """The page session on the one tab at ``origin``, attaching to it (and making it the supervised page) when
        the supervisor is on another tab."""
        from agent.vault_store import normalize_origin

        targets = (await self._cdp("Target.getTargets"))["result"]["targetInfos"]
        pages = [
            t
            for t in targets
            if t["type"] == "page"
            and t.get("url", "").startswith("https://")
            and normalize_origin(t["url"]) == origin
        ]
        if len(pages) > 1:  # dlz (build C6): typed, with the one way on (the shop's origin and a count only)
            raise PaymentDestinationError(
                MERCHANT_TAB_AMBIGUOUS,
                f"{len(pages)} tabs of this browser are open on {origin}, so Hermes cannot tell which one is the "
                f"checkout. Nothing was read or written. Close the other tabs on {origin} (keep the one with the "
                "checkout), then fill again.",
                {"merchant_origin": origin, "merchant_tabs": len(pages)})
        if len(pages) != 1:
            raise PaymentPolicyError("Merchant tab missing or ambiguous")
        try:
            current = (await self._cdp("Target.getTargetInfo", session_id=sid))["result"]["targetInfo"]["targetId"]
        except Exception:  # health: allow BLE001 -- dlz (Codex r2 P2-5): a page session that does not answer
            # The supervised tab was closed (payment_close, the user): its session is dead ("Session with given id
            # not found"). That is "on another tab": the one tab at ``origin`` is attached below, as from any other.
            current = None
        if current == pages[0]["targetId"]:
            return sid
        old_sid = sid
        sid = (
            await self._cdp(
                "Target.attachToTarget",
                {"targetId": pages[0]["targetId"], "flatten": True},
            )
        )["result"]["sessionId"]
        try:
            await self._enable_page_domains(sid, timeout=5)
            await self._install_dialog_bridge(sid)
        except Exception:
            await self._release_payment_sessions({"new": sid})
            raise
        with self._state_lock:
            self._page_session_id = sid
        await self._release_payment_sessions({"old": old_sid})
        return sid

    async def _frame_inspectable(self, record: tuple, by_id: dict, merchant: str, allowed_frames: tuple,
                                 unreviewed: bool, child_sessions: dict, sid: str, exposed: dict,
                                 strict: bool = False) -> str:
        """Whether a frame gets the inspect closure: "reviewed" (admitted by the reviewed rules), "unreviewed"
        (discovery only: ``frame_review``), "misplaced" (reviewed pass only: ``misplaced``, never filled there) or ""
        (skipped). ``strict``: the strict exposure rule (the
        admission's: ``_inspect_payment``), else the reviewed providers' visibility rule (11-15, D-0094 "b")."""
        fid, parent = record[0], record[4]
        if unreviewed:
            # dlz (B2): discovery judges every owner <iframe> up to the page (strict: with the exposure test)
            # before the frame can hold a candidate: a hidden or transparent copy (strict: also clipped or covered)
            # is no candidate and does not count against the bound.
            kind = frame_review(record, by_id, merchant, allowed_frames)
            return kind if kind and await self._chain_judged(fid, by_id, child_sessions, sid, exposed,
                                                             _EXPOSED if strict else _OWNER_VISIBLE) else ""
        # A PSP field frame the page keeps hidden (Shopify's Maestro-only issue date and
        # number) looks visible from inside its own document; judge its iframe element.
        if _frame_admitted(record, by_id, merchant, allowed_frames):
            return "reviewed" if not parent or await self._frame_rendered(
                fid, parent, child_sessions.get(parent, sid)) else ""
        return "misplaced" if misplaced(record, by_id, merchant, allowed_frames) else ""

    async def _inspect_frames(self, tree: tuple, merchant: str, allowed_frames: tuple, unreviewed: bool, sid: str,
                              child_sessions: dict, operation: str, found: dict, strict: bool = False) -> set:
        """Pin the inspect closure in every inspectable frame (``_read_frame``). A discovery leaves a frame off the
        merchant's origin that cannot be read or judged in ``found["skipped"]`` as ``(id, error)``; the reviewed pass
        lists ``found["misplaced"]``. Returns the ids of the unreviewed frames inspected."""
        by_id = {f[0]: f for f in tree}
        exposed: dict = {}
        unreviewed_frames: set = set()
        script = _INSPECT_DISCOVERY if unreviewed else _INSPECT
        for record in tree:
            fid = record[0]
            try:
                kind = await self._frame_inspectable(record, by_id, merchant, allowed_frames, unreviewed,
                                                     child_sessions, sid, exposed, strict)
                if kind == "unreviewed":
                    unreviewed_frames.add(fid)
                    if len(unreviewed_frames) > _MAX_UNREVIEWED_FRAMES:
                        raise PaymentDestinationError("payment_fields_ambiguous", FIELDS_AMBIGUOUS,
                                                      {"unreviewed_frames": f"more than {_MAX_UNREVIEWED_FRAMES}"})
                if kind == "misplaced":
                    found["misplaced"].append(record)
                elif kind:
                    await self._read_frame(record, record[3] == merchant, child_sessions.get(fid, sid), script,
                                           unreviewed, operation, found)
            except Exception as exc:  # health: allow BLE001 -- recorded or raised: ``_inspect_pass`` decides
                if not unreviewed or record[3] == merchant or len(unreviewed_frames) > _MAX_UNREVIEWED_FRAMES:
                    raise
                await self._release_pending(found)
                found["skipped"].append((fid, exc))
        return unreviewed_frames

    async def _second_card_form(self, tree: tuple, sid: str, child_sessions: dict, operation: str, found: dict) -> bool:
        """Whether a shown frame of ``found["misplaced"]`` holds a card form too. One that cannot be read holds none:
        the reviewed pass never fills there."""
        by_id = {f[0]: f for f in tree}
        exposed: dict = {}
        for record in found["misplaced"]:
            fid = record[0]
            try:
                if await self._chain_judged(fid, by_id, child_sessions, sid, exposed, _OWNER_VISIBLE):
                    _obj, rows = await self._describe_frame(fid, child_sessions.get(fid, sid), _INSPECT, operation, found)
                    controls = _results._card_of(_results._classified(rows), False)
                    if {"cc-number", "cc-csc"} <= {c.token for c in controls}:
                        return True
            except Exception:  # health: allow BLE001 -- see the docstring
                continue
            finally:
                await self._release_pending(found)
        return False

    async def _release_pending(self, found: dict) -> None:
        for pinned in found["pending"]:
            await self._release_payment_object(*pinned)
        found["pending"].clear()

    async def _describe_frame(self, fid: str, fsid: str, script: str, operation: str, found: dict) -> tuple:
        """``(object id, description)`` of the inspect closure made in frame ``fid``; the object stays in
        ``found["pending"]``."""
        context = (
            await self._cdp(
                "Page.createIsolatedWorld",
                {"frameId": fid, "worldName": "hermes-payment-" + operation},
                session_id=fsid,
            )
        )["result"]["executionContextId"]
        reply = await self._cdp(
            "Runtime.evaluate",
            {
                "expression": script,
                "contextId": context,
                "returnByValue": False,
            },
            session_id=fsid,
        )
        anchor = time.monotonic()  # after the closure read its clock: see _renderer_deadline_ms
        obj = reply.get("result", {}).get("result", {}).get("objectId")
        if not obj:
            raise PaymentPolicyError("Payment document unavailable")
        # dlz (Codex B r2 #7): object ids are session-scoped; two frame sessions can hand out the same one.
        found["anchors"][(fsid, obj)] = anchor
        # dlz (Codex B r2 #6, r3 #4): the outer cleanup releases it from here on, on any exception or cancellation.
        found["pending"].append((fsid, obj))
        return obj, _value(
            await self._cdp(
                "Runtime.callFunctionOn",
                {
                    "objectId": obj,
                    "functionDeclaration": "function(){return this.describe()}",
                    "returnByValue": True,
                },
                session_id=fsid,
            )
        )

    async def _read_frame(self, record: tuple, merchant_doc: bool, fsid: str, script: str, unreviewed: bool,
                          operation: str, found: dict) -> None:
        """Read one inspectable frame: ``found["candidates"]`` gets a document with card controls, ``found["absence"]``
        (discovery) a card-free one."""
        fid, frame_origin = record[0], record[3]
        obj, raw = await self._describe_frame(fid, fsid, script, operation, found)
        rows = _bounded_description(raw) if unreviewed else raw
        classified = _results._classified(rows)  # a reading that is no list raises here, as it always did
        controls = _results._card_of(classified, merchant_doc)
        # dlz (D-0358 a, 11-18): what the fill will not write here, as counts (inspection summary, result).
        stats = found.setdefault("stats", dict.fromkeys(_results._SUMMARY_COUNTS, 0))
        stats["frames_inspected"] += 1
        stats["inputs_unrecognised"] += sum(c is None for _r, c in classified)
        # A hosted frame with fields and no card field is left for the user whole (Payrails' holder frame).
        left = _results._left_for_user(classified, controls, merchant_doc) if controls or not merchant_doc else ()
        # The blank state is also read for a holder or postcode field the fill may not write (one the card has no
        # value for): a holder already typed is not one Hermes left empty.
        if left or any(c.token in OPTIONAL_CARD_TOKENS for c in controls):
            found.setdefault("left", {})[(fsid, obj)] = (left, await self._blanks(fsid, obj), frame_origin)
        if classified and not controls and not merchant_doc:
            stats["frames_cardless"] += 1
        if controls or unreviewed:
            found["pending"].remove((fsid, obj))  # no await between: it is always in exactly one list
            if controls:
                found["candidates"].append((fid, fsid, obj, frame_origin, controls))
            else:
                # dlz (B4): a card-free document; it may become an absence witness.
                found["absence"].append((fsid, obj, frame_origin, fid))
                found["free"].append(fid)
        else:
            await self._release_payment_object(fsid, obj)
            found["pending"].remove((fsid, obj))
            found["free"].append(fid)

    async def _refresh_blanks(self, i: PaymentInspection) -> None:
        """dlz (D-0358 a): after a fill that kept every value, read again which of each document's fields the fill
        leaves hold no value: what a page script or the user put there (or took out) since the inspection counts,
        not the inspection's reading. Unreadable: unknown, every such field counts as empty."""
        for d in i.documents:
            if d.left_for_user or any(c.token in OPTIONAL_CARD_TOKENS for c in d.controls):
                d.blank = await self._blanks(d.frame_session, d.object_id)

    async def _blanks(self, fsid: str, obj: str) -> frozenset | None:
        """dlz (D-0358 a): the exposed fields of a pinned document that hold no value (indexes only; a field the user
        already typed into is not one Hermes left empty), or None when the document cannot say."""
        try:
            return _results._blank_indexes(_value(await self._cdp("Runtime.callFunctionOn", {
                "objectId": obj, "functionDeclaration": "function(){return this.blanks()}", "returnByValue": True},
                session_id=fsid)), _DISCOVERY_LIMITS["inputs"])
        except Exception:  # health: allow BLE001 -- unknown: every such field counts as empty (reported, not hidden)
            return None

    async def _bind_amount_witnesses(self, inspection: PaymentInspection, cart: tuple, witnesses: list) -> None:
        """B5: pin an amount witness in the top document, each checkout frame of a third origin holding a card
        document (``wrapper_frames``: Pay and the total live there) and each unreviewed receiving document (a
        transcription check only) and record the page-check result shown to the owner."""
        pay = [("merchant page", inspection.tree[0][0], inspection.page_session)] + [
            ("checkout frame", row[0], inspection.child_sessions.get(row[0], inspection.page_session))
            for row in wrapper_frames(inspection.tree, [d.frame_id for d in inspection.documents])]
        places = pay + [("payment form", d.frame_id, d.frame_session) for d in inspection.documents
                        if d.origin in inspection.unreviewed_origins]
        pins = []
        for place, wfid, wsid in places:
            pins.append((place, await self._amount_witness(wfid, wsid, inspection.operation_id, cart, witnesses)))
        inspection.witnesses = tuple(witnesses)
        inspection.page_match = _page_match(pins, cart[0])  # why, in the fill result: payment_consent_prompt.one_tap
        # dlz (fill-auto): the reading itself, per witnessed document, for a re-inspection's comparison.
        inspection.cart = tuple(cart)
        inspection.cart_pins = tuple(sorted((place, json.dumps(pin, sort_keys=True)) for place, pin in pins))
        inspection.merchant_match = _page_match(pins[:len(pay)], cart[0])[0]  # approval-qol r4 C6: Pay's documents

    async def _pin_frame_owners(self, documents: tuple, tree: tuple, page_sid: str, child_sessions: dict,
                                groups: dict | None = None) -> dict:
        """dlz: pin the owner <iframe> of every frame between a card document and the page, grouped by parent
        document (one isolated world each), into ``groups`` as each is pinned (the caller's cleanup sees them on a
        cancellation: Codex B r3 #4). Unresolvable: the inspection is refused."""
        by_id = {f[0]: f for f in tree}
        frames: list = []
        for d in documents:
            fid = d.frame_id
            while fid in by_id and by_id[fid][4] and fid not in frames:
                frames.append(fid)
                fid = by_id[fid][4]
        groups = {} if groups is None else groups
        contexts: dict = {}
        try:
            for fid in frames:
                parent = by_id[fid][4]
                psid = child_sessions.get(parent, page_sid)
                if parent not in contexts:
                    contexts[parent] = (await self._cdp("Page.createIsolatedWorld", {
                        "frameId": parent, "worldName": "hermes-payment-owners"}, session_id=psid))["result"]["executionContextId"]
                owner = (await self._cdp("DOM.getFrameOwner", {"frameId": fid}, session_id=psid))["result"]
                obj = (await self._cdp("DOM.resolveNode", {"backendNodeId": owner["backendNodeId"],
                                                           "executionContextId": contexts[parent]},
                                       session_id=psid))["result"]["object"]["objectId"]
                groups.setdefault(parent, (psid, []))[1].append((fid, obj))
        except Exception:  # health: allow BLE001 -- no pinned owner, no verifiable card frame; fail closed
            await self._release_frame_owners(groups)
            groups.clear()
            raise PaymentPolicyError("Payment document unavailable") from None
        return groups

    async def _release_frame_owners(self, groups: dict) -> None:
        for psid, items in groups.values():
            for _fid, obj in items:
                await self._release_payment_object(psid, obj)

    async def _shown_documents(self, i: PaymentInspection, admission: bool = False) -> set:
        """dlz: frame ids of the card documents the user still sees: every pinned owner <iframe> from the
        document up to the page is connected, laid out, visible and not transparent (ancestors included).
        One call per parent document; any failure counts as not shown. ``admission``: the end of an inspection, by
        the rule that chose its frames; otherwise (bound frames, after it) by the fill's (11-15, D-0094 "b")."""
        shown: dict = {}
        check = _OWNERS_EXPOSED if (_admission_strict(i) if admission else _strict_exposure(i)) else _OWNERS_SHOWN
        for psid, items in i.frame_owners.values():
            try:
                answer = _value(await self._cdp("Runtime.callFunctionOn", {
                    "objectId": items[0][1], "functionDeclaration": check,
                    "arguments": [{"objectId": obj} for _fid, obj in items], "returnByValue": True,
                }, session_id=psid))
            except Exception:  # health: allow BLE001 -- an unreadable owner is not a frame the user sees
                answer = None
            ok = isinstance(answer, list) and len(answer) == len(items)
            for k, (fid, _obj) in enumerate(items):
                shown[fid] = ok and answer[k] is True
        by_id = {f[0]: f for f in i.tree}
        out = set()
        for d in i.documents:
            fid, chain_ok = d.frame_id, d.frame_id in by_id
            while chain_ok and by_id[fid][4]:
                chain_ok = shown.get(fid) is True and by_id[fid][4] in by_id
                fid = by_id[fid][4]
            if chain_ok:
                out.add(d.frame_id)
        return out

    async def _frame_rendered(self, fid: str, parent: str, parent_sid: str) -> bool:
        """Whether the iframe element hosting ``fid`` is laid out and visible in its parent document."""
        return await self._owner_check(fid, parent, parent_sid, _OWNER_RENDERED)

    async def _chain_judged(self, fid: str, by_id: dict, child_sessions: dict, page_sid: str, cache: dict,
                            rule: str) -> bool:
        """dlz (B2): every owner <iframe> from ``fid`` up to the page passes ``rule`` (``_EXPOSED`` or ``_OWNER_VISIBLE``)
        in its parent document (``cache``: each owner's answer for one pass of one rule). A chain not reaching the top
        fails; an owner that cannot be read or judged raises ``payment_page_unverifiable`` (Codex B r1 #4)."""
        hops = 0
        while fid in by_id and by_id[fid][4]:
            parent = by_id[fid][4]
            hops += 1
            if parent not in by_id or hops > _MAX_FRAME_DEPTH:
                return False
            if fid not in cache:
                cache[fid] = await self._owner_check(fid, parent, child_sessions.get(parent, page_sid),
                                                     "function(){return (" + rule + ")(this)}", strict=True)
            if cache[fid] is not True:
                return False
            fid = parent
        return fid in by_id

    async def _amount_witness(self, fid: str, sid: str, operation: str, cart: tuple, pinned: list) -> dict:
        """dlz (B5): pin an ``_AMOUNT_WITNESS`` in this document's isolated world (added to ``pinned`` as soon as it
        exists, for the inspection's cleanup: Codex B r3 #4) and return its pin. Only numbers and a state word leave
        the world; the inputs are digits and three capitals, validated before they get here."""
        cents, currency = cart
        if type(cents) is not int or not 0 <= cents < 10**9 or not (isinstance(currency, str) and len(currency) == 3
                                                                   and currency.isascii() and currency.isupper()):
            raise PaymentPolicyError("Invalid stated cart")
        context = (await self._cdp("Page.createIsolatedWorld", {"frameId": fid, "worldName": "hermes-payment-" + operation},
                                   session_id=sid))["result"]["executionContextId"]
        reply = await self._cdp("Runtime.evaluate", {
            "expression": "(" + _AMOUNT_WITNESS + ")(" + str(cents) + "," + json.dumps(currency) + ")",
            "contextId": context, "returnByValue": False}, session_id=sid)
        obj = reply.get("result", {}).get("result", {}).get("objectId")
        if not obj:
            raise PaymentPolicyError("Payment document unavailable")
        pinned.append((sid, obj))
        pin = _value(await self._cdp("Runtime.callFunctionOn", {
            "objectId": obj, "functionDeclaration": "function(){return this.pin()}", "returnByValue": True},
            session_id=sid))
        if not _valid_pin(pin):
            raise PaymentPolicyError("Payment document unavailable")
        return pin

    async def _owner_check(self, fid: str, parent: str, parent_sid: str, function: str, strict: bool = False) -> bool:
        """Evaluate ``function`` on the iframe element hosting ``fid``, in an isolated world of its parent; only
        a literal true counts. dlz: ``strict`` (discovery): only a literal false is a negative; no owner, a failed
        call or any other answer raises ``payment_page_unverifiable`` instead of reading as hidden."""
        obj = None
        try:
            owner = (await self._cdp("DOM.getFrameOwner", {"frameId": fid}, session_id=parent_sid))["result"]
            context = (await self._cdp(
                "Page.createIsolatedWorld", {"frameId": parent, "worldName": "hermes-payment-ancestry"},
                session_id=parent_sid))["result"]["executionContextId"]
            obj = (await self._cdp(
                "DOM.resolveNode", {"backendNodeId": owner["backendNodeId"], "executionContextId": context},
                session_id=parent_sid))["result"]["object"]["objectId"]
            answer = _value(await self._cdp("Runtime.callFunctionOn", {
                "objectId": obj,
                "functionDeclaration": function,
                "returnByValue": True,
            }, session_id=parent_sid))
        except Exception as exc:  # health: allow BLE001 -- strict: any failure is unknown; cancellation propagates
            if strict:
                # dlz (Codex B r2 #5): a CDP error, transport failure or timeout is as unknown as a malformed answer.
                raise _unverifiable() from None
            if not isinstance(exc, (KeyError, TypeError, PaymentPolicyError)):
                raise
            # No resolvable owner element: not a frame the user can see or type into.
            return False
        finally:
            if obj:
                await release_object(self, parent_sid, obj)
        if strict and type(answer) is not bool:
            raise _unverifiable()
        return answer is True

    async def _release_payment_sessions(self, sessions: dict) -> None:
        # In-process child frames share their OOPIF's session: detach each session once.
        for sid in dict.fromkeys(sessions.values()):
            try:
                await self._cdp("Target.detachFromTarget", {"sessionId": sid})
            except Exception:
                # A frame gone from the browser has no live session to detach.
                continue

    async def _release_payment_object(self, sid: str, obj: str) -> None:
        try:
            await self._cdp("Runtime.releaseObject", {"objectId": obj}, session_id=sid)
        except Exception:
            # Navigation/disconnect already destroys the isolated world's object.
            return

    def payment_is_current(self, inspected: PaymentInspection) -> bool:
        from tools.browser_supervisor import _schedule

        return _schedule(self._payment_is_current(inspected), self._loop, timeout=15)

    async def _payment_is_current(self, i: PaymentInspection, during_fill: bool = False) -> bool:
        """The approved page is still the inspected one. dlz (Codex B r1 #1): ``during_fill`` (an unreviewed fill,
        between documents and after each focus) runs the same topology, absence and exposure bindings on the
        consumed inspection. dlz (Codex B r2 #1): and every card document's own ``valid()``, those already written
        included: page code run by a write or a focus can reveal or inject a card field in a document whose commit
        has finished, and no later check of that document would see it."""
        with self._state_lock:
            active = self._active and self._page_session_id == i.page_session
        if (
            not active
            or i.owner is not self
            or (i.consumed and not during_fill)
            or time.monotonic() >= i.expires_at
        ):
            i.stale = "inactive"
            return False
        try:
            # dlz (11-14): ``stale`` names the check under way, so the one that refuses (or raises) is on record.
            i.stale = "tree"
            current = await self._payment_tree(i.page_session, i.child_sessions)
            i.stale = "frames"
            if i.unreviewed_origins:
                # dlz (B4): the relevant chains, no new admissible frame; frames on other origins may churn.
                if not await self._relevant_unchanged(i, current):
                    return False
            elif current != i.tree:
                return False
            i.stale = "document"
            for d in i.documents:
                if not await self._document_valid(i, d):
                    return False
            if i.unreviewed_origins:
                i.stale = "absence"
                if not await self._absence_holds(i):
                    return False
                i.stale = "shown"
                if await self._shown_documents(i) != {d.frame_id for d in i.documents}:
                    return False
            i.stale = ""
            return True
        except Exception:  # health: allow BLE001 -- any CDP failure means the approved page is not current; fail closed
            i.stale += "_error"
            return False

    async def _document_valid(self, i: PaymentInspection, d: PaymentDocument) -> bool:
        """The document's pinned state holds (its closure's ``valid()``). dlz (fill-auto): when it does not and the
        fill is armed, a label-only change is classified again and, with every role unchanged, accepted
        (``_accept_relabel``); ``valid()`` then decides again."""
        async def valid() -> bool:
            return _value(await self._cdp("Runtime.callFunctionOn", {
                "objectId": d.object_id, "functionDeclaration": "function(){return this.valid()}",
                "returnByValue": True}, session_id=d.frame_session)) is True

        if await valid():
            return True
        return i.auto is True and await self._accept_relabel(i, d) and await valid()

    async def _relevant_unchanged(self, i: PaymentInspection, current: tuple) -> bool:
        """dlz (B4): (1) the top frame and every card document's whole chain have their inspected records; (2) no
        frame on the merchant or an approved origin (a wrapper's too) is admissible and exposed unless it is bound by
        a pinned object (a card chain or an absence witness, unchanged): a new or changed frame, and (Codex B r1 #2)
        one that was present but hidden at inspection and is revealed now, withdraw the approval; (3, in
        ``_absence_holds``) every pinned card-free document stays card-free. Frames on other origins (ads, widgets) may appear,
        navigate or disappear."""
        i.stale = "frames_top"
        if not current or not i.tree or current[0] != i.tree[0]:
            return False
        old = {f[0]: f for f in i.tree}
        now = {f[0]: f for f in current}
        i.stale = "frames_card"
        if any(now.get(fid) != old.get(fid) for fid in _relevant_frames(i)):
            return False
        i.stale = "frames_new"
        approved = {i.merchant_origin, *i.approval_origins}
        bound = _relevant_frames(i) | set(i.absence_frames)
        cache: dict = {}
        rule = _EXPOSED if _admission_strict(i) else _OWNER_VISIBLE  # 11-15 r8: by the rule that chose the frames
        for record in current[1:]:
            if (record[0] in bound and old.get(record[0]) == record) or record[3] not in approved:
                continue
            if frame_review(record, now, i.merchant_origin, i.allowed_frames) and \
                    await self._chain_judged(record[0], now, i.child_sessions, i.page_session, cache, rule):
                return False
        return True

    async def _absence_holds(self, i: PaymentInspection) -> bool:
        """dlz (B4): each pinned card-free admissible document still classifies to zero exposed card controls; its
        reading is validated like the inspection's (Codex B r1 #5): a malformed or unknown one raises."""
        for sid, obj in i.absence:
            raw = _value(await self._cdp("Runtime.callFunctionOn", {
                "objectId": obj, "functionDeclaration": "function(){return this.scan()}", "returnByValue": True},
                session_id=sid))
            if _card_controls(_bounded_description(raw)):
                return False
        return True

    def payment_cart_current(self, inspected: PaymentInspection) -> bool:
        from tools.browser_supervisor import _schedule

        return _schedule(self._cart_current(inspected), self._loop, timeout=10)

    async def _cart_current(self, i: PaymentInspection) -> bool:
        """dlz (B5): every amount witness still reads the same tuple in the same document at the same URL."""
        try:
            for sid, obj in i.witnesses:
                answer = _value(await self._cdp("Runtime.callFunctionOn", {
                    "objectId": obj, "functionDeclaration": "function(){return this.valid()}", "returnByValue": True},
                    session_id=sid))
                if answer is not True:
                    return False
            return True
        except Exception:  # health: allow BLE001 -- an unreadable witness is not the page the owner approved
            return False

    def commit_payment(self, inspected: PaymentInspection, fills: list[dict], strict: bool = False,
                       repin: bool = False, refill=None, adopted=None, ownership=None) -> dict:
        """Write the fills. ``strict`` (unreviewed destinations) adds a hit test at each field's centre
        before its setter; reviewed provider shapes keep ``False`` so they cannot regress. ``repin`` (config
        ``vault.payment_repin``, off by default; a literal True only): a re-rendered reviewed card document may be
        re-pinned inside this commit; without it any change of the pinned fields stops the commit.
        dlz (fill-auto): ``refill`` (an armed inspection only, see ``arm_payment_auto``): ``refill(inspection)``
        answers the fills for a re-inspection of this approval; the commit may then continue on re-inspections
        (``_commit_payment_auto``), and ``adopted(inspection)`` is told of each one it continues on; ``ownership(inspection)``
        answers the error type when the browser is no longer this task's to act on (checked before each later
        generation), or None."""
        import concurrent.futures

        from agent.async_utils import safe_schedule_threadsafe
        from tools.browser_supervisor import _LoopUnavailable

        auto = refill is not None and getattr(inspected, "auto", False) is True
        budget = AUTO_BUDGET_SECONDS if auto else _COMMIT_BUDGET_SECONDS
        until = time.monotonic() + budget
        future = safe_schedule_threadsafe(
            self._commit_payment(inspected, fills, until, strict, repin, *((refill, adopted, ownership) if auto else ())),
            self._loop)
        if future is None:
            raise _LoopUnavailable("Browser supervisor loop unavailable")
        try:
            # An armed commit ends its writes at `until`; the settle and retention reads of its last generation may
            # run a few seconds past it, and their answer is the truth about the page, not an unknown outcome.
            return future.result(timeout=budget + (8 if auto else 0))
        except concurrent.futures.TimeoutError:
            # dlz: stop the commit where it is; a write already in flight is refused by the renderer past
            # `until`, and what landed is unknown. Consumed (never a retry), so the caller skips its discard:
            # the release pass is awaited here instead (bounded), also when the commit never started.
            future.cancel()
            inspected.consumed = True
            try:
                self.discard_payment(inspected)
            except Exception:  # health: allow BLE001 -- a stalled loop or gone browser; the release task keeps going
                pass
            return {"success": False, "error_type": "payment_transport_uncertain", "partially_filled": True,
                    "write_uncertain": True}

    async def _commit_payment(self, i: PaymentInspection, fills: list[dict], until: float | None = None,
                              strict: bool = False, repin: bool = False, refill=None, adopted=None,
                              ownership=None) -> dict:
        if i.consumed:
            return {"success": False, "error_type": "payment_consent_consumed"}
        try:
            if refill is not None and i.auto is True:
                return await self._commit_payment_auto(i, fills, until, strict, refill, adopted, ownership)
            return await self._commit_payment_once(i, fills, until, strict, repin)
        finally:
            # dlz: one cleanup for the whole lifecycle (freshness included) that a cancellation cannot cut short.
            await self._release_once(i)

    async def _commit_payment_once(self, i: PaymentInspection, fills: list[dict], until: float | None,
                                   strict: bool = False, repin: bool = False) -> dict:
        if time.monotonic() >= i.expires_at:
            # dlz: the inspection window closed (late approval, slow card lookup): nothing is written, and
            # the result says so instead of reading as a changed page.
            i.consumed = True
            return {"success": False, "error_type": "payment_consent_expired"}
        if not await self._payment_is_current(i):
            i.consumed = True
            return {"success": False, "error_type": "payment_page_changed"}
        if i.witnesses and not await self._cart_current(i):
            i.consumed = True
            return {"success": False, "error_type": "payment_cart_changed"}
        if not _policy_holds(i):  # dlz: re-read after the asynchronous freshness pass
            i.consumed = True
            return {"success": False, "error_type": "payment_destination_disabled"}
        if time.monotonic() >= i.expires_at:  # dlz: the freshness pass itself can outlast the window
            i.consumed = True
            return {"success": False, "error_type": "payment_consent_expired"}
        # Consume before ingress; transport uncertainty is never a retry authorization.
        i.consumed = True
        # dlz: the renderer's write deadline: the consent window or the commit budget, whichever ends first.
        stop = i.expires_at if until is None else min(i.expires_at, until)
        filled = 0
        state = {"number": False, "repins": 0, "repin": repin is True}
        try:
            # Every document was re-validated just above. A split checkout is written one
            # document at a time: no cross-document transaction exists, so a later failure
            # reports what an earlier document already received instead of retrying.
            written = []
            order = _commit_order(i, _fills_by_document(i, fills))
            # dlz (re-pin): a document whose remaining fields wait for the card number in a later document is
            # suspended (its commit paused) and resumed once, after the documents that follow it. Without ``repin``
            # no document defers: each is committed once, in order, and the first stop ends the commit.
            suspended: list = []
            steps = [(n, d, f, None) for n, (d, f) in enumerate(order, 1)]
            while steps:
                position, document, document_fills, resumed = steps.pop(0)
                result = await self._commit_step(i, position, len(order), document, document_fills, resumed,
                                                 written, stop, strict, state)
                if result.get("deferred") is True and resumed is None:
                    suspended.append((position, document, document_fills, result["filled_fields"]))
                    filled += result["filled_fields"]
                    written.append((document, document_fills))
                    continue
                if result.get("deferred") is True:  # deferred again after the number: never a second wait
                    count = result["filled_fields"]
                    result = {"success": False, "error_type": "payment_fields_changed", "filled_fields": count,
                              "partially_filled": count > 0}
                if not result.get("success"):
                    # a resumed document's answer counts its own earlier writes
                    return _repins(_partial(result, filled - (resumed or 0)), state)
                filled += result.get("filled_fields", 0) - (resumed or 0)
                if resumed is None:
                    written.append((document, document_fills))
                state["number"] = state["number"] or any(f.get("token") == "cc-number" for f in document_fills)
                if not steps and suspended:
                    steps, suspended = [(n, d, f, k) for n, d, f, k in suspended], []
            # A document's own check runs right after its writes. Providers reset controlled inputs
            # later, and a later document (brand detection on the number, a blur) can clear an
            # earlier one, so success is only reported once EVERY document still holds its values.
            await asyncio.sleep(_SETTLE_SECONDS)
            # dlz: every frame up to the page must be shown before AND after the reads: a frame hidden while
            # the answers were collected is not the one the user sees, so its fields count as replaced.
            before = await self._shown_documents(i)
            answers = [(d, f, await self._payment_retention(i, d)) for d, f in written]
            after = await self._shown_documents(i)
            result = _retention_result([(f, a if d.frame_id in before and d.frame_id in after else None)
                                        for d, f, a in answers])
            if result.get("success"):
                await self._refresh_blanks(i)
            if await self._top_navigated(i):
                result["navigated_after_fill"] = True
            return _repins(result, state)
        except PaymentPolicyError:
            return _repins(_partial({"success": False, "error_type": "payment_fields_invalid"}, filled), state)
        except Exception:  # health: allow BLE001 -- CDP/transport text can carry values; reported as a fixed type, never retried
            return _repins(_partial({"success": False, "error_type": "payment_transport_uncertain"}, filled), state)

    async def _commit_step(self, i: PaymentInspection, position: int, total: int, document: PaymentDocument,
                           document_fills: list, resumed: int | None, written: list, stop: float, strict: bool,
                           state: dict, auto: dict | None = None) -> dict:
        """One document's turn in the commit (``resumed``: the count a suspended document already wrote): the
        window, the approved chains, an unreviewed fill's bindings, then its commit. A stop names the document."""
        if time.monotonic() >= i.expires_at:
            # dlz: no write after the window closes; earlier documents' values are reported, not completed.
            return {"success": False, "error_type": "payment_consent_expired"}
        # dlz: an earlier document's page handlers ran after its writes: before the next document, every
        # approved chain is checked again against the pinned state (bounded: no OOPIF rediscovery), and
        # each document written so far must still be the one that received its fields.
        if written and not await self._payment_scope_current(i, [d for d, _f in written] + [document]):
            state["stage"] = "between_documents"  # dlz (11-14): for fill_reinspect.stopped
            return {"success": False, "error_type": "payment_page_changed"}
        # dlz (Codex B r1 #1): an unreviewed fill also re-binds the cart, the absence witnesses, the candidate
        # topology and the policy before each later document, on the consumed inspection.
        verdict = await self._fill_scope_verdict(i) if written and i.unreviewed_origins else None
        if verdict:
            state["stage"] = "between_documents"
            return {"success": False, "error_type": verdict}
        # dlz: strict fills in a frame pause after each focus for the owner-chain check from the parents
        # (a cross-origin parent's blur handler is out of the frame's reach); an unreviewed fill pauses in
        # every document, for the same bindings after the focus handlers ran.
        # dlz (fill-auto, r1 F4, r3 G2): fields of a reading adopted through a re-inspection (``auto["adopted"]``, the
        # inspection's own provenance: also the first generation after a re-inspection before the card read) are paced
        # on a reviewed destination too, as re-pinned fields are: the owner-chain hit test from the parents.
        adopted = bool(auto and auto.get("adopted"))
        paced = (lambda point, d=document: self._paced_check(i, d, point)) \
            if (strict or adopted) and (_has_parent(i, document) or i.unreviewed_origins) else None
        # dlz (re-pin): only when switched on, and reviewed destinations only; otherwise the fill stops on any
        # change, as before, and the document's commit gets no re-pin hook at all.
        repin = None if not state["repin"] or i.unreviewed_origins else \
            (lambda request, d=document, f=document_fills: self._repin(i, d, f, request, stop, state))
        # dlz (Codex r1 P1-1): a re-pinned field pauses after its focus, whatever ``strict`` is, for the owner-chain
        # hit test from the parents (the closure itself requires it fully exposed in its own document).
        exposed = None if repin is None else (lambda point, d=document: self._paced_check(i, d, point))
        state["refused"] = None
        result = await self._commit_payment_document(
            document, document_fills, deadline_ms=_renderer_deadline_ms(document, stop), strict=strict,
            paced=paced, **({"repin": repin, "exposed": exposed} if repin else {}),
            **({"resumed": resumed} if resumed is not None else {}),
            # dlz (fill-auto): the armed commit's mode, and the judge of its label-only pauses.
            **({"auto": auto, "relabel": lambda d=document: self._accept_relabel(i, d)} if auto else {}))
        return located(result, position, total, state["refused"])

    async def _repin(self, i: PaymentInspection, d: PaymentDocument, fills: list, request: dict, stop: float,
                     state: dict) -> dict | None:
        """dlz (re-pin): the answer to one re-pin request of ``d``'s paused commit: the new pin of each of its
        fill tokens, or None (the closure then stops with its record). Inside the window only; the rule is
        ``repin_pins``'; the frame's loader, URL, origin and owner <iframe>s are re-proved after it accepted, right
        before the closure resumes (Opus r1 P3-1: a cross-origin parent can hide or move the frame meanwhile)."""
        if time.monotonic() >= stop:
            state["refused"] = "too_late"
            return None
        try:
            answer = _value(await self._cdp("Runtime.callFunctionOn", {
                "objectId": d.object_id, "functionDeclaration": "function(){return this.rebind()}",
                "returnByValue": True,
            }, session_id=d.frame_session))
        except Exception:  # health: allow BLE001 -- an unreadable document is not re-pinned; the closure stops
            answer = None
        written = request.get("written") or []
        tokens = [str(f.get("token") or "") for f in fills]
        pins, state["refused"] = repin_pins(d.controls, tokens, answer, written, state["number"] or "cc-number" in written,
                                            planned={t: f.get("index") for t, f in zip(tokens, fills)})
        if pins is not None and not await self._payment_scope_current(i, [d]):
            pins, state["refused"] = None, "frame_changed"
        if pins is not None and time.monotonic() >= stop:
            pins, state["refused"] = None, "too_late"
        if pins is not None:
            state["repins"] += 1
        return pins

    async def _payment_scope_current(self, i: PaymentInspection, receiving: list) -> bool:
        """dlz: between the documents of a split fill, bounded and against the pinned state (no OOPIF
        rediscovery), over EVERY approved chain:
        - each ``receiving`` document (those written so far and the next) still has its inspected id, loader,
          URL and origin in its own session (one ``Page.getFrameTree`` per session);
        - every parent document on any card chain is still at its inspected URL and origin, and all its
          pinned owner <iframe>s are connected and shown (one call per parent, in the parent's pinned world:
          a new parent document destroys that world and the call fails).
        Frames off the card chains (ads) are ignored. Any failure to answer counts as changed.
        dlz (11-14 r2): each refusal leaves its fixed code in ``i.stale`` (``scope_*``), for fill_reinspect.stopped."""
        by_id = {f[0]: f for f in i.tree}
        framed: set = set()
        i.stale = "scope_chain"
        for d in i.documents:
            fid, hops = d.frame_id, 0
            while fid in by_id and by_id[fid][4] and hops < 16:
                framed.add(fid)
                fid, hops = by_id[fid][4], hops + 1
            if fid not in by_id or by_id[fid][4]:
                return False
        i.stale = "scope_unpinned"
        pinned = {fid for _sid, items in i.frame_owners.values() for fid, _obj in items}
        if not framed <= pinned or any(p not in by_id for p in i.frame_owners):
            return False
        leaves = list(dict.fromkeys(d.frame_id for d in receiving))
        i.stale = "scope_tree"
        try:
            seen: dict = {}
            for sid in dict.fromkeys(i.child_sessions.get(fid, i.page_session) for fid in leaves):
                frames: dict = {}

                def walk(node):
                    frame = node["frame"]
                    frames[frame["id"]] = (frame.get("loaderId", ""), frame.get("url", ""),
                                           frame.get("securityOrigin", ""))
                    for child in node.get("childFrames", []):
                        walk(child)

                walk((await self._cdp("Page.getFrameTree", session_id=sid))["result"]["frameTree"])
                seen[sid] = frames
            i.stale = "scope_frame"
            for fid in leaves:
                sid = i.child_sessions.get(fid, i.page_session)
                if seen[sid].get(fid) != tuple(by_id[fid][1:4]):
                    return False
            i.stale = "scope_owner"
            scope = _OWNERS_SCOPE_EXPOSED if _strict_exposure(i) else _OWNERS_SCOPE
            for parent, (psid, items) in i.frame_owners.items():
                answer = _value(await self._cdp("Runtime.callFunctionOn", {
                    "objectId": items[0][1], "functionDeclaration": scope,
                    "arguments": [{"value": by_id[parent][2]}, {"value": by_id[parent][3]}]
                                 + [{"objectId": obj} for _fid, obj in items],
                    "returnByValue": True,
                }, session_id=psid))
                if not (isinstance(answer, list) and len(answer) == len(items) and all(a is True for a in answer)):
                    return False
            i.stale = ""
            return True
        except Exception:  # health: allow BLE001 -- an unreadable page is not the approved page; fail closed
            i.stale += "_error"
            return False

    async def _fill_scope_verdict(self, i: PaymentInspection) -> str | None:
        """dlz (Codex B r1 #1): during an unreviewed fill, the error type that stops it, or None: the window, the
        topology/absence/exposure bindings and every receiving document's ``valid()`` (Codex B r2 #1), the cart
        witnesses, and last (after the asynchronous checks) the destination policy."""
        if time.monotonic() >= i.expires_at:
            i.stale = "expired"  # dlz (11-14 r2): the fixed code of each refusal, for fill_reinspect.stopped
            return "payment_consent_expired"
        if not await self._payment_is_current(i, during_fill=True):
            return "payment_page_changed"
        if i.witnesses and not await self._cart_current(i):
            i.stale = "cart"
            return "payment_cart_changed"
        if _policy_holds(i):
            return None
        i.stale = "policy"
        return "payment_destination_disabled"

    async def _paced_check(self, i: PaymentInspection, d: PaymentDocument, point) -> bool | str:
        """After a strict fill's focus, before the setter: True, or the error type that stops the document."""
        # dlz (fill-auto, r4 F3): the scope verdict first. Its ``_document_valid`` may accept a label-only change
        # asynchronously, and the merchant can navigate the top document (history.pushState) in that pause; the
        # parent-chain check, which is the last word before the setter, must come after it.
        verdict = await self._fill_scope_verdict(i) if i.unreviewed_origins else None
        if verdict:
            i.stale = "focus_" + i.stale  # dlz (11-14): for fill_reinspect.stopped: the check after a focus refused
            return verdict
        # dlz (11-15, D-0094 "b"): an unreviewed fill under the default rule keeps the freshness half above and the
        # owner chain's place and visibility (``_OWNER_AT``), without the hit test at the field's centre.
        i.stale = "focus_owner_shown" if i.unreviewed_origins and not _strict_exposure(i) else "focus_owner_hit"
        if _has_parent(i, d) and not await self._owner_chain_current(i, d, point):
            return "payment_page_changed"
        i.stale = ""
        return True

    async def _owner_chain_current(self, i: PaymentInspection, d: PaymentDocument, point) -> bool:
        """dlz: strict fills, after the focus and before each setter (Codex A2 r3 #1): from the card document up
        to the page, each parent document is still at its inspected URL and origin, the pinned owner <iframe>
        is connected, shown and not transparent, and the focused field's centre, mapped into the parent, hits
        that <iframe> (nothing of the merchant's covers it). One call per parent; unprovable = False.
        dlz (11-15, D-0094 "b"): an unreviewed fill under the default rule maps the point without the hit test
        (``_OWNER_AT``); a reviewed fill (strict or adopted) and the strict rule keep ``_OWNER_HIT``."""
        by_id = {f[0]: f for f in i.tree}
        probe = _OWNER_AT if i.unreviewed_origins and not _strict_exposure(i) else _OWNER_HIT
        if not (isinstance(point, (list, tuple)) and len(point) == 2
                and all(type(v) in (int, float) and math.isfinite(v) for v in point)):
            return False
        x, y = point
        fid, hops = d.frame_id, 0
        try:
            while fid in by_id and by_id[fid][4]:
                parent = by_id[fid][4]
                psid, items = i.frame_owners.get(parent, (None, ()))
                owner = next((obj for f, obj in items if f == fid), None)
                hops += 1
                if parent not in by_id or owner is None or hops > 16:
                    return False
                answer = _value(await self._cdp("Runtime.callFunctionOn", {
                    "objectId": owner, "functionDeclaration": probe,
                    "arguments": [{"value": by_id[parent][2]}, {"value": by_id[parent][3]},
                                  {"value": x}, {"value": y}],
                    "returnByValue": True,
                }, session_id=psid))
                if not (isinstance(answer, list) and len(answer) == 2
                        and all(type(v) in (int, float) and math.isfinite(v) for v in answer)):
                    return False
                x, y = answer
                fid = parent
        except Exception:  # health: allow BLE001 -- an owner chain that cannot answer is not provably the approved one
            return False
        return fid in by_id and not by_id[fid][4]

    async def _top_navigated(self, i: PaymentInspection) -> bool:
        """dlz: whether the top document's URL differs from the inspected one after the fill (True only when
        read and different; an unreadable page is reported through retention instead)."""
        try:
            tree = await self._cdp("Page.getFrameTree", session_id=i.page_session)
            url = tree["result"]["frameTree"]["frame"]["url"]
        except Exception:  # health: allow BLE001 -- retention already reports a page that cannot answer
            return False
        return bool(i.tree) and isinstance(url, str) and url != i.tree[0][2]

    async def _commit_payment_document(self, d: PaymentDocument, fills: list[dict], deadline_ms: float | None = None,
                                       strict: bool = False, paced=None, repin=None, resumed: int | None = None,
                                       exposed=None, auto: dict | None = None, relabel=None) -> dict:
        """One document's commit. ``paced`` (strict fills in a frame, and every document of an unreviewed fill): an
        async ``check(point)`` run after each focus, before that field's setter; anything but True (False or an error
        type from ``_PACED_STOPS``) stops the document with nothing more written. ``repin`` (reviewed fills): an
        async ``answer(request)`` for the closure's re-pin requests (``_repin``); without it the closure is not
        told to re-pin, only its ``pending`` pause is answered, and a re-pin request or deferral is an invalid
        answer. ``resumed``: the count a suspended document wrote before its deferral; its commit is resumed, not
        started. A deferral answers ``{deferred: True, filled_fields}``. ``exposed`` (with ``repin``): the same kind of
        check as ``paced``, for the pause the closure makes after a re-pinned field's focus when ``paced`` is None.
        dlz (Codex B r2 #2): the commit call carries the values, and each resume() runs a setter, so from the first
        call on a lost, failed or malformed reply means a write may have landed: the result then says so
        (``write_uncertain``, ``partially_filled``) with the last acknowledged count of this document's writes,
        never as if nothing was written. dlz (fill-auto): ``auto`` (``{mode, kept, adopted}``, an armed fill; never with
        ``repin``): the closure's auto commit, whose ``relabel`` pause is answered by the async ``relabel()`` (True:
        the label-only change was classified again with every role unchanged and is now the pinned description)."""
        acknowledged = resumed or 0
        tokens = frozenset(str(f.get("token") or "") for f in fills)
        # dlz: the commit call of a fill without re-pin is the one it always was (four arguments).
        names = "fills,deadline,strict,paced" + (",repin,auto" if auto else ",repin" if repin is not None else "")
        if auto:
            repin = None
            extra = [{"value": False}, {"value": auto["mode"]}]
            fills = [{**f, **({"kept": True} if auto["kept"] else {}), **({"adopted": True} if auto.get("adopted") else {})}
                     for f in fills]
        else:
            extra = [{"value": True}] if repin is not None else []

        def uncertain(error_type: str) -> dict:
            return {"success": False, "error_type": error_type, "filled_fields": acknowledged,
                    "partially_filled": True, "write_uncertain": True}

        async def answer(pins: Any = None, repinned: bool = False) -> Any:
            # A re-pin answer (pins, or null to stop) is passed in; any other resume carries nothing.
            call = {"functionDeclaration": "function(a){return this.resume(a)}", "arguments": [{"value": pins}]} \
                if repinned else {"functionDeclaration": "function(){return this.resume()}"}
            return _value(await self._cdp("Runtime.callFunctionOn", {
                "objectId": d.object_id, **call, "returnByValue": True}, session_id=d.frame_session))

        try:
            result = await answer() if resumed is not None else _value(
                await self._cdp(
                    "Runtime.callFunctionOn",
                    {
                        "objectId": d.object_id,
                        "functionDeclaration": f"function({names}){{return this.commit({names})}}",
                        "arguments": [{"value": fills}, {"value": deadline_ms}, {"value": strict is True},
                                      {"value": paced is not None}, *extra],
                        "returnByValue": True,
                    },
                    session_id=d.frame_session,
                )
            )
            # An armed commit pauses at most once per field for its focus, and for each of the 4 per field + 8 label changes
            # once for the relabel and once more for the paced check that follows it.
            for _ in range(10 * len(fills) + 20 if auto else (len(fills) + 1) * (MAX_REPINS + 2 if repin is not None else 1)):
                kind = _pause_kind(result, repin is not None, bool(auto))
                if kind == "relabel":
                    count = result.get("filled_fields")
                    if set(result) != {"relabel", "filled_fields"} or type(count) is not int \
                            or not acknowledged <= count < len(fills):
                        return uncertain("payment_result_invalid")
                    acknowledged = count
                    result = await answer((await relabel()) is True if relabel is not None else False, repinned=True)
                    continue
                check = paced or (exposed if repin is not None else None)
                if kind is None or (kind == "pending" and check is None):
                    break
                attempted = result.get("filled_fields")
                if kind == "pending":
                    # dlz (Codex B r3 #2): the focus point is checked here for every document, the top one included
                    # (its paced check reads no point): a finite number each, never a bool or a missing value.
                    if set(result) != {"pending", "filled_fields", "x", "y"} or type(attempted) is not int \
                            or not acknowledged <= attempted < len(fills) \
                            or not all(type(result[k]) in (int, float) and math.isfinite(result[k]) for k in ("x", "y")):
                        return uncertain("payment_result_invalid")
                elif not valid_pause(result, kind, tokens, len(fills), acknowledged):
                    return uncertain("payment_result_invalid")
                acknowledged = attempted
                if kind == "deferred":
                    return {"deferred": True, "filled_fields": attempted}
                if kind == "repin":
                    result = await answer(await repin(result), repinned=True)
                    continue
                verdict = await check((result["x"], result["y"]))
                if verdict is not True:
                    # dlz: the focused field is never written; earlier fields of this document are reported.
                    return {"success": False,
                            "error_type": verdict if verdict in _PACED_STOPS else "payment_page_changed",
                            "filled_fields": attempted, "partially_filled": attempted > 0}
                result = await answer()
        except Exception:  # health: allow BLE001 -- CDP/transport text can carry values; typed, never retried
            return uncertain("payment_transport_uncertain")
        if not _valid_document_result(result, len(fills), tokens) or result["filled_fields"] < acknowledged:
            return uncertain("payment_result_invalid")  # dlz (Codex B r3 #1): a count never goes backwards
        if result["success"] is not True and (acknowledged or result.get("filled_fields", 0)):
            # An acknowledged write is never reported away by a later answer, nor by its own partial flag.
            result = {**result, "filled_fields": max(result.get("filled_fields", 0), acknowledged),
                      "partially_filled": True}
        return result

    async def _payment_retention(self, i: PaymentInspection, d: PaymentDocument) -> list | None:
        """Per written field ``{token, state, length}`` from the document's commit closure, or None when
        the document cannot answer (navigated, replaced, transport failure): its fields are then unknown
        and reported as replaced. Never retried, never a value. Frame visibility: ``_shown_documents``."""
        try:
            states = _value(await self._cdp("Runtime.callFunctionOn", {
                "objectId": d.object_id,
                "functionDeclaration": "function(){return this.retained()}",
                "returnByValue": True,
            }, session_id=d.frame_session))
        except Exception:  # health: allow BLE001 -- a gone document is a failed retention check, never a value
            return None
        if isinstance(states, list) and states and isinstance(states[-1], dict) and set(states[-1]) == {"revealed"}:
            # B final: the answer's trailing marker names the empty fields the fill revealed (described, no value)
            d.revealed = _results._revealed_left(states.pop()["revealed"], d.controls, d.origin == i.merchant_origin)
        if not isinstance(states, list):
            return None
        return states

    async def _release_payment_documents(self, i: PaymentInspection) -> None:
        objects = [(psid, obj) for psid, items in i.frame_owners.values() for _fid, obj in items]
        i.frame_owners = {}
        objects += [(d.frame_session, d.object_id) for d in i.documents] + list(i.absence) + list(i.witnesses)
        await self._release_all(objects, i.child_sessions)

    async def _release_once(self, i: PaymentInspection) -> None:
        """dlz: release every pinned object and child session once per inspection. The pass runs as its own
        task (each CDP call bounded by ``_cdp``'s timeout), so cancelling a commit or a discard that waits on it
        never cuts it short; a later discard awaits the same pass instead of starting another."""
        if i.release_task is None:
            i.release_task = asyncio.ensure_future(self._release_payment_documents(i))
        try:
            await asyncio.shield(i.release_task)
        except asyncio.CancelledError:
            if not i.release_task.done():
                raise  # the caller was cancelled; the pass goes on behind the shield
            # dlz (Codex B r5 #3): the pass itself ended cancelled after attempting every release; nothing is left
            # to wait for, and a commit's result is never replaced by that cancellation.

    def discard_payment(self, i: PaymentInspection) -> None:
        from tools.browser_supervisor import _schedule

        i.consumed = True
        _schedule(self._release_once(i), self._loop, timeout=12)


def _renderer_deadline_ms(d: PaymentDocument, stop: float) -> float:
    """dlz: the write deadline in the document's own monotonic clock: ms after its closure was created
    (``born = performance.now()``). The anchor is taken after that creation returned, so the deadline lands
    at or before ``stop`` on the host however late the commit call runs, and a wall-clock step cannot move
    it (no margin needed). No anchor: 0, nothing is written."""
    if d.clock_anchor is None:
        return 0.0
    return max(0.0, (stop - d.clock_anchor) * 1000)


# dlz: each pinned owner <iframe> is still shown to the user (strict: transparent or hidden ancestors too).
_OWNER_VISIBLE = ("e=>{if(!e||!e.isConnected)return false;"
                  "const r=e.getBoundingClientRect(),s=getComputedStyle(e);return e.getClientRects().length>0&&"
                  "r.width>2&&r.height>2&&s.visibility!=='hidden'&&Number(s.opacity)>0&&"
                  "(typeof e.checkVisibility!=='function'||e.checkVisibility({opacityProperty:true,"
                  "visibilityProperty:true}))}")
_OWNERS_SHOWN = "function(...els){return els.map(" + _OWNER_VISIBLE + ")}"
# dlz: in the parent's pinned world: the parent document is still at its inspected URL (CDP frame URLs carry
# no fragment) and origin, and each owner <iframe> belongs to it and is shown. null = the parent changed.
_PARENT_AT = ("if(String(location.href).split('#')[0]!==href||location.origin!==origin)return null;")
_OWNERS_SCOPE = ("function(href,origin,...els){" + _PARENT_AT + "return els.map(e=>!!e&&e.ownerDocument===document&&("
                 + _OWNER_VISIBLE + ")(e))}")
# dlz: strict, per setter: as _OWNERS_SCOPE for this one owner, plus a hit test of the focused field's centre
# (x, y in the child's viewport) mapped through the <iframe>'s border and padding; the mapped point, or null.
_OWNER_HIT = ("function(href,origin,x,y){" + _PARENT_AT + "const e=this;"
              "if(e.ownerDocument!==document||!(" + _OWNER_VISIBLE + ")(e))return null;"
              "const r=e.getBoundingClientRect(),s=getComputedStyle(e);if(s.pointerEvents==='none')return null;"
              "const px=r.left+e.clientLeft+(parseFloat(s.paddingLeft)||0)+x,"
              "py=r.top+e.clientTop+(parseFloat(s.paddingTop)||0)+y;"
              "const n=e.getRootNode&&e.getRootNode(),root=n&&typeof n.elementFromPoint==='function'?n:document;"
              "return root.elementFromPoint(px,py)===e?[px,py]:null}")
# dlz (11-15, D-0094 "b"): as _OWNER_HIT without the hit test (no pointer-events or elementFromPoint): the parent is at
# its URL, the owner is its own and shown (_OWNER_VISIBLE); the point is only mapped for the next parent.
_OWNER_AT = ("function(href,origin,x,y){" + _PARENT_AT + "const e=this;"
             "if(e.ownerDocument!==document||!(" + _OWNER_VISIBLE + ")(e))return null;"
             "const r=e.getBoundingClientRect(),s=getComputedStyle(e);"
             "return [r.left+e.clientLeft+(parseFloat(s.paddingLeft)||0)+x,"
             "r.top+e.clientTop+(parseFloat(s.paddingTop)||0)+y]}")


# The reviewed path's owner check (unchanged): the <iframe> is laid out and not visibility:hidden.
_OWNER_RENDERED = ("function(){const r=this.getBoundingClientRect();return this.isConnected&&"
                   "this.getClientRects().length>0&&r.width>2&&r.height>2&&"
                   "getComputedStyle(this).visibility!=='hidden'}")
# dlz (design v2 B2): what the user is actually shown, for a field or an owner <iframe> in its own document:
# 1. connected, laid out, larger than 2 px each way; 2. checkVisibility (opacity, visibility, content-visibility),
# own visibility visible and no legacy `clip`, and a non-zero opacity on it and every flat-tree ancestor;
# 3. its rectangle cut by every ancestor on its containing-block chain that clips by overflow (not the root or
# body, whose overflow is the viewport's) and by every clip-path inset() on it or an ancestor keeps 4x4 px; 4. that rectangle lies on the page
# (document coordinates inside the scroll size: a fixed-position offscreen copy fails); 5. when its centre is in the
# viewport, the hit test there returns the element itself (an overlay fails; hit testing honours every clip);
# a centre outside the viewport is left to the per-setter hit test.
# dlz (12-16): a field the page draws itself (``_DRAWN``: transparent by its own opacity alone, named by a shown label)
# passes rule 2's opacity on its own box; every ancestor still needs it.
# dlz (Codex B r1 #4/#7, B r2 #4): true, false or null. null = unknown: a clip-path other than a plain rectangular
# inset() (a rounded one included) or a legacy clip on an
# ancestor (it can only hide more, so a rectangle already too small stays false) with the centre outside the
# viewport, a tree deeper than 256 or any exception. Callers never read null as hidden.
# dlz (12-16): ``inner`` (only ever the literal true: a map passes an index) lets a descendant take the hit, for the
# label ``_DRAWN`` asks about.
_EXPOSED = r"""(function exposed(e, inner) {
  try {
    if (!e || !e.isConnected) return false;
    const doc = e.ownerDocument, win = doc && doc.defaultView;
    if (!win) return false;
    const r = e.getBoundingClientRect();
    if (!e.getClientRects().length || !(r.width > 2 && r.height > 2)) return false;
    const drawn = (__DRAWN__)(e, exposed);
    if (typeof e.checkVisibility === 'function' && !e.checkVisibility({opacityProperty: !drawn,
        visibilityProperty: true, contentVisibilityAuto: true})) return false;
    const own = win.getComputedStyle(e);
    if (own.visibility !== 'visible' || (own.clip && own.clip !== 'auto')) return false;
    // The rectangle a computed `inset(t r b l)` keeps of box a (px or % of the box), or null. dlz (Codex B r2 #4):
    // a rounded inset (`round`) cuts its corners off that rectangle: unknown, never computed as the rectangle.
    const inset = (path, a) => {
      const m = /^inset\(([^()]*)\)$/.exec(path);
      if (!m || /round/i.test(m[1])) return null;
      const parts = m[1].trim().split(/\s+/);
      if (!parts.length || !parts[0] || parts.length > 4) return null;
      const v = [];
      for (const p of parts) {
        const q = /^(-?\d+(?:\.\d+)?)(px|%)?$/.exec(p);
        if (!q || (!q[2] && Number(q[1]) !== 0)) return null;
        v.push(q);
      }
      const [t, rr, b, l] = [v[0], v[1] || v[0], v[2] || v[0], v[3] || v[1] || v[0]];
      const len = (q, size) => q[2] === '%' ? Number(q[1]) * size / 100 : Number(q[1]);
      return [a.left + len(l, a.width), a.top + len(t, a.height), a.right - len(rr, a.width),
              a.bottom - len(b, a.height)];
    };
    // dlz (12-05 Adyen): overflow clips a box only when the clipping box is on the box's containing-block chain
    // (CSS 2.1 §11.1.1): an absolutely positioned box escapes every static ancestor up to its containing block.
    // Only an absolute box escapes: every ancestor of any other box clips. An ancestor is passed over only when it
    // is an HTML element, static, and each property that can make it a containing block holds its inert value; any
    // other or missing value, and any element outside the HTML namespace (an SVG <foreignObject> is one), makes it
    // one, so its clip is kept. clipPath, maskImage and webkitMaskBoxImageSource do not make a containing block:
    // they are listed to keep the rule strict (an ancestor with one keeps its clip).
    const INERT = {transform: 'none', translate: 'none', rotate: 'none', scale: 'none', perspective: 'none',
      transformStyle: 'flat', offsetPath: 'none', filter: 'none', backdropFilter: 'none', contain: 'none',
      containerType: 'normal', contentVisibility: 'visible', willChange: 'auto', clipPath: 'none',
      maskImage: 'none', webkitMaskBoxImageSource: 'none', viewTransitionName: 'none'};
    // Whether the box n styled `st` is on the chain of a box positioned `esc` below it.
    const block = (n, st, esc) => esc !== 'absolute' || n.namespaceURI !== 'http://www.w3.org/1999/xhtml'
      || st.position !== 'static' || Object.keys(INERT).some(p => st[p] !== INERT[p]);
    const top = doc.documentElement, body = doc.body;
    let x0 = r.left, y0 = r.top, x1 = r.right, y1 = r.bottom, n = e, k = 0, unknown = false, esc = own.position;
    const cut = c => { x0 = Math.max(x0, c[0]); y0 = Math.max(y0, c[1]); x1 = Math.min(x1, c[2]); y1 = Math.min(y1, c[3]); };
    for (; n && k < 256; k++) {
      const st = n === e ? own : win.getComputedStyle(n);
      if (!(Number(st.opacity) > 0) && !(n === e && drawn)) return false;
      const a = n.getBoundingClientRect();
      const chain = n !== e && block(n, st, esc);
      if (chain) esc = st.position;
      if (chain && n !== top && n !== body && (st.overflowX !== 'visible' || st.overflowY !== 'visible'))
        cut([a.left, a.top, a.right, a.bottom]);
      if (st.clipPath && st.clipPath !== 'none') {
        const c = inset(String(st.clipPath), a);
        if (c) cut(c); else unknown = true;
      }
      if (n !== e && st.clip && st.clip !== 'auto') unknown = true;
      n = n.assignedSlot || n.parentElement || (n.parentNode && n.parentNode.host) || null;
    }
    if (n) return null;
    if (!(x1 - x0 >= 4 && y1 - y0 >= 4)) return false;
    const sx = win.scrollX || 0, sy = win.scrollY || 0;
    const w = Math.max(top ? top.scrollWidth : 0, body ? body.scrollWidth : 0);
    const h = Math.max(top ? top.scrollHeight : 0, body ? body.scrollHeight : 0);
    if (x1 + sx <= 0 || y1 + sy <= 0 || x0 + sx >= w || y0 + sy >= h) return false;
    const cx = (x0 + x1) / 2, cy = (y0 + y1) / 2;
    if (cx >= 0 && cy >= 0 && cx < win.innerWidth && cy < win.innerHeight) {
      const root = e.getRootNode ? e.getRootNode() : doc;
      const hit = (root && typeof root.elementFromPoint === 'function' ? root : doc).elementFromPoint(cx, cy);
      return hit === e || (inner === true && !!hit && e.contains(hit));
    }
    return unknown ? null : true;
  } catch (_) { return null; }
})""".replace("__DRAWN__", _DRAWN)
_OWNERS_EXPOSED = "function(...els){return els.map(" + _EXPOSED + ")}"
_OWNERS_SCOPE_EXPOSED = ("function(href,origin,...els){" + _PARENT_AT + "return els.map(e=>!!e&&e.ownerDocument===document&&("
                         + _EXPOSED + ")(e))}")


_PACED_STOPS = frozenset({"payment_page_changed", "payment_cart_changed", "payment_destination_disabled",
                          "payment_consent_expired"})


def _policy_holds(i: PaymentInspection) -> bool:
    """dlz: the destination policy captured for this unreviewed fill still holds (always, without a check)."""
    return i.policy_check is None or i.policy_check() is True


def _has_parent(i: PaymentInspection, d: PaymentDocument) -> bool:
    record = next((f for f in i.tree if f[0] == d.frame_id), None)
    return record is None or bool(record[4])  # an unknown frame is paced too (and then refused)


def _commit_order(i: PaymentInspection, groups: list) -> list:
    """Documents with something to write, the one holding the card number LAST: providers re-shape
    the other fields once they detect the brand (Mollie drops the CVC maxLength from 4 to 3), which a
    later write would correctly see as a changed document."""
    pairs = [(d, g) for d, g in zip(i.documents, groups) if g]
    return sorted(pairs, key=lambda p: any(c.token == "cc-number" for c in p[0].controls))


def _retention_result(documents: list) -> dict:
    """Success only when every written field of every document still holds its value after settling.
    ``documents`` pairs each document's fills with its ``retained()`` answer (None: unreadable). The
    result names tokens, states and lengths only. dlz (D-1152 a): ``fields_invalid`` (only when not empty) maps each
    written token the payment provider flags to the signal that fired, the closure's fixed code: ``aria`` (the
    field's aria-invalid) or ``class`` (a provider invalid class); any other code is not invalid."""
    states: dict = {}
    lengths: dict = {}
    invalid: dict = {}
    held = total = 0
    for fills, answer in documents:
        answer = answer if isinstance(answer, list) and len(answer) == len(fills) else [None] * len(fills)
        for f, entry in zip(fills, answer):  # the closure answers in fill order
            token = str(f.get("token") or "")
            entry = entry if isinstance(entry, dict) and entry.get("token") == token else {}
            state = entry.get("state") if entry.get("state") in _RETENTION_STATES else "replaced"
            total += 1
            held += state == "held"
            states[token] = state
            if entry.get("validity") in ("aria", "class"):
                invalid[token] = entry["validity"]
            if state != "held":
                length = entry.get("length")
                lengths[token] = length if type(length) is int and 0 <= length <= 256 else 0
    marked = {"fields_invalid": dict(sorted(invalid.items()))} if invalid else {}
    if total and held == total:
        return {"success": True, "filled_fields": held, "retention_verified": True, **marked}
    return {
        "success": False,
        "error_type": "payment_fields_not_retained",
        "filled_fields": held,
        "partially_filled": True,
        "field_retention": dict(sorted(states.items())),
        "field_lengths": dict(sorted(lengths.items())),
        **marked,
    }


# The error types a document's commit closure answers with (_INSPECT_TEMPLATE's commit and steps).
_DOCUMENT_ERRORS = frozenset({"payment_fields_changed", "payment_consent_expired", "payment_fields_invalid",
                              "payment_expiry_option_unmatched", "payment_validation_failed"})


def _pause_kind(result: Any, repin: bool, auto: bool = False) -> str | None:
    """Which pause a closure answer is (``pending``; with ``repin`` also ``repin``, ``deferred``; with ``auto`` also
    ``relabel``), or None for a final answer."""
    if not isinstance(result, dict):
        return None
    kinds = ("pending", "repin", "deferred") if repin else ("pending", "relabel") if auto else ("pending",)
    return next((k for k in kinds if result.get(k) is True), None)


def _repins(result: dict, state: dict) -> dict:
    """dlz (re-pin): the commit's result, with how many re-pins it accepted (a count only) when there were any."""
    return {**result, "fill_repins": state["repins"]} if state.get("repins") else result


def _valid_document_result(result: Any, fills: int, tokens: frozenset = frozenset()) -> bool:
    """dlz (Codex B r2 #2, r3 #1): one document's final commit answer, exact keys and types. A success is exactly
    ``{success, filled_fields}`` with every one of the ``fills`` written; a failure names its error type and counts
    at most ``fills``."""
    if not isinstance(result, dict) or type(result.get("success")) is not bool:
        return False
    count = result.get("filled_fields")
    if result["success"]:
        return set(result) == {"success", "filled_fields"} and type(count) is int and count == fills
    # dlz (Codex B r4 #1): one of the closure's own error types, and always an explicit count (0 before any write).
    return (not set(result) - {"success", "filled_fields", "error_type", "partially_filled", "check"}
            and ("check" not in result or valid_check(result["check"], tokens, fills))
            and type(result.get("error_type")) is str and result["error_type"] in _DOCUMENT_ERRORS
            and type(count) is int and 0 <= count <= fills
            and type(result.get("partially_filled", False)) is bool)


def _partial(result: dict, filled_before: int) -> dict:
    """A failed document after earlier documents of a split checkout already received values."""
    if not filled_before:
        return result
    return {**result, "filled_fields": filled_before + result.get("filled_fields", 0), "partially_filled": True}


_INSPECT = _INSPECT_TEMPLATE.replace("__LIMITS__", "null").replace("__EXPOSED__", _EXPOSED)
_INSPECT_DISCOVERY = (_INSPECT_TEMPLATE.replace("__LIMITS__", json.dumps(_DISCOVERY_LIMITS))
                      .replace("__EXPOSED__", _EXPOSED))
