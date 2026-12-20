"""Where a trusted click on a payment control lands (checkout-consent): the point the page script tested, mapped
into the session's viewport and then into the page's (through each OOPIF owner's drawn box)."""

from __future__ import annotations

from typing import Any, Optional

from tools.browser_payment_surface import SurfaceRefused

# The point a click on an element lands on, the very point it tested: ``{x, y}`` (in its document's viewport) of the
# element or something in it that is no link nested in it (the centre first, else a grid of points of it), ``null``
# (none), with the element's box there (``left, top, width, height``: aim_point maps the point by how the element's
# quads sit against it) and ``nested``: the document has a parent frame. A link nested in a wrapping label (the AGB
# link) would open, not tick.
_AIM = r"""function(){ const doc = this.ownerDocument, r = this.getBoundingClientRect();
  const free = (x, y) => { const h = doc.elementFromPoint(x, y);
    if (!h || !(h === this || this.contains(h))) return false;
    const a = h.closest('a, [role=link]'); return !(a && a !== this && this.contains(a)); };
  const at = (x, y) => ({x, y, left: r.left, top: r.top, width: r.width, height: r.height,
                         nested: doc.defaultView.parent !== doc.defaultView});
  if (free(r.left + r.width / 2, r.top + r.height / 2)) return at(r.left + r.width / 2, r.top + r.height / 2);
  for (const fy of [0.5, 0.2, 0.8, 0.35, 0.65]) for (const fx of [0.05, 0.15, 0.3, 0.5, 0.7, 0.85, 0.95]) {
    const x = r.left + r.width * fx, y = r.top + r.height * fy; if (free(x, y)) return at(x, y); }
  return null; }"""


class Covered(SurfaceRefused):
    """The point a click on the control would land on is not the control's (another element covers it)."""


async def node_at(sup: Any, sid: str, x: float, y: float) -> Optional[int]:
    """The backend node a click at ``(x, y)`` of ``sid``'s viewport hits. ``DOM.getNodeForLocation`` reads document
    coordinates (Chromium subtracts the scroll), so the viewport's scroll is added; the scroll is read again after the
    check and any movement means the point it tested is not the one a press hits. ``SurfaceRefused``: nothing is at
    the point (outside the document, the control is not in view) or the scroll moved. Nothing is pressed here."""

    async def scroll() -> tuple:
        view = (await sup._cdp("Page.getLayoutMetrics", session_id=sid))["result"]["cssVisualViewport"]
        return view["pageX"], view["pageY"]

    page_x, page_y = await scroll()
    try:
        hit = (await sup._cdp("DOM.getNodeForLocation", {"x": round(x + page_x), "y": round(y + page_y)},
                              session_id=sid))["result"].get("backendNodeId")
    except RuntimeError as exc:
        if "No node found" in str(exc):
            raise SurfaceRefused("the control is not in view") from None
        raise
    if await scroll() != (page_x, page_y):
        raise SurfaceRefused("the control changed")
    return hit


async def _clear(sup: Any, sid: str, element: str, x: float, y: float) -> bool:
    """Whether the node a click at ``(x, y)`` of ``sid``'s frame hits is the element or one inside it (a same-process
    child frame's content can sit under an element of its parent page; the element's own ``::before`` / ``::after`` is
    one inside it, a ``pointer-events:none`` layer over it is not the hit)."""
    hit = await node_at(sup, sid, x, y)
    node = (await sup._cdp("DOM.describeNode", {"objectId": element, "depth": -1, "pierce": True},
                           session_id=sid))["result"]["node"]
    stack = [node]
    while stack:
        node = stack.pop()
        if node.get("backendNodeId") == hit:
            return True
        stack += [*(node.get("children") or []), *(node.get("shadowRoots") or []), *(node.get("pseudoElements") or [])]
    return False


async def aim_point(sup: Any, sid: str, element: str) -> tuple:
    """Where a click on ``element`` lands, in the viewport of ``sid``'s frame (the local root; a document in a child
    frame of the same process sits at an offset in it, maybe scaled): the point the page script tested (the centre of
    the element's box, or, when a link nested in it sits there, a point of it that is no link), mapped from the
    element's box in its own document to where its quads put it in the viewport. In a child frame the node a click
    there hits must be the element's (``Covered``). ``SurfaceRefused``: the element is not rendered, or no point of it
    is clear of a link in it (a click there would open the link)."""
    quads = (await sup._cdp("DOM.getContentQuads", {"objectId": element}, session_id=sid))["result"]["quads"]
    if not quads:
        raise SurfaceRefused("control not rendered")
    aim = (await sup._cdp("Runtime.callFunctionOn", {"objectId": element, "functionDeclaration": _AIM,
                                                     "returnByValue": True}, session_id=sid))["result"]["result"]
    a = aim.get("value")
    if not isinstance(a, dict):
        raise SurfaceRefused("no point of the control is clear of a link in it")
    xs, ys = [c for q in quads for c in q[0::2]], [c for q in quads for c in q[1::2]]
    x = min(xs) + (a["x"] - a["left"]) * (max(xs) - min(xs)) / a["width"]
    y = min(ys) + (a["y"] - a["top"]) * (max(ys) - min(ys)) / a["height"]
    if a.get("nested") is True and not await _clear(sup, sid, element, x, y):
        raise Covered("another element covers the control")
    return x, y


def _owner_target(sid: str, page_sid: str, child_sessions: dict, iframes: set) -> Optional[str]:
    if sid == page_sid:
        return None
    owners = [k for k, v in child_sessions.items() if v == sid and k in iframes]
    if len(owners) != 1:
        raise SurfaceRefused("payment document owner unknown")
    return owners[0]


async def _through_owner(sup: Any, sid: str, frame_id: str, box: list, x: float, y: float) -> tuple:
    """``(x, y)`` of an OOPIF's viewport, in its owner's viewport: the owner's content quad (``box``: top-left,
    top-right, bottom-right, bottom-left) is where the frame's whole viewport is drawn, so a CSS ``zoom`` or a
    ``transform`` on the owner's ancestors scales (or turns) the point with it. The frame's size is read in an
    isolated world (the page cannot replace ``innerWidth`` there)."""
    ctx = (await sup._cdp("Page.createIsolatedWorld", {"frameId": frame_id, "worldName": "hermes-payment-point"},
                          session_id=sid))["result"]["executionContextId"]
    size = (await sup._cdp("Runtime.evaluate", {"expression": "[innerWidth, innerHeight]", "contextId": ctx,
                                                "returnByValue": True}, session_id=sid))["result"]["result"].get("value")
    if not (isinstance(size, list) and len(size) == 2 and all(isinstance(v, (int, float)) and v > 0 for v in size)):
        raise SurfaceRefused("payment frame size unknown")
    if abs(box[0] + box[4] - box[2] - box[6]) > 1 or abs(box[1] + box[5] - box[3] - box[7]) > 1:
        raise SurfaceRefused("payment frame drawn in perspective")  # the map below holds for a flat drawing only
    u, v = x / size[0], y / size[1]
    return (box[0] + u * (box[2] - box[0]) + v * (box[6] - box[0]),
            box[1] + u * (box[3] - box[1]) + v * (box[7] - box[1]))


async def _page_point(sup: Any, sid: str, element: str, page_sid: str, tree: tuple,
                      child_sessions: dict) -> tuple:
    """The point a click on the element lands on, in page coordinates, plus the outermost OOPIF owner node (or None)."""
    x, y = await aim_point(sup, sid, element)
    infos = (await sup._cdp("Target.getTargets"))["result"]["targetInfos"]
    iframes = {t["targetId"] for t in infos if t.get("type") == "iframe"}
    parents = {f[0]: f[4] for f in tree}
    outer = None
    target = _owner_target(sid, page_sid, child_sessions, iframes)
    while target is not None:
        parent = parents.get(target)
        if not parent:
            raise SurfaceRefused("payment frame owner unknown")
        parent_sid = child_sessions.get(parent, page_sid)
        owner = (await sup._cdp("DOM.getFrameOwner", {"frameId": target}, session_id=parent_sid))["result"]
        box = (await sup._cdp("DOM.getBoxModel", {"backendNodeId": owner["backendNodeId"]},
                              session_id=parent_sid))["result"]["model"]["content"]
        x, y = await _through_owner(sup, child_sessions[target], target, box, x, y)
        if parent_sid == page_sid:
            outer = owner["backendNodeId"]
        target = _owner_target(parent_sid, page_sid, child_sessions, iframes)
    return x, y, outer
