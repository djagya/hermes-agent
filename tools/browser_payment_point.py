"""Where a trusted click on a payment control lands (checkout-consent): the point the page script tested, mapped
into the session's viewport and then into the page's (OOPIF owners' boxes added)."""

from __future__ import annotations

from typing import Any, Optional

from tools.browser_payment_surface import SurfaceRefused, logger

# The point a click on an element lands on, the very point it tested: ``{x, y}`` (in its document's viewport) of the
# element or something in it that is no link nested in it (the centre first, else a grid of points of it), ``null``
# (none), with ``left, top``: its document's root box in that viewport (aim_point maps the point to the session's).
# A link nested in a wrapping label (the AGB link) would open, not tick.
_AIM = r"""function(){ const doc = this.ownerDocument, r = this.getBoundingClientRect();
  const d = doc.documentElement.getBoundingClientRect();
  const free = (x, y) => { const h = doc.elementFromPoint(x, y);
    if (!h || !(h === this || this.contains(h))) return false;
    const a = h.closest('a, [role=link]'); return !(a && a !== this && this.contains(a)); };
  const at = (x, y) => ({x, y, left: d.left, top: d.top});
  if (free(r.left + r.width / 2, r.top + r.height / 2)) return at(r.left + r.width / 2, r.top + r.height / 2);
  for (const fy of [0.5, 0.2, 0.8, 0.35, 0.65]) for (const fx of [0.05, 0.15, 0.3, 0.5, 0.7, 0.85, 0.95]) {
    const x = r.left + r.width * fx, y = r.top + r.height * fy; if (free(x, y)) return at(x, y); }
  return null; }"""


async def aim_point(sup: Any, sid: str, element: str) -> tuple:
    """Where a click on ``element`` lands, in the viewport of ``sid``'s frame (the local root; a document in a child
    frame of the same process sits at an offset in it): the point the page script tested (the centre of the element's
    box, or, when a link nested in it sits there, a point of it that is no link), moved by the offset of its
    document's root box between the two viewports. ``SurfaceRefused``: the element is not rendered, or no point of it
    is clear of a link in it (a click there would open the link)."""
    quads = (await sup._cdp("DOM.getContentQuads", {"objectId": element}, session_id=sid))["result"]["quads"]
    if not quads:
        raise SurfaceRefused("control not rendered")
    aim = (await sup._cdp("Runtime.callFunctionOn", {"objectId": element, "functionDeclaration": _AIM,
                                                     "returnByValue": True}, session_id=sid))["result"]["result"]
    if not isinstance(aim.get("value"), dict):
        raise SurfaceRefused("no point of the control is clear of a link in it")
    root = (await sup._cdp("Runtime.callFunctionOn", {"objectId": element, "functionDeclaration":
                                                      "function(){return this.ownerDocument.documentElement}"},
                           session_id=sid))["result"]["result"]["objectId"]
    try:
        border = (await sup._cdp("DOM.getBoxModel", {"objectId": root}, session_id=sid))["result"]["model"]["border"]
    finally:
        try:
            await sup._cdp("Runtime.releaseObject", {"objectId": root}, session_id=sid)
        except Exception as exc:  # health: allow BLE001 -- a navigation already destroyed it; the point is still read
            logger.debug("payment aim: root handle not released: %s", exc)
    a = aim["value"]
    return a["x"] + border[0] - a["left"], a["y"] + border[1] - a["top"]


def _owner_target(sid: str, page_sid: str, child_sessions: dict, iframes: set) -> Optional[str]:
    if sid == page_sid:
        return None
    owners = [k for k, v in child_sessions.items() if v == sid and k in iframes]
    if len(owners) != 1:
        raise SurfaceRefused("payment document owner unknown")
    return owners[0]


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
        x, y = x + box[0], y + box[1]
        if parent_sid == page_sid:
            outer = owner["backendNodeId"]
        target = _owner_target(parent_sid, page_sid, child_sessions, iframes)
    return x, y, outer
