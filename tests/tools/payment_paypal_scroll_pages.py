"""A PayPal checkout shape, served by the real-Chromium payment fixture
(``test_browser_vault_payment_live.payment_browser``) at ``/pps-merchant``: the merchant page, far below its fold the
provider's buttons frame (another origin, so its own process), and in it, nested on the provider's origin, the card form
with ``€7.78 zahlen`` at its bottom. Synthetic markup only."""

from __future__ import annotations

PAYS: list = []  # one entry per Pay press that reached the page (the press fetches ``/pps-pay``); a test clears it

# ``?v=`` names a variant of the merchant page: ``clip`` puts the provider frame in a box that clips (and cannot be
# scrolled), so the card fields at the frame's top show and the Pay button at its bottom does not; ``after`` gives
# the Pay button a full-cover ``::after``; ``ripple`` puts a full-cover ``pointer-events:none`` sibling over it (a click
# goes through both to the button); ``smooth`` gives all three documents ``scroll-behavior:smooth`` (a shop theme's
# root rule) and puts Pay below the card frame's own fold, so the card form's document scrolls too; ``zoom`` (CSS
# ``zoom:0.9`` on the merchant root) and ``scale`` (a ``scale(0.9)`` container) draw the provider frame smaller than
# its own viewport; ``confirm`` opens a confirm() in the Pay handler. The nested frames carry the variant on their own URLs.
_SMOOTH = "<style>:root{scroll-behavior:smooth}</style>"
_RELAY_DOWN = "addEventListener('message',e=>{for(let i=0;i<frames.length;i++)frames[i].postMessage(e.data,'*')})"


def _scroll_page(path, origins):
    page, _, query = path.partition("?")
    tail = f"?{query}" if query else ""
    if page == "/pps-pay":
        PAYS.append(page)
        return "<p></p>"
    if page == "/pps-merchant":
        frame = (f'<iframe src="{origins["psp"]}/pps-buttons{tail}" style="width:500px;height:900px;border:0"></iframe>')
        if query == "v=clip":
            frame = f'<div style="height:260px;overflow:clip">{frame}</div>'
        if query == "v=smooth":
            frame = _SMOOTH + frame
        if query == "v=zoom":
            frame = "<style>html{zoom:0.9}</style>" + frame
        if query == "v=scale":
            frame = f'<div style="transform:scale(0.9);transform-origin:0 0">{frame}</div>'
        return ('<meta charset="utf-8"><p>Summe 7,78 €</p><div style="height:1400px"></div>' + frame
                + '<div style="height:3000px"></div><script>' + _RELAY_DOWN + "</script>")
    if page == "/pps-buttons":
        return ('<meta charset="utf-8">' + (_SMOOTH if query == "v=smooth" else "") + '<button type="button">PayPal</button>'
                f'<iframe src="{origins["psp"]}/pps-card{tail}" style="width:480px;height:760px;border:0"></iframe>'
                "<script>" + _RELAY_DOWN + "</script>")
    if page == "/pps-card":
        from tests.tools.test_browser_vault_payment_live import _PP_GUEST_FORM

        pay = ('<button type="button" id="pay" style="width:300px;height:44px" onclick="fetch(\'/pps-pay\')">'
               "€7.78 zahlen</button>")
        style = _SMOOTH if query == "v=smooth" else ""
        if query == "v=confirm":  # the shop's Pay handler asks first: the page's script is blocked while it is open
            pay = pay.replace("fetch(", "confirm('Place order for 7.78 EUR?');fetch(")
        if query == "v=after":
            style = '<style>#pay{position:relative}#pay::after{content:"";position:absolute;inset:0}</style>'
        if query == "v=ripple":
            pay = ('<span style="position:relative;display:inline-block">' + pay
                   + '<span style="position:absolute;inset:0;pointer-events:none"></span></span>')
        gap = 1200 if query == "v=smooth" else 380
        return ('<meta charset="utf-8">' + style + _PP_GUEST_FORM + f'<div style="height:{gap}px"></div>' + pay
                + "<div style=\"height:120px\"></div>"
                "<script>addEventListener('message',e=>{document.getElementById('pay').textContent=e.data})</script>")
    return None
