"""A PayPal checkout shape, served by the real-Chromium payment fixture
(``test_browser_vault_payment_live.payment_browser``) at ``/pps-merchant``: the merchant page, far below its fold the
provider's buttons frame (another origin, so its own process), and in it, nested on the provider's origin, the card form
with ``€7.78 zahlen`` at its bottom. Synthetic markup only."""

from __future__ import annotations

PAYS: list = []  # one entry per Pay press that reached the page (the press fetches ``/pps-pay``); a test clears it

# ``?v=`` names a variant of the merchant page: ``clip`` puts the provider frame in a box that clips (and cannot be
# scrolled), so the card fields at the frame's top show and the Pay button at its bottom does not.
_RELAY_DOWN = "addEventListener('message',e=>{for(let i=0;i<frames.length;i++)frames[i].postMessage(e.data,'*')})"


def _scroll_page(path, origins):
    page, _, query = path.partition("?")
    if page == "/pps-pay":
        PAYS.append(page)
        return "<p></p>"
    if page == "/pps-merchant":
        frame = (f'<iframe src="{origins["psp"]}/pps-buttons" style="width:500px;height:900px;border:0"></iframe>')
        if query == "v=clip":
            frame = f'<div style="height:260px;overflow:clip">{frame}</div>'
        return ('<meta charset="utf-8"><p>Summe 7,78 €</p><div style="height:1400px"></div>' + frame
                + '<div style="height:3000px"></div><script>' + _RELAY_DOWN + "</script>")
    if page == "/pps-buttons":
        return ('<meta charset="utf-8"><button type="button">PayPal</button>'
                f'<iframe src="{origins["psp"]}/pps-card" style="width:480px;height:760px;border:0"></iframe>'
                "<script>" + _RELAY_DOWN + "</script>")
    if page == "/pps-card":
        from tests.tools.test_browser_vault_payment_live import _PP_GUEST_FORM

        return ('<meta charset="utf-8">' + _PP_GUEST_FORM + '<div style="height:380px"></div>'
                '<button type="button" id="pay" style="width:300px;height:44px" onclick="fetch(\'/pps-pay\')">'
                "€7.78 zahlen</button><div style=\"height:120px\"></div>"
                "<script>addEventListener('message',e=>{document.getElementById('pay').textContent=e.data})</script>")
    return None
