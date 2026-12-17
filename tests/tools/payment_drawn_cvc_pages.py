"""The synthetic cashier page with a CVC input the page draws itself (dlz, 12-16), served by the real-Chromium payment
fixture (``test_browser_vault_payment_live.payment_browser``) at ``/drawn-cvc``. Synthetic markup only."""

from __future__ import annotations

PAYS: list = []  # one entry per Pay press that reached the page (the press fetches ``/drawn-pay``); a test clears it

# dlz (12-16): a cashier with a plain same-document CVC input the page draws itself (seen live on a travel cashier;
# its public stylesheet sets the CVC input to opacity:0 and an absolutely placed layer shows the typed digits
# masked). Four inputs in the top document, each in a bordered box with a floating <label>; sibling iframes that
# hold no field (the cashier's German UI text). ``?v=`` names one variant of the CVC; the fail-closed ones must refuse.
_DRAWN_CSS = ("<style>.w{margin:12px 0}.box{height:56px;position:relative}.g{border:1px solid #dadfe6;display:flex;"
              "height:56px;padding:0 12px;box-sizing:border-box}.g input{background:transparent;border:0;height:100%;"
              "width:100%;font-size:16px;outline:none;padding:0}.g input::placeholder{color:transparent}"
              ".ph{background:#fff;position:absolute;left:8px;top:18px;padding:0 4px;line-height:21px;font-size:16px}"
              ".ph.has-value{top:0;transform:translateY(-50%);font-size:12px}.cvv .g input{opacity:0!important}"
              ".dots{position:absolute;left:12px;bottom:0;line-height:56px;letter-spacing:2.8px}</style>")
_DRAWN_BOX = ('<div class="w{cls}" style="width:{w}px{css}"><div class="box"><span class="g"><input id="{id}" type="{type}"'
              ' autocomplete="{ac}"{extra}></span>{label}{after}</div></div>')
# The cashier's script: a focused or filled field's label floats up onto the box's top edge (``has-value``), and the
# CVC's digit layer, after the label in DOM order and painted over it, shows one mask glyph per typed digit: a
# written CVC's label is covered at its centre.
_DRAWN_MASK = ("<script>for(const el of document.querySelectorAll('.box input')){const b=el.closest('.box'),"
               "l=b.querySelector('.ph'),d=b.querySelector('.dots'),up=()=>{if(l)l.classList.toggle('has-value',"
               "!!el.value||document.activeElement===el);if(d)d.textContent='*'.repeat(el.value.length)};"
               "for(const t of ['input','focus','blur'])el.addEventListener(t,up)}</script>")


# dlz (12-17): what the cashier's form does once the card number is in (``?v=`` names it). ``reset`` clears a field and
# lets the page's own handlers redraw its label and digit layer, as a re-render does.
_OTHERS = "['validity','verify_no','card_holder'].map(i=>document.getElementById(i))"
_RESET = "const reset=()=>{for(const e of " + _OTHERS + "){e.value='';e.dispatchEvent(new Event('blur'))}};"
_REACTIONS = {
    # Re-renders the card form twice: on the number's brand (a moment later) and on the card lookup's answer (seconds
    # later, after a fill's one repair would have landed); each re-render shows the brand and clears the fields beside
    # the number, on the same elements.
    "lookup": ("let d=0;document.getElementById('cardNum').addEventListener('input',()=>{if(d++)return;"
               "for(const t of [300,3400])setTimeout(()=>{reset();document.body.dataset.brand='visa'+t},t)})"),
    # A framework-controlled form whose model takes only typed input (isTrusted) and puts its model back on blur:
    # every field beside the number loses a value only the DOM held.
    "model": ("for(const e of " + _OTHERS + "){let m='';e.addEventListener('input',ev=>{if(ev.isTrusted)m=e.value});"
              "e.addEventListener('blur',()=>{e.value=m},true)}"),
}

# dlz (12-17): the cashier's total as a row of two boxes, label and amount (innerText: two lines); the Pay button shows
# the amount a second time. ``total_other``: a second row labels a different total.
_ROW = '<div class="total" style="display:flex;justify-content:space-between;width:526px"><span>{}</span><span>{}</span></div>'
_TOTALS = {"total_beside": _ROW.format("Gesamtpreis", "EUR 22,66"),
           "total_beside_en": _ROW.format("Amount due", "€22.66"),
           "total_other": _ROW.format("Gesamtpreis", "EUR 22,66") + _ROW.format("Total", "EUR 24,66")}


def _drawn_box(id_, type_, ac, text, w, cls="", css="", extra="", label_css="", after=""):
    label = f'<label class="ph" for="{id_}" style="{label_css}">{text}</label>' if text is not None else ""
    return _DRAWN_BOX.format(cls=cls, w=w, css=css, id=id_, type=type_, ac=ac, extra=extra, label=label, after=after)


def _drawn_cvc(variant):
    """The CVC box of ``variant`` (or "" when the variant has no CVC in the top document)."""
    css, extra, label_css, text, after = "", ' maxlength="3"', "", "CVV/CVC", '<div class="dots"></div>'
    if variant in ("missing", "other_origin"):
        return ""
    css = {"display_none": ";display:none", "offscreen": ";position:absolute;left:-9999px",
           "transparent_parent": ";opacity:0"}.get(variant, "")
    if variant == "transparent_box":  # only the input's own box, not its label
        return _drawn_box("verify_no", "tel", "cc-csc", text, 231, " cvv", extra=extra, after=after).replace(
            '<span class="g">', '<span class="g" style="opacity:0">')
    extra += {"visibility": ' style="visibility:hidden"', "zero": ' style="width:0;height:0"'}.get(variant, "")
    extra += ' value="123"' if variant == "prefilled_label_clipped" else ""  # the page's value, not the fill's
    label_css = {"hidden_label": "visibility:hidden", "label_clipped": "clip-path:inset(100%)",
                 "prefilled_label_clipped": "clip-path:inset(100%)",
                 "label_offpage": "left:-9999px",
                 "label_text_hidden": "display:block;width:60px;height:21px"}.get(variant, "")
    text = {"unlabelled": None, "empty_label": "", "label_text_hidden": '<span style="display:none">CVV/CVC</span>'
            }.get(variant, text)
    if variant == "covered":
        after += '<div style="position:absolute;left:60px;top:6px;width:120px;height:44px;background:#fff"></div>'
    if variant == "label_covered":  # over the label only: the input's centre stays hit by the input
        after += '<div style="position:absolute;left:4px;top:14px;width:90px;height:30px;background:#fff"></div>'
    box = _drawn_box("verify_no", "tel", "cc-csc", text, 231, " cvv", css, extra, label_css, after)
    if variant == "label_in_clipped_box":  # the label sits in a zero-size box that clips its overflow
        box = box.replace("<label ", '<span style="position:absolute;width:0;height:0;overflow:hidden"><label ').replace(
            "</label>", "</label></span>")
    return box


def _drawn_page(path, origins):
    page, _, query = path.partition("?")
    variant = query.removeprefix("v=") or "drawn"
    if page == "/drawn-cvc-frame":
        return _DRAWN_CSS + _drawn_cvc("drawn") + _DRAWN_MASK
    if page == "/drawn-beacon":
        return "<p></p>"
    if page == "/drawn-pay":
        PAYS.append(page)
        return "<p></p>"
    if page != "/drawn-cvc":
        return None
    frame = (f'<iframe src="{origins["psp"]}/drawn-cvc-frame" style="width:260px;height:90px;border:0"></iframe>'
             if variant == "other_origin" else "")
    return ('<meta charset="utf-8">' + _DRAWN_CSS + "<p>2 × Erwachsene, Reihe 6</p>"
            + _TOTALS.get(variant, "<p>Gesamtbetrag 22,66 €</p>") + '<div style="width:526px">'
            + _drawn_box("cardNum", "tel", "cc-number", "Kartennummer", 526)
            + _drawn_box("card_holder", "text", "off", "Karteninhaber", 526,
                         extra=' placeholder="Name (wie bei der Kontoerstellung angegeben)"')
            + '<div style="display:flex;gap:16px">'
            + _drawn_box("validity", "tel", "cc-exp", "Gültig bis", 257, extra=' placeholder="MM/JJ"')
            + _drawn_cvc(variant) + frame + "</div>"
            + (_drawn_box("cvc2", "tel", "cc-csc", "Prüfnummer", 231) if variant == "two" else "")
            + '<button type="button" id="pay" onclick="fetch(\'/drawn-pay\').then(()=>{location.href=\'/shop-thanks\'})">'
            'Pay 22,66 €</button>'
            # dlz (12-17): a wallet button whose checkout opens in a popup window (window.open from the click)
            + (f'<button type="button" id="wallet" onclick="window.open(\'{origins["psp"]}/drawn-beacon?wallet\','
               '\'wallet\',\'popup,width=450,height=600\')">PayPal</button>' if variant == "wallet_popup" else "")
            + '</div>'
            + '<iframe src="about:blank" style="display:none"></iframe>'
            + "".join(f'<iframe src="{origins["psp"]}/drawn-beacon?{n}" width="0" height="0" style="border:0">'
                      "</iframe>" for n in range(2))
            + _DRAWN_MASK + (f"<script>{_RESET}{_REACTIONS[variant]}</script>" if variant in _REACTIONS else ""))
