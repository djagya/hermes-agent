"""Real headless Chromium: payment_controls' page scripts on a synthetic German order review (checkout-consent).

HERMES_E2E_BROWSER=1 scripts/run_tests.sh -m integration this file.
The lister and describer run in an isolated world as in production; the page is a data: URL, no network.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from tests.waiting import wait_until
from tools import browser_payment_checkboxes as boxes
from tools import browser_payment_point as point
from tools import browser_payment_surface as surface

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.environ.get("HERMES_E2E_BROWSER") != "1", reason="explicit isolated browser opt-in required"),
]

REVIEW = """<!doctype html><meta charset="utf-8"><title>Bestellung prüfen</title>
<h1>Bestellung prüfen</h1><p>2 Artikel, Summe 22,66 EUR</p>
<label><input type="checkbox" name="agb" required> Ich akzeptiere die <a href="/agb">AGB</a> und die
  <a href="/widerruf">Widerrufsbelehrung</a>.</label>
<p><input type="checkbox" id="nl"><label for="nl">Newsletter abonnieren</label></p>
<p><input type="checkbox" id="ds" checked required><label for="ds">Datenschutz gelesen</label></p>
<p><span id="gift">Als Geschenk verpacken</span>
  <span role="checkbox" aria-checked="false" aria-labelledby="gift" tabindex="0"
        style="display:inline-block;width:16px;height:16px"></span></p>
<p><label>Gutschein <input type="checkbox" id="gc"> <input type="text" value="SECRET-CODE"></label></p>
<button type="submit">JETZT KAUFEN</button>"""
# D-2371 a: the live review's shape. The terms box has no label text and a hidden input (a styled label box is what
# shows); the shop renders its review again ("wieder") unless the terms box is ticked and the newsletter box is not.
REVIEW_TICK = """<!doctype html><meta charset="utf-8"><title>Bestellung prüfen</title>
<form onsubmit="event.preventDefault(); document.title = this.agb.checked && !this.nl.checked ? 'bestellt' : 'wieder'">
<div><input type="checkbox" name="agb" id="agb" style="opacity:0;position:absolute;left:-9999px">
  <label for="agb" style="display:inline-block;width:16px;height:16px;border:1px solid #333"></label>
  <span>Ich habe die <a href="#agb">AGB</a> und die <a href="#widerruf">Widerrufsbelehrung</a> gelesen.</span></div>
<div><input type="checkbox" name="nl" id="nl"><label for="nl">Newsletter abonnieren</label></div>
<button type="submit">JETZT KAUFEN</button></form>"""


# The hidden terms input's label wraps the AGB link, which fills the label's centre; the label's padding is no link.
REVIEW_LINK = """<!doctype html><meta charset="utf-8"><title>Bestellung prüfen</title>
<form onsubmit="event.preventDefault()">
<label for="agb" style="display:block;width:240px;padding:10px 60px;border:1px solid #333">
  <input type="checkbox" name="agb" id="agb" style="opacity:0;position:absolute;left:-9999px">
  <a href="#agb-seite" target="_blank" style="display:block">Ich akzeptiere die AGB</a></label>
<button type="submit">JETZT KAUFEN</button></form>"""


# Naming text from several sources (final review): the caption is all of it, so a consent word in a second fragment or in
# the visible label next to an aria-label keeps the box from reading as the shop's terms.
REVIEW_SPLIT = """<!doctype html><meta charset="utf-8"><title>Bestellung prüfen</title>
<form onsubmit="event.preventDefault()">
<p><input type="checkbox" id="c1" aria-labelledby="legal marketing">
  <span id="legal">I agree to the Terms and Conditions</span> <span id="marketing">and to receive promotional emails</span></p>
<p><input type="checkbox" id="c2" aria-label="AGB akzeptieren"><label for="c2">AGB akzeptieren und Newsletter erhalten</label></p>
<p><input type="checkbox" id="c3" aria-label="AGB akzeptieren"><label for="c3">AGB akzeptieren</label></p>
<p><span role="checkbox" aria-checked="false" tabindex="0" aria-label="AGB akzeptieren">AGB akzeptieren und Newsletter erhalten</span></p>
<p><input type="checkbox" id="c5" aria-label="AGB akzeptieren" title="und Werbung per E-Mail"></p>
<p><label><input type="hidden" name="agb" value="0"><input type="checkbox" required> Ich akzeptiere die AGB</label></p>
<button type="submit">JETZT KAUFEN</button></form>"""


# A wrapped inline label whose first line is the AGB link: the box's centre is free, the first line's centre is the link.
REVIEW_WRAP = """<!doctype html><meta charset="utf-8"><title>Bestellung prüfen</title>
<form onsubmit="event.preventDefault()" style="width:300px;font:16px Helvetica, Arial, sans-serif">
<input type="checkbox" name="agb" id="agb" required style="opacity:0;position:absolute;left:-9999px">
<label for="agb" style="display:inline"><a href="#agb-seite" target="_blank">Allgemeine Geschäftsbedingungen</a>
  akzeptieren und weitere Hinweise zur Bestellung bitte beachten und lesen</label>
<button type="submit">JETZT KAUFEN</button></form>"""


# Forms: the checkout's own (0), a footer newsletter form (1), a required box outside every form, and one attached to
# the checkout's form by its form attribute from outside it.
REVIEW_FORMS = """<!doctype html><meta charset="utf-8"><title>Bestellung prüfen</title>
<form id="checkout" onsubmit="event.preventDefault()"><label><input type="checkbox" required> AGB akzeptieren</label>
<button type="submit">JETZT KAUFEN</button></form>
<form onsubmit="event.preventDefault()"><label><input type="checkbox" required> Datenschutz Newsletter</label>
<button type="submit">Anmelden</button></form>
<label><input type="checkbox" required> Ohne Formular</label>
<label><input type="checkbox" required form="checkout"> Ausserhalb, zum Checkout</label>
<div role="checkbox" aria-checked="false" aria-required="true" tabindex="0" style="width:16px;height:16px"
  aria-label="Rolle ohne Formular"></div>"""


class _Page:
    """``sup._cdp`` of the production click path, answered by the live page (one page session)."""

    def __init__(self, page):
        self.page = page

    async def _cdp(self, method, params=None, *, session_id=None, timeout=10.0):
        return {"result": self.page(method, **(params or {}))}


def _pages(page):
    """The browser's tabs; service workers and browser UI come and go on their own."""
    return sorted(t["targetId"] for t in page("Target.getTargets")["targetInfos"] if t["type"] == "page")


@pytest.fixture
def page(tmp_path):
    from websockets.sync.client import connect

    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    mac = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    chrome = chrome or (str(mac) if mac.exists() else None)
    if not chrome:
        pytest.fail("A real Chromium is required for this receipt")
    profile = tmp_path / "profile"
    proc = subprocess.Popen([chrome, "--headless=new", "--remote-debugging-port=0", f"--user-data-dir={profile}",
                             "--no-first-run", "--no-default-browser-check", "about:blank"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        port_file = profile / "DevToolsActivePort"
        port = wait_until(lambda: port_file.exists() and port_file.read_text().split("\n")[0], timeout=30)
        targets = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=10))
        url = next(t["webSocketDebuggerUrl"] for t in targets if t["type"] == "page")
        with connect(url, max_size=None) as ws:
            seq = iter(range(1, 10_000))

            def cdp(method, **params):
                n = next(seq)
                ws.send(json.dumps({"id": n, "method": method, "params": params}))
                while True:
                    msg = json.loads(ws.recv(timeout=30))
                    if msg.get("id") == n:
                        assert "error" not in msg, msg
                        return msg["result"]

            yield cdp
    finally:
        proc.terminate()
        proc.wait(timeout=30)


def _listed(page, html):
    """The page loaded and listed as payment_controls lists it: (the listing's array object, its rows)."""
    page("Page.enable")
    page("Page.navigate", url="data:text/html;charset=utf-8," + urllib.parse.quote(html))
    wait_until(lambda: page("Runtime.evaluate", expression="document.readyState")["result"]["value"] == "complete"
               and page("Runtime.evaluate", expression="!!document.querySelector('button')")["result"]["value"],
               timeout=30)
    frame = page("Page.getFrameTree")["frameTree"]["frame"]["id"]
    ctx = page("Page.createIsolatedWorld", frameId=frame, worldName="hermes-payment-controls")["executionContextId"]
    arr = page("Runtime.evaluate", expression=surface._TOP_LISTER, contextId=ctx)["result"]["objectId"]
    return arr, _rows(page, arr)


def _rows(page, arr):
    return page("Runtime.callFunctionOn", objectId=arr, functionDeclaration=surface._DESCRIBE,
                returnByValue=True)["result"]["value"]


def _click(page, arr, index):
    """One trusted click at the listed control's hit-tested centre, as payment_click sends it."""
    el = page("Runtime.callFunctionOn", objectId=arr, functionDeclaration="function(i){return this[i]}",
              arguments=[{"value": index}])["result"]["objectId"]
    assert page("Runtime.callFunctionOn", objectId=el, functionDeclaration=surface._HIT,
                returnByValue=True)["result"]["value"] is True
    quad = page("DOM.getContentQuads", objectId=el)["quads"][0]
    x, y = sum(quad[0::2]) / 4, sum(quad[1::2]) / 4
    for kind in ("mousePressed", "mouseReleased"):
        page("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=1)


def test_the_review_lists_each_box_with_its_label_and_state(page):
    _arr, rows = _listed(page, REVIEW)
    assert [(r["role"], r["text"], r.get("checked"), r.get("required")) for r in rows] == [
        ("checkbox", "Ich akzeptiere die AGB und die Widerrufsbelehrung.", False, True),
        ("link", "AGB", None, None), ("link", "Widerrufsbelehrung", None, None),
        ("checkbox", "Newsletter abonnieren", False, False),
        ("checkbox", "Datenschutz gelesen", True, True),
        ("checkbox", "Als Geschenk verpacken", False, False),
        ("checkbox", "", False, False),  # its label holds a text field: no caption, never the field's value
        ("button", "JETZT KAUFEN", None, None)]
    assert "SECRET-CODE" not in json.dumps(rows)


def test_the_terms_box_without_a_label_is_ticked_through_its_shown_label_and_buy_then_orders(page):
    """D-2371 a: the hidden terms input is listed through its label box with its row's text; one trusted click there
    ticks it (read back), the newsletter box stays unticked, and Buy then orders instead of showing the review again."""
    arr, rows = _listed(page, REVIEW_TICK)
    assert [(r["role"], r["text"], r.get("checked")) for r in rows] == [
        ("checkbox", "Ich habe die AGB und die Widerrufsbelehrung gelesen.", False),
        ("link", "AGB", None), ("link", "Widerrufsbelehrung", None),
        ("checkbox", "Newsletter abonnieren", False), ("button", "JETZT KAUFEN", None)]
    terms = [r["i"] for r in rows if r["role"] == "checkbox" and not r["checked"] and boxes.terms_box(r["text"])]
    assert terms == [0]
    _click(page, arr, 0)
    assert [r.get("checked") for r in _rows(page, arr) if r["role"] == "checkbox"] == [True, False]
    _click(page, arr, 4)
    wait_until(lambda: page("Runtime.evaluate", expression="document.title")["result"]["value"] == "bestellt",
               timeout=10)


def test_a_label_whose_centre_is_the_agb_link_is_ticked_at_a_point_off_the_link_and_the_link_is_not_followed(page):
    """A hidden box is clicked through its label; here the label's centre is the link. The aim leaves the centre for a
    point of the label that is no link: the box is ticked, nothing navigates and no tab opens."""
    arr, rows = _listed(page, REVIEW_LINK)
    assert [(r["role"], r["text"], r.get("checked")) for r in rows[:2]] == [
        ("checkbox", "Ich akzeptiere die AGB", False), ("link", "Ich akzeptiere die AGB", None)]
    el = page("Runtime.callFunctionOn", objectId=arr, functionDeclaration="function(i){return this[i]}",
              arguments=[{"value": 0}])["result"]["objectId"]
    tabs = _pages(page)
    assert page("Runtime.callFunctionOn", objectId=el, functionDeclaration=surface._HIT,
                returnByValue=True)["result"]["value"] is True
    x, y = asyncio.run(point.aim_point(_Page(page), "page", el))
    centre = page("DOM.getContentQuads", objectId=el)["quads"][0]
    assert (x, y) != (sum(centre[0::2]) / 4, sum(centre[1::2]) / 4)  # the centre is the link: another point
    for kind in ("mousePressed", "mouseReleased"):
        page("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=1)
    assert [r.get("checked") for r in _rows(page, arr) if r["role"] == "checkbox"] == [True]
    assert page("Runtime.evaluate", expression="location.hash")["result"]["value"] == ""
    assert _pages(page) == tabs  # no new tab: the link was not followed


def test_a_box_named_by_several_sources_reads_all_of_them_and_a_consent_word_in_any_is_no_terms_box(page):
    _arr, rows = _listed(page, REVIEW_SPLIT)
    texts = [r["text"] for r in rows if r["role"] == "checkbox"]
    assert texts == ["I agree to the Terms and Conditions and to receive promotional emails",
                     "AGB akzeptieren AGB akzeptieren und Newsletter erhalten", "AGB akzeptieren",
                     "AGB akzeptieren AGB akzeptieren und Newsletter erhalten",  # a role=checkbox: its own text too
                     "AGB akzeptieren und Werbung per E-Mail",  # its title too
                     "Ich akzeptiere die AGB"]  # a hidden input in the label is no field: the label still names it
    assert [boxes.terms_box(t) for t in texts] == [False, False, True, False, False, True]


def test_a_box_that_is_in_none_of_the_forms_or_in_buys_own_is_in_buys_scope_and_one_of_the_footer_form_is_not(page):
    _arr, rows = _listed(page, REVIEW_FORMS)
    assert [(r["text"], r["form"]) for r in rows if r["role"] == "checkbox"] == [
        ("AGB akzeptieren", 0), ("Datenschutz Newsletter", 1), ("Ohne Formular", None),
        ("Ausserhalb, zum Checkout", 0), ("Rolle ohne Formular", None)]
    buy = next(r for r in rows if r["text"] == "JETZT KAUFEN")
    assert buy["form"] == 0
    controls = [{"text": r["text"], "_form": r["form"]} for r in rows if r["role"] == "checkbox"]
    assert [c["text"] for c in boxes.scoped(controls, {"_form": buy["form"]})] == [
        "AGB akzeptieren", "Ohne Formular", "Ausserhalb, zum Checkout", "Rolle ohne Formular"]


def test_a_wrapped_label_whose_first_line_is_the_agb_link_is_ticked_at_the_tested_point_and_the_link_is_not_followed(page):
    """The box's centre is on the second line (free), the first line's centre is the link: the click goes where the aim
    tested, not to the first line's centre (which opened the AGB page)."""
    arr, rows = _listed(page, REVIEW_WRAP)
    assert rows[0]["role"] == "checkbox" and rows[0]["required"] is True
    el = page("Runtime.callFunctionOn", objectId=arr, functionDeclaration="function(i){return this[i]}",
              arguments=[{"value": 0}])["result"]["objectId"]
    tabs = _pages(page)
    assert page("Runtime.callFunctionOn", objectId=el, functionDeclaration=surface._HIT,
                returnByValue=True)["result"]["value"] is True
    quad = page("DOM.getContentQuads", objectId=el)["quads"][0]
    first = sum(quad[0::2]) / 4, sum(quad[1::2]) / 4
    on_link = page("Runtime.evaluate", expression=f"document.elementFromPoint({first[0]}, {first[1]}).closest('a') !== null"
                   )["result"]["value"]
    assert on_link is True  # the page's shape: the first line's centre is the link
    x, y = asyncio.run(point.aim_point(_Page(page), "page", el))
    assert (x, y) != first
    for kind in ("mousePressed", "mouseReleased"):
        page("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=1)
    assert [r.get("checked") for r in _rows(page, arr) if r["role"] == "checkbox"] == [True]
    assert page("Runtime.evaluate", expression="location.hash")["result"]["value"] == ""
    assert _pages(page) == tabs


# A Pay button in a child frame of the same process (a same-site card frame, or a form nested in a provider's frame):
# the frame sits 300 px right and 200 px down; a link of the top page covers the frame-local point of the button.
REVIEW_FRAME = """<!doctype html><meta charset="utf-8"><title>Bestellung prüfen</title>
<style>body{margin:0} iframe{position:absolute;left:300px;top:200px;width:300px;height:150px;border:0}
a{position:absolute;left:0;top:0;width:290px;height:190px;display:block}</style>
<a href="#oben" onclick="document.title='TOP LINK'; return false">oben</a>
<iframe srcdoc="<body style='margin:0'><button style='margin:40px 60px;width:120px;height:30px'
  onclick='parent.document.title=&quot;PAY&quot;'>Pay 22,66 EUR</button>"></iframe>
<button>JETZT KAUFEN</button>"""


def test_a_pay_button_in_a_same_process_child_frame_is_clicked_where_it_is_on_the_page(page):
    """The aim tests a point in the frame's own viewport; the click is sent in the page's: aim_point moves the point by
    the frame's offset (on 8d6b1a9's off-centre path and adc4eaa's every path the click hit the top page's link)."""
    _listed(page, REVIEW_FRAME)
    wait_until(lambda: page("Runtime.evaluate", expression="!!document.querySelector('iframe').contentDocument"
                            ".querySelector('button')")["result"]["value"], timeout=30)
    el = page("Runtime.evaluate", expression="document.querySelector('iframe').contentDocument"
              ".querySelector('button')")["result"]["objectId"]
    x, y = asyncio.run(point.aim_point(_Page(page), "page", el))
    assert (round(x), round(y)) == (300 + 60 + 60, 200 + 40 + 15)  # the button's centre on the page
    for kind in ("mousePressed", "mouseReleased"):
        page("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=1)
    assert page("Runtime.evaluate", expression="document.title")["result"]["value"] == "PAY"


# The same frame scaled to half (the origin at its corner): the button's frame-local centre (120, 55) is at (360, 227.5)
# on the page; a fixed link of the top page covers the frame's right half.
REVIEW_SCALED = REVIEW_FRAME.replace("border:0}", "border:0;transform:scale(.5);transform-origin:0 0}").replace(
    "a{position:absolute;left:0;top:0;width:290px;height:190px;display:block}", "a{position:absolute;left:0;top:0;width:1px;height:1px}")


def _frame_button(page, html):
    _listed(page, html)
    wait_until(lambda: page("Runtime.evaluate", expression="!!document.querySelector('iframe').contentDocument"
                            ".querySelector('button')")["result"]["value"], timeout=30)
    return page("Runtime.evaluate", expression="document.querySelector('iframe').contentDocument"
                ".querySelector('button')")["result"]["objectId"]


def test_a_pay_button_in_a_scaled_same_process_frame_is_clicked_where_the_frame_puts_it(page):
    """J-4297: the aim point is mapped through the frame's scale, not only its offset (the click went to (420, 255), outside
    the scaled button, instead of its centre)."""
    el = _frame_button(page, REVIEW_SCALED)
    x, y = asyncio.run(point.aim_point(_Page(page), "page", el))
    assert (round(x), round(y)) == (360, 228)
    for kind in ("mousePressed", "mouseReleased"):
        page("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=1)
    assert page("Runtime.evaluate", expression="document.title")["result"]["value"] == "PAY"


def test_a_top_page_element_over_the_frame_point_of_a_pay_button_refuses_the_aim(page):
    """J-4297: the frame's own hit test passes (the button is at its centre in the frame), but a top-page element covers
    that point on the page: nothing may be pressed there."""
    covered = REVIEW_FRAME.replace("a{position:absolute;left:0;top:0;width:290px;height:190px;display:block}",
                                   "a{position:absolute;left:340px;top:200px;width:200px;height:150px;display:block;z-index:5}")
    el = _frame_button(page, covered)
    with pytest.raises(point.Covered):
        asyncio.run(point.aim_point(_Page(page), "page", el))


# 200 hidden checkboxes, each listed through its shown label, in front of Buy (a facet list, a consent wall).
REVIEW_CROWDED = """<!doctype html><meta charset="utf-8"><title>Bestellung prüfen</title><form onsubmit="return false"><script>
for (let i = 0; i < 200; i++) document.write(`<input type=checkbox id=c${i} style="opacity:0;position:absolute;left:-9999px">
<label for=c${i}>Option ${i}</label> `);</script><button type="submit">JETZT KAUFEN</button></form>"""


def test_checkbox_rows_never_push_buy_out_of_the_listing(page):
    """J-4249: hidden checkboxes listed through their labels counted toward the top document's 150 controls, so 150 of them
    in front of Buy left Buy unlisted; boxes have a cap of their own."""
    _arr, rows = _listed(page, REVIEW_CROWDED)
    assert [r["text"] for r in rows if r["role"] == "button"] == ["JETZT KAUFEN"]
    assert len([r for r in rows if r["role"] == "checkbox"]) == surface._MAX_TOP_CONTROLS


# J-4288: a Buy in no form beside a footer newsletter form with a required box; a Buy that names a form id the page
# does not have (the browser gives it no form, whatever it sits in); a role=checkbox inside a form (its ancestor form).
REVIEW_FORMLESS = """<!doctype html><meta charset="utf-8"><title>Bestellung prüfen</title>
<label><input type="checkbox" required> AGB akzeptieren</label>
<button type="button">JETZT KAUFEN</button>
<form onsubmit="return false"><label><input type="checkbox" required> Newsletter Datenschutz</label>
<button type="submit">Anmelden</button>
<button type="submit" form="missing-id">Gutschein kaufen</button>
<div role="checkbox" aria-checked="false" aria-required="true" tabindex="0" style="width:16px;height:16px"
  aria-label="Rolle im Formular"></div></form>"""


def test_a_buy_in_no_form_keeps_every_box_of_the_page(page):
    _arr, rows = _listed(page, REVIEW_FORMLESS)
    assert [(r["text"], r["form"]) for r in rows if r["role"] != "link"] == [
        ("AGB akzeptieren", None), ("JETZT KAUFEN", None), ("Newsletter Datenschutz", 0), ("Anmelden", 0),
        ("Gutschein kaufen", None),  # form="missing-id": no form owner, though it sits in the form (el.form is null)
        ("Rolle im Formular", 0)]  # a role control has no .form: its ancestor form
    buy = next(r for r in rows if r["text"] == "JETZT KAUFEN")
    controls = [{"text": r["text"], "_form": r["form"]} for r in rows if r["role"] == "checkbox"]
    assert [c["text"] for c in boxes.scoped(controls, {"_form": buy["form"]})] == [
        "AGB akzeptieren", "Newsletter Datenschutz", "Rolle im Formular"]


# J-4251: a label that holds a text field is dropped from the caption, and the box is then no terms box whatever its other
# sources say; a description is part of the caption.
REVIEW_DROPPED = """<!doctype html><meta charset="utf-8"><title>Bestellung prüfen</title><form onsubmit="return false">
<p><input type="checkbox" id="c1" aria-labelledby="t f"><span id="t">AGB akzeptieren</span>
  <span id="f">Gutschein <input type="text"></span></p>
<p><input type="checkbox" id="c2" aria-describedby="hint"><label for="c2">AGB akzeptieren</label>
  <span id="hint">und Newsletter erhalten</span></p>
<p><input type="checkbox" id="c3"><label for="c3">AGB akzeptieren</label></p>
<button type="submit">JETZT KAUFEN</button></form>"""


def test_a_box_with_a_dropped_naming_source_is_never_a_terms_box_and_a_description_counts(page):
    _arr, rows = _listed(page, REVIEW_DROPPED)
    got = [(r["text"], r["dropped"]) for r in rows if r["role"] == "checkbox"]
    assert got == [("AGB akzeptieren", True), ("AGB akzeptieren und Newsletter erhalten", False),
                   ("AGB akzeptieren", False)]
    assert [boxes.terms_box(t) and not d for t, d in got] == [False, False, True]
