"""Real headless Chromium: payment_controls' page scripts on a synthetic German order review (checkout-consent).

HERMES_E2E_BROWSER=1 scripts/run_tests.sh -m integration this file.
The lister and describer run in an isolated world as in production; the page is a data: URL, no network.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

from tests.waiting import wait_until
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


def test_the_review_lists_each_box_with_its_label_and_state(page):
    page("Page.enable")
    page("Page.navigate", url="data:text/html;charset=utf-8," + urllib.parse.quote(REVIEW))
    wait_until(lambda: page("Runtime.evaluate", expression="document.readyState")["result"]["value"] == "complete"
               and page("Runtime.evaluate", expression="!!document.querySelector('button')")["result"]["value"],
               timeout=30)
    frame = page("Page.getFrameTree")["frameTree"]["frame"]["id"]
    ctx = page("Page.createIsolatedWorld", frameId=frame, worldName="hermes-payment-controls")["executionContextId"]
    arr = page("Runtime.evaluate", expression=surface._TOP_LISTER, contextId=ctx)["result"]["objectId"]
    rows = page("Runtime.callFunctionOn", objectId=arr, functionDeclaration=surface._DESCRIBE,
                returnByValue=True)["result"]["value"]
    assert [(r["role"], r["text"], r.get("checked"), r.get("required")) for r in rows] == [
        ("checkbox", "Ich akzeptiere die AGB und die Widerrufsbelehrung.", False, True),
        ("link", "AGB", None, None), ("link", "Widerrufsbelehrung", None, None),
        ("checkbox", "Newsletter abonnieren", False, False),
        ("checkbox", "Datenschutz gelesen", True, True),
        ("checkbox", "Als Geschenk verpacken", False, False),
        ("checkbox", "", False, False),  # its label holds a text field: no caption, never the field's value
        ("button", "JETZT KAUFEN", None, None)]
    assert "SECRET-CODE" not in json.dumps(rows)
