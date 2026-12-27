"""A Firecrawl redirect is re-gated by the shared extract dispatch, not by the provider.

Firecrawl reports the requested URL as ``sourceURL`` (REST) / ``source_url`` (v4 SDK ``model_dump``, used
by the direct-key and Tool Gateway paths) and the post-redirect URL as ``url``. ``web_tools_extract`` re-checks
that URL against the website policy and the SSRF guard, so a public redirector cannot return a blocklisted,
private or unresolvable page.
"""

import asyncio
import json
import socket

import pytest

from plugins.web.firecrawl import provider as firecrawl_provider
from tools import web_tools, web_tools_extract, website_policy
from utils import url_safety

REQUESTED = "https://redirector.example/go"


class _SdkDocument:
    """Stand-in for firecrawl v4 ``Document``: ``_to_plain_object`` reads it via ``model_dump``."""

    def __init__(self, final_url: str):
        self._final_url = final_url

    def model_dump(self):
        return {
            "markdown": "# landed",
            "metadata": {"title": "Landed", "url": self._final_url, "source_url": REQUESTED, "status_code": 200},
        }


def _rest_payload(final_url: str, status: int = 200) -> dict:
    return {"success": True, "data": {"markdown": "# landed", "metadata": {"title": "Landed", "url": final_url, "sourceURL": REQUESTED, "statusCode": status}}}


SHAPES = {"sdk": _SdkDocument, "rest": _rest_payload}


@pytest.fixture
def scrape(monkeypatch, tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(json.dumps({"security": {"website_blocklist": {"enabled": True, "domains": ["blocked.example"]}}}))
    real_check = website_policy.check_website_access
    monkeypatch.setattr(website_policy, "check_website_access", lambda url: real_check(url, config_path=config))
    monkeypatch.setattr(firecrawl_provider, "check_website_access", website_policy.check_website_access)
    monkeypatch.setattr(firecrawl_provider, "_use_keyless_ring", lambda _capability: False)
    monkeypatch.setattr("tools.web_tools_extract._extract_timeout_seconds", lambda: 0)
    monkeypatch.setattr("tools.web_result_cache.extract_cache_put", lambda *_a, **_k: False)

    def _run(shape: str, final_url: str, *, status: int = 200, also: tuple[str, ...] = ()) -> dict:
        class _Client:
            def scrape(self, url, **_kwargs):
                if status != 200:
                    return _rest_payload(final_url, status)
                return SHAPES[shape](final_url)

        monkeypatch.setattr(firecrawl_provider, "_get_firecrawl_client", lambda _capability=None: _Client())
        provider = firecrawl_provider.FirecrawlWebSearchProvider()
        return asyncio.run(web_tools_extract._dispatch_extract(provider, [REQUESTED, *also], "markdown"))[0]

    return _run


@pytest.fixture
def public_dns(monkeypatch):
    async def public(_url):
        return None

    monkeypatch.setattr(url_safety, "async_url_block_reason", public)


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_redirect_to_blocklisted_host_is_refused(scrape, public_dns, shape):
    entry = scrape(shape, "https://blocked.example/page")

    assert entry["url"] == "https://blocked.example/page"
    assert entry["content"] == ""
    assert entry["blocked_by_policy"]["host"] == "blocked.example"


@pytest.mark.parametrize("shape", sorted(SHAPES))
def test_allowed_redirect_keeps_content_and_requested_url_for_the_cache(scrape, public_dns, shape):
    entry = scrape(shape, "https://allowed.example/page")

    assert not entry.get("error")
    assert entry["url"] == "https://allowed.example/page"
    assert entry["content"] == "# landed"
    # web_tools_extract files a redirected page under metadata.sourceURL (the requested URL).
    assert entry["metadata"]["sourceURL"] == REQUESTED


@pytest.mark.parametrize("status", [200, 404])
def test_a_redirect_answering_an_error_status_is_still_gated(scrape, public_dns, status):
    """Firecrawl keeps the error page body in ``content``, so an entry with ``error`` needs the gate too."""
    entry = scrape("rest", "https://blocked.example/page", status=status)

    assert entry["content"] == ""
    assert entry["blocked_by_policy"]["host"] == "blocked.example"


@pytest.mark.parametrize("reported", [REQUESTED, None, "https://blocked.example/page"])
def test_redirect_onto_a_blocked_url_that_was_also_requested_is_refused(scrape, public_dns, monkeypatch, reported):
    """Whatever the vendor reports as ``sourceURL``, the gate compares with the URL we asked for."""
    payload = _rest_payload("https://blocked.example/page")
    payload["data"]["metadata"]["sourceURL"] = reported
    monkeypatch.setitem(SHAPES, "rest", lambda _final_url: payload)
    entry = scrape("rest", "https://blocked.example/page", also=("https://blocked.example/page",))

    assert entry["content"] == ""
    assert entry["blocked_by_policy"]["host"] == "blocked.example"


@pytest.mark.parametrize(("host", "refusal"), [
    ("internal.example", f"Blocked: {url_safety.BLOCKED_URL_REASON}"),
    ("nonexistent.example", "Blocked: DNS resolution failed for nonexistent.example"),
])
def test_web_extract_tool_refuses_a_firecrawl_redirect_with_its_own_reason(scrape, monkeypatch, host, refusal):
    """Only DNS is stubbed: the requested URL passes the tool's own gate, the redirect target does not."""
    addresses = {"redirector.example": "93.184.216.34", "internal.example": "10.0.0.5"}

    def resolve(name, *_args, **_kwargs):
        if name not in addresses:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addresses[name], 0))]

    monkeypatch.setattr(url_safety, "_getaddrinfo", resolve)
    for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(web_tools, "_get_extract_backend", lambda: "firecrawl")
    scrape("rest", f"https://{host}/page")  # installs the client that redirects there

    [entry] = json.loads(asyncio.run(web_tools.web_extract_tool([REQUESTED])))["results"]

    assert entry["url"] == f"https://{host}/page"
    assert entry["content"] == ""
    assert entry["error"].startswith(refusal)
    assert ("private or internal address" in entry["error"]) is (host == "internal.example")


def test_keyless_extract_reports_the_redirect_target_for_the_shared_gate(monkeypatch, tmp_path):
    """The keyless REST path must surface ``metadata.url`` too: reporting the requested URL hid the
    redirect target from the dispatch-level re-gate, so a blocklisted landing page was returned."""
    from plugins.web import keyless_mcp
    from tools import web_tools_extract

    monkeypatch.setattr(firecrawl_provider._KeylessFirecrawlClient, "scrape",
                        lambda self, **_kw: _rest_payload("https://blocked.example/page"))
    entry = keyless_mcp.firecrawl_extract_keyless([REQUESTED])[0]
    assert entry["url"] == "https://blocked.example/page"
    assert entry["metadata"]["sourceURL"] == REQUESTED  # the cache still keys it by the requested URL

    config = tmp_path / "config.yaml"
    config.write_text(json.dumps({"security": {"website_blocklist": {"enabled": True, "domains": ["blocked.example"]}}}))
    real_check = website_policy.check_website_access
    monkeypatch.setattr(website_policy, "check_website_access", lambda url: real_check(url, config_path=config))
    gated = asyncio.run(web_tools_extract._gate_final_urls([entry], {REQUESTED}))[0]
    assert gated["content"] == "" and gated["blocked_by_policy"]["host"] == "blocked.example"
