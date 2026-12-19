"""The reason a CDP action of the payment surface failed, as its log line names it (split from
``browser_payment_surface``, which is at its line cap)."""

from __future__ import annotations

import re


def _cdp_reason(exc: BaseException) -> str:
    """The ``message`` of a CDP error reply (Chromium's own phrase, e.g. "No node found at given location"; at most 100
    characters, digit runs masked), else "": the log line names why an action failed, never page or card text."""
    found = re.search(r"'message': '([^']{0,100})", str(exc)) if str(exc).startswith("CDP error on id=") else None
    return re.sub(r"\d{3,}", "#", found.group(1)) if found else ""
