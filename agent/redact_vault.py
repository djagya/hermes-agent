"""Vault-value redaction registry (profile-scoped, bounded), re-exported by :mod:`agent.redact`.

Exact secret values that transited a server-side vault fill (browser_vault). Generic credential-shaped
regexes cannot catch an arbitrary user password, so the fill path registers the exact bytes and every
browser_* tool result (including browser_cdp Runtime.evaluate passthrough) is scrubbed against them before
it can reach the model. Memory only: never persisted or logged. Keyed by profile home so a multiplex
gateway never scrubs profile B's output with profile A's passwords (which would also confirm to B that the
bytes exist), and bounded per profile: a fill-heavy session evicts its oldest entries rather than growing
forever.

dlz: the scrub depends on who reads the text (``audience``, :func:`redact_registered_vault_values`):

* ``model`` (the default: a tool result the model reads that it did not write) and ``browser`` (a browser
  tool result): a value made only of digits is never replaced where it matches. A placeholder on the one
  run that equals it would answer "is it 4711?" for a model that prints candidates, so while a pure-digit
  value of length L masks, EVERY digit run of exactly L digits is masked digit for digit (L >= 12, a card
  number: every run of L or more, spaced or dashed groups counted together), and the output is the same
  whatever the value is. A pure-digit login secret masks for ``LOGIN_MASK_S`` after its registration (a
  one-time code for its TTL), then leaves the length classes. A pure-digit value the model supplied itself
  is never registered (it knows it; masking it would answer "does my guess equal the PIN?"). No pure-digit
  value is ever masked where it matches, in any audience, at any age.
* ``browser`` only: a browser task that filled a customer PIN the site keeps (:func:`mask_browser_task_digits`)
  masks every digit run of that length outside a currency amount (the released card window's rule) in its own
  browser results until :func:`forget_browser_task` (``cleanup_browser``; a restart empties it). A browser result
  declares its task (:func:`for_browser_task`, the browser tools' registry handlers); one that declares none is
  masked by every such task of the profile. Until that cleanup, and for every task of the profile for
  ``LOGIN_MASK_S`` after the fill, screenshots come back without the image (:func:`browser_task_holds_pin`).
* ``log`` (log files, not model-visible): every non-digit value is replaced exactly; a pure-digit value is
  length-masked during its window and then not scrubbed at all (an exact scrub of a PIN would let logs answer
  "is it 4711?"); the card windows still mask by length.
* ``authored`` (persisted text the model wrote: tool-call arguments): only values with a non-digit
  character, so the JSON stays valid and a reload marks nothing.

Values with a non-digit character are replaced exactly for every audience. Card values live in payment
windows (:func:`register_card_window`, lengths and holder only, never the values). The digit classes mask
for ``model``, ``browser`` and ``log``; the holder name only for ``browser`` and ``log`` (where text from the payment slot can be; the holder is usually the owner, and a model, authored
or other output that names them is not card data). Windows are fenced by a per-window
generation: a claim or an open gives it a new value from one process-wide counter (never reused, even after a
window-less key's counter is forgotten), and a release that observed another generation changes nothing.
A confirmed lock release keeps the window for browser and log output only (the page may still show card
text); the window goes when the slot's mark is cleared. dlz: a released window masks a
browser result only when that result is the slot's own (:func:`browser_result_slot`: browser_exec declares the slot
its call ran on), and there a currency amount (``327,65``, ``€ 149``, ``12.50 EUR``) is not masked by the CVC length:
totals on the merchant page stay readable. A browser result that declares no slot is masked by every released window
of the profile, as before. dlz: a released window masks log output only where it is the payment
stack's own (:func:`log_source`: a browser or payment logger, text written inside a browser tool call, or text written
while a window was still held); every other log line (cron, gateway, alerts) reads as the model's output does after the
release. The gateway's stdout/stderr log keeps every window's masking. An open whose fill stopped before
its first write is taken back (:func:`withdraw_card_window`): the card never left the process, so the window is as it
was before.
"""

import contextlib
import contextvars
import functools
import itertools
import json
import re
import threading
import time

_VAULT_REDACTION_MAX_PER_PROFILE = 64
_VAULT_REDACTION_VALUES: dict = {}  # profile home → ordered {value: _Entry}
_CARD_WINDOWS: dict = {}  # profile home → ordered {window key: [digit lengths, holder words, released]}
_CARD_GENERATIONS: dict = {}  # profile home → {window key: generation}
_TASK_DIGITS: dict = {}  # profile home → {browser task: digit lengths its browser results mask (a customer PIN's)}
_PIN_SHOTS_UNTIL: dict = {}  # profile home → monotonic time until which no task's screenshots show a filled PIN
# profile home → {window key: (identity of its last open, generation that open reached, the window before it or None)}
_CARD_UNDO: dict = {}
_OPEN_IDS = itertools.count(1)  # process-global, never reused: a stale withdraw can never match a newer open
_GENERATION_VALUES = itertools.count(1)  # process-global, never reused: a dropped counter never returns an old value
_MAX_CARD_WINDOWS = 16
_MAX_GENERATIONS = 256
_VAULT_REDACTION_LOCK = threading.Lock()
REDACTED_VAULT_VALUE = "«redacted-vault-secret»"
CARD_PLACEHOLDER = "«redacted-card»"
LOGIN_MASK_S = 900.0  # a pure-digit login secret masks digit runs of its length for 15 minutes
AUDIENCES = ("model", "browser", "log", "authored")
HOLDER_AUDIENCES = ("browser", "log")  # the card holder's name is masked only here
_LONG = 12  # shortest card number: a pure-digit value this long also masks longer runs and spaced groups
_ALL_DIGITS = re.compile(r"\d+")
# Digit groups joined by single spaces, dots or dashes, matched whole (greedy): a run whose digits add up to a card
# number's length is masked, whatever the separators. A long decimal (a box-model coordinate) can be masked too
# while a card window is open: display only, it fails safe (a narrower rule leaked mixed-separator numbers).
_GROUPED = re.compile(r"(?<!\d)\d+(?:[ .-]\d+)+")  # lookbehind: linear on a long digit run
# dlz: the slot a browser result comes from (None: undeclared), and the currency amounts a released
# window leaves readable there: a decimal amount (two decimals after a comma or dot, thousands grouped), or digits
# next to a currency sign or ISO code.
_BROWSER_SLOT: contextvars.ContextVar = contextvars.ContextVar("hermes_browser_result_slot", default=None)
_BROWSER_TASK: contextvars.ContextVar = contextvars.ContextVar("hermes_browser_result_task", default=None)
# dlz: log text from the browser and payment stack, which a released window keeps masking
_BROWSER_LOG: contextvars.ContextVar = contextvars.ContextVar("hermes_browser_log", default=False)
_BROWSER_LOGGERS = ("tools.browser", "tools.payment", "browser.", "bots.desktop", "agent.browser", "agent.vault",
                    "gateway.payment", "plugins.browser", "hermes.cdp")
_CURRENCY = (r"(?:[€$£¥₹₣]|\b(?:EUR|USD|GBP|CHF|CAD|AUD|NZD|JPY|SEK|NOK|DKK|PLN|CZK|HUF|RON|BGN|TRY|SGD|HKD|"
             r"Fr|SFr)\b)")
_NUMBER = r"\d{1,3}(?:[.,'\u00a0\u202f ]\d{3})*"
_AMOUNT = re.compile(
    rf"(?<![\d.,]){_NUMBER}[.,]\d{{2}}(?![\d])"  # 327,65  1.234,56  149.00
    rf"|{_CURRENCY}\.?\s?{_NUMBER}(?:[.,](?:\d{{2}}|-{{1,2}}))?(?![\d])"  # € 149  CHF 12.50  Fr. 20.-
    rf"|(?<![\d.,]){_NUMBER}(?:[.,](?:\d{{2}}|-{{1,2}}))?\s?{_CURRENCY}")  # 149 €  12.50 EUR


class _Entry:
    """One registered value: permanent and expiring registrations kept apart (a TTL never shortens a
    permanent one), and how long a pure-digit value masks by length."""

    __slots__ = ("known", "mask_until", "permanent", "until")

    def __init__(self):
        self.permanent, self.until, self.mask_until, self.known = False, 0.0, 0.0, True

    def alive(self, now: float) -> bool:
        return self.permanent or self.until > now


def vault_scope() -> str:
    from hermes_constants import get_hermes_home
    return str(get_hermes_home())


def register_vault_redaction_value(value, *, known_to_model: bool = False, ttl_s: float | None = None,
                                   length_mask: bool = True) -> None:
    """Register an exact vault secret value for redaction.

    Called by the vault fill path BEFORE the injection happens, so no later browser tool result
    can echo the value back into model context. Also registers the form a text input normalizes
    it to (CR/LF stripped), since that is what the page holds. ``ttl_s`` (one-time codes) lets the value
    lapse after that many seconds; a permanent registration of the same bytes is kept regardless.
    A pure-digit value masks by length for ``LOGIN_MASK_S`` (or its TTL, if shorter); with
    ``length_mask=False`` (an identifier such as a numeric username) it is not scrubbed by any audience. A
    pure-digit ``known_to_model`` value (a code the model typed) is not registered at all.
    """
    if not isinstance(value, str) or not value:
        return
    normalized = value.replace("\r", "").replace("\n", "")
    if not normalized:
        return
    # a value that is digits once CR/LF and surrounding blanks are gone is a digit value: its raw forms are never
    # exact non-digit ones (a placeholder on "4711 " would answer "is it 4711?")
    forms = (normalized.strip(),) if _ALL_DIGITS.fullmatch(normalized.strip()) else (value, normalized)
    now = time.monotonic()
    with _VAULT_REDACTION_LOCK:
        bucket = _VAULT_REDACTION_VALUES.setdefault(vault_scope(), {})
        for v in dict.fromkeys(forms):
            digits = bool(_ALL_DIGITS.fullmatch(v))
            if not v or (digits and known_to_model):
                continue
            entry = bucket.pop(v, None) or _Entry()  # re-registering refreshes recency
            entry.known = entry.known and known_to_model
            if ttl_s is None:
                entry.permanent = True
            else:
                entry.until = max(entry.until, now + max(0.0, float(ttl_s)))
            if digits and length_mask:
                life = LOGIN_MASK_S if ttl_s is None else min(LOGIN_MASK_S, max(0.0, float(ttl_s)))
                entry.mask_until = max(entry.mask_until, now + life)
            bucket[v] = entry
        while len(bucket) > _VAULT_REDACTION_MAX_PER_PROFILE:  # model-typed values go first, then the oldest
            del bucket[next((v for v, e in bucket.items() if e.known), next(iter(bucket)))]


def _live(scope: str) -> dict:
    """Under the lock: forget this profile's lapsed values; the live ones."""
    now = time.monotonic()
    bucket = _VAULT_REDACTION_VALUES.get(scope) or {}
    for v in [v for v, e in bucket.items() if not e.alive(now)]:
        del bucket[v]
    return dict(bucket)


def vault_values(scope: str) -> tuple[str, ...]:
    """The live values the profile home *scope* replaces exactly, longest first (a substring never shadows its
    superstring). A pure-digit value is never one of them: a match would answer "is it 4711?"."""
    with _VAULT_REDACTION_LOCK:
        return tuple(sorted((v for v in _live(scope) if not _ALL_DIGITS.fullmatch(v)), key=len, reverse=True))


def clear_vault_redaction_values() -> None:
    """Drop the current profile's registered values and payment windows (profile teardown / explicit lock)."""
    with _VAULT_REDACTION_LOCK:
        _VAULT_REDACTION_VALUES.pop(vault_scope(), None)
        _CARD_WINDOWS.pop(vault_scope(), None)
        _CARD_UNDO.pop(vault_scope(), None)
        _TASK_DIGITS.pop(vault_scope(), None)
        _PIN_SHOTS_UNTIL.pop(vault_scope(), None)


def mask_browser_task_digits(task, length: int) -> None:
    """Browser ``task`` filled a customer PIN of ``length`` digits that the site keeps: its browser results mask every
    digit run of that length (outside a currency amount) until :func:`forget_browser_task`, and the profile's
    screenshots are withheld for ``LOGIN_MASK_S`` (:func:`browser_task_holds_pin`). The value is not kept."""
    with _VAULT_REDACTION_LOCK:
        _PIN_SHOTS_UNTIL[vault_scope()] = time.monotonic() + LOGIN_MASK_S
        tasks = _TASK_DIGITS.setdefault(vault_scope(), {})
        tasks[str(task or "default")] = tasks.get(str(task or "default"), frozenset()) | {int(length)}


def browser_task_holds_pin(task=None) -> bool:
    """Screenshots of browser ``task`` are withheld from the model (a page may show a PIN as pixels, which no text mask
    reaches): ``task`` filled a customer PIN (:func:`mask_browser_task_digits`) and has had no browser cleanup since, OR
    any task of this profile filled one within the last ``LOGIN_MASK_S`` (the headless per-turn cleanup ends a task's
    mask while the PIN may still be on the page, and the next turn is another task). ``task=None`` asks about any
    task (a capture that belongs to no browser task, such as the desktop's)."""
    with _VAULT_REDACTION_LOCK:
        scope = vault_scope()
        tasks = _TASK_DIGITS.get(scope) or {}
        return ((bool(tasks) if task is None else str(task) in tasks)
                or _PIN_SHOTS_UNTIL.get(scope, 0.0) > time.monotonic())


def forget_browser_task(task) -> None:
    """Browser ``task``'s sessions closed (``cleanup_browser``): its results no longer mask a PIN's length."""
    with _VAULT_REDACTION_LOCK:
        (_TASK_DIGITS.get(vault_scope()) or {}).pop(str(task or "default"), None)


def for_browser_task(handler):
    """A browser tool's registry handler whose results are scrubbed as its task's own (the ``task_id`` keyword,
    ``"default"`` without one, as ``cleanup_browser`` names it)."""
    @functools.wraps(handler)
    def run(args, **kw):
        token = _BROWSER_TASK.set(str(kw.get("task_id") or "default"))
        try:
            return handler(args, **kw)
        finally:
            _BROWSER_TASK.reset(token)
    return run


def _bump(scope: str, key: str) -> int:
    gens = _CARD_GENERATIONS.setdefault(scope, {})
    gens.pop(key, None)  # re-inserted last: recency
    gens[key] = next(_GENERATION_VALUES)  # drawn from one process-wide counter, so a forgotten key never repeats one
    windows = _CARD_WINDOWS.get(scope) or {}
    while len(gens) > _MAX_GENERATIONS:  # forget the oldest counter with no window (a new one is above every old one)
        stale = next((k for k in gens if k not in windows and k != key), None)
        if stale is None:
            break
        del gens[stale]
    return gens[key]


def bump_card_window(window: str) -> int:
    """A claim on ``window`` started: a release that observed an older generation must change nothing."""
    with _VAULT_REDACTION_LOCK:
        return _bump(vault_scope(), str(window or ""))


def card_window_generations() -> dict:
    """This profile's window generations, observed before a status read, a prune or a clear."""
    with _VAULT_REDACTION_LOCK:
        return dict(_CARD_GENERATIONS.get(vault_scope()) or {})


def card_window_keys(*, unreleased: bool = False) -> list:
    """This profile's payment windows; with ``unreleased`` only those no confirmed release narrowed yet."""
    with _VAULT_REDACTION_LOCK:
        return [k for k, w in (_CARD_WINDOWS.get(vault_scope()) or {}).items() if not (unreleased and w[2])]


class CardWindowGone(RuntimeError):
    """The payment window an open registered no longer exists: the fill must stop before it writes."""


def register_card_window(window: str, digits=(), words=()) -> int:
    """Open (or extend, reopening it for every output) the payment window ``window`` of this profile: the
    card's pure-digit values (number, CVC; only their lengths are kept) and its holder (scrubbed as a whole
    word, any case). Returns this open's identity: a process-global counter value, never reused, whatever
    happens to the window's generation counter meanwhile."""
    lengths = frozenset(len(d) for d in digits if isinstance(d, str) and _ALL_DIGITS.fullmatch(d))
    names = frozenset(w.strip() for w in words if isinstance(w, str) and w.strip())
    key = str(window or "")
    with _VAULT_REDACTION_LOCK:
        scope = vault_scope()
        windows = _CARD_WINDOWS.setdefault(scope, {})
        before = windows.pop(key, None)
        old = before or (frozenset(), frozenset(), False)
        windows[key] = (old[0] | lengths, old[1] | names, False)
        undo = _CARD_UNDO.setdefault(scope, {})
        while len(windows) > _MAX_CARD_WINDOWS:
            undo.pop(next(iter(windows)), None)
            del windows[next(iter(windows))]
        opened = next(_OPEN_IDS)
        undo[key] = (opened, _bump(scope, key), before)
        return opened


def withdraw_card_window(window: str, opened: int) -> bool:
    """Take back the open that returned the identity ``opened``: its fill stopped before any card value was
    written, so the window is put back as it was before that open (gone if there was none; a release
    confirmed meanwhile is kept). Not a release: refused (window kept) once a claim or another open moved
    the generation, for any open but the window's last one, and for an identity that is not the window's
    current open. Whether it was taken back."""
    key = str(window or "")
    with _VAULT_REDACTION_LOCK:
        scope = vault_scope()
        windows, undo = _CARD_WINDOWS.get(scope) or {}, _CARD_UNDO.get(scope) or {}
        entry = undo.get(key)
        if entry is None or entry[0] != opened or key not in windows:
            return False
        if (_CARD_GENERATIONS.get(scope) or {}).get(key, 0) != entry[1]:
            return False
        del undo[key]
        before = entry[2]
        if before is None:
            del windows[key]
        else:
            windows[key] = (before[0], before[1], before[2] or windows[key][2])
        return True


def seal_card_window(window: str, opened: int) -> None:
    """The fill that made open ``opened`` of ``window`` starts writing: that open can no longer be taken back
    (:func:`withdraw_card_window` refuses it, whoever asks). Only control's unlock or a mark clear ends it.
    Fails closed: raises :class:`CardWindowGone` when the window or this open's undo entry is gone (a mark
    clear, an eviction, a newer open of the same window) or the window was already narrowed by a confirmed
    release (its released flag is set: the card would be written under a window that no longer masks it for
    the model), so the fill stops before it writes."""
    key = str(window or "")
    with _VAULT_REDACTION_LOCK:
        scope = vault_scope()
        undo = _CARD_UNDO.get(scope) or {}
        window = (_CARD_WINDOWS.get(scope) or {}).get(key)  # ty: ignore[invalid-assignment]
        if window is None or window[2] or key not in undo or undo[key][0] != opened:
            raise CardWindowGone(key)
        del undo[key]


def release_card_window(window: str, observed: int | None = None, *, keep_for_browser: bool = False) -> bool:
    """Close this profile's payment window ``window``; with ``keep_for_browser`` (a confirmed lock release)
    it keeps masking browser tool results only. ``observed`` is the generation the caller saw before it
    decided: a newer claim or open since then refuses the release. Whether the release was accepted."""
    key = str(window or "")
    with _VAULT_REDACTION_LOCK:
        scope = vault_scope()
        if observed is not None and (_CARD_GENERATIONS.get(scope) or {}).get(key, 0) != observed:
            return False
        windows = _CARD_WINDOWS.get(scope) or {}
        if key in windows and keep_for_browser:
            windows[key] = (windows[key][0], windows[key][1], True)
        else:
            windows.pop(key, None)
            (_CARD_UNDO.get(scope) or {}).pop(key, None)
        return True


@contextlib.contextmanager
def browser_result_slot(slot):
    """dlz: the browser result scrubbed inside is ``slot``'s own (``""``: a browser call with no slot
    route). A released payment window then masks it only when it is that slot's window (a slot-less supervisor's
    window: a result with no slot)."""
    token = _BROWSER_SLOT.set(str(slot or ""))
    try:
        yield
    finally:
        _BROWSER_SLOT.reset(token)


def in_browser_call() -> bool:
    """Whether this thread is inside a browser tool call (:func:`for_browser_task`, :func:`browser_result_slot`)."""
    return _BROWSER_TASK.get() is not None or _BROWSER_SLOT.get() is not None


def payment_log_now() -> bool:
    """dlz: whether a log line written now is kept under a released window's masking: it is written inside a
    browser tool call, or while a payment window of any profile is held (not released), so a line written during the
    fill stays masked when the release lands before a queued handler formats it. The log record factory stamps it on
    each record when it is created (queued file handlers format on another thread, later)."""
    if in_browser_call():
        return True
    # never wait: the line may be logged by a thread that already holds the lock (a finalizer run by the garbage
    # collector inside a scrub); a busy lock counts as held, which masks more
    if not _VAULT_REDACTION_LOCK.acquire(blocking=False):
        return True
    try:
        return any(not w[2] for windows in _CARD_WINDOWS.values() for w in windows.values())
    finally:
        _VAULT_REDACTION_LOCK.release()


@contextlib.contextmanager
def log_source(logger_name, payment: bool = False):
    """dlz: the log text scrubbed inside was written by logger ``logger_name`` (``payment``: stamped on its
    record by :func:`payment_log_now`). A released payment window masks it only when that logger is the browser and
    payment stack's (``_BROWSER_LOGGERS``, package prefix ignored) or ``payment`` is set."""
    from hermes_logging import canonical_logger_name

    token = _BROWSER_LOG.set(bool(payment)
                             or canonical_logger_name(str(logger_name or "")).startswith(_BROWSER_LOGGERS))
    try:
        yield
    finally:
        _BROWSER_LOG.reset(token)


def _released_applies(key: str, audience: str) -> bool:
    """Whether a released window ``key`` still masks this output: log output from the browser and payment stack
    (its logger, or written inside a browser tool call); a browser result when it declares no slot (as
    before), or is that slot's own."""
    if audience == "log":
        return _BROWSER_LOG.get() or in_browser_call()
    if audience != "browser":
        return False
    slot = _BROWSER_SLOT.get()
    if slot is None:
        return True
    return key == slot or (slot == "" and key.startswith("supervisor:"))


def _amount_spans(text: str) -> list:
    return [m.span() for m in _AMOUNT.finditer(text)]


def _mask_runs(text: str, exact: set, at_least: int, released: set = frozenset()) -> str:  # ty: ignore[invalid-parameter-default]
    """Mask digit runs of an ``exact`` length, card-number-long runs and groups (``at_least``), and runs of a
    ``released`` length outside a currency amount. Masking keeps every position (one dot per digit)."""
    def dots(m):
        return re.sub(r"\d", "•", m.group(0))

    def grouped(m):
        return dots(m) if sum(map(len, _ALL_DIGITS.findall(m.group(0)))) >= at_least else m.group(0)

    spans = _amount_spans(text) if released - exact else []

    def in_amount(m):
        return any(a <= m.start() and m.end() <= b for a, b in spans)

    def run(m):
        n = len(m.group(0))
        if n in exact or 0 < at_least <= n:
            return dots(m)
        return dots(m) if n in released and not in_amount(m) else m.group(0)

    if at_least:
        text = _GROUPED.sub(grouped, text)
    return _ALL_DIGITS.sub(run, text)


def redact_registered_vault_values(text: str, *, nondigit_only: bool = False, audience: str = "model") -> str:
    """Scrub of the profile's registered vault values for ``audience`` (module docstring; an unknown one is
    ``model``). ``nondigit_only`` skips everything digit-only (the dialog pre-mask pass, which masks digits
    itself)."""
    if not isinstance(text, str) or not text:
        return text
    if audience == "none":  # a caller that scrubbed the vault values leaf by leaf and wants only the rest
        return text
    audience = audience if audience in AUDIENCES else "model"
    scope, now = vault_scope(), time.monotonic()
    with _VAULT_REDACTION_LOCK:
        bucket = _live(scope)
        windows = [w for key, w in (_CARD_WINDOWS.get(scope) or {}).items()
                   if not w[2] or _released_applies(key, audience)]
        tasks, task = _TASK_DIGITS.get(scope) or {}, _BROWSER_TASK.get()
        pin_lengths = (frozenset().union(*tasks.values()) if task is None else tasks.get(task, frozenset())
                       ) if audience == "browser" else frozenset()
    for value in vault_values(scope):
        if value in text:
            text = text.replace(value, REDACTED_VAULT_VALUE)
    holders = {n for _d, names, _r in windows for n in names} if audience in HOLDER_AUDIENCES else ()
    for name in sorted(holders, key=len, reverse=True):
        text = re.sub(rf"(?<!\w){re.escape(name)}(?!\w)", CARD_PLACEHOLDER, text, flags=re.IGNORECASE)
    if nondigit_only or audience == "authored":
        return text
    declared = _BROWSER_SLOT.get() is not None  # a result that declares no slot keeps the full masking
    lengths = {n for digit_lengths, _names, released in windows if not released or audience == "log" or not declared
               for n in digit_lengths}
    lengths |= {len(v) for v, e in bucket.items() if e.mask_until > now and _ALL_DIGITS.fullmatch(v)}
    # dlz: a released window in a browser result: its CVC length spares currency amounts
    narrowed = {n for digit_lengths, _names, released in windows if released and audience != "log" and declared
                for n in digit_lengths} | pin_lengths  # a PIN-filling task's browser results: the same rule
    lengths_all = lengths | narrowed
    if lengths_all:
        short = {n for n in lengths if n < _LONG}
        text = _mask_runs(text, short, min((n for n in lengths_all if n >= _LONG), default=0),
                          {n for n in narrowed if n < _LONG} - short)
    return text


# An authenticator setup link in any spelling: plain, URL-encoded (a QR image URL carries ``otpauth%3A%2F%2F...``),
# double-encoded, JSON-escaped (``otpauth:\/\/``), HTML-entity (``otpauth&#58;//``, ``&#x3a;``, ``&colon;``): the word
# and all that follows it. Only when a colon (in any of those spellings) follows: ``from "otpauth"`` stays.
_OTPAUTH_RE = re.compile(r"otpauth(?=:|%3A|%253A|&#0*58;?|&#x0*3a;?|&colon;|\\:|\\u003a)\S*", re.IGNORECASE)
# The seed of a link whose label has a space (``otpauth://totp/ACME Co:jane?secret=...``, cut by the ``\S*`` above).
_OTP_SECRET_RE = re.compile(r"(secret(?:=|%3D|%253D|&#0*61;?|&#x0*3d;?|&equals;|\\u003d))[A-Z2-7]{16,}", re.IGNORECASE)


def redact_authenticator_links(text: str) -> str:
    """An authenticator setup link carries the seed: never shown, registered or not."""
    lowered = text.lower()
    if "otpauth" in lowered:
        text = _OTPAUTH_RE.sub("otpauth://[REDACTED]", text)
    return _OTP_SECRET_RE.sub(r"\1[REDACTED]", text) if "secret" in lowered else text


_JSON_MAX_DEPTH = 200


def redact_number(value, audience: str = "model"):
    """A number leaf of parsed data (``value: 4711``): masked by length like text, and then returned as the
    mask string, never as the number."""
    masked = redact_registered_vault_values(str(value), audience=audience)
    return value if masked == str(value) else masked


def _scrub_json(value, audience: str, depth: int = 0):
    if depth >= _JSON_MAX_DEPTH:
        return "[redacted: nested too deep]"
    if isinstance(value, str):
        return redact_registered_vault_values(value, audience=audience)
    if isinstance(value, (int, float)) and not isinstance(value, bool):  # a number is data too: masked as a string
        return redact_number(value, audience)
    if isinstance(value, list):
        return [_scrub_json(v, audience, depth + 1) for v in value]
    if isinstance(value, dict):
        return {(_scrub_json(k, audience, depth + 1) if isinstance(k, str) else k): _scrub_json(v, audience, depth + 1)
                for k, v in value.items()}
    return value


class _DuplicateKey(ValueError):
    pass


def _unique_pairs(pairs: list) -> dict:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise _DuplicateKey("duplicate JSON key")
    return dict(pairs)


def redact_json_text(text: str, audience: str = "model", then=None) -> str:
    """Vault scrub of serialized JSON that stays valid JSON: string leaves and keys are scrubbed one by one
    (a registered ``true``, a trailing backslash or a masked-length number cannot break the syntax). Text that
    does not parse gets the plain text scrub. ``then`` (optional) is applied last to the serialized text, for
    a caller's own generic pass (use ``vault="none"`` there: the vault values are already done)."""
    if not isinstance(text, str) or not text:
        return text
    try:
        parsed = json.loads(text, object_pairs_hook=_unique_pairs)
    except _DuplicateKey:  # parsing would keep only the last value: re-serialize with every value scrubbed
        out = json.dumps(_scrub_json(json.loads(text), audience), ensure_ascii=False)
    except (ValueError, RecursionError):
        out = redact_registered_vault_values(text, audience=audience)
    else:
        scrubbed = _scrub_json(parsed, audience)
        out = text if scrubbed == parsed else json.dumps(scrubbed, ensure_ascii=False)
    return then(out) if then else out


# A one-time code the model supplies to ``browser_vault``: any argument name that ends like one (``code``, ``passcode``,
# ``sms_code``, ``totp``), but not a postcode or a country code; and a text that gives such a name a value.
_OTP_NAME = (r"\w*(?:" + "".join(rf"(?<!{word})(?<!{word}[ _-])" for word in ("post", "postal", "zip", "country"))
             + r"code|otp|one[\W_]?time[\W_]?password)")
_OTP_KEY = re.compile(_OTP_NAME)
_SUPPLIED_OTP = re.compile(rf"""(?<!\w){_OTP_NAME}[\\"'\s]*[:=<>]\W*\w""", re.IGNORECASE)
_JSON_ESCAPE = re.compile(r"(?<!\\)\\+(?:u([0-9a-fA-F]{4})|[nrt])")


def _plain(text: object) -> str:
    return _JSON_ESCAPE.sub(lambda m: chr(int(m[1], 16)) if m[1] else "\n", str(text))


def _squash(name: object) -> str:
    """A name without what models vary in it: case and separators."""
    return re.sub(r"[\W_]+", "", _plain(name)).lower()


def _is_otp_key(name: object) -> bool:
    return _OTP_KEY.fullmatch(_squash(name)) is not None


_VAULT_NAME = "browservault"
# The name itself, then with one typo: a letter missing, wrong or added, or two swapped.
_VAULT_NAMES = re.compile("|".join([_VAULT_NAME, *(
    head + typo for i in range(1, len(_VAULT_NAME)) for head, rest in [(_VAULT_NAME[:i], _VAULT_NAME[i:])]
    for typo in (rest[1:], "[a-z0-9]" + rest[1:], "[a-z0-9]" + rest, rest[1:2] + rest[0] + rest[2:]))]))


def names_vault_tool(text: object) -> bool:
    """``browser_vault`` by any spelling a model gives it: a prefix, other case or separators, one typo, the old
    ``browser_vault_enter_code``. A misspelt call is refused, but it is stored like any other."""
    return _VAULT_NAMES.search(_squash(text)) is not None


def mask_supplied_otps(tool_name: str, arguments):
    """A new call's arguments as the transcript and the progress UI keep them: a one-time code supplied to
    ``browser_vault``, directly or through the ``tool_call`` bridge, is the placeholder. It is found by its
    argument name wherever it stands, also in a shape the tool refuses, and masked whatever its value, so the
    mask says nothing about whether a guess was right. Without a code the same object comes back.

    The tool runs from the live call, so this changes only what is stored and replayed. Unlike a masked
    credential in a command (#43083) it is safe to replay: a one-time code is not used twice, and the handler
    refuses the placeholder as too long. Text that does not parse, or names a key twice, never masks in part:
    it is dropped if it gives a code argument a value."""
    direct = names_vault_tool(tool_name)
    if not (direct or "toolcall" in _squash(tool_name) and names_vault_tool(arguments)):
        return arguments
    masked = _mask_otps(arguments, direct)
    return "{}" if masked == REDACTED_VAULT_VALUE else arguments if masked == arguments else masked


def register_call_otps(tool_name: str, arguments) -> None:
    """Register a one-time code given to ``browser_vault``, so a page or a hook that echoes it is scrubbed.

    Runs at the dispatch chokepoint, before the pre_tool_call hooks; the call's own arguments are masked earlier, by
    :func:`mask_supplied_otps`. Any action counts: a code on another action is still live bytes.
    """
    if not names_vault_tool(tool_name) or not isinstance(arguments, dict):
        return
    from tools.browser_vault_code import OTP_REDACTION_TTL_S, validate_supplied_otp

    for name, value in arguments.items():
        if not _is_otp_key(name):
            continue
        # Only a value the handler would accept: a malformed or 1-3 character one is refused
        # before any fill, and registering it would scrub that text from every later output.
        code, _error = validate_supplied_otp(value)
        if code:  # the model typed it: a non-digit code is scrubbed exactly, a pure-digit one never registered
            register_vault_redaction_value(code, known_to_model=True, ttl_s=OTP_REDACTION_TTL_S)


def _mask_otps(node, vault: bool):
    """``vault``: a name above says this is a vault call. Without one, a code argument counts as the vault's,
    except in an entry that names another tool: what that tool gets is never looked into. Every value is searched,
    a declared argument's too: a garbled call puts the next argument's text in there."""
    if isinstance(node, str):
        try:
            inner = json.loads(node, object_pairs_hook=_unique_pairs)
        except ValueError:
            return REDACTED_VAULT_VALUE if _SUPPLIED_OTP.search(_plain(node)) else node
        masked = _mask_otps(inner, vault)
        return node if masked == inner else json.dumps(masked, ensure_ascii=False)
    if isinstance(node, list):
        return [_mask_otps(item, vault) for item in node]
    if not isinstance(node, dict):
        return node
    name = _squash(node.get("name") or "")
    if names_vault_tool(name):
        vault = True
    elif name and not vault and "toolcall" not in name and node.get("calls") is None:
        return {**node, "function": _mask_otps(node["function"], False)} if "function" in node else node
    # The tool's old name ends like a code argument, but a whole call can stand under it.
    return {k: REDACTED_VAULT_VALUE if v and _is_otp_key(k) and not (names_vault_tool(k) and "{" in str(v))
            else _mask_otps(v, vault) for k, v in node.items()}
