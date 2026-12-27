"""The sign-up / password-reset form: which new-password input (and its one labelled confirmation) may take a saved
password, and the page script that writes it. Kept apart from the login classifier, whose exclusions
(new/confirm passwords are never a login target) it does not weaken.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Optional

from agent.vault_login_classifier import (
    _FRAME_JS, _RE_OTP, _RENDERED_JS, INSPECTION_STAMP_ATTR, LoginControl, _camel_text, _normalize_text, _render,
    classify_otp_controls, registry_name,
)


@dataclass(frozen=True)
class SignupTargets:
    """The approved signup write set: the new-password field and, optionally, its ONE explicitly
    labelled confirmation field in the same form. Both receive the same saved password."""

    primary: LoginControl
    confirm: Optional[LoginControl] = None

    @property
    def controls(self) -> tuple[LoginControl, ...]:
        return (self.primary,) if self.confirm is None else (self.primary, self.confirm)


# Shared with the page-JS gate in build_signup_fill_js (same patterns, same normalisation), so the role
# decided here is re-decided in the page right before the write. Confirmation intent must be explicit.
_SIGNUP_CONFIRM_RE = r"\b(?:confirm\w*|repeat\w*|retype\w*|re ?type\w*|re ?enter\w*|verify|again)\b"
# Field intent other than a new password, read in context (shared with the page gate, same normalisation).
# name/id (camelCase split): whole tokens, so "updatePassword", "editPassword", "oldpassword", "passwordreset"
# refuse while "householdPassword" (squashed "...oldpass...") does not.
_SIGNUP_NAME_FORBIDDEN_RE = (r"\b(?:(?:reset|recover|change|update|current|edit)[a-z0-9]*|old|existing"
                             r"|(?:old|current|change|update|reset|existing|edit)pass[a-z0-9]*"
                             r"|[a-z0-9]*pass(?:word)?(?:change|update|reset|edit)[a-z0-9]*)\b")
# Labels, aria text, placeholder, title: a phrase naming another password role ("Current password", "Change
# your password", "Password reset"), unless advice comes first ("New password (do not reuse an existing
# password)", "must differ from your old password").
_SIGNUP_LABEL_FORBIDDEN_RE = (r"^(?:(?!\b(?:not|cannot|can t|don t|dont|never|reuse|re use|differ[a-z]*|different|"
                              r"avoid|unlike|than)\b).)*?"
                              r"\b(?:(?:old|current|existing|previous)\s+password"
                              r"|(?:reset|recover|change|update|edit)[a-z]*\s+(?:(?:your|the|my|account)\s+)?password"
                              r"|password\s+(?:reset|recovery|change|update))\b")


def _camel_words(text: str) -> str:
    return _normalize_text(re.sub(r"([a-z])([A-Z])", r"\1 \2", text))


def _signup_forbidden(control: LoginControl) -> bool:
    return bool(re.search(_SIGNUP_NAME_FORBIDDEN_RE, _camel_words(control.name))
                or re.search(_SIGNUP_LABEL_FORBIDDEN_RE, _camel_words(control.label)))


# Registration words, matched on normalised route text (path, query, fragment of the page and the form
# action), on the primary field's name/id, and on its form's rendered text: English, German, French, Dutch,
# Spanish and Italian.
_RE_REGISTER_WORDS = re.compile(
    r"\b(?:register|registration|signup|sign up|join|create (?:an )?account|new account|create your account|"
    r"registrieren|registrierung|konto erstellen|konto anlegen|neues konto|"
    r"inscription|s inscrire|inscrire|creer (?:un )?compte|"
    r"registreren|registratie|account aanmaken|"
    r"registro|registrarse|registrate|crear (?:una )?cuenta|"
    r"registrazione|registrati|crea (?:un )?account)\b")
_RE_REGISTER_SQUASHED = re.compile(r"signup|register|registration|newaccount|createaccount|registrier|inscription")
_RE_RECOVERY_ROUTE = re.compile(r"reset|recover|forgot|(?:change|edit|update)password|password(?:change|edit|update)")
_RE_LOGIN_ROUTE = re.compile(r"\b(?:change|update|edit|security|settings|login|log in|signin|sign in)\b")
# A choose / set / reset-a-new-password page (emailed links, activations, invitations).
_RE_RESET_ROUTE = re.compile(r"reset|recover|forgot|setpassword|newpassword|choosepassword|activat|invit|"
                             r"passwor(?:t|d)(?:reset|neu)|wachtwoord|motdepasse|contrasena")
_RE_RESET_LABEL = re.compile(
    r"\b(?:new|choose|set|create)\s+(?:a\s+|your\s+)?password\b|\bneues\s+passwort\b|\bnouveau\s+mot\s+de\s+passe\b"
    r"|\bnieuw\s+wachtwoord\b|\bnueva\s+contrasena\b|\bnuova\s+password\b|\bpassword\s+reset\b")
# reset_page_refusal only (it asks for no approval). Sign-up invitations beyond _RE_REGISTER_WORDS:
_RE_SIGNUP_INVITE = re.compile(r"\b(?:get started|start (?:your )?free trial|try (?:it )?(?:for )?free|"
                               r"create (?:your |a )?profile|create (?:my |an |your )?account|open (?:an? )?account|become a member|"
                               r"enrol+(?:ment)?)\b")
# A reset/forgot/recover path segment, on the raw lower-cased path ("/preset" and "/users/new?x=/reset" are not one).
_RE_RESET_SEGMENT = re.compile(r"(?:^|[^a-z])(?:reset|forgot(?:ten)?|recover(?:y)?)(?:[^a-z]|password|passwort|$)"
                               r"|passwordreset")
# A sign-in route segment (reset_page_refusal): "/login?reset=1" says "reset" only in its query.
_RE_LOGIN_SEGMENT = re.compile(r"(?:^|[^a-z])(?:log[-_]?in|sign[-_]?in|anmelden|einloggen|connexion|se-?connecter|"
                               r"inloggen|iniciar-?sesion|accedi)(?:[^a-z]|$)")
# The page says it sets a NEW password (label or form text); "create / choose / set a password" is sign-up wording.
_RE_RESET_PHRASE = re.compile(
    r"\b(?:new password|password reset|reset (?:your |my |the )?password|"
    r"neues passwort|passwort zurucksetzen|nouveau mot de passe|reinitialiser (?:votre |le |mon )?mot de passe|"
    r"nieuw wachtwoord|wachtwoord (?:opnieuw instellen|herstellen|resetten)|"
    r"nueva contrasena|restablecer (?:tu |su |la )?contrasena|nuova password|reimposta(?:re)? (?:la )?password)\b")
# Old/current password wording: a change-password form, never a reset target (the old password is not ours to set).
_RESET_OLD_RE = r"\b(?:old|current|existing|previous)\s*password\b|(?:old|current|existing)pass"


def _route_text(*urls: str) -> str:
    from urllib.parse import unquote, urlsplit

    return " ".join(unquote(urlsplit(u).path + "?" + urlsplit(u).query + "#" + urlsplit(u).fragment)
                    for u in urls if u)


def select_signup_targets_detailed(controls: list[LoginControl],
                                   purpose: str = "signup") -> tuple[Optional[SignupTargets], str]:
    """``(targets, "")`` or ``(None, reason)``, a fixed reason code. ``purpose`` is ``signup`` or ``reset``.

    One new password, optionally paired with ONE explicitly labelled confirmation field (confirm/repeat/
    retype/re-enter/verify/again in its name, id, label, aria text or placeholder) in the same form (or both
    outside any form, an SPA). Two indistinguishable password inputs are never a pair; a third password on the
    page, a code field, a current-password autocomplete or a page posting to another origin refuse.

    Signup: any autocomplete but current-password; registration evidence in the route
    (several languages), the field's name or its form's text; recovery routes refuse (use purpose=reset), and
    a login/settings route only without registration words in the route. Reset: evidence of a
    choose-a-new-password page (route, label or autocomplete=new-password); old/current-password fields refuse.
    """
    from urllib.parse import urlsplit

    passwords = [c for c in controls if c.type == "password" or
                 {"current-password", "new-password"}.intersection(c.autocomplete.lower().split())]
    if not passwords:
        return None, "no_password_field"
    if len(passwords) > 2:
        return None, "too_many_password_fields"
    if classify_otp_controls(controls):
        return None, "code_field_present"
    for c in passwords:
        if c.type != "password":
            return None, "field_not_password_type"
        if c.rendered is not True:
            return None, "field_not_rendered"
        if "current-password" in c.autocomplete.lower().split():
            return None, "field_is_current_password"
        if purpose == "signup" and _signup_forbidden(c):
            return None, "field_names_other_password_role"
        if purpose == "reset" and (re.search(_RESET_OLD_RE, _camel_words(c.name + " " + c.label))
                                   or re.search(_RESET_OLD_RE, _camel_words(c.name).replace(" ", ""))):
            return None, "field_is_old_password"
    confirms = [c for c in passwords if re.search(_SIGNUP_CONFIRM_RE, _camel_text(c))]
    primaries = [c for c in passwords if c not in confirms]
    if len(primaries) != 1 or len(confirms) != len(passwords) - 1:
        return None, "password_pair_unclear"
    target, confirm = primaries[0], (confirms[0] if confirms else None)
    # Either DOM order: the roles are explicit (CSS may place the confirmation first in the markup).
    if confirm is not None and (confirm.form_index != target.form_index or
                                (confirm.page_url, confirm.form_action) != (target.page_url, target.form_action)):
        return None, "confirm_in_other_form"
    page = urlsplit(target.page_url)
    action = urlsplit(target.form_action) if target.form_action else page
    if page.scheme != "https" or not page.netloc:
        return None, "page_not_https"
    if (page.scheme, page.netloc) != (action.scheme, action.netloc):
        return None, "form_posts_elsewhere"
    route_words = _normalize_text(_route_text(target.page_url, target.form_action))
    squashed = route_words.replace(" ", "")
    if purpose == "reset":
        if not (_RE_RESET_ROUTE.search(squashed) or _RE_RESET_LABEL.search(_camel_words(target.label + " " + target.name))
                or "new-password" in target.autocomplete.lower().split()):
            return None, "no_reset_evidence"
        return SignupTargets(target, confirm), ""
    if _RE_RECOVERY_ROUTE.search(squashed):
        return None, "recovery_route"
    # A login/settings PATH refuses unless the path itself also names registration ("/login?next=/signup" is a
    # login page); registration words in the query or fragment count only on a path that names no login.
    path_words = _normalize_text(" ".join(urlsplit(u).path for u in (target.page_url, target.form_action) if u))
    path_register = bool(_RE_REGISTER_WORDS.search(path_words) or _RE_REGISTER_SQUASHED.search(path_words.replace(" ", "")))
    if _RE_LOGIN_ROUTE.search(path_words) and not path_register:
        return None, "login_route"
    if not (_RE_REGISTER_WORDS.search(route_words) or _RE_REGISTER_SQUASHED.search(squashed)
            or _RE_REGISTER_SQUASHED.search(_camel_words(target.name).replace(" ", ""))
            or _RE_REGISTER_WORDS.search(_normalize_text(target.context))):
        return None, "no_registration_evidence"
    return SignupTargets(target, confirm), ""


def _route_paths(*urls: str) -> str:
    """Each URL's path and hash-route path (``#/...``, ``#!/...``), unquoted and lower-cased; never a query."""
    from urllib.parse import unquote, urlsplit

    parts = []
    for url in filter(None, urls):
        split = urlsplit(url)
        parts += [split.path, split.fragment.split("?")[0] if split.fragment.startswith(("/", "!/")) else ""]
    return unquote(" ".join(parts)).lower()


def _names_registration(text: str) -> bool:
    words = _normalize_text(text)
    return bool(_RE_REGISTER_WORDS.search(words) or _RE_SIGNUP_INVITE.search(words))


def reset_page_refusal(targets: SignupTargets, controls: Sequence[LoginControl] = ()) -> str:
    """The strict gate of ``browser_vault reset_password``, which asks nobody. One ordered check, no override:

    1. ``registration_page``: registration words in the page's path or hash-route path, the form action's path, the
       name or label (label, placeholder, aria text, title) of any selected control or of a text/email input of
       the same form (``controls`` is every inspected control), or the field's ``form_text`` (links and plain
       buttons already left out by the inspection; a submit control keeps its value, alt, aria-label and title);
    2. ``login_page``: a login/sign-in path segment (any of several languages) and no reset segment in the same
       path: "/login?reset=1" is a sign-in page that says it was reset, never a choose-a-new-password page;
    3. ``form_text_unreadable``: no ``form_text`` (oversized, unreadable, an older inspection);
    4. fill (``""``) only on positive reset evidence: a reset/forgot/recover segment in the page's path or hash-route
       path, or "new password" / "reset your password" (or its translation) in the label or the form text;
       else ``no_reset_evidence``. ``autocomplete=new-password`` and "create/choose/set a password" are sign-up
       wording too, and a query or form action never counts as reset evidence.

    ``fill purpose=reset`` keeps its looser selection because it asks the user first."""
    field = targets.primary
    where = _normalize_text(_route_paths(field.page_url, field.form_action)) + " " + _camel_words(field.name)
    # The same form's text/email inputs, by whole words only ("registered_email" is not "register"); a field
    # outside any form has no same form (a footer newsletter box is not part of the reset).
    same_form = [c for c in controls if c.type in ("text", "email") and field.form_index is not None
                 and c.form_index == field.form_index]
    if (_names_registration(where) or _RE_REGISTER_SQUASHED.search(where.replace(" ", ""))
            or any(_names_registration(_camel_words(c.label + " " + c.name))
                   or _RE_REGISTER_SQUASHED.search(_camel_words(c.name).replace(" ", "")) for c in targets.controls)
            or any(_names_registration(_camel_words(c.label + " " + c.name)) for c in same_form)
            or (field.form_text is not None and _names_registration(field.form_text))):
        return "registration_page"
    path = _route_paths(field.page_url)
    if _RE_LOGIN_SEGMENT.search(path) and not _RE_RESET_SEGMENT.search(path):
        return "login_page"
    if field.form_text is None:
        return "form_text_unreadable"
    if (_RE_RESET_SEGMENT.search(path)
            or _RE_RESET_PHRASE.search(_normalize_text(field.label + " " + field.form_text))):
        return ""
    return "no_reset_evidence"


def select_signup_targets(controls: list[LoginControl]) -> Optional[SignupTargets]:
    """Signup targets or None; see :func:`select_signup_targets_detailed` (which also names the reason).
    This never relaxes the ordinary login classifier's exclusions."""
    return select_signup_targets_detailed(controls)[0]


# How long the page settles between the write and the read-back: frameworks reset controlled inputs on a later tick.
SIGNUP_SETTLE_S = 1.0

# What the two sign-up scripts (the write, then the read-back) can report. Every fill gets a fresh random token per
# outcome, known only to Python and to the scripts' closures; a script returns exactly one token, as a string
# primitive, and nothing else. A page that rewrites Array built-ins can garble that answer (it is then
# unverifiable and reported as uncertain) but cannot turn one outcome into another: "none" (nothing written) is
# only ever returned while the closure's write counter is 0, "written" only after every write ran, and
# "mask:<bits>" only by the read-back.
SIGNUP_OUTCOMES = ("none", "origin", "partial:1", "partial:2", "changed", "written",
                   "mask:0", "mask:1", "mask:00", "mask:01", "mask:10", "mask:11")


def new_signup_outcome_tokens() -> dict[str, str]:
    return {outcome: "hv-" + secrets.token_hex(12) for outcome in SIGNUP_OUTCOMES}


def build_signup_fill_js(fills: list[dict[str, Any]], expected_origin: str, nonce: str, target: SignupTargets, *,
                         bind: str, tokens: dict[str, str], purpose: str = "signup", read_back: bool = False) -> str:
    """The signup write: the new-password field, then its confirmation field if approved, same value. With
    ``read_back`` the second script of the same fill: run after the page settled, it writes nothing and reports
    which approved fields still hold the value.

    The approved set is the inspection's own element and form REFERENCES, fetched from its closure registry (see
    :func:`registry_name`; a clone, a copied property or a replacement form is never the same object), read by
    fixed index, and bound by exact URL and form action. The value setter/getter, event dispatch,
    ``isConnected``, ``form``/``action`` getters and ``Reflect.apply`` are captured before the first write, so
    page code that runs on a write's events cannot redirect a write (no array iteration on that path).
    Immediately before EACH setter (no ``focus()``, so no page event runs in between), after the writes and again
    in the read-back, the whole set is revalidated with the inspection's own traversal (open shadow roots
    included) and predicates: identity, form, action, no ``formaction`` override, rendered size, roles, exactly
    these password inputs on the page, no OTP field (an identifier outside the form does not refuse). A form-less
    (SPA) pair is bound to "no form" on both fields. ``purpose=reset`` swaps the other-role name check for the
    old/current-password check. A changed set stops before the next write and is never retried. No value is ever
    returned: see ``SIGNUP_OUTCOMES``. Only the existing secret transport may evaluate this expression.
    """
    controls = target.controls
    if ([f.get("index") for f in fills] != [c.index for c in controls] or len({f.get("value") for f in fills}) != 1
            or not bind or set(tokens) != set(SIGNUP_OUTCOMES) or purpose not in ("signup", "reset")):
        raise ValueError("signup fills do not match the approved targets")
    patterns = {"confirm": _SIGNUP_CONFIRM_RE, "nameForbidden": _SIGNUP_NAME_FORBIDDEN_RE,
                "labelForbidden": _SIGNUP_LABEL_FORBIDDEN_RE, "otp": _RE_OTP.pattern, "old": _RESET_OLD_RE}
    return _render(
        _SIGNUP_FILL_JS_TEMPLATE, ORIGIN=expected_origin, TOKENS=tokens, READ_BACK=read_back, COUNT=len(controls),
        MODE=purpose, PATTERNS=patterns, SLOT=f"{INSPECTION_STAMP_ATTR}-{nonce}", VALUE=fills[0]["value"],
        BOUND={"url": target.primary.page_url, "action": target.primary.form_action, "registry": registry_name(nonce),
               "secret": bind, "indices": [c.index for c in controls], "form": target.primary.form_index,
               "stamps": [str(c.index) for c in controls]})


_SIGNUP_FILL_JS_TEMPLATE = """(() => {
  "use strict";  // a page function we call cannot read this source (value, tokens) through .caller
  const T = __TOKENS__;
  // Intrinsics captured before any page code can run during this script (a write's events are the first).
  const apply = Reflect.apply, IE = InputEvent, EV = Event;
  const readBack = __READ_BACK__;
  const slot = __SLOT__;
  let written = 0;
  // Before any write this is the proven no-write answer; after one it can only be a partial answer.
  const stop = () => (readBack ? T["changed"] : written === 0 ? T["none"] : T["partial:" + written]);
  const expectedOrigin = __ORIGIN__;
  try { if (window.location.origin !== expectedOrigin) return readBack ? T["changed"] : T["origin"]; } catch (_) { return stop(); }
  const bound = __BOUND__;
  const N = __COUNT__;
  const P = __PATTERNS__;
  const rx = (k) => new RegExp(P[k]);
  const mode = __MODE__;
  const reConfirm = rx("confirm"), reNameForbidden = rx("nameForbidden"), reLabelForbidden = rx("labelForbidden"),
    reOtp = rx("otp"), reOld = rx("old");
  const rendered = __RENDERED__;
  const sameOriginFrame = __FRAME__;
  // Same text and normalisation as the Python classifier (name/id; labels, aria text, placeholder, title).
  const norm = (raw, camel) => {
    let t = String(raw || "");
    if (camel) t = t.replace(/([a-z])([A-Z])/g, "$1 $2");
    return t.normalize("NFKD").replace(/[\\u0300-\\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  };
  const describeName = (e) => [e.name, e.id].join(" ");
  const describeLabel = (e) => {
    const labels = e.labels ? Array.from(e.labels, (l) => l.textContent || "") : [];
    const root = e.getRootNode ? e.getRootNode() : document;
    const aria = (e.getAttribute("aria-labelledby") || "").split(/\\s+/).filter(Boolean)
      .map((id) => { const n = (root.getElementById ? root.getElementById(id) : null) || document.getElementById(id); return n ? (n.textContent || "") : ""; })
      .join(" ");
    return [...labels, e.getAttribute("aria-label") || "", aria, e.getAttribute("placeholder") || "",
      e.getAttribute("title") || ""].join(" ");
  };
  const describe = (e) => describeName(e) + " " + describeLabel(e);
  const kind = (e) => (e.tagName === "SELECT" ? "select" : (e.type || ""));
  const ac = (e) => String(e.getAttribute("autocomplete") || "").toLowerCase().split(/\\s+/).filter(Boolean);
  // The inspection's walk and filter: what the Python classifier saw as the page's controls.
  const collect = () => {
    const out = [];
    (function walk(root) {
      for (const e of root.querySelectorAll("*")) {
        if (e.tagName === "INPUT" || e.tagName === "SELECT") out.push(e);
        if (e.shadowRoot) walk(e.shadowRoot);
        const sub = sameOriginFrame(e);
        if (sub) walk(sub);
      }
    })(document);
    return out;
  };
  const listed = (e) => {
    if (e.disabled || (e.readOnly && e.type !== "password")) return false;  // readonly-until-focus passwords count
    if (["hidden", "submit", "button", "reset", "file", "image", "checkbox", "radio"].includes(e.type)) return false;
    const st = getComputedStyle(e);
    return !(st.display === "none" || st.visibility === "hidden" || e.getClientRects().length === 0);
  };
  const isPassword = (e) => kind(e) === "password" || ac(e).some((t) => t === "current-password" || t === "new-password");
  const isOtp = (e) => ac(e).includes("one-time-code") ||  // classify_otp_controls
    (["text", "tel", "number", "password", ""].includes(kind(e)) && reOtp.test(norm(describe(e), false)));
  const forbidden = (e) => (mode === "reset"
    ? reOld.test(norm(describeName(e) + " " + describeLabel(e), true)) || reOld.test(norm(describeName(e), true).replace(/ /g, ""))
    : reNameForbidden.test(norm(describeName(e), true)) || reLabelForbidden.test(norm(describeLabel(e), true)));
  const unstamp = () => { try { collect().forEach((e) => e.removeAttribute(slot)); } catch (_) { /* best effort */ } };
  const own = (proto, key, part) => { const d = Object.getOwnPropertyDescriptor(proto, key); return d && typeof d[part] === "function" ? d[part] : null; };
  let valueGet = null, valueSet = null, connected = null, formGet = null, actionGet = null, dispatch = null;
  try {
    valueGet = own(HTMLInputElement.prototype, "value", "get"); valueSet = own(HTMLInputElement.prototype, "value", "set");
    connected = own(Node.prototype, "isConnected", "get"); formGet = own(HTMLInputElement.prototype, "form", "get");
    actionGet = own(HTMLFormElement.prototype, "action", "get"); dispatch = own(EventTarget.prototype, "dispatchEvent", "value");
  } catch (_) { valueGet = null; }
  if (!valueGet || !valueSet || !connected || !formGet || !actionGet || !dispatch) { unstamp(); return stop(); }
  const read = (f, self) => apply(f, self, []);
  // The approved set: the inspection's own references by fixed index, in records no page prototype reaches.
  const set = { __proto__: null };
  let form;  // undefined: not proven; null: a form-less (SPA) pair, bound as such at inspection
  try {
    const gate = window[bound.registry];
    const refs = typeof gate === "function" ? gate(bound.secret) : null;
    let found = 0;
    for (let i = 0; refs && i < N; i++) {
      const e = refs.elements[bound.indices[i]];
      if (e && (readBack || e.getAttribute(slot) === bound.stamps[i])) { set[i] = e; found += 1; }
    }
    if (refs && found === N) form = bound.form === null ? null : (refs.forms[bound.form] || undefined);
  } catch (_) { form = undefined; }
  if (form === undefined) { unstamp(); return stop(); }
  const valid = () => {
    if (window.location.origin !== expectedOrigin || window.location.href !== bound.url) return false;
    if (read(formGet, set[0]) !== form) return false;
    if (form !== null && (read(actionGet, form) !== bound.action ||
        Array.from(form.elements || []).some((x) => x.hasAttribute && x.hasAttribute("formaction")))) return false;
    const shown = collect().filter(listed);
    const passwords = shown.filter(isPassword);
    if (passwords.length !== N || shown.some(isOtp)) return false;
    for (let i = 0; i < N; i++) {
      const e = set[i];
      if (!passwords.includes(e) || e.tagName !== "INPUT" || kind(e) !== "password" ||
          ac(e).includes("current-password") || read(formGet, e) !== form || !rendered(e) || forbidden(e) ||
          reConfirm.test(norm(describe(e), true)) !== (i > 0)) return false;
    }
    return true;
  };
  const ok = () => { try { return valid(); } catch (_) { return false; } };
  const value = __VALUE__;
  if (readBack) {
    try {
      if (!ok()) return T["changed"];
      // Each approved field by its fixed index, through the captured getters only.
      let bits = "";
      for (let i = 0; i < N; i++) bits += read(connected, set[i]) === true && read(valueGet, set[i]) === value ? "1" : "0";
      return T["mask:" + bits];
    } catch (_) { return T["changed"]; }
  }
  try {
    for (let i = 0; i < N; i++) {
      // Immediately before each setter; no focus(), so no page handler runs between this check and the write.
      if (!ok()) { unstamp(); return stop(); }
      const e = set[i];
      written += 1;
      apply(valueSet, e, [value]);
      apply(dispatch, e, [new IE("input", { __proto__: null, bubbles: true, composed: true, inputType: "insertText" })]);
      apply(dispatch, e, [new EV("change", { __proto__: null, bubbles: true, composed: true })]);
    }
  } catch (_) { unstamp(); return stop(); }
  const afterWrites = ok();
  unstamp();
  return afterWrites ? T["written"] : T["changed"];
})()""".replace("__RENDERED__", _RENDERED_JS).replace("__FRAME__", _FRAME_JS)
