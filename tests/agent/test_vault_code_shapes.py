"""The one-time-code mask over random calls: a safety rule on stored rows, and lists of named cases kept missing
a shape. Every call is built twice, with the code and with the placeholder, so no expected row comes from the mask."""
import json
import random

import pytest

from agent.redact_vault import REDACTED_VAULT_VALUE, mask_supplied_otps

CODE = "473519"
VAULT_NAMES = ("browser_vault", "browser_vault_enter_code", "functions.browser_vault", "BrowserVault", "browser-vault",
               "browser_valut", "browser_vaul", "brower_vault", "browser_vaullt")
CODE_KEYS = ("code", "otp", "one_time_code", "one_time_password", "Code", "oneTimeCode")
# Another tool's arguments: they name the vault, hold a ``code`` and a ``name``, and must stay as they are.
OTHER_CALLS = (
    ("cronjob_manage", {"action": "create", "name": "Browser vault login check",
                        "prompt": "Log in with browser_vault. If the page asks for a code: message the owner."}),
    ("execute_code", {"code": "browser_vault(action='enter_code', code='884422')"}),
    ("write_file", {"path": "t.json", "content": '{"name": "browser_vault", "code": "884422"}'}),
    ("terminal", {"command": "grep code=884422 browser_vault.py"}),
    ("mcp__shop__create_coupon", {"name": "browser_vault", "code": "884422"}),
    ("tool_describe", {"name": "browser_vault"}),
)
NO_CODE = ({"action": "list"}, {"action": "login", "handle": "h", "code_source": "otp"},
           {"action": "letter_login", "handle": "h", "secret_field": "Access code:"}, {"action": "enter_code", "code": ""})


def vault_entry(rng, code):
    """A vault call, in an accepted shape or one level off, as (entry, holds a code)."""
    name, key = rng.choice(VAULT_NAMES), rng.choice(CODE_KEYS)
    plain = rng.choice((*NO_CODE, None, None, None, None, None, None))
    as_number = rng.random() < 0.2
    if as_number and code == CODE:
        code = int(code)
    args = dict(plain or {"action": "enter_code", key: code, "expected_origin": "https://a.example"})
    form = rng.choice(("object", "object", "json", "json in json", "text")) if plain is None else rng.choice(("object", "json"))
    text = REDACTED_VAULT_VALUE if code == REDACTED_VAULT_VALUE else "\n".join(f"{k}: {v}" for k, v in args.items())
    given = {"object": args, "json": json.dumps(args), "json in json": json.dumps(json.dumps(args)), "text": text}[form]
    call = {"name": name, "arguments": given}
    return rng.choice((
        call, call, call, {"name": name, "input": given}, {"name": name, "args": given},
        {"tool": name, "arguments": given}, {"tool_name": name, "parameters": given}, {name: given},
        {"name": name, **args}, {"id": "c1", "type": "function", "function": call}, {"name": "call_1", "function": call},
        {"name": "tool_call", "arguments": {"calls": [call]}}, {"name": "tool_call", "arguments": json.dumps(call)},
    )), plain is None


def bridge_call(seed, code):
    """The arguments of one ``tool_call``, as (value, holds a code)."""
    rng = random.Random(seed)
    entries, coded = [], False
    for _ in range(rng.randint(1, 4)):
        if rng.random() < 0.5:
            entry, has = vault_entry(rng, code)
            coded = coded or has
        else:
            name, args = rng.choice(OTHER_CALLS)
            entry = {"name": name, "arguments": args if rng.random() < 0.7 else json.dumps(args)}
        entries.append(entry)
    if len(entries) == 1 and rng.random() < 0.5:
        return entries[0], coded
    return {"calls": json.dumps(entries) if rng.random() < 0.3 else entries}, coded


def normal(value):
    """Parsed all the way down: how a string was escaped does not count, whether a value is text or a number does."""
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            return value
        return normal(parsed) if isinstance(parsed, (dict, list, str)) else value
    if isinstance(value, list):
        return [normal(item) for item in value]
    return {k: normal(v) for k, v in value.items()} if isinstance(value, dict) else value


@pytest.mark.parametrize("block", range(4))
def test_only_the_code_of_a_vault_call_changes(block):
    for seed in range(block * 1000, block * 1000 + 1000):
        call, coded = bridge_call(seed, CODE)
        raw = json.dumps(call)
        stored = mask_supplied_otps("tool_call", raw)
        if not coded:
            assert stored is raw, seed
            continue
        assert normal(stored) == normal(json.dumps(bridge_call(seed, REDACTED_VAULT_VALUE)[0])), (seed, raw)
        cut = raw[:random.Random(seed).randrange(raw.index(CODE) + len(CODE), len(raw))]
        assert CODE not in mask_supplied_otps("tool_call", cut), (seed, cut)
