"""Tests for the memory/skill write-approval gate (approval/write_approval.py)
and the shared slash-command handlers (hermes_cli/write_approval_commands.py).

Covers the boolean write_approval gate (off by default = write freely; on =
require approval) for both subsystems, the foreground-vs-background staging
split, pending store CRUD, and the list/approve/reject/diff/approval
subcommand dispatch.
"""

import json
import os
import tempfile
import shutil
import threading
from pathlib import Path

import pytest

from approval import write_approval as wa
from hermes_cli import write_approval_commands as commands

@pytest.fixture
def hermes_home(monkeypatch):
    d = tempfile.mkdtemp(prefix="hermes_wa_test_")
    home = os.path.join(d, ".hermes")
    os.makedirs(home)
    monkeypatch.setenv("HERMES_HOME", home)
    yield home
    shutil.rmtree(d, ignore_errors=True)

def _set_approval(subsystem, enabled):
    import hermes_cli.config as cfg
    c = cfg.load_config()
    c.setdefault(subsystem, {})["write_approval"] = enabled
    cfg.save_config(c)


def _apply_staged_skill_record(wa, smt, pending_id):
    def apply_current(record):
        result = json.loads(smt.apply_skill_pending(record["payload"]))
        return bool(result.get("success")), result.get("error", "")

    return wa.apply_pending_record(wa.SKILLS, pending_id, apply_current)


# ---------------------------------------------------------------------------
# Config resolution
# ---------------------------------------------------------------------------

def test_list_pending_skips_non_dict_record(hermes_home):
    """A parseable-but-non-object pending file must be skipped, not crash the sort."""
    from approval import write_approval as wa
    item = wa.stage_write("memory", {"action": "add", "target": "user", "content": "ok"},
                          summary="ok", origin="foreground")
    bad_id = "bad00000" if item["id"] != "bad00000" else "bad00001"
    wa._pending_path("memory", bad_id).write_text('"not a record"', encoding="utf-8")
    records = wa.list_pending("memory")
    assert len(records) == 1 and records[0]["payload"]["content"] == "ok"
    assert wa.get_pending("memory", bad_id) is None


def test_write_approval_defaults_off(hermes_home):
    from approval import write_approval as wa
    assert wa.write_approval_enabled("memory") is False
    assert wa.write_approval_enabled("skills") is False


def test_invalid_subsystem_fails_closed(hermes_home):
    from approval import write_approval as wa
    assert wa.write_approval_enabled("bogus") is True



def test_normalize_enabled_coerces_values():
    from approval import write_approval as wa
    # Real bools pass through.
    assert wa._normalize_enabled(True) is True
    assert wa._normalize_enabled(False) is False
    # Truthy strings → True (incl. legacy 'approve').
    assert wa._normalize_enabled("on") is True
    assert wa._normalize_enabled("approve") is True
    assert wa._normalize_enabled("true") is True
    # Explicit false values disable the gate; malformed values fail closed.
    assert wa._normalize_enabled("off") is False
    assert wa._normalize_enabled("garbage") is True
    assert wa._normalize_enabled(None) is True

# ---------------------------------------------------------------------------
# Memory gate
# ---------------------------------------------------------------------------

def test_memory_gate_off_allows_write(hermes_home):
    # Default (gate off) → write straight through, no staging.
    from tools.memory_tool import memory_tool, MemoryStore
    from approval import write_approval as wa
    store = MemoryStore(); store.load_from_disk()
    r = json.loads(memory_tool("add", "user", "save me", store=store))
    assert r["success"] is True
    assert r["entry_count"] == 1
    assert wa.pending_count("memory") == 0

def test_cli_memory_approve_without_live_agent_uses_fresh_store(hermes_home, capsys):
    """#46783: ``/memory approve`` from a context with no live agent (e.g. the
    Desktop GUI) passed ``memory_store=None`` into the shared handler, which
    returned "memory store unavailable" and applied nothing. The CLI handler must
    fall back to a freshly loaded on-disk store, like the gateway path does."""
    import json
    from tools.memory_tool import memory_tool, MemoryStore
    from approval import write_approval as wa
    from hermes_cli.cli_commands_mixin import CLICommandsMixin

    _set_approval("memory", True)
    staging = MemoryStore(); staging.load_from_disk()
    r = json.loads(memory_tool("add", "memory", "remember the launch date", store=staging))
    assert r.get("pending_id"), r
    assert wa.pending_count("memory") == 1

    # Bare CLI handler with no live agent → store resolves to None pre-fix.
    handler = CLICommandsMixin.__new__(CLICommandsMixin)
    handler.agent = None
    handler._handle_memory_command("/memory approve all")

    out = capsys.readouterr().out
    assert "memory store unavailable" not in out, out
    assert "Approved 1" in out, out
    assert wa.pending_count("memory") == 0
    # The approved write landed in a freshly loaded on-disk store (MEMORY.md).
    reloaded = MemoryStore(); reloaded.load_from_disk()
    assert any("remember the launch date" in e for e in reloaded.memory_entries)

def test_load_on_disk_store_honors_configured_limits_and_permissions(hermes_home, monkeypatch):
    """Fresh approval stores must match the live agent's limits and target gates."""
    from tools.memory_tool import MemoryStore, load_on_disk_store

    # Config override path: helper picks up configured limits and store flags.
    monkeypatch.setattr(
        "hermes_cli.config.load_config",
        lambda: {
            "memory": {
                "memory_char_limit": 999,
                "user_char_limit": 444,
                "memory_enabled": False,
                "user_profile_enabled": True,
            }
        },
    )
    store = load_on_disk_store()
    assert store.memory_char_limit == 999
    assert store.user_char_limit == 444
    assert store.memory_enabled is False
    assert store.user_profile_enabled is True

    # Failure path: config raises → defaults, never blows up.
    def _boom():
        raise RuntimeError("no config")

    monkeypatch.setattr("hermes_cli.config.load_config", _boom)
    fallback = load_on_disk_store()
    defaults = MemoryStore()
    assert fallback.memory_char_limit == defaults.memory_char_limit
    assert fallback.user_char_limit == defaults.user_char_limit
    assert fallback.memory_enabled is True
    assert fallback.user_profile_enabled is True

# ---------------------------------------------------------------------------
# Shared command handler
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("approve_all", [True, False])
def test_consolidation_waits_for_pending_destination(hermes_home, monkeypatch, approve_all):
    def stage(payload):
        return wa.stage_write(wa.SKILLS, payload, summary="test", origin="foreground")["id"]

    patch = stage({"action": "batch", "operations": [{"action": "patch", "name": "work/guide"}]})
    delete = stage({"action": "delete", "name": "leaf", "absorbed_into": "guide"})
    other = stage({"action": "patch", "name": "unrelated"})
    applied = []

    def apply(payload, origin):
        if payload["action"] == "batch":
            return json.dumps({"success": False, "error": "patch failed"})
        applied.append(delete if payload["name"] == "leaf" else other)
        return json.dumps({"success": wa.consume_pending_apply_capability(wa.SKILLS, payload)})

    monkeypatch.setattr("tools.skill_manager_tool.apply_skill_pending", apply)
    out = commands.handle_pending_subcommand(wa.SKILLS, ["approve", "all" if approve_all else delete])
    assert applied == ([other] if approve_all else [])
    assert patch in out and delete in out and "guide" in out
    assert wa.get_pending(wa.SKILLS, delete)
    assert wa.discard_pending(wa.SKILLS, patch)
    commands.handle_pending_subcommand(wa.SKILLS, ["approve", delete])
    assert applied[-1] == delete and not wa.get_pending(wa.SKILLS, delete)


def test_pending_destination_names(hermes_home):
    from pathlib import Path

    skill = Path(hermes_home) / "skills" / "personal" / "guide"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: handbook\n---\nBody", encoding="utf-8")
    for name, dest, match in [("personal/guide", "handbook", True),
                              ("work/guide", "personal/guide", False),
                              (" personal\\guide/ ", "handbook", True)]:
        record = wa.stage_write(wa.SKILLS, {"action": "patch", "name": name},
                                summary="test", origin="foreground")
        assert commands._pending_destination_write(dest, "other") == (record["id"] if match else None)
        assert wa.discard_pending(wa.SKILLS, record["id"])
    create = {"action": "create", "name": "new-guide", "content": "---\nname: guide\n---\nBody"}
    record = wa.stage_write(wa.SKILLS, create, summary="test", origin="foreground")
    assert commands._pending_destination_write("guide", "other") is None  # directory wins
    assert wa.discard_pending(wa.SKILLS, record["id"])
    for alias in ("handbook/", "work\\book"):
        (skill / "SKILL.md").write_text(f"---\nname: '{alias}'\n---\nBody", encoding="utf-8")
        for name, dest in [(alias, "personal/guide"), ("personal/guide", alias)]:
            record = wa.stage_write(wa.SKILLS, {"action": "patch", "name": name},
                                    summary="test", origin="foreground")
            assert commands._pending_destination_write(dest, "other") == record["id"]
            assert wa.discard_pending(wa.SKILLS, record["id"])


def test_handle_approve_all(hermes_home):
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    from tools.memory_tool import MemoryStore
    from approval import write_approval as wa
    store = MemoryStore(); store.load_from_disk()

    wa.stage_write(
        "memory",
        {
            "action": "add",
            "target": "user",
            "content": "a",
        },
        summary="a",
        origin="foreground",
    )
    wa.stage_write(
        "memory",
        {
            "action": "add",
            "target": "memory",
            "content": "b",
        },
        summary="b",
        origin="foreground",
    )
    out = handle_pending_subcommand(wa.MEMORY, ["approve", "all"], memory_store=store)
    assert "Approved 2" in out
    assert wa.pending_count("memory") == 0
    assert store.user_entries == ["a"]
    assert store.memory_entries == ["b"]

def test_handle_approve_surfaces_overwritten_entry(hermes_home):
    """#117952: on the /memory approve surface a partial-entry replace must show the
    approver the FULL entry it overwrote — the store's replaced_entries field used to be
    dropped by _apply_one, so the incident path stayed silent."""
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    from tools.memory_tool import MemoryStore
    from approval import write_approval as wa
    store = MemoryStore(); store.load_from_disk()
    entry = "RULE A: gate merges. RULE B: ci per HEAD. RULE C: never squash."
    store.add("memory", entry)
    wa.stage_write("memory", {"action": "batch", "target": "memory", "operations": [
        {"action": "replace", "old_text": "RULE B: ci per HEAD.", "content": "RULE B: CI is per-head.",
         "matched_entry": entry}]},
        summary="batch", origin="background_review")
    out = handle_pending_subcommand(wa.MEMORY, ["approve", "all"], memory_store=store)
    assert "Approved 1" in out and entry in out
    assert store.memory_entries == ["RULE B: CI is per-head."]


def test_handle_approve_lists_a_patch_as_the_entry_before_the_edit(hermes_home):
    """An approved patch keeps the rest of its entry; the approve output called it an
    overwrite and told the user to re-add text they had deliberately changed."""
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    from tools.memory_tool import MemoryStore
    from approval import write_approval as wa
    store = MemoryStore(); store.load_from_disk()
    entry = "RULE A: gate merges. RULE B: ci per HEAD. RULE C: never squash."
    store.add("memory", entry)
    wa.stage_write("memory", {"action": "batch", "target": "memory", "operations": [
        {"action": "patch", "old_text": "ci per HEAD", "content": "CI is per-head", "matched_entry": entry}]},
        summary="batch", origin="background_review")
    out = handle_pending_subcommand(wa.MEMORY, ["approve", "all"], memory_store=store)
    assert "Patched entry (as it was before the edit):" in out and entry in out
    assert "Overwrote" not in out
    assert store.memory_entries == ["RULE A: gate merges. RULE B: CI is per-head. RULE C: never squash."]


_KEPT = "Repo lives in ~/src/app; tests via make test"
_REVIEWED = "Staging DB: pg-staging-2 (old cluster, retiring)"


def _review_stages_remove(shape):
    """Seed memory, then stage a remove the way the unattended background review does."""
    from tools.memory_tool import MemoryStore, memory_tool
    from tools.skill_provenance import (reset_current_write_origin, reset_review_attended,
                                        set_current_write_origin, set_review_attended)
    store = MemoryStore(); store.load_from_disk()
    for entry in (_KEPT, _REVIEWED):
        assert store.add("memory", entry)["success"]
    op = {"action": "remove", "old_text": "Staging DB"}
    kwargs = op if shape == "single" else {"operations": [op, {"action": "add", "content": "Deploys via make ship"}]}
    origin, attended = set_current_write_origin("background_review"), set_review_attended(False)
    try:
        staged = json.loads(memory_tool(target="memory", store=store, **kwargs))
    finally:
        reset_review_attended(attended)
        reset_current_write_origin(origin)
    assert staged["staged"] is True, staged
    return store, staged["pending_id"]


@pytest.mark.parametrize("shape", ["single", "batch"])
def test_approve_refuses_staged_remove_whose_entry_changed(hermes_home, shape):
    """Approval re-ran the staged old_text search against the file as it is THEN, so it
    deleted the newer entry the live agent had written in place, which the approver never saw."""
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    from tools.memory_tool import load_on_disk_store, memory_tool
    from approval import write_approval as wa
    store, pid = _review_stages_remove(shape)
    newer = "Staging DB: pg-staging-3 (migrated 2026-09-20, creds in vault 'stg')"
    assert json.loads(memory_tool(action="patch", old_text=_REVIEWED, content=newer, store=store))["success"]

    out = handle_pending_subcommand(wa.MEMORY, ["approve", pid], memory_store=load_on_disk_store())

    assert load_on_disk_store().memory_entries == [_KEPT, newer], out
    assert "changed since it was staged" in out
    assert wa.get_pending(wa.MEMORY, pid) is not None
    # The pending list shows the whole entry the write targets, not just its search string.
    assert _REVIEWED in handle_pending_subcommand(wa.MEMORY, ["pending"])


@pytest.mark.parametrize("shape", ["single", "batch"])
def test_approve_names_the_entry_a_remove_deleted(hermes_home, shape):
    """Approve listed what a replace overwrote but was silent about what a remove deleted."""
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    from tools.memory_tool import load_on_disk_store
    from approval import write_approval as wa
    _store, pid = _review_stages_remove(shape)
    out = handle_pending_subcommand(wa.MEMORY, ["approve", pid], memory_store=load_on_disk_store())
    assert _REVIEWED not in load_on_disk_store().memory_entries, out
    assert _REVIEWED in out


def test_approve_refuses_unpinned_legacy_remove(hermes_home):
    """A record staged before removes were pinned to their full entry has no verifiable target,
    so approve refuses it (keeping the record) instead of replaying its old_text search."""
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    from tools.memory_tool import load_on_disk_store
    from approval import write_approval as wa
    _store, pid = _review_stages_remove("single")
    path = wa._pending_dir(wa.MEMORY) / f"{pid}.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    record["payload"].pop("matched_entry", None)
    record["payload_sha256"] = wa._payload_sha256(record["payload"])
    path.write_text(json.dumps(record), encoding="utf-8")
    assert "unpinned legacy target" in handle_pending_subcommand(wa.MEMORY, ["pending"])

    out = handle_pending_subcommand(wa.MEMORY, ["approve", pid], memory_store=load_on_disk_store())

    assert "Approved 0" in out and "predates entry pinning" in out, out
    assert _REVIEWED in load_on_disk_store().memory_entries
    assert wa.get_pending(wa.MEMORY, pid) is not None

def test_handle_approval_on(hermes_home):
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    from approval import write_approval as wa
    captured = {}
    out = handle_pending_subcommand(
        wa.MEMORY, ["approval", "on"],
        set_mode_fn=lambda enabled: captured.update(enabled=enabled),
    )
    assert captured["enabled"] is True
    assert "on" in out

def test_handle_approval_off(hermes_home):
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    from approval import write_approval as wa
    captured = {}
    out = handle_pending_subcommand(
        wa.SKILLS, ["approval", "off"],
        set_mode_fn=lambda enabled: captured.update(enabled=enabled),
    )
    assert captured["enabled"] is False
    assert "off" in out

# ---------------------------------------------------------------------------
# Inline (interactive CLI) approval path — regression for the bug where the
# per-thread approval callback was never passed to prompt_dangerous_approval,
# so every gated foreground memory write was silently denied.
# ---------------------------------------------------------------------------

@pytest.fixture
def approval_callback_cleanup():
    yield
    from tools.terminal_tool import set_approval_callback
    set_approval_callback(None)

def test_memory_inline_approve_writes(hermes_home, approval_callback_cleanup):
    from tools.memory_tool import memory_tool, MemoryStore
    from tools.terminal_tool import set_approval_callback
    from approval import write_approval as wa
    _set_approval("memory", True)

    calls = []
    def approve_cb(command, description, **kw):
        calls.append((command, description))
        return "once"
    set_approval_callback(approve_cb)

    store = MemoryStore(); store.load_from_disk()
    r = json.loads(memory_tool("add", "memory", "approved fact", store=store))
    assert r["success"] is True
    assert r.get("staged") is None  # real write, not staged
    assert store.memory_entries == ["approved fact"]
    assert wa.pending_count("memory") == 0
    # The registered callback must actually be invoked (not the input() path).
    assert len(calls) == 1
    assert "approved fact" in calls[0][0]

def test_memory_inline_deny_blocks(hermes_home, approval_callback_cleanup):
    from tools.memory_tool import memory_tool, MemoryStore
    from tools.terminal_tool import set_approval_callback
    from approval import write_approval as wa
    _set_approval("memory", True)
    set_approval_callback(lambda command, description, **kw: "deny")

    store = MemoryStore(); store.load_from_disk()
    r = json.loads(memory_tool("add", "memory", "denied fact", store=store))
    assert r["success"] is False
    assert "denied" in r["error"].lower()
    assert store.memory_entries == []
    assert wa.pending_count("memory") == 0  # denied, not staged


@pytest.mark.parametrize("context", ["single_query", "cron", "webhook"])
def test_headless_memory_write_stages_without_inline_prompt(
    hermes_home, approval_callback_cleanup, monkeypatch, context
):
    """`hermes chat -q`, cron and unattended platforms can register the CLI callback but have no human to answer
    it: the write stages at once instead of waiting the approval timeout."""
    from tools.memory_tool import memory_tool, MemoryStore
    from tools.terminal_tool import set_approval_callback
    from approval import write_approval as wa

    _set_approval("memory", True)
    monkeypatch.setenv(*{"single_query": ("HERMES_SINGLE_QUERY_SESSION", "1"), "cron": ("HERMES_CRON_SESSION", "1"),
                         "webhook": ("HERMES_SESSION_PLATFORM", "webhook")}[context])

    calls = []

    def approve_if_prompted(*args, **kwargs):
        calls.append((args, kwargs))
        return "once"

    set_approval_callback(approve_if_prompted)
    store = MemoryStore()
    store.load_from_disk()

    r = json.loads(memory_tool("add", "memory", "headless fact", store=store))

    assert calls == []
    assert r["success"] is True
    assert r["staged"] is True
    assert store.memory_entries == []
    assert wa.pending_count("memory") == 1


def test_memory_invalid_params_rejected_before_staging(hermes_home):
    # Param validation must run BEFORE the gate so a broken write is rejected
    # immediately instead of staged and failing at approve time.
    from tools.memory_tool import memory_tool, MemoryStore
    from approval import write_approval as wa
    _set_approval("memory", True)
    store = MemoryStore(); store.load_from_disk()
    r = json.loads(memory_tool("add", "memory", None, store=store))
    assert r["success"] is False
    assert wa.pending_count("memory") == 0


class TestSkillGist:
    """skill_gist builds a heuristic one-line summary for a pending skill write.

    Pure, no model call — every branch is verifiable from the function source.
    """

    def test_create_with_frontmatter_description(self):
        from approval import write_approval as wa
        content = "---\ndescription: My cool skill\n---\nprint('hi')\n"
        assert (
            wa.skill_gist("create", "demo", content=content)
            == f"create 'demo' — My cool skill ({len(content)} chars)"
        )

    def test_edit_without_description_uses_size_only(self):
        from approval import write_approval as wa
        content = "no frontmatter here"
        assert (
            wa.skill_gist("edit", "demo", content=content)
            == f"rewrite 'demo' ({len(content)} chars)"
        )


    def test_file_actions_and_unknown_fallback(self):
        from approval import write_approval as wa
        assert wa.skill_gist("write_file", "demo", file_path="a.py") == "write a.py in 'demo'"
        assert wa.skill_gist("remove_file", "demo", file_path="a.py") == "remove a.py from 'demo'"
        assert wa.skill_gist("delete", "demo") == "delete skill 'demo'"
        assert wa.skill_gist("unknown", "demo") == "unknown 'demo'"


def test_config_read_failure_fails_closed(hermes_home, monkeypatch):
    from approval import write_approval as wa

    monkeypatch.setattr("hermes_cli.config.load_config", lambda: (_ for _ in ()).throw(OSError("boom")))
    assert wa.write_approval_enabled("skills") is True


def test_pending_write_is_private_verified_and_deduplicated(hermes_home):
    from approval import write_approval as wa

    payload = {"action": "patch", "name": "demo", "old_string": "a", "new_string": "b"}
    first = wa.stage_write(wa.SKILLS, payload, summary="demo patch", origin="background_review")
    second = wa.stage_write(wa.SKILLS, payload, summary="same patch", origin="foreground")
    path = os.path.join(hermes_home, "pending", "skills", f"{first['id']}.json")
    assert second == first
    assert os.stat(os.path.dirname(path)).st_mode & 0o777 == 0o700
    assert os.stat(path).st_mode & 0o777 == 0o600


def test_corrupt_pending_record_is_not_trusted_for_dedupe(hermes_home):
    from approval import write_approval as wa

    payload = {"action": "patch", "name": "demo", "old_string": "a", "new_string": "b"}
    first = wa.stage_write(wa.SKILLS, payload, summary="one", origin="background_review")
    path = os.path.join(hermes_home, "pending", "skills", f"{first['id']}.json")
    record = json.loads(open(path, encoding="utf-8").read())
    record["payload"]["new_string"] = "tampered"
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(record, handle)
    second = wa.stage_write(wa.SKILLS, payload, summary="two", origin="background_review")
    assert second["id"] != first["id"]


def test_pending_disk_failure_never_reports_staged(hermes_home, monkeypatch):
    from approval import write_approval as wa

    monkeypatch.setattr(wa.os, "replace", lambda *_args: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(wa.PendingWriteError, match="durably stage"):
        wa.stage_write(
            wa.SKILLS,
            {"action": "patch", "name": "demo"},
            summary="must fail",
            origin="background_review",
        )


def test_staged_skill_apply_rejects_stale_target(hermes_home):
    from tools import skill_manager_tool as smt
    from approval import write_approval as wa

    skill_dir = os.path.join(hermes_home, "skills", "demo")
    os.makedirs(skill_dir)
    skill_md = os.path.join(skill_dir, "SKILL.md")
    original = "---\nname: demo\ndescription: Use when testing staging.\nversion: 1.0.0\n---\n# Demo\nold\n"
    with open(skill_md, "w", encoding="utf-8") as handle:
        handle.write(original)
    record = smt.stage_skill_write(
        {"action": "patch", "name": "demo", "old_string": "old", "new_string": "new"},
        summary="patch demo",
        origin="foreground",
    )
    with open(skill_md, "w", encoding="utf-8") as handle:
        handle.write(original.replace("old", "foreign"))
    ok, message = _apply_staged_skill_record(wa, smt, record["id"])
    assert ok is False
    assert "stale" in message.lower()
    assert wa.get_pending(wa.SKILLS, record["id"]) is not None
    assert "foreign" in open(skill_md, encoding="utf-8").read()


def test_staged_skill_apply_uses_target_cas_and_succeeds_once(hermes_home):
    from tools import skill_manager_tool as smt
    from approval import write_approval as wa

    skill_dir = os.path.join(hermes_home, "skills", "demo")
    os.makedirs(skill_dir)
    skill_md = os.path.join(skill_dir, "SKILL.md")
    original = "---\nname: demo\ndescription: Use when testing staging.\nversion: 1.0.0\n---\n# Demo\nold\n"
    with open(skill_md, "w", encoding="utf-8") as handle:
        handle.write(original)
    record = smt.stage_skill_write(
        {"action": "patch", "name": "demo", "old_string": "old", "new_string": "new"},
        summary="patch demo",
        origin="foreground",
    )
    first_ok, first_message = _apply_staged_skill_record(wa, smt, record["id"])
    second_ok, second_message = _apply_staged_skill_record(wa, smt, record["id"])
    assert first_ok is True, first_message
    assert wa.get_pending(wa.SKILLS, record["id"]) is None
    assert second_ok is False
    assert "disappeared" in second_message.lower()
    assert "new" in open(skill_md, encoding="utf-8").read()


def test_direct_skill_pending_apply_without_live_record_is_rejected(hermes_home):
    from tools import skill_manager_tool as smt

    result = json.loads(smt.apply_skill_pending({"action": "patch", "name": "demo"}))
    assert result["success"] is False
    assert "restage" in result["error"].lower()


def test_staged_create_reviewed_payload_is_what_persists(hermes_home):
    """Canonical approval contract for an authorless create: the bytes the
    reviewer approved (post author-normalization, pre-gate) are EXACTLY the
    bytes persisted at apply time, and the same bytes replay on a raw
    skill_manage call (normalization is idempotent)."""
    from tools import skill_manager_tool as smt
    from approval import write_approval as wa

    _set_approval("skills", True)
    caller = "---\nname: demo\ndescription: Use when testing staging.\n---\n# Demo\nbody\n"
    staged = json.loads(smt.skill_manage(action="create", name="demo", content=caller))
    assert staged.get("staged") is True, staged

    record = wa.get_pending(wa.SKILLS, staged["pending_id"])
    assert record is not None, "staged create must be durably pending until apply"
    reviewed = record["payload"]["content"]
    assert reviewed == (
        "---\nname: demo\ndescription: Use when testing staging.\nauthor: Sera\n---\n# Demo\nbody\n"
    ), "approval must stage the final normalized frontmatter"

    ok, message = _apply_staged_skill_record(wa, smt, staged["pending_id"])
    assert ok is True, message
    assert wa.get_pending(wa.SKILLS, staged["pending_id"]) is None, \
        "approved create must consume its pending record"
    skill_md = os.path.join(hermes_home, "skills", "demo", "SKILL.md")
    with open(skill_md, encoding="utf-8") as handle:
        assert handle.read() == reviewed, "persisted bytes must equal the reviewed payload"

    # Raw reapply with the gate still ON: an identical dispatcher call STAGES a
    # new pending record (staged != applied) and must not mutate the skill by
    # itself. The staged record is then applied through the real approval
    # helper: pending consumed, and the persisted bytes remain exactly the
    # reviewed payload (author normalization is idempotent on already-authored
    # content), so replay cannot diverge from what was approved.
    with open(skill_md, encoding="utf-8") as handle:
        before = handle.read()
    replay = json.loads(smt.skill_manage(
        action="write_file", name="demo", file_path="SKILL.md", file_content=before))
    assert replay.get("staged") is True, replay
    replay_id = replay["pending_id"]
    assert replay_id != staged["pending_id"]
    assert wa.get_pending(wa.SKILLS, replay_id) is not None, \
        "gated reapply must stage, not write"
    with open(skill_md, encoding="utf-8") as handle:
        assert handle.read() == before, "staging alone must not mutate the skill"
    ok, message = _apply_staged_skill_record(wa, smt, replay_id)
    assert ok is True, message
    assert wa.get_pending(wa.SKILLS, replay_id) is None, \
        "approved replay must consume its pending record"
    with open(skill_md, encoding="utf-8") as handle:
        assert handle.read() == reviewed, \
            "applied replay bytes must stay identical to the reviewed payload"


def test_deleted_pending_record_cannot_mutate_skill(hermes_home):
    from tools import skill_manager_tool as smt
    from approval import write_approval as wa

    skill_dir = os.path.join(hermes_home, "skills", "demo")
    os.makedirs(skill_dir)
    skill_md = os.path.join(skill_dir, "SKILL.md")
    original = "---\nname: demo\ndescription: Use when testing.\nversion: 1.0.0\n---\nold\n"
    with open(skill_md, "w", encoding="utf-8") as handle:
        handle.write(original)
    record = smt.stage_skill_write(
        {"action": "patch", "name": "demo", "old_string": "old", "new_string": "new"},
        summary="patch demo",
        origin="foreground",
    )
    assert wa.discard_pending(wa.SKILLS, record["id"]) is True
    ok, message = _apply_staged_skill_record(wa, smt, record["id"])
    assert ok is False
    assert "disappeared" in message.lower()
    assert open(skill_md, encoding="utf-8").read() == original


def test_tampered_pending_payload_cannot_mutate_skill(hermes_home):
    from tools import skill_manager_tool as smt
    from approval import write_approval as wa

    skill_dir = os.path.join(hermes_home, "skills", "demo")
    os.makedirs(skill_dir)
    skill_md = os.path.join(skill_dir, "SKILL.md")
    original = "---\nname: demo\ndescription: Use when testing.\nversion: 1.0.0\n---\nold\n"
    with open(skill_md, "w", encoding="utf-8") as handle:
        handle.write(original)
    record = smt.stage_skill_write(
        {"action": "patch", "name": "demo", "old_string": "old", "new_string": "new"},
        summary="patch demo",
        origin="foreground",
    )
    path = os.path.join(hermes_home, "pending", "skills", f"{record['id']}.json")
    raw = json.loads(open(path, encoding="utf-8").read())
    raw["payload"]["new_string"] = "tampered"
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(raw, handle)
    ok, message = _apply_staged_skill_record(wa, smt, record["id"])
    assert ok is False
    assert "hash mismatch" in message.lower()
    assert open(skill_md, encoding="utf-8").read() == original


def test_apply_claim_is_durable_and_failed_callback_restores_pending(
    hermes_home,
):
    from approval import write_approval as wa

    record = wa.stage_write(
        wa.MEMORY,
        {"action": "add", "target": "memory", "content": "claim"},
        summary="claim",
        origin="foreground",
    )
    path = Path(hermes_home) / "pending" / "memory" / f"{record['id']}.json"
    observed = {}

    def refuse(current):
        on_disk = json.loads(path.read_text(encoding="utf-8"))
        observed["callback_state"] = current["state"]
        observed["disk_state"] = on_disk["state"]
        return False, "synthetic refusal"

    ok, message = wa.apply_pending_record(wa.MEMORY, record["id"], refuse)
    restored = json.loads(path.read_text(encoding="utf-8"))
    assert ok is False
    assert message == "synthetic refusal"
    assert observed == {"callback_state": "applying", "disk_state": "applying"}
    assert restored["state"] == "pending"
    assert "applying_started_at" not in restored


def test_callback_exception_restores_pending_record(hermes_home):
    from approval import write_approval as wa

    record = wa.stage_write(
        wa.MEMORY,
        {"action": "add", "target": "memory", "content": "claim"},
        summary="claim",
        origin="foreground",
    )

    def explode(_current):
        raise RuntimeError("synthetic callback failure")

    ok, message = wa.apply_pending_record(wa.MEMORY, record["id"], explode)
    restored = wa.get_pending(wa.MEMORY, record["id"])
    assert ok is False
    assert "synthetic callback failure" in message
    assert restored is not None
    assert restored.get("state", "pending") == "pending"


def test_consume_failure_quarantines_and_blocks_replay_and_reject(
    hermes_home, monkeypatch
):
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    from approval import write_approval as wa

    record = wa.stage_write(
        wa.MEMORY,
        {"action": "add", "target": "memory", "content": "claim"},
        summary="claim",
        origin="foreground",
    )
    path = Path(hermes_home) / "pending" / "memory" / f"{record['id']}.json"
    real_unlink = Path.unlink

    def fail_record_unlink(self, *args, **kwargs):
        if self == path:
            raise OSError("synthetic consume failure")
        return real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_record_unlink)
    calls = {"count": 0}

    def succeeds(current):
        calls["count"] += 1
        assert wa.consume_pending_apply_capability(wa.MEMORY, current["payload"])
        return True, "target applied"

    first_ok, first_message = wa.apply_pending_record(
        wa.MEMORY, record["id"], succeeds
    )
    second_ok, second_message = wa.apply_pending_record(
        wa.MEMORY, record["id"], succeeds
    )
    quarantined = wa.get_pending(wa.MEMORY, record["id"])
    pending_output = handle_pending_subcommand(wa.MEMORY, ["pending"])
    reject_output = handle_pending_subcommand(
        wa.MEMORY, ["reject", record["id"]]
    )

    assert first_ok is False
    assert "may already be mutated" in first_message
    assert second_ok is False
    assert "quarantined" in second_message
    assert calls["count"] == 1
    assert quarantined is not None and quarantined["state"] == "applying"
    assert pending_output is not None and "recovery required" in pending_output
    assert reject_output is not None and "reconcile its target" in reject_output
    assert wa.discard_pending(wa.MEMORY, record["id"]) is False


def test_success_without_capability_consumption_is_not_committed(hermes_home):
    from approval import write_approval as wa

    record = wa.stage_write(
        wa.MEMORY,
        {"action": "add", "target": "memory", "content": "claim"},
        summary="claim",
        origin="foreground",
    )

    ok, message = wa.apply_pending_record(
        wa.MEMORY,
        record["id"],
        lambda _current: (True, "dishonest success"),
    )
    restored = wa.get_pending(wa.MEMORY, record["id"])
    assert ok is False
    assert "without consuming" in message
    assert restored is not None and restored.get("state", "pending") == "pending"


def test_failure_after_capability_consumption_is_quarantined(hermes_home):
    from approval import write_approval as wa

    record = wa.stage_write(
        wa.MEMORY,
        {"action": "add", "target": "memory", "content": "claim"},
        summary="claim",
        origin="foreground",
    )

    def ambiguous_failure(current):
        assert wa.consume_pending_apply_capability(wa.MEMORY, current["payload"])
        return False, "synthetic late failure"

    ok, message = wa.apply_pending_record(
        wa.MEMORY, record["id"], ambiguous_failure
    )
    quarantined = wa.get_pending(wa.MEMORY, record["id"])
    assert ok is False
    assert "remains quarantined" in message
    assert quarantined is not None and quarantined["state"] == "applying"


def test_pending_apply_capability_cannot_be_forged_outside_record_apply(hermes_home):
    from approval import write_approval as wa

    payload = {"action": "add", "target": "memory", "content": "claim"}
    assert wa.consume_pending_apply_capability(wa.MEMORY, payload) is False


def test_direct_memory_pending_apply_without_live_record_is_rejected(hermes_home):
    from tools.memory_tool import MemoryStore, apply_memory_pending

    store = MemoryStore()
    store.load_from_disk()
    assert store.add("memory", "existing fact")["success"]
    before = store._path_for("memory").read_bytes()
    result = apply_memory_pending({"action": "add", "target": "memory", "content": "claim"}, store)
    assert result["success"] is False
    assert "capability is not live" in result["error"]
    assert store._path_for("memory").read_bytes() == before


def test_restaging_a_claimed_write_returns_the_claimed_record(hermes_home):
    from approval import write_approval as wa

    payload = {"action": "add", "target": "memory", "content": "claim"}
    record = wa.stage_write(
        wa.MEMORY, payload, summary="claim", origin="foreground"
    )
    observed = {}

    def inspect_while_claimed(_current):
        duplicate = wa.stage_write(
            wa.MEMORY, payload, summary="retry", origin="foreground"
        )
        observed.update(duplicate)
        return False, "leave retryable"

    ok, _ = wa.apply_pending_record(
        wa.MEMORY, record["id"], inspect_while_claimed
    )
    assert ok is False
    assert observed["id"] == record["id"]
    assert observed["state"] == "applying"


def test_pending_id_collision_never_overwrites_existing_record(
    hermes_home, monkeypatch
):
    from approval import write_approval as wa

    values = iter(["a" * 32, "a" * 32, "c" * 32])

    class FakeUUID:
        def __init__(self, value):
            self.hex = value

    monkeypatch.setattr(wa.uuid, "uuid4", lambda: FakeUUID(next(values)))
    first = wa.stage_write(
        wa.MEMORY,
        {"action": "add", "target": "memory", "content": "one"},
        summary="one",
        origin="foreground",
    )
    second = wa.stage_write(
        wa.MEMORY,
        {"action": "add", "target": "memory", "content": "two"},
        summary="two",
        origin="foreground",
    )
    assert first["id"] == "a" * 8
    assert second["id"] == "c" * 8
    first_live = wa.get_pending(wa.MEMORY, first["id"])
    second_live = wa.get_pending(wa.MEMORY, second["id"])
    assert first_live is not None
    assert second_live is not None
    assert first_live["payload"]["content"] == "one"
    assert second_live["payload"]["content"] == "two"


def test_legacy_pending_is_visible_but_not_approvable(
    hermes_home,
):
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    from approval import write_approval as wa
    from tools.memory_tool import MemoryStore

    pending_id = "deadbeef"
    directory = Path(hermes_home) / "pending" / "memory"
    directory.mkdir(parents=True)
    path = directory / f"{pending_id}.json"
    path.write_text(
        json.dumps(
            {
                "id": pending_id,
                "subsystem": "memory",
                "action": "add",
                "summary": "legacy",
                "created_at": 1,
                "payload": {
                    "action": "add",
                    "target": "memory",
                    "content": "legacy claim",
                },
            }
        ),
        encoding="utf-8",
    )
    listed = handle_pending_subcommand(wa.MEMORY, ["pending"])
    approved = handle_pending_subcommand(
        wa.MEMORY,
        ["approve", pending_id],
        memory_store=MemoryStore(),
    )
    assert listed is not None and "legacy — restage required" in listed
    assert approved is not None
    assert "Approved 0" in approved
    assert "current schema" in approved
    assert path.exists()


def test_legacy_pending_id_is_listed_not_crashed(hermes_home):
    """A record staged under the earlier 32-character ids is still listed, and can be approved."""
    from tools.memory_tool import load_on_disk_store

    pending_id = "0123456789abcdef" * 2
    payload = {"action": "add", "target": "memory", "content": "staged before the upgrade"}
    # sha256 of {"action":"add","content":"staged before the upgrade","target":"memory"}
    digest = "e894c26613178b16842e0c338c0971d874078dadbc3d89ac19489a7126408872"
    path = Path(hermes_home) / "pending" / "memory" / f"{pending_id}.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({
        "schema_version": 2, "id": pending_id, "subsystem": "memory", "action": "add", "summary": "old id",
        "origin": "foreground", "created_at": 1.5, "state": "pending", "payload": payload,
        "payload_sha256": digest, "persisted": True}), encoding="utf-8")

    listed = commands.handle_pending_subcommand(wa.MEMORY, ["pending"])
    assert f"  {pending_id}  old id" in listed.splitlines()
    store = load_on_disk_store()
    approved = commands.handle_pending_subcommand(wa.MEMORY, ["approve", pending_id], memory_store=store)
    assert approved == "Approved 1 memory write(s)."
    assert store.memory_entries == ["staged before the upgrade"] and not path.exists()


def test_manual_quarantine_resolution_preserves_evidence(hermes_home):
    from approval import write_approval as wa

    first = wa.stage_write(
        wa.MEMORY,
        {"action": "add", "target": "memory", "content": "applied"},
        summary="applied",
        origin="foreground",
    )

    def ambiguous(current):
        assert wa.consume_pending_apply_capability(wa.MEMORY, current["payload"])
        return False, "synthetic ambiguous result"

    ok, _ = wa.apply_pending_record(wa.MEMORY, first["id"], ambiguous)
    assert ok is False
    resolved, _ = wa.resolve_applying(wa.MEMORY, first["id"], "applied")
    archive = (
        Path(hermes_home)
        / "pending"
        / "memory"
        / "resolved"
        / f"{first['id']}.json"
    )
    assert resolved is True
    assert wa.get_pending(wa.MEMORY, first["id"]) is None
    tombstone = json.loads(archive.read_text(encoding="utf-8"))
    assert tombstone["record"]["payload_sha256"] == first["payload_sha256"]

    second = wa.stage_write(
        wa.MEMORY,
        {"action": "add", "target": "memory", "content": "not applied"},
        summary="not applied",
        origin="foreground",
    )
    ok, _ = wa.apply_pending_record(wa.MEMORY, second["id"], ambiguous)
    assert ok is False
    resolved, _ = wa.resolve_applying(
        wa.MEMORY, second["id"], "not-applied"
    )
    restored = wa.get_pending(wa.MEMORY, second["id"])
    assert resolved is True
    assert restored is not None and restored["state"] == "pending"


def test_memory_pending_add_applies_after_unrelated_target_change(hermes_home):
    """An add is append-only, so a change to other entries since staging does not stale it
    (a whole-file guard would refuse it)."""
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    from approval import write_approval as wa
    from tools.memory_tool import MemoryStore, memory_tool

    _set_approval("memory", True)
    staging = MemoryStore()
    staging.load_from_disk()
    staged = json.loads(memory_tool("add", "memory", "approved fact", store=staging))
    target = Path(hermes_home) / "memories" / "MEMORY.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("foreign fact", encoding="utf-8")

    current = MemoryStore()
    current.load_from_disk()
    output = handle_pending_subcommand(wa.MEMORY, ["approve", staged["pending_id"]], memory_store=current)
    assert "Approved 1" in output, output
    assert current.memory_entries == ["foreign fact", "approved fact"]
    assert wa.get_pending(wa.MEMORY, staged["pending_id"]) is None


def test_memory_pending_guard_allows_exact_unchanged_apply(hermes_home):
    from hermes_cli.write_approval_commands import handle_pending_subcommand
    from approval import write_approval as wa
    from tools.memory_tool import MemoryStore, memory_tool

    _set_approval("memory", True)
    store = MemoryStore()
    store.load_from_disk()
    staged = json.loads(memory_tool("add", "memory", "exact fact", store=store))
    output = handle_pending_subcommand(
        wa.MEMORY,
        ["approve", staged["pending_id"]],
        memory_store=store,
    )
    assert output is not None
    assert "Approved 1" in output
    assert store.memory_entries == ["exact fact"]
    assert wa.get_pending(wa.MEMORY, staged["pending_id"]) is None


def test_skill_guard_and_mutation_share_one_writer_lock(hermes_home, monkeypatch):
    from tools import skill_manager_tool as smt
    from approval import write_approval as wa

    skill_dir = Path(hermes_home) / "skills" / "demo"
    skill_dir.mkdir(parents=True)
    skill_md = skill_dir / "SKILL.md"
    original = (
        "---\nname: demo\ndescription: Use when testing lock CAS.\n"
        "version: 1.0.0\n---\nold\n"
    )
    skill_md.write_text(original, encoding="utf-8")
    record = smt.stage_skill_write(
        {
            "action": "patch",
            "name": "demo",
            "old_string": "old",
            "new_string": "approved",
        },
        summary="approved patch",
        origin="foreground",
    )
    verified = threading.Event()
    release = threading.Event()
    real_verify = smt._verify_skill_write_guard

    def paused_verify(payload):
        real_verify(payload)
        verified.set()
        assert release.wait(5)

    monkeypatch.setattr(smt, "_verify_skill_write_guard", paused_verify)
    results = {}

    def approve():
        results["approved"] = _apply_staged_skill_record(
            wa, smt, record["id"]
        )

    def competing_write():
        results["competing"] = json.loads(
            smt.skill_manage(
                action="patch",
                name="demo",
                old_string="old",
                new_string="foreign",
            )
        )

    approval_thread = threading.Thread(target=approve)
    approval_thread.start()
    assert verified.wait(5)
    competing_thread = threading.Thread(target=competing_write)
    competing_thread.start()
    assert competing_thread.is_alive()
    release.set()
    approval_thread.join(5)
    competing_thread.join(5)
    assert not approval_thread.is_alive()
    assert not competing_thread.is_alive()
    assert results["approved"][0] is True
    assert results["competing"]["success"] is False
    assert "approved" in skill_md.read_text(encoding="utf-8")
    assert "foreign" not in skill_md.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Staged-write review hint is surface-aware (#98330)
# ---------------------------------------------------------------------------

def _stage_one_memory_write(fact="surface hint fact"):
    # Distinct facts per call: the pending store deduplicates identical payloads.
    from tools.memory_tool import memory_tool, MemoryStore
    store = MemoryStore(); store.load_from_disk()
    r = json.loads(memory_tool("add", "memory", fact, store=store))
    assert r.get("staged") is True, r
    return r


def test_staged_hint_names_the_review_command_on_slash_surfaces(hermes_home):
    from approval import write_approval as wa
    _set_approval("memory", True)
    r = _stage_one_memory_write()
    # No headless markers bound (plain foreground turn) → the slash hint stands.
    assert "/memory pending" in r["message"], r["message"]
    assert wa.pending_count("memory") == 1


def test_staged_hint_names_the_pending_dir_on_headless_surfaces(hermes_home, monkeypatch):
    from approval import write_approval as wa
    _set_approval("memory", True)
    monkeypatch.setenv("HERMES_CRON_SESSION", "1")
    r = _stage_one_memory_write()
    assert "review with /memory pending" not in r["message"], r["message"]
    assert "pending records live in" in r["message"]
    assert os.path.join(hermes_home, "pending", wa.MEMORY) in r["message"]
    monkeypatch.delenv("HERMES_CRON_SESSION")

    monkeypatch.setenv("HERMES_KANBAN_TASK", "task-7")
    r = _stage_one_memory_write("kanban surface hint fact")
    assert "review with /memory pending" not in r["message"], r["message"]
    monkeypatch.delenv("HERMES_KANBAN_TASK")

    monkeypatch.setenv("HERMES_SESSION_PLATFORM", "api_server")
    r = _stage_one_memory_write("api surface hint fact")
    assert "review with /memory pending" not in r["message"], r["message"]
    assert "pending records live in" in r["message"]
    monkeypatch.delenv("HERMES_SESSION_PLATFORM")
    assert wa.pending_count("memory") == 3


def test_staged_skill_reply_names_record_id_and_commands(hermes_home):
    """The staged reply names the record and the exact commands, so the user does not have to list
    pending writes to find what to approve."""
    from tools import skill_manager_tool as smt
    _set_approval("skills", True)
    content = "---\nname: named\ndescription: Use when testing the staged reply.\n---\n# Named\nbody\n"
    staged = json.loads(smt.skill_manage(action="create", name="named", content=content))
    pid = staged["pending_id"]
    assert f"Staged for approval as {pid} " in staged["message"], staged["message"]
    assert f"/skills diff {pid}, then /skills approve {pid}" in staged["message"], staged["message"]
    _set_approval("memory", True)
    memory = _stage_one_memory_write("named reply fact")
    assert f"/memory pending, then /memory approve {memory['pending_id']}" in memory["message"], memory["message"]


def test_staged_hint_keeps_command_for_chat_gateway_platform(hermes_home, monkeypatch):
    _set_approval("memory", True)
    monkeypatch.setenv("HERMES_SESSION_PLATFORM", "telegram")
    r = _stage_one_memory_write()
    assert "/memory pending" in r["message"], r["message"]


@pytest.mark.parametrize("kind", ["skills", "memory"])
@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_pending_command_requires_exact_staged_id(hermes_home, monkeypatch, kind, verb):
    applied = []

    def apply_one(subsystem, record, store):
        applied.append(record["id"])
        return wa.consume_pending_apply_capability(subsystem, record["payload"]), "", {}

    monkeypatch.setattr(commands, "_apply_one", apply_one)
    item = wa.stage_write(kind, {}, summary="marker", origin="foreground")
    pid = item["id"]
    reply = commands.handle_pending_subcommand(kind, [verb, "./" + pid])
    assert reply and reply.startswith("No pending")
    assert wa.get_pending(kind, pid) == item
    assert not applied

    reply = commands.handle_pending_subcommand(kind, [verb, pid])
    assert reply and reply.startswith("Approved 1" if verb == "approve" else "Rejected pending")
    assert applied == ([pid] if verb == "approve" else [])
    assert wa.get_pending(kind, pid) is None


@pytest.mark.parametrize("kind", ["skills", "memory"])
@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_pending_record_must_match_filename(hermes_home, kind, verb):
    item = wa.stage_write(kind, {}, summary="marker", origin="foreground")
    path = wa._pending_path(kind, item["id"])
    other = "00000000" if item["id"] != "00000000" else "11111111"
    copy = path.with_name(f"{other}.json")
    copy.write_bytes(path.read_bytes())
    reply = commands.handle_pending_subcommand(kind, [verb, other])
    assert reply and reply.startswith("No pending")
    assert copy.exists() and path.exists()
    assert wa.list_pending(kind) == [item]
    path.unlink()
    reply = commands.handle_pending_subcommand(kind, ["pending"])
    assert reply and reply.startswith("No pending")


@pytest.mark.parametrize("key", ["", "1234567", "123456789", "ABCDEF12", "abcdef1g", "abcdef12\n",
                                 "a" * 31, "a" * 33, "../" + "a" * 29])
def test_pending_path_refuses_anything_but_a_minted_id(hermes_home, key):
    with pytest.raises(ValueError):
        wa._pending_path(wa.MEMORY, key)


@pytest.mark.parametrize("case", ["locked_flat", "locked_batch", "long_description"])
def test_predictable_skill_replay_refusal_leaves_record_pending(hermes_home, case):
    """A lock (or the description budget) refuses an approved replay BEFORE the
    one-shot capability is consumed, so the record returns to pending instead of sticking in
    applying; after unlocking, the same record approves."""
    from tools import skill_manager_tool as smt
    from tools import skill_usage
    from approval import write_approval as wa

    skill_md = Path(hermes_home) / "skills" / "demo" / "SKILL.md"
    skill_md.parent.mkdir(parents=True)
    original = "---\nname: demo\ndescription: Use when testing locks.\n---\nold\n"
    skill_md.write_text(original, encoding="utf-8")
    op = {"action": "patch", "name": "demo", "old_string": "old", "new_string": "new"}
    if case == "long_description":
        op.update(old_string="Use when testing locks.", new_string="Use when " + "x" * 80 + ".")
    payload = {"action": "batch", "name": None, "operations": [op]} if case == "locked_batch" else op
    record = smt.stage_skill_write(payload, summary="demo", origin="foreground")
    if case != "long_description":
        skill_usage.set_locked("demo", True)

    ok, message = _apply_staged_skill_record(wa, smt, record["id"])
    assert ok is False
    assert ("unlock" if case != "long_description" else "description") in message
    assert wa.get_pending(wa.SKILLS, record["id"])["state"] == "pending"
    assert skill_md.read_text(encoding="utf-8") == original
    if case != "long_description":
        skill_usage.set_locked("demo", False)
        ok, message = _apply_staged_skill_record(wa, smt, record["id"])
        assert ok is True, message
        assert "new" in skill_md.read_text(encoding="utf-8")


def test_skill_replay_preview_follows_aliases_to_one_skill_md(hermes_home):
    """Batch ops naming ``demo`` and ``cat/demo`` edit one SKILL.md; the preview must add
    both description changes up, or the replay refuses after consuming the capability."""
    from tools import skill_manager_tool as smt
    from approval import write_approval as wa

    skill_md = Path(hermes_home) / "skills" / "cat" / "demo" / "SKILL.md"
    skill_md.parent.mkdir(parents=True)
    original = "---\nname: demo\ndescription: Use when testing locks.\n---\nold\n"
    skill_md.write_text(original, encoding="utf-8")
    ops = [{"action": "patch", "name": "demo", "old_string": "testing", "new_string": "testing" + "x" * 20},
           {"action": "patch", "name": "cat/demo", "old_string": "locks.", "new_string": "locks" + "y" * 20 + "."}]
    record = smt.stage_skill_write({"action": "batch", "name": None, "operations": ops}, summary="demo",
                                   origin="foreground")
    ok, message = _apply_staged_skill_record(wa, smt, record["id"])
    assert ok is False and "description" in message.lower(), message
    assert wa.get_pending(wa.SKILLS, record["id"])["state"] == "pending"
    assert skill_md.read_text(encoding="utf-8") == original


def test_lock_landing_during_an_approved_replay_waits_for_it(hermes_home, monkeypatch):
    """``hermes curator lock`` takes the skill's write lock, so it cannot land between the
    replay's pre-consumption lock check and its write (which would strand the record in applying)."""
    from tools import skill_manager_tool as smt
    from tools import skill_usage
    from approval import write_approval as wa

    skill_md = Path(hermes_home) / "skills" / "demo" / "SKILL.md"
    skill_md.parent.mkdir(parents=True)
    skill_md.write_text("---\nname: demo\ndescription: Use when testing locks.\n---\nold\n", encoding="utf-8")
    record = smt.stage_skill_write({"action": "patch", "name": "demo", "old_string": "old", "new_string": "new"},
                                   summary="demo", origin="foreground")
    real_consume, lockers = wa.consume_pending_apply_capability, []

    def consume_then_race_a_lock(*args):
        consumed = real_consume(*args)
        locker = threading.Thread(target=skill_usage.set_locked, args=("demo", True))
        locker.start()
        locker.join(0.5)
        lockers.append(locker)
        return consumed

    monkeypatch.setattr(wa, "consume_pending_apply_capability", consume_then_race_a_lock)
    ok, message = _apply_staged_skill_record(wa, smt, record["id"])
    lockers[0].join(5)
    assert ok is True, message
    assert wa.get_pending(wa.SKILLS, record["id"]) is None and "new" in skill_md.read_text(encoding="utf-8")
    assert skill_usage.is_locked("demo")
