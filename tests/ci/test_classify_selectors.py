"""dlz: how much of a selected lane the fork's CI runs (the selectors of scripts/ci/classify_changes.py).

``py_scope``/``py_roots`` pick the pytest subtrees. An unmapped file runs everything: we may run a test we did not need, never skip one a
change could have broken. The lanes themselves are upstream's table in test_classify_changes.py.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, _REPO / "scripts" / "ci" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


classify = _load("classify_changes").classify
resolve_roots = _load("select_test_roots").resolve_roots

FULL = ("full", [["tests"]])
OFF = ("none", [])
_TOOL_X = ["tests/tools/test_x*.py", "tests/test_x*.py", "tests/tools/"]
_PLUGIN_DOCS = "tests/hermes_cli/test_plugin_docs_public_imports.py"

PYTHON = {
    "cron module → its subtree": (["cron/x.py"], ("selective", [["tests/cron/test_x*.py", "tests/test_x*.py", "tests/cron/"]])),
    "gateway module → gateway + relay": (
        ["gateway/run.py"],
        ("selective", [["tests/gateway/test_run*.py", "tests/relay/test_run*.py", "tests/test_run*.py", "tests/gateway/", "tests/relay/"]])),
    "one group per file": (["tools/x.py", "tests/agent/test_foo.py"], ("selective", [_TOOL_X, ["tests/agent/test_foo.py"]])),
    "docs page → docs tests": (["apps/docs/content/en/user-guide/bot-mode.md"], ("selective", [["tests/docs_site/"]])),
    "developer guide → also the plugin-docs import check": (
        ["apps/docs/content/en/developer-guide/plugins/index.md"], ("selective", [["tests/docs_site/", _PLUGIN_DOCS]])),
    "image tests run in the image job, not as a root": (["tests/docker/test_x.py", "tools/x.py"], ("selective", [_TOOL_X])),
    "root hub module → full": (["model_tools.py"], FULL),
    "package without a mapped subtree → full": (["persistence/x.py"], FULL),
    "shared fakes → full": (["tests/fakes/fake_gateway.py"], FULL),
    "conftest → full": (["tests/conftest.py"], FULL),
    "mapped + unmapped → full": (["agent/x.py", "tui_gateway/server.py"], FULL),
    "prose → none": (["README.md"], OFF),
    "CI change → full": ([".github/workflows/tests.yml"], FULL),
    "no diff → full": ([], FULL),
}

@pytest.mark.parametrize("files,expected", PYTHON.values(), ids=PYTHON.keys())
def test_python_scope(files, expected):
    got = classify(files)
    assert (got["py_scope"], json.loads(got["py_roots"])) == expected


@pytest.mark.parametrize("files,mode", [([], "full"), ([".github/workflows/ci.yaml"], "full"), (["agent/x.py"], "selective")])
def test_mode(files, mode):
    assert classify(files)["mode"] == mode


def test_every_mapped_test_root_exists():
    """A folder upstream moved leaves its mapping dead, and a dead root silently selects nothing."""
    mod = _load("classify_changes")
    roots = {root for mapped in (*mod._PY_TEST_SUBTREES.values(), *mod._PY_EXTRA_ROOTS.values()) for root in mapped}
    assert not {root for root in roots if not resolve_roots([[root]], str(_REPO))}
    assert not {source for source in mod._PY_TEST_SUBTREES if not (_REPO / source).exists()}


def test_whatsapp_adapter_change_selects_its_gateway_tests():
    """The adapter's suites live in tests/gateway/, outside the plugins/ subtree."""
    groups = json.loads(classify(["plugins/platforms/whatsapp/adapter.py"])["py_roots"])
    expected = {p.relative_to(_REPO).as_posix() for p in (_REPO / "tests/gateway").glob("test_whatsapp*.py")}
    assert expected and expected <= set(resolve_roots(groups, str(_REPO)))
