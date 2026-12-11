"""Smart case for content search: an all-lowercase pattern ignores case, any
uppercase literal letter makes it case-sensitive (ripgrep's ``--smart-case``).

The grep fallback rejects ``(?i)``, so both engines get the rule from the command
builder: rg via ``--smart-case``, grep via ``-i``.
"""

import shutil

import pytest

from tools.environments.local import LocalEnvironment
from tools.file_operations import ShellFileOperations
from tools.file_operations_search import _pattern_has_uppercase


def _ops(root):
    return ShellFileOperations(LocalEnvironment(cwd=str(root)), cwd=str(root))


@pytest.mark.parametrize("pattern, expected", [
    ("велосипед", False),
    ("single.?speed|велосипед", False),
    ("Велосипед", True),
    ("ВЕЛОСИПЕД", True),
    ("TODO", True),
    ("todo|Fixme", True),
    ("", False),
    # regex escapes and classes are not uppercase literals
    (r"\S+\d", False),
    (r"\Wfoo\Dbar\Bbaz", False),
    (r"foo\S+", False),
    (r"\pL+foo", False),
    (r"\P{Lu}foo", False),
    (r"\x41foo", False),
    (r"foo[[:upper:]]", False),
    # an escaped backslash is a literal backslash, so the letter after it counts
    (r"foo\\D", True),
    (r"\SFoo", True),
])
def test_pattern_has_uppercase(pattern, expected):
    assert _pattern_has_uppercase(pattern) is expected


class TestCommandBuilders:
    def _recorded(self, ops, monkeypatch):
        cmds = []
        monkeypatch.setattr(ops, "_run_search_pipeline",
                            lambda cmd_parts, *a, **kw: cmds.append(cmd_parts))
        return cmds

    def test_rg_gets_smart_case(self, tmp_path, monkeypatch):
        ops = _ops(tmp_path)
        cmds = self._recorded(ops, monkeypatch)
        ops._search_with_rg("велосипед", str(tmp_path), None, 50, 0, "content", 0,
                            rg_executable="rg")
        assert "--smart-case" in cmds[0]

    @pytest.mark.parametrize("pattern, has_i", [("велосипед", True), ("Велосипед", False)])
    def test_grep_cmd_ignores_case_only_for_lowercase(self, tmp_path, pattern, has_i):
        parts = _ops(tmp_path)._grep_cmd(["grep", "-rnHE"], pattern, "content", 0)
        assert ("-i" in parts) is has_i

    @pytest.mark.parametrize("pattern, has_i", [("single.?speed", True), ("SPEED", False)])
    def test_pruned_grep_matches_plain_grep(self, tmp_path, monkeypatch, pattern, has_i):
        ops = _ops(tmp_path)
        cmds = self._recorded(ops, monkeypatch)
        ops._search_with_grep_pruned(pattern, str(tmp_path), None, 50, 0, "content", 0, [])
        assert ("-i" in " ".join(cmds[0]).split()) is has_i


@pytest.fixture
def notes_tree(tmp_path):
    sport = tmp_path / "SPORT"
    sport.mkdir()
    (sport / "8bar KRZBERG v7.md").write_text(
        "# Велосипед 8bar KRZBERG v7\nSINGLE SPEED\nunrelated\n", encoding="utf-8")
    return tmp_path


_ENGINES = ["_search_with_grep"]
if shutil.which("rg"):
    _ENGINES.append("_search_with_rg")


def _lines(ops, engine, pattern, path):
    result = getattr(ops, engine)(pattern, str(path), None, 50, 0, "content", 0)
    assert result.error is None
    return sorted(m.content for m in result.matches)


@pytest.mark.parametrize("engine", _ENGINES)
class TestRealEngines:
    def test_lowercase_pattern_finds_capitalised_lines(self, engine, notes_tree):
        ops = _ops(notes_tree)
        assert _lines(ops, engine, "велосипед", notes_tree) == ["# Велосипед 8bar KRZBERG v7"]
        both = _lines(ops, engine, "single.?speed|велосипед", notes_tree)
        assert both == ["# Велосипед 8bar KRZBERG v7", "SINGLE SPEED"]

    def test_capital_in_pattern_stays_case_sensitive(self, engine, notes_tree):
        ops = _ops(notes_tree)
        assert _lines(ops, engine, "Велосипед", notes_tree) == ["# Велосипед 8bar KRZBERG v7"]
        assert _lines(ops, engine, "ВЕЛОСИПЕД", notes_tree) == []
        assert _lines(ops, engine, "Single", notes_tree) == []
