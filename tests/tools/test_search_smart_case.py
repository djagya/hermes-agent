"""Smart case for content search: an all-lowercase pattern ignores case, any
uppercase literal letter makes it case-sensitive (ripgrep's ``--smart-case``).

The grep fallback rejects ``(?i)``, so both engines get the rule from the command
builder: rg via ``--smart-case``, grep via ``-i``.
"""

import shutil

import pytest

from tools.environments.local import LocalEnvironment
from tools.file_operations import ShellFileOperations
from tools.file_operations_search import _smart_case_ignores


def _ops(root):
    return ShellFileOperations(LocalEnvironment(cwd=str(root)), cwd=str(root))


@pytest.mark.parametrize("pattern, expected", [
    ("велосипед", True),
    ("single.?speed|велосипед", True),
    ("Велосипед", False),
    ("ВЕЛОСИПЕД", False),
    ("TODO", False),
    ("todo|Fixme", False),
    ("", False),
    # no literal letter: rg applies no smart case, so the match stays exact
    (r"[[:upper:]]+", False),
    (r"\d+", False),
    (r"\S+\d", False),
    # an escape is no literal, but a lowercase literal beside it still counts
    (r"\S+foo", True),
    (r"\Wfoo\Dbar\Bbaz", True),
    (r"\pL+foo", True),
    (r"\P{Lu}foo", True),
    (r"foo[[:upper:]]", True),
    # a hex / Unicode escape is the character it names, as in rg
    (r"\x41", False),
    (r"\x41foo", False),
    (r"\x{41}bc", False),
    (r"\u0041bc", False),
    (r"\x61bc", True),
    (r"\x{61}bc", True),
    (r"\u{61}bc", True),
    (r"\U00000041bc", False),
    (r"\U00000061bc", True),
    (r"\U{41}bc", False),
    (r"\U{61}1", True),
    # group names and flag groups are no literals; an escaped paren opens no group
    # (each row checked against rg 15.2 --smart-case on a fixture by hand)
    (r"(?P<Name>foo)", True),
    (r"(?<Name>foo)", True),
    (r"(?P<name>FOO)", False),
    (r"(?x)xyz", True),
    (r"(?s)[[:upper:]]+", False),
    (r"\(?P<Name>foo\)", False),
    # an escaped backslash is a literal backslash, so the letter after it counts
    (r"foo\\D", False),
    (r"\SFoo", False),
])
def test_smart_case_ignores(pattern, expected):
    assert _smart_case_ignores(pattern) is expected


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

    @pytest.mark.parametrize("pattern, has_i", [
        ("велосипед", True), ("Велосипед", False), ("foo", True), ("TODO", False),
        (r"[[:upper:]]+", False), (r"\d+", False), (r"\x41", False), (r"\x61bc", True),
    ])
    def test_grep_cmd_ignores_case_only_for_lowercase(self, tmp_path, pattern, has_i):
        parts = _ops(tmp_path)._grep_cmd(["grep", "-rnHE"], pattern, "content", 0)
        assert ("-i" in parts) is has_i

    @pytest.mark.parametrize("pattern, utf8", [
        ("велосипед", True), ("single.?speed|велосипед", True),
        ("foo", False), ("Велосипед", False), ("ВЕЛОСИПЕД", False), (r"\d+", False),
    ])
    def test_grep_cmd_sets_utf8_locale_only_for_non_ascii_ignore_case(self, tmp_path, pattern, utf8):
        parts = _ops(tmp_path)._grep_cmd(["grep", "-rnHE"], pattern, "content", 0)
        assert (parts[:2] == ["env", "LC_ALL=C.UTF-8"]) is utf8
        assert "LC_ALL=C.UTF-8" not in parts[2:]

    @pytest.mark.parametrize("pattern, has_i", [("single.?speed", True), ("SPEED", False)])
    def test_pruned_grep_matches_plain_grep(self, tmp_path, monkeypatch, pattern, has_i):
        ops = _ops(tmp_path)
        cmds = self._recorded(ops, monkeypatch)
        ops._search_with_grep_pruned(pattern, str(tmp_path), None, 50, 0, "content", 0, [])
        assert ("-i" in " ".join(cmds[0]).split()) is has_i

    def test_pruned_grep_runs_under_utf8_locale_inside_find_exec(self, tmp_path, monkeypatch):
        ops = _ops(tmp_path)
        cmds = self._recorded(ops, monkeypatch)
        ops._search_with_grep_pruned("велосипед", str(tmp_path), None, 50, 0, "content", 0, [])
        assert "-exec env LC_ALL=C.UTF-8 grep" in " ".join(cmds[0])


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


@pytest.mark.skipif(not shutil.which("grep"), reason="needs a grep binary")
def test_grep_fallback_folds_cyrillic_case_in_c_locale(notes_tree, monkeypatch):
    # The caller's locale is C/POSIX: only the command's own LC_ALL=C.UTF-8 can fold it.
    monkeypatch.setenv("LC_ALL", "C")
    monkeypatch.delenv("LANG", raising=False)
    assert _lines(_ops(notes_tree), "_search_with_grep", "велосипед", notes_tree) == [
        "# Велосипед 8bar KRZBERG v7"]
