"""Smart case for content search: an all-lowercase pattern ignores case, any uppercase literal
letter makes it case-sensitive (ripgrep's ``--smart-case``; the grep fallback gets ``-i``)."""

import shutil
from pathlib import Path

import pytest

from terminal_backends.local import LocalEnvironment
from tools.builtin.files.operations import ShellFileOperations
from tools.builtin.files.search import _smart_case_ignores


@pytest.mark.parametrize("pattern, expected", [
    ("велосипед", True),
    ("single.?speed|велосипед", True),
    ("Велосипед", False),
    ("ВЕЛОСИПЕД", False),
    ("todo|Fixme", False),
    # no literal letter: rg applies no smart case, so the match stays exact
    ("", False),
    (r"[[:upper:]]+", False),
    (r"\S+\d", False),
    # an escape is no literal, but a lowercase literal beside it still counts
    (r"\S+foo", True),
    (r"foo[[:upper:]]", True),
    # an escaped backslash is a literal backslash, so the letter after it counts
    (r"foo\\D", False),
])
def test_smart_case_ignores(pattern, expected):
    assert _smart_case_ignores(pattern) is expected


@pytest.fixture(params=["rg", "grep"])
def search(tmp_path, monkeypatch, request):
    """``search(pattern)`` over an invented notes tree with one real engine; the caller's locale is C."""
    if not shutil.which(request.param):
        pytest.skip(f"{request.param} not installed")
    monkeypatch.setenv("LC_ALL", "C")
    (tmp_path / "note.md").write_text("# Велосипед v7\nSINGLE SPEED\nunrelated\n", encoding="utf-8")
    (tmp_path / "long.txt").write_text("q" * 1200 + "WideNeedle" + "z" * 300 + "\n", encoding="utf-8")
    ops = ShellFileOperations(LocalEnvironment(cwd=str(tmp_path)), cwd=str(tmp_path))
    has_command = ops.shell.has_command
    monkeypatch.setattr(ops.shell, "has_command", lambda cmd, cwd=None: (
        cmd == request.param if cmd in ("rg", "grep") else has_command(cmd, cwd=cwd)))

    def run(pattern, path=tmp_path):
        result = ops.search(pattern, path=str(path), target="content")
        assert result.error is None, result.error
        return result

    run.engine = request.param
    return run


def _lines(result):
    return sorted(m.content for m in result.matches)


def test_lowercase_pattern_finds_capitalised_lines(search):
    assert _lines(search("велосипед")) == ["# Велосипед v7"]
    assert _lines(search("single.?speed|велосипед")) == ["# Велосипед v7", "SINGLE SPEED"]


def test_capital_in_pattern_stays_case_sensitive(search):
    assert _lines(search("Велосипед")) == ["# Велосипед v7"]
    assert _lines(search("ВЕЛОСИПЕД")) == []
    assert _lines(search("Single")) == []


def test_root_under_a_hidden_dir_follows_the_same_rule(search, tmp_path):
    """The grep fallback takes its ``find -exec`` form there."""
    hidden = tmp_path / ".notes"
    hidden.mkdir()
    (hidden / "a.md").write_text("Велосипед\n", encoding="utf-8")
    assert _lines(search("велосипед", hidden)) == ["Велосипед"]
    assert _lines(search("ВЕЛОСИПЕД", hidden)) == []


def test_hints_and_long_line_previews_follow_the_same_rule(search, tmp_path):
    """The follow-up rg runs (zero-match probes, hidden counts, match window) fold case like the search."""
    if search.engine != "rg":
        pytest.skip("rg-only follow-ups")
    assert "WideNeedle" in search("wideneedle").matches[0].content
    hidden = tmp_path / ".hidden"
    hidden.mkdir()
    (hidden / "secret.md").write_text("Паром\n", encoding="utf-8")
    result = search("паром")
    assert result.total_count == 0 and "hidden or gitignored" in result.warning and "secret.md" in result.warning
    ops = ShellFileOperations(LocalEnvironment(cwd=str(tmp_path)), cwd=str(tmp_path))
    assert [Path(p).name for p in ops.hidden_match_counts("паром", str(tmp_path))] == ["secret.md"]
