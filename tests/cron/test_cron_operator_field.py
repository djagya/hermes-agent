"""Operator field: ``/api/jobs`` entries carry ``last_answer_tail`` (the newest saved run answer's
end) and cron delivery drops ``OPERATOR:`` lines, so the operator's failure watch can read a setup
fault from the saved run while the chat gets no extra noise (D-1914 c)."""
from unittest.mock import patch

import pytest

import cron.jobs as cron_jobs
import cron.scheduler as sched
from cron.scheduler_prompt import (
    _PROMPT_FRAME, _PROMPT_HEADING, _PROMPT_SEPARATOR, _RESPONSE_FRAME, _RESPONSE_HEADING,
    _RESPONSE_TERMINATOR, _archive_answer,
)


def _agent_doc(prompt: str, response: str) -> str:
    """A run document as ``run_job`` writes it (length-framed prompt and response)."""
    return (
        f"# Cron Job: j\n\n{_PROMPT_FRAME}{len(prompt)}\n{_PROMPT_HEADING}{prompt}{_PROMPT_SEPARATOR}"
        f"{_RESPONSE_FRAME}{len(response)}\n{_RESPONSE_HEADING}{response}{_RESPONSE_TERMINATOR}")


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    with cron_jobs.use_cron_store(tmp_path):
        yield tmp_path


def _save(job_id: str, text: str) -> None:
    cron_jobs.save_job_output(job_id, text)


# --- last_answer_tail -------------------------------------------------------


def test_agent_run_gives_the_response_only_never_the_prompt(store):
    _save("j1", _agent_doc("Report faults as OPERATOR: <fault>", "all fine\nOPERATOR: Gmail login expired"))
    tail = cron_jobs._last_answer_tail("j1")
    assert tail == "all fine\nOPERATOR: Gmail login expired"
    assert "Report faults" not in tail


def test_script_run_gives_its_output_doc(store):
    _save("j2", "# Cron Job: s\n\n**Mode:** no_agent\n\nstdout line\n")
    assert "stdout line" in cron_jobs._last_answer_tail("j2")


def test_silent_run_is_none(store):
    _save("j3", _agent_doc("p", "[SILENT]"))
    assert cron_jobs._last_answer_tail("j3") is None


@pytest.mark.parametrize("response", [
    "[SILENT]\nOPERATOR: Gmail login expired",
    "OPERATOR: Gmail login expired\n[SILENT]",
    "NO_REPLY\nOPERATOR: Gmail login expired",
])
def test_silent_answer_with_an_operator_line_keeps_the_tail(store, response):
    _save("j3b", _agent_doc("p", response))
    assert "OPERATOR: Gmail login expired" in cron_jobs._last_answer_tail("j3b")


@pytest.mark.parametrize("doc", [
    "# Cron Job: s\n\n**Job ID:** j\n**Status:** silent\n\nscript said nothing\n",
    "# Cron Job: s\n\nScript gate returned `wakeAgent=false`\n",
    "# Cron Job: s\n\n**Status:** no_change\n",
])
def test_silent_script_and_wake_false_docs_are_none(store, doc):
    _save("j3c", doc)
    assert cron_jobs._last_answer_tail("j3c") is None


def test_archive_answer_judges_a_silent_script_doc_as_none():
    doc = "# Cron Job: s\n\n**Mode:** no_agent\n\nchecked things\n[SILENT]\n"
    assert _archive_answer(doc) is None


def test_newest_file_by_mtime_not_by_name(store):
    import os
    out = cron_jobs._job_output_dir("j3d")
    out.mkdir(parents=True)
    by_name_first, by_name_last = out / "2026-01-01_00-00-00.md", out / "2026-12-31_00-00-00.md"
    by_name_first.write_text(_agent_doc("p", "newest by mtime"))
    by_name_last.write_text(_agent_doc("p", "newest by name"))
    os.utime(by_name_first, (2_000_000_000, 2_000_000_000))
    os.utime(by_name_last, (1_000_000_000, 1_000_000_000))
    assert cron_jobs._last_answer_tail("j3d") == "newest by mtime"


def test_no_output_dir_is_none(store):
    assert cron_jobs._last_answer_tail("never-ran") is None


def test_long_answer_keeps_its_last_4000_chars(store):
    answer = "a" * 6000 + "b" * 4000
    _save("j4", _agent_doc("p", answer))
    assert cron_jobs._last_answer_tail("j4") == "b" * 4000


def test_unreadable_file_is_none_never_raises(store):
    _save("j5", _agent_doc("p", "x"))
    with patch("pathlib.Path.read_text", side_effect=OSError("denied")):
        assert cron_jobs._last_answer_tail("j5") is None


def test_list_jobs_entries_carry_the_field(store):
    job = cron_jobs.create_job(prompt="p", schedule="every 1h")
    _save(job["id"], _agent_doc("p", "done\nOPERATOR: fix me"))
    entry = next(j for j in cron_jobs.list_jobs() if j["id"] == job["id"])
    assert entry["last_answer_tail"] == "done\nOPERATOR: fix me"


# --- delivery strips OPERATOR lines -----------------------------------------


@pytest.mark.parametrize("response, delivered", [
    ("OPERATOR: Gmail login expired", ""),
    ("**OPERATOR:** Gmail login expired", ""),
    ("- `OPERATOR`: Gmail login expired\n**OPERATOR:** second", ""),
    # Quoted lines stay in the chat: the watch (cron_watch.operator_lines) does not match them either.
    ("> OPERATOR: quoted", "> OPERATOR: quoted"),
    ("Inbox ok.\nOPERATOR: Gmail login expired", "Inbox ok."),
    ("Inbox ok.\nOPERATOR: a\nThree mails.", "Inbox ok.\nThree mails."),
    ("[SILENT]\nOPERATOR: Gmail login expired", "[SILENT]"),
    ("Inbox ok. Mentions OPERATOR: mid-line", "Inbox ok. Mentions OPERATOR: mid-line"),
    ("OPERATORS: not the marker\nreport", "OPERATORS: not the marker\nreport"),
    ("[SILENT]", "[SILENT]"),
    ("plain report", "plain report"),
])
def test_compose_strips_operator_lines(response, delivered):
    content, *_ = sched._compose_run_delivery(
        {"id": "j"}, success=True, error=None, final_response=response, output_file=None)
    assert content == delivered


def test_agent_declared_failure_notice_drops_operator_lines():
    content, *_ = sched._compose_run_delivery(
        {"id": "j", "name": "n"}, success=False,
        error="login expired\nOPERATOR: Gmail login expired",
        final_response="", output_file=None, agent_declared=True)
    assert "login expired" in content
    assert "OPERATOR" not in content


def test_alert_tail_error_line_never_leaks_an_operator_line():
    job = {"id": "j", "name": "n", "alert_after_consecutive_failures": 1, "failure_streak": 0}
    content, *_ = sched._compose_run_delivery(
        job, success=False, error="login expired\nOPERATOR: Gmail login expired",
        final_response="", output_file=None, agent_declared=True)
    assert "login expired" in content
    assert "Failed 1 run in a row" in content
    assert "OPERATOR" not in content


def test_failure_with_only_an_operator_line_still_notifies():
    content, *_ = sched._compose_run_delivery(
        {"id": "j", "name": "n"}, success=False,
        error=sched._cron_failure_marker_error("[CRON_FAILURE]\nOPERATOR: x"),
        final_response="", output_file=None, agent_declared=True)
    assert "Cron 'n' failed: Cron agent reported failure. See the full run" in content
    assert "OPERATOR" not in content


def test_failing_script_notice_and_alert_tail_drop_operator_lines():
    job = {"id": "j", "name": "n", "no_agent": True, "alert_after_consecutive_failures": 1,
           "failure_streak": 0}
    error = "Script exited with code 1\nstderr:\nboom: bad token\nstdout:\nOPERATOR: Gmail login expired"
    content, *_ = sched._compose_run_delivery(
        job, success=False, error=error, final_response="", output_file=None)
    assert "boom: bad token" in content
    assert "OPERATOR" not in content


def _run_delivery(response: str, tmp_path):
    job = {"id": "opjob", "name": "op", "deliver": "telegram:123"}
    d = sched._RunDelivery(job=job, success=True, error=None)
    sent = []
    output = _agent_doc("p", response)
    with patch("cron.scheduler._hermes_home", tmp_path), \
         patch.object(sched, "_deliver_result", side_effect=lambda jb, content, **kw: sent.append(content)), \
         cron_jobs.use_cron_store(tmp_path):
        sched._save_compose_deliver(
            d, sched._FireOwnership(job), response, output,
            adapters=None, loop=None, verbose=False, execution_token=None)
        saved = cron_jobs._job_output_dir("opjob").glob("*.md")
        saved_text = next(iter(saved)).read_text(encoding="utf-8")
    return d, sent, saved_text


def test_operator_line_only_delivers_nothing_but_the_saved_output_keeps_it(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    d, sent, saved = _run_delivery("OPERATOR: Gmail login expired", tmp_path)
    assert sent == [] and d.should_deliver is False
    assert "OPERATOR: Gmail login expired" in saved


def test_text_plus_operator_line_delivers_the_text_without_the_line(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    d, sent, saved = _run_delivery("Inbox ok.\nOPERATOR: Gmail login expired", tmp_path)
    assert sent == ["Inbox ok."] and d.should_deliver is True
    assert "OPERATOR: Gmail login expired" in saved


def test_silent_and_plain_runs_behave_as_before(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    d, sent, _ = _run_delivery("[SILENT]", tmp_path)
    assert sent == [] and d.should_deliver is False
    d, sent, _ = _run_delivery("plain report", tmp_path)
    assert sent == ["plain report"] and d.should_deliver is True
