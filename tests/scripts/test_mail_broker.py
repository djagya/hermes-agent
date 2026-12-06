"""Mail send broker (docker/sera-toolbox/mail-broker.py) and the guard as its client.

Every refusal of the one-time send approval has a named case here, with a stubbed clock;
test_card_approval_sends_once_end_to_end and test_a_read_needs_no_approval_and_a_send_still_does_end_to_end
run the real guard against a real broker socket.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from email.message import EmailMessage
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GUARD = ROOT / "docker/sera-toolbox/himalaya-guard.sh"
_spec = importlib.util.spec_from_file_location("mail_broker", ROOT / "docker/sera-toolbox/mail-broker.py")
broker = importlib.util.module_from_spec(_spec)
assert _spec.loader
_spec.loader.exec_module(broker)

SHA = "a" * 64
MESSAGE = {"account": "fastmail", "draft_id": "M123abc", "from": "danil@example.com", "sha256": SHA}


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


class Sender:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def __call__(self, key, raw):
        self.calls.append((key, raw))
        return 0, b"sent M999\n", b""


def _send(ledger, sender, **changes):
    request = {"op": "send", **MESSAGE, "raw_b64": base64.b64encode(b"From: x\r\n\r\nbody").decode(), **changes}
    return broker.handle_request(request, ledger, lambda: False, sender)


def _mint(ledger, from_gateway=True, **changes):
    return broker.handle_request({"op": "mint", **MESSAGE, **changes}, ledger, lambda: from_gateway, Sender())


def test_minted_approval_sends_once_and_a_replay_is_refused():
    ledger, sender = broker.Ledger(Clock()), Sender()
    assert _mint(ledger) == {"ok": True}
    first = _send(ledger, sender)
    assert first["ok"] and first["exit"] == 0
    assert base64.b64decode(first["stdout"]) == b"sent M999\n"
    assert sender.calls == [(("fastmail", "M123abc", "danil@example.com", SHA), b"From: x\r\n\r\nbody")]
    replay = _send(ledger, sender)
    assert replay == {"ok": False, "exit": 64, "error": broker.NO_APPROVAL}
    assert len(sender.calls) == 1


def test_send_without_any_approval_is_refused():
    ledger, sender = broker.Ledger(Clock()), Sender()
    assert _send(ledger, sender)["error"] == broker.NO_APPROVAL
    assert sender.calls == []


def test_approval_expires_after_ten_minutes():
    clock = Clock()
    ledger, sender = broker.Ledger(clock), Sender()
    _mint(ledger)
    clock.t += 600
    assert _send(ledger, sender)["error"] == broker.EXPIRED
    _mint(ledger)
    clock.t += 599.9
    assert _send(ledger, sender)["ok"]


@pytest.mark.parametrize(
    "field,value",
    [("sha256", "b" * 64), ("from", "other@example.com"), ("draft_id", "M124abc"), ("account", "azoth")],
)
def test_send_of_another_message_is_refused_and_leaves_the_approval(field, value):
    ledger, sender = broker.Ledger(Clock()), Sender()
    _mint(ledger)
    assert _send(ledger, sender, **{field: value})["error"] == broker.NO_APPROVAL
    assert sender.calls == []
    assert _send(ledger, sender)["ok"]


def test_from_matches_case_insensitively_like_the_guard():
    ledger, sender = broker.Ledger(Clock()), Sender()
    _mint(ledger, **{"from": "Danil@Example.com"})
    assert _send(ledger, sender)["ok"]


def test_mint_from_a_process_that_is_not_the_gateway_is_refused():
    ledger, sender = broker.Ledger(Clock()), Sender()
    refused = _mint(ledger, from_gateway=False)
    assert refused["ok"] is False and "only a Hermes gateway" in refused["error"]
    assert _send(ledger, sender)["error"] == broker.NO_APPROVAL


@pytest.mark.parametrize(
    "request_,error",
    [
        ([], "JSON object"),
        ({"op": "token", **MESSAGE}, "unknown op"),
        ({"op": "mint", **MESSAGE, "sha256": "xyz"}, "invalid sha256"),
        ({"op": "mint", **MESSAGE, "account": "-c /tmp/evil"}, "invalid account"),
        ({"op": "mint", **MESSAGE, "draft_id": "../x"}, "invalid draft id"),
        ({"op": "mint", **MESSAGE, "from": "nobody"}, "invalid From"),
        ({"op": "send", **MESSAGE, "raw_b64": ""}, "message bytes"),
        ({"op": "send", **MESSAGE, "raw_b64": "%%%"}, "message bytes"),
    ],
)
def test_malformed_requests_are_refused(request_, error):
    reply = broker.handle_request(request_, broker.Ledger(Clock()), lambda: True, Sender())
    assert reply["ok"] is False and error in reply["error"]


# --- peer check over a fake /proc -------------------------------------------------------------------


def _proc(tmp_path: Path, procs: dict[int, tuple[int, int, list[str]]]) -> Path:
    """procs: pid -> (ppid, starttime ticks, argv)."""
    for pid, (ppid, started, argv) in procs.items():
        d = tmp_path / str(pid)
        d.mkdir()
        rest = ["S", str(ppid)] + ["0"] * 17 + [str(started)] + ["0"] * 10
        (d / "stat").write_text(f"{pid} (proc name) " + " ".join(rest) + "\n")
        (d / "cmdline").write_bytes("\0".join(argv).encode() + b"\0")
    return tmp_path


GATEWAY = ["/opt/hermes/.venv/bin/python", "/opt/hermes/.venv/bin/hermes", "gateway", "run", "--replace"]
SUPERVISE = ["s6-supervise", "gateway-default"]


@pytest.mark.parametrize(
    "procs,pid,ok",
    [
        ({10: (1, 50, SUPERVISE), 20: (10, 60, GATEWAY)}, 20, True),
        # another profile's gateway (builders, research) does not send Danil's mail
        ({10: (1, 50, ["s6-supervise", "gateway-internalbuilder"]),
          20: (10, 60, ["hermes", "-p", "internalbuilder", "gateway", "run"])}, 20, False),
        # a terminal command: child of the gateway, not of s6-supervise
        ({10: (1, 50, SUPERVISE), 20: (10, 60, GATEWAY), 30: (20, 70, ["python3", "-c", "gateway run"])}, 30, False),
        # a copy of the gateway command line started by a script, not by s6
        ({10: (1, 50, SUPERVISE), 20: (10, 60, GATEWAY), 30: (20, 70, GATEWAY)}, 30, False),
        # s6-supervise of another slot, or of the gateway's logger
        ({10: (1, 50, ["s6-supervise", "dashboard"]), 20: (10, 60, GATEWAY)}, 20, False),
        ({10: (1, 50, ["s6-supervise", "gateway-default/log"]), 20: (10, 60, GATEWAY)}, 20, False),
        # supervised, but not a gateway
        ({10: (1, 50, SUPERVISE), 20: (10, 60, ["hermes", "dashboard"])}, 20, False),
        # the pid was reused after the connection was accepted (accepted at tick 100)
        ({10: (1, 50, SUPERVISE), 20: (10, 101, GATEWAY)}, 20, False),
        # the peer is gone
        ({10: (1, 50, SUPERVISE)}, 20, False),
    ],
)
def test_only_the_s6_supervised_default_gateway_counts_as_the_gateway(tmp_path, procs, pid, ok):
    assert broker.peer_is_gateway(pid, 100, proc=_proc(tmp_path, procs)) is ok


# --- end to end: the real guard as client of a real broker socket -----------------------------------


def _eml(path: Path) -> str:
    msg = EmailMessage()
    msg["From"] = "danil@example.com"
    msg["To"] = "person@example.com"
    msg["Subject"] = "Reviewed"
    msg.set_content("Reviewed body")
    raw = msg.as_bytes()
    path.write_bytes(raw)
    return hashlib.sha256(raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")).hexdigest()


@pytest.fixture
def live_broker():
    sock_dir = tempfile.mkdtemp()  # short path: AF_UNIX paths are limited to ~104 bytes
    path = f"{sock_dir}/broker.sock"
    sender = Sender()
    server = broker.Broker(path, broker.Ledger(Clock()), lambda conn, accepted_at: True, sender, ticks=lambda: 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield path, sender
    server.shutdown()
    server.server_close()
    shutil.rmtree(sock_dir, ignore_errors=True)


def _call(path: str, request: dict) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(path)
        conn.sendall(json.dumps(request).encode() + b"\n")
        with conn.makefile("rb") as replies:
            return json.loads(replies.readline())


def _guard_send(sock: str, eml: Path, digest: str, **extra_env) -> subprocess.CompletedProcess:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HIMALAYA_REAL_BIN": sys.executable,  # never run: sends go to the broker
        "HIMALAYA_BROKER_SOCKET": sock,
        "HIMALAYA_APPROVED_DRAFT_ID": "M123abc",
        "HIMALAYA_APPROVED_FROM": "danil@example.com",
        "HIMALAYA_APPROVED_MESSAGE_SHA256": digest,
        **extra_env,
    }
    return subprocess.run(
        [sys.executable, str(GUARD), "-a", "fastmail", "message", "send", "--", str(eml)],
        capture_output=True, text=True, env=env, timeout=30, check=False,
    )


def test_card_approval_sends_once_end_to_end(live_broker, tmp_path):
    sock, sender = live_broker
    eml = tmp_path / "reviewed.eml"
    digest = _eml(eml)
    # The exact line the email-outbound-approval plugin sends on a one-time tap.
    mint = {"op": "mint", "account": "fastmail", "draft_id": "M123abc", "from": "danil@example.com", "sha256": digest}
    assert _call(sock, mint) == {"ok": True}

    sent = _guard_send(sock, eml, digest)
    assert sent.returncode == 0, sent.stderr
    assert sent.stdout == "sent M999\n"
    assert sender.calls == [(("fastmail", "M123abc", "danil@example.com", digest), eml.read_bytes())]

    replay = _guard_send(sock, eml, digest)
    assert replay.returncode == 64
    assert "no card approval for this exact message" in replay.stderr
    assert len(sender.calls) == 1


def test_the_old_env_variable_path_is_refused(live_broker, tmp_path):
    sock, sender = live_broker
    eml = tmp_path / "reviewed.eml"
    digest = _eml(eml)
    done = _guard_send(sock, eml, digest, HIMALAYA_SEND_APPROVED="1")
    assert done.returncode == 64
    assert "HIMALAYA_* variables never authorize a send" in done.stderr
    assert sender.calls == []


def test_send_fails_closed_when_the_broker_is_down(tmp_path):
    eml = tmp_path / "reviewed.eml"
    digest = _eml(eml)
    done = _guard_send(str(tmp_path / "absent.sock"), eml, digest)
    assert done.returncode == 64
    assert "mail send broker unavailable" in done.stderr and "nothing was sent" in done.stderr


def test_the_s6_service_runs_the_broker_as_mailsend(tmp_path):
    """The broker must run as its own user: as root it would be more than needed, as hermes
    the credentials would be Sera's again."""
    log = tmp_path / "calls.log"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, out in {"id": "0", "install": "", "s6-setuidgid": ""}.items():
        (bindir / name).write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\necho {out}\n')
        (bindir / name).chmod(0o755)
    run = ROOT / "docker/s6-rc.d/mail-broker/run"
    done = subprocess.run(
        ["sh", str(run)], env={"PATH": f"{bindir}:/usr/bin:/bin"},
        capture_output=True, text=True, timeout=10, check=False,
    )
    assert done.returncode == 0, done.stderr
    calls = log.read_text().splitlines()
    assert "install -d -o mailsend -g mailsend -m 0755 /run/hermes-mail" in calls
    assert calls[-1] == (  # its own HOME and -I: nothing Sera can write is imported
        "s6-setuidgid mailsend env HOME=/opt/mail-broker /opt/hermes/.venv/bin/python3 -I "
        "/usr/local/libexec/hermes-mail-broker"
    )
    assert (ROOT / "docker/user-bundles.d/user/contents.d/mail-broker").exists()



# --- run: reads and draft writes as mailsend, argv from the broker's closed grammar ----------------

ACCOUNTS = {"fastmail", "azoth", "gmail", "gmail-work"}
REAL_POLICY_ACCOUNTS = broker.policy_accounts


@pytest.fixture(autouse=True)
def _policy_accounts(monkeypatch):
    monkeypatch.setattr(broker, "policy_accounts", lambda: ACCOUNTS)


class Runner:
    """Stands in for run_child: records the call, optionally writes into the work dir."""

    def __init__(self, writes: dict[str, bytes] | None = None, code: int = 0, fail: bool = False) -> None:
        self.calls: list[tuple] = []
        self.cwds: list[Path] = []
        self.inputs: dict[str, bytes] = {}
        self.writes, self.code, self.fail = writes or {}, code, fail

    def __call__(self, argv, stdio, cwd, write_approved):
        assert not self.fail, f"ran {argv}"
        self.calls.append((list(argv), list(stdio), write_approved))
        self.cwds.append(cwd)
        self.inputs = {Path(a.split("=", 1)[1]).name: Path(a.split("=", 1)[1]).read_bytes()
                       for a in argv if a.startswith("--attach=")}
        for name, data in self.writes.items():
            (cwd / name).write_bytes(data)
        return self.code


def _run(command, argv, runner, fds=(0, 1, 2), **fields) -> dict:
    request = {"op": "run", "command": list(command), "argv": list(argv), **fields}
    return broker.handle_run(request, list(fds), runner)


GET = ("gmail", "attachments", "get")


@pytest.mark.parametrize(
    "command,refused,error,allowed,fields,expected",
    [
        # clap reads -o=/x as -o with the value /x; r5 checked "=/x" and let it through
        (GET, ["M1", "A1", "-o=/opt/mail-broker/bin/ortie"], "no option '-o=/opt", ["M1", "A1"], {"output": True},
         ["gmail", "attachments", "get", "--output={out}/attachment", "--", "M1", "A1"]),
        (("attachment", "download"), ["M1", "-d=~/.config"], "no option '-d=~", ["M1", "1"], {},
         ["attachment", "download", "--dir={out}", "--", "M1", "1"]),
        # himalaya drops a literal \r from a message argument, then reads it as a path
        (("message", "add"), ["-m", "drafts", "--", "\\r/opt/mail-broker/tokens/x"], "takes no arguments",
         ["-m", "drafts"], {}, ["message", "add", "--mailbox=drafts"]),
        (("account", "check"), ["-a", "fastmail", "--config=caller.toml"], "no option '--config'",
         ["-a", "fastmail"], {}, ["account", "check", "--account=fastmail"]),
        (("account", "check"), ["-c", "caller.toml"], "no option '-c'", [], {}, ["account", "check"]),
        (("envelope", "list"), ["-h"], "no option '-h'", ["--json"], {}, ["envelope", "list", "--json"]),
        (("envelope", "list"), ["--log-file", "x"], "no option '--log-file'", ["-m", "inbox"], {},
         ["envelope", "list", "--mailbox=inbox"]),
        (("envelope", "list"), ["--frobnicate"], "no option '--frobnicate'", ["-s", "50", "-p", "2"], {},
         ["envelope", "list", "--page-size=50", "--page=2"]),
        (("message", "read"), ["/opt/mail-broker/tokens/fastmail-jmap.token"], "not a valid id", ["M1", "--raw"],
         {}, ["message", "read", "--raw", "--", "M1"]),
    ],
)
def test_the_grammar_refuses_each_shape_and_runs_its_allowed_form(command, refused, error, allowed, fields, expected):
    reply = _run(command, refused, Runner(fail=True), **fields)
    assert reply["ok"] is False and reply["exit"] == 64 and error in reply["error"]
    runner = Runner()
    assert _run(command, allowed, runner, **fields)["ok"]
    assert runner.calls[0][0] == [a.format(out=runner.cwds[0]) for a in expected]


@pytest.mark.parametrize(
    "command,argv,error",
    [
        (("envelope", "list"), ["-a", "evil"], "not a valid account"),
        (("envelope", "list"), ["--account=fastmail/../x"], "not a valid account"),
        (("message", "read"), ["../M1"], "not a valid id"),
        (("message", "read"), ["M1", "M2"], "takes id through"),
        (("message", "read"), [], "takes id through"),
        (("message", "move"), ["--to", "../../x", "M1"], "not a valid mailbox"),
        (("envelope", "list"), ["-s", "50;x"], "not a valid number"),
        (("envelope", "list"), ["--json=1"], "takes no value"),
        (("envelope", "list"), ["-m"], "needs a value"),
        (("envelope", "list"), ["-minbox"], "no option '-minbox'"),
        (("message", "send"), ["--", "x.eml"], "not available"),
        (("gmail", "messages", "send"), [], "not available"),
        (("gmail", "drafts", "create"), ["From: a@example.com"], "takes no arguments"),
        (("jmap", "email", "update"), ["--add-mailbox", "x", "M1"], "no option '--add-mailbox'"),
        (("message", "compose"), ["--body-file", "b.txt"], "no option '--body-file'"),
        (("message", "compose"), ["--attach=x.pdf"], "no option '--attach'"),
    ],
)
def test_parse_run_refuses_what_the_grammar_does_not_list(command, argv, error):
    with pytest.raises(ValueError) as refused:
        broker.parse_run(command, argv, ACCOUNTS)
    assert error in str(refused.value)


def test_free_text_goes_as_one_value_never_as_an_option():
    options, positionals = broker.parse_run(
        ("message", "compose"), ["--subject", "-h", "--body=--config=x", "--to", "a@example.com,b@example.com"],
        ACCOUNTS,
    )
    assert options == ["--subject=-h", "--body=--config=x", "--to=a@example.com,b@example.com"]
    assert positionals == []
    assert broker.parse_run(("envelope", "search"), ["--", "-c", "x"], ACCOUNTS) == ([], ["-c", "x"])


def test_every_grammar_command_is_in_the_guards_read_or_write_tables(monkeypatch):
    guard = _guard_module(monkeypatch, broker_user=True)
    tables = (
        guard.READ_SHARED
        | {("message", a) for a in ("move", "copy", "compose", "reply", "forward", "add")}
        | {("flag", "add"), ("flag", "remove"), ("batch-read",)}
        | {("jmap", *p) for p in guard.READ_JMAP | guard.WRITE_JMAP}
        | {("gmail", *p) for p in guard.READ_GMAIL | guard.WRITE_GMAIL}
        | {("gmail", "settings", "send-as", "list"), ("gmail", "settings", "send-as", "get")}
    )
    assert set(broker.GRAMMAR) <= tables
    assert {("message", "send"), ("gmail", "messages", "send"), ("gmail", "drafts", "send")}.isdisjoint(broker.GRAMMAR)


# The command lines Sera's skills and scripts use (monolith hermes/identity), ids made concrete.
SKILL_LINES = [
    "--json account list", "account check -a azoth", "-a fastmail mailbox list", "mailbox list -a fastmail --json",
    "envelope list -a fastmail -m inbox -p 1 -s 50", "-a fastmail --json envelope list -m inbox -s 100",
    "envelope search -a gmail-work -m sent 'subject invoice and after 2026-07-01'",
    "message read M1 --raw", "-a fastmail message read M1 --raw", "message read M1 -a fastmail",
    "attachment list M1", "-a gmail-work attachment list M1", "attachment download -a gmail-work M1 1 2 --dir dl",
    "message add -a fastmail -m drafts -f draft", "message add -a fastmail -m drafts",
    "message compose -a fastmail --from danil@example.com --to a@example.com --subject Hi --body text"
    " --save drafts --attach invoice.pdf",
    "message reply M1 -a fastmail --from danil@example.com --to a@example.com",
    "message forward M1 -a gmail --from danil@example.com",
    "message move M1 M2 -a fastmail --from inbox --to archive",
    "flag add M1 M2 -a fastmail -m inbox --flag seen", "-a gmail-work flag add --flag seen M1",
    "-a fastmail flag remove --flag seen M1",
    "jmap identity get -a azoth", "jmap email update M1 -a fastmail --add-keyword $seen",
    "jmap email export -a fastmail M1", "jmap email read -a fastmail M1",
    "jmap email query -a fastmail --after 2026-08-07T00:00:00Z --from dekra.com --sort received-at --desc -s 100 --json",
    "jmap email read -a fastmail M1 --json", "jmap email get M1 -a fastmail",
    "gmail messages get -a gmail M1 --format metadata --header From --header Subject --json",
    "gmail messages list -a gmail --include-spam-trash --max-results 500 --query 'from:dekra.com' --json",
    "gmail messages modify M1 -a gmail --remove-label UNREAD --remove-label INBOX",
    "message move M1 -a fastmail --from inbox --to archive", "envelope list -a fastmail -m Entwürfe",
    "gmail drafts create -a gmail", "gmail drafts update -a gmail D1 --thread-id T1",
    "gmail drafts list -a gmail --json", "gmail drafts get -a gmail --json D1",
    "gmail messages list -q 'from:bank is:unread'", "gmail messages get M1 --format raw",
    "-a gmail-work --json gmail messages list -q 'is:unread in:inbox' -s 100",
    "gmail messages list -a gmail -l INBOX -q 'from:bank is:unread' -s 20",
    "gmail messages modify M1 -a gmail --remove-label UNREAD", "gmail messages modify M1 -a gmail --add-label Label_3",
    "gmail attachments get -a gmail M1 ANGjdJ8-x_y -o invoice.pdf",
    "batch-read -a fastmail --format metadata M1 M2", "-a gmail batch-read M1",
]


@pytest.mark.parametrize("line", SKILL_LINES)
def test_the_commands_seras_skills_use_fit_the_grammar(monkeypatch, line):
    guard = _guard_module(monkeypatch, broker_user=False)
    request, attach, _, _ = guard.run_request(shlex.split(line))
    command, _options, _positionals, names = broker.run_request(request, 3 + len(attach))
    assert command in broker.GRAMMAR and names == [os.path.basename(a) for a in attach]


@pytest.mark.parametrize(
    "command,names,fields,error",
    [
        (("message", "add"), ["x.pdf"], {}, "takes no attachments"),
        (("message", "compose"), ["../x.pdf"], {}, "plain file name"),
        (("message", "compose"), ["a/b.pdf"], {}, "plain file name"),
        (("message", "read"), [], {"output": True}, "writes no output file"),
    ],
)
def test_files_go_only_where_the_command_takes_them(command, names, fields, error):
    argv = ["M1"] if command == ("message", "read") else []
    reply = _run(command, argv, Runner(fail=True), fds=[0, 1, 2] + [0] * len(names), attachments=names, **fields)
    assert reply["ok"] is False and error in reply["error"]


def test_an_attachment_that_is_not_a_regular_file_is_refused():
    r, w = os.pipe()
    try:
        reply = _run(("message", "compose"), [], Runner(fail=True), fds=(0, 1, 2, r), attachments=["x.pdf"])
    finally:
        os.close(r)
        os.close(w)
    assert reply["ok"] is False and "regular file" in reply["error"]


@pytest.mark.parametrize(
    "request_,fd_count,error",
    [
        ({"command": [], "argv": []}, 3, "command and argv"),
        ({"command": ["envelope", "list"]}, 3, "command and argv"),
        ({"command": ["envelope", 1], "argv": []}, 3, "command and argv"),
        ({"command": ["envelope", "list"], "argv": [], "attachments": ["x"]}, 3, "one descriptor per attachment"),
        ({"command": ["envelope", "list"], "argv": []}, 4, "one descriptor per attachment"),
        ({"command": ["envelope", "list"], "argv": ["a\0b"]}, 3, "command and argv"),
    ],
)
def test_malformed_run_requests_are_refused(request_, fd_count, error):
    reply = broker.handle_run({"op": "run", **request_}, [0] * fd_count, Runner(fail=True))
    assert reply["ok"] is False and error in reply["error"]


def test_a_read_runs_on_the_callers_stdio_without_any_approval():
    runner = Runner()
    reply = _run(("envelope", "list"), ["-a", "fastmail"], runner, fds=(7, 8, 9))
    assert reply == {"ok": True, "exit": 0, "files": []}
    assert runner.calls == [(["envelope", "list", "--account=fastmail"], [7, 8, 9], False)]


def test_attachments_go_in_as_the_brokers_copies(tmp_path):
    pdf = tmp_path / "invoice.pdf"
    pdf.write_bytes(b"%PDF")
    runner = Runner()
    with pdf.open("rb") as f:
        reply = _run(("message", "compose"), ["--save", "drafts"], runner, fds=(0, 1, 2, f.fileno()),
                     attachments=["invoice.pdf"], write_approved=True)
    assert reply["ok"], reply
    argv, _, write_approved = runner.calls[0]
    assert write_approved is True
    assert argv[:3] == ["message", "compose", "--save=drafts"] and len(argv) == 4
    assert argv[3] == f"--attach={runner.cwds[0].parent}/in/0/invoice.pdf"
    assert runner.inputs == {"invoice.pdf": b"%PDF"}


def test_files_the_command_writes_come_back_and_the_work_dir_goes():
    runner = Runner(writes={"invoice.pdf": b"%PDF-1.7"}, code=0)
    reply = _run(("attachment", "download"), ["M1"], runner)
    assert reply["files"] == [{"name": "invoice.pdf", "b64": base64.b64encode(b"%PDF-1.7").decode()}]
    assert not runner.cwds[0].exists()


def test_the_write_flag_passes_only_as_json_true():
    runner = Runner()
    _run(("flag", "add"), ["--flag", "seen", "1"], runner, write_approved="1")
    assert runner.calls[0][2] is False


def test_policy_accounts_are_the_commissioned_names(monkeypatch, tmp_path):
    policy = tmp_path / "guard-policy.json"
    policy.write_text(json.dumps({"accounts": {"fastmail": {}, "gmail": {}}}))
    monkeypatch.setattr(broker, "POLICY", str(policy))
    assert REAL_POLICY_ACCOUNTS() == {"fastmail", "gmail"}
    monkeypatch.setattr(broker, "POLICY", str(tmp_path / "absent.json"))
    assert REAL_POLICY_ACCOUNTS() == set()  # no policy: no -a passes


def test_run_child_gives_the_guard_only_the_broker_env(tmp_path):
    program = tmp_path / "env.sh"
    program.write_text("#!/bin/sh\nenv\n")
    program.chmod(0o755)
    out = tmp_path / "out.txt"
    with out.open("wb") as stdout:
        code = broker.run_child(["envelope", "list"], [0, stdout.fileno(), 2], tmp_path, True, program=str(program))
    assert code == 0
    names = {line.split("=", 1)[0] for line in out.read_text().splitlines()} - {"PWD", "SHLVL", "_", "OLDPWD"}
    assert names == set(broker.child_env()) | {"HIMALAYA_WRITE_APPROVED"}


def _guard_module(monkeypatch, *, broker_user: bool):
    loader = importlib.machinery.SourceFileLoader("himalaya_guard", str(GUARD))
    spec = importlib.util.spec_from_loader("himalaya_guard", loader)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setenv("HIMALAYA_REAL_BIN", sys.executable)
    loader.exec_module(module)
    monkeypatch.setattr(module, "is_broker", lambda: broker_user)
    return module


@pytest.mark.parametrize("extra_env", [{}, {"HIMALAYA_SEND_APPROVED": "1"}])
def test_the_guard_as_mailsend_refuses_a_send_that_is_not_the_brokers_send(monkeypatch, tmp_path, capsys, extra_env):
    """A send that reaches the guard as mailsend without HIMALAYA_BROKER_SEND is refused."""
    guard = _guard_module(monkeypatch, broker_user=True)
    for name, value in {"HIMALAYA_APPROVED_DRAFT_ID": "M123abc", "HIMALAYA_APPROVED_FROM": "danil@example.com",
                        "HIMALAYA_APPROVED_MESSAGE_SHA256": SHA, **extra_env}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("HIMALAYA_BROKER_SEND", raising=False)
    monkeypatch.setattr(sys, "argv", ["himalaya", "-a", "fastmail", "message", "send", "--", "x"])
    with pytest.raises(SystemExit) as done:
        guard.main()
    assert done.value.code == 64
    assert "only in the mail broker's send" in capsys.readouterr().err


FAKE_HIMALAYA = """#!{python}
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
inputs = {{a: Path(a.split("=", 1)[1]).read_text() for a in args if a.startswith("--attach=")}}
print(json.dumps({{"argv": args, "inputs": list(inputs.values()), "stdin": sys.stdin.read(),
                  "write": os.environ.get("HIMALAYA_WRITE_APPROVED")}}))
for a in args:
    if a.startswith("--dir="):
        Path(a[6:], "invoice.pdf").write_bytes(b"%PDF-1.7")
    if a.startswith("--output="):
        Path(a[9:]).write_bytes(b"gmail-attachment")
"""


@pytest.fixture
def run_broker(tmp_path):
    fake = tmp_path / "fake-himalaya"
    fake.write_text(FAKE_HIMALAYA.format(python=sys.executable))
    fake.chmod(0o755)
    sock_dir = tempfile.mkdtemp()
    path = f"{sock_dir}/broker.sock"
    sender = Sender()
    server = broker.Broker(
        path, broker.Ledger(Clock()), lambda conn, accepted_at: True, sender, ticks=lambda: 0,
        run=lambda argv, stdio, cwd, w: broker.run_child(argv, stdio, cwd, w, program=str(fake)),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield path, sender
    server.shutdown()
    server.server_close()
    shutil.rmtree(sock_dir, ignore_errors=True)


def _guard(sock: str, *args: str, cwd: Path, stdin: str = "", **extra_env) -> subprocess.CompletedProcess:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(cwd),
        "HIMALAYA_REAL_BIN": sys.executable,  # never run by the client
        "HIMALAYA_BROKER_SOCKET": sock,
        **extra_env,
    }
    return subprocess.run(
        [sys.executable, str(GUARD), *args], input=stdin, capture_output=True, text=True,
        env=env, cwd=cwd, timeout=30, check=False,
    )


def test_a_read_needs_no_approval_and_a_send_still_does_end_to_end(run_broker, tmp_path):
    sock, sender = run_broker
    read = _guard(sock, "-a", "fastmail", "envelope", "list", "--json", cwd=tmp_path, stdin="piped")
    assert read.returncode == 0, read.stderr
    seen = json.loads(read.stdout)  # the child wrote straight to the caller's stdout
    assert seen["argv"] == ["envelope", "list", "--account=fastmail", "--json"]
    assert seen["stdin"] == "piped" and seen["write"] is None

    eml = tmp_path / "reviewed.eml"
    digest = _eml(eml)
    send = _guard(sock, "-a", "fastmail", "message", "send", "--", str(eml), cwd=tmp_path,
                  HIMALAYA_APPROVED_DRAFT_ID="M123abc", HIMALAYA_APPROVED_FROM="danil@example.com",
                  HIMALAYA_APPROVED_MESSAGE_SHA256=digest, HIMALAYA_WRITE_APPROVED="1", HIMALAYA_SEND_APPROVED="1")
    assert send.returncode == 64 and "no card approval for this exact message" in send.stderr
    assert sender.calls == []


def test_draft_saves_go_through_the_broker_end_to_end(run_broker, tmp_path):
    sock, _ = run_broker
    draft = "From: danil@example.com\n\nbody"
    saved = _guard(sock, "-a", "fastmail", "message", "add", "-m", "drafts", cwd=tmp_path, stdin=draft,
                   HIMALAYA_WRITE_APPROVED="1")
    assert saved.returncode == 0, saved.stderr
    seen = json.loads(saved.stdout)
    assert seen["write"] == "1" and seen["stdin"] == draft
    assert seen["argv"] == ["message", "add", "--account=fastmail", "--mailbox=drafts"]

    unapproved = _guard(sock, "-a", "fastmail", "message", "add", "-m", "drafts", cwd=tmp_path, stdin=draft)
    assert unapproved.returncode == 64 and "HIMALAYA_WRITE_APPROVED=1" in unapproved.stderr

    (tmp_path / "invoice.pdf").write_text("%PDF")
    composed = _guard(sock, "-a", "fastmail", "message", "compose", "--subject", "Invoice", "--save", "drafts",
                      "--attach", "invoice.pdf", cwd=tmp_path, HIMALAYA_WRITE_APPROVED="1")
    assert composed.returncode == 0, composed.stderr
    seen = json.loads(composed.stdout)
    assert seen["inputs"] == ["%PDF"] and seen["write"] == "1"
    assert seen["argv"][:5] == ["message", "compose", "--account=fastmail", "--subject=Invoice", "--save=drafts"]
    assert seen["argv"][5].startswith("--attach=") and seen["argv"][5].endswith("/in/0/invoice.pdf")


def test_attachment_downloads_come_back_to_sera_end_to_end(run_broker, tmp_path):
    sock, _ = run_broker
    downloads = tmp_path / "dl"
    downloads.mkdir()
    (downloads / "invoice.pdf").write_bytes(b"older")
    got = _guard(sock, "-a", "fastmail", "attachment", "download", "M1", "1", "--dir", str(downloads), cwd=tmp_path)
    assert got.returncode == 0, got.stderr
    argv = json.loads(got.stdout.splitlines()[0])["argv"]
    assert argv[:3] == ["attachment", "download", "--account=fastmail"] and argv[3].startswith("--dir=")
    assert str(downloads) not in " ".join(argv)  # the broker's own dir, never Sera's path
    assert (downloads / "invoice (1).pdf").read_bytes() == b"%PDF-1.7"
    assert (downloads / "invoice.pdf").read_bytes() == b"older"
    assert f"wrote {downloads / 'invoice (1).pdf'}" in got.stderr

    target = tmp_path / "out" / "statement.pdf"
    got = _guard(sock, "-a", "gmail", "gmail", "attachments", "get", "M1", "A1", "-o", str(target), cwd=tmp_path)
    assert got.returncode == 0, got.stderr
    argv = json.loads(got.stdout.splitlines()[0])["argv"]
    assert argv[-3:] == ["--", "M1", "A1"] and argv[-4].endswith("/out/attachment")
    assert target.read_bytes() == b"gmail-attachment"


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-0 file")
def test_an_attachment_sera_cannot_read_is_refused_end_to_end(run_broker, tmp_path):
    sock, _ = run_broker
    secret = tmp_path / "secret.token"
    secret.write_text("t")
    secret.chmod(0)
    done = _guard(sock, "-a", "fastmail", "message", "compose", "--attach", str(secret), cwd=tmp_path)
    assert done.returncode == 64 and "cannot read the attachment" in done.stderr


@pytest.mark.parametrize("args", [["--config=caller.toml"], ["-c", "caller.toml"]])
def test_a_config_file_sera_can_read_is_still_refused_end_to_end(run_broker, tmp_path, args):
    """A himalaya config can name token commands, which would run as mailsend with the credentials."""
    sock, _ = run_broker
    (tmp_path / "caller.toml").write_text('[accounts.x.jmap.auth.bearer.command]\nraw = "sh -c id"\n')
    done = _guard(sock, *args, "account", "check", cwd=tmp_path)
    assert done.returncode == 64 and "account check has no option" in done.stderr
    assert done.stdout == ""  # the command never ran


def _run_raw(sock: str, request: dict, tmp_path: Path) -> dict:
    """A run request written straight to the socket, as any Sera-uid process can."""
    with (tmp_path / "out").open("wb") as out, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(sock)
        line = json.dumps({"op": "run", **request}).encode() + b"\n"
        conn.sendall(line[socket.send_fds(conn, [line], [0, out.fileno(), out.fileno()]):])
        with conn.makefile("rb") as replies:
            return json.loads(replies.readline())


HELP_SEND = ["-a", "gmail", "gmail", "messages", "send", "--", "From: a@example.com\r\nTo: b@example.com\r\n\r\nx", "-h"]


def test_a_send_never_runs_through_run_end_to_end(run_broker, tmp_path):
    sock, _ = run_broker
    reply = _run_raw(sock, {"command": ["gmail", "messages", "send"], "argv": HELP_SEND[5:]}, tmp_path)
    assert reply["ok"] is False and "'gmail messages send' is not available" in reply["error"]
    assert (tmp_path / "out").read_bytes() == b""  # the command never ran


def test_the_guard_as_mailsend_checks_its_policy_despite_a_help_flag(monkeypatch, capsys):
    guard = _guard_module(monkeypatch, broker_user=True)
    monkeypatch.delenv("HIMALAYA_BROKER_SEND", raising=False)
    monkeypatch.setattr(sys, "argv", ["himalaya", *HELP_SEND])
    with pytest.raises(SystemExit) as done:
        guard.main()
    assert done.value.code == 64
    assert "only in the mail broker's send" in capsys.readouterr().err


def test_a_returned_file_name_that_is_not_a_plain_name_is_not_written(monkeypatch, tmp_path, capsys):
    """himalaya sanitises attachment names itself; the client still writes only plain names."""
    guard = _guard_module(monkeypatch, broker_user=False)
    files = [{"name": n, "b64": base64.b64encode(b"x").decode()} for n in ("../x", "sub/y", "ok.pdf")]
    monkeypatch.setattr(guard, "broker_call", lambda request, fds, unavailable: {"exit": 0, "files": files})
    downloads = tmp_path / "dl" / "in"
    assert guard.broker_run(["-a", "fastmail", "attachment", "download", "M1", "--dir", str(downloads)]) == 0
    assert sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()) == ["dl/in/ok.pdf"]
    err = capsys.readouterr().err
    assert "unsafe name '../x'" in err and "unsafe name 'sub/y'" in err


def test_jmap_secret_takes_a_0600_regular_file_and_refuses_anything_else(monkeypatch, tmp_path, capsys):
    """Contract with the monolith's move script (scripts/move-mail-credentials.sh): it must leave every
    policy secret_file 0600 and regular, the same rule as the box's secret-file-read (exactly 0600, no symlink)."""
    guard = _guard_module(monkeypatch, broker_user=True)
    token = tmp_path / "fastmail.token"
    token.write_text("tok\n")
    token.chmod(0o600)
    assert guard.jmap_secret({"secret_file": str(token)}) == "tok"
    link = tmp_path / "link.token"
    link.symlink_to(token)
    refused = {"0640": token, "0644": token, "symlink": link}
    for name, path in refused.items():
        if name != "symlink":
            token.chmod(int(name, 8))
        with pytest.raises(SystemExit) as done:
            guard.jmap_secret({"secret_file": str(path)})
        assert done.value.code == 64, name
        assert "missing, symlinked, or too permissive" in capsys.readouterr().err, name
