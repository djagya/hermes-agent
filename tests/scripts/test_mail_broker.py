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



# --- run: reads and draft writes as mailsend ---------------------------------------------------------


@pytest.mark.parametrize(
    "token",
    [
        "-c", "--config", "--config=/opt/data/evil.toml", "-c/opt/data/evil.toml",
        "--log-level", "--log=trace", "--log-file", "--log-file=/tmp/l",
        "/opt/mail-broker/tokens/fastmail-jmap.token", "--attach=/opt/mail-broker/x", "-o/tmp/x",
        "~/tokens/x", "~mailsend/x", "../x", "a/../../opt/mail-broker/x",
        "$HOME/tokens/x", "--body-file=$ORTIE_CONFIG", "${HOME}", "${seen:-/opt/mail-broker/x}",
        # himalaya drops a literal \\r from a message argument before it reads it as a path
        "\\r/opt/mail-broker/tokens/x", "\\r~/tokens/x", "$\\rHOME/tokens/x",
        # help and version make the guard skip its policy
        "-h", "--help", "-V", "--version",
    ],
)
def test_run_refuses_an_argument_that_reaches_past_the_caller(token):
    assert broker.unsafe_argument(token)


@pytest.mark.parametrize(
    "token",
    ["INBOX", "[Gmail]/Sent Mail", "$seen", "--keyword=$draft", "in:sent after:2026/12/01", ".", "x.pdf",
     "-a", "fastmail", "--dir", "--json", "-m", "drafts"],
)
def test_run_passes_ordinary_arguments(token):
    assert broker.unsafe_argument(token) == ""


@pytest.mark.parametrize(
    "request_,fd_count,error",
    [
        ({"argv": []}, 3, "argv"),
        ({"argv": ["envelope", 1]}, 3, "argv"),
        ({"argv": ["envelope", "list"]}, 4, "one descriptor per file"),
        ({"argv": ["message", "add", "d.eml"], "files": [[3, ""]]}, 4, "out of range"),
        ({"argv": ["message", "add", "d.eml"], "files": [[2, "--attach="]]}, 4, "prefix"),
        ({"argv": ["message", "add", "--attach=d.eml"], "files": [[2, "-x="]]}, 4, "prefix"),
        ({"argv": ["message", "add", "dir/.."], "files": [[2, ""]]}, 4, "no name"),
        ({"argv": ["message", "add", "--config=x"]}, 3, "not available"),
        ({"argv": ["account", "check", "--config=x.toml"], "files": [[2, "--config="]]}, 4, "--config is not"),
        ({"argv": ["account", "check", "--log-file=x"], "files": [[2, "--log-file="]]}, 4, "--log-file is not"),
    ],
)
def test_malformed_run_requests_are_refused(request_, fd_count, error):
    reply = broker.handle_run({"op": "run", **request_}, [0] * fd_count, lambda *a: pytest.fail("ran"))
    assert reply["ok"] is False and error in reply["error"]


class Runner:
    """Stands in for run_child: records the call, optionally writes into the work dir."""

    def __init__(self, writes: dict[str, bytes] | None = None, code: int = 0) -> None:
        self.calls: list[tuple] = []
        self.inputs: dict[str, bytes] = {}
        self.writes, self.code = writes or {}, code

    def __call__(self, argv, stdio, cwd, write_approved):
        self.calls.append((list(argv), list(stdio), write_approved))
        self.inputs = {a: Path(a.split("=", 1)[-1]).read_bytes() for a in argv if "/in/" in a}
        for name, data in self.writes.items():
            (cwd / name).write_bytes(data)
        return self.code


def test_a_read_runs_on_the_callers_stdio_without_any_approval():
    runner = Runner()
    reply = broker.handle_run({"op": "run", "argv": ["-a", "fastmail", "envelope", "list"]}, [7, 8, 9], runner)
    assert reply == {"ok": True, "exit": 0, "files": []}
    assert runner.calls == [(["-a", "fastmail", "envelope", "list"], [7, 8, 9], False)]


def test_input_files_are_copied_in_under_their_own_names(tmp_path):
    draft, attachment = tmp_path / "draft.eml", tmp_path / "invoice.pdf"
    draft.write_bytes(b"From: a@example.com\r\n\r\nbody")
    attachment.write_bytes(b"%PDF")
    argv = ["-a", "fastmail", "message", "add", "-m", "drafts", str(draft), f"--attach={attachment}"]
    with draft.open("rb") as d, attachment.open("rb") as a:
        reply = broker.handle_run(
            {"op": "run", "argv": argv, "files": [[6, ""], [7, "--attach="]], "write_approved": True},
            [0, 1, 2, d.fileno(), a.fileno()], (runner := Runner()),
        )
    assert reply["ok"]
    got, _, write_approved = runner.calls[0]
    assert write_approved is True
    assert got[:6] == argv[:6]
    assert got[6].endswith("/in/0/draft.eml") and got[7].startswith("--attach=") and got[7].endswith("/in/1/invoice.pdf")
    assert sorted(runner.inputs.values()) == [b"%PDF", b"From: a@example.com\r\n\r\nbody"]


def test_files_the_command_writes_come_back_and_the_work_dir_goes():
    runner = Runner(writes={"invoice.pdf": b"%PDF-1.7"}, code=0)
    reply = broker.handle_run({"op": "run", "argv": ["attachment", "download", "M1", "--dir", "."]}, [0, 1, 2], runner)
    assert reply["files"] == [{"name": "invoice.pdf", "b64": base64.b64encode(b"%PDF-1.7").decode()}]


def test_the_write_flag_passes_only_as_json_true():
    runner = Runner()
    broker.handle_run({"op": "run", "argv": ["flag", "add", "1"], "write_approved": "1"}, [0, 1, 2], runner)
    assert runner.calls[0][2] is False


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
    """A run request carrying `message send` reaches the guard as mailsend without HIMALAYA_BROKER_SEND."""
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
inputs = {{a: Path(a.split("=", 1)[-1]).read_text() for a in args if "/in/" in a}}
print(json.dumps({{"argv": args, "inputs": list(inputs.values()), "stdin": sys.stdin.read(),
                  "write": os.environ.get("HIMALAYA_WRITE_APPROVED")}}))
if "download" in args:
    Path("invoice.pdf").write_bytes(b"%PDF-1.7")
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
    assert seen["argv"] == ["-a", "fastmail", "envelope", "list", "--json"]
    assert seen["stdin"] == "piped" and seen["write"] is None

    eml = tmp_path / "reviewed.eml"
    digest = _eml(eml)
    send = _guard(sock, "-a", "fastmail", "message", "send", "--", str(eml), cwd=tmp_path,
                  HIMALAYA_APPROVED_DRAFT_ID="M123abc", HIMALAYA_APPROVED_FROM="danil@example.com",
                  HIMALAYA_APPROVED_MESSAGE_SHA256=digest, HIMALAYA_WRITE_APPROVED="1", HIMALAYA_SEND_APPROVED="1")
    assert send.returncode == 64 and "no card approval for this exact message" in send.stderr
    assert sender.calls == []


def test_a_draft_save_and_a_download_go_through_the_broker_end_to_end(run_broker, tmp_path):
    sock, _ = run_broker
    draft = tmp_path / "draft.eml"
    draft.write_text("From: danil@example.com\n\nbody")
    saved = _guard(sock, "-a", "fastmail", "message", "add", "-m", "drafts", str(draft), cwd=tmp_path,
                   HIMALAYA_WRITE_APPROVED="1")
    assert saved.returncode == 0, saved.stderr
    seen = json.loads(saved.stdout)
    assert seen["write"] == "1" and seen["inputs"] == ["From: danil@example.com\n\nbody"]
    assert str(draft) not in seen["argv"]  # the broker's copy, not Sera's path

    unapproved = _guard(sock, "-a", "fastmail", "message", "add", "-m", "drafts", str(draft), cwd=tmp_path)
    assert unapproved.returncode == 64 and "HIMALAYA_WRITE_APPROVED=1" in unapproved.stderr

    downloads = tmp_path / "dl"
    (downloads).mkdir()
    (downloads / "invoice.pdf").write_bytes(b"older")
    got = _guard(sock, "-a", "fastmail", "attachment", "download", "M1", "1", "--dir", str(downloads), cwd=tmp_path)
    assert got.returncode == 0, got.stderr
    assert json.loads(got.stdout)["argv"][-2:] == ["--dir", "."]
    assert (downloads / "invoice (1).pdf").read_bytes() == b"%PDF-1.7"
    assert (downloads / "invoice.pdf").read_bytes() == b"older"
    assert f"wrote {downloads / 'invoice (1).pdf'}" in got.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-0 file")
def test_a_path_sera_cannot_read_is_refused_end_to_end(run_broker, tmp_path):
    sock, _ = run_broker
    secret = tmp_path / "secret.token"
    secret.write_text("t")
    secret.chmod(0)
    done = _guard(sock, "-a", "fastmail", "message", "add", "-m", "drafts", str(secret), cwd=tmp_path,
                  HIMALAYA_WRITE_APPROVED="1")
    assert done.returncode == 64 and "cannot be read through the mail broker" in done.stderr


@pytest.mark.parametrize("args", [["--config=caller.toml"], ["-c", "caller.toml"]])
def test_a_config_file_sera_can_read_is_still_refused_end_to_end(run_broker, tmp_path, args):
    """A himalaya config can name token commands, which would run as mailsend with the credentials."""
    sock, _ = run_broker
    (tmp_path / "caller.toml").write_text('[accounts.x.jmap.auth.bearer.command]\nraw = "sh -c id"\n')
    done = _guard(sock, *args, "account", "check", cwd=tmp_path)
    assert done.returncode == 64 and "is not available through the mail broker" in done.stderr
    assert done.stdout == ""  # the command never ran


def _run_raw(sock: str, argv: list[str], tmp_path: Path) -> dict:
    """A run request written straight to the socket, as any Sera-uid process can."""
    with (tmp_path / "out").open("wb") as out, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.connect(sock)
        line = json.dumps({"op": "run", "argv": argv, "files": []}).encode() + b"\n"
        conn.sendall(line[socket.send_fds(conn, [line], [0, out.fileno(), out.fileno()]):])
        with conn.makefile("rb") as replies:
            return json.loads(replies.readline())


HELP_SEND = ["-a", "gmail", "gmail", "messages", "send", "--", "From: a@example.com\r\nTo: b@example.com\r\n\r\nx", "-h"]


def test_a_help_flag_does_not_carry_a_send_past_the_broker_end_to_end(run_broker, tmp_path):
    sock, _ = run_broker
    reply = _run_raw(sock, HELP_SEND, tmp_path)
    assert reply["ok"] is False and "-h is not available through the mail broker" in reply["error"]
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
