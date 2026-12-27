"""scripts/ci/run_job_locally.py: the local gate must mirror CI semantics it relies on."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

import hermes_yaml as yaml

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "run_job_locally", ROOT / "scripts/ci/run_job_locally.py"
)
rjl = importlib.util.module_from_spec(spec)
sys.modules["run_job_locally"] = rjl
spec.loader.exec_module(rjl)


@pytest.fixture(autouse=True)
def _yaml_for_the_runner(monkeypatch):
    """The runner imports PyYAML from the gate host; the test environment has only ours
    (same YAML 1.1 rules). Skipping without PyYAML hid nine of these tests."""
    monkeypatch.setitem(sys.modules, "yaml", yaml)


@pytest.fixture
def repo(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(tmp_path),
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "init",
        ],
        check=True,
    )
    return tmp_path


def ctx_for(repo, env=None):
    return rjl.Context(
        {"env": env or {"IMAGE_NAME": "ghcr.io/x/y"}}, "release/test", repo
    )


def test_render_and_conditions(repo):
    ctx = ctx_for(repo)
    assert ctx.render("${{ env.IMAGE_NAME }}:test") == "ghcr.io/x/y:test"
    assert ctx.render("${{ github.ref_name }}") == "release/test"
    assert ctx.render("${{ github.event.before }}") == "0" * 40
    ctx.steps["buildx"] = {"outcome": "failure", "outputs": {}}
    assert ctx.condition("steps.buildx.outcome == 'failure'") is True
    assert ctx.condition(None) is True
    ctx.failed = True
    assert ctx.condition(None) is False
    assert ctx.condition("always() && steps.buildx.outcome != 'skipped'") is True
    with pytest.raises(rjl.StepError):
        ctx.condition("fromJSON(github.ref)")
    with pytest.raises(rjl.StepError):
        ctx.render("${{ format('{0}', 1) }}")
    # v1.1.1's lint.yml folds one expression over three lines; it reached the shell as text.
    folded = "just check ${{ github.ref_name\n  && '--full'\n  || '--changed' }} --only x"
    assert ctx.render(folded) == "just check --full --only x"


def test_run_step_outputs_and_env_flow(repo):
    workflow = {
        "env": {"A": "1"},
        "jobs": {
            "j": {
                "steps": [
                    {
                        "id": "v",
                        "run": 'echo "base=0.21.5" >> "$GITHUB_OUTPUT"; echo "FROM_STEP=yes" >> "$GITHUB_ENV"',
                    },
                    {
                        "run": 'test "${{ steps.v.outputs.base }}" = 0.21.5 && test "$FROM_STEP" = yes && test "$A" = 1'
                    },
                    {"name": "fails", "run": "false"},
                    {"name": "after failure", "run": "true"},
                    {"name": "always", "if": "always()", "run": "true"},
                ]
            }
        },
    }
    ctx = rjl.Context(workflow, "release/test", repo)
    results = rjl.run_job(workflow, "j", ctx, repo, repo / ".tools")
    assert [r[1] for r in results] == [
        "success",
        "success",
        "failure",
        "skipped",
        "success",
    ]


def test_unsupported_action_fails_loudly(repo):
    workflow = {"jobs": {"j": {"steps": [{"uses": "some/unknown-action@v1"}]}}}
    ctx = rjl.Context(workflow, "r", repo)
    assert rjl.run_job(workflow, "j", ctx, repo, repo / ".tools")[0][1] == "failure"


def test_build_push_translation_never_pushes(repo, monkeypatch):
    ctx = ctx_for(repo)  # before patching: Context reads HEAD with git
    calls = []
    monkeypatch.setattr(
        rjl.subprocess,
        "run",
        lambda cmd, **k: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0),
    )
    rjl.build_push(
        {
            "context": ".",
            "file": "Dockerfile",
            "target": "test",
            "load": True,
            "platforms": "linux/amd64",
            "tags": "${{ env.IMAGE_NAME }}:test",
            "build-args": "A=1\nB=2",
            "cache-from": "type=gha",
        },
        ctx,
        repo,
    )
    cmd = calls[0]
    assert (
        cmd[:3] == ["docker", "buildx", "build"]
        and "--load" in cmd
        and "--push" not in cmd
    )
    assert cmd[cmd.index("--tag") + 1] == "ghcr.io/x/y:test"
    assert ["--build-arg", "A=1"] == cmd[
        cmd.index("--build-arg") : cmd.index("--build-arg") + 2
    ]
    assert not any("gha" in c for c in cmd)
    with pytest.raises(rjl.StepError, match="refusing to push"):
        rjl.build_push({"push": True}, ctx, repo)


def test_real_workflow_uses_only_supported_steps():
    """Every step in the fork's gated jobs must be runnable locally, or the gate lies."""
    wf = yaml.safe_load((ROOT / ".github/workflows/fork-release-image.yml").read_text())
    supported = rjl.SKIPPED_ACTIONS + (
        "docker/build-push-action@",
        "astral-sh/setup-uv@",
    )
    for job in ("lint", "build-test"):
        for step in wf["jobs"][job]["steps"]:
            uses = step.get("uses")
            assert (
                "run" in step
                or uses == "./.github/actions/retry"
                or uses.startswith(supported)
            ), (job, step.get("name"))
        assert rjl.unsupported_steps(wf["jobs"][job]["steps"], ROOT) == [], job


def test_real_workflow_build_inputs_are_all_translated():
    """An unknown build-push/setup-uv input would build or set up differently than CI."""
    wf = yaml.safe_load((ROOT / ".github/workflows/fork-release-image.yml").read_text())
    known_with = {
        "docker/build-push-action@": rjl.BUILD_PUSH_KEYS | rjl.BUILD_PUSH_IGNORED,
        "astral-sh/setup-uv@": rjl.SETUP_UV_KEYS,
    }
    for job in ("lint", "build-test"):
        for step in wf["jobs"][job]["steps"]:
            for prefix, keys in known_with.items():
                if (step.get("uses") or "").startswith(prefix):
                    assert set(step.get("with") or {}) <= keys, (job, step.get("name"))


def test_unterminated_output_block_fails(repo):
    workflow = {
        "jobs": {
            "j": {
                "steps": [
                    {
                        "id": "v",
                        "run": 'printf "base<<EOF\\n0.21.5\\n" >> "$GITHUB_OUTPUT"',
                    },
                ]
            }
        }
    }
    ctx = rjl.Context(workflow, "r", repo)
    assert rjl.run_job(workflow, "j", ctx, repo, repo / ".tools")[0][1] == "failure"


def test_unknown_build_push_input_fails_loudly(repo):
    ctx = ctx_for(repo)
    with pytest.raises(rjl.StepError, match="unsupported with: secrets"):
        rjl.build_push({"context": ".", "secrets": "x"}, ctx, repo)


def test_publish_promotes_the_image_build_test_tested():
    """publish must push build-test's image, not a rebuild the gate never saw."""
    wf = yaml.safe_load((ROOT / ".github/workflows/fork-release-image.yml").read_text())
    build, publish = wf["jobs"]["build-test"], wf["jobs"]["publish"]
    builds = [
        s
        for s in build["steps"]
        if (s.get("uses") or "").startswith("docker/build-push-action@")
    ]
    assert [s["with"]["target"] for s in builds] == ["runtime"]
    assert not any(
        (s.get("uses") or "").startswith("docker/build-push-action@")
        for s in publish["steps"]
    )
    uploads = {
        s["with"]["name"]
        for s in build["steps"]
        if (s.get("uses") or "").startswith("actions/upload-artifact@")
    }
    downloads = [
        s["with"]["name"]
        for s in publish["steps"]
        if (s.get("uses") or "").startswith("actions/download-artifact@")
    ]
    assert downloads and set(downloads) <= uploads
    output = build["outputs"]["config-digest"]
    step_id = output.split("steps.", 1)[1].split(".", 1)[0]
    assert step_id in {s.get("id") for s in build["steps"]}
    assert "needs.build-test.outputs.config-digest" in yaml.safe_dump(publish)


def test_image_size_budget_step_blocks_the_job(repo):
    # measure-image-budget.sh measures like CI on a containerd-store host, so
    # the box gate no longer downgrades this step to advisory.
    step = {"name": "Record image size budget", "run": "exit 1"}
    workflow = {"jobs": {"j": {"steps": [step]}}}
    ctx = rjl.Context(workflow, "r", repo)
    assert rjl.run_job(workflow, "j", ctx, repo, repo / ".tools")[0][1] == "failure"
    assert ctx.failed


def test_expressions_follow_github_semantics(repo):
    ctx = ctx_for(repo)
    ctx.inputs = {"toolchain": "python", "cache": "true", "extras": "", "flag": True}
    ctx.steps["a"] = {"outputs": {"p": ""}}
    ctx.steps["b"] = {"outputs": {"p": "/b/python"}}
    # || / && return operands; the losing side of a short-circuit is never evaluated
    assert ctx.render("${{ steps.a.outputs.p || steps.b.outputs.p }}") == "/b/python"
    assert (
        ctx.condition("inputs.toolchain != 'python' && hashFiles(inputs.x) == ''")
        is False
    )
    assert ctx.condition("inputs.extras != '' || inputs.cache == 'TRUE'") is True
    assert ctx.condition("!(inputs.extras == '')") is False
    assert ctx.condition("inputs.flag == true && inputs.cache == 'true'") is True
    assert ctx.render("${{ inputs.flag }}") == "true"
    with pytest.raises(rjl.StepError, match="hashFiles"):
        ctx.condition("hashFiles('x') == ''")


def test_cache_save_is_a_local_no_op():
    # setup-pm saves its tools cache only on push to main/release/**, which the
    # gate simulates; a save must not fail the replay (nothing is saved locally).
    assert "actions/cache/save@x".startswith(rjl.CACHE_ACTIONS)


def test_string_functions_follow_github_semantics(repo):
    ctx = ctx_for(repo)
    ctx.inputs = {"ref": "refs/heads/release/v0.21.5-dlz", "labels": ["ci-reviewed"]}
    # GitHub compares case-insensitively; setup-pm gates its cache save on startsWith
    assert ctx.condition("startsWith(inputs.ref, 'refs/heads/RELEASE/')") is True
    assert ctx.condition("startsWith(inputs.ref, 'refs/heads/main')") is False
    assert ctx.condition("endsWith(inputs.ref, '-DLZ')") is True
    assert ctx.condition("contains(inputs.ref, 'release')") is True
    assert ctx.condition("contains(inputs.labels, 'CI-Reviewed')") is True
    assert ctx.condition("contains(inputs.labels, 'other')") is False


def test_workflow_call_inputs_default_and_job_if(repo):
    wf = {
        True: {
            "workflow_call": {
                "inputs": {
                    "event_name": {"type": "string", "required": True},
                    "strict": {"type": "boolean", "default": True},
                }
            }
        },
        "jobs": {
            "pr-only": {
                "if": "inputs.event_name == 'pull_request'",
                "steps": [{"run": "false"}],
            },
            "blocking": {
                "if": "inputs.strict",
                "steps": [
                    {
                        "name": "advisory",
                        "if": "github.event_name == 'pull_request'",
                        "run": "false",
                    },
                    {"name": "check", "run": "true"},
                ],
            },
        },
    }
    ctx = rjl.Context(wf, "release/x", repo, inputs={"event_name": "push"})
    assert rjl.run_job(wf, "pr-only", ctx, repo, repo / ".tools") == [
        ("(job if)", "skipped", 0.0)
    ]
    ctx = rjl.Context(wf, "release/x", repo, inputs={"event_name": "push"})
    results = rjl.run_job(wf, "blocking", ctx, repo, repo / ".tools")
    assert [(n, o) for n, o, _ in results] == [
        ("advisory", "skipped"),
        ("check", "success"),
    ]
    # A required input the caller did not pass fails loudly, never renders ''.
    ctx = rjl.Context(wf, "release/x", repo)
    assert rjl.run_job(wf, "pr-only", ctx, repo, repo / ".tools")[0][1] == "failure"
    with pytest.raises(rjl.StepError, match="--input event_name="):
        ctx.render("${{ inputs.event_name }}")
    with pytest.raises(rjl.StepError, match="no input nope"):
        rjl.Context(wf, "release/x", repo, inputs={"nope": "1"})


def _write_action(repo, rel, text):
    path = repo / rel / "action.yml"
    path.parent.mkdir(parents=True)
    path.write_text(text, encoding="utf-8")


def test_composite_action_runs_its_steps_with_inputs_path_and_outputs(repo):
    _write_action(
        repo,
        ".github/actions/tool",
        """
inputs:
  word:
    default: fallback
  enabled:
    default: 'false'
  optional:
    default: ''
outputs:
  bin:
    value: ${{ steps.missing.outputs.bin || steps.install.outputs.bin }}
runs:
  using: composite
  steps:
    - name: install
      id: install
      shell: bash
      env:
        _WORD: ${{ inputs.word }}
        _HERE: ${{ github.action_path }}
      run: |
        set -euo pipefail
        test "$_HERE" = "$GITHUB_ACTION_PATH" && test -f "$_HERE/action.yml"
        mkdir -p "$RUNNER_TEMP/bin"
        { echo '#!/bin/sh'; echo "echo $_WORD"; } > "$RUNNER_TEMP/bin/tool"
        chmod +x "$RUNNER_TEMP/bin/tool"
        echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"
        echo "TOOL_HOME=$RUNNER_TEMP" >> "$GITHUB_ENV"
        echo "bin=$RUNNER_TEMP/bin/tool" >> "$GITHUB_OUTPUT"
    - id: cache
      if: inputs.enabled == 'true'
      uses: actions/cache@0000000000000000000000000000000000000000
      with:
        key: ${{ hashFiles('never-rendered') }}
    - name: cold path after a miss
      if: steps.cache.outputs.cache-hit != 'true'
      shell: bash
      run: test "$(tool)" = "${{ inputs.word }}"
    - name: short-circuited
      if: inputs.optional != '' && hashFiles(inputs.optional) == ''
      shell: bash
      run: exit 1
""",
    )
    workflow = {
        "jobs": {
            "j": {
                "steps": [
                    {
                        "id": "tool",
                        "uses": "./.github/actions/tool",
                        "with": {"word": "hello", "enabled": True},
                    },
                    {
                        "name": "consumer",
                        "run": 'test "$(tool)" = hello && test -d "$TOOL_HOME"'
                        ' && test "${{ steps.tool.outputs.bin }}" = "$TOOL_HOME/bin/tool"',
                    },
                ]
            }
        }
    }
    ctx = rjl.Context(workflow, "r", repo)
    results = rjl.run_job(workflow, "j", ctx, repo, repo / ".tools")
    assert [(n, o) for n, o, _ in results] == [
        ("./.github/actions/tool > install", "success"),
        (
            "./.github/actions/tool > actions/cache@0000000000000000000000000000000000000000",
            "success",
        ),
        ("./.github/actions/tool > cold path after a miss", "success"),
        ("./.github/actions/tool > short-circuited", "skipped"),
        ("./.github/actions/tool", "success"),
        ("consumer", "success"),
    ], results
    assert not ctx.failed
    # RUNNER_TEMP lives for the job (steps share it) and is removed after it.
    assert not Path(ctx.runner_temp).exists()


def test_composite_failure_and_continue_on_error(repo):
    _write_action(
        repo,
        ".github/actions/broken",
        """
runs:
  using: composite
  steps:
    - {name: boom, shell: bash, run: exit 3}
    - {name: after, shell: bash, run: 'true'}
""",
    )
    step = {"name": "advisory", "uses": "./.github/actions/broken"}
    workflow = {
        "jobs": {"j": {"steps": [{**step, "continue-on-error": True}, {"run": "true"}]}}
    }
    ctx = rjl.Context(workflow, "r", repo)
    results = rjl.run_job(workflow, "j", ctx, repo, repo / ".tools")
    assert [o for _, o, _ in results] == ["advisory", "skipped", "advisory", "success"]
    assert not ctx.failed

    workflow = {"jobs": {"j": {"steps": [step, {"name": "next", "run": "true"}]}}}
    ctx = rjl.Context(workflow, "r", repo)
    results = rjl.run_job(workflow, "j", ctx, repo, repo / ".tools")
    assert [o for _, o, _ in results] == ["failure", "skipped", "failure", "skipped"]
    assert ctx.failed

    _write_action(repo, ".github/actions/js", "runs:\n  using: node24\n  main: x.js\n")
    assert rjl.unsupported_steps([{"uses": "./.github/actions/js"}], repo) == [
        "unsupported action ./.github/actions/js (runs.using: node24)"
    ]


def test_lint_workflow_blocking_jobs_are_supported():
    """The job PRs into fork main require must run locally, setup-pm included."""
    wf = yaml.safe_load((ROOT / ".github/workflows/lint.yml").read_text(encoding="utf-8"))
    steps = wf["jobs"]["lint"]["steps"]
    # setup-pm calls the PowerShell action only on Windows ARM64; the next test sees it skipped.
    actions = "./.github/actions/setup-pm > ./.github/actions/setup-windows-build-deps"
    assert rjl.unsupported_steps(steps, ROOT) == [
        f"{actions} > Initialize the native build environment: shell powershell"
    ]
    assert "./.github/actions/setup-pm" in [s.get("uses") for s in steps]
    names = [s.get("name") for s in steps]
    assert "Run static guards" in names and "ruff check --config ruff.toml ." in names


def test_setup_pm_under_lint_inputs_runs_the_pinned_toolchain_steps(repo, monkeypatch):
    """setup-pm as lint.yml calls it: prepare + install run, caches miss, prune does nothing,
    dependency steps stay off, and a push renders the job's PR-only steps skipped."""
    wf = yaml.safe_load((ROOT / ".github/workflows/lint.yml").read_text(encoding="utf-8"))
    ran = []

    def fake_shell(script, env, cwd, ctx, sid):
        ran.append((sid, script, env))
        if sid:
            ctx.steps.setdefault(sid, {})["outputs"] = {
                "bootstrap-python": "/usr/bin/python3",
                "python-path": "/pm/python",
            }

    monkeypatch.setattr(rjl, "run_shell", fake_shell)
    ctx = rjl.Context(wf, "release/test", repo, inputs={"event_name": "push"})
    results = rjl.run_job(wf, "lint", ctx, ROOT, repo / ".tools")
    outcomes = {n: o for n, o, _ in results}
    pm = "./.github/actions/setup-pm > "
    assert outcomes[pm + "Read PM pins with the runner bootstrap Python"] == "success"
    assert outcomes[pm + "Install and verify tools through PM"] == "success"
    # Both read a switch whose default is an expression; locally they are no-ops.
    assert outcomes[pm + "Cache verified PM tools"] == "success"
    assert outcomes[pm + "Register uv cache pruning"] == "success"
    assert outcomes[pm + "Log PM cache restore results and save policy"] == "success"  # toJSON contexts
    for off in (
        "Restore verified PM tools without saving",
        "Preserve and retrieve the pinned toolchain",
        "Cache uv dependency downloads and builds",
        "Require a dependency lock for caching",
        "Set up native ARM64 build dependencies",
        "Install the requested Python dependencies through PM",
    ):
        assert outcomes[pm + off] == "skipped", off
    assert outcomes["Profile-scope patterns on added lines (advisory)"] == "skipped"
    assert outcomes["Public-surface diff vs base (advisory)"] == "skipped"
    assert outcomes["Run static guards"] == "success"
    assert outcomes["ruff check --config ruff.toml ."] == "success"
    assert outcomes["Ratchet the PR against the base branch tip"] == "skipped"  # PR-only
    assert not ctx.failed
    prepare, install = ran[0], ran[1]
    assert prepare[0] == "prepare" and prepare[2]["_PM_TOOLCHAIN"] == "python"
    assert prepare[2]["_PM_ACTION"] == str(ROOT / ".github/actions/setup-pm")
    assert install[0] == "install" and install[2]["_PM_BOOTSTRAP"] == "/usr/bin/python3"
    assert "pm_cache_log.py" in ran[2][1]  # the cache log step, then the job's own steps
    guards = ran[3][1]
    assert guards.startswith("just check --full --only footguns,") and guards.endswith(",shims")
    assert not [text for _, s, env in ran for text in (s, *env.values()) if "${{" in text]


def test_a_jobs_untracked_outputs_do_not_reach_the_next_job(repo, monkeypatch):
    """GitHub gives every job a fresh checkout. build-test's install-stamp.json once
    leaked into the lint lane, where PM took the checkout for a Docker install."""
    (repo / ".gitignore").write_text("install-stamp.json\n", encoding="utf-8")
    (repo / "mine.txt").write_text("pre-existing, not the job's\n", encoding="utf-8")
    (repo / ".github/workflows").mkdir(parents=True)
    (repo / ".github/workflows/w.yml").write_text(
        """
jobs:
  build:
    steps:
      - run: echo '{"distribution":"docker"}' > install-stamp.json && mkdir -p out/deep && touch out/deep/f
  lint:
    steps:
      - run: test ! -e install-stamp.json && test ! -e out && test -f mine.txt
""",
        encoding="utf-8",
    )
    monkeypatch.chdir(repo)
    argv = ["--workflow", ".github/workflows/w.yml", "--tools-dir", ".gate-tools"]
    assert rjl.main([*argv, "--job", "build", "--job", "lint"]) == 0
    # ...and across runner invocations (the box gate calls it once per workflow).
    assert rjl.main([*argv, "--job", "build"]) == 0
    assert not (repo / "install-stamp.json").exists()
    assert (repo / "mine.txt").exists() and (repo / ".gate-tools").is_dir()


def test_tojson_renders_whole_contexts_for_the_setup_pm_cache_log(repo, capsys):
    # dlz: v0.23.0's setup-pm logs its caches from toJSON(inputs)/toJSON(steps); the box gate
    # failed that step with "unsupported function: toJSON()".
    ctx = ctx_for(repo)
    # Every declared setup-pm input, as run_composite fills them (defaults + with:).
    action = yaml.safe_load((ROOT / ".github/actions/setup-pm/action.yml").read_text(encoding="utf-8"))
    ctx.inputs = {k: rjl._input_str((spec or {}).get("default", "")) for k, spec in action["inputs"].items()}
    ctx.inputs.update({"save-tools-cache": "true", "cache": "true"})
    ctx.steps["tools-cache-restore"] = {"outputs": {"cache-hit": "true"}, "outcome": "success",
                                        "conclusion": "success"}
    inputs = json.loads(ctx.render("${{ toJSON(inputs) }}"))
    steps = json.loads(ctx.render("${{ toJSON(steps) }}"))
    assert inputs == ctx.inputs and steps["tools-cache-restore"]["outputs"]["cache-hit"] == "true"
    path = Path(__file__).resolve().parents[2] / "scripts" / "ci" / "pm_cache_log.py"
    spec = importlib.util.spec_from_file_location("pm_cache_log", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.log_caches(inputs, steps, "refs/heads/release/v0.23.0-dlz")
    assert "[setup-pm cache] " in capsys.readouterr().out
