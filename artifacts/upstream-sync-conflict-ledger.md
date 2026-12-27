# Upstream merge conflict ledger (v1.1.1 port)

Fork line before the port: the v0.23.1 release line. Upstream base: tag `v1.1.1`
(`4f19896848cf7d09d934ec99c12f1c2e6c7de6ec`).

Method: the fork's changes are replayed onto upstream's tree. Every path that conflicted, and every
cleanly merged fork change that was to go, has one verdict:

- **keep**: the fork's behaviour stays, redone on upstream's file.
- **shrink**: part of the fork's change stays, the rest is upstream's text.
- **upstream**: upstream's file as it is.
- **drop**: the fork's change (or fork-only file) is gone.

Modules upstream moved keep upstream's generated shim at the old path; the fork's lines live at the
new path (shown after `->`). Verdicts record the decision per path. Where the built file came out
differently, see the next section.

Schema moves against the old fork line: config `_config_version` 53 -> 61, state `SCHEMA_VERSION`
33 -> 35.

## Changes that alter behaviour (operator review)

- Our own xAI routing is gone; upstream's Grok subscription proxy route serves it.
- Gateway auto-resume of interrupted turns is gone.
- Delivery receipts and the never-redeliver rule are gone. A reply that may have been lost is resent once, marked:
  the ledger counts the copies that may be out (`possible_copies`) and stops at two; upstream would resend up to
  three times while the resends time out too.
- The setup-token intake is gone.
- Per-job fallback providers in cron are gone, and so are the old per-job spellings `catch_up_missed` (now
  `catch_up`) and `alert_when_stale_minutes`: check the live job files for them before the switch.
- `hermes doctor` asks the runtime whether the configured provider has a credential; the fork's list of
  1Password key names is gone.

## Where the built tree differs from the verdict

| Path | Verdict | What the tree has, and why |
| --- | --- | --- |
| `agent/agent_runtime_helpers.py`, `agent/trace_upload.py`, `model_tools.py` | shrink, keep | equal to upstream: upstream scrubs leaf by leaf, and the tool note lives in `tools/schemas.py` |
| `tests/agent/test_redact.py` | keep | its case moved to `tests/agent/redaction/test_cdp_path.py` |
| `gateway/run_busy.py`, `gateway/run_inbound_transcription.py`, the two busy tests, the Telegram group-gating test | shrink, keep | equal to upstream: upstream now has the behaviour or the test |
| `gateway/delivery_ledger.py`, `gateway/run_startup.py` | drop, shrink | one rule kept: at most two copies of a reply may be out, counted in `possible_copies` before each send |
| `gateway/run_turn_persistence.py` | keep | the voice flag goes through `gateway/response_filters.py` |
| `gateway/session.py`, `gateway/session_transcript.py`, `tests/gateway/test_session.py` | upstream | the fork's removal of the search-index rebuild retry stays |
| `agent/secret_sources/base.py` | keep | upstream has the rate-limited case |
| `persistence/sqlite/workers/_lifecycle.py` | keep | the conflicting lines were xAI route spelling, not the fence |
| `hermes_cli/cli_config_load.py` | keep | upstream's CLI reads through `load_config`, so the seed reaches it |
| `tools/url_safety.py`, `tools/approval.py`, `tools/shell_heredoc.py`, the `tools/mcp_*` rows | keep, shrink | the code is at its new home: `utils/url_safety.py`, `approval/`, `tools/mcp/` |
| `cron/scheduler_delivery.py`, `cron/delivery_queue.py` | keep, shrink | album rule in `cron/scheduler_delivery_media.py`; queue statuses and retention in `cron/executions.py` |
| `cron/lifecycle_guard.py` | keep | typed verdicts dropped; upstream already reports "could not be scanned" |
| `cron/monitor.py`, `cron/delivery_outcome.py`, `hermes_cli/subcommands/cron.py`, `cli-config.yaml.example` | upstream | keep the fork lines for the per-job script timeout, the settle fix, the kept job flags and the memory keys |
| `tests/hermes_cli/test_left_core_yuanbao.py` | upstream | the fork bundles Home Assistant |
| `pm/lock.json`, `uv.lock`, `plugins/platforms/photon/sidecar/package.json` | upstream | stripped CPython 3.14.10, fork extras, and the parse5 override |
| the workflow rows marked upstream, `tests/ci/test_update_ci_routing.py`, `tests/ci/test_classify_changes.py` | upstream | runner names and the fork's CI wiring |
| `tools/builtin/files/search.py` tests | keep | smart case is tested in `tests/tools/builtin/files/test_search_smart_case.py`; the skip-protected-folders probe is macOS-only and was not carried |
| `tests/tools/test_launchctl_guard_diagnostic.py`, `tests/pm/test_pnpm_package.py` | shrink | equal to upstream once the dropped cases went |
| `website/sidebars.ts`, `scripts/ci/docs_drift_baseline.json`, `tests/hermes_cli/serve_handler_ledger.json` | drop, shrink | upstream builds its docs navigation itself; the generators give upstream's files |
| `tests/fixtures/prompt_surface/**` | shrink | to be re-rendered on Linux before the gate |

## Agent and CLI

| Path | Verdict | Why |
| --- | --- | --- |
| `acp_adapter/session.py` | upstream | xAI route spelling only; our own xAI routing is dropped, upstream ships the Grok proxy route |
| `agent/agent_init.py` | upstream | xAI only |
| `agent/agent_runtime_helpers.py` | shrink | drop the xAI lines; keep the redaction lines |
| `agent/auxiliary_client.py` | upstream | xAI host tables only (our own xAI routing dropped) |
| `agent/background_review.py` | keep | /refine on the main model; staged review proposals expire and collapse |
| `agent/chat_completion_helpers.py` | shrink | drop xAI; fallback re-scope goes to upstream _rescope_fallback_extra_body; keep the mask_supplied_otps call |
| `agent/client_lifecycle.py` | shrink | drop xAI; keep the browser lease release on close |
| `agent/codex_responses_adapter.py` | shrink | drop xAI; keep only the mask_supplied_otps call id line |
| `agent/context_compressor.py` | keep | skill bodies survive compaction (keep_skill_bodies); matters more with the default prune |
| `agent/context_compressor_prune.py` | keep | same: the proactive prune keeps every skill body |
| `agent/context_compressor_tail.py` | keep | same |
| `agent/display.py` | keep | supplied one-time codes are masked in the tool preview (supplied one-time codes) |
| `agent/prompt_cache_scope.py` | upstream | xAI only |
| `agent/route_binding.py` | shrink | speed/service_tier reset on fallback stays; extra_body half uses upstream's helper |
| `agent/secret_sources/base.py` | keep | 1Password rate-limit guard; upstream has it only for Bitwarden |
| `agent/session_persistence.py` | keep | vault values and supplied codes never reach the stored transcript |
| `agent/tool_executor.py` | keep | OTP registration and mask_supplied_otps; card values last only for the payment window |
| `agent/trace_upload.py` | keep | serialized JSON scrubbed leaf by leaf before a trace leaves the box |
| `agent/turn_preflight.py` | keep | passes the skill-retention arguments to the prune |
| `agent/turn_recovery.py` | drop | Codex Bad Request classifier: upstream resends once as plain JSON (0513e714a5); watch after cutover |
| `agent/turn_recovery_codex.py` | drop | same |
| `apps/desktop/e2e/core/webapp-stale-journal.spec.ts` | drop | Desktop app test; we do not ship Desktop |
| `hermes_cli/auth.py` | upstream | xAI only |
| `hermes_cli/auth_constants.py` | upstream | xAI only; upstream has XAI_GROK_PROXY_HOST itself |
| `hermes_cli/cli_config_load.py` | keep | managed seed reaches the CLI config (user_raw); part of the managed-seed rule |
| `hermes_cli/config.py` | keep | managed seed is a seed, not a lock: load-then-save does not pin it |
| `hermes_cli/config_defaults.py` | keep | fork keys: payment consent, payment_approver, cron retention, memory caps |
| `hermes_cli/config_effective.py` | keep | effective config shows seed against user value |
| `hermes_cli/config_migrations.py` | drop | step-53 clarify_timeout carry is dead: every home is at 53 or later (checked by reading; rehearsal asserts 3600 stays) |
| `hermes_cli/config_runtime_keys.py` | keep | registers the fork keys so config get/set does not warn; keys of dropped features removed |
| `hermes_cli/doctor_config.py` | keep | doctor understands managed seeds |
| `hermes_cli/gateway_session_store.py` | drop | -c <title> --create-if-missing: no tracked user needs it (scripts outside the repo not checked) |
| `hermes_cli/managed_scope.py` | keep | the managed-seed mechanism itself: a managed leaf fills what the user left unset |
| `hermes_cli/model_switch.py` | upstream | xAI only |
| `hermes_cli/models.py` | upstream | xAI only |
| `hermes_cli/plugins_context.py` | keep | memory provider's platform handlers on connected adapters |
| `hermes_cli/route_identity.py` | upstream | xAI spellings only (our own xAI routing dropped) |
| `hermes_cli/runtime_provider.py` | upstream | xAI only |
| `hermes_cli/update_cmd_git.py` | drop | Git-for-Windows path fix; no Windows, no hermes update |
| `hermes_cli/venv_sync.py` | drop | reclaims install state of deleted checkouts on a developer Mac; not in the image; do it in our own worktree cleanup if needed |
| `model_tools.py` | shrink | keep the enter_code code argument wiring (supplied one-time codes); drop the setup-token intake (setup-token intake dropped) |
| `plugins/web/firecrawl/provider.py` | keep | records the requested URL, shared redirect gate (security fix) |
| `scripts/boundary_lint_baseline.json` | shrink | regenerated with scripts/check_boundary_lint.py --update |
| `tests/agent/test_onepassword_secrets.py` | keep | tests of the rate-limit guard |
| `tests/e2e/core/sqlite/_roles.py` | keep | role used by the FTS fence e2e test |
| `tests/hermes_cli/serve_handler_ledger.json` | shrink | generated; never hand-merged |
| `tests/hermes_cli/test_cli_goal_parked_resume.py` | keep | pins the clock (our no-real-timers rule) |
| `tests/hermes_cli/test_config_effective.py` | keep | managed seed tests |
| `tests/hermes_cli/test_doctor.py` | keep | managed seed tests |
| `tests/hermes_cli/test_left_core_migration.py` | keep | bundled Home Assistant counts as present |
| `tests/hermes_cli/test_left_core_yuanbao.py` | upstream | test repair for the old base only |
| `tests/hermes_cli/test_local_runtime_processes.py` | drop | Windows-only test |
| `tests/hermes_cli/test_managed_scope_cli_config.py` | keep | managed seed tests |
| `tests/hermes_cli/test_managed_scope_config.py` | keep | managed seed tests |
| `tests/hermes_cli/test_managed_scope_loaders.py` | keep | managed seed tests |
| `tests/hermes_cli/test_plugin_secondary_profile_host.py` | upstream | timing tweak; take upstream, re-add only if it flakes on the test box |
| `tests/hermes_cli/test_profiles_sidebar_cache.py` | upstream | old CI repair |
| `tests/hermes_cli/test_relay_shared_metrics_runtime.py` | shrink | keep only the seed-consent expectation; take upstream for the rest |
| `tests/plugins/config_backends/test_remote_unavailable_consumers.py` | shrink | follows the cron prompt result shape chosen for cron |
| `tests/plugins/web/test_x_search.py` | upstream | xAI |
| `tests/test_hermes_logging.py` | keep | payment masking on log records; vault-lock hang test |
| `tests/tools/test_launchctl_guard_diagnostic.py` | shrink | keep decision_source cases; drop typed-outcome cases |
| `tests/tools/test_skill_manage_batch.py` | keep | seed semantics of skill approval |
| `tests/tools/test_skill_size_limits.py` | keep | skill approval staging |
| `tests/tools/test_web_extract_cache_final_url.py` | keep | redirect gate tests |
| `tests/tools/test_web_extract_redirect_gate.py` | keep | redirect gate tests |
| `tests/tools/test_web_providers_brave_free.py` | keep | DNS-failure wording |
| `tests/tools/test_web_providers_ddgs.py` | keep | DNS-failure wording |
| `tests/tools/test_web_providers_searxng.py` | keep | DNS-failure wording |
| `tests/tui_gateway/test_tui_gateway_server.py` | upstream | fork only removed lines for an old base |
| `tools/builtin/files/search.py` | keep | smart case, -e for leading dash, rg from the search root; upstream has none of it (15 hunks: redo on upstream's file, do not hand-merge) |
| `tools/builtin/files/tool.py` | keep | schema text for smart case |
| `tools/code_kernel.py` | keep | passes helper provenance to the reviewer |
| `tools/environments/local.py` -> terminal_backends/local.py | keep | 1Password cache-only mode for agent shells; check the shim target first |
| `tools/memory_tool.py` | keep | staged memory writes guarded per entry; reply names the record id |
| `tools/memory_tool_store.py` | keep | same; import approval.write_approval |
| `tools/session_search_tool.py` | upstream | Telegram links from delivery receipts: dropped (delivery receipts dropped); fork hunk also crashes on frozen rows |
| `tools/url_safety.py` | keep | url_block_reason names a DNS failure |
| `tools/web_tools.py` | keep | same |
| `tools/web_tools_extract.py` | keep | gate on redirected pages |
| `toolsets.py` -> tools/toolsets.py | keep | browser_control in the core tool list (shim stays upstream's) |
| `utils/files.py` | drop | is_xai_inference_host: no caller once xAI is upstream's |
| `agent/credential_pool.py` | upstream | xAI only; file gone upstream |
| `hermes_cli/left_core_migration.py` -> hermes_cli/left_core_migration/homes.py | keep | plugin_present for the bundled Home Assistant |
| `tests/tools/test_file_operations.py` -> tests/tools/builtin/files/ | keep | leading-dash search test |
| `tests/tools/test_search_zero_match_and_multipath.py` -> tests/tools/builtin/files/ | keep | smart-case tests |
| `tools/shell_heredoc.py` -> approval/detection/ (heredoc masking) | shrink | carry the fork's test first; port the scan on masked text only if it fails on upstream |

## Approvals

| Path | Verdict | Why |
| --- | --- | --- |
| `approval/detection/patterns.py` | upstream | env -S / eval deny is upstream's 39e1adc81e; run the fork deny tests against it |
| `approval/gateway_wait.py` | shrink | keep delivery_probe, minted exact ids, timeout_s; use upstream coalesce=False; drop acknowledged |
| `approval/prompt.py` | keep | _elicit_payment; add upstream's preapproved refusal to it |
| `hermes_cli/approvals_test.py` | drop | dry-run for typed outcomes, which go |
| `hermes_cli/write_approval_commands.py` | shrink | keep batch rollback and digest at claim; drop the memory-hygiene discard path (memory-hygiene path dropped) |
| `tests/hermes_cli/test_approvals_command.py` | shrink | keep seed-semantics cases |
| `tests/tools/test_write_approval.py` -> tests/approval/ (beside upstream's) | keep | the proof for the write-approval guards |
| `tools/approval.py` -> approval/gate.py | shrink | shim stays upstream's; _entry_accepts in resolve_gateway_approval, valid_request_id, attach_delivery_probe, decision_source; _card_target becomes _entry_for_request |
| `tools/approval_context.py` -> approval/context.py | keep | payment_approver (also needed by the mail buttons) |
| `tools/skill_manager_tool.py` | keep | skill write guard and staging used by pending-skill-review |
| `tools/write_approval.py` -> approval/write_approval.py | shrink | keep schema-2 records and guards; drop discard_pending_if_matches |
| `tests/tools/test_approval_deny_rules.py` -> tests/approval/ | keep | runs against upstream's deny rule |
| `tests/tools/test_approval_windows.py` | drop | Windows command rules |
| `tools/approval_smart.py` -> approval/smart.py | shrink | only the provenance argument (about 15 lines); typed outcomes go, nothing reads them |

## Browser and vault

| Path | Verdict | Why |
| --- | --- | --- |
| `agent/redact.py` | keep | one vault-value registry behind upstream's interface |
| `agent/vault_backends/browser.py` | keep | fork vault actions |
| `agent/vault_backends/local.py` | shrink | write paths use upstream's edit function with revision |
| `agent/vault_login_classifier.py` | keep | login, payment and letter page classes; start from upstream's file |
| `agent/vault_store.py` | shrink | reset password, TOTP, PIN go through upstream's revisioned edit |
| `apps/docs/content/en/user-guide/features/credential-vault.md` | keep | fork text |
| `browser/session_cdp.py` | keep | run_bounded, PAGE_ATTACH_TIMEOUT_S, stop_turn_supervisor |
| `tests/agent/test_redact.py` | keep | tests that follow the verdict on their code |
| `tests/agent/test_vault_backends.py` | keep | tests that follow the verdict on their code |
| `tests/agent/test_vault_store.py` | keep | tests that follow the verdict on their code |
| `tests/fixtures/prompt_surface/tools/browser_exec.json` | shrink | regenerate |
| `tests/tools/test_browser_config_effective.py` | keep | tests that follow the verdict on their code |
| `tests/tools/test_browser_eval_ssrf.py` | keep | tests that follow the verdict on their code |
| `tests/tools/test_browser_vault.py` | keep | includes the OTP masking cases |
| `tools/browser_cdp_tool.py` | keep | managed-slot guards and redacted refusals; keep names _cdp_call and _run_async |
| `tools/browser_dialog_tool.py` | keep | dialog bridge |
| `tools/browser_session.py` -> browser/session.py | keep | managed fail-closed guard before any local or cloud launch |
| `tools/browser_session_cloud.py` -> browser/session_cloud.py | keep | no cloud provider in managed mode |
| `tools/browser_supervisor.py` -> browser/supervisor.py | keep | PaymentSupervisionMixin and dialog arming; fork dialog script stays (hash) |
| `tools/browser_url_policy.py` | keep | DNS-failure reason |
| `tools/browser_use_cli.py` | shrink | keep slot route, capture refusal, payment windows; stop_harness_daemon uses upstream's named_harness_daemons |
| `tools/browser_vault_tool.py` | keep | payment and login actions on upstream's hardened fill core; setup-token intake removed |
| `tools/browser_session_lifecycle.py` -> browser/session_lifecycle.py | keep | lease release at gateway stop: 20 lines moved by hand |
| `apps/docs/content/en/developer-guide/payment-providers.md` | keep | fork doc, already in the new folder |

## CI

| Path | Verdict | Why |
| --- | --- | --- |
| `.github/actions/detect-changes/action.yml` | keep | outputs for the fork selector |
| `.github/workflows/canary-release.yml` | upstream | hosted runner names only (the merge tool maps them) |
| `.github/workflows/catalog-tests.yml` | upstream | runner names only |
| `.github/workflows/ci-review-comment.yml` | upstream | runner names only |
| `.github/workflows/ci.yaml` | shrink | keep the fork gate wiring; no Windows, macOS or Desktop jobs |
| `.github/workflows/desktop-bundle-smoke.yml` | upstream | Desktop; not shipped |
| `.github/workflows/desktop-bundled-release.yml` | upstream | Desktop; not shipped |
| `.github/workflows/docker.yml` | upstream | runner names only |
| `.github/workflows/docs-site-checks.yml` | upstream | runner names only |
| `.github/workflows/e2e-desktop-core.yml` | upstream | Desktop; not shipped |
| `.github/workflows/e2e-desktop-update.yml` | upstream | Desktop; not shipped |
| `.github/workflows/install-e2e-macos-run.yml` | upstream | macOS; not shipped |
| `.github/workflows/install-e2e-red.yml` | upstream | runner names only |
| `.github/workflows/install-e2e-windows-run.yml` | upstream | Windows; not shipped |
| `.github/workflows/install-e2e.yml` | upstream | installer; we ship an image |
| `.github/workflows/js-autofix.yml` | upstream | runner names only |
| `.github/workflows/js-tests.yml` | shrink | keep the selector condition only |
| `.github/workflows/lint.yml` | shrink | keep the larger-runner guard step; one job (lint minute rule) |
| `.github/workflows/pm-bundle.yml` | upstream | runner names only |
| `.github/workflows/remote-backends.yml` | upstream | runner names only |
| `.github/workflows/repo-guards.yml` | upstream | runner names only |
| `.github/workflows/rust-tests.yml` | upstream | runner names only |
| `.github/workflows/sandbox-image.yml` | upstream | runner names only |
| `.github/workflows/skills-index.yml` | upstream | runner names only |
| `.github/workflows/stable-release.yml` | upstream | upstream's release; ours is fork-release-image.yml |
| `.github/workflows/tests-os.yml` | upstream | Windows and macOS test matrix; not shipped |
| `.github/workflows/tests.yml` | shrink | keep selective roots |
| `.github/workflows/windows-bundle-sdk.yml` | upstream | Windows; not shipped |
| `.github/workflows/windows-install-update-e2e.yml` | upstream | Windows; not shipped |
| `scripts/ci/classify_changes.py` | shrink | selector stays (178 lines over upstream); candidate to delete after the port if fork CI minutes are free |
| `scripts/ci/docs_drift_baseline.json` | shrink | generated; never hand-merged |
| `scripts/code_health/config.py` | keep | fork paths in the health config |
| `tests-js/setup-pm-cache.test.mjs` | upstream | re-add a case only if the fork cache key differs |
| `tests/ci/desktop_release_roles.py` | upstream | Desktop release |
| `tests/ci/test_classify_changes.py` -> tests/ci/test_classify_selectors.py | upstream | upstream's table unchanged; fork selector cases in their own file (checked: 77 lines, upstream file differs by 4 lines) |
| `tests/ci/test_repo_guard_checks.py` | keep | larger-runner guard |
| `tests/ci/test_update_ci_routing.py` | upstream | hermes update routing; not used |
| `tests/scripts/desktop_update/test_desktop_update_windows_commit_outcome.py` | drop | Windows Desktop update |
| `.github/workflows/e2e-desktop.yml` | drop | deleted upstream; Desktop |
| `ruff.pre-commit.toml` | drop | deleted upstream; fork excludes move to ruff.toml only if lint asks (not checked) |

## Cron and Kanban

| Path | Verdict | Why |
| --- | --- | --- |
| `apps/docs/content/en/user-guide/features/kanban.md` | keep | fork kanban fields |
| `cron/delivery_queue.py` | shrink | keep retention; drop the never-redeliver statuses (never-redeliver dropped) |
| `cron/incidents.py` | keep | incidents of stopped jobs resolve; signature masks; use upstream failure_type agent |
| `cron/job_args.py` | shrink | script_timeout_seconds and alert fields; no fallback_providers (per-job fallback providers dropped) |
| `cron/job_definition.py` | keep | fork job fields |
| `cron/jobs.py` | shrink | last_answer_tail, alert_after_consecutive_failures, per-job script timeout; drop fallback_providers, alert_when_stale_minutes, per-job catch_up_missed |
| `cron/lifecycle_guard.py` | keep | respawn and lifecycle guard |
| `cron/monitor.py` | upstream | monitor deferral is upstream's now; run the fork monitor tests first, port back only what fails |
| `cron/scheduler.py` | shrink | network quieting, OPERATOR line strip, executions retention; no monitor deferral, no job fallback, verify_on_stop off for cron |
| `cron/scheduler_delivery.py` -> cron/scheduler_delivery_media.py (album part) | keep | native Telegram album for cron |
| `cron/scheduler_prompt.py` | shrink | import the skill scan from cron.prompt_scan; keep the held re-run notice |
| `cron/scheduler_script.py` | keep | per-job script timeout (15 jobs) |
| `cron/unreachable_retry.py` | keep | quiet network failures |
| `gateway/kanban_watchers.py` | keep | fixed notify target |
| `hermes_cli/cron.py` | shrink | CLI for the kept fields only |
| `hermes_cli/kanban_db_dispatch.py` | shrink | reaper fix and required_skills; drop the -P spawn and PYTHONPATH pin (upstream has them) |
| `hermes_cli/kanban_db_notify.py` | keep | fixed notify target, _insert_notify_sub, merged with upstream chat_type |
| `tests/cron/test_cron_script.py` | keep | tests that follow the verdict on their code |
| `tests/hermes_cli/test_kanban_db.py` | keep | tests that follow the verdict on their code |
| `tests/tools/test_kanban_tools.py` | keep | tests that follow the verdict on their code |
| `tools/cronjob_tools.py` | shrink | fork fields without fallback_providers; upstream consent path untouched |
| `tools/kanban_tools.py` | keep | required_skills, blocker_key |
| `tools/kanban_tools_schemas.py` | keep | same |
| `apps/docs/content/en/developer-guide/kanban-recovery.md` | keep | operator recovery doc, already in the new folder |

## Docs

| Path | Verdict | Why |
| --- | --- | --- |
| `apps/docs/content/en/developer-guide/gateway-internals.md` | upstream | three words; not worth a conflict at every sync |
| `apps/docs/content/en/reference/slash-commands.md` | upstream | one line |
| `apps/docs/content/en/user-guide/features/memory.md` | keep | staged memory proposals |
| `website/sidebars.ts` | drop | deleted upstream; add the payment-providers page to the new docs nav only if the docs check asks |
| `apps/docs/content/en/developer-guide/sync-preflight.md` | keep | already in the new folder |

## Gateway

| Path | Verdict | Why |
| --- | --- | --- |
| `gateway/config_loader.py` | drop | bridges gateway.resume_interrupted: auto-resume dropped (auto-resume dropped) |
| `gateway/platforms/api_server.py` | shrink | keep the slot handback route; session_chat flag only if upstream's is_api_turn_without_approver fails the fork test |
| `gateway/platforms/base.py` | shrink | keep inline photos and memory-provider handlers; drop resume notes (auto-resume dropped) and never-redeliver |
| `gateway/run.py` | shrink | voice provenance replay only; drop resume |
| `gateway/run_bootstrap.py` | drop | setup-token callback intake removed; the file still differs from upstream by the search-index change in the state code |
| `gateway/run_busy.py` | shrink | drain order and single flight for pending voice; interrupt half is upstream's |
| `gateway/run_inbound.py` | shrink | no sender prefix on internal events, typed reply to a voice note stays text, letter photo intake; drop resume |
| `gateway/run_notifications.py` | shrink | voice ids for /bg; drop the replay-only-on-proven-non-delivery half (never-redeliver dropped) |
| `gateway/run_plugin_injection.py` | keep | handback wake needs control's exact confirmation; import find_session_admission from persistence |
| `gateway/run_startup.py` | shrink | drop resume and reconnect-claim settling (auto-resume and never-redeliver dropped); add memory-provider load at boot |
| `gateway/run_turn.py` | shrink | voice provenance and letter intake; drop delivery receipts (delivery receipts dropped) |
| `gateway/run_turn_persistence.py` | keep | inbound_voice in persisted user metadata |
| `gateway/run_turn_prepare.py` | upstream | xAI spelling only |
| `gateway/run_turn_runner.py` | shrink | payment_approval.deliver with upstream's background kwarg; prompt-unreachable refusal only where the fork test fails on upstream |
| `gateway/session.py` | upstream | xAI spelling only |
| `gateway/session_api_turn.py` | upstream | session_chat flag: upstream decides this from who is attached; fork test first |
| `gateway/session_transcript.py` | upstream | old CI repair; fork mostly removed lines |
| `gateway/slash_commands.py` | shrink | bare /approve stops at a card fill; late payment cards retired; /bg voice ids |
| `tests/gateway/test_api_admission_off_loop.py` | upstream | flake fix for the old base; re-add only if it flakes |
| `tests/gateway/test_authority_busy_preempt_parity.py` | keep | fork voice contract |
| `tests/gateway/test_busy_photo_interrupt_once.py` | keep | fork voice contract |
| `tests/gateway/test_relay_authority.py` | upstream | test tweak |
| `tests/gateway/test_session.py` | upstream | old CI repair |
| `tests/gateway/test_session_mutation_compress.py` | keep | follows skill-retention counts |
| `tests/gateway/test_session_tui_config_managed.py` | keep | managed seed |
| `tests/gateway/test_slash_config_writes_routed_profile.py` | keep | staged write approval |

## Image and package manager

| Path | Verdict | Why |
| --- | --- | --- |
| `Dockerfile` | shrink | fork toolbox layer and explicit extras list; upstream's fetch retry; drop node pin and on_demand pnpm patch |
| `docker/stage2-hook.sh` | shrink | data-mount guard and disk gate in upstream's style (drop_to_hermes, full paths) |
| `pm/lock.json` | upstream | node 26.15.1 from upstream; keep CPython 3.14.10 row only |
| `pm/package.py` | shrink | only what graft_npm needs; on_demand patch goes (upstream build_only + sealed) |
| `pm/packages.py` | shrink | same |
| `pyproject.toml` | shrink | toolbox extra with PyYAML pin, matrix-e2ee, version 1.1.1; browser-harness from upstream |
| `tests/docker/test_immutable_install_permissions.py` | keep | tests that follow the verdict on their code |
| `tests/pm/test_npm_self_install.py` | keep | tests that follow the verdict on their code |
| `tests/pm/test_pnpm_package.py` | shrink | drop on_demand cases |
| `uv.lock` | upstream | take upstream's and re-lock with the pinned uv |

## MCP

| Path | Verdict | Why |
| --- | --- | --- |
| `hermes_cli/mcp_config.py` | shrink | keep only what the managed seed needs |
| `tools/mcp_oauth.py` -> tools/mcp/auth/ (find the refresh-skew home) | keep | refresh 60 s before expiry |
| `tests/hermes_cli/test_mcp_config.py` -> tests/hermes_cli/ | keep | tests that follow the verdict on their code |
| `tests/tools/test_mcp_oauth.py` -> tests/tools/mcp/ | keep | tests that follow the verdict on their code |
| `tests/tools/test_mcp_oauth_cold_load_expiry.py` -> tests/tools/mcp/ | keep | early refresh |
| `tests/tools/test_mcp_oauth_discovery_requests.py` -> tests/tools/mcp/ | shrink | SDK lock balance: carry the test, port code only if it fails |
| `tests/tools/test_mcp_oauth_manager.py` -> tests/tools/mcp/ | keep | typed refresh errors, one refresh on 401 |
| `tests/tools/test_mcp_tool.py` -> tests/tools/mcp/ | keep | tests that follow the verdict on their code |
| `tools/mcp_oauth_manager.py` -> tools/mcp/auth/coordinator.py | shrink | typed refresh errors, one refresh on 401; provider-cache clearing is upstream's |
| `tools/mcp_oauth_provider.py` -> tools/mcp/auth/ | keep | early refresh keeps the live token on failure; redacted unknown errors |
| `tools/mcp_tool.py` -> tools/mcp/connection.py | keep | parked sign-in sleeps until credentials change |
| `tools/mcp_tool_lifecycle.py` -> tools/mcp/runtime.py | shrink | stderr handle release: test first |
| `tools/mcp_tool_loop.py` | drop | clears provider cache at loop stop: upstream does it (_stop_mcp_loop) |
| `tools/mcp_tool_server_run.py` -> tools/mcp/connection.py | keep | auth-park probe on attempt-start credentials |

## Messaging and speech

| Path | Verdict | Why |
| --- | --- | --- |
| `gateway/delivery_ledger.py` | drop | delivery receipts (delivery receipts dropped) and never-redeliver both go; add the one classifier line in the Telegram adapter |
| `gateway/run_inbound_transcription.py` | shrink | per-clip single flight merged with upstream take_handed_off_clips |
| `plugins/platforms/photon/sidecar/package.json` | upstream | parse5 override for a platform we do not run; re-add only if the image scan flags it |
| `plugins/platforms/telegram/adapter.py` | shrink | pa: payment cards, plugin handler scope, inline photos, album, unparseable-ack line (ea: cards are upstream's) |
| `plugins/platforms/telegram/standalone.py` | keep | notify=None rings, plain-text fallback, album receipt |
| `plugins/platforms/telegram/telegram_album.py` | keep | native cron album |
| `plugins/platforms/telegram/telegram_network.py` | keep | transport failures log cause, errno, elapsed |
| `speech/synthesis/providers.py` | upstream | xAI origin residual (refuted as live) |
| `speech/transcription/cloud.py` | upstream | same |
| `tests/gateway/test_delivery_ledger.py` | drop | tests of the dropped ledger changes |
| `tests/gateway/test_telegram_group_gating.py` | keep | typed reply to a voice note |
| `tests/gateway/test_telegram_network.py` | keep | tests that follow the verdict on their code |
| `tests/gateway/test_telegram_send_path_recovery_sweep.py` | upstream | follows upstream's marked resend |
| `tests/speech/test_pre_transcription_hook.py` | upstream | one-line path |
| `tests/speech/test_transcription_dotenv_fallback.py` | upstream | tests that follow the verdict on their code |
| `tests/speech/test_transcription_tools.py` | upstream | tests that follow the verdict on their code |

## Prompt surface

| Path | Verdict | Why |
| --- | --- | --- |
| `agent/prompt_builder.py` | keep | kanban blocker guidance; the ARCHITECTURE.md loader lives in agent/system_prompt.py |
| `tests/agent/test_prompt_builder.py` | keep | tests that follow the verdict on their code |
| `tests/fixtures/prompt_surface/surfaces.json` | shrink | regenerate with scripts/fork-prompt-surface.sh on Linux |
| `tests/fixtures/prompt_surface/tools/search_files.json` | shrink | regenerate |
| `tests/fixtures/prompt_surface/tools/tool_search.desktop.claude.json` | upstream | Desktop surface |
| `tests/fixtures/prompt_surface/tools/tool_search.json` | shrink | regenerate |
| `tests/hermes_cli/test_session_system_prompt_dedup.py` | upstream | old CI repair |

## State and search

| Path | Verdict | Why |
| --- | --- | --- |
| `hermes_state.py` | upstream | shim; the fence lives in persistence/sqlite |
| `hermes_state_common.py` | drop | platform_delivery field (delivery receipts dropped) |
| `persistence/sqlite/admin/_reconcile.py` | keep | fence: no live rebuild from reconcile |
| `persistence/sqlite/workers/_lifecycle.py` | keep | fence at worker start |
| `tests/hermes_cli/test_session_recovery_lost_and_found.py` | keep | tests that follow the verdict on their code |
| `tests/persistence_sqlite/conversation/test_session_git_metadata_generation.py` | keep | tests that follow the verdict on their code |
| `tests/persistence_sqlite/core/test_fts_projection_integrity.py` | keep | tests that follow the verdict on their code |
| `tests/persistence_sqlite/core/test_fts_tool_write_bounds.py` | keep | tests that follow the verdict on their code |
| `tests/persistence_sqlite/core/test_fts_trigram_cron_exclusion.py` | keep | tests that follow the verdict on their code |
| `tests/persistence_sqlite/core/test_state_db_malformed_repair.py` | keep | tests that follow the verdict on their code |
| `hermes_state_gateway.py` | upstream | xAI spelling only |
| `hermes_state_messages.py` | drop | carried-message fix is upstream's; platform_delivery writer dropped (delivery receipts dropped) |
| `hermes_state_schema.py` -> persistence/sqlite/_schema.py | shrink | only the no-op of the live rebuild and the stamp guard |
| `hermes_state_search.py` -> persistence/sqlite/conversation/_store/search.py | shrink | rebuild_fts no-op and the whole-token LIKE fallback |
| `hermes_state_sessions.py` | upstream | xAI spelling only |
| `hermes_state_usage.py` | upstream | xAI spelling only |
| `tests/hermes_state/test_hermes_state.py` | upstream | old CI repair |
| `tests/persistence_sqlite/core/test_fts_fence_schema_version.py` | keep | already in the new folder |
| `tests/persistence_sqlite/core/test_fts_fork_fence.py` | keep | already in the new folder |
| `tests/persistence_sqlite/core/test_fts_fork_fence_source.py` | keep | extend to lifecycle_ledger |

## xAI routing removal

| Path | Verdict | Why |
| --- | --- | --- |
| `hermes_cli/auth_xai.py` | upstream | our own xAI routing dropped; upstream routes OAuth through the Grok proxy itself (auth_constants.py:80-84) |
| `plugins/web/xai/x_search.py` | upstream | our own xAI routing dropped |
| `tools/xai_http.py` | upstream | our own xAI routing dropped; file gone upstream |

## Cleanly merged fork changes taken out or cut down

| Path | Verdict | Why |
| --- | --- | --- |
| `agent/claude_setup_token.py` | drop | setup-token intake dropped (706 lines) |
| `hermes_cli/web_routers/claude_setup_token.py` | drop | setup-token intake dropped (194 lines) |
| `tools/claude_setup_token_tool.py` | drop | setup-token intake dropped (144 lines) |
| `tests/agent/test_claude_setup_token.py` | drop | setup-token intake dropped (548 lines) |
| `hermes_cli/web_server.py` | upstream | only registers the setup-token router (3 lines) |
| `gateway/session_resume_lost.py` | drop | auto-resume dropped (191 lines); imports modules that no longer exist |
| `gateway/run_resume.py` | drop | auto-resume dropped (119 lines) |
| `tests/gateway/test_run_resume_continue.py` | drop | auto-resume dropped |
| `gateway/config.py` | upstream | resume_interrupted key (auto-resume dropped) |
| `hermes_state_delivery.py` | drop | delivery receipts dropped |
| `gateway/platforms/telegram_link.py` | drop | delivery receipts dropped (72 lines) |
| `hermes_cli/session_export.py` | upstream | delivery receipts dropped (15 lines) |
| `tests/gateway/test_delivery_receipts.py` | drop | delivery receipts dropped |
| `cron/delivery_outcome.py` | upstream | never-redeliver settle (never-redeliver dropped); imports delivery_queue.statuses |
| `cron/executions.py` | shrink | keep retention clamp; drop the never-redeliver settle |
| `tests/cron/test_execution_ledger.py` | shrink | follows cron/executions.py |
| `agent/error_classifier.py` | upstream | Codex Bad Request classifier (18 lines) |
| `agent/fallback_request_overrides.py` | shrink | keep the speed/service_tier half; extra_body half is upstream's |
| `agent/model_metadata.py` | upstream | xAI; top-level import of is_xai_inference_host stops the agent booting |
| `agent/title_generator.py` | upstream | xAI |
| `cron/scheduler_failure_copy.py` | shrink | keep the network wording; drop the xAI lines |
| `gateway/run_agent_cache.py` | upstream | xAI |
| `gateway/session_local_migration.py` | upstream | xAI |
| `gateway/session_mutation_model.py` | upstream | xAI |
| `gateway/session_policy.py` | upstream | xAI |
| `gateway/session_route_identity.py` | upstream | xAI |
| `gateway/session_worker_construct.py` | upstream | xAI |
| `hermes_cli/auth_commands.py` | upstream | xAI |
| `hermes_cli/proxy/server.py` | upstream | imports tools.xai_http, which is gone |
| `tests/agent/test_xai_inference_host_class.py` | drop | xAI |
| `tests/agent/test_xai_subscription_routing.py` | drop | xAI |
| `tests/agent/test_auxiliary_auto_route_xai_oauth_refresh.py` | upstream | xAI |
| `tests/agent/test_run_agent_codex_responses.py` | upstream | xAI |
| `tests/hermes_cli/test_auth_xai_oauth_provider.py` | upstream | xAI |
| `tests/hermes_cli/test_proxy.py` | upstream | xAI |
| `tests/hermes_cli/test_xai_oauth_rollback_safe_state.py` | drop | xAI |
| `tests/hermes_cli/test_xai_route_identity_sites.py` | drop | xAI (967 lines) |
| `tests/tools/test_xai_api_key_base_url.py` | drop | xAI |
| `hermes_cli/subcommands/cron.py` | upstream | --fallback flag (per-job fallback providers dropped) |
| `cli-config.yaml.example` | upstream | fallback_providers example (per-job fallback providers dropped) |
| `tests/cron/test_cron_pinned_job_fallback.py` | drop | per-job fallback providers dropped |
| `tests/hermes_cli/test_cron_fallback_flag.py` | drop | per-job fallback providers dropped |
| `artifacts/upstream-sync-conflict-ledger.md` | shrink | this file, rewritten from the verdicts |
