---
name: plumb
description: Epistemically honest execution debugging via Plumb MCP. Use when investigating traces, failed requests, branch divergence, missing OTel instrumentation, or behavioral PR diffs. Never guess when telemetry says Can't tell.
---

# Plumb Execution Intelligence Workflow

## Prime Directive
Never claim a branch executed or a property holds unless Plumb marks it `Evidenced` for the active `commitSha`. Treat `"Can't tell"` as an actionable stop sign—never extrapolate missing telemetry.

## Epistemic Debugging Loop (Low-Token Order)
1. **Locate the failure (`lookup` / `verdict` / `incident_triage`):**
   - Use `lookup` to find matching `caseId` / `traceId`, or `verdict` for a ticket-ready failure verdict.
   - Never pass PII or set `revealed: true` (always refused).
2. **Inspect branch proof (`step_through` with `detail: "summary"` first):**
   - Start with `detail: "summary"` (or `detail: "branches"`) and `maxSteps` to avoid dumping long step trees.
   - Only fetch `detail: "full"` when you need leaf evidence items or `dataTimeline` hops.
3. **Find the first divergence (`compare_traces`):**
   - Pass a passing trace (`goodCaseId`/`goodTraceId`) and failing trace (`badCaseId`/`badTraceId`) at the same `commitSha`.
   - `compare_traces` reports divergence ONLY when both traces have mutually exclusive `Evidenced` outcomes (`then` vs `else`); missing spans stay `"Can't tell"`.
4. **Close `"Can't tell"` gaps cleanly (`instrumentation_gaps`):**
   - Instead of guessing or adding noisy logs, call `instrumentation_gaps` to see the exact priority (`commit_sha_mismatch`, `entry_point_unproven`, `logs_incomplete`, `attribute_masked`, `dynamic_edge`, `missing_boundary_telemetry`, or `in_memory_branch`) and the exact minimal non-PII OTel attribute (`vcs.commit.sha`, `flag.key`/`flag.value`, etc.) required.
   - Note: for `in_memory_branch`, telemetry attributes alone cannot prove execution—instrument a boundary span/log or run a sandbox capture.
5. **Audit git evolution & PR behavior (`history_digest` / `pr_review` / `replay_check`):**
   - `history_digest` classifies commits deterministically (`changed_path`, `edited_logic`, `outside_path`) with zero LLM tokens.
   - `pr_review` (`detail: "summary"` first) surfaces behavioral diff rows, safety property proof, and static `dataFlowRisks`. `logicLinesAdded` is `null` unless directly measured.
   - `replay_check` reports `recorded_playback_only` safety (`read_only` requires complete logs + monotonic zero-write history; never use it to justify mutating live systems).
