import {
  analyzeInstrumentationGaps,
  compareStepModels,
  type InstrumentationGapReport,
  type TraceComparisonResult,
} from '@plumb/evidence-engine';
import type {
  Investigator,
  InvestigatorTarget,
  WorkbenchCase,
} from '@plumb/ui-workbench';
import {
  assertAllowedKeys,
  assertNoRevealedOrUnmasked,
  assertStepModelPiiSafe,
  assertWorkbenchCasePiiSafe,
  isPlainRecord,
  McpToolError,
  parseDetailOptions,
  type McpToolContext,
  type ParsedDetailOptions,
} from './tools.js';

const TRACE_HEX_RE = /^[0-9a-f]{16,32}$/;
const DEFAULT_SUMMARY_LIMIT = 15;

export const ANALYSIS_TOOL_NAMES: ReadonlySet<string> = new Set([
  'compare_traces',
  'instrumentation_gaps',
  'replay_check',
  'pr_review',
]);

const COMPARE_ALLOWED = new Set([
  'goodCaseId',
  'goodTraceId',
  'badCaseId',
  'badTraceId',
  'detail',
  'maxSteps',
  'revealed',
]);
const GAPS_ALLOWED = new Set(['caseId', 'traceId', 'detail', 'maxSteps', 'revealed']);
const REPLAY_CHECK_ALLOWED = new Set(['caseId', 'traceId', 'revealed']);
const PR_REVIEW_ALLOWED = new Set(['caseId', 'detail', 'maxSteps', 'revealed']);

function readSingleTarget(
  rawArgs: Record<string, unknown>,
  caseKey: string,
  traceKey: string,
  toolName: string,
  isSensitive: (value: string) => boolean,
): InvestigatorTarget {
  const rawCase = rawArgs[caseKey];
  const rawTrace = rawArgs[traceKey];
  const hasCase = rawCase !== undefined;
  const hasTrace = rawTrace !== undefined;
  if (hasCase === hasTrace) {
    throw new McpToolError(
      -32602,
      'INVALID_PARAMS',
      'error',
      `${toolName} requires exactly one of ${caseKey} or ${traceKey}`,
    );
  }
  if (hasCase) {
    if (typeof rawCase !== 'string' || rawCase.trim().length === 0 || rawCase.length > 512) {
      throw new McpToolError(
        -32602,
        'INVALID_PARAMS',
        'error',
        `${toolName}.${caseKey} must be a non-empty string`,
      );
    }
    return { caseId: rawCase.trim() };
  }
  if (typeof rawTrace !== 'string' || !TRACE_HEX_RE.test(rawTrace.trim())) {
    throw new McpToolError(
      -32602,
      'INVALID_PARAMS',
      'error',
      `${toolName}.${traceKey} must be a lowercase hex trace id`,
    );
  }
  const traceId = rawTrace.trim();
  if (isSensitive(traceId)) {
    throw new McpToolError(
      -32602,
      'INVALID_PARAMS',
      'error',
      `${toolName}.${traceKey} has the format of a sensitive identifier`,
    );
  }
  return { traceId };
}

function findLocalCaseByTarget(
  cases: ReadonlyMap<string, WorkbenchCase>,
  target: InvestigatorTarget,
): WorkbenchCase | undefined {
  if ('caseId' in target) {
    return cases.get(target.caseId);
  }
  for (const c of cases.values()) {
    if (c.traceId.toLowerCase() === target.traceId.toLowerCase()) {
      return c;
    }
  }
  return undefined;
}

function projectComparison(
  comparison: TraceComparisonResult,
  opts: ParsedDetailOptions,
): unknown {
  if (opts.detail === 'full' && opts.maxSteps === undefined) {
    return comparison;
  }
  if (opts.detail === 'branches') {
    const limit = opts.maxSteps ?? comparison.branchComparisons.length;
    return {
      ...comparison,
      detail: 'branches',
      branchComparisons: comparison.branchComparisons.slice(0, limit),
    };
  }
  const limit = opts.maxSteps ?? DEFAULT_SUMMARY_LIMIT;
  let sameCount = 0;
  let divergedCount = 0;
  let cantTellCount = 0;
  for (const b of comparison.branchComparisons) {
    if (b.status === 'same') sameCount += 1;
    else if (b.status === 'diverged') divergedCount += 1;
    else cantTellCount += 1;
  }
  return {
    status: comparison.status,
    detail: 'summary',
    reason: comparison.reason,
    commitSha: comparison.commitSha,
    entryPointId: comparison.entryPointId,
    leftTraceId: comparison.leftTraceId,
    rightTraceId: comparison.rightTraceId,
    firstDivergence: comparison.firstDivergence,
    branchSummary: {
      total: comparison.branchComparisons.length,
      same: sameCount,
      diverged: divergedCount,
      cantTell: cantTellCount,
    },
    attributeDeltasCount: comparison.attributeDeltas.length,
    attributeDeltas: comparison.attributeDeltas.slice(0, limit),
    nextToolHint:
      'Call compare_traces with detail="branches" or detail="full" for per-branch outcomes.',
  };
}

function projectGapsReport(
  caseId: string,
  report: InstrumentationGapReport,
  opts: ParsedDetailOptions,
): unknown {
  const limit = opts.maxSteps ?? (opts.detail === 'summary' ? 10 : report.gaps.length);
  return {
    status: 'ok',
    caseId,
    detail: opts.detail,
    commitSha: report.commitSha,
    entryPointId: report.entryPointId,
    cantTellCount: report.cantTellCount,
    summary: report.summary,
    gaps: report.gaps.slice(0, limit),
    ...(report.gaps.length > limit
      ? { nextToolHint: 'Call instrumentation_gaps with detail="full" for all remaining gaps.' }
      : {}),
  };
}

function projectPrReview(
  caseId: string,
  prReview: WorkbenchCase['prReview'],
  dataFlowRisks: NonNullable<WorkbenchCase['prReview']['dataFlowRisks']>,
  opts: ParsedDetailOptions,
): unknown {
  if (opts.detail === 'full' && opts.maxSteps === undefined) {
    return { status: 'ok', caseId, prReview, dataFlowRisks };
  }
  const limit = opts.maxSteps ?? DEFAULT_SUMMARY_LIMIT;
  if (opts.detail === 'branches') {
    return {
      status: 'ok',
      caseId,
      detail: 'branches',
      prNumber: prReview.prNumber,
      title: prReview.title,
      baseCommitSha: prReview.baseCommitSha,
      headCommitSha: prReview.headCommitSha,
      logicLinesAdded: prReview.logicLinesAdded,
      logicLinesRemoved: prReview.logicLinesRemoved,
      pathShapeDelta: prReview.pathShapeDelta,
      rows: prReview.rows.slice(0, limit),
      decisionLog: prReview.decisionLog,
      safetyProperties: prReview.safetyProperties,
      dataFlowRisks,
    };
  }
  const changedRows = prReview.rows.filter((r) => r.status === 'changed');
  const untouchedCount = prReview.rows.filter((r) => r.status === 'untouched').length;
  const unknownCount = prReview.rows.filter((r) => r.status === 'unknown').length;
  return {
    status: 'ok',
    caseId,
    detail: 'summary',
    prNumber: prReview.prNumber,
    title: prReview.title,
    baseCommitSha: prReview.baseCommitSha,
    headCommitSha: prReview.headCommitSha,
    logicLinesAdded: prReview.logicLinesAdded,
    logicLinesRemoved: prReview.logicLinesRemoved,
    pathShapeDelta: prReview.pathShapeDelta,
    rowCounts: {
      total: prReview.rows.length,
      changed: changedRows.length,
      untouched: untouchedCount,
      unknown: unknownCount,
    },
    changedRows: changedRows.slice(0, limit),
    decisionLogCount: prReview.decisionLog.length,
    safetyProperties: prReview.safetyProperties,
    ghostDiff: {
      replayedTraces: prReview.ghostDiff.replayedTraces,
      unchangedCount: prReview.ghostDiff.unchangedCount,
      shiftedCount: prReview.ghostDiff.shiftedCount,
    },
    dataFlowRisks,
    nextToolHint: 'Call pr_review with detail="branches" or detail="full" for all diff rows and decision provenance.',
  };
}

export interface AnalysisToolOutcome {
  readonly output: unknown;
  readonly auditTargets: Readonly<Record<string, string>>;
}

/**
 * Execute one of the read-only analysis MCP tools (`compare_traces`,
 * `instrumentation_gaps`, `replay_check`, `pr_review`).
 */
export async function executeAnalysisTool(
  ctx: McpToolContext,
  investigator: Investigator | undefined,
  toolName: string,
  rawArgs: unknown,
): Promise<AnalysisToolOutcome> {
  if (!isPlainRecord(rawArgs)) {
    throw new McpToolError(
      -32602,
      'INVALID_PARAMS',
      'error',
      `${toolName} arguments must be a JSON object`,
    );
  }
  assertNoRevealedOrUnmasked(rawArgs);
  const isSensitive = (text: string): boolean =>
    text.includes('@') || (investigator?.isSensitive(text) ?? false);

  if (toolName === 'compare_traces') {
    assertAllowedKeys(rawArgs, COMPARE_ALLOWED, toolName);
    const good = readSingleTarget(rawArgs, 'goodCaseId', 'goodTraceId', toolName, isSensitive);
    const bad = readSingleTarget(rawArgs, 'badCaseId', 'badTraceId', toolName, isSensitive);
    const opts = parseDetailOptions(rawArgs, 'summary', toolName);

    if (investigator !== undefined) {
      const answer = await investigator.compareCasesFor(good, bad);
      if (answer.status !== 'ok') {
        return { output: answer, auditTargets: { detail: opts.detail } };
      }
      return {
        output: projectComparison(answer.comparison, opts),
        auditTargets: {
          detail: opts.detail,
          ...(answer.comparison.commitSha ? { commitSha: answer.comparison.commitSha } : {}),
          ...(answer.comparison.entryPointId ? { entryPointId: answer.comparison.entryPointId } : {}),
        },
      };
    }

    const leftCase = findLocalCaseByTarget(ctx.cases, good);
    const rightCase = findLocalCaseByTarget(ctx.cases, bad);
    if (leftCase === undefined || rightCase === undefined) {
      return {
        output: { status: 'not_found', reason: 'One or both comparison cases are not loaded.' },
        auditTargets: { detail: opts.detail },
      };
    }
    assertWorkbenchCasePiiSafe(leftCase);
    assertWorkbenchCasePiiSafe(rightCase);
    assertStepModelPiiSafe(leftCase.stepModel, `compare left "${leftCase.id}"`);
    assertStepModelPiiSafe(rightCase.stepModel, `compare right "${rightCase.id}"`);
    const comparison = compareStepModels({
      left: leftCase.stepModel,
      right: rightCase.stepModel,
      sameMaskerSession: false,
    });
    return {
      output: projectComparison(comparison, opts),
      auditTargets: {
        detail: opts.detail,
        ...(comparison.commitSha ? { commitSha: comparison.commitSha } : {}),
        ...(comparison.entryPointId ? { entryPointId: comparison.entryPointId } : {}),
      },
    };
  }

  if (toolName === 'instrumentation_gaps') {
    assertAllowedKeys(rawArgs, GAPS_ALLOWED, toolName);
    const target = readSingleTarget(rawArgs, 'caseId', 'traceId', toolName, isSensitive);
    const opts = parseDetailOptions(rawArgs, 'summary', toolName);

    if (investigator !== undefined) {
      const answer = await investigator.instrumentationGapsFor(target);
      if (answer.status !== 'ok') {
        return { output: answer, auditTargets: { detail: opts.detail } };
      }
      return {
        output: projectGapsReport(answer.caseId, answer.report, opts),
        auditTargets: {
          caseId: answer.caseId,
          detail: opts.detail,
          commitSha: answer.report.commitSha,
          entryPointId: answer.report.entryPointId,
        },
      };
    }

    const found = findLocalCaseByTarget(ctx.cases, target);
    if (found === undefined) {
      return {
        output: { status: 'not_found', reason: 'No matching case is loaded.' },
        auditTargets: { detail: opts.detail },
      };
    }
    assertWorkbenchCasePiiSafe(found);
    const report = analyzeInstrumentationGaps({
      stepModel: found.stepModel,
      codeMap: found.codeMap,
    });
    return {
      output: projectGapsReport(found.id, report, opts),
      auditTargets: {
        caseId: found.id,
        detail: opts.detail,
        commitSha: report.commitSha,
        entryPointId: report.entryPointId,
      },
    };
  }

  if (toolName === 'replay_check') {
    assertAllowedKeys(rawArgs, REPLAY_CHECK_ALLOWED, toolName);
    const target = readSingleTarget(rawArgs, 'caseId', 'traceId', toolName, isSensitive);

    if (investigator !== undefined) {
      const answer = await investigator.replayCheckFor(target);
      return {
        output: answer,
        auditTargets:
          answer.status === 'ok'
            ? { caseId: answer.caseId, traceId: answer.traceId }
            : {},
      };
    }

    const found = findLocalCaseByTarget(ctx.cases, target);
    if (found === undefined) {
      return {
        output: {
          status: 'not_found',
          verdict: 'cant_tell',
          scope: 'recorded_playback_only',
          reason: 'No matching case is loaded.',
        },
        auditTargets: {},
      };
    }
    assertWorkbenchCasePiiSafe(found);
    return {
      output: {
        status: 'ok',
        caseId: found.id,
        traceId: found.traceId,
        verdict: 'cant_tell',
        scope: 'recorded_playback_only',
        reason:
          "Can't tell: replay_check requires full span-and-log replayability auditing from the workbench investigator.",
      },
      auditTargets: { caseId: found.id, traceId: found.traceId },
    };
  }

  // pr_review
  assertAllowedKeys(rawArgs, PR_REVIEW_ALLOWED, toolName);
  const rawCaseId = rawArgs['caseId'];
  if (typeof rawCaseId !== 'string' || rawCaseId.trim().length === 0 || rawCaseId.length > 512) {
    throw new McpToolError(
      -32602,
      'INVALID_PARAMS',
      'error',
      'pr_review.caseId is required and must be a non-empty string',
    );
  }
  const caseId = rawCaseId.trim();
  const opts = parseDetailOptions(rawArgs, 'summary', toolName);

  if (investigator !== undefined) {
    const answer = await investigator.prReviewFor(caseId);
    if (answer.status !== 'ok') {
      return { output: answer, auditTargets: { detail: opts.detail } };
    }
    return {
      output: projectPrReview(
        answer.caseId,
        answer.prReview,
        answer.dataFlowRisks,
        opts,
      ),
      auditTargets: {
        caseId: answer.caseId,
        detail: opts.detail,
        commitSha: answer.prReview.headCommitSha,
      },
    };
  }

  const found = ctx.cases.get(caseId);
  if (found === undefined) {
    return {
      output: { status: 'not_found', caseId, reason: 'No such case is loaded.' },
      auditTargets: { detail: opts.detail },
    };
  }
  assertWorkbenchCasePiiSafe(found);
  if (found.unmapped === true) {
    return {
      output: {
        status: 'cant_tell',
        caseId: found.id,
        reason: "Can't tell: this trace has no loaded CodeMap for its commit.",
      },
      auditTargets: { caseId: found.id, detail: opts.detail },
    };
  }
  const risks = found.prReview.dataFlowRisks ?? {
    status: 'not_computed' as const,
    reason: "Can't tell: static data-flow analysis was not computed for this case.",
  };
  return {
    output: projectPrReview(found.id, found.prReview, risks, opts),
    auditTargets: {
      caseId: found.id,
      detail: opts.detail,
      commitSha: found.prReview.headCommitSha,
    },
  };
}
