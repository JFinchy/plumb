import type {
  BoundaryEdge,
  BoundaryEdgeKind,
  CodeMap,
  ExecutionStep,
  NormalizedTrace,
  StepModel,
} from '@plumb/core-model';
import type { EvidenceRuleId } from './rules.js';

export type InstrumentationGapCategory =
  | 'commit_sha_mismatch'
  | 'entry_point_unproven'
  | 'logs_incomplete'
  | 'attribute_masked'
  | 'dynamic_edge'
  | 'missing_boundary_telemetry'
  | 'in_memory_branch';

export interface InstrumentationGap {
  readonly priority: 1 | 2 | 3 | 4 | 5 | 6 | 7;
  readonly category: InstrumentationGapCategory;
  readonly stepId: string;
  readonly nodeId: string;
  readonly file: string;
  readonly line: number;
  readonly ruleId: EvidenceRuleId | 'R9_EXACT_RUN' | 'COMMIT_PARITY';
  readonly reason: string;
  readonly recommendation: string;
  readonly attributeHints: readonly string[];
}

export interface AnalyzeInstrumentationGapsInput {
  readonly stepModel: StepModel;
  readonly codeMap: CodeMap;
  readonly trace?: NormalizedTrace;
  readonly logsIncomplete?: boolean;
}

export interface InstrumentationGapReport {
  readonly commitSha: string;
  readonly entryPointId: string;
  readonly cantTellCount: number;
  readonly gaps: readonly InstrumentationGap[];
  readonly summary: string;
}

const EDGE_RULE_HINTS: Readonly<
  Record<
    BoundaryEdgeKind,
    {
      readonly ruleId: EvidenceRuleId;
      readonly hints: readonly string[];
      readonly advice: string;
    }
  >
> = {
  log_call: {
    ruleId: 'R2_LOG_PREFIX_BRANCH',
    hints: ['log.body (prefix)', 'trace_id', 'span_id'],
    advice:
      'Emit a non-PII structured log with this exact static prefix correlated to trace_id/span_id.',
  },
  http_egress: {
    ruleId: 'R3_HTTP_EGRESS_SPAN',
    hints: ['span.kind=client', 'egress.provider', 'url.full', 'http.route'],
    advice:
      'Record a client span carrying a non-PII egress.provider or static target attribute.',
  },
  db_query: {
    ruleId: 'R4_DB_QUERY_SPAN',
    hints: ['db.system', 'db.operation.name', 'db.collection.name'],
    advice:
      'Record a database client span with db.system and allowlisted db.operation/collection attributes.',
  },
  ipc_invoke: {
    ruleId: 'R5_IPC_INVOKE_SPAN',
    hints: ['ipc.command', 'rpc.method'],
    advice: 'Record an IPC span setting allowlisted ipc.command (or rpc.method) to the static key.',
  },
  feature_flag: {
    ruleId: 'R6_FEATURE_FLAG_EVAL',
    hints: ['flag.key', 'flag.value'],
    advice:
      'Record flag.key and boolean/variant flag.value on the enclosing span or log.',
  },
  throw: {
    ruleId: 'R7_THROW_ERROR_EVENT',
    hints: ['status.code=error', 'exception.type', 'exception.message (allowlisted non-PII)'],
    advice: 'Record an error status/exception event or correlated error log within the failing span.',
  },
};

function hasMaskedSpanAttribute(trace: NormalizedTrace | undefined, key: string): boolean {
  if (trace === undefined) return false;
  return trace.spans.some((span) =>
    span.attributes.some((attr) => attr.key === key && attr.state === 'masked'),
  );
}

function classifyStepGap(
  step: ExecutionStep,
  input: AnalyzeInstrumentationGapsInput,
  commitMismatch: boolean,
): InstrumentationGap {
  const { file, line } = step.location;
  const reasonLower = step.certaintyReason.toLowerCase();

  // Priority 1: commit SHA mismatch
  if (commitMismatch || reasonLower.includes('commit sha mismatch')) {
    return {
      priority: 1,
      category: 'commit_sha_mismatch',
      stepId: step.stepId,
      nodeId: step.nodeId,
      file,
      line,
      ruleId: 'COMMIT_PARITY',
      reason: step.certaintyReason,
      recommendation:
        'Attach resource attribute vcs.commit.sha matching the built CodeMap commit SHA.',
      attributeHints: ['vcs.commit.sha', 'commit.sha'],
    };
  }

  // Priority 2: R1 entry point unproven / service conflict
  if (step.kind === 'entry' || step.kind === 'handler') {
    return {
      priority: 2,
      category: 'entry_point_unproven',
      stepId: step.stepId,
      nodeId: step.nodeId,
      file,
      line,
      ruleId: 'R1_ENTRY_SPAN_MATCH',
      reason: step.certaintyReason,
      recommendation:
        'Emit a root/server span matching this entry route or symbol with matching service.name.',
      attributeHints: ['span.kind=server', 'http.route', 'service.name'],
    };
  }

  // Priority 3: logs incomplete / truncated
  if (
    input.logsIncomplete === true ||
    reasonLower.includes('logs could not all be read') ||
    reasonLower.includes('missing log')
  ) {
    return {
      priority: 3,
      category: 'logs_incomplete',
      stepId: step.stepId,
      nodeId: step.nodeId,
      file,
      line,
      ruleId: 'R2_LOG_PREFIX_BRANCH',
      reason: step.certaintyReason,
      recommendation:
        'Ensure log storage returns the complete trace window without truncation.',
      attributeHints: ['trace_id', 'span_id'],
    };
  }

  const edges: readonly BoundaryEdge[] = step.boundaryEdges;

  // Priority 4: existing attribute scrubbed / masked by deny-by-default masker
  const maskedEdge = edges.find(
    (edge) =>
      edge.staticKey !== null && hasMaskedSpanAttribute(input.trace, edge.staticKey),
  );
  if (maskedEdge !== undefined || reasonLower.includes('masked') || reasonLower.includes('unreadable')) {
    return {
      priority: 4,
      category: 'attribute_masked',
      stepId: step.stepId,
      nodeId: step.nodeId,
      file,
      line,
      ruleId:
        maskedEdge !== undefined
          ? EDGE_RULE_HINTS[maskedEdge.kind].ruleId
          : 'R2_LOG_PREFIX_BRANCH',
      reason: step.certaintyReason,
      recommendation:
        'Move deciding outcome/key out of PII/unallowlisted attributes into standard allowlisted structural attributes.',
      attributeHints:
        maskedEdge !== undefined
          ? EDGE_RULE_HINTS[maskedEdge.kind].hints
          : ['flag.key', 'flag.value'],
    };
  }

  // Priority 5: dynamic edge (staticKey === null)
  const dynamicEdge = edges.find((edge) => edge.staticKey === null);
  if (dynamicEdge !== undefined) {
    return {
      priority: 5,
      category: 'dynamic_edge',
      stepId: step.stepId,
      nodeId: step.nodeId,
      file,
      line,
      ruleId: 'R9_EXACT_RUN',
      reason:
        dynamicEdge.unresolvedReason ??
        `Dynamic ${dynamicEdge.kind} target "${dynamicEdge.target}" cannot be pinned statically.`,
      recommendation:
        'Bind a static key/prefix at this boundary edge or capture a local sandbox runtime recording (R9_EXACT_RUN).',
      attributeHints: EDGE_RULE_HINTS[dynamicEdge.kind].hints,
    };
  }

  // Priority 6: missing R2-R7 boundary telemetry for concrete static boundary edge
  const staticEdge = edges.find((edge) => edge.staticKey !== null);
  if (staticEdge !== undefined) {
    const info = EDGE_RULE_HINTS[staticEdge.kind];
    return {
      priority: 6,
      category: 'missing_boundary_telemetry',
      stepId: step.stepId,
      nodeId: step.nodeId,
      file,
      line,
      ruleId: info.ruleId,
      reason: step.certaintyReason,
      recommendation: `${info.advice} (expected static key: "${staticEdge.staticKey}").`,
      attributeHints: info.hints,
    };
  }

  // Priority 7: pure in-memory branch/step with zero boundary edges
  return {
    priority: 7,
    category: 'in_memory_branch',
    stepId: step.stepId,
    nodeId: step.nodeId,
    file,
    line,
    ruleId: 'R9_EXACT_RUN',
    reason: step.certaintyReason,
    recommendation:
      'No telemetry attribute alone can prove this pure in-memory step; add a structured boundary span/log inside the branch or capture a local sandbox runtime recording (R9_EXACT_RUN).',
    attributeHints: [],
  };
}

/**
 * Pure, deterministic diagnosis of every `"Can't tell"` step in a `StepModel`,
 * ordered by diagnostic priority (commit parity -> R1 entry -> log completeness ->
 * masked attributes -> dynamic edge -> missing boundary span -> in-memory logic).
 */
export function analyzeInstrumentationGaps(
  input: AnalyzeInstrumentationGapsInput,
): InstrumentationGapReport {
  const commitMismatch =
    input.trace !== undefined &&
    input.trace.commitSha !== undefined &&
    input.trace.commitSha !== input.codeMap.manifest.commitSha;

  const gaps = input.stepModel.steps
    .filter((step) => step.certainty === "Can't tell")
    .map((step) => classifyStepGap(step, input, commitMismatch))
    .sort((a, b) => a.priority - b.priority || a.line - b.line);

  return {
    commitSha: input.stepModel.commitSha,
    entryPointId: input.stepModel.entryPointId,
    cantTellCount: gaps.length,
    gaps,
    summary:
      gaps.length === 0
        ? "No Can't tell instrumentation gaps in this StepModel."
        : `${String(gaps.length)} Can't tell step(s) diagnosed; highest priority gap is ${gaps[0]!.category} (${gaps[0]!.ruleId}) at ${gaps[0]!.file}:${String(gaps[0]!.line)}.`,
  };
}
