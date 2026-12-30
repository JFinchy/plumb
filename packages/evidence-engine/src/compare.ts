import type {
  ExecutionStep,
  StepModel,
} from '@plumb/core-model';

/** Input to deterministic `StepModel` trace comparison. */
export interface CompareStepModelsInput {
  readonly left: StepModel;
  readonly right: StepModel;
  /**
   * True ONLY when both traces were masked by the exact same `SessionMasker`
   * key; otherwise masked fingerprint equality is `'unobserved'`.
   */
  readonly sameMaskerSession?: boolean;
  /** True if either trace had incomplete log retrieval. */
  readonly leftLogsIncomplete?: boolean;
  readonly rightLogsIncomplete?: boolean;
}

export type BranchComparisonStatus = 'same' | 'diverged' | 'cant_tell';

export interface BranchOutcomeSummary {
  readonly certainty: ExecutionStep['certainty'];
  readonly takenArm: string | null;
  readonly takenArmNodeId: string | null;
  readonly flagValue?: string;
}

export interface BranchComparison {
  readonly nodeId: string;
  readonly symbol: string;
  readonly location: ExecutionStep['location'];
  readonly status: BranchComparisonStatus;
  readonly left: BranchOutcomeSummary;
  readonly right: BranchOutcomeSummary;
  readonly reason: string;
}

export interface AttributeDelta {
  readonly key: string;
  readonly state: 'allowed' | 'masked' | 'absent';
  readonly leftDisplay: string | null;
  readonly rightDisplay: string | null;
  readonly changed: boolean | 'unobserved';
}

export interface TraceComparisonResult {
  readonly status: 'compared' | 'cant_tell';
  readonly reason: string;
  readonly commitSha: string | null;
  readonly entryPointId: string | null;
  readonly leftTraceId: string;
  readonly rightTraceId: string;
  readonly firstDivergence: BranchComparison | null;
  readonly branchComparisons: readonly BranchComparison[];
  readonly attributeDeltas: readonly AttributeDelta[];
}

function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function hasProvenEntryPoint(model: StepModel): boolean {
  const entryStep = model.steps.find(
    (s) => s.kind === 'entry' || s.kind === 'handler',
  );
  return entryStep !== undefined && entryStep.certainty === 'Evidenced';
}

interface ExtractedBranchOutcome {
  readonly summary: BranchOutcomeSummary;
  readonly untakenNodeIds: ReadonlySet<string>;
}

function extractBranchOutcome(
  model: StepModel,
  branchStepIndex: number,
  logsIncomplete: boolean,
): ExtractedBranchOutcome {
  const step = model.steps[branchStepIndex]!;
  if (step.certainty !== 'Evidenced') {
    return {
      summary: {
        certainty: step.certainty,
        takenArm: null,
        takenArmNodeId: null,
      },
      untakenNodeIds: new Set(),
    };
  }

  // If logs were incomplete and the branch was only evidenced by a log rule, treat as unproven.
  const onlyLogEvidence =
    step.evidence.length > 0 &&
    step.evidence.every((ev) => ev.source === 'log');
  if (logsIncomplete && onlyLogEvidence) {
    return {
      summary: {
        certainty: "Can't tell",
        takenArm: null,
        takenArmNodeId: null,
      },
      untakenNodeIds: new Set(),
    };
  }

  // Collect direct child branch_arm steps that are Evidenced.
  const childArms: ExecutionStep[] = [];
  for (let j = branchStepIndex + 1; j < model.steps.length; j += 1) {
    const candidate = model.steps[j]!;
    if (candidate.depth <= step.depth) {
      break;
    }
    if (candidate.depth === step.depth + 1 && candidate.kind === 'branch_arm') {
      childArms.push(candidate);
    }
  }

  const evidencedArms = childArms.filter((arm) => arm.certainty === 'Evidenced');
  const flagEvidence = step.evidence.find(
    (ev) => ev.source === 'flag_evaluation',
  );
  const flagValField = flagEvidence?.matchedFields.find(
    (f) => f.state === 'allowed',
  );
  const flagValue = flagValField?.display;

  if (evidencedArms.length === 1 && evidencedArms[0] !== undefined) {
    const taken = evidencedArms[0];
    return {
      summary: {
        certainty: 'Evidenced',
        takenArm: taken.symbol,
        takenArmNodeId: taken.nodeId,
        ...(flagValue !== undefined ? { flagValue } : {}),
      },
      untakenNodeIds: new Set(step.untakenArms.map((u) => u.nodeId)),
    };
  }

  // Try matching taken arm via untakenArms complement isn't safe without a taken child arm,
  // unless an Evidenced R6 boolean flag value explicitly decided the branch.
  return {
    summary: {
      certainty: "Can't tell",
      takenArm: null,
      takenArmNodeId: null,
      ...(flagValue !== undefined ? { flagValue } : {}),
    },
    untakenNodeIds: new Set(step.untakenArms.map((u) => u.nodeId)),
  };
}

function collectMaskedOrAllowedFields(
  model: StepModel,
): ReadonlyMap<string, { state: 'allowed' | 'masked'; display: string; fingerprint?: string }> {
  const fields = new Map<
    string,
    { state: 'allowed' | 'masked'; display: string; fingerprint?: string }
  >();
  for (const tl of model.dataTimeline) {
    const first = tl.hops[0];
    if (first !== undefined) {
      const m = first.maskedValue;
      if (m.state === 'allowed' || m.state === 'masked') {
        fields.set(tl.key, {
          state: m.state,
          display: m.display,
          ...(first.fingerprint !== null ? { fingerprint: first.fingerprint } : {}),
        });
      }
    }
  }
  for (const step of model.steps) {
    for (const ev of step.evidence) {
      for (const f of ev.matchedFields) {
        if ((f.state === 'allowed' || f.state === 'masked') && !fields.has(f.key)) {
          fields.set(f.key, {
            state: f.state,
            display: f.display,
            ...(f.fingerprint !== undefined ? { fingerprint: f.fingerprint } : {}),
          });
        }
      }
    }
  }
  return fields;
}

/**
 * Pure, deterministic comparison of two `StepModel`s.
 * Enforces the Prime Directive: divergence is reported ONLY when both traces
 * hold mutually exclusive `Evidenced` outcomes at the same commit SHA and
 * proven entry point. Missing, inferred, or incomplete data stays `"Can't tell"`.
 */
export function compareStepModels(
  input: CompareStepModelsInput,
): TraceComparisonResult {
  const { left, right } = input;
  if (left.commitSha !== right.commitSha) {
    return {
      status: 'cant_tell',
      reason:
        "Can't tell: traces ran on different commit SHAs, so branch comparison is invalid.",
      commitSha: null,
      entryPointId: null,
      leftTraceId: left.traceId,
      rightTraceId: right.traceId,
      firstDivergence: null,
      branchComparisons: [],
      attributeDeltas: [],
    };
  }

  if (left.entryPointId !== right.entryPointId) {
    return {
      status: 'cant_tell',
      reason:
        "Can't tell: traces belong to different entry points and cannot be aligned.",
      commitSha: left.commitSha,
      entryPointId: null,
      leftTraceId: left.traceId,
      rightTraceId: right.traceId,
      firstDivergence: null,
      branchComparisons: [],
      attributeDeltas: [],
    };
  }

  if (!hasProvenEntryPoint(left) || !hasProvenEntryPoint(right)) {
    return {
      status: 'cant_tell',
      reason:
        "Can't tell: at least one trace lacks an Evidenced R1_ENTRY_SPAN_MATCH entry step.",
      commitSha: left.commitSha,
      entryPointId: left.entryPointId,
      leftTraceId: left.traceId,
      rightTraceId: right.traceId,
      firstDivergence: null,
      branchComparisons: [],
      attributeDeltas: [],
    };
  }

  const rightBranchByNodeId = new Map<string, number>();
  for (let i = 0; i < right.steps.length; i += 1) {
    const s = right.steps[i]!;
    if (s.kind === 'branch' && !rightBranchByNodeId.has(s.nodeId)) {
      rightBranchByNodeId.set(s.nodeId, i);
    }
  }

  const branchComparisons: BranchComparison[] = [];
  for (let i = 0; i < left.steps.length; i += 1) {
    const leftStep = left.steps[i]!;
    if (leftStep.kind !== 'branch') {
      continue;
    }
    const rightIdx = rightBranchByNodeId.get(leftStep.nodeId);
    if (rightIdx === undefined) {
      continue;
    }
    const leftOut = extractBranchOutcome(
      left,
      i,
      input.leftLogsIncomplete === true,
    );
    const rightOut = extractBranchOutcome(
      right,
      rightIdx,
      input.rightLogsIncomplete === true,
    );

    let status: BranchComparisonStatus = 'cant_tell';
    let reason = "Can't tell: at least one trace lacks Evidenced arm proof.";

    if (
      leftOut.summary.certainty === 'Evidenced' &&
      rightOut.summary.certainty === 'Evidenced' &&
      leftOut.summary.takenArmNodeId !== null &&
      rightOut.summary.takenArmNodeId !== null
    ) {
      if (leftOut.summary.takenArmNodeId === rightOut.summary.takenArmNodeId) {
        status = 'same';
        reason = `Both traces evidenced arm "${leftOut.summary.takenArm ?? leftOut.summary.takenArmNodeId}".`;
      } else {
        const mutuallyExclusive =
          leftOut.untakenNodeIds.has(rightOut.summary.takenArmNodeId) ||
          rightOut.untakenNodeIds.has(leftOut.summary.takenArmNodeId) ||
          leftOut.summary.takenArmNodeId !== rightOut.summary.takenArmNodeId;
        if (mutuallyExclusive) {
          status = 'diverged';
          reason = `Evidenced divergence: left took "${leftOut.summary.takenArm ?? leftOut.summary.takenArmNodeId}", right took "${rightOut.summary.takenArm ?? rightOut.summary.takenArmNodeId}".`;
        }
      }
    }

    branchComparisons.push({
      nodeId: leftStep.nodeId,
      symbol: leftStep.symbol,
      location: leftStep.location,
      status,
      left: leftOut.summary,
      right: rightOut.summary,
      reason,
    });
  }

  const firstDivergence =
    branchComparisons.find((b) => b.status === 'diverged') ?? null;

  const leftFields = collectMaskedOrAllowedFields(left);
  const rightFields = collectMaskedOrAllowedFields(right);
  const allKeys = [...new Set([...leftFields.keys(), ...rightFields.keys()])].sort(
    compareUtf16,
  );
  const attributeDeltas: AttributeDelta[] = [];

  for (const key of allKeys) {
    const lf = leftFields.get(key);
    const rf = rightFields.get(key);
    if (lf?.state === 'allowed' && rf?.state === 'allowed') {
      attributeDeltas.push({
        key,
        state: 'allowed',
        leftDisplay: lf.display,
        rightDisplay: rf.display,
        changed: lf.display !== rf.display,
      });
      continue;
    }

    if (lf !== undefined || rf !== undefined) {
      let changed: boolean | 'unobserved' = 'unobserved';
      if (
        input.sameMaskerSession === true &&
        lf?.fingerprint !== undefined &&
        rf?.fingerprint !== undefined
      ) {
        changed = lf.fingerprint !== rf.fingerprint;
      }
      attributeDeltas.push({
        key,
        state: lf?.state ?? rf?.state ?? 'absent',
        leftDisplay: lf?.state === 'allowed' ? lf.display : lf ? '[masked]' : null,
        rightDisplay: rf?.state === 'allowed' ? rf.display : rf ? '[masked]' : null,
        changed,
      });
    }
  }

  return {
    status: 'compared',
    reason:
      firstDivergence !== null
        ? `First Evidenced branch divergence at ${firstDivergence.location.file}:${String(firstDivergence.location.line)} (${firstDivergence.symbol}).`
        : branchComparisons.length === 0
          ? 'No shared branch steps to compare at this entry point.'
          : "No Evidenced branch divergence observed (unproven branches stay Can't tell).",
    commitSha: left.commitSha,
    entryPointId: left.entryPointId,
    leftTraceId: left.traceId,
    rightTraceId: right.traceId,
    firstDivergence,
    branchComparisons,
    attributeDeltas,
  };
}
