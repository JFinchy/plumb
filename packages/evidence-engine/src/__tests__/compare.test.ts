import { describe, expect, it } from 'vitest';
import {
  SCHEMA_VERSION,
  type CodeMap,
  type CodeMapManifest,
  type NormalizedTrace,
  type TelemetrySpan,
} from '@plumb/core-model';
import {
  analyzeInstrumentationGaps,
  compareStepModels,
  stepThrough,
} from '../index.js';

const COMMIT_SHA = 'deadbeef1234567890abcdef1234567890abcdef';

const manifest: CodeMapManifest = {
  schemaVersion: SCHEMA_VERSION,
  appId: 'sample-app',
  commitSha: COMMIT_SHA,
  compilerVersion: 'ts:5.9.3',
  contentHash: 'sha256:0000',
  languages: ['typescript'],
  sourceFileCount: 1,
};

const codeMap: CodeMap = {
  manifest,
  entryPoints: [
    {
      id: 'ep-jobs',
      kind: 'http_route',
      symbol: 'handleJobs',
      label: 'GET /api/jobs',
      file: 'src/routes/jobs.ts',
      line: 10,
      commitSha: COMMIT_SHA,
      astHash: 'ast-ep',
      language: 'typescript',
    },
  ],
  nodes: [
    {
      id: 'n-entry',
      kind: 'entry',
      symbol: 'handleJobs',
      location: { file: 'src/routes/jobs.ts', line: 10 },
      astHash: 'ast-entry',
      parentId: null,
      childrenIds: ['n-flag', 'n-branch'],
      resolved: true,
    },
    {
      id: 'n-flag',
      kind: 'flag',
      symbol: 'useFastStore',
      location: { file: 'src/routes/jobs.ts', line: 14 },
      astHash: 'ast-flag',
      parentId: 'n-entry',
      childrenIds: [],
      resolved: true,
    },
    {
      id: 'n-branch',
      kind: 'branch',
      symbol: 'if (useFastStore)',
      condition: 'useFastStore',
      location: { file: 'src/routes/jobs.ts', line: 16 },
      astHash: 'ast-branch',
      parentId: 'n-entry',
      childrenIds: ['n-then', 'n-else'],
      resolved: true,
    },
    {
      id: 'n-then',
      kind: 'branch_arm',
      symbol: 'then',
      armLabel: 'then',
      location: { file: 'src/routes/jobs.ts', line: 17 },
      astHash: 'ast-then',
      parentId: 'n-branch',
      childrenIds: [],
      resolved: true,
    },
    {
      id: 'n-else',
      kind: 'branch_arm',
      symbol: 'else',
      armLabel: 'else',
      location: { file: 'src/routes/jobs.ts', line: 21 },
      astHash: 'ast-else',
      parentId: 'n-branch',
      childrenIds: [],
      resolved: true,
    },
  ],
  boundaryEdges: [
    {
      id: 'edge-flag',
      kind: 'feature_flag',
      sourceNodeId: 'n-branch',
      target: 'useFastStore',
      staticKey: 'useFastStore',
      resolved: true,
      location: { file: 'src/routes/jobs.ts', line: 16 },
    },
  ],
};

function makeTrace(
  traceId: string,
  flagValue: 'true' | 'false' | null,
  overrides?: {
    commitSha?: string;
    omitRoute?: boolean;
    corruptFlagKey?: boolean;
    maskedCustomerFingerprint?: string;
  },
): NormalizedTrace {
  const entrySpan: TelemetrySpan = {
    spanId: `${traceId}-s1`,
    traceId,
    name: overrides?.omitRoute ? 'GET /other' : 'GET /api/jobs',
    kind: 'server',
    startTimeUnixNano: '1000',
    endTimeUnixNano: '5000',
    statusCode: 'ok',
    attributes: [
      ...(overrides?.omitRoute
        ? []
        : [
            { key: 'http.method', state: 'allowed' as const, display: 'GET' },
            { key: 'http.route', state: 'allowed' as const, display: '/api/jobs' },
          ]),
      {
        key: 'customer.id',
        state: 'masked',
        display: '[masked]',
        fingerprint: overrides?.maskedCustomerFingerprint ?? 'fp-1',
      },
    ],
  };

  const flagSpan: TelemetrySpan | undefined =
    flagValue === null
      ? undefined
      : {
          spanId: `${traceId}-s2`,
          traceId,
          parentSpanId: entrySpan.spanId,
          name: 'flag.evaluate',
          kind: 'internal',
          startTimeUnixNano: '1200',
          endTimeUnixNano: '1500',
          statusCode: 'ok',
          attributes: [
            {
              key: 'flag.key',
              state: 'allowed',
              display: overrides?.corruptFlagKey ? 'wrong_flag_key' : 'useFastStore',
            },
            {
              key: 'flag.value',
              state: 'allowed',
              display: flagValue,
            },
          ],
        };

  return {
    traceId,
    commitSha: overrides?.commitSha ?? COMMIT_SHA,
    payloadMeta: { revealed: false, readOnly: true, source: 'live_trace' },
    spans: flagSpan !== undefined ? [entrySpan, flagSpan] : [entrySpan],
    logs: [],
  };
}

function modelFor(trace: NormalizedTrace, logsIncomplete = false) {
  return stepThrough({
    trace,
    logs: trace.logs,
    map: codeMap,
    manifest,
    entryPointId: 'ep-jobs',
    logsIncomplete,
  });
}

describe('compareStepModels (with Removal & Corruption twin tests)', () => {
  it('identifies first Evidenced divergence when left proves then and right proves else', () => {
    const left = modelFor(makeTrace('aaaa'.repeat(8), 'true', { maskedCustomerFingerprint: 'fp-a' }));
    const right = modelFor(makeTrace('bbbb'.repeat(8), 'false', { maskedCustomerFingerprint: 'fp-b' }));

    const result = compareStepModels({ left, right, sameMaskerSession: true });
    expect(result.status).toBe('compared');
    expect(result.firstDivergence).not.toBeNull();
    expect(result.firstDivergence?.nodeId).toBe('n-branch');
    expect(result.firstDivergence?.status).toBe('diverged');
    expect(result.firstDivergence?.left.takenArm).toBe('then');
    expect(result.firstDivergence?.right.takenArm).toBe('else');

    const maskedDelta = result.attributeDeltas.find((d) => d.key === 'customer.id');
    expect(maskedDelta).toMatchObject({ state: 'masked', changed: true });

    // Cross-masker sessions must report 'unobserved', never compare unrelated HMACs
    const crossSession = compareStepModels({ left, right, sameMaskerSession: false });
    expect(crossSession.attributeDeltas.find((d) => d.key === 'customer.id')?.changed).toBe(
      'unobserved',
    );
  });

  it('TWIN TEST (Removal — left & right): removing deciding flag span collapses divergence to Can\'t tell', () => {
    const rightOk = modelFor(makeTrace('bbbb'.repeat(8), 'false'));
    const leftRemoved = modelFor(makeTrace('aaaa'.repeat(8), null));
    const resLeftRemoved = compareStepModels({ left: leftRemoved, right: rightOk });
    expect(resLeftRemoved.status).toBe('compared');
    expect(resLeftRemoved.firstDivergence).toBeNull();
    expect(resLeftRemoved.branchComparisons[0]?.status).toBe('cant_tell');

    const leftOk = modelFor(makeTrace('aaaa'.repeat(8), 'true'));
    const rightRemoved = modelFor(makeTrace('bbbb'.repeat(8), null));
    const resRightRemoved = compareStepModels({ left: leftOk, right: rightRemoved });
    expect(resRightRemoved.firstDivergence).toBeNull();
    expect(resRightRemoved.branchComparisons[0]?.status).toBe('cant_tell');
  });

  it('TWIN TEST (Corruption — left & right): corrupting deciding flag key collapses divergence to Can\'t tell', () => {
    const rightOk = modelFor(makeTrace('bbbb'.repeat(8), 'false'));
    const leftCorrupted = modelFor(makeTrace('aaaa'.repeat(8), 'true', { corruptFlagKey: true }));
    expect(compareStepModels({ left: leftCorrupted, right: rightOk }).firstDivergence).toBeNull();

    const leftOk = modelFor(makeTrace('aaaa'.repeat(8), 'true'));
    const rightCorrupted = modelFor(makeTrace('bbbb'.repeat(8), 'false', { corruptFlagKey: true }));
    expect(compareStepModels({ left: leftOk, right: rightCorrupted }).firstDivergence).toBeNull();
  });

  it('returns cant_tell when commit SHAs differ or R1 entry span match is missing', () => {
    const left = modelFor(makeTrace('aaaa'.repeat(8), 'true'));
    const mismatchCommit = modelFor(
      makeTrace('bbbb'.repeat(8), 'false', { commitSha: '1'.repeat(40) }),
    );
    expect(compareStepModels({ left, right: mismatchCommit }).status).toBe('cant_tell');

    const unprovenEntry = modelFor(makeTrace('cccc'.repeat(8), 'false', { omitRoute: true }));
    expect(compareStepModels({ left, right: unprovenEntry }).status).toBe('cant_tell');
  });
});

describe('analyzeInstrumentationGaps', () => {
  it('prioritizes missing commit parity, R1 entry, and missing static boundary telemetry accurately', () => {
    const missingFlagTrace = makeTrace('dddd'.repeat(8), null);
    const missingFlagModel = modelFor(missingFlagTrace);
    const report = analyzeInstrumentationGaps({
      stepModel: missingFlagModel,
      codeMap,
      trace: missingFlagTrace,
    });
    expect(report.cantTellCount).toBeGreaterThan(0);
    expect(report.gaps.some((g) => g.category === 'in_memory_branch')).toBe(true);

    const mismatchedTrace = makeTrace('eeee'.repeat(8), 'true', {
      commitSha: '9'.repeat(40),
    });
    const mismatchedModel = modelFor(mismatchedTrace);
    const commitReport = analyzeInstrumentationGaps({
      stepModel: mismatchedModel,
      codeMap,
      trace: mismatchedTrace,
    });
    expect(commitReport.gaps[0]?.category).toBe('commit_sha_mismatch');
    expect(commitReport.gaps[0]?.attributeHints).toContain('vcs.commit.sha');
  });

  it('covers entry unproven, logs_incomplete, attribute_masked, dynamic_edge, and missing_boundary_telemetry priorities', () => {
    const unprovenEntryTrace = makeTrace('ffff'.repeat(8), 'false', { omitRoute: true });
    const unprovenReport = analyzeInstrumentationGaps({
      stepModel: modelFor(unprovenEntryTrace),
      codeMap,
      trace: unprovenEntryTrace,
    });
    expect(unprovenReport.gaps[0]?.category).toBe('entry_point_unproven');

    const logsReport = analyzeInstrumentationGaps({
      stepModel: modelFor(makeTrace('1111'.repeat(8), null), true),
      codeMap,
      logsIncomplete: true,
    });
    expect(logsReport.gaps.some((g) => g.category === 'logs_incomplete')).toBe(true);

    const maskedTrace: NormalizedTrace = {
      ...makeTrace('2222'.repeat(8), null),
      spans: [
        ...makeTrace('2222'.repeat(8), null).spans,
        {
          spanId: 'masked-flag-span',
          traceId: '2222'.repeat(8),
          name: 'flag.evaluate',
          kind: 'internal',
          startTimeUnixNano: '1200',
          endTimeUnixNano: '1500',
          statusCode: 'ok',
          attributes: [{ key: 'useFastStore', state: 'masked', display: '[masked]' }],
        },
      ],
    };
    const maskedReport = analyzeInstrumentationGaps({
      stepModel: modelFor(maskedTrace),
      codeMap,
      trace: maskedTrace,
    });
    expect(maskedReport.gaps.some((g) => g.category === 'attribute_masked')).toBe(true);

    const dynamicMap: CodeMap = {
      ...codeMap,
      boundaryEdges: [
        {
          id: 'edge-dyn',
          kind: 'http_egress',
          sourceNodeId: 'n-then',
          target: 'client.get(dynamicUrl)',
          staticKey: null,
          resolved: false,
          unresolvedReason: 'Dynamic URL expression',
          location: { file: 'src/routes/jobs.ts', line: 17 },
        },
      ],
    };
    const dynTrace = makeTrace('3333'.repeat(8), null);
    const dynModel = stepThrough({
      trace: dynTrace,
      logs: [],
      map: dynamicMap,
      manifest,
      entryPointId: 'ep-jobs',
    });
    const dynReport = analyzeInstrumentationGaps({
      stepModel: dynModel,
      codeMap: dynamicMap,
      trace: dynTrace,
    });
    expect(dynReport.gaps.some((g) => g.category === 'dynamic_edge')).toBe(true);
    expect(missingOrStaticCheck(codeMap, modelFor(makeTrace('4444'.repeat(8), null)))).toBe(true);
  });
});

function missingOrStaticCheck(map: CodeMap, model: ReturnType<typeof stepThrough>): boolean {
  const r = analyzeInstrumentationGaps({ stepModel: model, codeMap: map });
  return r.gaps.some((g) => g.category === 'missing_boundary_telemetry');
}
