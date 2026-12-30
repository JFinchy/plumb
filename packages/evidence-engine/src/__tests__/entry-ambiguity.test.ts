import { describe, expect, it } from 'vitest';
import {
  SCHEMA_VERSION,
  type CodeMap,
  type EntryPoint,
  type MaskedField,
  type NormalizedTrace,
} from '@plumb/core-model';
import { matchEntryPoint, stepThrough } from '../index.js';

const SHA = 'a'.repeat(40);
const TRACE = 'b'.repeat(32);
const ep = (id: string, kind: EntryPoint['kind'], label: string): EntryPoint => ({
  id,
  kind,
  symbol: id,
  label,
  file: 'pay.ts',
  line: 1,
  commitSha: SHA,
  astHash: 'e',
  language: 'typescript',
});

function map(...entryPoints: EntryPoint[]): CodeMap {
  return {
    manifest: {
      schemaVersion: SCHEMA_VERSION,
      appId: 'shop',
      commitSha: SHA,
      compilerVersion: 'ts:5.9.3',
      contentHash: 'sha256:0000',
      languages: ['typescript'],
      sourceFileCount: 1,
    },
    entryPoints,
    nodes: [
      {
        id: 'root',
        kind: 'entry',
        symbol: entryPoints[0]!.symbol,
        location: { file: 'pay.ts', line: 1 },
        astHash: 'n',
        parentId: null,
        childrenIds: [],
        resolved: true,
      },
    ],
    boundaryEdges: [],
  };
}

const field = (key: string, display: string): MaskedField => ({ key, state: 'allowed', display });

function trace(name: string, attributes: MaskedField[], parentSpanId?: string): NormalizedTrace {
  return {
    traceId: TRACE,
    commitSha: SHA,
    spans: [
      {
        spanId: 'c'.repeat(16),
        traceId: TRACE,
        ...(parentSpanId === undefined ? {} : { parentSpanId }),
        name,
        startTimeUnixNano: '1000',
        endTimeUnixNano: '2000',
        attributes,
        statusCode: 'ok',
      },
    ],
    logs: [],
    payloadMeta: { revealed: false, readOnly: true, source: 'live_trace' },
  };
}

const http = [field('http.method', 'POST'), field('http.route', '/pay')];
const one = map(ep('ep-pay', 'http_route', 'POST /pay'));
const two = map(ep('ep-pay', 'http_route', 'POST /pay'), ep('ep-pay2', 'http_route', 'POST /pay'));
const through = (m: CodeMap, t: NormalizedTrace, entryPointId?: string) =>
  stepThrough({ trace: t, logs: [], map: m, manifest: m.manifest, ...(entryPointId ? { entryPointId } : {}) });

describe('an explicit entry point needs exactly one matching entry', () => {
  it('is Evidenced when it is the only match', () => {
    expect(through(one, trace('request', http), 'ep-pay').steps[0]!.certainty).toBe('Evidenced');
  });

  it.each(['ep-pay', 'ep-pay2'])("is can't tell when two entries match (%s)", (id) => {
    const model = through(two, trace('request', http), id);
    expect(model.steps[0]!.certainty).toBe("Can't tell");
    expect(model.certaintySummary.evidenced).toBe(0);
    expect(model.warnings.join(' ')).toContain('Multiple entryPoints (2)');
  });
});

describe('a matching span below the root is reported', () => {
  it.each([undefined, 'ep-pay'])('says why it proves nothing (%s)', (id) => {
    const model = through(one, trace('request', http, 'd'.repeat(16)), id);
    expect(model.certaintySummary.evidenced).toBe(0);
    expect(model.warnings.join(' ')).toContain('is not the trace root');
  });

  it('is silent when nothing matches at all', () => {
    const model = through(one, trace('request', [field('http.method', 'GET')], 'd'.repeat(16)));
    expect(model.warnings.join(' ')).not.toContain('is not the trace root');
  });
});

describe('a contradicting command attribute rejects an IPC entry', () => {
  const ipc = map(ep('save', 'ipc_command', 'save'));

  it('matches by name or by command', () => {
    expect(matchEntryPoint(trace('save', []), ipc)?.id).toBe('save');
    expect(matchEntryPoint(trace('invoke', [field('command', 'save')]), ipc)?.id).toBe('save');
  });

  it('does not match a span name that the command contradicts', () => {
    expect(matchEntryPoint(trace('save', [field('command', 'delete')]), ipc)).toBeUndefined();
    expect(through(ipc, trace('ipc.save', [field('command', 'delete')]), 'save').certaintySummary.evidenced).toBe(0);
  });

  it('evidences distinct entry points on separate spans of a cross-IPC trace when entryPointId is given', () => {
    const ui = ep('ui-app', 'ui_trigger', 'App');
    const cmd = ep('ipc-ready', 'ipc_command', 'app_ready');
    const crossMap: CodeMap = {
      ...map(ui, cmd),
      nodes: [
        {
          id: 'ui-app#entry',
          kind: 'entry',
          symbol: 'App',
          location: { file: 'App.tsx', line: 1 },
          astHash: 'n1',
          parentId: null,
          childrenIds: [],
          resolved: true,
        },
        {
          id: 'ipc-ready#entry',
          kind: 'entry',
          symbol: 'app_ready',
          location: { file: 'lib.rs', line: 1 },
          astHash: 'n2',
          parentId: null,
          childrenIds: [],
          resolved: true,
        },
      ],
    };
    const multiSpanTrace: NormalizedTrace = {
      traceId: TRACE,
      commitSha: SHA,
      spans: [
        {
          spanId: '1'.repeat(16),
          traceId: TRACE,
          name: 'App',
          startTimeUnixNano: '1000',
          endTimeUnixNano: '2000',
          attributes: [field('code.function', 'App')],
          statusCode: 'ok',
        },
        {
          spanId: '2'.repeat(16),
          parentSpanId: '1'.repeat(16),
          traceId: TRACE,
          name: 'ipc.app_ready',
          startTimeUnixNano: '1100',
          endTimeUnixNano: '1800',
          attributes: [field('command', 'app_ready')],
          statusCode: 'ok',
        },
      ],
      logs: [],
      payloadMeta: { revealed: false, readOnly: true, source: 'live_trace' },
    };

    expect(through(crossMap, multiSpanTrace, 'ui-app').steps[0]!.certainty).toBe('Evidenced');
    expect(through(crossMap, multiSpanTrace, 'ipc-ready').steps[0]!.certainty).toBe('Evidenced');
  });
});
