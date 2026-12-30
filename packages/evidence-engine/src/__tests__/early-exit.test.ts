import { describe, expect, it } from 'vitest';
import {
  SCHEMA_VERSION,
  type CodeMap,
  type CodeNode,
  type CodeNodeKind,
  type MaskedField,
  type NormalizedTrace,
  type TelemetryLog,
} from '@plumb/core-model';
import { stepThrough } from '../index.js';

const SHA = 'a'.repeat(40);
const TRACE = 'b'.repeat(32);
const SPAN = 'c'.repeat(16);

const node = (id: string, kind: CodeNodeKind, parentId: string | null, childrenIds: string[] = []): CodeNode => ({
  id,
  kind,
  symbol: id,
  location: { file: 'orders.ts', line: 1 },
  astHash: id,
  parentId,
  childrenIds,
  resolved: true,
});

const logEdge = (id: string, staticKey: string) => ({
  id: `edge-${id}`,
  kind: 'log_call' as const,
  sourceNodeId: id,
  target: 'console',
  staticKey,
  resolved: true,
  location: { file: 'orders.ts', line: 1 },
});

/**
 * root
 *   if ── then: warn("missing"), <exit>
 *   lookup
 *   log("read")
 *   done (return)
 */
const mapWith = (exit: 'return' | 'throw'): CodeMap =>
  ({
    manifest: {
      schemaVersion: SCHEMA_VERSION,
      appId: 'shop',
      commitSha: SHA,
      compilerVersion: 'ts:5.9.3',
      contentHash: 'sha256:0000',
      languages: ['typescript'],
      sourceFileCount: 1,
    },
    entryPoints: [
      {
        id: 'ep',
        kind: 'http_route',
        symbol: 'GET',
        label: 'GET /orders',
        file: 'orders.ts',
        line: 1,
        commitSha: SHA,
        astHash: 'e',
        language: 'typescript',
      },
    ],
    nodes: [
      node('root', 'entry', null, ['if', 'lookup', 'read', 'done']),
      node('if', 'branch', 'root', ['then']),
      { ...node('then', 'branch_arm', 'if', ['warn', 'leave']), armLabel: 'then' },
      node('warn', 'log', 'then'),
      node('leave', exit, 'then'),
      node('lookup', 'call', 'root'),
      node('read', 'log', 'root'),
      node('done', 'return', 'root'),
    ],
    boundaryEdges: [logEdge('warn', 'missing'), logEdge('read', 'read')],
  }) as CodeMap;

const field = (key: string, display: string, state: MaskedField['state'] = 'allowed'): MaskedField => ({
  key,
  state,
  display,
});

const log = (prefix: MaskedField): TelemetryLog => ({
  logId: `log-${prefix.display}`,
  traceId: TRACE,
  spanId: SPAN,
  timestampUnixNano: '1500',
  severity: 'info',
  body: field('body', '[masked]', 'masked'),
  attributes: [prefix],
});

const trace: NormalizedTrace = {
  traceId: TRACE,
  commitSha: SHA,
  spans: [
    {
      spanId: SPAN,
      traceId: TRACE,
      name: 'GET /orders',
      kind: 'server',
      startTimeUnixNano: '1000',
      endTimeUnixNano: '2000',
      attributes: [field('http.method', 'GET'), field('http.route', '/orders')],
      statusCode: 'ok',
    },
  ],
  logs: [],
  payloadMeta: { revealed: false, readOnly: true, source: 'live_trace' },
};

function certainties(logs: TelemetryLog[], exit: 'return' | 'throw' = 'return') {
  const map = mapWith(exit);
  const model = stepThrough({ trace, logs, map, manifest: map.manifest });
  return Object.fromEntries(model.steps.map((s) => [s.nodeId, s.certainty]));
}

const missing = log(field('log.prefix', 'missing'));
const read = log(field('log.prefix', 'read'));

describe('a step after a return or throw is not inferred without proof it was reached', () => {
  it.each(['return', 'throw'] as const)('an arm shown to %s leaves the rest unknown', (exit) => {
    const got = certainties([missing], exit);
    expect(got['warn']).toBe('Evidenced');
    // A throw is never inferred: it needs a record of its own.
    expect(got['leave']).toBe(exit === 'return' ? 'Inferred' : "Can't tell");
    expect(got['done']).toBe("Can't tell");
  });

  it('infers the final return when a later record shows execution got past the branch', () => {
    expect(certainties([read])['done']).toBe('Inferred');
  });

  it('removal twin: without that record the final return is unknown', () => {
    expect(certainties([])['done']).toBe("Can't tell");
  });

  it('corruption twin: a masked record does not show it either', () => {
    expect(certainties([log(field('log.prefix', 'read', 'masked'))])['done']).toBe("Can't tell");
  });
});
