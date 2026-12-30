import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createWorkbenchServer, type WorkbenchServer } from '@plumb/ui-workbench';
import { afterEach, describe, expect, it } from 'vitest';
import { createMcpServer, type McpServer } from '../index.js';

const TOKEN = 'mcp-analysis-test-token-123456';

async function callMcp(
  mcp: McpServer,
  name: string,
  args: Record<string, unknown>,
) {
  return mcp.handleJsonRpc(
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name, arguments: args },
    },
    { token: TOKEN },
  );
}

function parseTextPayload(res: Awaited<ReturnType<typeof callMcp>>): any {
  const result = (res as { result?: { content?: readonly { text: string }[] } })?.result;
  expect(result?.content?.[0]?.text).toBeTypeOf('string');
  return JSON.parse(result!.content![0]!.text);
}

describe('Agentic analysis MCP tools & detail disclosure', () => {
  const workbenches: WorkbenchServer[] = [];
  const servers: McpServer[] = [];
  const httpServers: http.Server[] = [];
  const tempFiles: string[] = [];

  afterEach(async () => {
    while (servers.length > 0) await servers.pop()!.stop();
    while (workbenches.length > 0) await workbenches.pop()!.stop();
    while (httpServers.length > 0) await new Promise<void>((r) => httpServers.pop()!.close(() => r()));
    while (tempFiles.length > 0) fs.rmSync(tempFiles.pop()!, { recursive: true, force: true });
  });

  it('refuses revealed/unmasked on all 4 new tools and omits replay_sandbox / check_plumbing', async () => {
    const mcp = createMcpServer({ authToken: TOKEN });
    servers.push(mcp);

    for (const [name, args] of [
      ['compare_traces', { goodCaseId: 'a', badCaseId: 'b', revealed: true }],
      ['instrumentation_gaps', { caseId: 'a', unmasked: true }],
      ['replay_check', { caseId: 'a', revealed: true }],
      ['pr_review', { caseId: 'a', unmasked: true }],
    ] as const) {
      const res = await callMcp(mcp, name, args);
      expect((res as { error?: { code: number } }).error?.code).toBe(-32003);
    }

    for (const removed of ['replay_sandbox', 'check_plumbing']) {
      const res = await callMcp(mcp, removed, {});
      expect((res as { error?: { code: number } }).error?.code).toBe(-32601);
    }
  });

  it('supports detail progressive disclosure on step_through and pr_review (null logicLinesAdded)', async () => {
    const mcp = createMcpServer({ authToken: TOKEN });
    servers.push(mcp);

    const summaryStep = parseTextPayload(
      await callMcp(mcp, 'step_through', {
        caseId: 'repo-a-send-message',
        detail: 'summary',
        maxSteps: 2,
      }),
    );
    expect(summaryStep.detail).toBe('summary');
    expect(summaryStep.stepModel.steps).toHaveLength(2);
    expect(summaryStep.totalSteps).toBeGreaterThanOrEqual(2);
    expect(summaryStep.nextToolHint).toBeTypeOf('string');

    const fullStep = parseTextPayload(
      await callMcp(mcp, 'step_through', { caseId: 'repo-a-send-message' }),
    );
    expect(fullStep.detail).toBeUndefined();
    expect(fullStep.stepModel.steps.length).toBeGreaterThanOrEqual(2);

    const prSummary = parseTextPayload(
      await callMcp(mcp, 'pr_review', { caseId: 'repo-a-send-message' }),
    );
    expect(prSummary.status).toBe('ok');
    expect(prSummary.detail).toBe('summary');
    expect(prSummary.logicLinesAdded).toBeNull();
    expect(prSummary.dataFlowRisks.status).toBe('not_computed');

    const gaps = parseTextPayload(
      await callMcp(mcp, 'instrumentation_gaps', { caseId: 'repo-b-memory-route' }),
    );
    expect(gaps.status).toBe('ok');
    expect(gaps.cantTellCount).toBe(gaps.gaps.length);
  });

  it('runs compare_traces and replay_check against real workbench Investigator including Loki completeness', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'plumb-mcp-analysis-'));
    tempFiles.push(tmpDir);

    // Get real repo-b commitSha/entry map via builtin workbench to synthesize two imported OTLP captures on same SHA
    const probeWb = createWorkbenchServer({ port: 0 });
    workbenches.push(probeWb);
    const { cases } = await probeWb.investigator.listCases();
    const repoB = cases.find((c) => c.id === 'repo-b-memory-route')!;

    const readTraceId = '11111111111111112222222222222222';
    const writeTraceId = '33333333333333334444444444444444';
    const otlpPath = path.join(tmpDir, 'captures.json');

    const makeSpan = (traceId: string, spanId: string, flagVal: string, dbOp: string) => [
      {
        traceId,
        spanId: `${spanId}01`.padStart(16, '0'),
        name: 'GET /api/memory',
        kind: 2,
        startTimeUnixNano: '1000000000',
        endTimeUnixNano: '2000000000',
        attributes: [
          { key: 'http.method', value: { stringValue: 'GET' } },
          { key: 'http.route', value: { stringValue: '/api/memory' } },
        ],
        status: { code: 1 },
      },
      {
        traceId,
        spanId: `${spanId}02`.padStart(16, '0'),
        parentSpanId: `${spanId}01`.padStart(16, '0'),
        name: 'eval-flag',
        kind: 1,
        startTimeUnixNano: '1100000000',
        endTimeUnixNano: '1200000000',
        attributes: [
          { key: 'flag.key', value: { stringValue: 'localModeOnly' } },
          { key: 'flag.value', value: { stringValue: flagVal } },
          { key: 'db.operation', value: { stringValue: dbOp } },
        ],
        status: { code: 1 },
      },
    ];

    fs.writeFileSync(
      otlpPath,
      JSON.stringify({
        resourceSpans: [
          {
            resource: {
              attributes: [
                { key: 'service.name', value: { stringValue: repoB.appId } },
                { key: 'commit.sha', value: { stringValue: repoB.commitSha } },
              ],
            },
            scopeSpans: [
              {
                spans: [
                  ...makeSpan(readTraceId, 'a', 'true', 'SELECT'),
                  ...makeSpan(writeTraceId, 'b', 'false', 'INSERT'),
                ],
              },
            ],
          },
        ],
      }),
    );

    // Mock Loki returning 1 clean read-only log line for readTraceId and empty for missing-log case
    let includeLog = true;
    const lokiServer = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'success',
          data: {
            resultType: 'streams',
            result: includeLog
              ? [
                  {
                    stream: { service_name: repoB.appId, trace_id: readTraceId },
                    values: [['1150000000', JSON.stringify({ msg: 'memory.cache.hit', traceId: readTraceId })]],
                  },
                ]
              : [],
          },
        }),
      );
    });
    httpServers.push(lokiServer);
    await new Promise<void>((r) => lokiServer.listen(0, '127.0.0.1', r));
    const lokiUrl = `http://127.0.0.1:${String((lokiServer.address() as AddressInfo).port)}`;

    const wb = createWorkbenchServer({
      port: 0,
      otlpFiles: [otlpPath],
      lokiUrl,
    });
    workbenches.push(wb);
    await wb.investigator.load();

    const mcp = createMcpServer({ authToken: TOKEN, investigator: wb.investigator });
    servers.push(mcp);

    const readCheck = parseTextPayload(
      await callMcp(mcp, 'replay_check', { traceId: readTraceId }),
    );
    expect(readCheck).toMatchObject({
      status: 'ok',
      traceId: readTraceId,
      verdict: 'read_only',
      scope: 'recorded_playback_only',
    });

    // Empty Loki logs must fall back to cant_tell (never assume "no write" from 0 log lines)
    includeLog = false;
    const wbNoLogs = createWorkbenchServer({
      port: 0,
      otlpFiles: [otlpPath],
      lokiUrl,
    });
    workbenches.push(wbNoLogs);
    await wbNoLogs.investigator.load();
    const mcpNoLogs = createMcpServer({ authToken: TOKEN, investigator: wbNoLogs.investigator });
    servers.push(mcpNoLogs);
    const noLogCheck = parseTextPayload(
      await callMcp(mcpNoLogs, 'replay_check', { traceId: readTraceId }),
    );
    expect(noLogCheck.verdict).toBe('cant_tell');

    const writeCheck = parseTextPayload(
      await callMcp(mcp, 'replay_check', { traceId: writeTraceId }),
    );
    expect(writeCheck).toMatchObject({
      status: 'ok',
      traceId: writeTraceId,
      verdict: 'not_replayable',
      scope: 'recorded_playback_only',
    });

    const cmp = parseTextPayload(
      await callMcp(mcp, 'compare_traces', {
        goodTraceId: readTraceId,
        badTraceId: writeTraceId,
        detail: 'branches',
      }),
    );
    expect(cmp.status).toBe('compared');
    expect(cmp.firstDivergence).not.toBeNull();

    // Sensitive-looking ID refused without echoing in error or audit
    const badArg = '1234567890123456'; // all-digits or hex format test via @ pack / invalid hex
    const nonHex = await callMcp(mcp, 'replay_check', { traceId: 'alice@example.com' });
    expect((nonHex as { error?: { message: string } }).error?.message).not.toContain('alice@example.com');
    expect(JSON.stringify(mcp.getAuditRecords())).not.toContain('alice@example.com');
    expect(badArg.length).toBe(16);
  });
});
