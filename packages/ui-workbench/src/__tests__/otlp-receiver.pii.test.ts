import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { createOtlpFileAdapter } from '@plumb/adapter-otlp-file';
import { createSessionMasker } from '@plumb/masker';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createOtlpHttpReceiver,
  createWorkbenchServer,
  type OtlpHttpReceiver,
  type WorkbenchServer,
} from '../index.js';

describe('Separate-port loopback OTLP receiver & zero-PII scrubbing', () => {
  const receivers: OtlpHttpReceiver[] = [];
  const workbenches: WorkbenchServer[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (receivers.length > 0) await receivers.pop()!.stop();
    while (workbenches.length > 0) await workbenches.pop()!.stop();
    while (tempDirs.length > 0) fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  });

  it('rejects non-loopback Host/Origin (403), protobuf with actionable 415 hint, gzip bombs (413), and GET requests (405)', async () => {
    const rx = createOtlpHttpReceiver({
      port: 0,
      masker: createSessionMasker(),
      maxBodyBytes: 4096,
    });
    receivers.push(rx);
    await rx.start();
    const base = rx.url();

    const getRes = await fetch(`${base}/v1/traces`);
    expect(getRes.status).toBe(405);

    const notFound = await fetch(`${base}/api/cases`, { method: 'POST' });
    expect(notFound.status).toBe(404);

    const badOrigin = await fetch(`${base}/v1/traces`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://evil.example.invalid',
      },
      body: '{}',
    });
    expect(badOrigin.status).toBe(403);

    const protoRes = await fetch(`${base}/v1/traces`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-protobuf' },
      body: 'protobuf-bytes',
    });
    expect(protoRes.status).toBe(415);
    const protoJson = (await protoRes.json()) as { error: string };
    expect(protoJson.error).toContain('OTEL_EXPORTER_OTLP_PROTOCOL=http/json');

    // Compressed small payload exceeding decompressed maxBodyBytes (4096)
    const bomb = zlib.gzipSync(Buffer.alloc(16_384, 'A'));
    expect(bomb.byteLength).toBeLessThan(4096);
    const bombRes = await fetch(`${base}/v1/traces`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Encoding': 'gzip',
      },
      body: bomb,
    });
    expect(bombRes.status).toBe(413);
  });

  it('masks PII immediately on ingest, writes 0600 scrubbed OTLP JSONL with zero fingerprints, and refuses git checkouts', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'plumb-otlp-out-'));
    tempDirs.push(tmpDir);
    const outFile = path.join(tmpDir, 'live.jsonl');

    expect(() =>
      createOtlpHttpReceiver({
        port: 0,
        masker: createSessionMasker(),
        otlpOutFile: path.join(process.cwd(), 'bad-otlp-out.jsonl'),
      }),
    ).toThrow(/git checkout/);

    const rx = createOtlpHttpReceiver({
      port: 0,
      masker: createSessionMasker(),
      otlpOutFile: outFile,
    });
    receivers.push(rx);
    await rx.start();

    const traceId = 'abcd1234abcd1234abcd1234abcd1234';
    const rawEmail = 'alice@example.com';
    const res = await fetch(`${rx.url()}/v1/traces`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        resourceSpans: [
          {
            resource: {
              attributes: [
                { key: 'service.name', value: { stringValue: 'checkout' } },
                { key: 'vcs.commit.sha', value: { stringValue: 'a'.repeat(40) } },
              ],
            },
            scopeSpans: [
              {
                spans: [
                  {
                    traceId,
                    spanId: '1111222233334444',
                    name: 'GET /orders',
                    kind: 2,
                    startTimeUnixNano: '1000',
                    endTimeUnixNano: '2000',
                    attributes: [
                      { key: 'http.method', value: { stringValue: 'GET' } },
                      { key: 'http.route', value: { stringValue: '/orders' } },
                      { key: 'user.email', value: { stringValue: rawEmail } },
                    ],
                    status: { code: 1 },
                  },
                ],
              },
            ],
          },
        ],
      }),
    });
    expect(res.status).toBe(200);

    const buffered = rx.getTrace(traceId);
    expect(buffered).toBeDefined();
    expect(JSON.stringify(buffered)).not.toContain(rawEmail);
    const emailAttr = buffered!.spans[0]!.attributes.find((a) => a.key === 'user.email');
    expect(emailAttr?.state).toBe('masked');

    const diskText = fs.readFileSync(outFile, 'utf8');
    expect(diskText).not.toContain(rawEmail);
    expect(diskText).not.toContain('hmac');
    expect(diskText).not.toContain(emailAttr!.fingerprint ?? '__none__');
    expect(fs.statSync(outFile).mode & 0o777).toBe(0o600);

    // Must remain parseable by @plumb/adapter-otlp-file
    const reLoaded = await createOtlpFileAdapter({ masker: createSessionMasker() }).loadFile(outFile);
    expect(reLoaded.traces).toHaveLength(1);
    expect(reLoaded.traces[0]!.traceId).toBe(traceId);
  });

  it('merges multi-POST traces on workbench and preserves monotonic not_replayable state', async () => {
    const wb = createWorkbenchServer({ port: 0, otlpListenPort: 0 });
    workbenches.push(wb);
    await wb.start();
    const { cases } = await wb.investigator.listCases();
    const repoB = cases.find((c) => c.id === 'repo-b-memory-route')!;

    const otlpBase = wb.otlpUrl()!;
    expect(otlpBase).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
    // Workbench HTTP server stays strict GET/HEAD only even with --otlp-listen enabled
    const wbPost = await fetch(`${wb.url()}/v1/traces`, { method: 'POST' });
    expect(wbPost.status).toBe(405);

    const traceId = '99998888777766665555444433332222';
    // POST 1: read-only root span matching repoB commitSha
    await fetch(`${otlpBase}/v1/traces`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        resourceSpans: [
          {
            resource: {
              attributes: [
                { key: 'service.name', value: { stringValue: repoB.appId } },
                { key: 'vcs.commit.sha', value: { stringValue: repoB.commitSha } },
              ],
            },
            scopeSpans: [
              {
                spans: [
                  {
                    traceId,
                    spanId: '1111111111111111',
                    name: 'GET /api/memory',
                    kind: 2,
                    startTimeUnixNano: '1000',
                    endTimeUnixNano: '2000',
                    attributes: [
                      { key: 'http.method', value: { stringValue: 'GET' } },
                      { key: 'http.route', value: { stringValue: '/api/memory' } },
                    ],
                    status: { code: 1 },
                  },
                ],
              },
            ],
          },
        ],
      }),
    });

    const firstVerdict = await wb.investigator.replayCheckFor({ traceId });
    expect(firstVerdict.verdict).toBe('read_only');

    // POST 2: a DB write span arrives for the same trace -> becomes not_replayable
    await fetch(`${otlpBase}/v1/traces`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        resourceSpans: [
          {
            resource: { attributes: [] },
            scopeSpans: [
              {
                spans: [
                  {
                    traceId,
                    spanId: '2222222222222222',
                    parentSpanId: '1111111111111111',
                    name: 'db.insert',
                    kind: 3,
                    startTimeUnixNano: '1200',
                    endTimeUnixNano: '1500',
                    attributes: [{ key: 'db.operation', value: { stringValue: 'INSERT' } }],
                    status: { code: 1 },
                  },
                ],
              },
            ],
          },
        ],
      }),
    });

    const secondVerdict = await wb.investigator.replayCheckFor({ traceId });
    expect(secondVerdict.verdict).toBe('not_replayable');
  });

  const sha = (c: string): string => c.repeat(40);
  const traceId = 'abcd1234abcd1234abcd1234abcd1234';
  const span = (n: string) => ({
    traceId,
    spanId: n.repeat(16),
    name: 'GET /orders',
    kind: 2,
    startTimeUnixNano: n,
    endTimeUnixNano: n,
    attributes: [],
  });
  const post = async (rx: OtlpHttpReceiver, commit: string, spans: readonly unknown[]) => {
    const res = await fetch(`${rx.url()}/v1/traces`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        resourceSpans: [
          {
            resource: { attributes: [{ key: 'vcs.commit.sha', value: { stringValue: commit } }] },
            scopeSpans: [{ spans }],
          },
        ],
      }),
    });
    return (await res.json()) as { partialSuccess: { rejectedSpans?: number } };
  };

  it('leaves the commit unknown once two requests state different SHAs', async () => {
    const rx = createOtlpHttpReceiver({ port: 0, masker: createSessionMasker() });
    receivers.push(rx);
    await rx.start();
    await post(rx, sha('a'), [span('1')]);
    expect(rx.getTrace(traceId)?.commitSha).toBe(sha('a'));
    await post(rx, sha('b'), [span('2')]);
    expect(rx.getTrace(traceId)?.commitSha).toBeUndefined();
    await post(rx, sha('b'), [span('3')]);
    expect(rx.getTrace(traceId)?.commitSha).toBeUndefined();
  });

  it('drops an over-limit trace whole, says so, and does not revive part of it', async () => {
    const rx = createOtlpHttpReceiver({
      port: 0,
      masker: createSessionMasker(),
      maxSpansPerTrace: 2,
    });
    receivers.push(rx);
    await rx.start();
    await post(rx, sha('a'), [span('1'), span('2')]);
    const over = await post(rx, sha('a'), [span('3')]);
    expect(over.partialSuccess.rejectedSpans).toBe(1);
    expect(rx.getTrace(traceId)).toBeUndefined();
    const late = await post(rx, sha('a'), [span('4')]);
    expect(late.partialSuccess.rejectedSpans).toBe(1);
    expect(rx.getStats()).toMatchObject({ traceCount: 0, totalSpans: 0 });
  });

  it('appends only new spans to --otlp-out, so a reload holds no duplicates', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'plumb-otlp-dup-'));
    tempDirs.push(tmpDir);
    const outFile = path.join(tmpDir, 'live.jsonl');
    const rx = createOtlpHttpReceiver({ port: 0, masker: createSessionMasker(), otlpOutFile: outFile });
    receivers.push(rx);
    await rx.start();
    await post(rx, sha('a'), [span('1')]);
    await post(rx, sha('a'), [span('2')]);
    const reloaded = await createOtlpFileAdapter({ masker: createSessionMasker() }).loadFile(outFile);
    expect(reloaded.traces[0]!.spans.map((s) => s.spanId)).toEqual(['1'.repeat(16), '2'.repeat(16)]);
  });
});
