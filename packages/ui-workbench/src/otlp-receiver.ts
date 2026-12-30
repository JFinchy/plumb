import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import zlib from 'node:zlib';
import { createOtlpFileAdapter, MAX_FILE_BYTES } from '@plumb/adapter-otlp-file';
import { assertAuditPathOutsideGitCheckout } from '@plumb/adapter-inline-capture';
import { DEFAULT_SAFE_ALLOWLIST, type SessionMasker } from '@plumb/masker';
import type {
  MaskedField,
  NormalizedTrace,
  TelemetryLog,
  TelemetrySpan,
} from '@plumb/core-model';

const DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024;
const DEFAULT_BODY_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_TRACES = 200;
const DEFAULT_MAX_SPANS_PER_TRACE = 2000;
const DEFAULT_MAX_TOTAL_SPANS = 20_000;
const DEFAULT_MAX_LOGS_PER_TRACE = 2000;
const MAX_DROPPED_IDS = 1000;
// The OTLP file adapter refuses anything larger, so a bigger export could not be reloaded.
const DEFAULT_MAX_OUT_FILE_BYTES = MAX_FILE_BYTES;
const COMMIT_KEYS = new Set(['commit.sha', 'vcs.commit.sha']);
const LOOPBACK_HOST_RE = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i;
const LOOPBACK_ORIGIN_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i;
const SAFE_ALLOWLIST_SET = new Set(
  DEFAULT_SAFE_ALLOWLIST.map((k) => k.trim().toLowerCase()),
);

export interface OtlpReceiverOptions {
  readonly port: number;
  readonly masker: SessionMasker;
  readonly otlpOutFile?: string;
  readonly maxBodyBytes?: number;
  readonly bodyTimeoutMs?: number;
  readonly maxTraces?: number;
  readonly maxSpansPerTrace?: number;
  readonly maxTotalSpans?: number;
  readonly maxLogsPerTrace?: number;
  readonly maxOutFileBytes?: number;
  readonly onIngested?: (update: {
    readonly updatedTraces: readonly NormalizedTrace[];
    readonly evictedTraceIds: readonly string[];
  }) => void;
}

export interface OtlpHttpReceiver {
  start(): Promise<void>;
  stop(): Promise<void>;
  url(): string;
  port(): number;
  getTrace(traceId: string): NormalizedTrace | undefined;
  getAllTraces(): readonly NormalizedTrace[];
  getStats(): {
    readonly traceCount: number;
    readonly totalSpans: number;
    readonly acceptedRequests: number;
  };
}

class HttpPayloadError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function sendJsonResponse(
  res: http.ServerResponse,
  status: number,
  payload: unknown,
): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function parseJsonContentType(rawHeader: string | undefined): 'json' | 'protobuf' | 'other' {
  if (rawHeader === undefined) return 'other';
  const mediaType = rawHeader.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  if (mediaType === 'application/x-protobuf' || mediaType.endsWith('+protobuf')) {
    return 'protobuf';
  }
  if (mediaType === 'application/json') {
    return 'json';
  }
  return 'other';
}

function readBoundedRequestBytes(
  req: http.IncomingMessage,
  maxBytes: number,
  timeoutMs: number,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const contentLength = Number(req.headers['content-length']);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      req.resume();
      reject(new HttpPayloadError(413, `Payload exceeds ${String(maxBytes)} byte limit`));
      return;
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const finish = (fn: () => void): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };

    const timer = setTimeout(() => {
      finish(() => {
        req.destroy();
        reject(new HttpPayloadError(408, 'Request body read timed out'));
      });
    }, timeoutMs);

    req.on('data', (chunk: Buffer) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        finish(() => {
          req.destroy();
          reject(new HttpPayloadError(413, `Payload exceeds ${String(maxBytes)} byte limit`));
        });
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      finish(() => resolve(Buffer.concat(chunks, totalBytes)));
    });

    req.on('error', () => {
      finish(() => reject(new HttpPayloadError(400, 'Malformed request stream')));
    });
  });
}

function gunzipBounded(compressed: Buffer, maxDecompressedBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const gunzip = zlib.createGunzip();
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const finish = (fn: () => void): void => {
      if (settled) return;
      settled = true;
      gunzip.removeAllListeners();
      fn();
    };

    gunzip.on('data', (chunk: Buffer) => {
      if (settled) return;
      totalBytes += chunk.length;
      if (totalBytes > maxDecompressedBytes) {
        finish(() => {
          gunzip.destroy();
          reject(
            new HttpPayloadError(
              413,
              `Decompressed gzip payload exceeds ${String(maxDecompressedBytes)} byte limit`,
            ),
          );
        });
        return;
      }
      chunks.push(chunk);
    });

    gunzip.on('end', () => {
      finish(() => resolve(Buffer.concat(chunks, totalBytes)));
    });

    gunzip.on('error', () => {
      finish(() => reject(new HttpPayloadError(400, 'Invalid gzip payload')));
    });

    gunzip.end(compressed);
  });
}

/**
 * Serialize masked telemetry into strictly scrubbed OTLP JSONL for `--otlp-out`.
 * Never writes session HMAC fingerprints or unallowlisted raw values to disk.
 */
function toDiskSafeOtlpAttr(field: MaskedField): {
  readonly key: string;
  readonly value: { readonly stringValue: string };
} {
  const normalizedKey = field.key.trim().toLowerCase();
  const isCommit =
    (normalizedKey === 'commit.sha' || normalizedKey === 'vcs.commit.sha') &&
    /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(field.display);
  const safeVal =
    field.state === 'allowed' && (SAFE_ALLOWLIST_SET.has(normalizedKey) || isCommit)
      ? field.display
      : '[masked]';
  return { key: field.key, value: { stringValue: safeVal } };
}

function serializeScrubbedOtlpLine(traces: readonly NormalizedTrace[]): string | undefined {
  if (traces.length === 0) return undefined;
  const resourceSpans = traces.map((trace) => {
    const resourceAttrs = [
      ...(trace.commitSha !== undefined
        ? [{ key: 'vcs.commit.sha', value: { stringValue: trace.commitSha } }]
        : []),
    ];
    return {
      resource: { attributes: resourceAttrs },
      scopeSpans: [
        {
          spans: trace.spans.map((span) => ({
            traceId: trace.traceId,
            spanId: span.spanId,
            ...(span.parentSpanId !== undefined ? { parentSpanId: span.parentSpanId } : {}),
            name: span.name,
            kind:
              span.kind === 'server'
                ? 2
                : span.kind === 'client'
                  ? 3
                  : span.kind === 'producer'
                    ? 4
                    : span.kind === 'consumer'
                      ? 5
                      : 1,
            startTimeUnixNano: span.startTimeUnixNano,
            endTimeUnixNano: span.endTimeUnixNano,
            status: { code: span.statusCode === 'error' ? 2 : span.statusCode === 'ok' ? 1 : 0 },
            attributes: span.attributes.map(toDiskSafeOtlpAttr),
          })),
        },
      ],
    };
  });

  const resourceLogs = traces
    .filter((t) => t.logs.length > 0)
    .map((trace) => ({
      resource: { attributes: [] },
      scopeLogs: [
        {
          logRecords: trace.logs.map((log) => ({
            traceId: trace.traceId,
            ...(log.spanId !== undefined ? { spanId: log.spanId } : {}),
            timeUnixNano: log.timestampUnixNano,
            severityText: log.severity.toUpperCase(),
            body: {
              stringValue:
                log.body.state === 'allowed' ? log.body.display : '[masked]',
            },
            attributes: log.attributes.map(toDiskSafeOtlpAttr),
          })),
        },
      ],
    }));

  return JSON.stringify({
    resourceSpans,
    ...(resourceLogs.length > 0 ? { resourceLogs } : {}),
  });
}

function mergeById<T>(
  existing: readonly T[],
  incoming: readonly T[],
  idOf: (item: T) => string,
): T[] {
  const byId = new Map<string, T>();
  for (const item of existing) byId.set(idOf(item), item);
  for (const item of incoming) byId.set(idOf(item), item);
  return [...byId.values()];
}

/** Every commit SHA this batch states for a trace, on the trace, a span or a log. */
function statedCommits(trace: NormalizedTrace): string[] {
  const fields = [
    ...trace.spans.flatMap((span) => span.attributes),
    ...trace.logs.flatMap((log) => log.attributes),
  ];
  return [
    ...(trace.commitSha !== undefined ? [trace.commitSha] : []),
    ...fields
      .filter((f) => f.state === 'allowed' && COMMIT_KEYS.has(f.key.trim().toLowerCase()))
      .map((f) => f.display),
  ];
}

/**
 * Create a dedicated, loopback-only OTLP/HTTP JSON receiver (`POST /v1/traces` and
 * `POST /v1/logs`). Never shares the workbench's read-only HTTP port.
 */
export function createOtlpHttpReceiver(
  options: OtlpReceiverOptions,
): OtlpHttpReceiver {
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const bodyTimeoutMs = options.bodyTimeoutMs ?? DEFAULT_BODY_TIMEOUT_MS;
  const maxTraces = options.maxTraces ?? DEFAULT_MAX_TRACES;
  const maxSpansPerTrace = options.maxSpansPerTrace ?? DEFAULT_MAX_SPANS_PER_TRACE;
  const maxTotalSpans = options.maxTotalSpans ?? DEFAULT_MAX_TOTAL_SPANS;
  const maxLogsPerTrace = options.maxLogsPerTrace ?? DEFAULT_MAX_LOGS_PER_TRACE;
  const maxOutFileBytes = options.maxOutFileBytes ?? DEFAULT_MAX_OUT_FILE_BYTES;
  const parser = createOtlpFileAdapter({ masker: options.masker });

  let safeOutPath: string | undefined;
  let writtenOutBytes = 0;
  if (options.otlpOutFile !== undefined) {
    safeOutPath = assertAuditPathOutsideGitCheckout(options.otlpOutFile);
    fs.mkdirSync(path.dirname(safeOutPath), { recursive: true, mode: 0o700 });
    if (fs.existsSync(safeOutPath)) {
      writtenOutBytes = fs.statSync(safeOutPath).size;
    }
  }

  const tracesById = new Map<string, NormalizedTrace>();
  const commitsById = new Map<string, Set<string>>();
  // Traces we no longer hold in full. A later span must not revive a partial one.
  const droppedIds = new Set<string>();
  const insertionOrder: string[] = [];
  let totalSpans = 0;
  let acceptedRequests = 0;
  let boundPort = options.port;
  let outCapReported = false;

  function drop(traceId: string): void {
    totalSpans -= tracesById.get(traceId)?.spans.length ?? 0;
    tracesById.delete(traceId);
    commitsById.delete(traceId);
    const at = insertionOrder.indexOf(traceId);
    if (at !== -1) insertionOrder.splice(at, 1);
    droppedIds.add(traceId);
    if (droppedIds.size > MAX_DROPPED_IDS) {
      const oldest = droppedIds.values().next().value;
      if (oldest !== undefined) droppedIds.delete(oldest);
    }
  }

  function ingestParsed(incomingTraces: readonly NormalizedTrace[]): {
    readonly updatedTraces: readonly NormalizedTrace[];
    readonly evictedTraceIds: readonly string[];
    readonly accepted: readonly NormalizedTrace[];
    readonly rejectedSpans: number;
    readonly rejectedLogs: number;
  } {
    const updated = new Map<string, NormalizedTrace>();
    const accepted: NormalizedTrace[] = [];
    const evicted: string[] = [];
    let rejectedSpans = 0;
    let rejectedLogs = 0;
    const evict = (traceId: string): void => {
      drop(traceId);
      updated.delete(traceId);
      evicted.push(traceId);
    };

    for (const parsed of incomingTraces) {
      const key = parsed.traceId.toLowerCase();
      // The parser numbers logs from one in every request, so ids repeat across requests.
      const incoming: NormalizedTrace = {
        ...parsed,
        logs: parsed.logs.map((log) =>
          log.logId.startsWith('otlp-log-')
            ? { ...log, logId: `r${String(acceptedRequests)}-${log.logId}` }
            : log,
        ),
      };
      const existing = tracesById.get(key);
      const spans = mergeById(existing?.spans ?? [], incoming.spans, (s) => s.spanId);
      const logs = mergeById(existing?.logs ?? [], incoming.logs, (l) => l.logId);
      const tooLarge =
        spans.length > maxSpansPerTrace ||
        spans.length > maxTotalSpans ||
        logs.length > maxLogsPerTrace;
      if (droppedIds.has(key) || tooLarge) {
        rejectedSpans += incoming.spans.length;
        rejectedLogs += incoming.logs.length;
        if (!droppedIds.has(key)) evict(key);
        continue;
      }

      const commits = commitsById.get(key) ?? new Set<string>();
      for (const sha of statedCommits(incoming)) commits.add(sha);
      commitsById.set(key, commits);
      // Two different SHAs leave the commit unknown; the last one does not win.
      const commitSha = commits.size === 1 ? [...commits][0] : undefined;
      const merged: NormalizedTrace = {
        traceId: key,
        ...(commitSha !== undefined ? { commitSha } : {}),
        payloadMeta: {
          revealed: false,
          readOnly: true,
          source: 'live_trace',
        },
        spans,
        logs,
      };
      if (existing === undefined) insertionOrder.push(key);
      totalSpans += spans.length - (existing?.spans.length ?? 0);
      tracesById.set(key, merged);
      updated.set(key, merged);
      accepted.push(incoming);
    }

    while (tracesById.size > maxTraces || totalSpans > maxTotalSpans) {
      const oldest = insertionOrder[0];
      if (oldest === undefined) break;
      evict(oldest);
    }
    return {
      updatedTraces: [...updated.values()],
      evictedTraceIds: evicted,
      accepted,
      rejectedSpans,
      rejectedLogs,
    };
  }

  async function handleRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    if (!LOOPBACK_HOST_RE.test(req.headers.host ?? '')) {
      sendJsonResponse(res, 403, { error: 'Forbidden: non-loopback Host header' });
      return;
    }
    if (
      req.headers.origin !== undefined &&
      !LOOPBACK_ORIGIN_RE.test(req.headers.origin)
    ) {
      sendJsonResponse(res, 403, { error: 'Forbidden: non-loopback Origin header' });
      return;
    }

    const urlPath = (req.url ?? '/').split('?', 1)[0];
    if (urlPath !== '/v1/traces' && urlPath !== '/v1/logs') {
      sendJsonResponse(res, 404, {
        error: 'Not found: only POST /v1/traces and POST /v1/logs are accepted',
      });
      return;
    }

    if (req.method !== 'POST') {
      sendJsonResponse(res, 405, {
        error: 'Method not allowed: use POST /v1/traces or POST /v1/logs',
      });
      return;
    }

    const contentKind = parseJsonContentType(req.headers['content-type']);
    if (contentKind === 'protobuf') {
      sendJsonResponse(res, 415, {
        error:
          'Protobuf OTLP payloads are not supported on this loopback receiver; set OTEL_EXPORTER_OTLP_PROTOCOL=http/json',
      });
      return;
    }
    if (contentKind !== 'json') {
      sendJsonResponse(res, 415, {
        error: 'Unsupported media type: expected Content-Type: application/json',
      });
      return;
    }

    const rawEncoding = req.headers['content-encoding']?.trim().toLowerCase();
    if (
      rawEncoding !== undefined &&
      rawEncoding !== '' &&
      rawEncoding !== 'identity' &&
      rawEncoding !== 'gzip'
    ) {
      sendJsonResponse(res, 415, {
        error: `Unsupported Content-Encoding "${rawEncoding}"; use identity or gzip`,
      });
      return;
    }

    let rawBytes: Buffer;
    try {
      rawBytes = await readBoundedRequestBytes(req, maxBodyBytes, bodyTimeoutMs);
      if (rawEncoding === 'gzip') {
        rawBytes = await gunzipBounded(rawBytes, maxBodyBytes);
      }
    } catch (err) {
      if (err instanceof HttpPayloadError) {
        sendJsonResponse(res, err.status, { error: err.message });
        return;
      }
      sendJsonResponse(res, 400, { error: 'Failed to read request body' });
      return;
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawBytes.toString('utf8')) as unknown;
    } catch {
      sendJsonResponse(res, 400, { error: 'Invalid JSON OTLP payload' });
      return;
    }

    let maskedResult;
    try {
      maskedResult = parser.parseJson(parsedJson, {
        payloadMeta: { revealed: false, readOnly: true, source: 'live_trace' },
      });
    } catch (err) {
      sendJsonResponse(res, 400, {
        error: err instanceof Error ? err.message : 'Invalid OTLP structure',
      });
      return;
    }

    acceptedRequests += 1;
    const ingested = ingestParsed(maskedResult.traces);

    // Only what this request added is appended; rewriting whole traces duplicated spans.
    if (safeOutPath !== undefined) {
      const line = serializeScrubbedOtlpLine(ingested.accepted);
      if (line !== undefined) {
        const lineBytes = Buffer.byteLength(`${line}\n`, 'utf8');
        if (writtenOutBytes + lineBytes <= maxOutFileBytes) {
          fs.writeFileSync(safeOutPath, `${line}\n`, {
            encoding: 'utf8',
            flag: 'a',
            mode: 0o600,
          });
          fs.chmodSync(safeOutPath, 0o600);
          writtenOutBytes += lineBytes;
        } else if (!outCapReported) {
          outCapReported = true;
          console.warn(
            `Plumb: --otlp-out reached ${String(maxOutFileBytes)} bytes; later telemetry is not written`,
          );
        }
      }
    }

    options.onIngested?.({
      updatedTraces: ingested.updatedTraces,
      evictedTraceIds: ingested.evictedTraceIds,
    });
    const { rejectedSpans, rejectedLogs } = ingested;
    sendJsonResponse(res, 200, {
      partialSuccess:
        rejectedSpans + rejectedLogs > 0
          ? {
              ...(urlPath === '/v1/logs'
                ? { rejectedLogRecords: rejectedLogs }
                : { rejectedSpans }),
              errorMessage: 'Trace exceeds the receiver limits and is not held in part',
            }
          : {},
      acceptedSpans: maskedResult.spanCount - rejectedSpans,
      acceptedLogs: maskedResult.logCount - maskedResult.orphanLogs.length - rejectedLogs,
    });
  }

  const server = http.createServer((req, res) => {
    void handleRequest(req, res).catch(() => {
      if (!res.headersSent) {
        sendJsonResponse(res, 500, { error: 'Internal OTLP receiver error' });
      } else {
        res.end();
      }
    });
  });

  return {
    async start(): Promise<void> {
      if (server.listening) return;
      await new Promise<void>((resolve, reject) => {
        const onError = (err: Error): void => {
          server.off('listening', onListening);
          reject(err);
        };
        const onListening = (): void => {
          server.off('error', onError);
          const addr = server.address();
          if (addr !== null && typeof addr === 'object') {
            boundPort = addr.port;
          }
          resolve();
        };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen(options.port, '127.0.0.1');
      });
    },
    async stop(): Promise<void> {
      if (!server.listening) return;
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err !== undefined ? reject(err) : resolve()));
      });
    },
    url(): string {
      return `http://127.0.0.1:${String(boundPort)}`;
    },
    port(): number {
      return boundPort;
    },
    getTrace(traceId: string): NormalizedTrace | undefined {
      return tracesById.get(traceId.toLowerCase());
    },
    getAllTraces(): readonly NormalizedTrace[] {
      return [...tracesById.values()];
    },
    getStats() {
      return {
        traceCount: tracesById.size,
        totalSpans,
        acceptedRequests,
      };
    },
  };
}
