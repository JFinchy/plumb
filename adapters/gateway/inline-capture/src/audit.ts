import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { ReplayRefusalError } from './types.js';

export type ReplayAuditDecision = 'allowed' | 'refused' | 'error';

/** Zero-PII allowlisted audit record for read-only gateway replay attempts. */
export interface ReplayAuditRecord {
  readonly timestampIso: string;
  readonly environment: string;
  readonly origin: string;
  readonly method: string;
  readonly decision: ReplayAuditDecision;
  readonly durationMs: number;
  readonly statusCode?: number;
  readonly errorCode?: string;
}

export interface ReplayAuditLogger {
  record(entry: ReplayAuditRecord): void;
  getRecords(): readonly ReplayAuditRecord[];
}

export interface CreateReplayAuditLoggerOptions {
  readonly filePath?: string;
  readonly maxRecords?: number;
}

const DEFAULT_MAX_RECORDS = 10_000;
const SAFE_ENV_RE = /^[A-Za-z0-9._-]{1,64}$/;
const SAFE_METHOD_RE = /^[A-Z]{2,16}$/;
const SAFE_CODE_RE = /^[A-Z0-9_]{1,64}$/;

function resolveExistingAncestor(targetPath: string): string {
  let cursor = path.resolve(targetPath);
  while (!fs.existsSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      return cursor;
    }
    cursor = parent;
  }
  return fs.realpathSync(cursor);
}

/** Reject paths inside `.git` or inside any git worktree so telemetry/logs stay off-repo. */
export function assertAuditPathOutsideGitCheckout(filePath: string): string {
  const resolved = path.resolve(filePath);
  const parts = resolved.split(path.sep);
  if (parts.includes('.git')) {
    throw new ReplayRefusalError(
      'MUTATION_REJECTED',
      'Refused: replay audit log path cannot lie inside a .git directory',
    );
  }
  const ancestor = resolveExistingAncestor(path.dirname(resolved));
  let cur = ancestor;
  while (true) {
    if (fs.existsSync(path.join(cur, '.git'))) {
      throw new ReplayRefusalError(
        'MUTATION_REJECTED',
        'Refused: replay audit log path cannot lie inside a git checkout',
      );
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  try {
    const out = execFileSync(
      'git',
      ['-C', ancestor, 'rev-parse', '--is-inside-work-tree'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 3000 },
    ).trim();
    if (out === 'true') {
      throw new ReplayRefusalError(
        'MUTATION_REJECTED',
        'Refused: replay audit log path cannot lie inside a git checkout',
      );
    }
  } catch (err) {
    if (err instanceof ReplayRefusalError) throw err;
  }
  return path.join(ancestor, path.basename(resolved));
}

function safeOrigin(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return parsed.origin;
  } catch {
    return '[invalid_origin]';
  }
}

export function sanitizeReplayAuditRecord(
  entry: ReplayAuditRecord,
): ReplayAuditRecord {
  const env = entry.environment.trim();
  const method = entry.method.trim().toUpperCase();
  const errorCode = entry.errorCode?.trim().toUpperCase();
  return {
    timestampIso: entry.timestampIso,
    environment: SAFE_ENV_RE.test(env) ? env : '[redacted_env]',
    origin: safeOrigin(entry.origin),
    method: SAFE_METHOD_RE.test(method) ? method : 'UNKNOWN',
    decision: entry.decision,
    durationMs: Number.isFinite(entry.durationMs)
      ? Math.max(0, Math.round(entry.durationMs))
      : 0,
    ...(entry.statusCode !== undefined && Number.isInteger(entry.statusCode)
      ? { statusCode: entry.statusCode }
      : {}),
    ...(errorCode !== undefined && SAFE_CODE_RE.test(errorCode)
      ? { errorCode }
      : {}),
  };
}

export function createReplayAuditLogger(
  options: CreateReplayAuditLoggerOptions = {},
): ReplayAuditLogger {
  const maxRecords = options.maxRecords ?? DEFAULT_MAX_RECORDS;
  const records: ReplayAuditRecord[] = [];
  let safeFilePath: string | undefined;

  if (options.filePath !== undefined) {
    safeFilePath = assertAuditPathOutsideGitCheckout(options.filePath);
    fs.mkdirSync(path.dirname(safeFilePath), { recursive: true, mode: 0o700 });
  }

  return {
    record(rawEntry: ReplayAuditRecord): void {
      const clean = sanitizeReplayAuditRecord(rawEntry);
      records.push(clean);
      if (records.length > maxRecords) {
        records.shift();
      }
      if (safeFilePath !== undefined) {
        fs.writeFileSync(safeFilePath, `${JSON.stringify(clean)}\n`, {
          encoding: 'utf8',
          flag: 'a',
          mode: 0o600,
        });
        fs.chmodSync(safeFilePath, 0o600);
      }
    },
    getRecords(): readonly ReplayAuditRecord[] {
      return [...records];
    },
  };
}
