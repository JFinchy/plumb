/**
 * Read-only replay with the user's own identity, to origins pinned per
 * environment. An origin is a loopback address of a mock sandbox; nothing else
 * can be pinned. The token is held in memory inside a closure, added to the one
 * outbound request, and removed from whatever comes back.
 */

import type { ReplayAuditLogger } from './audit.js';
import {
  MAX_REPLAY_RESPONSE_BYTES,
  readBoundedText,
  runReadOnlyReplay,
} from './replay.js';
import {
  ReplayRefusalError,
  type ReadOnlyReplayResult,
  type RunReadOnlyReplayInput,
} from './types.js';

/** Default replay identity lifetime (60 minutes). */
export const DEFAULT_IDENTITY_TTL_MS = 60 * 60 * 1000;
/** Hard upper bound on replay identity lifetime (4 hours). */
export const MAX_IDENTITY_TTL_MS = 4 * 60 * 60 * 1000;

const TOKEN = /^[A-Za-z0-9._~+/=-]{8,8192}$/;
const LOOPBACK_ORIGIN = /^https?:\/\/(?:127(?:\.\d{1,3}){3}|\[::1\])(?::\d{1,5})?$/;
const CREDENTIAL_HEADERS = new Set([
  'authorization',
  'cookie',
  'proxy-authorization',
  'x-plumb-authority',
  'x-plumb-signature',
]);
const BODILESS = new Set([204, 205, 304]);

/** A credential that can be described and sent, never read back. */
export interface ReplayIdentity {
  /** The one environment it may be sent to. */
  readonly environment: string;
  readonly expiresAt: number;
}

const tokens = new WeakMap<ReplayIdentity, string>();

/**
 * Bind a short-lived replay token to one sandbox environment in memory.
 * `expiresAt` defaults to 60 minutes from `now()` and may not exceed 4 hours.
 */
export function createReplayIdentity(
  token: string,
  environment: string,
  expiresAt?: number,
  now: () => number = Date.now,
): ReplayIdentity {
  if (!TOKEN.test(token)) {
    throw new ReplayRefusalError('IDENTITY_REFUSED', 'That is not a usable token');
  }
  const currentTime = now();
  const resolvedExpiry = expiresAt ?? currentTime + DEFAULT_IDENTITY_TTL_MS;
  if (!Number.isFinite(resolvedExpiry) || resolvedExpiry <= currentTime) {
    throw new ReplayRefusalError('IDENTITY_REFUSED', 'The token has expired or has no expiry');
  }
  if (resolvedExpiry - currentTime > MAX_IDENTITY_TTL_MS) {
    throw new ReplayRefusalError(
      'IDENTITY_REFUSED',
      'Identity TTL exceeds the 4-hour maximum cap',
    );
  }
  const identity = Object.freeze({ environment, expiresAt: resolvedExpiry });
  tokens.set(identity, token);
  return identity;
}

export interface GatewayEnvironment {
  /** Only a mock sandbox can be replayed against. */
  readonly source: 'sandbox_mock';
  /** Exact origins, such as `http://127.0.0.1:4000`. */
  readonly origins: readonly string[];
}

export interface GatewayDescription {
  readonly environment: string;
  readonly origins: readonly string[];
  /** ISO time, for showing when the identity stops working. */
  readonly identityExpiresAt?: string;
  readonly identityExpired?: boolean;
}

export interface ReplayGateway {
  describe(environment: string, identity?: ReplayIdentity): GatewayDescription;
  replay(
    environment: string,
    input: RunReadOnlyReplayInput,
    identity?: ReplayIdentity,
  ): Promise<ReadOnlyReplayResult>;
}

/** Scrub raw and URL-encoded forms of `token` from a raw text string. */
function scrubTokenText(text: string, token: string, encodedToken: string): string {
  let out = text.split(token).join('[redacted]');
  if (encodedToken !== token && encodedToken.length > 0) {
    out = out.split(encodedToken).join('[redacted]');
  }
  return out;
}

/** Remove the token from a parsed response, wherever it was echoed. */
function without(value: unknown, token: string, encodedToken: string): unknown {
  const clean = (text: string) => scrubTokenText(text, token, encodedToken);
  if (typeof value === 'string') return clean(value);
  if (Array.isArray(value)) return value.map((v) => without(v, token, encodedToken));
  if (typeof value !== 'object' || value === null) return value;
  return Object.fromEntries(
    Object.entries(value).map(([k, v]) => [clean(k), without(v, token, encodedToken)]),
  );
}

/** `fetch` that alone knows the token. */
function authorised(base: typeof fetch, token: string): typeof fetch {
  const encodedToken = encodeURIComponent(token);
  return async (url, init) => {
    let response: Response;
    try {
      response = await base(url, {
        ...init,
        redirect: 'manual',
        headers: {
          ...(init?.headers as Record<string, string>),
          Authorization: `Bearer ${token}`,
        },
      });
    } catch {
      // A transport error can quote the request's headers.
      throw new Error('The replay request failed');
    }

    let body: string | null = null;
    if (!BODILESS.has(response.status)) {
      let rawText: string;
      try {
        rawText = await readBoundedText(response, MAX_REPLAY_RESPONSE_BYTES);
      } catch (err) {
        const message =
          err instanceof Error
            ? scrubTokenText(err.message, token, encodedToken)
            : 'Replay HTTP response exceeded size limit';
        throw new ReplayRefusalError('MUTATION_REJECTED', message);
      }
      const scrubbedRaw = scrubTokenText(rawText, token, encodedToken);
      let parsed: unknown = null;
      try {
        parsed = JSON.parse(scrubbedRaw) as unknown;
      } catch {
        parsed = null;
      }
      body = JSON.stringify(without(parsed, token, encodedToken));
    }
    return new Response(body, { status: response.status });
  };
}

export function createReplayGateway(
  environments: Readonly<Record<string, GatewayEnvironment>>,
  now: () => number = Date.now,
  auditLogger?: ReplayAuditLogger,
): ReplayGateway {
  const pinned = new Map<string, readonly string[]>();
  for (const [name, environment] of Object.entries(environments)) {
    if (environment.source !== 'sandbox_mock' || /prod|live|stag/i.test(name)) {
      throw new ReplayRefusalError(
        'NON_LOOPBACK_SANDBOX_REFUSED',
        `Environment "${name}" is not a mock sandbox`,
      );
    }
    if (!environment.origins.every((origin) => LOOPBACK_ORIGIN.test(origin))) {
      throw new ReplayRefusalError(
        'NON_LOOPBACK_SANDBOX_REFUSED',
        `Environment "${name}" may pin only loopback address origins`,
      );
    }
    pinned.set(name, Object.freeze([...environment.origins]));
  }
  const originsOf = (name: string): readonly string[] => {
    const origins = pinned.get(name);
    if (origins === undefined) {
      throw new ReplayRefusalError('UNPINNED_HOST', 'No host is pinned for that environment');
    }
    return origins;
  };

  const assertFor = (environment: string, identity: ReplayIdentity) => {
    if (identity.environment !== environment) {
      throw new ReplayRefusalError('IDENTITY_REFUSED', 'That identity is for another environment');
    }
  };

  const emitAudit = (
    environment: string,
    origin: string,
    method: string,
    decision: 'allowed' | 'refused' | 'error',
    startedMs: number,
    statusCode?: number,
    errorCode?: string,
  ): void => {
    if (auditLogger === undefined) return;
    auditLogger.record({
      timestampIso: new Date(now()).toISOString(),
      environment,
      origin,
      method,
      decision,
      durationMs: Math.max(0, now() - startedMs),
      ...(statusCode !== undefined ? { statusCode } : {}),
      ...(errorCode !== undefined ? { errorCode } : {}),
    });
  };

  return {
    describe(environment, identity) {
      if (identity !== undefined) assertFor(environment, identity);
      return {
        environment,
        origins: originsOf(environment),
        ...(identity !== undefined
          ? {
              identityExpiresAt: new Date(identity.expiresAt).toISOString(),
              identityExpired: identity.expiresAt <= now(),
            }
          : {}),
      };
    },
    async replay(environment, input, identity) {
      const startedMs = now();
      const method = input.request.method;
      let parsedOrigin = '[invalid_origin]';
      try {
        const origins = originsOf(environment);
        let url: URL;
        try {
          url = new URL(input.request.url);
          parsedOrigin = url.origin;
        } catch {
          throw new ReplayRefusalError('UNPINNED_HOST', 'Invalid replay URL rejected');
        }
        if (url.username !== '' || url.password !== '' || !origins.includes(url.origin)) {
          throw new ReplayRefusalError('UNPINNED_HOST', 'That host is not pinned for this environment');
        }
        const headers = Object.keys(input.request.headers ?? {});
        if (headers.some((h) => CREDENTIAL_HEADERS.has(h.trim().toLowerCase()))) {
          throw new ReplayRefusalError(
            'IDENTITY_REFUSED',
            'Credentials are given only as an identity',
          );
        }
        let fetchImpl = input.fetchImpl ?? fetch;
        if (identity !== undefined) {
          assertFor(environment, identity);
          const token = tokens.get(identity);
          if (token === undefined || identity.expiresAt <= now()) {
            throw new ReplayRefusalError(
              'IDENTITY_REFUSED',
              'The identity has expired or is unknown',
            );
          }
          fetchImpl = authorised(fetchImpl, token);
        }
        const result = await runReadOnlyReplay({
          ...input,
          fetchImpl,
          // `revealed: true` is left in place so that it is refused.
          request: { ...input.request, revealed: input.request.revealed ?? false },
        });
        emitAudit(environment, parsedOrigin, method, 'allowed', startedMs, result.status);
        return result;
      } catch (err) {
        if (err instanceof ReplayRefusalError) {
          emitAudit(environment, parsedOrigin, method, 'refused', startedMs, undefined, err.code);
        } else {
          emitAudit(environment, parsedOrigin, method, 'error', startedMs, undefined, 'REPLAY_FAILED');
        }
        throw err;
      }
    },
  };
}
