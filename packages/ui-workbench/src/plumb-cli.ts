#!/usr/bin/env node
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createGoAdapter } from '@plumb/adapter-go';
import { createOtlpFileAdapter } from '@plumb/adapter-otlp-file';
import { classifyReplayability } from '@plumb/adapter-request-history';
import { createTauriRustAdapter } from '@plumb/adapter-tauri-rust';
import { createTypeScriptAdapter } from '@plumb/adapter-typescript';
import {
  canonicalizeJson,
  validateCodeMap,
  validateStepModel,
  type CodeMap,
  type EvidenceItem,
  type MaskedField,
  type NormalizedTrace,
  type StepModel,
  type TelemetryLog,
  type TelemetrySpan,
  type Verdict,
} from '@plumb/core-model';
import { stepThrough, verdict } from '@plumb/evidence-engine';
import { buildCodeMap, type LanguageAdapter } from '@plumb/map-builder';
import { createSessionMasker, DEFAULT_SAFE_ALLOWLIST } from '@plumb/masker';
import { runCli } from './cli.js';
import { validateTelemetryBaseUrl } from './server.js';

export const STEP_CONTRACT_FORMAT = 'plumb.step-contract' as const;
export const EVIDENCE_BUNDLE_FORMAT = 'plumb.evidence-bundle' as const;

const SAFE_ALLOWLIST_SET = new Set(
  DEFAULT_SAFE_ALLOWLIST.map((k) => k.trim().toLowerCase()),
);
const LOOPBACK_URL_HOST_RE = /^(?:127\.0\.0\.1|localhost|\[::1\])$/i;
const MASKED_DISPLAY_VALUES = new Set(['[masked]', '[pre-redacted]', '']);

export interface StepContractRequiredStep {
  readonly nodeId: string;
  readonly kind: string;
  readonly symbol: string;
  readonly file: string;
  readonly line: number;
}

export interface StepContract {
  readonly format: typeof STEP_CONTRACT_FORMAT;
  readonly version: 1;
  readonly appId: string;
  readonly commitSha: string;
  readonly entryPointId: string;
  readonly requiredEvidencedSteps: readonly StepContractRequiredStep[];
  readonly forbiddenSideEffects: readonly ('no_writes')[];
  readonly maxCantTellSteps: number;
}

export interface StepContractVerificationResult {
  readonly ok: boolean;
  readonly failures: readonly string[];
  readonly commitSha: string;
  readonly entryPointId: string;
  /** Absent when verification stopped before reading any code. */
  readonly cantTellSteps?: number;
}

export interface EvidenceBundlePayload {
  readonly format: typeof EVIDENCE_BUNDLE_FORMAT;
  readonly version: 1;
  readonly appId: string;
  readonly commitSha: string;
  readonly entryPointId: string;
  readonly trace: NormalizedTrace;
  readonly codeMap: CodeMap;
  readonly stepModel: StepModel;
  readonly verdict: Verdict;
}

export interface EvidenceBundleFile extends EvidenceBundlePayload {
  readonly digest: string;
}

function assertNotInDotGitDir(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  if (resolved.split(path.sep).includes('.git')) {
    throw new Error('Refused: output path cannot lie inside a .git directory');
  }
  return resolved;
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sha256Digest(canonicalText: string): string {
  return `sha256:${createHash('sha256').update(canonicalText, 'utf8').digest('hex')}`;
}

function isFieldZeroPii(field: MaskedField): boolean {
  if (field.fingerprint !== undefined) return false;
  if (field.state === 'allowed') {
    const k = field.key.trim().toLowerCase();
    const isCommit =
      (k === 'commit.sha' || k === 'vcs.commit.sha') &&
      /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(field.display);
    return SAFE_ALLOWLIST_SET.has(k) || isCommit;
  }
  if (field.state === 'masked') {
    return MASKED_DISPLAY_VALUES.has(field.display.trim().toLowerCase());
  }
  if (field.state === 'absent') {
    return field.display.trim() === '';
  }
  return false;
}

function stripFingerprintFromField(field: MaskedField): MaskedField {
  const normalizedKey = field.key.trim().toLowerCase();
  const isCommit =
    (normalizedKey === 'commit.sha' || normalizedKey === 'vcs.commit.sha') &&
    /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(field.display);
  if (
    field.state === 'allowed' &&
    (SAFE_ALLOWLIST_SET.has(normalizedKey) || isCommit)
  ) {
    return { key: field.key, state: 'allowed', display: field.display };
  }
  if (field.state === 'absent') {
    return { key: field.key, state: 'absent', display: '' };
  }
  return { key: field.key, state: 'masked', display: '[masked]' };
}

function stripFingerprintsTrace(trace: NormalizedTrace): NormalizedTrace {
  const cleanSpan = (s: TelemetrySpan): TelemetrySpan => ({
    ...s,
    attributes: s.attributes.map(stripFingerprintFromField),
  });
  const cleanLog = (l: TelemetryLog): TelemetryLog => ({
    ...l,
    body: stripFingerprintFromField(l.body),
    attributes: l.attributes.map(stripFingerprintFromField),
  });
  return {
    ...trace,
    payloadMeta: { ...trace.payloadMeta, revealed: false },
    spans: trace.spans.map(cleanSpan),
    logs: trace.logs.map(cleanLog),
  };
}

function stripFingerprintsStepModel(model: StepModel): StepModel {
  const cleanEv = (ev: EvidenceItem): EvidenceItem => ({
    ...ev,
    matchedFields: ev.matchedFields.map(stripFingerprintFromField),
  });
  return {
    ...model,
    steps: model.steps.map((s) => ({
      ...s,
      evidence: s.evidence.map(cleanEv),
    })),
    dataTimeline: model.dataTimeline.map((tl) => ({
      ...tl,
      hops: tl.hops.map((h) => ({
        ...h,
        fingerprint: null,
        maskedValue: stripFingerprintFromField(h.maskedValue),
      })),
    })),
  };
}

function defaultAdapters(): readonly LanguageAdapter[] {
  return [
    createTypeScriptAdapter(),
    createTauriRustAdapter(),
    createGoAdapter(),
  ];
}

type CommittedTrace = NormalizedTrace & { readonly commitSha: string };

interface EvaluationInput {
  readonly repoPath: string;
  readonly ref?: string;
  readonly appId?: string;
  readonly entryPointId?: string;
  readonly otlpFile: string;
  readonly traceId?: string;
}

/** The one trace asked for, refused unless it names the commit it ran. */
async function loadCommittedTrace(input: EvaluationInput): Promise<CommittedTrace> {
  const masker = createSessionMasker();
  const loaded = await createOtlpFileAdapter({ masker }).loadFile(
    path.resolve(input.otlpFile),
  );
  if (loaded.traces.length === 0) {
    throw new Error(`No traces found in OTLP file: ${input.otlpFile}`);
  }
  if (input.traceId === undefined && loaded.traces.length > 1) {
    throw new Error(
      `OTLP file holds ${String(loaded.traces.length)} traces; choose one with --trace <id>`,
    );
  }
  const trace =
    input.traceId !== undefined
      ? loaded.traces.find(
          (t) => t.traceId.toLowerCase() === input.traceId!.toLowerCase(),
        )
      : loaded.traces[0];
  if (trace === undefined) {
    throw new Error(`Requested traceId "${input.traceId ?? ''}" not found in OTLP file`);
  }
  if (trace.commitSha === undefined) {
    throw new Error(
      "Can't tell which code ran: the trace states no single commit.sha/vcs.commit.sha",
    );
  }
  return { ...trace, commitSha: trace.commitSha };
}

async function buildMapForTrace(
  input: EvaluationInput,
  trace: CommittedTrace,
): Promise<CodeMap> {
  const resolvedRepo = path.resolve(input.repoPath);
  const { map } = await buildCodeMap({
    repoPath: resolvedRepo,
    ref: input.ref ?? trace.commitSha,
    appId: input.appId ?? (path.basename(resolvedRepo) || 'app'),
    adapters: defaultAdapters(),
  });
  if (map.manifest.commitSha !== trace.commitSha) {
    throw new Error(
      `Commit SHA mismatch: the trace ran ${trace.commitSha}, --ref is ${map.manifest.commitSha}`,
    );
  }
  return map;
}

function deriveSteps(
  trace: NormalizedTrace,
  codeMap: CodeMap,
  entryPointId: string | undefined,
): StepModel {
  return stepThrough({
    trace,
    logs: trace.logs,
    map: codeMap,
    manifest: codeMap.manifest,
    ...(entryPointId !== undefined ? { entryPointId } : {}),
  });
}

function deriveVerdict(trace: NormalizedTrace, codeMap: CodeMap): Verdict {
  return verdict({
    traceId: trace.traceId,
    trace,
    map: codeMap,
    logs: trace.logs,
    logsIncomplete: false,
  });
}

/** Generate a deterministic Golden Step Contract from repo + OTLP capture. */
export async function generateStepContract(input: {
  readonly repoPath: string;
  readonly ref?: string;
  readonly appId?: string;
  readonly entryPointId?: string;
  readonly otlpFile: string;
  readonly traceId?: string;
}): Promise<{ readonly contract: StepContract; readonly canonicalJson: string }> {
  const trace = await loadCommittedTrace(input);
  const codeMap = await buildMapForTrace(input, trace);
  const stepModel = deriveSteps(trace, codeMap, input.entryPointId);
  const requiredEvidencedSteps: StepContractRequiredStep[] = stepModel.steps
    .filter((s) => s.certainty === 'Evidenced')
    .map((s) => ({
      nodeId: s.nodeId,
      kind: s.kind,
      symbol: s.symbol,
      file: s.location.file,
      line: s.location.line,
    }))
    .sort(
      (a, b) =>
        compareAscii(a.file, b.file) ||
        a.line - b.line ||
        compareAscii(a.nodeId, b.nodeId),
    );

  if (requiredEvidencedSteps.length === 0) {
    throw new Error(
      "Can't tell: this trace evidences no step, so there is nothing to assert",
    );
  }

  const replayVerdict = classifyReplayability(trace);
  const contract: StepContract = {
    format: STEP_CONTRACT_FORMAT,
    version: 1,
    appId: codeMap.manifest.appId,
    commitSha: codeMap.manifest.commitSha,
    entryPointId: stepModel.entryPointId,
    requiredEvidencedSteps,
    forbiddenSideEffects: replayVerdict === 'read_only' ? ['no_writes'] : [],
    maxCantTellSteps: stepModel.certaintySummary.cantTell,
  };

  return {
    contract,
    canonicalJson: canonicalizeJson(contract, { pretty: true }),
  };
}

/** Refuse anything that is not a complete contract: a partial one asserts nothing. */
function parseStepContract(raw: unknown): StepContract {
  const c = (raw ?? {}) as Partial<StepContract>;
  if (
    c.format !== STEP_CONTRACT_FORMAT ||
    c.version !== 1 ||
    typeof c.appId !== 'string' ||
    typeof c.commitSha !== 'string' ||
    typeof c.entryPointId !== 'string' ||
    !Array.isArray(c.requiredEvidencedSteps) ||
    c.requiredEvidencedSteps.length === 0 ||
    !c.requiredEvidencedSteps.every((s) => typeof s?.nodeId === 'string') ||
    !Array.isArray(c.forbiddenSideEffects) ||
    !c.forbiddenSideEffects.every((e) => e === 'no_writes') ||
    !Number.isInteger(c.maxCantTellSteps)
  ) {
    throw new Error(`Invalid ${STEP_CONTRACT_FORMAT} file`);
  }
  return c as StepContract;
}

/**
 * Verify a repo + OTLP capture against a Golden Step Contract. A contract pins one
 * commit: its node ids are positions in that commit's code.
 */
export async function verifyStepContract(input: {
  readonly contract: StepContract;
  readonly repoPath: string;
  readonly ref?: string;
  readonly appId?: string;
  readonly otlpFile: string;
  readonly traceId?: string;
}): Promise<StepContractVerificationResult> {
  const contract = parseStepContract(input.contract);
  const request: EvaluationInput = { ...input, appId: input.appId ?? contract.appId };
  const trace = await loadCommittedTrace(request);
  if (trace.commitSha !== contract.commitSha) {
    return {
      ok: false,
      failures: [
        `Commit SHA mismatch: contract pins ${contract.commitSha}, the trace ran ${trace.commitSha}`,
      ],
      commitSha: trace.commitSha,
      entryPointId: contract.entryPointId,
    };
  }
  const codeMap = await buildMapForTrace(request, trace);
  const stepModel = deriveSteps(trace, codeMap, contract.entryPointId);
  const failures: string[] = [];

  for (const reqStep of contract.requiredEvidencedSteps) {
    const actual = stepModel.steps.find((s) => s.nodeId === reqStep.nodeId);
    if (actual === undefined) {
      failures.push(
        `Missing required step ${reqStep.nodeId} (${reqStep.file}:${String(reqStep.line)})`,
      );
      continue;
    }
    if (actual.certainty !== 'Evidenced') {
      failures.push(
        `Step ${reqStep.nodeId} downgraded from Evidenced to ${actual.certainty}`,
      );
    }
  }

  if (contract.forbiddenSideEffects.includes('no_writes')) {
    const replayState = classifyReplayability(trace);
    if (replayState !== 'read_only') {
      failures.push(
        `no_writes contract violated: recorded replayability evaluated to "${replayState}"`,
      );
    }
  }

  if (stepModel.certaintySummary.cantTell > contract.maxCantTellSteps) {
    failures.push(
      `Can't tell step count ${String(stepModel.certaintySummary.cantTell)} exceeds contract max ${String(contract.maxCantTellSteps)}`,
    );
  }

  return {
    ok: failures.length === 0,
    failures,
    commitSha: codeMap.manifest.commitSha,
    entryPointId: stepModel.entryPointId,
    cantTellSteps: stepModel.certaintySummary.cantTell,
  };
}

/** Export a deterministic, zero-PII, zero-fingerprint portable `.plumb.json` bundle. */
export async function exportEvidenceBundle(input: {
  readonly repoPath: string;
  readonly ref?: string;
  readonly appId?: string;
  readonly entryPointId?: string;
  readonly otlpFile: string;
  readonly traceId?: string;
}): Promise<{ readonly bundle: EvidenceBundleFile; readonly canonicalJson: string }> {
  const loaded = await loadCommittedTrace(input);
  if (loaded.payloadMeta.revealed !== false) {
    throw new Error('Refused: cannot export bundle from revealed telemetry');
  }
  const codeMap = await buildMapForTrace(input, loaded);
  const trace = stripFingerprintsTrace(loaded);
  // Named explicitly on the second pass, exactly as verification derives it.
  const entryPointId =
    input.entryPointId ?? deriveSteps(trace, codeMap, undefined).entryPointId;
  const stepModel = deriveSteps(trace, codeMap, entryPointId);

  const payload: EvidenceBundlePayload = {
    format: EVIDENCE_BUNDLE_FORMAT,
    version: 1,
    appId: codeMap.manifest.appId,
    commitSha: codeMap.manifest.commitSha,
    entryPointId: stepModel.entryPointId,
    trace,
    codeMap,
    stepModel: stripFingerprintsStepModel(stepModel),
    verdict: deriveVerdict(trace, codeMap),
  };

  const digest = sha256Digest(canonicalizeJson(payload));
  const bundle: EvidenceBundleFile = {
    ...payload,
    digest,
  };
  return {
    bundle,
    canonicalJson: canonicalizeJson(bundle, { pretty: true }),
  };
}

/**
 * Offline check that a `.plumb.json` bundle is intact, masked, and claims only what
 * its own trace and code map derive. It is unsigned: it does not prove who made it.
 */
export function verifyEvidenceBundle(raw: unknown): {
  readonly ok: boolean;
  readonly errors: readonly string[];
} {
  const errors: string[] = [];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Bundle must be a JSON object'] };
  }
  const obj = raw as Record<string, unknown>;
  if (obj['format'] !== EVIDENCE_BUNDLE_FORMAT || obj['version'] !== 1) {
    errors.push('Invalid bundle format or version');
  }
  if (typeof obj['digest'] !== 'string') {
    errors.push('Bundle missing digest');
    return { ok: false, errors };
  }

  const { digest, ...payload } = obj as unknown as EvidenceBundleFile;
  const expectedDigest = sha256Digest(canonicalizeJson(payload));
  if (digest !== expectedDigest) {
    errors.push(`Digest mismatch: expected ${expectedDigest}, got ${digest}`);
  }

  const mapCheck = validateCodeMap(payload.codeMap);
  if (!mapCheck.ok) {
    errors.push(`Invalid CodeMap: ${mapCheck.errors[0]?.message ?? 'schema error'}`);
  }
  const stepCheck = validateStepModel(payload.stepModel);
  if (!stepCheck.ok) {
    errors.push(`Invalid StepModel: ${stepCheck.errors[0]?.message ?? 'schema error'}`);
  }

  if (payload.trace?.payloadMeta?.revealed !== false) {
    errors.push('Zero-PII refusal: trace payloadMeta.revealed must be false');
  }
  for (const span of payload.trace?.spans ?? []) {
    if (!span.attributes.every(isFieldZeroPii)) {
      errors.push(`Zero-PII violation on span "${span.spanId}" attribute`);
    }
  }
  for (const log of payload.trace?.logs ?? []) {
    if (!isFieldZeroPii(log.body) || !log.attributes.every(isFieldZeroPii)) {
      errors.push(`Zero-PII violation on log "${log.logId}"`);
    }
  }
  for (const step of payload.stepModel?.steps ?? []) {
    for (const ev of step.evidence) {
      if (!ev.matchedFields.every(isFieldZeroPii)) {
        errors.push(`Zero-PII violation on step "${step.stepId}" evidence`);
      }
    }
  }
  for (const tl of payload.stepModel?.dataTimeline ?? []) {
    for (const hop of tl.hops) {
      if (hop.fingerprint !== null || !isFieldZeroPii(hop.maskedValue)) {
        errors.push(`Zero-PII violation on dataTimeline "${tl.key}"`);
      }
    }
  }

  if (errors.length === 0) {
    try {
      const derived = stripFingerprintsStepModel(
        deriveSteps(payload.trace, payload.codeMap, payload.entryPointId),
      );
      if (
        payload.commitSha !== payload.codeMap.manifest.commitSha ||
        payload.commitSha !== payload.trace.commitSha ||
        canonicalizeJson(derived) !== canonicalizeJson(payload.stepModel) ||
        canonicalizeJson(deriveVerdict(payload.trace, payload.codeMap)) !==
          canonicalizeJson(payload.verdict)
      ) {
        errors.push('Claims do not follow from the bundled trace and code map');
      }
    } catch {
      errors.push('Claims cannot be re-derived from the bundled trace and code map');
    }
  }

  return { ok: errors.length === 0, errors };
}

function mcpCliPath(): string {
  return path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    '../../mcp-server/dist/cli.js',
  );
}

function mcpServerEntry(repoRoot: string): Record<string, unknown> {
  return {
    command: 'node',
    args: [mcpCliPath(), '--allowed-repo-root', repoRoot],
    env: { PLUMB_MCP_TOKEN: '${PLUMB_MCP_TOKEN}' },
  };
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The existing config with Plumb added, or a refusal. Nothing is replaced. */
function mergeMcpConfig(mcpPath: string, repoRoot: string): string {
  let config: unknown = {};
  if (fs.existsSync(mcpPath)) {
    try {
      config = JSON.parse(fs.readFileSync(mcpPath, 'utf8')) as unknown;
    } catch {
      throw new Error(`Refused: ${mcpPath} is not valid JSON; it was not changed`);
    }
  }
  const servers = isJsonObject(config) ? (config['mcpServers'] ?? {}) : undefined;
  if (!isJsonObject(config) || !isJsonObject(servers)) {
    throw new Error(`Refused: ${mcpPath} has an unexpected shape; it was not changed`);
  }
  if (servers['plumb'] !== undefined) {
    throw new Error(`Refused: ${mcpPath} already has a "plumb" server; it was not changed`);
  }
  return JSON.stringify(
    { ...config, mcpServers: { ...servers, plumb: mcpServerEntry(repoRoot) } },
    null,
    2,
  );
}

async function checkLoopbackEndpoint(rawUrl: string): Promise<{
  readonly url: string;
  readonly reachable: boolean;
  readonly status?: number;
}> {
  const parsed = new URL(rawUrl);
  if (!LOOPBACK_URL_HOST_RE.test(parsed.hostname)) {
    throw new Error(`plumb doctor checks loopback URLs only (got ${parsed.hostname})`);
  }
  try {
    const res = await fetch(rawUrl, {
      method: 'GET',
      signal: AbortSignal.timeout(2000),
    });
    await res.body?.cancel?.().catch(() => undefined);
    return { url: parsed.origin, reachable: true, status: res.status };
  } catch {
    return { url: parsed.origin, reachable: false };
  }
}

function takeOptValue(argv: readonly string[], index: number, flag: string): string {
  const val = argv[index + 1];
  if (val === undefined || val.startsWith('-')) {
    throw new Error(`Missing value for ${flag}`);
  }
  return val;
}

async function runDoctor(argv: readonly string[]): Promise<void> {
  let repoPath: string | undefined;
  let ref = 'HEAD';
  let otlpFile: string | undefined;
  const endpoints: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!;
    if (a === '--repo') {
      repoPath = takeOptValue(argv, i, a);
      i += 1;
    } else if (a === '--ref') {
      ref = takeOptValue(argv, i, a);
      i += 1;
    } else if (a === '--otlp') {
      otlpFile = takeOptValue(argv, i, a);
      i += 1;
    } else if (a === '--tempo' || a === '--loki' || a === '--jaeger') {
      endpoints.push(validateTelemetryBaseUrl(takeOptValue(argv, i, a), a));
      i += 1;
    } else if (a === '--otlp-port') {
      const p = Number(takeOptValue(argv, i, a));
      i += 1;
      endpoints.push(`http://127.0.0.1:${String(p)}/v1/traces`);
    } else {
      throw new Error(`Unknown plumb doctor argument: ${a}`);
    }
  }

  const nodeMajor = Number(process.versions.node.split('.')[0]);
  console.log(`Node: v${process.versions.node} (${nodeMajor >= 22 ? 'ok' : 'upgrade to >=22'})`);

  try {
    const gitVer = execFileSync('git', ['--version'], { encoding: 'utf8' }).trim();
    console.log(`Git: ${gitVer} (ok)`);
  } catch {
    console.log('Git: missing (required for read-only git archive/log)');
  }

  let repoSha: string | undefined;
  if (repoPath !== undefined) {
    const resolved = path.resolve(repoPath);
    repoSha = execFileSync(
      'git',
      ['-C', resolved, 'rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`],
      { encoding: 'utf8' },
    ).trim();
    console.log(`Repo (${path.basename(resolved)} @ ${ref}): commit ${repoSha.slice(0, 7)} (ok, read-only)`);
  }

  for (const ep of endpoints) {
    const probe = await checkLoopbackEndpoint(ep);
    console.log(
      `Endpoint ${probe.url}: ${probe.reachable ? `reachable (HTTP ${String(probe.status)})` : 'unreachable'}`,
    );
  }

  if (otlpFile === undefined) {
    console.log("Telemetry parity: Can't tell — no traces observed yet (pass --otlp <file> to check commit.sha alignment).");
    return;
  }

  const loaded = await createOtlpFileAdapter({
    masker: createSessionMasker(),
  }).loadFile(path.resolve(otlpFile));
  if (loaded.traces.length === 0) {
    console.log("Telemetry parity: Can't tell — 0 traces found in capture.");
    return;
  }
  const withCommit = loaded.traces.filter((t) => t.commitSha !== undefined).length;
  console.log(
    `OTLP capture: ${String(loaded.traces.length)} trace(s), ${String(withCommit)} carrying vcs.commit.sha/commit.sha`,
  );
  if (repoSha !== undefined) {
    const matched = loaded.traces.filter((t) => t.commitSha === repoSha).length;
    console.log(
      `Commit parity (${repoSha.slice(0, 7)}): ${String(matched)}/${String(loaded.traces.length)} trace(s) match`,
    );
  }
}

function runInit(argv: readonly string[]): void {
  let dir = '.';
  let write = false;

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!;
    if (a === '--dir') {
      dir = takeOptValue(argv, i, a);
      i += 1;
    } else if (a === '--write') {
      write = true;
    } else if (a === '--dry-run') {
      write = false;
    } else {
      throw new Error(`Unknown plumb init argument: ${a}`);
    }
  }

  const targetDir = assertNotInDotGitDir(dir);
  if (!write) {
    const snippet = JSON.stringify(
      { mcpServers: { plumb: mcpServerEntry(targetDir) } },
      null,
      2,
    );
    console.log(`# Dry-run: set PLUMB_MCP_TOKEN in your environment (never commit secrets)\n${snippet}`);
    return;
  }

  const mcpPath = path.join(targetDir, '.mcp.json');
  const merged = mergeMcpConfig(mcpPath, targetDir);
  fs.mkdirSync(targetDir, { recursive: true });
  fs.writeFileSync(mcpPath, `${merged}\n`, { encoding: 'utf8', mode: 0o600 });

  const skillSrc = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    '../../../skills/plumb/SKILL.md',
  );
  const destSkill = path.join(targetDir, '.claude', 'skills', 'plumb', 'SKILL.md');
  if (fs.existsSync(skillSrc) && !fs.existsSync(destSkill)) {
    fs.mkdirSync(path.dirname(destSkill), { recursive: true });
    fs.copyFileSync(skillSrc, destSkill);
  }
  console.log(`Wrote ${mcpPath} (uses \${PLUMB_MCP_TOKEN})`);
}

async function runAssert(argv: readonly string[]): Promise<number> {
  let generate = false;
  let contractPath: string | undefined;
  let otlpFile: string | undefined;
  let repoPath: string | undefined;
  let ref: string | undefined;
  let appId: string | undefined;
  let entryPointId: string | undefined;
  let traceId: string | undefined;
  let outPath: string | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]!;
    if (a === '--generate') {
      generate = true;
    } else if (a === '--contract') {
      contractPath = takeOptValue(argv, i, a);
      i += 1;
    } else if (a === '--otlp') {
      otlpFile = takeOptValue(argv, i, a);
      i += 1;
    } else if (a === '--repo') {
      repoPath = takeOptValue(argv, i, a);
      i += 1;
    } else if (a === '--ref') {
      ref = takeOptValue(argv, i, a);
      i += 1;
    } else if (a === '--app') {
      appId = takeOptValue(argv, i, a);
      i += 1;
    } else if (a === '--entry') {
      entryPointId = takeOptValue(argv, i, a);
      i += 1;
    } else if (a === '--trace') {
      traceId = takeOptValue(argv, i, a);
      i += 1;
    } else if (a === '--out') {
      outPath = takeOptValue(argv, i, a);
      i += 1;
    } else {
      throw new Error(`Unknown plumb assert argument: ${a}`);
    }
  }

  if (otlpFile === undefined || repoPath === undefined) {
    throw new Error('plumb assert requires --otlp <file> and --repo <path>');
  }

  if (generate) {
    if (outPath === undefined) {
      throw new Error('plumb assert --generate requires --out <contract.json>');
    }
    const { canonicalJson } = await generateStepContract({
      repoPath,
      ...(ref !== undefined ? { ref } : {}),
      ...(appId !== undefined ? { appId } : {}),
      ...(entryPointId !== undefined ? { entryPointId } : {}),
      otlpFile,
      ...(traceId !== undefined ? { traceId } : {}),
    });
    const safeOut = assertNotInDotGitDir(outPath);
    fs.mkdirSync(path.dirname(safeOut), { recursive: true });
    fs.writeFileSync(safeOut, canonicalJson, { encoding: 'utf8', mode: 0o600 });
    console.log(`Generated Golden Step Contract at ${safeOut}`);
    return 0;
  }

  if (contractPath === undefined) {
    throw new Error('plumb assert requires either --generate or --contract <file>');
  }
  const parsed = parseStepContract(
    JSON.parse(fs.readFileSync(path.resolve(contractPath), 'utf8')) as unknown,
  );
  const result = await verifyStepContract({
    contract: parsed,
    repoPath,
    ...(ref !== undefined ? { ref } : {}),
    ...(appId !== undefined ? { appId } : {}),
    otlpFile,
    ...(traceId !== undefined ? { traceId } : {}),
  });
  if (!result.ok) {
    console.error(`Step Contract FAILED:\n- ${result.failures.join('\n- ')}`);
    return 1;
  }
  console.log(
    `Step Contract PASSED (${result.entryPointId} @ ${result.commitSha.slice(0, 7)})`,
  );
  return 0;
}

async function runBundle(argv: readonly string[]): Promise<number> {
  const sub = argv[0];
  const rest = argv.slice(1);
  if (sub === 'verify') {
    const file = rest[0];
    if (file === undefined) {
      throw new Error('Usage: plumb bundle verify <file.plumb.json>');
    }
    const parsed = JSON.parse(fs.readFileSync(path.resolve(file), 'utf8')) as unknown;
    const res = verifyEvidenceBundle(parsed);
    if (!res.ok) {
      console.error(`Bundle verification FAILED:\n- ${res.errors.join('\n- ')}`);
      return 1;
    }
    console.log(
      `Bundle verified OK (masked, digest intact, claims re-derived; unsigned): ${file}`,
    );
    return 0;
  }

  if (sub !== 'export') {
    throw new Error('Usage: plumb bundle <export|verify> ...');
  }

  let otlpFile: string | undefined;
  let repoPath: string | undefined;
  let ref: string | undefined;
  let appId: string | undefined;
  let entryPointId: string | undefined;
  let traceId: string | undefined;
  let outPath: string | undefined;

  for (let i = 0; i < rest.length; i += 1) {
    const a = rest[i]!;
    if (a === '--otlp') {
      otlpFile = takeOptValue(rest, i, a);
      i += 1;
    } else if (a === '--repo') {
      repoPath = takeOptValue(rest, i, a);
      i += 1;
    } else if (a === '--ref') {
      ref = takeOptValue(rest, i, a);
      i += 1;
    } else if (a === '--app') {
      appId = takeOptValue(rest, i, a);
      i += 1;
    } else if (a === '--entry') {
      entryPointId = takeOptValue(rest, i, a);
      i += 1;
    } else if (a === '--trace') {
      traceId = takeOptValue(rest, i, a);
      i += 1;
    } else if (a === '--out') {
      outPath = takeOptValue(rest, i, a);
      i += 1;
    } else {
      throw new Error(`Unknown plumb bundle export argument: ${a}`);
    }
  }

  if (otlpFile === undefined || repoPath === undefined || outPath === undefined) {
    throw new Error(
      'plumb bundle export requires --otlp <file>, --repo <path>, and --out <file.plumb.json>',
    );
  }
  const { canonicalJson } = await exportEvidenceBundle({
    repoPath,
    ...(ref !== undefined ? { ref } : {}),
    ...(appId !== undefined ? { appId } : {}),
    ...(entryPointId !== undefined ? { entryPointId } : {}),
    otlpFile,
    ...(traceId !== undefined ? { traceId } : {}),
  });
  const safeOut = assertNotInDotGitDir(outPath);
  fs.mkdirSync(path.dirname(safeOut), { recursive: true });
  fs.writeFileSync(safeOut, canonicalJson, { encoding: 'utf8', mode: 0o600 });
  console.log(`Exported zero-PII evidence bundle to ${safeOut}`);
  return 0;
}

function printPlumbHelp(): void {
  console.log(
    [
      'Plumb — Execution Intelligence CLI',
      '',
      'Usage: plumb <command> [options]',
      '',
      'Commands:',
      '  ui [args]      Launch local loopback workbench (+ optional --otlp-listen <port>)',
      '  mcp [args]     Launch zero-PII MCP server',
      '  doctor [args]  Check Node, git archive/log, loopback OTel endpoints & commit parity',
      '  init [args]    Print (or --write) a .mcp.json entry that reads PLUMB_MCP_TOKEN, plus SKILL.md',
      '  assert [args]  Generate (--generate) or verify (--contract) Golden Step Contracts',
      '  bundle <subcmd>  Export or verify portable zero-PII .plumb.json evidence bundles',
    ].join('\n'),
  );
}

/** Unified entrypoint for the `plumb` CLI. */
export async function runPlumbCli(argv: readonly string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  if (cmd === undefined || cmd === '--help' || cmd === '-h') {
    printPlumbHelp();
    return 0;
  }
  if (cmd === 'ui') {
    await runCli(rest);
    return 0;
  }
  if (cmd === 'mcp') {
    return await new Promise<number>((resolve, reject) => {
      const child = spawn(process.execPath, [mcpCliPath(), ...rest], {
        stdio: 'inherit',
      });
      child.on('error', reject);
      child.on('close', (code) => resolve(code ?? 1));
    });
  }
  if (cmd === 'doctor') {
    await runDoctor(rest);
    return 0;
  }
  if (cmd === 'init') {
    runInit(rest);
    return 0;
  }
  if (cmd === 'assert') {
    return await runAssert(rest);
  }
  if (cmd === 'bundle') {
    return await runBundle(rest);
  }
  throw new Error(`Unknown plumb command "${cmd}". Run "plumb --help".`);
}

const entryArg = process.argv[1];
if (
  entryArg !== undefined &&
  // An installed bin is a symlink; import.meta.url is the file it points to.
  import.meta.url === pathToFileURL(fs.realpathSync(entryArg)).href
) {
  void runPlumbCli(process.argv.slice(2))
    .then((code) => {
      if (code !== 0) process.exit(code);
    })
    .catch((err: unknown) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exit(1);
    });
}
