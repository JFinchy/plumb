import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { canonicalizeJson } from '@plumb/core-model';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  exportEvidenceBundle,
  generateStepContract,
  runPlumbCli,
  verifyEvidenceBundle,
  verifyStepContract,
} from '../plumb-cli.js';

function setupRepoAndOtlp(secretEmail: string) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'plumb-cli-pii-'));
  const repoDir = path.join(root, 'repo');
  fs.mkdirSync(path.join(repoDir, 'src', 'app', 'api', 'orders'), { recursive: true });
  fs.writeFileSync(
    path.join(repoDir, 'package.json'),
    JSON.stringify({ name: 'shop-app', private: true }),
  );
  fs.writeFileSync(
    path.join(repoDir, 'src', 'app', 'api', 'orders', 'route.ts'),
    'export async function GET() {\n  console.log("orders.read");\n  return Response.json({ ok: true });\n}\n',
  );
  execFileSync('git', ['-C', repoDir, 'init']);
  execFileSync('git', ['-C', repoDir, 'config', 'user.name', 'Test']);
  execFileSync('git', ['-C', repoDir, 'config', 'user.email', 'test@plumb.local']);
  execFileSync('git', ['-C', repoDir, 'add', '.']);
  execFileSync('git', ['-C', repoDir, 'commit', '-m', 'init']);
  const commitSha = execFileSync('git', ['-C', repoDir, 'rev-parse', 'HEAD'], {
    encoding: 'utf8',
  }).trim();

  const otlpFile = path.join(root, 'read.json');
  fs.writeFileSync(
    otlpFile,
    JSON.stringify({
      resourceSpans: [
        {
          resource: {
            attributes: [
              { key: 'service.name', value: { stringValue: 'shop-app' } },
              { key: 'vcs.commit.sha', value: { stringValue: commitSha } },
            ],
          },
          scopeSpans: [
            {
              spans: [
                {
                  traceId: 'aaaa1111bbbb2222cccc3333dddd4444',
                  spanId: '1111222233334444',
                  name: 'GET /api/orders',
                  kind: 2,
                  startTimeUnixNano: '1000',
                  endTimeUnixNano: '2000',
                  attributes: [
                    { key: 'http.method', value: { stringValue: 'GET' } },
                    { key: 'http.route', value: { stringValue: '/api/orders' } },
                    { key: 'customer.email', value: { stringValue: secretEmail } },
                  ],
                  status: { code: 1 },
                },
              ],
            },
          ],
        },
      ],
    }),
  );

  const writeOtlp = path.join(root, 'write.json');
  fs.writeFileSync(
    writeOtlp,
    JSON.stringify({
      resourceSpans: [
        {
          resource: {
            attributes: [
              { key: 'service.name', value: { stringValue: 'shop-app' } },
              { key: 'vcs.commit.sha', value: { stringValue: commitSha } },
            ],
          },
          scopeSpans: [
            {
              spans: [
                {
                  traceId: 'bbbb1111bbbb2222cccc3333dddd4444',
                  spanId: '9999222233334444',
                  name: 'GET /api/orders',
                  kind: 2,
                  startTimeUnixNano: '1000',
                  endTimeUnixNano: '2000',
                  attributes: [
                    { key: 'http.method', value: { stringValue: 'GET' } },
                    { key: 'http.route', value: { stringValue: '/api/orders' } },
                    { key: 'db.operation', value: { stringValue: 'INSERT' } },
                  ],
                  status: { code: 1 },
                },
              ],
            },
          ],
        },
      ],
    }),
  );

  return { root, repoDir, otlpFile, writeOtlp };
}

describe('plumb CLI (doctor, init, assert, bundle) Zero-PII & epistemic gates', () => {
  const roots: string[] = [];

  afterEach(() => {
    while (roots.length > 0) fs.rmSync(roots.pop()!, { recursive: true, force: true });
    vi.restoreAllMocks();
  });

  it('doctor prints honest Can\'t tell without traces and init never writes raw secrets', async () => {
    const logs: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((msg) => logs.push(String(msg)));

    expect(await runPlumbCli(['doctor'])).toBe(0);
    expect(logs.join('\n')).toContain("Can't tell");

    logs.length = 0;
    expect(await runPlumbCli(['init', '--dry-run'])).toBe(0);
    const snippet = logs.join('\n');
    expect(snippet).toContain('${PLUMB_MCP_TOKEN}');
    expect(snippet).not.toContain('sk_');
  });

  it('assert catches epistemic downgrades and no_writes violations', async () => {
    const { root, repoDir, otlpFile, writeOtlp } = setupRepoAndOtlp('alice@example.com');
    roots.push(root);

    const { contract, canonicalJson } = await generateStepContract({
      repoPath: repoDir,
      appId: 'shop-app',
      otlpFile,
    });
    expect(canonicalJson).not.toContain('alice@example.com');
    expect(contract.forbiddenSideEffects).toEqual(['no_writes']);

    const pass = await verifyStepContract({
      contract,
      repoPath: repoDir,
      appId: 'shop-app',
      otlpFile,
    });
    expect(pass.ok).toBe(true);

    const writeFail = await verifyStepContract({
      contract,
      repoPath: repoDir,
      appId: 'shop-app',
      otlpFile: writeOtlp,
    });
    expect(writeFail.ok).toBe(false);
    expect(writeFail.failures.some((f) => f.includes('no_writes'))).toBe(true);
  });

  it('bundle strips all PII & HMAC fingerprints and detects tampering via SHA-256', async () => {
    const { root, repoDir, otlpFile } = setupRepoAndOtlp('alice@example.com');
    roots.push(root);

    const { bundle, canonicalJson } = await exportEvidenceBundle({
      repoPath: repoDir,
      appId: 'shop-app',
      otlpFile,
    });
    expect(canonicalJson).not.toContain('alice@example.com');
    expect(canonicalJson).not.toContain('"fingerprint":"hmac');

    expect(verifyEvidenceBundle(bundle).ok).toBe(true);

    const tampered = { ...bundle, commitSha: '0'.repeat(40) };
    const tamperedCheck = verifyEvidenceBundle(tampered);
    expect(tamperedCheck.ok).toBe(false);
    expect(tamperedCheck.errors.some((e) => e.includes('Digest mismatch'))).toBe(true);
  });

  it('refuses to assert anything it cannot tell from the trace', async () => {
    const { root, repoDir, otlpFile } = setupRepoAndOtlp('alice@example.com');
    roots.push(root);
    const request = { repoPath: repoDir, appId: 'shop-app' };
    const noCommit = path.join(root, 'nocommit.json');
    fs.writeFileSync(
      noCommit,
      fs.readFileSync(otlpFile, 'utf8').replace('vcs.commit.sha', 'other.key'),
    );
    await expect(generateStepContract({ ...request, otlpFile: noCommit })).rejects.toThrow(
      /Can't tell which code ran/,
    );

    const unmatched = path.join(root, 'unmatched.json');
    fs.writeFileSync(
      unmatched,
      fs.readFileSync(otlpFile, 'utf8').replaceAll('/api/orders', '/api/nothing'),
    );
    await expect(generateStepContract({ ...request, otlpFile: unmatched })).rejects.toThrow(
      /nothing to assert/,
    );

    const { contract } = await generateStepContract({ ...request, otlpFile });
    await expect(
      verifyStepContract({
        ...request,
        otlpFile,
        contract: { ...contract, requiredEvidencedSteps: [] },
      }),
    ).rejects.toThrow(/Invalid plumb.step-contract/);
  });

  it('rejects a re-hashed bundle whose claims its own trace does not support', async () => {
    const { root, repoDir, otlpFile } = setupRepoAndOtlp('alice@example.com');
    roots.push(root);
    const { bundle } = await exportEvidenceBundle({
      repoPath: repoDir,
      appId: 'shop-app',
      otlpFile,
    });
    const { digest: _digest, ...payload } = bundle;
    const forged = { ...payload, trace: { ...payload.trace, spans: [] } };
    const rehashed = {
      ...forged,
      digest: `sha256:${createHash('sha256').update(canonicalizeJson(forged), 'utf8').digest('hex')}`,
    };
    expect(verifyEvidenceBundle(rehashed)).toEqual({
      ok: false,
      errors: ['Claims do not follow from the bundled trace and code map'],
    });
  });

  it('init --write adds to an existing .mcp.json and never replaces a server', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'plumb-cli-init-'));
    roots.push(root);
    const mcpPath = path.join(root, '.mcp.json');
    fs.writeFileSync(mcpPath, JSON.stringify({ mcpServers: { other: { command: 'keep' } } }));
    vi.spyOn(console, 'log').mockImplementation(() => undefined);

    expect(await runPlumbCli(['init', '--write', '--dir', root])).toBe(0);
    const written = fs.readFileSync(mcpPath, 'utf8');
    expect(JSON.parse(written).mcpServers.other).toEqual({ command: 'keep' });
    expect(JSON.parse(written).mcpServers.plumb.env.PLUMB_MCP_TOKEN).toBe('${PLUMB_MCP_TOKEN}');

    await expect(runPlumbCli(['init', '--write', '--dir', root])).rejects.toThrow(/already has/);
    expect(fs.readFileSync(mcpPath, 'utf8')).toBe(written);
  });
});
