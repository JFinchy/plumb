import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { exportEvidenceBundle, generateStepContract } from '../plumb-cli.js';

function createTempRepo(): { repoDir: string; otlpFile: string; commitSha: string } {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'plumb-cli-det-'));
  const repoDir = path.join(root, 'repo');
  fs.mkdirSync(path.join(repoDir, 'src', 'app', 'api', 'det'), { recursive: true });
  fs.writeFileSync(
    path.join(repoDir, 'package.json'),
    JSON.stringify({ name: 'det-app', private: true }),
  );
  fs.writeFileSync(
    path.join(repoDir, 'src', 'app', 'api', 'det', 'route.ts'),
    'export async function GET(req: { id: string }) {\n  console.log("route.start");\n  return Response.json({ ok: true });\n}\n',
  );
  execFileSync('git', ['-C', repoDir, 'init']);
  execFileSync('git', ['-C', repoDir, 'config', 'user.name', 'Test']);
  execFileSync('git', ['-C', repoDir, 'config', 'user.email', 'test@plumb.local']);
  execFileSync('git', ['-C', repoDir, 'add', '.']);
  execFileSync('git', ['-C', repoDir, 'commit', '-m', 'init']);
  const commitSha = execFileSync('git', ['-C', repoDir, 'rev-parse', 'HEAD'], {
    encoding: 'utf8',
  }).trim();

  const otlpFile = path.join(root, 'trace.json');
  fs.writeFileSync(
    otlpFile,
    JSON.stringify({
      resourceSpans: [
        {
          resource: {
            attributes: [
              { key: 'service.name', value: { stringValue: 'det-app' } },
              { key: 'vcs.commit.sha', value: { stringValue: commitSha } },
            ],
          },
          scopeSpans: [
            {
              spans: [
                {
                  traceId: '11112222333344445555666677778888',
                  spanId: 'aaaa1111bbbb2222',
                  name: 'GET',
                  kind: 2,
                  startTimeUnixNano: '1000',
                  endTimeUnixNano: '2000',
                  attributes: [
                    { key: 'http.method', value: { stringValue: 'GET' } },
                    { key: 'http.route', value: { stringValue: '/api/det' } },
                    { key: 'code.function', value: { stringValue: 'GET' } },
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
  return { repoDir, otlpFile, commitSha };
}

describe('plumb assert & bundle determinism', () => {
  const createdRoots: string[] = [];

  afterEach(() => {
    while (createdRoots.length > 0) {
      fs.rmSync(createdRoots.pop()!, { recursive: true, force: true });
    }
  });

  it('produces byte-identical Golden Step Contracts and Evidence Bundles across repeated runs', async () => {
    const { repoDir, otlpFile } = createTempRepo();
    createdRoots.push(path.dirname(repoDir));

    const c1 = await generateStepContract({ repoPath: repoDir, appId: 'det-app', otlpFile });
    const c2 = await generateStepContract({ repoPath: repoDir, appId: 'det-app', otlpFile });
    expect(c1.canonicalJson).toBe(c2.canonicalJson);

    const b1 = await exportEvidenceBundle({ repoPath: repoDir, appId: 'det-app', otlpFile });
    const b2 = await exportEvidenceBundle({ repoPath: repoDir, appId: 'det-app', otlpFile });
    expect(b1.canonicalJson).toBe(b2.canonicalJson);
    expect(b1.bundle.digest).toBe(b2.bundle.digest);
  });
});
