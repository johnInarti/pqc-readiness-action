#!/usr/bin/env node
/**
 * Regenerates the frozen v1.3.0 outputs that test/suite.mjs compares against.
 *
 * v1.4.0 adds national profiles behind an opt-in input. The promise is that WITHOUT `profile`
 * nothing changes, and a promise like that is only worth what its test is worth. So the outputs of
 * the v1.3.0 scanner itself (commit 3909a6c, taken from git, not re-typed) are frozen here, and the
 * suite runs the current scanner on the same fixtures and requires the same bytes, after
 * normalising only what differs by design: the CBOM serial UUID, timestamps, the random step-output
 * delimiters, and the tool version string.
 *
 * Usage (needs a full git clone): node test/golden/make.mjs
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.join(HERE, '..', '..');
const OUT = path.join(HERE, 'v1.3.0');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-golden-'));
const old = path.join(tmp, 'scan-v1.3.0.mjs');
fs.writeFileSync(old, execFileSync('git', ['-C', REPO, 'show', '3909a6c:scan.mjs']));

export const CASES = ['vulnerable', 'resistant', 'profiles-demo'];

fs.rmSync(OUT, { recursive: true, force: true });
for (const c of CASES) {
  const work = path.join(tmp, c);
  fs.cpSync(path.join(REPO, 'test', 'fixtures', c), path.join(work, 'src'), { recursive: true });
  const go = path.join(work, 'gh-output.txt');
  const sum = path.join(work, 'summary.md');
  const r = spawnSync(process.execPath, [old, '--path=src', '--output=cbom.json', '--sarif=pqc.sarif',
    '--report=report.md', '--badge=badge.json', '--baseline=baseline.json', '--write-baseline=true'], {
    cwd: work, encoding: 'utf8',
    env: { ...process.env, GITHUB_OUTPUT: go, GITHUB_STEP_SUMMARY: sum, GITHUB_ACTIONS: '', GITHUB_WORKSPACE: '' },
  });
  if (r.status !== 0) throw new Error(`${c}: v1.3.0 exited ${r.status}\n${r.stderr}`);
  const dest = path.join(OUT, c);
  fs.mkdirSync(dest, { recursive: true });
  fs.writeFileSync(path.join(dest, 'stdout.txt'), r.stdout);
  for (const f of ['cbom.json', 'pqc.sarif', 'report.md', 'badge.json', 'baseline.json', 'gh-output.txt', 'summary.md']) {
    fs.copyFileSync(path.join(work, f), path.join(dest, f));
  }
  console.log(`froze ${c}`);
}
fs.rmSync(tmp, { recursive: true, force: true });
