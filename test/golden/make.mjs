#!/usr/bin/env node
/**
 * Regenerates the frozen outputs that test/suite.mjs compares against.
 *
 * v1.4.0 added national profiles behind an opt-in input, v1.5.0 adds the deprecation calendar and
 * the advisory map behind two more. The promise each time is that WITHOUT the new input nothing
 * changes, and a promise like that is only worth what its test is worth. So the outputs of the
 * released scanner itself (taken from git at the release commit, not re-typed) are frozen here,
 * and the suite runs the current scanner on the same fixtures and requires the same bytes, after
 * normalising only what differs by design: the CBOM serial UUID, timestamps, the random
 * step-output delimiters, and the tool version string.
 *
 *   v1.3.0 (commit 3909a6c): default outputs, three fixtures.
 *   v1.4.0 (commit ed5f3f4): the outputs with `profile: all` on the profiles-demo fixture, so
 *                            v1.5.0 can prove it leaves profiles alone. (The v1.4.0 default
 *                            outputs are the v1.3.0 ones; the v1.4.0 suite already proved it.)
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
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-golden-'));

export const CASES = ['vulnerable', 'resistant', 'profiles-demo'];
const FILES = ['cbom.json', 'pqc.sarif', 'report.md', 'badge.json', 'baseline.json', 'gh-output.txt', 'summary.md'];

/** Check out the scanner as it was at `commit` (scan.mjs, profiles.mjs and profiles/ when present). */
function checkout(commit) {
  const dir = path.join(tmp, `scanner-${commit}`);
  fs.mkdirSync(dir, { recursive: true });
  const tree = execFileSync('git', ['-C', REPO, 'ls-tree', '-r', '--name-only', commit], { encoding: 'utf8' }).split('\n');
  for (const f of tree.filter((x) => x === 'scan.mjs' || x === 'profiles.mjs' || /^profiles\/[^/]+\.json$/.test(x))) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), execFileSync('git', ['-C', REPO, 'show', `${commit}:${f}`]));
  }
  return path.join(dir, 'scan.mjs');
}

function freeze(scanner, version, fixture, name, extra = []) {
  const work = path.join(tmp, `${version}-${name}`);
  fs.cpSync(path.join(REPO, 'test', 'fixtures', fixture), path.join(work, 'src'), { recursive: true });
  const go = path.join(work, 'gh-output.txt');
  const sum = path.join(work, 'summary.md');
  const r = spawnSync(process.execPath, [scanner, '--path=src', '--output=cbom.json', '--sarif=pqc.sarif',
    '--report=report.md', '--badge=badge.json', '--baseline=baseline.json', '--write-baseline=true', ...extra], {
    cwd: work, encoding: 'utf8',
    env: { ...process.env, GITHUB_OUTPUT: go, GITHUB_STEP_SUMMARY: sum, GITHUB_ACTIONS: '', GITHUB_WORKSPACE: '', PQC_PROFILE: '' },
  });
  if (r.status !== 0) throw new Error(`${version}/${name}: exited ${r.status}\n${r.stderr}`);
  const dest = path.join(HERE, version, name);
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(dest, { recursive: true });
  fs.writeFileSync(path.join(dest, 'stdout.txt'), r.stdout);
  for (const f of FILES) fs.copyFileSync(path.join(work, f), path.join(dest, f));
  console.log(`froze ${version}/${name}`);
}

const v13 = checkout('3909a6c');
for (const c of CASES) freeze(v13, 'v1.3.0', c, c);
const v14 = checkout('ed5f3f4');
freeze(v14, 'v1.4.0', 'profiles-demo', 'profiles-demo-all', ['--profile=all']);
fs.rmSync(tmp, { recursive: true, force: true });
