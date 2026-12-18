#!/usr/bin/env node
/**
 * Regenerates the frozen evidence CBOM that test/suite.mjs compares against byte for byte.
 *
 * The fixture is test/fixtures/evidence (scanned) with the declarations and verifications in
 * test/fixtures/evidence-inputs (outside the scanned tree). The evidence CBOM is deterministic, so
 * nothing is normalised except the tool version, which the suite replaces before comparing.
 * Regenerate only when a change to the evidence CBOM is intended, and say so in the CHANGELOG.
 *
 * Usage: node test/golden/make-evidence.mjs
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.join(HERE, '..', '..');
export function runEvidenceFixture(scan, work, extraEnv = {}) {
  fs.cpSync(path.join(REPO, 'test', 'fixtures', 'evidence'), path.join(work, 'src'), { recursive: true });
  fs.cpSync(path.join(REPO, 'test', 'fixtures', 'evidence-inputs'), path.join(work, 'in'), { recursive: true });
  return spawnSync(process.execPath, [scan, '--path=src', '--output=cbom.json', '--evidence-cbom=evidence-cbom.json',
    '--declarations=in/declarations.json', '--verifications=in/verifications.json'], {
    cwd: work, encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: '', GITHUB_STEP_SUMMARY: '', GITHUB_ACTIONS: '', GITHUB_WORKSPACE: '', ...extraEnv },
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-golden-ev-'));
  const r = runEvidenceFixture(path.join(REPO, 'scan.mjs'), work);
  if (r.status !== 0) { console.error(r.stdout + r.stderr); process.exit(1); }
  fs.mkdirSync(path.join(HERE, 'evidence-v1'), { recursive: true });
  fs.copyFileSync(path.join(work, 'evidence-cbom.json'), path.join(HERE, 'evidence-v1', 'evidence-cbom.json'));
  fs.rmSync(work, { recursive: true, force: true });
  console.log('  wrote test/golden/evidence-v1/evidence-cbom.json');
}
