#!/usr/bin/env node
/**
 * Validates the evidence CBOM (and the main CBOM of the same runs) against the OFFICIAL CycloneDX 1.6
 * JSON schema: bom-1.6.schema.json from the CycloneDX/specification repository, tag 1.6.2, with the two
 * schemas it references (spdx.schema.json, jsf-0.82.schema.json). Each file is pinned by SHA-256; a file
 * that does not match stops the run before anything is validated.
 *
 * Every shape the evidence CBOM can carry is produced: detected algorithms (vulnerable, resistant, under
 * review), key material, a dependency, a parsed X.509 certificate, vendor declarations with every kind of
 * parameter set (OID, curve, AES mode), confirming, contradicting and inconclusive verifications, and the
 * dated variant (timestamp and serialNumber). Negative controls then break a copy in ways the schema
 * forbids (a technique outside the enum, a confidence above 1, a malformed serialNumber, an unknown
 * field in an identity method) and require the validator to reject each one: a validator that accepts
 * everything proves nothing.
 *
 * Neither Ajv nor the schemas are part of the action, which stays dependency-free:
 *   PQC_AJV_DIR     a directory where `ajv@8` and `ajv-formats@3` are installed (`npm i ajv@8 ajv-formats@3`).
 *   PQC_SCHEMA_DIR  optional: a directory holding the three schema files. Without it they are downloaded
 *                   from raw.githubusercontent.com and checked against the pinned hashes.
 * Without Ajv, or without the schemas, the script says so and exits 3: a validation that did not run is
 * not a pass.
 *
 * Usage: PQC_AJV_DIR=/path/with/node_modules node test/schema-validate.mjs
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCAN = path.join(HERE, '..', 'scan.mjs');
const TAG = '1.6.2';
/** sha256 of each file at raw.githubusercontent.com/CycloneDX/specification/1.6.2/schema/<file>. */
const PINNED = {
  'bom-1.6.schema.json': '18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d',
  'spdx.schema.json': 'c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6',
  'jsf-0.82.schema.json': '8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae',
};
const skip = (why) => { console.error(`  SKIPPED, NOT VALIDATED: ${why}`); process.exit(3); };
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

let Ajv, addFormats;
try {
  const dir = process.env.PQC_AJV_DIR;
  if (!dir) throw new Error('PQC_AJV_DIR is not set');
  const req = createRequire(path.join(path.resolve(dir), 'noop.js'));
  Ajv = req('ajv'); Ajv = Ajv.default || Ajv;
  addFormats = req('ajv-formats'); addFormats = addFormats.default || addFormats;
} catch (e) { skip(`Ajv not found (${e.message}). Install ajv@8 and ajv-formats@3 in a scratch folder and set PQC_AJV_DIR.`); }

const schemas = {};
for (const [f, want] of Object.entries(PINNED)) {
  let buf;
  if (process.env.PQC_SCHEMA_DIR) {
    try { buf = fs.readFileSync(path.join(process.env.PQC_SCHEMA_DIR, f)); } catch { skip(`${f} not found in PQC_SCHEMA_DIR`); }
  } else {
    try {
      const r = await fetch(`https://raw.githubusercontent.com/CycloneDX/specification/${TAG}/schema/${f}`);
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      buf = Buffer.from(await r.arrayBuffer());
    } catch (e) { skip(`could not download ${f} (${e.message}); set PQC_SCHEMA_DIR to a local copy`); }
  }
  const got = sha(buf);
  if (got !== want) { console.error(`  schema ${f} does not match its pinned SHA-256 (${got} != ${want})`); process.exit(1); }
  schemas[f] = JSON.parse(buf.toString('utf8'));
  console.log(`  schema ${f} (CycloneDX/specification@${TAG}) sha256 ${got}`);
}
const ajv = new Ajv({ strict: false, allErrors: true, logger: false });
addFormats(ajv);
ajv.addSchema(schemas['spdx.schema.json']);
ajv.addSchema(schemas['jsf-0.82.schema.json']);
const validate = ajv.compile(schemas['bom-1.6.schema.json']);

// ── A tree and input files that make every shape appear ──
const X509 = await import(new URL('./x509.mjs', import.meta.url).href);
const WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-schema-'));
const tree = path.join(WORK, 'src');
fs.cpSync(path.join(HERE, 'fixtures', 'evidence'), tree, { recursive: true });
fs.cpSync(path.join(HERE, 'fixtures', 'profiles-demo'), path.join(tree, 'profiles-demo'), { recursive: true });
const k = X509.keyPair({ type: 'ec', curve: 'P-256' });
fs.writeFileSync(path.join(tree, 'certs', 'leaf.der'), X509.makeCert({ subjectCN: 'schema leaf', subjectKey: k, issuerCN: 'schema root', issuerKey: k, ca: false, serial: 7 }));
fs.writeFileSync(path.join(tree, 'extra.py'), 'from cryptography.hazmat.primitives.asymmetric import x25519, ed25519, dsa, dh\nimport hashlib; hashlib.sha3_256(); aes = "AES-256-GCM"; fn = "FN-DSA-512"; s = "SLH-DSA"\n');
const D = (id, family, parameter_set, extra = {}) => ({ id, family, ...(parameter_set ? { parameter_set } : {}), component_type: 'firmware', vendor: 'Example Vendor', product: `Product ${id}`, version: '1.0', statement: `Statement for ${id}.`, source_url: `https://vendor.example/${id}`, date: '2026-11-20', ...extra });
const decls = [D('a', 'ml-kem', 'ML-KEM-512'), D('b', 'ml-dsa', 'ML-DSA-87'), D('c', 'slh-dsa', 'SLH-DSA-SHAKE-192f'), D('d', 'fn-dsa', 'Falcon-1024'),
  D('e', 'rsa', 'RSA-3072'), D('f', 'ecdsa', 'secp384r1'), D('g', 'ecdh', 'brainpoolP256r1'), D('h', 'x25519', 'X448'), D('i', 'eddsa', 'Ed25519'),
  D('j', 'dh', 'ffdhe3072'), D('k', 'dsa', 'DSA-2048'), D('l', 'aes', 'AES-128-KW'), D('m', 'aes', 'AES-256-GCM'), D('n', 'sha2', 'SHA-512/256'),
  D('o', 'sha3', 'SHAKE256'), D('p', 'ml-kem', null, { source_document: 'Datasheet rev. 3', source_url: undefined }),
  // v1.7.0: stateful hash-based signatures (declarable only), with and without a parameter set.
  D('q', 'lms', 'LMS_SHA256_M24_H10'), D('r', 'hss', 'LMS_SHAKE_M32_H20'), D('s', 'xmss', 'XMSS-SHA2_10_256'),
  D('t', 'xmssmt', 'XMSSMT-SHAKE256_40/8_192'), D('u', 'xmss', null)];
fs.writeFileSync(path.join(WORK, 'decl.json'), JSON.stringify({ kind: 'pqc-readiness-scan declarations', version: 1, declarations: decls }));
fs.writeFileSync(path.join(WORK, 'verif.json'), JSON.stringify({ kind: 'pqc-readiness-scan verifications', version: 1, verifications: [
  { id: 'v1', declaration: 'b', method: 'dynamic-analysis', test: 'signature check', tool: 'lab', date: '2026-12-01', result: 'confirms', observed: 'ML-DSA-87' },
  { id: 'v2', declaration: 'a', method: 'instrumentation', test: 'bus trace', tool: 'tracer', date: '2026-12-02', result: 'contradicts', observed_family: 'rsa' },
  { id: 'v3', component: 'crypto/vulnerable/ecdh', method: 'instrumentation', test: 'handshake trace', tool: 'tracer', date: '2026-12-03', result: 'confirms' },
  { id: 'v4', component: 'crypto/vulnerable/rsa', method: 'dynamic-analysis', test: 'probe', tool: 'probe', date: '2026-12-03', result: 'inconclusive' },
] }));

const RUNS = [
  { label: 'evidence, deterministic', args: ['--evidence-cbom=ev.json', '--declarations=decl.json', '--verifications=verif.json'] },
  { label: 'evidence, dated, every other option', args: ['--evidence-cbom=ev.json', '--declarations=decl.json', '--verifications=verif.json', '--evidence-timestamp=true', '--profile=all', '--calendar=true', '--advisory=nsa-immediate-actions'] },
  { label: 'evidence, no input files', args: ['--evidence-cbom=ev.json'] },
];
let valid = 0;
const problems = [];
const check = (label, doc) => {
  if (validate(doc)) { valid++; console.log(`  VALID    ${label}`); }
  else problems.push(`${label}: ${JSON.stringify(validate.errors.slice(0, 5))}`);
};
let sample = null;
for (const r of RUNS) {
  const p = spawnSync(process.execPath, [SCAN, '--path=src', '--output=cbom.json', ...r.args], { cwd: WORK, encoding: 'utf8',
    env: { ...process.env, GITHUB_OUTPUT: '', GITHUB_STEP_SUMMARY: '', GITHUB_ACTIONS: '', GITHUB_WORKSPACE: '' } });
  if (p.status !== 0) { problems.push(`${r.label}: the scanner exited ${p.status}: ${(p.stdout + p.stderr).slice(0, 400)}`); continue; }
  const ev = JSON.parse(fs.readFileSync(path.join(WORK, 'ev.json'), 'utf8'));
  const kinds = new Set(ev.components.map((c) => c['bom-ref'].split('/')[1]));
  for (const want of ['vulnerable', 'resistant', 'under-review', 'certificate', ...(r.args.includes('--declarations=decl.json') ? ['declared'] : [])]) {
    if (!kinds.has(want)) problems.push(`${r.label}: no ${want} component, so that shape was not validated`);
  }
  check(`${r.label}: evidence CBOM (${ev.components.length} components)`, ev);
  check(`${r.label}: main CBOM`, JSON.parse(fs.readFileSync(path.join(WORK, 'cbom.json'), 'utf8')));
  if (!sample) sample = ev;
}
// The golden file itself.
check('golden test/golden/evidence-v1/evidence-cbom.json', JSON.parse(fs.readFileSync(path.join(HERE, 'golden', 'evidence-v1', 'evidence-cbom.json'), 'utf8')));

// ── Negative controls: the validator must bite ──
const NEG = [
  ['technique outside the enum', (d) => { d.components[0].evidence.identity[0].methods[0].technique = 'vendor-claim'; }],
  ['confidence above 1', (d) => { d.components[0].evidence.identity[0].methods[0].confidence = 1.5; }],
  ['malformed serialNumber', (d) => { d.serialNumber = 'urn:uuid:not-a-uuid'; }],
  ['unknown field in an identity method', (d) => { d.components[0].evidence.identity[0].methods[0].verified = true; }],
  ['identity field outside the enum', (d) => { d.components[0].evidence.identity[0].field = 'algorithm'; }],
  ['negative line number', (d) => { const c = d.components.find((x) => x.evidence.occurrences); c.evidence.occurrences[0].line = -1; }],
  ['nistQuantumSecurityLevel above 6', (d) => { const c = d.components.find((x) => x.cryptoProperties.algorithmProperties); c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel = 7; }],
  ['AES mode outside the enum', (d) => { const c = d.components.find((x) => x.cryptoProperties.algorithmProperties && x.cryptoProperties.algorithmProperties.mode); c.cryptoProperties.algorithmProperties.mode = 'kw'; }],
];
let bitten = 0;
for (const [label, mutate] of NEG) {
  const d = structuredClone(sample);
  try { mutate(d); } catch (e) { problems.push(`negative control "${label}" could not be applied: ${e.message}`); continue; }
  if (validate(d)) problems.push(`negative control "${label}" was ACCEPTED: the validator does not check what it should`);
  else { bitten++; console.log(`  REJECTED ${label} (negative control)`); }
}

fs.rmSync(WORK, { recursive: true, force: true });
console.log('');
if (problems.length) { console.log(`  ${problems.length} problem(s):`); for (const p of problems) console.log(`  · ${p}`); process.exit(1); }
console.log(`  ${valid} documents valid against CycloneDX ${TAG} bom-1.6.schema.json; ${bitten}/${NEG.length} negative controls rejected.`);
console.log('  Not checked by Ajv: the formats "iri-reference" and "idn-email" (ajv-formats does not implement them); this scanner writes neither field.');
