#!/usr/bin/env node
/**
 * Regression suite for the PQC Readiness Scan.
 *
 * Every case here exists because an adversarial pass actually broke this scanner. The findings are
 * not hypothetical: each one was reproduced with a command before it was fixed. Keeping them as
 * tests is the only thing that stops them coming back, and the list doubles as the honest record
 * of what this tool got wrong before anyone adopted it.
 *
 * Written in Node rather than Python on purpose: it must run unchanged on windows-latest, where
 * `python3` does not exist.
 *
 * Usage: node test/suite.mjs
 */
import fs from 'node:fs';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCAN = path.join(HERE, '..', 'scan.mjs');  // la acción vive en la raíz del repo
const WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-suite-'));
// evidence.mjs is loaded up front: the main-CBOM level check compares its LEVEL_BASIS text too.
const EV = await import(new URL('../evidence.mjs', import.meta.url).href);

let pass = 0;
const failures = [];

function run(args, env = {}) {
  const r = spawnSync(process.execPath, [SCAN, ...args], {
    cwd: WORK, encoding: 'utf8', env: { ...process.env, ...env },
  });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}

/** Write a fixture tree under a fresh subdirectory and return its name (relative to WORK). */
function fixture(name, files) {
  const dir = path.join(WORK, name);
  fs.rmSync(dir, { recursive: true, force: true });
  for (const [rel, content] of Object.entries(files)) {
    const p = path.join(dir, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    if (Buffer.isBuffer(content)) fs.writeFileSync(p, content);
    else fs.writeFileSync(p, content);
  }
  return name;
}

function cbom(name) { return JSON.parse(fs.readFileSync(path.join(WORK, name), 'utf8')); }

function check(title, fn) {
  try {
    fn();
    pass++;
    console.log(`  ok   ${title}`);
  } catch (e) {
    failures.push({ title, message: e.message });
    console.log(`  FAIL ${title}\n         ${e.message}`);
  }
}
const assert = (cond, msg) => { if (!cond) throw new Error(msg); };

/** Vulnerable families reported as occurring in code. */
function vulnNames(doc) {
  return doc.components
    .filter((c) => (c.properties || []).some((p) => p.name === 'fractalai:quantum_vulnerable' && p.value === 'true'))
    .filter((c) => Number((c.properties.find((p) => p.name === 'fractalai:occurrences') || {}).value) > 0)
    .map((c) => c.name);
}
function resistantNames(doc) {
  return doc.components
    .filter((c) => (c.properties || []).some((p) => p.name === 'fractalai:quantum_vulnerable' && p.value === 'false'))
    .map((c) => c.name);
}
const occurrences = (doc, name) => Number(
  doc.components.find((c) => c.name === name).properties.find((p) => p.name === 'fractalai:occurrences').value);

console.log('\nPQC Readiness Scan — regression suite\n');

// ───────────────────────── Detection: it must find real cryptography ─────────────────────────
check('finds classical cryptography in JavaScript', () => {
  const d = fixture('js', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\nconst k = crypto.createECDH("secp256k1");\n' });
  run([`--path=${d}`, '--output=js.json']);
  const names = vulnNames(cbom('js.json'));
  assert(names.some((n) => n.includes('RSA')), `RSA missing: ${names}`);
  assert(names.some((n) => n.includes('ECDSA')) || names.some((n) => n.includes('ECDH')), `EC missing: ${names}`);
});

// El `\b` trataba `_` como carácter de palabra, así que toda la API de OpenSSL, de Rust y de PHP
// (UPPER_SNAKE) era invisible. Era el 61% de los fallos de detección medidos.
check('finds UPPER_SNAKE API names that a word boundary used to hide', () => {
  const d = fixture('snake', {
    'a.c': 'EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);\nEVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, ...);\nEC_KEY_new_by_curve_name(NID_X9_62_PRIME256V1);\n',
    'b.rs': 'use ed25519_dalek::SigningKey;\nuse x25519_dalek::EphemeralSecret;\n',
    'c.php': '"private_key_type" => OPENSSL_KEYTYPE_RSA,\n',
  });
  run([`--path=${d}`, '--output=snake.json']);
  const names = vulnNames(cbom('snake.json'));
  assert(names.some((n) => n.includes('RSA')), `EVP_PKEY_RSA / OPENSSL_KEYTYPE_RSA missed: ${names}`);
  assert(names.some((n) => n.includes('Ed25519')), `ed25519_dalek missed: ${names}`);
  assert(names.some((n) => n.includes('X25519')), `x25519_dalek missed: ${names}`);
});

check('finds the Node key-agreement APIs by their function names', () => {
  // La frontera por letra, que es correcta y arreglo el 61% de fallos de deteccion, bloqueaba de
  // rebote los nombres en CamelCase: en `crypto.createECDH(...)` el "ECDH" va precedido por la "e"
  // de "create". Es la API mas usada de Node para acuerdo de claves, es decir el caso de urgencia
  // `harvest`, y pasaba invisible. Lo encontro la propia bateria al probar el trinquete.
  const d = fixture('nodeapi', {
    'a.js': "const k = crypto.createECDH('prime256v1');\nconst d = crypto.createDiffieHellman(2048);\nconst g = crypto.getDiffieHellman('modp14');\n",
  });
  run([`--path=${d}`, '--output=nodeapi.json']);
  const names = vulnNames(cbom('nodeapi.json'));
  assert(names.some((n) => n === 'ECDH'), `createECDH missed: ${names}`);
  assert(names.some((n) => n.includes('Diffie-Hellman')), `createDiffieHellman missed: ${names}`);
});

check('finds the JWT algorithm identifiers, including ES256K', () => {
  const d = fixture('jwt', { 'a.ts': "const a='RS256';\nconst b='PS256';\nconst c='ES256K';\nconst e='RS512';\n" });
  run([`--path=${d}`, '--output=jwt.json']);
  const names = vulnNames(cbom('jwt.json'));
  assert(names.some((n) => n.includes('RSA')), `RS256/PS256 missed: ${names}`);
  assert(names.some((n) => n.includes('ECDSA')), `ES256K missed: ${names}`);
});

check('finds committed key material and certificates', () => {
  const d = fixture('keys', {
    'id_rsa.pub': 'ssh-rsa AAAAB3NzaC1yc2EAAAA user@host\n',
    'cert.pem': '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n',
  });
  run([`--path=${d}`, '--output=keys.json']);
  const names = vulnNames(cbom('keys.json'));
  assert(names.some((n) => n.includes('key material')), `key material missed: ${names}`);
});

check('finds classical cryptography declared as a dependency', () => {
  const d = fixture('dep', { 'package.json': '{"dependencies":{"ethers":"^6.0.0","elliptic":"^6.5.4","jsonwebtoken":"^9.0.0"}}' });
  run([`--path=${d}`, '--output=dep.json']);
  const names = vulnNames(cbom('dep.json'));
  assert(names.some((n) => n.includes('Dependency')), `dependency layer missed: ${names}`);
});

check('reads minified single-line bundles instead of skipping them', () => {
  const pad = 'x'.repeat(2000);
  const d = fixture('min', { 'bundle.min.js': `/*${pad}*/const s=crypto.createSign("RSA-SHA256");\n` });
  run([`--path=${d}`, '--output=min.json']);
  assert(vulnNames(cbom('min.json')).some((n) => n.includes('RSA')), 'a >1000-char line was skipped');
});

// ───────────────────── No false positives: the thing that kills credibility ─────────────────────
check('never reports ML-DSA, ML-KEM or SLH-DSA as vulnerable', () => {
  const d = fixture('pqc', {
    'a.ts': 'import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";\nconst b = ml_kem768;\n',
    'b.ts': 'const x = "ML_DSA_65", y = "mldsa65", z = "SLH-DSA-SHA2-128f", w = "slh_dsa_shake_256s";\nconst v = "Dilithium3", u = "Kyber768", t = "fips204";\n',
  });
  run([`--path=${d}`, '--output=pqc.json']);
  const names = vulnNames(cbom('pqc.json'));
  assert(names.length === 0, `false positive on post-quantum code: ${names}`);
  const res = resistantNames(cbom('pqc.json'));
  assert(res.some((n) => n.includes('ML-DSA')), `ML-DSA not credited as resistant: ${res}`);
  assert(res.some((n) => n.includes('SLH-DSA')), `underscore SLH-DSA spelling not credited: ${res}`);
});

check('does not match crypto names inside unrelated identifiers', () => {
  const d = fixture('ident', {
    'a.go': 'rsaCount int // Retail Sales Analytics\ndsaRecords int\nmedsaEntries int\nP256Budget int\nes256Quota int\necdsaDisabled := true\n',
    'b.ts': "const p11='PKCS11'; const p12='PKCS12 keystore holds an EC key'; const p15='PKCS15 card';\n",
  });
  run([`--path=${d}`, '--output=ident.json']);
  const names = vulnNames(cbom('ident.json'));
  assert(names.length === 0, `false positive on unrelated identifiers: ${names}`);
});

check('a line that forbids an algorithm is not counted as a finding', () => {
  const d = fixture('neg', { 'policy.conf': 'deny_signature = RSA\ndeny_key_exchange = X25519\n' });
  run([`--path=${d}`, '--output=neg.json']);
  const names = vulnNames(cbom('neg.json'));
  assert(names.length === 0, `a prohibition was counted as a finding: ${names}`);
  const doc = cbom('neg.json');
  const noted = doc.components.some((c) => (c.properties || []).some((p) => p.name === 'fractalai:mentions_not_counted'));
  assert(noted, 'the prohibition was dropped instead of reported separately');
});

check('a prohibition does not erase a real use elsewhere in the repository', () => {
  const d = fixture('mix', { 'policy.conf': 'deny_signature = RSA\n', 'real.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  run([`--path=${d}`, '--output=mix.json']);
  assert(occurrences(cbom('mix.json'), 'RSA') === 1, 'the real use was lost or double counted');
});

// ───────────────────────────── Honest numbers ─────────────────────────────
check('occurrences is the real total, not the number of listed locations', () => {
  const d = fixture('many', { 'a.js': 'const k = "RSA-2048";\n'.repeat(300) });
  run([`--path=${d}`, '--output=many.json']);
  assert(occurrences(cbom('many.json'), 'RSA') === 300, `expected 300, got ${occurrences(cbom('many.json'), 'RSA')}`);
});

check('ten mentions on one line count as ten, not one', () => {
  const d = fixture('oneline', { 'a.js': `const a = "${'RSA '.repeat(10)}";\n` });
  run([`--path=${d}`, '--output=oneline.json']);
  assert(occurrences(cbom('oneline.json'), 'RSA') === 10, `expected 10, got ${occurrences(cbom('oneline.json'), 'RSA')}`);
});

// ───────────────── Coverage honesty: a truncated scan must never read as clean ─────────────────
check('an oversize file is reported as truncated coverage, not as a clean pass', () => {
  const d = fixture('over', { 'vendored.js': 'const k = crypto.createSign("RSA-SHA256");\n'.repeat(60000) });
  const r = run([`--path=${d}`, '--output=over.json']);
  assert(/COVERAGE WAS TRUNCATED/.test(r.out), 'a skipped file produced a green pass');
  const limits = cbom('over.json').metadata.properties.find((p) => p.name === 'fractalai:coverage_limits').value;
  assert(/were skipped/.test(limits), `coverage limits not recorded: ${limits}`);
});

check('a UTF-16 file is reported as unmatched instead of silently claiming full coverage', () => {
  const d = fixture('u16', { 'a.js': Buffer.from('const k = "RSA-2048"; // ECDSA Ed25519\n', 'utf16le') });
  const r = run([`--path=${d}`, '--output=u16.json']);
  assert(/COVERAGE WAS TRUNCATED/.test(r.out), 'a UTF-16 file was counted as fully scanned');
  const limits = cbom('u16.json').metadata.properties.find((p) => p.name === 'fractalai:coverage_limits').value;
  assert(/not UTF-8/.test(limits), `UTF-16 not disclosed: ${limits}`);
});

check('a clean scan says plainly that no cap was hit', () => {
  const d = fixture('clean', { 'a.ts': 'export const x = 1;\n' });
  run([`--path=${d}`, '--output=clean.json']);
  const limits = cbom('clean.json').metadata.properties.find((p) => p.name === 'fractalai:coverage_limits').value;
  assert(/No cap was hit/.test(limits), `expected a clean coverage statement, got: ${limits}`);
});

// ───────────────────────────── Security ─────────────────────────────
check('an output path with a newline is refused before anything is written', () => {
  const d = fixture('sec1', { 'a.js': 'RSA\n' });
  const go = path.join(WORK, 'go.txt');
  fs.writeFileSync(go, '');
  const r = run([`--path=${d}`, '--output=out.json\nPWNED=1'], { GITHUB_OUTPUT: go });
  assert(r.code === 2, `expected exit 2, got ${r.code}`);
  assert(!/PWNED/.test(fs.readFileSync(go, 'utf8')), 'an output variable was injected');
});

check('step outputs use a random delimiter so they cannot be forged', () => {
  const d = fixture('sec2', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  const go = path.join(WORK, 'go2.txt');
  fs.writeFileSync(go, '');
  run([`--path=${d}`, '--output=ok.json'], { GITHUB_OUTPUT: go });
  const written = fs.readFileSync(go, 'utf8');
  assert(/^findings=\d+$/m.test(written), `findings not a bare number: ${written}`);
  assert(/cbom<<PQC_EOF_[0-9a-f]{32}/.test(written), `cbom not delimited: ${written}`);
});

check('an output path outside the workspace is refused', () => {
  const d = fixture('sec3', { 'a.js': 'RSA\n' });
  const r = run([`--path=${d}`, '--output=../../escaped.json']);
  assert(r.code === 2, `traversal accepted (exit ${r.code})`);
  assert(!fs.existsSync(path.join(WORK, '..', '..', 'escaped.json')), 'a file was written outside the workspace');
});

check('the workspace confinement holds when GITHUB_WORKSPACE is set', () => {
  // El confinamiento se mide desde el directorio de trabajo, y cuando ese directorio está dentro
  // del espacio de trabajo de Actions se usa el espacio entero. Imponer GITHUB_WORKSPACE a ciegas
  // rompía toda escritura legítima de cualquier proceso que corriera fuera de él, incluida esta
  // batería; no imponerlo nunca permitiría escapar del checkout. Las dos mitades se comprueban.
  const d = fixture('ws', { 'a.js': 'const k = "RSA-2048";\n' });
  const inside = run([`--path=${d}`, '--output=inside.json'], { GITHUB_WORKSPACE: WORK });
  assert(inside.code === 0, `a legitimate write inside the workspace was refused (exit ${inside.code})`);
  const outside = run([`--path=${d}`, '--output=../../escaped.json'], { GITHUB_WORKSPACE: WORK });
  assert(outside.code === 2, `an escape from the workspace was accepted (exit ${outside.code})`);
});

check('an output path that is a symlink is refused', () => {
  const d = fixture('sec4', { 'a.js': 'RSA\n' });
  const target = path.join(WORK, 'precious.txt');
  fs.writeFileSync(target, 'ORIGINAL');
  const link = path.join(WORK, 'link.json');
  try { fs.symlinkSync(target, link); } catch { return; }   // Windows without privileges: skip
  const r = run([`--path=${d}`, '--output=link.json']);
  assert(r.code === 2, `symlink accepted (exit ${r.code})`);
  assert(fs.readFileSync(target, 'utf8') === 'ORIGINAL', 'the symlink target was overwritten');
});

check('control characters in a scanned filename never reach the log raw', () => {
  // Bytes de escape REALES escritos como \u001b en la fuente, para que el archivo de pruebas sea
  // legible: un repositorio hostil puede cometer un archivo cuyo NOMBRE mueva el cursor del log de
  // quien nos adopta y tape líneas verdaderas del propio informe.
  const ESC = '\u001b';
  const name = `evil${ESC}[31mRED${ESC}[0m\rCARRIAGE.js`;
  let d;
  try { d = fixture('sec5', { [name]: 'const k = "RSA-2048";\n' }); } catch { return; }  // Windows: skip
  const r = run([`--path=${d}`, '--output=sec5.json']);
  assert(r.out.includes('CARRIAGE.js'), 'the file was never scanned, so this test would prove nothing');
  assert(!r.out.includes(`${ESC}[31mRED`), 'an ANSI escape from a filename reached the log');
  assert(!r.out.includes('\rCARRIAGE'), 'a carriage return from a filename reached the log');
});

// ───────────────────────────── Behaviour and contract ─────────────────────────────
check('fail-on-findings exits non-zero, and only when asked', () => {
  const d = fixture('gate', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  assert(run([`--path=${d}`, '--output=g1.json']).code === 0, 'the default must not fail the build');
  assert(run([`--path=${d}`, '--output=g2.json', '--fail-on-findings=true']).code === 1, 'the gate did not fail');
});

check('a missing path fails loudly instead of passing green', () => {
  assert(run(['--path=./does-not-exist', '--output=x.json']).code === 2, 'a bad path passed silently');
});

check('an empty --output falls back to the default instead of crashing', () => {
  const d = fixture('empty', { 'a.js': 'RSA\n' });
  const r = run([`--path=${d}`, '--output=']);
  assert(r.code === 0, `exit ${r.code}`);
  assert(fs.existsSync(path.join(WORK, 'cbom.json')), 'the default output was not written');
});

check('a nested output directory is created', () => {
  const d = fixture('nested', { 'a.js': 'RSA\n' });
  const r = run([`--path=${d}`, '--output=reports/deep/cbom.json']);
  assert(r.code === 0, `exit ${r.code}`);
  assert(fs.existsSync(path.join(WORK, 'reports', 'deep', 'cbom.json')), 'the directory was not created');
});

check('inputs arrive through the environment, the way the action passes them', () => {
  const d = fixture('env', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  const r = run([], { PQC_PATH: d, PQC_OUTPUT: 'env.json' });
  assert(r.code === 0, `exit ${r.code}`);
  assert(vulnNames(cbom('env.json')).some((n) => n.includes('RSA')), 'the env input was ignored');
});

check('seal only runs over https', () => {
  const d = fixture('seal', { 'a.js': 'RSA\n' });
  const r = run([`--path=${d}`, '--output=s.json', '--seal=true'], { FRACTALAI_BASE_URL: 'http://evil.example.com' });
  assert(r.code === 2, `a plaintext seal endpoint was accepted (exit ${r.code})`);
});

// ───────────────────────────── The CBOM itself ─────────────────────────────
check('the CBOM is CycloneDX 1.6 with cryptographic-asset components', () => {
  const d = fixture('spec', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\nconst k = crypto.createECDH("secp256k1");\n' });
  run([`--path=${d}`, '--output=spec.json']);
  const doc = cbom('spec.json');
  assert(doc.bomFormat === 'CycloneDX' && doc.specVersion === '1.6', 'not CycloneDX 1.6');
  assert(/^urn:uuid:[0-9a-f-]{36}$/.test(doc.serialNumber), `bad serialNumber: ${doc.serialNumber}`);
  assert(!Number.isNaN(Date.parse(doc.metadata.timestamp)), 'bad timestamp');
  for (const c of doc.components) {
    assert(c.type === 'cryptographic-asset', `bad component type: ${c.type}`);
    assert(c.cryptoProperties && c.cryptoProperties.assetType === 'algorithm', `bad cryptoProperties on ${c.name}`);
    assert(!('oid' in c.cryptoProperties) || c.cryptoProperties.oid.length > 0, `empty oid on ${c.name}`);
  }
});

// Declarar que ECDH firma convierte el inventario en una lista falsa de sitios de firma, que es
// justo lo que un plan de migración usaría para decidir. Un criptógrafo lo ve en diez segundos.
check('key-agreement algorithms are never declared as signing functions', () => {
  const d = fixture('fns', { 'a.js': 'const k = crypto.createECDH("prime256v1");\nconst x = "X25519";\nconst d = "diffie-hellman";\n' });
  run([`--path=${d}`, '--output=fns.json']);
  for (const c of cbom('fns.json').components) {
    const ap = c.cryptoProperties.algorithmProperties;
    if (ap.primitive === 'key-agree') {
      assert(!ap.cryptoFunctions.includes('sign'), `${c.name} is key-agree but declares sign`);
    }
  }
});

check('no algorithm is left with primitive "unknown" unless it genuinely is', () => {
  const d = fixture('prim', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\nconst e = "ECDSA";\nconst h = "SHA-256";\n' });
  run([`--path=${d}`, '--output=prim.json']);
  const named = { RSA: 'pke', ECDSA: 'signature', 'SHA-2': 'hash' };
  for (const c of cbom('prim.json').components) {
    if (named[c.name]) {
      assert(c.cryptoProperties.algorithmProperties.primitive === named[c.name],
        `${c.name} should be ${named[c.name]}, got ${c.cryptoProperties.algorithmProperties.primitive}`);
    }
  }
});

check('post-quantum algorithms carry their NIST security level explicitly', () => {
  const d = fixture('lvl', { 'a.ts': 'import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";\n' });
  run([`--path=${d}`, '--output=lvl.json']);
  const c = cbom('lvl.json').components.find((x) => x.name.includes('ML-DSA'));
  assert(c, 'ML-DSA component missing');
  // Sin esto, una ida y vuelta por la serialización protobuf devuelve 0, que el estándar define
  // como «no cumple NINGUNA categoría»: el archivo afirmaría lo contrario de su propia tesis.
  // v1.7.0: a text match does not fix the parameter set, so the level is the family minimum
  // (ML-DSA-44, category 2), not 3. v1.6.0 and earlier wrote 3, which overstated ML-DSA-44.
  assert(c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel === 2,
    `ML-DSA must carry the family minimum, 2: ${JSON.stringify(c.cryptoProperties)}`);
});

check('main CBOM: ML-KEM, ML-DSA and SLH-DSA without a parameter set claim the family minimum (1, 2, 1), and say why', () => {
  const d = fixture('lvlmin', { 'a.ts': 'ml_kem.keygen(); ml_dsa.sign(m, k); slh_dsa.sign(m, k);\n' });
  run([`--path=${d}`, '--output=lvlmin.json']);
  const doc = cbom('lvlmin.json');
  const want = { 'ml-kem': [1, 128], 'ml-dsa': [2, 128], 'slh-dsa': [1, 128] };
  for (const [id, [lv, cl]] of Object.entries(want)) {
    const c = doc.components.find((x) => x['bom-ref'] === `crypto/resistant/${id}`);
    assert(c, `${id} missing`);
    const ap = c.cryptoProperties.algorithmProperties;
    assert(ap.nistQuantumSecurityLevel === lv && ap.classicalSecurityLevel === cl, `${id}: ${JSON.stringify(ap)}`);
    assert((c.properties.find((x) => x.name === 'fractalai:nist_level_basis') || {}).value === EV.LEVEL_BASIS, `${id}: the basis property is missing or differs from evidence.mjs`);
  }
  // The helper itself, not only the table: a family above its minimum is brought down to it.
  for (const [id, lv] of Object.entries({ 'ml-kem': 1, 'ml-dsa': 2, 'slh-dsa': 1, 'fn-dsa': 1, lms: 3, hss: 3, xmss: 3, xmssmt: 3 })) {
    const got = EV.withFamilyMinimum({ algorithmProperties: { nistQuantumSecurityLevel: 5, classicalSecurityLevel: 256 } }, { id }).algorithmProperties;
    assert(got.nistQuantumSecurityLevel === lv && got.classicalSecurityLevel === EV.CLASSICAL_BY_LEVEL[lv], `withFamilyMinimum(${id}): ${JSON.stringify(got)}`);
  }
  // The golden files were updated on purpose in v1.7.0: none may keep the old overstatement.
  for (const g of ['v1.3.0/resistant', 'v1.3.0/profiles-demo', 'v1.4.0/profiles-demo-all']) {
    const gd = JSON.parse(fs.readFileSync(path.join(HERE, 'golden', g, 'cbom.json'), 'utf8'));
    for (const c of gd.components.filter((x) => /^crypto\/resistant\/(ml-kem|ml-dsa|slh-dsa)$/.test(x['bom-ref']))) {
      assert(c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel !== 3, `${g}: ${c['bom-ref']} still claims category 3`);
    }
  }
});

check('locations are emitted in the standard evidence block', () => {
  const d = fixture('ev', { 'src/a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  run([`--path=${d}`, '--output=ev.json']);
  const c = cbom('ev.json').components.find((x) => x.name === 'RSA');
  assert(c.evidence && Array.isArray(c.evidence.occurrences) && c.evidence.occurrences.length > 0,
    'no evidence.occurrences block');
  assert(c.evidence.occurrences[0].location === 'src/a.js', `bad location: ${c.evidence.occurrences[0].location}`);
  // POSIX siempre: con separadores nativos de Windows el mismo repositorio daría dos documentos.
  assert(!c.evidence.occurrences[0].location.includes('\\'), 'a Windows separator reached the CBOM');
  assert(typeof c.evidence.occurrences[0].line === 'number', 'no line number');
});

check('no source line content is ever stored in the CBOM', () => {
  const secret = 'TOP_SECRET_PASSPHRASE_9c3f';
  const d = fixture('leak', { 'a.js': `const k = crypto.createSign("RSA-SHA256"); // ${secret}\n` });
  const r = run([`--path=${d}`, '--output=leak.json']);
  const raw = fs.readFileSync(path.join(WORK, 'leak.json'), 'utf8');
  assert(!raw.includes(secret), 'source line content leaked into the CBOM');
  assert(!r.out.includes(secret), 'source line content leaked into the log');
});

// ───────────────────── SARIF: la salida que vive en la interfaz de GitHub ─────────────────────
const sarif = (name) => JSON.parse(fs.readFileSync(path.join(WORK, name), 'utf8'));

check('emits valid SARIF 2.1.0 with one rule per family and stable fingerprints', () => {
  const d = fixture('sarif', { 'src/a.js': 'const s = crypto.createSign("RSA-SHA256");\nconst k = crypto.createECDH("secp256k1");\n' });
  const r = run([`--path=${d}`, '--output=s.json', '--sarif=s.sarif']);
  assert(r.code === 0, `exit ${r.code}`);
  const doc = sarif('s.sarif');
  assert(doc.version === '2.1.0', `version ${doc.version}`);
  const run0 = doc.runs[0];
  assert(run0.tool.driver.name === 'PQC Readiness Scan', 'tool name');
  assert(run0.tool.driver.rules.length > 0, 'no rules');
  assert(run0.results.length > 0, 'no results');
  for (const res of run0.results) {
    assert(run0.tool.driver.rules.some((x) => x.id === res.ruleId), `result ${res.ruleId} has no rule`);
    const loc = res.locations[0].physicalLocation;
    assert(loc.artifactLocation.uri && !loc.artifactLocation.uri.includes('\\'), `bad uri ${loc.artifactLocation.uri}`);
    assert(typeof loc.region.startLine === 'number', 'no startLine');
    // Sin huella estable GitHub abre una alerta NUEVA cada vez que alguien mueve una linea, el
    // panel se llena de duplicados y el equipo deja de mirarlo.
    assert(res.partialFingerprints && res.partialFingerprints.pqcFamilyFile, 'no partialFingerprints');
  }
});

// Un `error` en Code Scanning bloquea revisiones en muchas configuraciones. Esto es un INVENTARIO,
// no una vulnerabilidad explotable hoy: marcar 800 lineas como errores el primer dia consigue una
// sola cosa, que desactiven la herramienta.
check('no SARIF finding is emitted at error level', () => {
  const d = fixture('sarif2', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\nconst k = "X25519";\nconst j = "ES256";\n' });
  run([`--path=${d}`, '--output=s2.json', '--sarif=s2.sarif']);
  const doc = sarif('s2.sarif');
  for (const rule of doc.runs[0].tool.driver.rules) {
    assert(rule.defaultConfiguration.level !== 'error', `${rule.id} is error level`);
    assert(rule.properties['security-severity'], `${rule.id} has no security-severity`);
  }
  for (const res of doc.runs[0].results) assert(res.level !== 'error', `${res.ruleId} result is error level`);
});

check('key agreement ranks above signatures in SARIF severity', () => {
  const d = fixture('sev', { 'a.js': 'const k = "X25519";\nconst j = "ES256";\n' });
  run([`--path=${d}`, '--output=sev.json', '--sarif=sev.sarif']);
  const rules = sarif('sev.sarif').runs[0].tool.driver.rules;
  const sevOf = (id) => Number(rules.find((r) => r.id === id)?.properties['security-severity'] || 0);
  // Harvest-now-decrypt-later: el trafico grabado hoy no se puede des-grabar, asi que un sitio de
  // acuerdo de claves no puede ordenarse por debajo de uno de firma.
  assert(sevOf('pqc/x25519') > sevOf('pqc/ecdsa'),
    `key agreement ${sevOf('pqc/x25519')} must outrank signature ${sevOf('pqc/ecdsa')}`);
});

check('truncated coverage travels inside the SARIF, not only in the log', () => {
  const d = fixture('sarifcov', { 'big.js': 'const k = crypto.createSign("RSA-SHA256");\n'.repeat(60000), 'ok.js': 'const x = "ECDSA";\n' });
  run([`--path=${d}`, '--output=sc.json', '--sarif=sc.sarif']);
  const inv = sarif('sc.sarif').runs[0].invocations[0];
  assert(inv.toolExecutionNotifications.length > 0, 'coverage limits missing from the SARIF');
  assert(/Coverage limit/.test(inv.toolExecutionNotifications[0].message.text), 'notification text');
});

// ─────────────────── Trinquete: la puerta que un equipo acepta el primer dia ───────────────────
check('the baseline freezes a count per family, not a single total', () => {
  const d = fixture('base1', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\nconst k = "X25519";\n' });
  const r = run([`--path=${d}`, '--output=b1.json', '--baseline=bl.json', '--write-baseline=true']);
  assert(r.code === 0, `exit ${r.code}`);
  const bl = JSON.parse(fs.readFileSync(path.join(WORK, 'bl.json'), 'utf8'));
  assert(bl.counts && typeof bl.counts === 'object', 'no counts object');
  assert(Object.keys(bl.counts).length >= 2, `expected per-family counts, got ${JSON.stringify(bl.counts)}`);
  assert(bl.created_at, 'no created_at');
});

check('the ratchet does not fire when nothing changed', () => {
  const d = fixture('base2', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  run([`--path=${d}`, '--output=b2.json', '--baseline=bl2.json', '--write-baseline=true']);
  const r = run([`--path=${d}`, '--output=b2.json', '--baseline=bl2.json', '--fail-on-increase=true']);
  assert(r.code === 0, `the gate fired on an unchanged repository (exit ${r.code})`);
});

check('the ratchet fires when a family goes up, and says which', () => {
  const d = fixture('base3', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  run([`--path=${d}`, '--output=b3.json', '--baseline=bl3.json', '--write-baseline=true']);
  fs.writeFileSync(path.join(WORK, d, 'new.js'), 'const k = crypto.createECDH("prime256v1");\n');
  const r = run([`--path=${d}`, '--output=b3.json', '--baseline=bl3.json', '--fail-on-increase=true'], { GITHUB_ACTIONS: '1' });
  assert(r.code === 1, `expected exit 1, got ${r.code}`);
  assert(/went UP/.test(r.out), 'the log does not say what went up');
  assert(/::error title=/.test(r.out), 'no run annotation, so it is invisible outside the log');
});

// Una familia de firma que baja y una de acuerdo de claves que sube puede DEJAR IGUAL el total y
// empeorar la exposicion real. Comparar un solo numero esconde exactamente el cambio que importa.
check('the ratchet compares per family, so a swap that keeps the total still fires', () => {
  const d = fixture('base4', { 'a.js': 'const j = "ES256";\nconst k = "ES384";\n' });
  run([`--path=${d}`, '--output=b4.json', '--baseline=bl4.json', '--write-baseline=true']);
  fs.writeFileSync(path.join(WORK, d, 'a.js'), 'const j = "ES256";\nconst k = crypto.createECDH("prime256v1");\n');
  const r = run([`--path=${d}`, '--output=b4.json', '--baseline=bl4.json', '--fail-on-increase=true']);
  assert(r.code === 1, `a family went up but the gate stayed quiet (exit ${r.code})`);
});

check('the ratchet reports improvement instead of staying silent', () => {
  const d = fixture('base5', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\nconst k = "X25519";\n' });
  run([`--path=${d}`, '--output=b5.json', '--baseline=bl5.json', '--write-baseline=true']);
  fs.writeFileSync(path.join(WORK, d, 'a.js'), 'const x = 1;\n');
  const r = run([`--path=${d}`, '--output=b5.json', '--baseline=bl5.json', '--fail-on-increase=true']);
  assert(r.code === 0, `exit ${r.code}`);
  assert(/▼/.test(r.out), 'the improvement was not reported');
});

// Pedir la puerta sin linea base no puede pasar en silencio: el pase se pondria verde para siempre
// y el equipo creeria tener una proteccion que no existe.
check('asking for the gate with no baseline fails loudly instead of passing green', () => {
  const d = fixture('base6', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  const r = run([`--path=${d}`, '--output=b6.json', '--baseline=missing.json', '--fail-on-increase=true']);
  assert(r.code === 2, `expected exit 2, got ${r.code}`);
  assert(/no baseline/.test(r.out), 'the reason was not stated');
});

check('a corrupt baseline is refused rather than guessed at', () => {
  const d = fixture('base7', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  fs.writeFileSync(path.join(WORK, 'bad.json'), '{"not":"a baseline"}');
  const r = run([`--path=${d}`, '--output=b7.json', '--baseline=bad.json']);
  assert(r.code === 2, `a corrupt baseline was accepted (exit ${r.code})`);
});

// ─────────────── Autoexclusion: la herramienta no puede contarse a si misma ───────────────
check('the scan never reads its own output, so two runs agree', () => {
  const d = fixture('self', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\nconst k = "X25519";\n' });
  // El CBOM contiene por definicion los nombres de los algoritmos que inventaria: leerlo inflaba
  // las cifras con hallazgos que eran nuestro propio informe.
  run([`--path=${d}`, `--output=${d}/cbom.json`, `--sarif=${d}/out.sarif`]);
  const first = Number(/(\d+) occurrence\(s\) in code/.exec(run([`--path=${d}`, '--output=x1.json'])?.out || '')?.[1] || -1);
  const second = Number(/(\d+) occurrence\(s\) in code/.exec(run([`--path=${d}`, '--output=x2.json'])?.out || '')?.[1] || -2);
  assert(first === second && first === 2, `self-pollution: ${first} vs ${second}, expected 2`);
});

check('an existing CBOM or baseline committed under any name is excluded by content', () => {
  const d = fixture('self2', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  // Renombrados a proposito: la exclusion debe ser por CONTENIDO, no por nombre de archivo.
  fs.writeFileSync(path.join(WORK, d, 'inventory-archive.json'), JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [{ name: 'RSA' }, { name: 'ECDSA' }] }));
  fs.writeFileSync(path.join(WORK, d, 'frozen-counts.json'), JSON.stringify({ tool: 'pqc-readiness-scan', counts: { rsa: 9, ecdsa: 9, x25519: 9 } }));
  const r = run([`--path=${d}`, '--output=s2b.json']);
  const n = Number(/(\d+) occurrence\(s\) in code/.exec(r.out)?.[1] || -1);
  assert(n === 1, `a renamed inventory document poisoned the scan: ${n} occurrences, expected 1`);
  assert(/excluded on purpose/.test(r.out), 'the exclusion was silent instead of disclosed');
});

// ─────────────────────── Dependencias transitivas de los lock files ───────────────────────
check('transitive dependencies in lock files are inventoried', () => {
  const d = fixture('locks', {
    'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/elliptic': { version: '6.5.4' }, 'node_modules/node-forge': { version: '1.3.1' } } }, null, 2),
    'Cargo.lock': '[[package]]\nname = "ring"\nversion = "0.17.5"\n',
    'go.sum': 'github.com/btcsuite/btcd/btcec/v2 v2.3.2 h1:abc=\n',
    'app.ts': 'export const x = 1;\n',
  });
  const r = run([`--path=${d}`, '--output=locks.json']);
  assert(r.code === 0, `exit ${r.code}`);
  const names = vulnNames(cbom('locks.json'));
  // Sin esta capa un monedero completo de blockchain, secp256k1 de punta a punta, sale limpio.
  assert(names.some((n) => n.includes('Dependency')), `lock-file dependencies missed: ${names}`);
});

// ─────────────────────────── El informe para una persona ───────────────────────────
check('the written report leads with harvest-now-decrypt-later, not with the biggest number', () => {
  const d = fixture('rep', {
    // Muchas firmas y UNA sola de acuerdo de claves: ordenar por cantidad pondria las firmas
    // primero, y seria el peor consejo posible.
    'many.js': 'const j = "ES256";\n'.repeat(40),
    'one.js': 'const k = crypto.createECDH("prime256v1");\n',
  });
  const r = run([`--path=${d}`, '--output=rp.json', '--report=rp.md']);
  assert(r.code === 0, `exit ${r.code}`);
  const md = fs.readFileSync(path.join(WORK, 'rp.md'), 'utf8');
  const iHarvest = md.indexOf('already losing ground');
  const iDeadline = md.indexOf('what the deadline governs');
  assert(iHarvest > 0 && iDeadline > 0, 'the report has no urgency sections');
  assert(iHarvest < iDeadline, 'the report ranks signatures above key agreement');
  assert(/not a proof of absence/.test(md), 'the report omits its own limits');
  assert(/not a compliance certification/.test(md), 'the report omits the certification limit');
});

check('the report states the coverage limits of the very scan that produced it', () => {
  const d = fixture('rep2', { 'big.js': 'const k = crypto.createSign("RSA-SHA256");\n'.repeat(60000), 'ok.js': 'const x = "ECDSA";\n' });
  run([`--path=${d}`, '--output=rp2.json', '--report=rp2.md']);
  const md = fs.readFileSync(path.join(WORK, 'rp2.md'), 'utf8');
  assert(/did not read everything/.test(md), 'a truncated scan produced a report that reads as complete');
});

// ─────────────────────── La urgencia viaja en el documento ───────────────────────
check('urgency is recorded in the CBOM so nothing downstream has to infer it', () => {
  const d = fixture('urg', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\nconst j = "ES256";\nconst k = "X25519";\n' });
  run([`--path=${d}`, '--output=urg.json']);
  const doc = cbom('urg.json');
  const urgency = (name) => {
    const c = doc.components.find((x) => x.name === name);
    return (c.properties || []).find((p) => p.name === 'fractalai:urgency')?.value;
  };
  assert(urgency('ECDSA') === 'deadline', `ECDSA urgency ${urgency('ECDSA')}`);
  assert(urgency('X25519 / X448') === 'harvest', `X25519 urgency ${urgency('X25519 / X448')}`);
  // RSA es `harvest` aunque su primitive sea `pke`: un barrido estatico no puede distinguir
  // transporte de claves de firma, y ante la duda se asume la lectura con exposicion retroactiva.
  // Inferirlo del primitive daba mal justamente este caso.
  assert(urgency('RSA') === 'harvest', `RSA urgency ${urgency('RSA')}; inferring it from the primitive gets this one wrong`);
});

// ─────────────────────── Salidas del paso para el workflow ───────────────────────
check('the step publishes the ratchet and the truncation as usable outputs', () => {
  const d = fixture('outs', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  const go = path.join(WORK, 'go-outs.txt');
  fs.writeFileSync(go, '');
  run([`--path=${d}`, '--output=o.json', '--sarif=o.sarif', '--baseline=blo.json', '--write-baseline=true'], { GITHUB_OUTPUT: go });
  fs.writeFileSync(go, '');
  run([`--path=${d}`, '--output=o.json', '--sarif=o.sarif', '--baseline=blo.json'], { GITHUB_OUTPUT: go });
  const written = fs.readFileSync(go, 'utf8');
  for (const key of ['findings=', 'increased=', 'decreased=', 'truncated=']) {
    assert(written.includes(key), `output ${key} missing from: ${written}`);
  }
  assert(/sarif<<PQC_EOF_[0-9a-f]{32}/.test(written), 'the sarif path is not delimited');
});

// ─────────────── El contrato entre el manifiesto y el escaner ───────────────
// Esta prueba existe por un fallo concreto: se anadio la entrada `report` al escaner y se olvido
// declararla en action.yml, asi que la accion la IGNORABA en silencio y solo un aviso perdido en el
// log decia "Unexpected input(s) 'report'". Las pruebas que llamaban al escaner directamente
// pasaban, porque el agujero estaba en el manifiesto, no en el codigo. Un contrato entre dos
// archivos que nadie comprueba se rompe en el tercer cambio.
check('every input the scanner reads is declared in action.yml and wired through env', () => {
  const scan = fs.readFileSync(SCAN, 'utf8');
  const manifest = fs.readFileSync(path.join(HERE, '..', 'action.yml'), 'utf8');

  // input('PQC_FOO', 'foo', default) -> la pareja (variable de entorno, nombre de la entrada)
  const pairs = [...scan.matchAll(/input\(\s*'([A-Z_]+)'\s*,\s*'([a-z-]+)'/g)]
    .map((m) => ({ env: m[1], name: m[2] }));
  assert(pairs.length >= 8, `expected the scanner to read several inputs, found ${pairs.length}`);

  const declared = new Set([...manifest.matchAll(/^ {2}([a-z][a-z0-9-]*):$/gm)].map((m) => m[1]));
  const wired = new Set([...manifest.matchAll(/^ {8}([A-Z_]+):/gm)].map((m) => m[1]));

  const undeclared = pairs.filter((x) => !declared.has(x.name)).map((x) => x.name);
  assert(undeclared.length === 0, `inputs read by the scanner but not declared in action.yml: ${undeclared}`);

  const unwired = pairs.filter((x) => !wired.has(x.env)).map((x) => `${x.name} (${x.env})`);
  assert(unwired.length === 0, `inputs declared but never passed through env, so the action ignores them: ${unwired}`);
});

check('every output the scanner writes is declared in action.yml', () => {
  const scan = fs.readFileSync(SCAN, 'utf8');
  const manifest = fs.readFileSync(path.join(HERE, '..', 'action.yml'), 'utf8');
  // Las lineas que el escaner escribe en GITHUB_OUTPUT, en sus dos formas.
  const written = new Set([
    ...[...scan.matchAll(/`([a-z]+)=\$\{/g)].map((m) => m[1]),
    ...[...scan.matchAll(/`([a-z]+)<<\$\{/g)].map((m) => m[1]),
  ]);
  assert(written.size >= 4, `expected several step outputs, found ${[...written]}`);
  const outsBlock = manifest.slice(manifest.indexOf('\noutputs:'), manifest.indexOf('\nruns:'));
  for (const name of written) {
    assert(new RegExp(`^ {2}${name}:$`, 'm').test(outsBlock),
      `the scanner writes the step output '${name}' but action.yml does not declare it, so no caller can read it`);
  }
});

// Los pasos de una accion composite NO admiten `continue-on-error`. Si un paso que depende de un
// permiso opcional no se guarda a mano, una falta de permisos tumba el pase de quien nos adopte por
// algo que quiza ni sabe que existe.
check('every optional step guards itself, since composite steps cannot continue-on-error', () => {
  const manifest = fs.readFileSync(path.join(HERE, '..', 'action.yml'), 'utf8');
  // Solo CLAVES reales, no texto: la primera version de esta prueba disparaba por el propio
  // comentario del manifiesto que explica por que no se puede usar continue-on-error.
  const realKey = manifest.split('\n').some((l) => /^\s*continue-on-error\s*:/.test(l) && !/^\s*#/.test(l));
  assert(!realKey, 'action.yml uses continue-on-error as a step key, which composite action steps silently ignore');
  const runsBlock = manifest.slice(manifest.indexOf('\nruns:'));
  // La subida a code scanning y el comentario del pull request dependen de permisos opcionales:
  // ambos deben acabar en `exit 0` o estar encadenados con `||`.
  assert(/exit 0/.test(runsBlock), 'the optional steps do not force a successful exit');
  assert(/\|\|\s*echo/.test(runsBlock), 'the pull-request comment step is not guarded with ||');
});

// ─────────── La insignia: el unico artefacto que propaga sin pedirle permiso a nadie ───────────
const badge = (name) => JSON.parse(fs.readFileSync(path.join(WORK, name), 'utf8'));

check('writes a shields.io endpoint badge, in English and renderable', () => {
  const d = fixture('badge1', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  const r = run([`--path=${d}`, '--output=bg.json', '--badge=bg-badge.json', '--sarif=']);
  assert(r.code === 0, `exit ${r.code}`);
  const b = badge('bg-badge.json');
  assert(b.schemaVersion === 1, 'shields.io requires schemaVersion 1');
  assert(b.label === 'post-quantum', `label ${b.label}`);
  assert(typeof b.message === 'string' && b.message.length > 0, 'no message');
  assert(typeof b.color === 'string', 'no color');
  // Un `isError` verdadero pinta la insignia como fallo. Esto es un inventario, y pintarlo como
  // error seria la version en insignia del mismo error que habria sido emitir SARIF con nivel error.
  assert(b.isError === false, 'the badge must not render as an error');
  // La salida al usuario va en ingles: la lee todo el mundo, no solo nosotros.
  assert(!/famili[ae]|ninguna|mantiene|desde la base|barrido/.test(b.message), `the badge message is not in English: ${b.message}`);
});

// La decision que decide si esto propaga algo. Un repositorio con cientos de ocurrencias no eligio
// empezar ahi, y una insignia que lo pinta de rojo el primer dia no la pone nadie en su README;
// entonces no propaga nada y el mecanismo entero no sirve.
check('the badge never shames a repository for where it started', () => {
  const d = fixture('badge2', { 'a.js': 'const k = "RSA";\nconst j = "ECDSA";\nconst x = "X25519";\nconst e = "Ed25519";\nconst dd = "DSA";\n' });
  run([`--path=${d}`, '--output=bg2.json', '--badge=bg2-badge.json', '--sarif=']);
  const b = badge('bg2-badge.json');
  assert(b.color !== 'red', 'a first-day scan must not render red');
  assert(!/critical|fail|danger|bad/i.test(b.color), `alarming colour on a first scan: ${b.color}`);
  assert(!/vulnerable|insecure|unsafe|risk/i.test(b.message), `accusatory wording: ${b.message}`);
});

check('the badge rewards movement: holding, down and up each read differently', () => {
  const d = fixture('badge3', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\nconst k = "X25519";\n' });
  run([`--path=${d}`, '--output=b3.json', '--badge=b3-badge.json', '--baseline=b3-bl.json', '--write-baseline=true', '--sarif=']);

  run([`--path=${d}`, '--output=b3.json', '--badge=b3-badge.json', '--baseline=b3-bl.json', '--sarif=']);
  const holding = badge('b3-badge.json');
  assert(/holding/.test(holding.message), `unchanged should read as holding: ${holding.message}`);
  assert(holding.color === 'blue', `unchanged colour ${holding.color}`);

  fs.writeFileSync(path.join(WORK, d, 'a.js'), 'const x = 1;\n');
  run([`--path=${d}`, '--output=b3.json', '--badge=b3-badge.json', '--baseline=b3-bl.json', '--sarif=']);
  const better = badge('b3-badge.json');
  assert(/−|-\d/.test(better.message), `improvement should be visible: ${better.message}`);
  assert(better.color === 'brightgreen', `improvement colour ${better.color}`);

  fs.writeFileSync(path.join(WORK, d, 'a.js'), 'const s = crypto.createSign("RSA-SHA256");\nconst k = "X25519";\nconst n = crypto.createECDH("prime256v1");\n');
  run([`--path=${d}`, '--output=b3.json', '--badge=b3-badge.json', '--baseline=b3-bl.json', '--sarif=']);
  const worse = badge('b3-badge.json');
  assert(/\+\d/.test(worse.message), `a regression should be visible: ${worse.message}`);
  // Ambar y no rojo: una subida es una señal para el equipo, no una infraccion publica. El rojo
  // invita a quitar la insignia, y entonces se pierde la señal entera.
  assert(worse.color === 'orange', `a regression should be amber, not ${worse.color}`);
});

check('nothing about the adopter reaches us: the badge is a local file', () => {
  const d = fixture('badge4', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  run([`--path=${d}`, '--output=b4.json', '--badge=b4-badge.json', '--sarif=']);
  const raw = fs.readFileSync(path.join(WORK, 'b4-badge.json'), 'utf8');
  // Un servidor de insignias nuestro habria sido mas facil y habria roto la unica promesa que hace
  // adoptable esto en banca: que nada sale de su runner. La insignia se renderiza desde SU repo.
  assert(!/fractalai\.net\.co|api\./.test(raw), `the badge points at a server of ours: ${raw}`);
  assert(!raw.includes(d), 'the badge leaks a path from the scanned repository');
});

// ───────── Truncacion REAL contra exclusion deliberada: una alarma que suena siempre no es alarma ─────────
check('excluding our own artefacts does not count as lost coverage', () => {
  const d = fixture('excl', { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  // Un CBOM y una linea base ya presentes, que es el estado NORMAL de un repositorio que nos usa.
  fs.writeFileSync(path.join(WORK, d, 'cbom.json'), JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [] }));
  fs.writeFileSync(path.join(WORK, d, 'pqc-baseline.json'), JSON.stringify({ tool: 'pqc-readiness-scan', counts: { rsa: 1 } }));
  const r = run([`--path=${d}`, '--output=ex.json', '--badge=ex-badge.json', '--report=ex.md', '--sarif=']);
  // Si cada corrida normal grita «truncado», a la tercera vez nadie mira el aviso, justo el dia en
  // que es verdad. La alarma se reserva para la cobertura perdida de SU codigo.
  assert(!/COVERAGE WAS TRUNCATED/.test(r.out), 'a normal run cried wolf about truncation');
  assert(!/partial scan/.test(fs.readFileSync(path.join(WORK, 'ex-badge.json'), 'utf8')), 'the badge said partial scan on a normal run');
  const md = fs.readFileSync(path.join(WORK, 'ex.md'), 'utf8');
  assert(/Excluded on purpose/.test(md), 'the deliberate exclusion was hidden instead of reported');
  assert(!/did not read everything/.test(md), 'a normal run claimed it had not read everything');
  // Pero sigue CONTANDO en el documento: quien reciba el CBOM debe poder auditar ambas cosas.
  const limits = cbom('ex.json').metadata.properties.find((p) => p.name === 'fractalai:coverage_limits').value;
  assert(/excluded on purpose/.test(limits), 'the CBOM hid the deliberate exclusion');
});

check('real truncation still shouts, and marks the badge and the output', () => {
  const d = fixture('trunc2', { 'big.js': 'const k = crypto.createSign("RSA-SHA256");\n'.repeat(60000), 'ok.js': 'const x = "ECDSA";\n' });
  const go = path.join(WORK, 'go-tr.txt');
  fs.writeFileSync(go, '');
  const r = run([`--path=${d}`, '--output=tr.json', '--badge=tr-badge.json', '--sarif='], { GITHUB_OUTPUT: go });
  assert(/COVERAGE WAS TRUNCATED/.test(r.out), 'real truncation was silent');
  assert(/partial scan/.test(fs.readFileSync(path.join(WORK, 'tr-badge.json'), 'utf8')), 'the badge hid real truncation');
  assert(/truncated=true/.test(fs.readFileSync(go, 'utf8')), 'the truncated output was not set');
});

// ─────────────── FN-DSA / Falcon: tercer estado «en revisión», nunca «vulnerable» ───────────────
const prop = (c, n) => ((c.properties || []).find((p) => p.name === n) || {}).value;
const reviewComp = (doc) => doc.components.find((c) => prop(c, 'fractalai:status') === 'en-revision');

check('detects every crypto spelling of FN-DSA / Falcon as under review', () => {
  const spellings = [
    'oqs.Signature("Falcon-512")', 'oqs.Signature("Falcon-1024")', 'OQS_SIG_alg_falcon_512',
    'OQS_SIG_alg_falcon_padded_1024', 'PQCLEAN_FALCON512_CLEAN_crypto_sign', 'from pqcrypto.sign.falcon_1024 import sign',
    'import { falcon512 } from "@noble/post-quantum/falcon"', 'use pqcrypto_falcon::falcon1024;', 'const alg = "FN-DSA";',
    'let k = fn_dsa::KeyPairGenerator::default();', 'const std = "FIPS 206";', 'import org.bouncycastle.pqc.crypto.falcon.FalconSigner;',
  ];
  for (const [i, line] of spellings.entries()) {
    const d = fixture(`fal${i}`, { 'a.src.ts': line + '\n' });
    run([`--path=${d}`, `--output=fal${i}.json`]);
    const doc = cbom(`fal${i}.json`);
    const c = reviewComp(doc);
    assert(c, `not detected as under review: ${line}`);
    assert(Number(prop(c, 'fractalai:occurrences')) >= 1, `no code occurrence counted for: ${line}`);
    assert(vulnNames(doc).length === 0, `reported as VULNERABLE: ${line} -> ${vulnNames(doc)}`);
  }
});

check('the Falcon WSGI web framework and the word "falcon" are never flagged', () => {
  const d = fixture('falconweb', {
    'app.py': 'import falcon\nfrom falcon import App, Request\napp = falcon.App()\nclass Res:\n    def on_get(self, req: falcon.Request, resp):\n        resp.status = falcon.HTTP_200\n',
    'requirements.txt': 'falcon==3.1.3\nfalcon-cors>=1.1\n',
    'pyproject.toml': '[project]\ndependencies = ["falcon>=3.1", "falcon-auth2"]\n',
    'b.ts': 'const hobby = "falconry"; const bird = "Peregrine Falcon"; const jet = "Falcon 9"; const port = 5120;\n',
    'c.go': 'falconCount := 512\nvar FalconHeavy = 1024\n',
  });
  run([`--path=${d}`, '--output=falconweb.json']);
  const doc = cbom('falconweb.json');
  assert(!reviewComp(doc), `the Falcon web framework or plain prose was flagged: ${JSON.stringify(reviewComp(doc)?.evidence)}`);
  assert(vulnNames(doc).length === 0, `false positive: ${vulnNames(doc)}`);
});

check('FN-DSA is no longer misreported as legacy DSA', () => {
  const d = fixture('fndsa', { 'a.ts': 'const a = "FN-DSA-512", b = "FN_DSA_1024", c = "fndsa";\n' });
  run([`--path=${d}`, '--output=fndsa.json']);
  const doc = cbom('fndsa.json');
  assert(!vulnNames(doc).includes('DSA'), 'FN-DSA was reported as legacy DSA');
  assert(reviewComp(doc), 'FN-DSA was not reported as under review');
});

check('the advisory changes no count, badge, baseline or gate', () => {
  const d = fixture('advnum', { 'a.ts': 'const s = oqs.Signature("Falcon-512");\nconst k = crypto.createECDH("prime256v1");\n' });
  const only = fixture('advonly', { 'a.ts': 'const s = oqs.Signature("Falcon-1024");\n' });
  const go = path.join(WORK, 'go-adv.txt');
  fs.writeFileSync(go, '');
  const r = run([`--path=${only}`, '--output=advonly.json', '--badge=adv-badge.json', '--fail-on-findings=true',
    '--baseline=adv-base.json', '--write-baseline=true'], { GITHUB_OUTPUT: go });
  assert(r.code === 0, `fail-on-findings tripped on an advisory alone (exit ${r.code})`);
  const outs = fs.readFileSync(go, 'utf8');
  assert(/findings=0/.test(outs), 'the advisory was counted as a finding');
  assert(/advisories=1/.test(outs), 'the advisories output was not published');
  assert(/nothing matched/.test(fs.readFileSync(path.join(WORK, 'adv-badge.json'), 'utf8')), 'the badge moved because of an advisory');
  const base = JSON.parse(fs.readFileSync(path.join(WORK, 'adv-base.json'), 'utf8'));
  assert(Object.keys(base.counts).length === 0, `the advisory entered the baseline: ${JSON.stringify(base.counts)}`);
  const total = (doc) => doc.metadata.properties.find((p) => p.name === 'fractalai:occurrences_total').value;
  const ctl = fixture('advctl', { 'a.ts': 'const s = 1;\nconst k = crypto.createECDH("prime256v1");\n' });
  run([`--path=${d}`, '--output=advnum.json']);
  run([`--path=${ctl}`, '--output=advctl.json']);
  assert(total(cbom('advnum.json')) === total(cbom('advctl.json')),
    `occurrences_total counted the advisory: ${total(cbom('advnum.json'))} vs ${total(cbom('advctl.json'))} without it`);
});

check('the advisory travels in the CBOM, SARIF (note) and report, and never says broken', () => {
  const d = fixture('advout', { 'sig.py': 'signer = oqs.Signature("Falcon-512")\n' });
  run([`--path=${d}`, '--output=advout.json', '--sarif=advout.sarif', '--report=advout.md']);
  const c = reviewComp(cbom('advout.json'));
  assert(c && c['bom-ref'] === 'crypto/under-review/fn-dsa', 'missing under-review component');
  assert(prop(c, 'fractalai:status_label') === 'under review', 'missing English status label');
  assert(/rango fijo 2/.test(prop(c, 'fractalai:advisory_es')), 'missing Spanish one-line reason');
  assert(/Falcon keys/.test(prop(c, 'fractalai:advisory')) && /FIPS 206/.test(prop(c, 'fractalai:advisory')), 'advisory reason incomplete');
  assert(/cirg\.org/.test(prop(c, 'fractalai:advisory_sources')) && /formal-math/.test(prop(c, 'fractalai:advisory_sources')), 'advisory sources missing');
  assert(c.evidence.occurrences[0].location === 'sig.py', 'advisory location missing');
  const sarif = JSON.parse(fs.readFileSync(path.join(WORK, 'advout.sarif'), 'utf8'));
  const res = sarif.runs[0].results.filter((x) => x.ruleId === 'pqc/fn-dsa-under-review');
  assert(res.length === 1 && res.every((x) => x.level === 'note'), 'SARIF advisory missing or not at level note');
  const rule = sarif.runs[0].tool.driver.rules.find((x) => x.id === 'pqc/fn-dsa-under-review');
  assert(rule && !rule.properties['security-severity'], 'the advisory rule carries a security severity');
  const md = fs.readFileSync(path.join(WORK, 'advout.md'), 'utf8');
  assert(/Under review \(advisory, not counted\)/.test(md), 'the report has no under-review section');
  const all = [JSON.stringify(cbom('advout.json')), JSON.stringify(sarif), md].join('\n');
  assert(!/broken|\broto\b|\brota\b/i.test(all), 'an output calls FN-DSA broken');
});

check('a Falcon mention only in docs or comments is inventoried but not advised in SARIF', () => {
  const d = fixture('advdoc', { 'README.md': 'We evaluated Falcon-512.\n', 'a.ts': '// TODO: try FN-DSA later\n' });
  run([`--path=${d}`, '--output=advdoc.json', '--sarif=advdoc.sarif']);
  const c = reviewComp(cbom('advdoc.json'));
  assert(c && prop(c, 'fractalai:occurrences') === '0', 'doc/comment mentions counted as code');
  const sarif = JSON.parse(fs.readFileSync(path.join(WORK, 'advdoc.sarif'), 'utf8'));
  assert(!sarif.runs[0].results.some((x) => x.ruleId === 'pqc/fn-dsa-under-review'), 'SARIF annotated a doc mention');
});

// ─────────────── E13: isogenias (SQIsign, PRISM, MIKE, SCALLOP) en revisión, 22-dic-2026 ───────────────
// Mismo tercer estado que FN-DSA. Lo que importa aquí es el contexto: `prism`, `mike` y `scallop`
// son palabras comunes (prismjs, Prisma, Atala PRISM, un contacto llamado Mike, scallopy, CSS) y
// marcarlas sería ruido que nadie volvería a leer. SQIsign no es palabra común y basta su nombre.
const ISOGENY_IDS = ['sqisign', 'prism', 'mike', 'scallop'];
const reviewIds = (doc) => doc.components.filter((c) => prop(c, 'fractalai:status') === 'en-revision').map((c) => c['bom-ref'].split('/').pop());
const ISOGENY_POSITIVE = [
  ['sqisign', 'p01.c', 'const char *alg = OQS_SIG_alg_sqisign_lvl1;'],
  ['sqisign', 'p02.py', 'sig = oqs.Signature("SQIsign-lvl1")'],
  ['sqisign', 'p03.rs', 'use pqcrypto_sqisign::sqisign_lvl3;'],
  ['sqisign', 'p04.py', 'from pqcrypto.sign.sqisign_lvl5 import sign'],
  ['sqisign', 'p05.c', 'int rc = sqisign_keypair(pk, sk);'],
  ['sqisign', 'p06.c', 'crypto_sign_sqisign_lvl1(sm, &smlen, m, mlen, sk);'],
  ['sqisign', 'p07.toml', 'pqcrypto-sqisign = "0.1.0"'],
  ['sqisign', 'p08.ts', 'const alg = "SQIsign";'],
  ['sqisign', 'p09.ts', 'const v = new SQIsignHD(params);'],
  ['sqisign', 'p10.go', 's, err := sqisign.NewSigner(sqisign.Level1)'],
  ['prism', 'p11.c', 'int rc = prism_sign(sig, msg, mlen, sk);'],
  ['prism', 'p12.c', 'PRISM_keygen(&pk, &sk);'],
  ['prism', 'p13.py', 'sig = PRISM.sign(msg)  # isogeny-based PRISM signature'],
  ['prism', 'p14.ts', 'const s = new PrismSignature(supersingularCurve);'],
  ['prism', 'p15.rs', 'let kp = prism_id::keygen(&isogeny_params);'],
  ['mike', 'p16.py', 'kem = RigorousMIKE_V(params)'],
  ['mike', 'p17.c', 'int rc = mike_kem_keypair(pk, sk);'],
  ['mike', 'p18.c', 'tensor_mike_encaps(ct, ss, pk);'],
  ['mike', 'p19.py', 'scheme = "⊗-MIKE"'],
  ['mike', 'p20.ts', 'const kem = new MIKE(isogenyParams); // supersingular KEM'],
  ['scallop', 'p21.c', 'SCALLOP_HD_group_action(E, ideal);'],
  ['scallop', 'p22.py', 'pk = pearl_scallop_keygen(seed)'],
  ['scallop', 'p23.ts', 'const ga = scallopGroupAction(curve);'],
  ['scallop', 'p24.py', 'E2 = scallop.action(E, ideal)  # SCALLOP isogeny group action'],
];
const ISOGENY_NEGATIVE = {
  'n01.ts': 'const name = "Mike";', 'n02.py': 'mike.send(email)', 'n03.py': 'MIKE = "alpha"  # NATO phonetic alphabet',
  'n04.ts': "{ contactName: 'Mike Smith', company: 'Acme' }", 'n05.ts': "import Prism from 'prismjs';", 'n06.ts': 'Prism.highlightAll();',
  'n07.ts': "import { PrismaClient } from '@prisma/client';",
  'n08.json': '{ "dependencies": { "prism-react-renderer": "^2.0.0", "prismjs": "^1.29.0" } }',
  'n09.ts': "{ companyName: 'Atala PRISM (Cardano)', industry: 'government' }",
  'n10.md': 'Robotic process automation vendors (UiPath, Blue Prism) operate in enterprise environments.',
  'n11.py': 'PRISM was a surveillance program disclosed in 2013.', 'n12.c': 'int prism_signal = 3;',
  'n13.ts': 'function prismSignup(user) { return user; }', 'n14.py': 'MODE_PRISM = 2', 'n15.py': 'scallop = Seafood("scallop")',
  'n16.py': 'import scallopy', 'n17.css': '.edge { border-style: scallop; }', 'n18.ts': 'class ScallopShell extends Shape {}',
  'n19.c': 'int mike_kemp = 1;', 'n20.ts': 'const geometry = new PrismGeometry(3, 1); // triangular prism',
  'n21.ts': '// TODO(mike): review this prism shader', 'n22.py': 'sig = sqi_score + signal  # unrelated',
  'n23.ts': 'const msg = "Mike from sales asked about the prism logo";',
  'n24.md': 'Mike reviewed the lattice and isogeny section of the roadmap.',
};

check('E13: detects SQIsign, PRISM, MIKE and SCALLOP in cryptographic context as under review, under the right id', () => {
  for (const [id, file, line] of ISOGENY_POSITIVE) {
    const d = fixture(`iso-${file}`, { [file]: line + '\n' });
    run([`--path=${d}`, `--output=iso-${file}.json`]);
    const doc = cbom(`iso-${file}.json`);
    const ids = reviewIds(doc).filter((x) => ISOGENY_IDS.includes(x));
    assert(ids.length === 1 && ids[0] === id, `${line} -> expected [${id}], got [${ids}]`);
    const c = doc.components.find((x) => x['bom-ref'] === `crypto/under-review/${id}`);
    assert(Number(prop(c, 'fractalai:occurrences')) >= 1, `no code occurrence counted for: ${line}`);
    assert(vulnNames(doc).length === 0, `reported as VULNERABLE: ${line} -> ${vulnNames(doc)}`);
  }
});

check('E13: bare "mike", "prism" and "scallop" (people, prismjs, Prisma, Atala PRISM, seafood, CSS) are never flagged', () => {
  const d = fixture('isoneg', ISOGENY_NEGATIVE);
  run([`--path=${d}`, '--output=isoneg.json']);
  const doc = cbom('isoneg.json');
  const ids = reviewIds(doc).filter((x) => ISOGENY_IDS.includes(x));
  assert(ids.length === 0, `false positive(s): ${ids.map((id) => JSON.stringify(doc.components.find((c) => c['bom-ref'] === `crypto/under-review/${id}`).properties))}`);
});

check('E13: the isogeny advisories change no count, badge, baseline, gate or occurrences_total', () => {
  const only = fixture('isoonly', { 'a.c': 'int rc = sqisign_keypair(pk, sk);\nPRISM_keygen(&pk, &sk);\nint r2 = mike_kem_keypair(pk, sk);\nSCALLOP_HD_group_action(E, ideal);\n' });
  const go = path.join(WORK, 'go-iso.txt');
  fs.writeFileSync(go, '');
  const r = run([`--path=${only}`, '--output=isoonly.json', '--badge=iso-badge.json', '--fail-on-findings=true',
    '--baseline=iso-base.json', '--write-baseline=true'], { GITHUB_OUTPUT: go });
  assert(r.code === 0, `fail-on-findings tripped on advisories alone (exit ${r.code})`);
  const outs = fs.readFileSync(go, 'utf8');
  assert(/findings=0/.test(outs), 'an isogeny advisory was counted as a finding');
  assert(/advisories=4/.test(outs), `expected advisories=4, got ${(outs.match(/advisories=\d+/) || [])[0]}`);
  assert(/nothing matched/.test(fs.readFileSync(path.join(WORK, 'iso-badge.json'), 'utf8')), 'the badge moved because of an advisory');
  const base = JSON.parse(fs.readFileSync(path.join(WORK, 'iso-base.json'), 'utf8'));
  assert(Object.keys(base.counts).length === 0, `an advisory entered the baseline: ${JSON.stringify(base.counts)}`);
  const total = (doc) => doc.metadata.properties.find((p) => p.name === 'fractalai:occurrences_total').value;
  const d = fixture('isonum', { 'a.ts': 'const v = new SQIsignHD(p);\nconst k = crypto.createECDH("prime256v1");\n' });
  const ctl = fixture('isoctl', { 'a.ts': 'const v = 1;\nconst k = crypto.createECDH("prime256v1");\n' });
  run([`--path=${d}`, '--output=isonum.json']);
  run([`--path=${ctl}`, '--output=isoctl.json']);
  assert(total(cbom('isonum.json')) === total(cbom('isoctl.json')), 'occurrences_total counted an isogeny advisory');
  assert(JSON.stringify(vulnNames(cbom('isonum.json'))) === JSON.stringify(vulnNames(cbom('isoctl.json'))), 'findings changed with an isogeny advisory');
});

check('E13: the isogeny advisories cite the paper as unreviewed and conditional, at SARIF level note, and never say broken', () => {
  const d = fixture('isoout', { 'sig.py': 'sig = oqs.Signature("SQIsign-lvl1")\n', 'ga.c': 'SCALLOP_HD_group_action(E, ideal);\n' });
  run([`--path=${d}`, '--output=isoout.json', '--sarif=isoout.sarif', '--report=isoout.md']);
  const doc = cbom('isoout.json');
  const sq = doc.components.find((c) => c['bom-ref'] === 'crypto/under-review/sqisign');
  const sc = doc.components.find((c) => c['bom-ref'] === 'crypto/under-review/scallop');
  assert(sq && sc, 'missing isogeny under-review components');
  for (const c of [sq, sc]) {
    assert(prop(c, 'fractalai:status_label') === 'under review', 'missing English status label');
    assert(/2612\.05516v1/.test(prop(c, 'fractalai:advisory')) && /not checked by any human/.test(prop(c, 'fractalai:advisory')), 'advisory does not cite the paper as unreviewed');
    assert(/hexagonmath\.org/.test(prop(c, 'fractalai:advisory_sources')) && /pqc-forum/.test(prop(c, 'fractalai:advisory_sources')), 'advisory sources missing');
    assert(/sin revision humana/.test(prop(c, 'fractalai:advisory_es')), 'missing Spanish one-line reason');
  }
  assert(/GRH/.test(prop(sq, 'fractalai:advisory')) && /not practical/.test(prop(sq, 'fractalai:advisory')), 'SQIsign advisory omits the GRH condition or practicality');
  assert(/Theorem F/.test(prop(sc, 'fractalai:advisory')) && /CSIDH/.test(prop(sc, 'fractalai:advisory')), 'SCALLOP advisory omits Theorem F or the CSIDH exclusion');
  const sarif = JSON.parse(fs.readFileSync(path.join(WORK, 'isoout.sarif'), 'utf8'));
  for (const id of ['sqisign', 'scallop']) {
    const res = sarif.runs[0].results.filter((x) => x.ruleId === `pqc/${id}-under-review`);
    assert(res.length === 1 && res[0].level === 'note', `SARIF advisory for ${id} missing or not at level note`);
    const rule = sarif.runs[0].tool.driver.rules.find((x) => x.id === `pqc/${id}-under-review`);
    assert(rule && !rule.properties['security-severity'], `the ${id} advisory rule carries a security severity`);
  }
  const md = fs.readFileSync(path.join(WORK, 'isoout.md'), 'utf8');
  const all = [JSON.stringify(doc), JSON.stringify(sarif), md].join('\n');
  assert(!/broken|\broto\b|\brota\b|quantum-proof|certified/i.test(all), 'an output calls an isogeny scheme broken or overclaims');
});

check('E13 red team: a 2 MB file of bare PRISM/MIKE/SCALLOP tokens scans in seconds, not minutes (no O(k*n) lookaround)', () => {
  const line = 'PRISM MIKE SCALLOP '.repeat(10450).slice(0, 199000);
  const d = fixture('iso-redos', { 'big.js': (line + '\n').repeat(10) });
  const t0 = Date.now();
  const r = run([`--path=${d}`, '--output=iso-redos.json']);
  const dt = Date.now() - t0;
  assert(r.code === 0, `scan failed (exit ${r.code})`);
  assert(dt < 15000, `pathological file took ${dt} ms (was ~157 s before the fix)`);
  assert(reviewIds(JSON.parse(fs.readFileSync(path.join(WORK, 'iso-redos.json'), 'utf8'))).length === 0, 'bare tokens without context were flagged');
});
check('E13 red team: a dense line of PRISM_id next to "isogeny" stays linear (no quadratic overlap check)', () => {
  const line = ('isogeny ' + 'PRISM_id '.repeat(22200)).slice(0, 199000);
  const d = fixture('iso-dense', { 'big.js': (line + '\n').repeat(10) });
  const t0 = Date.now();
  const r = run([`--path=${d}`, '--output=iso-dense.json']);
  const dt = Date.now() - t0;
  assert(r.code === 0, `scan failed (exit ${r.code})`);
  assert(dt < 8000, `dense file took ${dt} ms (a per-token overlap scan made it ~16 s)`);
  const doc = JSON.parse(fs.readFileSync(path.join(WORK, 'iso-dense.json'), 'utf8'));
  const c = doc.components.find((x) => x['bom-ref'] === 'crypto/under-review/prism');
  // 22 110 whole «PRISM_id» per line, 10 lines; the bare-token pass must not count them a second time.
  assert(c && Number(prop(c, 'fractalai:occurrences')) === 221100, `PRISM occurrences: ${c && prop(c, 'fractalai:occurrences')} (want 221100)`);
});
check('E13 red team: libsqisign is detected; context still gates bare tokens and is not double counted', () => {
  const d = fixture('iso-rt2', { 'a.c': 'void *h = dlopen("libsqisign.so", RTLD_NOW);\n', 'b.py': 'k = pearl_scallop_keygen(s)  # SCALLOP isogeny\n' });
  run([`--path=${d}`, '--output=iso-rt2.json']);
  const doc = JSON.parse(fs.readFileSync(path.join(WORK, 'iso-rt2.json'), 'utf8'));
  const c = (id) => doc.components.find((x) => x['bom-ref'] === `crypto/under-review/${id}`);
  assert(c('sqisign') && Number(prop(c('sqisign'), 'fractalai:occurrences')) === 1, 'libsqisign not detected');
  assert(c('scallop') && Number(prop(c('scallop'), 'fractalai:occurrences')) === 1, `SCALLOP double counted or missed: ${c('scallop') && prop(c('scallop'), 'fractalai:occurrences')}`);
});

check('E13 R2: SQI-signal, prism_id / prismId and inflected "scallops" next to a context word are not flagged; true positives still are', () => {
  const neg = { 'r1.c': 'int sqi_signal = modem_sqi();', 'r2.ts': 'const s = sqiSignal(); const t = "SQIsignificance";',
    'r3.ts': 'const prismId = req.params.prismId;', 'r4.ts': 'await db.prism.update({ where: { prism_id: id } });',
    'r5.ts': 'dispatch(groupAction({ name: "scallops" }));', 'r6.css': '.x { border: scalloped; } /* csidh */ .y{}' };
  const d = fixture('iso-r2neg', neg);
  run([`--path=${d}`, '--output=iso-r2neg.json']);
  const ids = reviewIds(cbom('iso-r2neg.json')).filter((x) => ISOGENY_IDS.includes(x));
  assert(ids.length === 0, `R2 false positive(s): ${ids}`);
  const pos = fixture('iso-r2pos', { 'a.rs': 'let kp = prism_id::keygen(&isogeny_params);\n', 'b.ts': 'const ga = scallopGroupAction(curve);\n', 'c.c': 'void *h = dlopen("libsqisign.so", RTLD_NOW);\n' });
  run([`--path=${pos}`, '--output=iso-r2pos.json']);
  const got = reviewIds(cbom('iso-r2pos.json')).filter((x) => ISOGENY_IDS.includes(x)).sort();
  assert(JSON.stringify(got) === JSON.stringify(['prism', 'scallop', 'sqisign']), `R2 lost a true positive: ${got}`);
});

// ───────────────────────── National profiles (v1.4.0) ─────────────────────────
// Every rule of a profile must carry a verbatim quote, a section and an https source. The suite
// proves the shipped profiles meet that, that a profile without a quote is REFUSED (not skipped),
// that the outcomes on a known repository are the expected ones, that the conflicts section says
// where the guides diverge, and that without `profile` every output is byte-identical to v1.3.0.
const ACTION = path.join(HERE, '..');
const PROFILES = await import(new URL('../profiles.mjs', import.meta.url).href);
const shipped = PROFILES.listProfiles();
const loadP = (id) => JSON.parse(fs.readFileSync(path.join(ACTION, 'profiles', `${id}.json`), 'utf8'));
const citesOf = (p) => [
  ...Object.values(p.hybrid).filter((h) => h.cite).map((h) => h.cite),
  ...Object.values(p.targets).map((t) => t.cite),
  ...p.rules.map((r) => r.cite),
  ...(p.security_level ? [p.security_level.cite, ...Object.values(p.security_level.components).map((d) => d.cite)] : []),
];
// The seven profiles of v1.4.0, in the order `all` listed them then. The frozen v1.4.0 outputs were
// made with `all`; now that `all` also includes the NCA profiles, the comparison names the seven.
const V140_PROFILES = 'anssi,asd-ism,bsi,cccs,cnsa2,ncsc,nist-ir-8547';

check('every shipped national profile loads and validates', () => {
  for (const id of ['nist-ir-8547', 'cnsa2', 'bsi', 'anssi', 'asd-ism', 'ncsc', 'cccs', 'nca-ncs2-moderate', 'nca-ncs2-advanced']) assert(shipped.includes(id), `missing profile ${id}`);
  for (const id of shipped) {
    const errs = PROFILES.validateProfile(loadP(id));
    assert(errs.length === 0, `${id}: ${errs.join('; ')}`);
  }
});

check('every rule, target and hybrid posture of every profile carries a quote, a section and an https source', () => {
  let n = 0;
  for (const id of shipped) {
    const p = loadP(id);
    for (const c of citesOf(p)) {
      n++;
      assert(typeof c.quote === 'string' && c.quote.trim().length >= 15, `${id}: a cite has no real quote`);
      assert(typeof c.section === 'string' && c.section.trim(), `${id}: a cite has no section`);
      const s = p.sources.find((x) => x.id === c.source);
      assert(s && /^https:\/\//.test(s.url), `${id}: a cite has no https source`);
      assert(/^\d{4}-\d{2}-\d{2}$/.test(s.read_on), `${id}: source ${s.id} has no read_on date`);
    }
    for (const r of p.rules) assert(!/(complian|certif|conform)/i.test(r.summary), `${id}/${r.id}: our own summary claims compliance or certification`);
  }
  assert(n >= 100, `expected 100+ citations across profiles, found ${n}`);
});

check('sabotage: a profile whose rule has no quote, no section or no source is refused', () => {
  const base = loadP('cnsa2');
  const mutate = (f) => { const p = JSON.parse(JSON.stringify(base)); f(p); return PROFILES.validateProfile(p); };
  assert(mutate((p) => { delete p.rules[0].cite.quote; }).some((e) => /no verbatim quote/.test(e)), 'missing quote accepted');
  assert(mutate((p) => { p.rules[0].cite.quote = '   '; }).some((e) => /no verbatim quote/.test(e)), 'blank quote accepted');
  assert(mutate((p) => { delete p.rules[0].cite.section; }).some((e) => /section/.test(e)), 'missing section accepted');
  assert(mutate((p) => { p.rules[0].cite.source = 'nowhere'; }).some((e) => /unknown source/.test(e)), 'unknown source accepted');
  assert(mutate((p) => { p.sources[0].url = 'http://example.com/x'; }).some((e) => /https/.test(e)), 'plain-http source accepted');
  assert(mutate((p) => { delete p.hybrid.kex.cite; }).some((e) => /hybrid\.kex/.test(e)), 'uncited hybrid posture accepted');
  assert(mutate((p) => { p.rules[0].subjects.push('rsa'); }).some((e) => /already ruled/.test(e)), 'a subject ruled twice was accepted');
  assert(mutate((p) => { p.rules[0].outcome = 'compliant'; }).some((e) => /outcome/.test(e)), 'an outcome outside the three was accepted');
  assert(mutate((p) => { p.rules[0].cite.quote = 'One. Two. Three. Four.'; }).some((e) => /two sentences/.test(e)), 'an over-long quote was accepted');
});

check('sabotage: the scanner refuses to run with an uncited or unknown profile', () => {
  // A copy of the action with one quote deleted from one profile on disk.
  const copy = path.join(WORK, 'action-copy');
  fs.mkdirSync(path.join(copy, 'profiles'), { recursive: true });
  for (const f of ['scan.mjs', 'profiles.mjs']) fs.copyFileSync(path.join(ACTION, f), path.join(copy, f));
  for (const id of shipped) fs.copyFileSync(path.join(ACTION, 'profiles', `${id}.json`), path.join(copy, 'profiles', `${id}.json`));
  const p = loadP('bsi'); delete p.rules[1].cite.quote;
  fs.writeFileSync(path.join(copy, 'profiles', 'bsi.json'), JSON.stringify(p));
  const d = fixture('sab', { 'a.ts': 'const k = ml_kem768.keygen();\n' });
  const r1 = spawnSync(process.execPath, [path.join(copy, 'scan.mjs'), `--path=${d}`, '--output=sab.json', '--profile=bsi'], { cwd: WORK, encoding: 'utf8' });
  assert(r1.status === 2 && /no verbatim quote/.test(r1.stderr), `an uncited profile was used (exit ${r1.status}) ${r1.stderr}`);
  assert(!fs.existsSync(path.join(WORK, 'sab.json')), 'a CBOM was written with an uncited profile');
  const r2 = run([`--path=${d}`, '--output=sab2.json', '--profile=atlantis']);
  assert(r2.code === 2 && /unknown profile/.test(r2.out), `an unknown profile was accepted (exit ${r2.code})`);
});

// CRLF is folded too: a Windows checkout with autocrlf rewrites the golden files, not the scanner.
const goldenNorm = (s) => s
  .replace(/\r\n/g, '\n')
  .replace(/"serialNumber": "urn:uuid:[0-9a-f-]+"/g, '"serialNumber": "<uuid>"')
  .replace(/"(timestamp|created_at)": "[^"]+"/g, '"$1": "<time>"')
  .replace(/Generated \S+ by/g, 'Generated <time> by')
  .replace(/PQC_EOF_[0-9a-f]{32}/g, 'PQC_EOF_<rand>')
  .replace(/1\.[3456789]\.0|1\.8\.1/g, '<version>');

check('without `profile`, every output is byte-identical to v1.3.0 (golden files from commit 3909a6c; v1.7.0 lowered the unparameterised PQC level on purpose)', () => {
  const GOLD = path.join(HERE, 'golden', 'v1.3.0');
  for (const c of ['vulnerable', 'resistant', 'profiles-demo']) {
    const work = path.join(WORK, `gold-${c}`);
    fs.rmSync(work, { recursive: true, force: true });
    fs.cpSync(path.join(HERE, 'fixtures', c), path.join(work, 'src'), { recursive: true });
    const go = path.join(work, 'gh-output.txt');
    const sum = path.join(work, 'summary.md');
    const r = spawnSync(process.execPath, [SCAN, '--path=src', '--output=cbom.json', '--sarif=pqc.sarif', '--report=report.md',
      '--badge=badge.json', '--baseline=baseline.json', '--write-baseline=true'], {
      cwd: work, encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: go, GITHUB_STEP_SUMMARY: sum, GITHUB_ACTIONS: '', GITHUB_WORKSPACE: '', PQC_PROFILE: '' },
    });
    assert(r.status === 0, `${c}: exit ${r.status}`);
    fs.writeFileSync(path.join(work, 'stdout.txt'), r.stdout);
    for (const f of ['stdout.txt', 'cbom.json', 'pqc.sarif', 'report.md', 'badge.json', 'baseline.json', 'gh-output.txt', 'summary.md']) {
      const want = goldenNorm(fs.readFileSync(path.join(GOLD, c, f), 'utf8'));
      const got = goldenNorm(fs.readFileSync(path.join(work, f), 'utf8'));
      if (want !== got) {
        let i = 0; while (i < want.length && want[i] === got[i]) i++;
        throw new Error(`${c}/${f} differs from v1.3.0 at byte ${i}: …${JSON.stringify(got.slice(Math.max(0, i - 40), i + 40))}`);
      }
    }
  }
});

check('the pull-request comment without profiles is identical to v1.3.0', () => {
  const GOLD = path.join(HERE, 'golden', 'v1.3.0', 'profiles-demo');
  const env = { GH_TOKEN: 'x', REPO: 'o/r', PR: '1', FINDINGS: '2', PQC_COMMENT_DRY_RUN: '1' };
  const a = spawnSync(process.execPath, [path.join(ACTION, 'pr-comment.mjs')], { encoding: 'utf8', env: { ...process.env, ...env, CBOM: path.join(GOLD, 'cbom.json') } });
  const b = spawnSync(process.execPath, [path.join(ACTION, 'pr-comment.mjs')], { encoding: 'utf8', env: { ...process.env, ...env, CBOM: path.join(WORK, 'gold-profiles-demo', 'cbom.json') } });
  assert(a.status === 0 && b.status === 0, 'dry run failed');
  assert(a.stdout === b.stdout && a.stdout.includes('Post-quantum readiness'), 'the comment changed without profiles');
  assert(!/National profiles/.test(b.stdout), 'a profile section appeared without `profile`');
});

/** Run the demo fixture with profiles and return the per-profile outcome map from the CBOM. */
function profileRun(name, profiles, extra = [], env = {}) {
  const r = run(['--path=' + path.join(HERE, 'fixtures', 'profiles-demo'), `--output=${name}.json`, `--profile=${profiles}`, ...extra], env);
  assert(r.code === 0, `exit ${r.code}: ${r.out.slice(0, 300)}`);
  const doc = cbom(`${name}.json`);
  const out = {};
  for (const p of doc.metadata.properties.filter((x) => x.name.startsWith('fractalai:profile:'))) {
    const v = JSON.parse(p.value);
    out[p.name.slice('fractalai:profile:'.length)] = Object.fromEntries(v.rows.map((x) => [x.subject, x.outcome]));
  }
  return { r, doc, out };
}

check('a known repository produces the expected outcome under each profile', () => {
  const { out } = profileRun('prof-all', 'all');
  const want = {
    'nist-ir-8547': { 'ml-kem-768': 'matches', 'ml-kem-1024': 'matches', 'hybrid-kex-768': 'matches', 'ml-dsa-65': 'matches', lms: 'decision', ecdh: 'does-not-match', 'aes-256': 'matches' },
    cnsa2: { 'ml-kem-768': 'does-not-match', 'ml-kem-1024': 'matches', 'hybrid-kex-768': 'does-not-match', 'hybrid-kex-1024': 'decision', 'ml-dsa-65': 'does-not-match', 'ml-dsa-87': 'matches', ecdh: 'does-not-match', 'aes-256': 'matches' },
    bsi: { 'ml-kem-768': 'decision', 'ml-kem-1024': 'decision', 'hybrid-kex-768': 'matches', 'hybrid-kex-1024': 'matches', 'ml-dsa-65': 'decision', ecdh: 'does-not-match' },
    anssi: { 'ml-kem-768': 'decision', 'hybrid-kex-768': 'matches', 'ml-dsa-87': 'decision', ecdh: 'does-not-match' },
    'asd-ism': { 'ml-kem-768': 'does-not-match', 'ml-kem-1024': 'matches', 'hybrid-kex-768': 'does-not-match', 'hybrid-kex-1024': 'decision', 'ml-dsa-65': 'does-not-match', 'ml-dsa-87': 'matches', lms: 'does-not-match', 'sha-256': 'does-not-match' },
    ncsc: { 'ml-kem-768': 'matches', 'hybrid-kex-768': 'matches', 'ml-dsa-65': 'matches', lms: 'decision', ecdh: 'does-not-match' },
    cccs: { 'ml-kem-768': 'matches', 'ml-dsa-87': 'matches', 'hybrid-kex-768': 'decision', ecdh: 'does-not-match' },
    'nca-ncs2-moderate': { 'ml-kem-768': 'decision', 'ml-kem-1024': 'decision', 'hybrid-kex-768': 'decision', 'hybrid-kex-1024': 'matches', 'ml-dsa-65': 'decision', lms: 'decision', ecdh: 'does-not-match', 'aes-256': 'matches' },
    'nca-ncs2-advanced': { 'ml-kem-768': 'does-not-match', 'ml-kem-1024': 'decision', 'hybrid-kex-768': 'does-not-match', 'hybrid-kex-1024': 'decision', 'ml-dsa-65': 'does-not-match', 'ml-dsa-87': 'decision', ecdh: 'does-not-match', 'aes-256': 'matches' },
  };
  for (const [id, subjects] of Object.entries(want)) {
    assert(out[id], `profile ${id} missing from the CBOM`);
    for (const [s, o] of Object.entries(subjects)) assert(out[id][s] === o, `${id} / ${s}: expected ${o}, got ${out[id][s]}`);
  }
});

check('a hybrid group name is a hybrid, not also a pure ML-KEM; a module path is not a second use', () => {
  const d = fixture('hyb', {
    'a.go': 'var g = tls.X25519MLKEM768\n',
    'b.ts': "import { ml_kem1024 } from '@noble/post-quantum/ml-kem';\n",
    'c.c': 'int lms_count = 0; /* Learning Management System */\nconst char *LMS = "moodle";\nint x = XMSS_SHA2_10_256;\n',
    'README.md': 'We plan ML-KEM-768 and SecP384r1MLKEM1024.\n',
  });
  run([`--path=${d}`, '--output=hyb.json', '--profile=nist-ir-8547']);
  const rows = JSON.parse(cbom('hyb.json').metadata.properties.find((x) => x.name === 'fractalai:profile:nist-ir-8547').value).rows;
  const has = (s) => rows.find((x) => x.subject === s);
  assert(has('hybrid-kex-768')?.occurrences === 1, 'X25519MLKEM768 not detected as a hybrid');
  assert(!has('ml-kem-768'), 'X25519MLKEM768 or a README mention was also counted as pure ML-KEM-768');
  assert(has('ml-kem-1024')?.occurrences === 1, 'ml_kem1024 not detected');
  assert(!has('ml-kem'), 'the module path @noble/post-quantum/ml-kem was counted as another ML-KEM use');
  assert(!has('lms'), 'a bare LMS (Learning Management System) was detected as a signature scheme');
  assert(has('xmss'), 'XMSS not detected');
  assert(!has('hybrid-kex-1024'), 'a README mention was counted as code');
});

check('conflicts: the guides that diverge are shown, with quotes, and a common path or an honest none', () => {
  const { r, doc } = profileRun('prof-conf', 'cnsa2,bsi,asd-ism', ['--report=prof-conf.md'], { GITHUB_OUTPUT: path.join(WORK, 'conf-out.txt') });
  const conf = JSON.parse(doc.metadata.properties.find((x) => x.name === 'fractalai:profile_conflicts').value);
  const kex = conf.hybrid.find((h) => h.use === 'kex');
  assert(kex && kex.postures.bsi === 'recommended' && kex.postures['asd-ism'] === 'not-recommended', 'the hybrid divergence BSI/ASD is missing');
  assert(kex.path_exists === false && /no single configuration follows both recommendations/.test(kex.path), `wrong path for recommended vs not recommended: ${kex.path}`);
  const k768 = conf.subjects.find((c) => c.subject === 'ml-kem-768');
  assert(k768 && k768.outcomes.cnsa2 === 'does-not-match' && k768.outcomes.bsi === 'decision', 'ML-KEM-768 conflict missing');
  const md = fs.readFileSync(path.join(WORK, 'prof-conf.md'), 'utf8');
  assert(/### Conflicts between profiles/.test(md), 'no conflicts section in the report');
  assert(/not recommended; however, it is not prohibited/.test(md), 'the ASD quote is not in the conflicts section');
  assert(/should be used in “hybrid” form/.test(md), 'the BSI quote is not in the conflicts section');
  assert(/Key establishment: .*ML-KEM-1024/.test(md), 'the common target ML-KEM-1024 is not named');
  assert(/profile-conflicts=\d+/.test(fs.readFileSync(path.join(WORK, 'conf-out.txt'), 'utf8')), 'profile-conflicts output missing');
  assert(/Conflicts between profiles: [1-9]/.test(r.out), 'the log does not mention the conflicts');
});

check('conflicts: a required hybrid against a not-recommended one still names the configuration both permit', () => {
  const { doc } = profileRun('prof-conf2', 'anssi,asd-ism');
  const kex = JSON.parse(doc.metadata.properties.find((x) => x.name === 'fractalai:profile_conflicts').value).hybrid.find((h) => h.use === 'kex');
  assert(kex.path_exists === true && /ML-KEM-1024 in a hybrid construction meets the requirement of ANSSI/.test(kex.path) && /not recommended, by ASD/.test(kex.path), `wrong path: ${kex.path}`);
});

// ───────────────────────── NCA NCS-2:2026 (Saudi Arabia) ─────────────────────────
// Two levels, two profiles. A combination is as strong as its weakest component (§1-2), and the
// engine refuses a profile that says otherwise.
check('NCA: SecP384r1MLKEM1024 matches MODERATE but not ADVANCED, because P-384 is its weakest component', () => {
  const d = fixture('nca-p384', { 'tls.go': 'var g = []tls.CurveID{tls.SecP384r1MLKEM1024}\n' });
  run([`--path=${d}`, '--output=nca-p384.json', '--report=nca-p384.md', '--profile=nca-ncs2-moderate,nca-ncs2-advanced']);
  const doc = cbom('nca-p384.json');
  const row = (id) => JSON.parse(doc.metadata.properties.find((x) => x.name === `fractalai:profile:${id}`).value).rows.find((x) => x.subject === 'hybrid-kex-1024');
  const mod = row('nca-ncs2-moderate'); const adv = row('nca-ncs2-advanced');
  assert(mod.outcome === 'matches' && mod.weakest_component === 'p-384' && mod.weakest_level === 'MODERATE' && mod.target_level === 'MODERATE', `MODERATE: ${JSON.stringify(mod)}`);
  assert(adv.outcome !== 'matches', 'SecP384r1MLKEM1024 was said to match ADVANCED');
  assert(adv.outcome === 'decision' && /footnote 8/.test(adv.section) && /NIST P-384 is accepted whenever any other accepted elliptic curve for ADVANCED are not implemented/.test(adv.quote), `ADVANCED must cite the P-384 exception: ${JSON.stringify(adv)}`);
  assert(adv.weakest_component === 'p-384' && adv.weakest_level === 'MODERATE' && adv.target_level === 'ADVANCED', 'weakest component missing at ADVANCED');
  const md = fs.readFileSync(path.join(WORK, 'nca-p384.md'), 'utf8');
  assert(md.includes('Weakest component: NIST P-384 (MODERATE; target MODERATE).') && md.includes('Weakest component: NIST P-384 (MODERATE; target ADVANCED).'), 'the weakest component is not in the report');
});

check('NCA: the X25519 / P-256 hybrids reach no level on their own; ML-KEM-768 is MODERATE only', () => {
  const { out } = profileRun('nca-both', 'nca-ncs2-moderate,nca-ncs2-advanced');
  assert(out['nca-ncs2-moderate']['hybrid-kex-768'] === 'decision', 'MODERATE: X25519MLKEM768 must be a decision (only the SSH list names it)');
  assert(out['nca-ncs2-advanced']['hybrid-kex-768'] === 'does-not-match', 'ADVANCED: X25519MLKEM768 cannot match');
  assert(out['nca-ncs2-advanced']['ml-kem-768'] === 'does-not-match' && out['nca-ncs2-moderate']['ml-kem-768'] === 'decision', 'ML-KEM-768 level handled wrongly');
  const p = loadP('nca-ncs2-moderate');
  const w = PROFILES.weakestLevel(p, 'hybrid-kex-768');
  assert(w.level === 'not-listed' && !w.meetsTarget, `weakest of hybrid-kex-768: ${JSON.stringify(w)}`);
  for (const id of ['nist-ir-8547', 'cnsa2', 'bsi', 'anssi', 'asd-ism', 'ncsc', 'cccs']) assert(PROFILES.weakestLevel(loadP(id), 'hybrid-kex-1024') === null, `${id} has no levels, the weakest-component rule must not touch it`);
});

check('sabotage: a profile that rates a combination above its weakest component is refused', () => {
  const mutate = (id, f) => { const p = loadP(id); f(p); return PROFILES.validateProfile(p); };
  const e1 = mutate('nca-ncs2-advanced', (p) => { p.rules.find((r) => r.id === 'hybrid-1024').outcome = 'matches'; });
  assert(e1.some((e) => /"hybrid-kex-1024" cannot match ADVANCED: its weakest component, NIST P-384, is MODERATE/.test(e)), `P-384 hybrid accepted at ADVANCED: ${e1}`);
  const e2 = mutate('nca-ncs2-moderate', (p) => { p.rules.find((r) => r.id === 'hybrid-768').outcome = 'matches'; });
  assert(e2.some((e) => /"hybrid-kex-768" cannot match MODERATE: its weakest component, X25519 \(Curve25519\), is not listed/.test(e)), `X25519 hybrid accepted: ${e2}`);
  assert(mutate('nca-ncs2-moderate', (p) => { delete p.security_level.components['p-384']; }).some((e) => /p-384: needed to rate hybrid-kex-1024/.test(e)), 'a missing component was accepted');
  assert(mutate('nca-ncs2-moderate', (p) => { delete p.security_level.cite.quote; }).some((e) => /security_level: cite has no verbatim quote/.test(e)), 'an uncited level rule was accepted');
  assert(mutate('nca-ncs2-moderate', (p) => { p.security_level.target = 'HIGH'; }).some((e) => /security_level.target/.test(e)), 'an unknown target level was accepted');
  assert(mutate('nca-ncs2-moderate', (p) => { p.security_level.components['p-384'].level = 'STRONG'; }).some((e) => /level must be one of/.test(e)), 'an unknown component level was accepted');
});

check('NCA conflicts: required hybrid against ASD\'s "not recommended" names the configuration both permit; with ANSSI there is no hybrid conflict', () => {
  const { doc } = profileRun('nca-asd', 'nca-ncs2-advanced,asd-ism');
  const conf = JSON.parse(doc.metadata.properties.find((x) => x.name === 'fractalai:profile_conflicts').value);
  const kex = conf.hybrid.find((h) => h.use === 'kex');
  assert(kex && kex.postures['nca-ncs2-advanced'] === 'required' && kex.postures['asd-ism'] === 'not-recommended', 'the NCA/ASD hybrid divergence is missing');
  assert(kex.path_exists === true && /ML-KEM-1024 in a hybrid construction meets the requirement of NCA NCS-2:2026, ADVANCED/.test(kex.path) && /No configuration follows every recommendation at once/.test(kex.path), `wrong NCA/ASD path: ${kex.path}`);
  assert(conf.hybrid.some((h) => h.use === 'signature'), 'the NCA/ASD signature divergence is missing');
  const { doc: d2 } = profileRun('nca-anssi', 'nca-ncs2-moderate,anssi');
  assert(JSON.parse(d2.metadata.properties.find((x) => x.name === 'fractalai:profile_conflicts').value).hybrid.length === 0, 'NCA and ANSSI both require hybrid: no hybrid conflict should be reported');
});

check('every NCA quote is verbatim in FUENTES-NCA-NCS2-2026-12.md, with the official URL', () => {
  const norm = (x) => x.replace(/\s+/g, ' ');
  const fuentes = norm(fs.readFileSync(path.join(ACTION, 'FUENTES-NCA-NCS2-2026-12.md'), 'utf8'));
  for (const id of ['nca-ncs2-moderate', 'nca-ncs2-advanced']) {
    const p = loadP(id);
    for (const c of citesOf(p)) assert(fuentes.includes(norm(c.quote)), `${id}: quote not in the sources file: ${c.quote}`);
    assert(fuentes.includes(p.sources[0].url) && /^https:\/\/cdn\.nca\.gov\.sa\//.test(p.sources[0].url), `${id}: the official URL is missing`);
  }
  assert(!fuentes.includes(norm('A post-quantum algorithm must be used with approved classical symmetric algorithms')), 'the quote check cannot tell a changed word');
});

check('no conflict is invented where the guides agree', () => {
  const { doc } = profileRun('prof-agree', 'nist-ir-8547,ncsc');
  const conf = JSON.parse(doc.metadata.properties.find((x) => x.name === 'fractalai:profile_conflicts').value);
  assert(conf.hybrid.length === 0, 'a hybrid conflict was reported between two "permitted" postures');
  assert(!conf.subjects.some((c) => c.subject === 'ml-kem-768'), 'NIST and NCSC both accept ML-KEM-768 but a conflict was reported');
});

check('every profile outcome in the report carries its quote and an https link, under a disclaimer', () => {
  profileRun('prof-rep', 'all', ['--report=prof-rep.md']);
  const md = fs.readFileSync(path.join(WORK, 'prof-rep.md'), 'utf8');
  const sect = md.slice(md.indexOf('## National profiles'), md.indexOf('### Conflicts between profiles'));
  const rows = sect.split('\n').filter((l) => /\*\*(matches|does not match|requires decision)\*\*/.test(l));
  assert(rows.length >= 50, `expected many judged rows, found ${rows.length}`);
  for (const l of rows) assert(/"[^"]{15,}" — \[[^\]]+\]\(https:\/\/[^)]+\)/.test(l), `a judged row has no quote or link: ${l.slice(0, 160)}`);
  assert(/not compliant, certified or approved/.test(md) && /Not legal advice/.test(md), 'the disclaimer is missing');
});

check('profiles add SARIF notes but never change a finding, its level or the counts', () => {
  const d = path.join(HERE, 'fixtures', 'profiles-demo');
  run([`--path=${d}`, '--output=ps0.json', '--sarif=ps0.sarif']);
  run([`--path=${d}`, '--output=ps1.json', '--sarif=ps1.sarif', '--profile=all']);
  const s0 = JSON.parse(fs.readFileSync(path.join(WORK, 'ps0.sarif'), 'utf8')).runs[0];
  const s1 = JSON.parse(fs.readFileSync(path.join(WORK, 'ps1.sarif'), 'utf8')).runs[0];
  assert(JSON.stringify(s0.results) === JSON.stringify(s1.results), 'profiles changed the SARIF results');
  const notes = s1.invocations[0].toolExecutionNotifications.filter((n) => n.descriptor.id.startsWith('pqc/profile/'));
  assert(notes.length > 20 && notes.every((n) => n.level === 'note'), 'profile notes missing or not at level note');
  assert(notes.filter((n) => n.descriptor.id !== 'pqc/profile/conflict').every((n) => /https:\/\//.test(n.message.text)), 'a profile note has no source link');
  const occ = (f) => cbom(f).metadata.properties.find((p) => p.name === 'fractalai:occurrences_total').value;
  assert(occ('ps0.json') === occ('ps1.json'), 'profiles changed the finding count');
});

check('the pull-request comment shows the per-profile table and the conflicts', () => {
  profileRun('prof-pr', 'cnsa2,bsi,asd-ism');
  const r = spawnSync(process.execPath, [path.join(ACTION, 'pr-comment.mjs')], { encoding: 'utf8',
    env: { ...process.env, GH_TOKEN: 'x', REPO: 'o/r', PR: '1', FINDINGS: '2', PQC_COMMENT_DRY_RUN: '1', CBOM: path.join(WORK, 'prof-pr.json') } });
  assert(r.status === 0, `exit ${r.status}`);
  assert(/\| Guide \| Matches \| Does not match \| Requires decision \|/.test(r.stdout), 'no per-profile table');
  assert(/\| BSI TR-02102-1 \(Germany\) \| \d+ \| \d+ \| \d+ \|/.test(r.stdout), 'BSI row missing');
  assert(/Conflicts between profiles \(\d+\)/.test(r.stdout) && /Hybrid key establishment: .*bsi recommended/.test(r.stdout), 'conflicts missing from the comment');
  assert(/not compliance, not certification/.test(r.stdout), 'the comment has no disclaimer');
});

check('a national-profile file in a scanned repository is data, not a call site', () => {
  const d = fixture('profdoc', {
    'vendor-copy/cnsa2.json': fs.readFileSync(path.join(ACTION, 'profiles', 'cnsa2.json'), 'utf8'),
    // A profile with levels (security_level) is the same kind of data document.
    'vendor-copy/nca-ncs2-advanced.json': fs.readFileSync(path.join(ACTION, 'profiles', 'nca-ncs2-advanced.json'), 'utf8'),
  });
  const r = run([`--path=${d}`, '--output=profdoc.json']);
  assert(vulnNames(cbom('profdoc.json')).length === 0, 'the quotes inside a profile were counted as RSA/ECDSA call sites');
  assert(/2 national-profile data file\(s\) were excluded on purpose/.test(r.out), 'the exclusion was silent or missed the NCA profile');
});

// ───────────────────────── Deprecation calendar and advisory map (v1.5.0) ─────────────────────────
// The dates are data with a quote each, a rule without a quote is refused, a changed date in the
// JSON changes the report, years remaining are computed from the scan date, and with neither input
// set every output is the v1.4.0 output (profiles included, but for one deliberate correction).
const CAL = await import(new URL('../calendar.mjs', import.meta.url).href);
const ADV = await import(new URL('../advisories.mjs', import.meta.url).href);
const calData = () => JSON.parse(fs.readFileSync(CAL.CALENDAR_FILE, 'utf8'));
const advData = () => JSON.parse(fs.readFileSync(path.join(ADV.ADVISORY_DIR, 'nsa-immediate-actions.json'), 'utf8'));
const calProp = (doc) => JSON.parse(doc.metadata.properties.find((p) => p.name === 'fractalai:deprecation_calendar').value);
const DEMO = path.join(HERE, 'fixtures', 'profiles-demo');

/** A copy of the action whose calendar and advisory files can be edited on disk. */
function actionCopy(name, editCal, editAdv) {
  const copy = path.join(WORK, name);
  fs.rmSync(copy, { recursive: true, force: true });
  for (const d of ['profiles', 'calendar', 'advisories']) fs.cpSync(path.join(ACTION, d), path.join(copy, d), { recursive: true });
  for (const f of ['scan.mjs', 'profiles.mjs', 'calendar.mjs', 'advisories.mjs', 'certificates.mjs']) fs.copyFileSync(path.join(ACTION, f), path.join(copy, f));
  if (editCal) { const c = calData(); editCal(c); fs.writeFileSync(path.join(copy, 'calendar', 'deprecation-calendar.json'), JSON.stringify(c, null, 2)); }
  if (editAdv) { const a = advData(); editAdv(a); fs.writeFileSync(path.join(copy, 'advisories', 'nsa-immediate-actions.json'), JSON.stringify(a, null, 2)); }
  return path.join(copy, 'scan.mjs');
}
const runWith = (scanner, args) => {
  const r = spawnSync(process.execPath, [scanner, ...args], { cwd: WORK, encoding: 'utf8', env: { ...process.env, PQC_CALENDAR: '', PQC_ADVISORY: '', PQC_PROFILE: '' } });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || ''), stdout: r.stdout || '' };
};

check('the shipped calendar validates; every rule, class of system and announced revision is quoted with section and https source', () => {
  const c = calData();
  assert(CAL.validateCalendar(c).length === 0, CAL.validateCalendar(c).join('; '));
  const cites = [...c.rules.map((r) => r.cite), ...Object.values(c.classes).map((x) => x.cite), ...c.pending_revisions.map((p) => p.cite)];
  for (const x of cites) assert(x.quote.length > 30 && x.section && c.sources.find((s) => s.id === x.source && /^https:\/\//.test(s.url)), `bad cite ${JSON.stringify(x).slice(0, 120)}`);
  for (const id of ['ir8547', 'eo14412', 'cnsa2-faq', 'nist-statement']) assert(c.sources.some((s) => s.id === id), `source ${id} missing`);
  // Nothing in the file is a countdown: years remaining are always computed.
  assert(!/remaining|years_left|years left/i.test(JSON.stringify(c.rules)), 'a rule stores a countdown instead of a date');
});

check('the calendar reflects the final IR 8547 tables: Table 2 signatures and Table 4 key establishment, deprecated after 2030 and disallowed after 2035', () => {
  const c = calData();
  const rule = (id) => c.rules.find((r) => r.id === id);
  for (const [id, fam, yr] of [['nist-signature-deprecated', ['rsa', 'ecdsa', 'eddsa'], 2030], ['nist-signature-disallowed', ['rsa', 'ecdsa', 'eddsa'], 2035],
    ['nist-kex-deprecated', ['dh', 'ecdh', 'rsa'], 2030], ['nist-kex-disallowed', ['dh', 'ecdh', 'rsa'], 2035]]) {
    const r = rule(id);
    assert(r && r.basis === 'table' && r.when.type === 'after-year' && r.when.year === yr, `${id} wrong`);
    assert(JSON.stringify(r.families.slice().sort()) === JSON.stringify(fam.slice().sort()), `${id} families ${r.families}`);
    for (const f of fam) assert(new RegExp(`after ${yr}$`).test(r.table_rows[f]), `${id}: table row for ${f} does not end with "after ${yr}"`);
  }
  // DSA and X25519 are not rows of either table in the final text: the calendar must not pretend they are.
  for (const id of ['nist-other-deprecated', 'nist-other-disallowed']) assert(rule(id).basis === 'general' && !rule(id).table_rows, `${id} claims a table row`);
  // Same years as the cited sentence of the national profile.
  const q = loadP('nist-ir-8547').rules.find((r) => r.id === 'classical').cite.quote;
  assert(/after 2030/.test(q) && /after 2035/.test(q), 'profile and calendar disagree on the NIST years');
  assert(/31 Dec 2031/.test(loadP('nist-ir-8547').rules.find((r) => r.id === 'classical').summary), 'profile summary still omits the 2031 signature date');
});

check('EO 14412 rules quote the order itself (Sec. 4(b)) and are limited to federal high value assets and high impact systems', () => {
  const c = calData();
  for (const [id, date, use] of [['eo14412-kex', '2030-12-31', 'kex'], ['eo14412-signature', '2031-12-31', 'signature']]) {
    const r = c.rules.find((x) => x.id === id);
    assert(r.cite.source === 'eo14412' && /^Sec\. 4\(b\)/.test(r.cite.section) && r.class === 'us-federal-hva' && r.when.date === date && r.use === use, `${id} wrong`);
  }
  assert(c.sources.find((s) => s.id === 'eo14412').url.startsWith('https://www.whitehouse.gov/presidential-actions/2026/06/'), 'EO not cited from the primary text');
  assert(/excluding National Security Systems/.test(c.classes['us-federal-hva'].cite.quote), 'the class does not quote the NSS exclusion');
});

check('sabotage: a calendar rule without a quote, section or known source, or with a bad date, is refused', () => {
  const mutate = (f) => { const c = calData(); f(c); return CAL.validateCalendar(c); };
  assert(mutate((c) => { delete c.rules[0].cite.quote; }).some((e) => /no verbatim quote/.test(e)), 'missing quote accepted');
  assert(mutate((c) => { c.rules[0].cite.quote = '  '; }).some((e) => /no verbatim quote/.test(e)), 'blank quote accepted');
  assert(mutate((c) => { delete c.rules[0].cite; }).some((e) => /missing cite/.test(e)), 'rule without cite accepted');
  assert(mutate((c) => { delete c.rules[3].cite.section; }).some((e) => /section/.test(e)), 'missing section accepted');
  assert(mutate((c) => { c.rules[6].cite.source = 'nowhere'; }).some((e) => /unknown source/.test(e)), 'unknown source accepted');
  assert(mutate((c) => { delete c.classes['us-nss'].cite; }).some((e) => /class us-nss/.test(e)), 'uncited class accepted');
  assert(mutate((c) => { delete c.pending_revisions[0].cite.quote; }).some((e) => /pending revision/.test(e)), 'uncited revision notice accepted');
  assert(mutate((c) => { c.rules[7].when.date = '2031-02-30'; }).some((e) => /YYYY-MM-DD/.test(e)), 'impossible date accepted');
  assert(mutate((c) => { delete c.rules[0].table_rows.rsa; }).some((e) => /no table row/.test(e)), 'table basis without its row accepted');
  assert(mutate((c) => { c.rules[0].when.year = 2029; }).some((e) => /does not say "deprecated after 2029"/.test(e)), 'a year edited without its table row accepted');
  assert(mutate((c) => { c.rules[0].families.push('rot13'); }).some((e) => /unknown family/.test(e)), 'unknown family accepted');
  assert(mutate((c) => { c.rules[1].id = c.rules[0].id; }).some((e) => /duplicate/.test(e)), 'duplicate rule id accepted');
  assert(mutate((c) => { c.sources[0].url = 'http://nvlpubs.nist.gov/x.pdf'; }).some((e) => /https/.test(e)), 'plain-http source accepted');
});

check('sabotage: the scanner refuses to run with an uncited calendar, and writes nothing', () => {
  const sc = actionCopy('cal-uncited', (c) => { delete c.rules.find((r) => r.id === 'eo14412-kex').cite.quote; });
  const r = runWith(sc, [`--path=${DEMO}`, '--output=cal-uncited.json', '--calendar=true']);
  assert(r.code === 2 && /calendar: .*no verbatim quote/.test(r.out), `an uncited calendar was used (exit ${r.code}) ${r.out.slice(0, 200)}`);
  assert(!fs.existsSync(path.join(WORK, 'cal-uncited.json')), 'a CBOM was written with an uncited calendar');
});

check('sabotage: changing one date in the calendar JSON changes the report, the CBOM and the log, and flags the fixed sentence', () => {
  const args = (n) => [`--path=${DEMO}`, `--output=${n}.json`, `--report=${n}.md`, '--calendar=true', '--calendar-as-of=2026-12-04'];
  const a = runWith(actionCopy('cal-a'), args('cal-a'));
  // What a maintainer would do: change the year and the transcribed table rows, nothing else.
  const b = runWith(actionCopy('cal-b', (c) => {
    const r = c.rules.find((x) => x.id === 'nist-signature-deprecated');
    r.when.year = 2028;
    for (const f of Object.keys(r.table_rows)) r.table_rows[f] = r.table_rows[f].replace('after 2030', 'after 2028');
  }), args('cal-b'));
  assert(a.code === 0 && b.code === 0, `exit ${a.code}/${b.code}`);
  const ma = fs.readFileSync(path.join(WORK, 'cal-a.md'), 'utf8'), mb = fs.readFileSync(path.join(WORK, 'cal-b.md'), 'utf8');
  assert(ma !== mb, 'editing the JSON did not change the report');
  assert(/\| ECDSA \| 1 \|[^\n]*\| after 2030 \(4\.1 y\) \//.test(ma) && /\| ECDSA \| 1 \|[^\n]*\| after 2028 \(2\.1 y\) \//.test(mb), 'the ECDSA row did not follow the JSON');
  assert(/\| deprecated \| after 2028 \| 2\.1 \(759 days\) \| ECDSA/.test(mb), 'the per-class row did not follow the JSON');
  assert(!/out of date/.test(ma) && /The fixed sentence under "The deadline" is out of date/.test(mb), 'the drift of the fixed sentence was not reported');
  const ra = calProp(cbom('cal-a.json')).rules.find((x) => x.rule === 'nist-signature-deprecated');
  const rb = calProp(cbom('cal-b.json')).rules.find((x) => x.rule === 'nist-signature-deprecated');
  assert(ra.bites_on === '2031-01-01' && rb.bites_on === '2029-01-01' && rb.days_remaining === 759, `CBOM did not follow: ${ra.bites_on} ${rb.bites_on} ${rb.days_remaining}`);
  assert(/NIST deprecated after 2028 \(2\.1 y\)/.test(b.out), 'the log did not follow the JSON');
  // A new announced revision is also just data.
  const c2 = runWith(actionCopy('cal-c', (c) => { c.pending_revisions = []; }), args('cal-c'));
  assert(c2.code === 0 && !/Revision announced/.test(fs.readFileSync(path.join(WORK, 'cal-c.md'), 'utf8')) && /Revision announced \(NIST, 2026-12-03\)/.test(ma), 'the revision notice is not driven by the data');
});

check('years remaining are computed from the scan date (or calendar-as-of), never read from a literal', () => {
  const at = (asOf, n) => { const r = run([`--path=${DEMO}`, `--output=${n}.json`, '--calendar=true', ...(asOf ? [`--calendar-as-of=${asOf}`] : [])]); assert(r.code === 0, r.out.slice(0, 200)); return calProp(cbom(`${n}.json`)); };
  const p1 = at('2026-12-04', 'yr1'), p2 = at('2029-06-30', 'yr2'), p3 = at('2032-01-01', 'yr3'), p0 = at('', 'yr0');
  const d = (p) => p.rules.find((x) => x.rule === 'nist-signature-deprecated').days_remaining;
  assert(d(p1) === 1489 && d(p2) === 550 && d(p3) === -365, `days ${d(p1)} ${d(p2)} ${d(p3)}`);
  const today = new Date().toISOString().slice(0, 10);
  assert(p0.as_of === today && d(p0) === Math.round((Date.parse('2031-01-01T00:00:00Z') - Date.parse(`${today}T00:00:00Z`)) / 86400000), 'without calendar-as-of the count is not from today');
  run([`--path=${DEMO}`, '--output=yr3.json', '--report=yr3.md', '--calendar=true', '--calendar-as-of=2032-01-01']);
  assert(/in effect \(1\.0 years ago\)/.test(fs.readFileSync(path.join(WORK, 'yr3.md'), 'utf8')), 'a passed date is not reported as in effect');
});

check('calendar-as-of is refused when malformed or when calendar is off', () => {
  const r1 = run([`--path=${DEMO}`, '--output=asof1.json', '--calendar=true', '--calendar-as-of=04/12/2026']);
  const r2 = run([`--path=${DEMO}`, '--output=asof2.json', '--calendar-as-of=2026-12-04']);
  assert(r1.code === 2 && /YYYY-MM-DD/.test(r1.out), `malformed as-of accepted (exit ${r1.code})`);
  assert(r2.code === 2 && /calendar is not true/.test(r2.out), `as-of without calendar accepted (exit ${r2.code})`);
});

check('the fixed v1.3.0 deadline sentences still agree with the calendar data (goes red when the JSON is revised)', () => {
  // Those sentences stay byte for byte in the default output. If NIST revises its timeline and
  // only the JSON is edited, the calendar section is right and says so, but this check fails so
  // the release that ships the new dates also updates the fixed sentences and their golden files.
  const drift = CAL.fixedSentenceDrift(calData());
  assert(drift.length === 0, `the calendar data no longer matches the fixed sentences: ${JSON.stringify(drift)}. Update the deadline sentences in scan.mjs and pr-comment.mjs, FIXED_SENTENCE_YEARS in calendar.mjs, and regenerate the golden files.`);
  // Sabotage of the guard itself: a revised NIST year must be seen as drift.
  const revised = calData();
  for (const r of revised.rules.filter((x) => x.class === 'nist-all' && x.event === 'deprecated')) r.when.year = 2029;
  assert(CAL.fixedSentenceDrift(revised).some((d) => d.what === 'deprecated' && d.data[0] === 2029), 'a revised NIST year was not reported as drift');
  const src = fs.readFileSync(SCAN, 'utf8');
  const y = CAL.FIXED_SENTENCE_YEARS;
  assert(src.includes(`**after ${y.deprecated}** and disallows them **after ${y.disallowed}**`) && src.includes(`forward to **${y.cnsa2}**`), 'FIXED_SENTENCE_YEARS does not describe the sentence in scan.mjs');
});

check('without calendar and advisory, the profile outputs are those of v1.4.0 except one deliberate NIST correction (and the v1.7.0 level correction in the golden CBOM)', () => {
  const GOLD = path.join(HERE, 'golden', 'v1.4.0', 'profiles-demo-all');
  const work = path.join(WORK, 'gold14');
  fs.rmSync(work, { recursive: true, force: true });
  fs.cpSync(DEMO, path.join(work, 'src'), { recursive: true });
  const r = spawnSync(process.execPath, [SCAN, '--path=src', '--output=cbom.json', '--sarif=pqc.sarif', '--report=report.md',
    '--badge=badge.json', '--baseline=baseline.json', '--write-baseline=true', `--profile=${V140_PROFILES}`], {
    cwd: work, encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: path.join(work, 'gh-output.txt'), GITHUB_STEP_SUMMARY: path.join(work, 'summary.md'), GITHUB_ACTIONS: '', GITHUB_WORKSPACE: '', PQC_PROFILE: '', PQC_CALENDAR: '', PQC_ADVISORY: '' },
  });
  assert(r.status === 0, `exit ${r.status}`);
  fs.writeFileSync(path.join(work, 'stdout.txt'), r.stdout);
  // The ONLY intended change: the NIST classical summary now lists which families are table rows
  // and adds the 31 Dec 2031 signature date for federal high value assets (final IR 8547 §4).
  const OLD = 'Quantum-vulnerable public-key cryptography: deprecated after 2030, disallowed after 2035 (Tables 2 and 4); federal high-impact systems earlier (key establishment by 31 Dec 2030).';
  const NEW = loadP('nist-ir-8547').rules.find((x) => x.id === 'classical').summary;
  let seen = 0;
  for (const f of ['stdout.txt', 'cbom.json', 'pqc.sarif', 'report.md', 'badge.json', 'baseline.json', 'gh-output.txt', 'summary.md']) {
    const raw = fs.readFileSync(path.join(GOLD, f), 'utf8');
    seen += raw.split(OLD).length - 1;
    const want = goldenNorm(raw.split(OLD).join(NEW));
    const got = goldenNorm(fs.readFileSync(path.join(work, f), 'utf8'));
    if (want !== got) {
      let i = 0; while (i < want.length && want[i] === got[i]) i++;
      throw new Error(`${f} differs from v1.4.0 at byte ${i}: …${JSON.stringify(got.slice(Math.max(0, i - 40), i + 40))}`);
    }
  }
  assert(seen >= 3, `the corrected sentence should appear in several v1.4.0 outputs, found ${seen}`);
});

check('calendar and advisory add sections but never change a finding, the counts, the badge, the baseline or the SARIF results', () => {
  run([`--path=${DEMO}`, '--output=ca0.json', '--sarif=ca0.sarif', '--badge=ca0b.json', '--baseline=ca0base.json', '--write-baseline=true']);
  run([`--path=${DEMO}`, '--output=ca1.json', '--sarif=ca1.sarif', '--badge=ca1b.json', '--baseline=ca1base.json', '--write-baseline=true', '--calendar=true', '--advisory=nsa-immediate-actions']);
  const rd = (f) => JSON.parse(fs.readFileSync(path.join(WORK, f), 'utf8'));
  assert(JSON.stringify(rd('ca0.sarif').runs[0].results) === JSON.stringify(rd('ca1.sarif').runs[0].results), 'SARIF results changed');
  assert(JSON.stringify(rd('ca0b.json')) === JSON.stringify(rd('ca1b.json')), 'badge changed');
  assert(JSON.stringify(rd('ca0base.json').counts) === JSON.stringify(rd('ca1base.json').counts), 'baseline counts changed');
  const occ = (f) => cbom(f).metadata.properties.find((p) => p.name === 'fractalai:occurrences_total').value;
  assert(occ('ca0.json') === occ('ca1.json'), 'finding count changed');
});

check('a repository with no classical public-key cryptography gets no dates, and says why', () => {
  const r = run([`--path=${path.join(HERE, 'fixtures', 'resistant')}`, '--output=calres.json', '--report=calres.md', '--calendar=true']);
  assert(r.code === 0 && /No quantum-vulnerable public-key family was detected in code/.test(fs.readFileSync(path.join(WORK, 'calres.md'), 'utf8')), 'empty calendar not explained');
  assert(calProp(cbom('calres.json')).rules.length === 0, 'rules reported for a clean repository');
});

check('the shipped advisory map quotes every item; observable items list evidence and limits, the rest say why not', () => {
  const a = advData();
  assert(ADV.validateAdvisory(a).length === 0, ADV.validateAdvisory(a).join('; '));
  assert(a.actions.length === 6 && a.actions.map((x) => x.n).join() === '1,2,3,4,5,6', 'the advisory has six actions');
  const items = a.actions.flatMap((x) => x.items);
  assert(items.length >= 30 && items.filter((i) => i.observable === 'no').length >= 15, `expected many items, most not observable (${items.length})`);
  const live = items.find((i) => /live traffic detection/.test(i.quote));
  assert(live && live.observable === 'no' && /static scan/.test(live.reason), 'live traffic detection must be declared not observable');
});

check('sabotage: an advisory item without quote, without reason or without evidence is refused, and so is an unknown advisory', () => {
  const mutate = (f) => { const a = advData(); f(a); return ADV.validateAdvisory(a); };
  assert(mutate((a) => { delete a.actions[0].items[0].quote; }).some((e) => /no verbatim quote/.test(e)), 'unquoted item accepted');
  assert(mutate((a) => { delete a.actions[0].items[2].reason; }).some((e) => /must say why/.test(e)), 'silent "not observable" accepted');
  assert(mutate((a) => { a.actions[0].items[0].evidence = []; }).some((e) => /must list evidence/.test(e)), 'observable item without evidence accepted');
  assert(mutate((a) => { delete a.actions[0].items[0].limits; }).some((e) => /limits/.test(e)), 'partial item without limits accepted');
  assert(mutate((a) => { a.actions[0].items[0].evidence.push('family:telepathy'); }).some((e) => /unknown evidence/.test(e)), 'unknown evidence accepted');
  assert(mutate((a) => { a.actions[0].items[2].evidence = ['family:rsa']; }).some((e) => /cannot list evidence/.test(e)), 'evidence on a not-observable item accepted');
  const sc = actionCopy('adv-uncited', null, (a) => { delete a.actions[1].items[2].quote; });
  const r1 = runWith(sc, [`--path=${DEMO}`, '--output=adv-uncited.json', '--advisory=nsa-immediate-actions']);
  assert(r1.code === 2 && /advisory: .*no verbatim quote/.test(r1.out) && !fs.existsSync(path.join(WORK, 'adv-uncited.json')), `an uncited advisory map was used (exit ${r1.code})`);
  const r2 = run([`--path=${DEMO}`, '--output=adv-x.json', '--advisory=nsa-everything']);
  assert(r2.code === 2 && /unknown advisory/.test(r2.out), `an unknown advisory was accepted (exit ${r2.code})`);
});

check('the advisory map on a known repository: evidence where the scan has it, "not observable" where it cannot', () => {
  const d = fixture('advbase', { 'src/a.js': fs.readFileSync(path.join(DEMO, 'legacy.js'), 'utf8'), 'src/b.go': fs.readFileSync(path.join(DEMO, 'tls.go'), 'utf8'), 'src/c.ts': fs.readFileSync(path.join(DEMO, 'kem.ts'), 'utf8') });
  const r0 = run([`--path=${d}/src`, '--output=adv0.json', '--report=adv0.md', '--advisory=nsa-immediate-actions']);
  assert(r0.code === 0, r0.out.slice(0, 200));
  const items = (f) => JSON.parse(cbom(f).metadata.properties.find((p) => p.name === 'fractalai:advisory_map:nsa-immediate-actions').value).items;
  const it = (f, re) => items(f).find((x) => re.test(x.quote));
  assert(it('adv0.json', /RFC 10024/).outcome === 'supported' && it('adv0.json', /RFC 10024/).evidence.includes('subject:hybrid-kex-768'), 'hybrid group names not used as evidence');
  assert(it('adv0.json', /^Record which algorithms/).evidence.includes('family:ecdh'), 'ECDH not used as inventory evidence');
  assert(it('adv0.json', /live traffic/).outcome === 'not-observable', 'live detection not declared unobservable');
  assert(it('adv0.json', /drive follow-on remediation/).outcome === 'nothing-matched', 'baseline evidence claimed without a baseline');
  // With a committed baseline, the "verify that changes are having the intended effect" item has evidence.
  run([`--path=${d}/src`, '--output=adv1.json', `--baseline=${d}/base.json`, '--write-baseline=true']);
  run([`--path=${d}/src`, '--output=adv2.json', `--baseline=${d}/base.json`, '--advisory=nsa-immediate-actions']);
  assert(it('adv2.json', /drive follow-on remediation/).outcome === 'supported', 'baseline not used as evidence');
  const md = fs.readFileSync(path.join(WORK, 'adv0.md'), 'utf8');
  assert(/## NSA, Immediate Actions to Push Toward Post-Quantum \(PP-26-4956\): what this scan can and cannot support/.test(md) && /\*\*not observable\*\*/.test(md) && /Evidence for an item is not completion of the item/.test(md), 'advisory section incomplete');
  assert(/not observable by a static scan/.test(r0.out), 'the log does not summarise the advisory map');
});

check('calendar and advisory-map files in a scanned repository are data, not call sites', () => {
  const d = fixture('caldoc', { 'data/cal.json': fs.readFileSync(CAL.CALENDAR_FILE, 'utf8'), 'data/adv.json': JSON.stringify(advData(), null, 2) });
  const r = run([`--path=${d}`, '--output=caldoc.json']);
  assert(vulnNames(cbom('caldoc.json')).length === 0, 'quotes inside the calendar were counted as call sites');
  assert(/2 deprecation-calendar or advisory-map data file\(s\) were excluded on purpose/.test(r.out), 'the exclusion was silent');
});

check('calendar and advisory reach the job summary and the step outputs', () => {
  const go = path.join(WORK, 'cal-out.txt'), sum = path.join(WORK, 'cal-sum.md');
  const r = run([`--path=${DEMO}`, '--output=calsum.json', '--calendar=true', '--calendar-as-of=2026-12-04', '--advisory=nsa-immediate-actions'], { GITHUB_OUTPUT: go, GITHUB_STEP_SUMMARY: sum });
  assert(r.code === 0, r.out.slice(0, 200));
  assert(/^calendar-earliest-days=28$/m.test(fs.readFileSync(go, 'utf8')), 'calendar-earliest-days output missing or wrong');
  const s = fs.readFileSync(sum, 'utf8');
  assert(/### Deprecation calendar/.test(s) && /### NSA, Immediate Actions/.test(s), 'summary sections missing');
});

// ───────────────── X.509 certificates with ECDSA P-256 keys (Chrome Root Program, 2026-12-03) ─────────────────
// Certificates are generated at test time (test/x509.mjs) from fresh keys and made-up names: no
// certificate material is committed, and nothing here chains to a real CA.
const CERT = await import(new URL('../certificates.mjs', import.meta.url).href);
const X509 = await import(new URL('./x509.mjs', import.meta.url).href);
const certKeys = {
  rsa: X509.keyPair({ type: 'rsa', bits: 3072 }), p256a: X509.keyPair({ type: 'ec', curve: 'P-256' }),
  p256b: X509.keyPair({ type: 'ec', curve: 'P-256' }), p384: X509.keyPair({ type: 'ec', curve: 'P-384' }),
};
const C_ROOT_RSA = X509.makeCert({ subjectCN: 'pqc-test root rsa', subjectKey: certKeys.rsa, ca: true });
const C_INT_P256 = X509.makeCert({ subjectCN: 'pqc-test intermediate p256', subjectKey: certKeys.p256a, issuerCN: 'pqc-test root rsa', issuerKey: certKeys.rsa, ca: true, serial: 2 });
const C_LEAF_P256 = X509.makeCert({ subjectCN: 'pqc-test leaf p256', subjectKey: certKeys.p256b, issuerCN: 'pqc-test intermediate p256', issuerKey: certKeys.p256a, ca: false, serial: 3 });
const C_ROOT_P384 = X509.makeCert({ subjectCN: 'pqc-test root p384', subjectKey: certKeys.p384, ca: true });
const C_ROOT_P256 = X509.makeCert({ subjectCN: 'pqc-test root p256', subjectKey: certKeys.p256a, ca: true, serial: 4 });
const C_NOEXT_P256 = X509.makeCert({ subjectCN: 'pqc-test no-extensions p256', subjectKey: certKeys.p256b, ca: null, serial: 5 });
const certComps = (doc) => doc.components.filter((c) => c.cryptoProperties && c.cryptoProperties.assetType === 'certificate');
const cprop = (c, n) => (c.properties.find((p) => p.name === n) || {}).value;
const chromeResults = (f) => JSON.parse(fs.readFileSync(path.join(WORK, f), 'utf8')).runs[0].results.filter((r) => r.ruleId === CERT.RULE_CA);

check('the shipped Chrome P-256 policy validates, and every quote is verbatim in FUENTES-CHROME-P256-2026-12.md', () => {
  const P = CERT.CHROME_P256_POLICY;
  assert(CERT.validatePolicy(P).length === 0, CERT.validatePolicy(P).join('; '));
  const norm = (s) => s.replace(/\s+/g, ' ');
  const fuentes = norm(fs.readFileSync(path.join(ACTION, CERT.POLICY_SOURCE_FILE), 'utf8'));
  for (const [k, q] of Object.entries(P.quotes)) assert(fuentes.includes(norm(q)), `quote ${k} is not in ${CERT.POLICY_SOURCE_FILE}`);
  assert(fuentes.includes(P.source.url) && fuentes.includes(P.source.title), 'source URL or title missing from the sources file');
  // Control: one changed word must be seen as not quoted.
  assert(!fuentes.includes(norm(P.quotes.scope.replace('plans to block', 'will block'))), 'the quote check cannot tell a changed word');
  assert(P.source.posted_on === '2026-12-03' && P.enforcement.starts === '2027-03-15T00:00:00Z' && P.enforcement.chrome_version === 164, 'dates or version changed');
});

check('sabotage: a policy without a quote, with an http source, a bad date, or a date or version its quote does not state, is refused', () => {
  const mutate = (f) => { const p = JSON.parse(JSON.stringify(CERT.CHROME_P256_POLICY)); f(p); return CERT.validatePolicy(p); };
  assert(mutate((p) => { delete p.quotes.subscriber; }).some((e) => /quotes\.subscriber: no verbatim quote/.test(e)), 'missing quote accepted');
  assert(mutate((p) => { p.quotes.scope = '  '; }).some((e) => /quotes\.scope/.test(e)), 'blank quote accepted');
  assert(mutate((p) => { p.source.url = 'http://groups.google.com/x'; }).some((e) => /https/.test(e)), 'plain-http source accepted');
  assert(mutate((p) => { p.source.posted_on = '2026-02-30'; }).some((e) => /posted_on/.test(e)), 'impossible date accepted');
  assert(mutate((p) => { delete p.source.read_on; }).some((e) => /read_on/.test(e)), 'missing read date accepted');
  assert(mutate((p) => { p.enforcement.starts = '2027-02-15T00:00:00Z'; }).some((e) => /does not say "00:00:00 UTC on February 15, 2027"/.test(e)), 'an enforcement date its quote does not state was accepted');
  assert(mutate((p) => { p.enforcement.chrome_version = 165; }).some((e) => /version 165 and higher/.test(e)), 'a Chrome version its quote does not state was accepted');
  assert(mutate((p) => { delete p.cannot_know; }).some((e) => /cannot_know/.test(e)), 'a policy that does not state what the scan cannot know was accepted');
});

check('sabotage: the scanner refuses to run with an uncited Chrome policy when it meets a certificate, and writes nothing', () => {
  const sc = actionCopy('cert-uncited');
  const f = path.join(path.dirname(sc), 'certificates.mjs');
  fs.writeFileSync(f, fs.readFileSync(f, 'utf8').replace(/subscriber: 'Subscriber keys[^\n]*',\n/, "subscriber: '',\n"));
  const d = fixture('cert-unc', { 'ca.pem': X509.toPem(C_INT_P256) });
  const r = runWith(sc, [`--path=${d}`, '--output=cert-uncited.json']);
  assert(r.code === 2 && /certificates: .*quotes\.subscriber: no verbatim quote/.test(r.out), `an uncited policy was used (exit ${r.code}) ${r.out.slice(0, 200)}`);
  assert(!fs.existsSync(path.join(WORK, 'cert-uncited.json')), 'a CBOM was written with an uncited policy');
});

check('a P-256 CA in a PEM chain file and in a DER file: CBOM certificate component, SARIF note, report, log and step output', () => {
  const d = fixture('cert-chain', {
    'deploy/fullchain.pem': X509.toPem(C_LEAF_P256) + X509.toPem(C_INT_P256) + X509.toPem(C_ROOT_RSA),
    'deploy/intermediate.der': C_INT_P256,
  });
  const go = path.join(WORK, 'cert-out.txt'), sum = path.join(WORK, 'cert-sum.md');
  const r = run([`--path=${d}`, '--output=cert1.json', '--sarif=cert1.sarif', '--report=cert1.md'], { GITHUB_OUTPUT: go, GITHUB_STEP_SUMMARY: sum });
  assert(r.code === 0, r.out.slice(0, 300));
  const doc = cbom('cert1.json');
  const comps = certComps(doc);
  assert(comps.length === 2, `expected the P-256 CA and the P-256 leaf, got ${comps.map((c) => c.name)}`);
  const ca = comps.find((c) => cprop(c, 'fractalai:status') === 'policy-advisory');
  assert(ca && ca.name === 'pqc-test intermediate p256' && /subordinate or cross-certificate/.test(cprop(ca, 'fractalai:certificate_role')), 'P-256 CA not reported as such');
  // Same certificate in two files: one component, two occurrences, the right line in the chain file.
  const line2 = X509.toPem(C_LEAF_P256).split('\n').length;  // the second block starts right after the first
  assert(JSON.stringify(ca.evidence.occurrences) === JSON.stringify([{ location: 'deploy/fullchain.pem', line: line2 }, { location: 'deploy/intermediate.der', line: 1 }]), `occurrences ${JSON.stringify(ca.evidence.occurrences)}`);
  const cp = ca.cryptoProperties.certificateProperties;
  assert(cp.subjectName === 'CN=pqc-test intermediate p256' && cp.issuerName === 'CN=pqc-test root rsa' && cp.certificateFormat === 'X.509' && cp.notValidAfter === '2036-01-01T00:00:00.000Z', `certificateProperties ${JSON.stringify(cp)}`);
  assert(cprop(ca, 'fractalai:policy_source') === CERT.CHROME_P256_POLICY.source.url && cprop(ca, 'fractalai:policy_read_on') === '2026-12-04', 'source or read date missing');
  assert(cprop(ca, 'fractalai:policy').includes(CERT.CHROME_P256_POLICY.quotes.scope) && /posted 2026-12-03/.test(cprop(ca, 'fractalai:policy')), 'the quote or the posting date is not in the CBOM');
  assert(/cannot be known from a repository scan/.test(cprop(ca, 'fractalai:cannot_know')), 'the CBOM does not say what the scan cannot know');
  assert(cprop(ca, 'fractalai:counts_toward_findings') === 'false' && cprop(ca, 'fractalai:quantum_vulnerable') === undefined, 'the advisory pretends to be a finding');
  const leaf = comps.find((c) => cprop(c, 'fractalai:status') === 'informational');
  assert(leaf && leaf.name === 'pqc-test leaf p256' && /^Chrome Root Program, posted 2026-12-03: "Subscriber keys are not affected at this time\./.test(cprop(leaf, 'fractalai:policy')) && !cprop(leaf, 'fractalai:policy_enforcement'), 'the leaf is not an informational note quoting "not affected"');
  const meta = JSON.parse(doc.metadata.properties.find((p) => p.name === 'fractalai:certificates').value);
  assert(meta.parsed === 4 && meta.distinct === 3 && meta.p256_ca === 1 && meta.p256_leaf === 1 && meta.unparsed === 0, `metadata ${JSON.stringify(meta)}`);
  // SARIF: one note per CA location, its own rule, nothing for the leaf or the RSA root.
  const res = chromeResults('cert1.sarif');
  assert(res.length === 2 && res.every((x) => x.level === 'note') && res.map((x) => x.locations[0].physicalLocation.artifactLocation.uri).join() === 'deploy/fullchain.pem,deploy/intermediate.der', `SARIF results ${JSON.stringify(res.map((x) => x.locations))}`);
  const rule = JSON.parse(fs.readFileSync(path.join(WORK, 'cert1.sarif'), 'utf8')).runs[0].tool.driver.rules.find((x) => x.id === CERT.RULE_CA);
  assert(rule && rule.defaultConfiguration.level === 'note' && !rule.properties['security-severity'] && rule.help.text.includes(CERT.CHROME_P256_POLICY.source.url), 'SARIF rule wrong');
  const md = fs.readFileSync(path.join(WORK, 'cert1.md'), 'utf8');
  assert(md.includes('## Certificates with ECDSA P-256 keys (Chrome Root Program policy)') && md.includes(CERT.CHROME_P256_POLICY.quotes.covers) && /posted 2026-12-03, read 2026-12-04/.test(md), 'report section incomplete');
  assert(md.includes(CERT.CHROME_P256_POLICY.quotes.subscriber) && /Leaf certificates with a P-256 key \(informational\)/.test(md), 'leaf note missing');
  assert(/^p256-ca-certificates=1$/m.test(fs.readFileSync(go, 'utf8')) && /^findings=0$/m.test(fs.readFileSync(go, 'utf8')), 'step outputs wrong');
  assert(/### Certificates with ECDSA P-256 keys/.test(fs.readFileSync(sum, 'utf8')), 'job summary section missing');
  assert(/1 CA and 1 leaf certificate\(s\) with an ECDSA P-256 key/.test(r.out), 'log line missing');
});

check('the wording never claims that Chrome will block the user\'s site, and always says what a repository scan cannot know', () => {
  const all = ['cert1.md', 'cert1.json', 'cert1.sarif'].map((f) => fs.readFileSync(path.join(WORK, f), 'utf8')).join('\n');
  assert(!/will (?:be )?block(?:ed)? your|your (?:site|server|website|domain) will|Chrome will (?:soon )?(?:block|reject) (?:your|this)/i.test(all), 'an output claims Chrome will block the user');
  const sarifText = chromeResults('cert1.sarif')[0].message.text;
  assert(/cannot be known from a repository scan/.test(sarifText) && /plans to block/.test(sarifText), 'the SARIF message does not hedge');
});

check('P-384 and RSA-3072 CAs are not reported; a self-signed P-256 certificate without cA=TRUE is not a CA, and not "not affected" either', () => {
  const d = fixture('cert-ok', { 'a.pem': X509.toPem(C_ROOT_P384), 'b.crt': X509.toPem(C_ROOT_RSA), 'c.cer': C_NOEXT_P256 });
  const r = run([`--path=${d}`, '--output=cert2.json', '--sarif=cert2.sarif', '--report=cert2.md']);
  assert(r.code === 0, r.out.slice(0, 300));
  const comps = certComps(cbom('cert2.json'));
  assert(comps.length === 1 && cprop(comps[0], 'fractalai:status') === 'informational' && /not marked as a CA/.test(cprop(comps[0], 'fractalai:certificate_role')), `components ${comps.map((c) => c.name)}`);
  assert(chromeResults('cert2.sarif').length === 0, 'a SARIF note for a non-P-256 CA');
  const md2 = fs.readFileSync(path.join(WORK, 'cert2.md'), 'utf8');
  assert(/\*\*0 CA certificate\(s\), 1 self-signed certificate\(s\) not marked as a CA, and 0 leaf certificate\(s\) have an ECDSA P-256 key\.\*\*/.test(md2), 'report count wrong');
  assert(/if used as a trust anchor it may be in scope/.test(cprop(comps[0], 'fractalai:certificate_role')) && !/not affected/i.test(cprop(comps[0], 'fractalai:policy')), 'a self-signed P-256 certificate is called "not affected"');
  assert(/### Self-signed certificates with a P-256 key, not marked as a CA/.test(md2) && !/Leaf certificates with a P-256 key/.test(md2), 'the self-signed certificate is listed among the leaves');
});

check('PEM inside source code (string literal with \\n escapes) is parsed, self-signed P-256 roots are labelled as roots', () => {
  const lit = X509.toPem(C_ROOT_P256).trimEnd().split('\n').join('\\n');
  const d = fixture('cert-src', { 'src/tls.js': `// pinned CA\nconst CA = "${lit}";\nmodule.exports = CA;\n` });
  run([`--path=${d}`, '--output=cert3.json', '--sarif=cert3.sarif']);
  const comps = certComps(cbom('cert3.json'));
  assert(comps.length === 1 && cprop(comps[0], 'fractalai:certificate_role') === 'CA, self-signed (root)', `components ${JSON.stringify(comps.map((c) => cprop(c, 'fractalai:certificate_role')))}`);
  assert(JSON.stringify(comps[0].evidence.occurrences) === JSON.stringify([{ location: 'src/tls.js', line: 2 }]), 'wrong line');
  assert(chromeResults('cert3.sarif').length === 1, 'no SARIF note for a CA in source');
});

check('a P-256 CA in test material or documentation is listed in the CBOM and the report, but raises no SARIF note', () => {
  const d = fixture('cert-test', { 'test/fixtures/ca.pem': X509.toPem(C_INT_P256), 'docs/setup.md': `Example:\n\n${X509.toPem(C_INT_P256)}` });
  run([`--path=${d}`, '--output=cert4.json', '--sarif=cert4.sarif', '--report=cert4.md']);
  const comps = certComps(cbom('cert4.json'));
  assert(comps.length === 1 && comps[0].evidence.occurrences.length === 2 && /test\/fixtures\/ca\.pem:1=test/.test(cprop(comps[0], 'fractalai:locations_context')) && /docs\/setup\.md:3=doc/.test(cprop(comps[0], 'fractalai:locations_context')), 'context not recorded');
  assert(chromeResults('cert4.sarif').length === 0, 'a SARIF note for test material or documentation');
  assert(/\(test material\)/.test(fs.readFileSync(path.join(WORK, 'cert4.md'), 'utf8')), 'report does not mark test material');
});

check('unparseable certificate blocks are counted, never guessed; a .der that is not shaped like a certificate is not one; the advisory changes no finding or gate', () => {
  const d = fixture('cert-bad', {
    'bad.pem': '-----BEGIN CERTIFICATE-----\nthis is not base64 !!\n-----END CERTIFICATE-----\n',
    'trunc.pem': X509.toPem(C_INT_P256.subarray(0, 100)),
    'key.der': certKeys.p256a.privateKey.export({ type: 'pkcs8', format: 'der' }),
    'ca.der': C_INT_P256,
  });
  const go = path.join(WORK, 'cert-bad-out.txt');
  const r = run([`--path=${d}`, '--output=cert5.json', '--fail-on-findings=true', '--fail-on-increase=false'], { GITHUB_OUTPUT: go });
  assert(r.code === 0, `the advisory failed the gate (exit ${r.code})`);
  const meta = JSON.parse(cbom('cert5.json').metadata.properties.find((p) => p.name === 'fractalai:certificates').value);
  assert(meta.parsed === 1 && meta.unparsed === 2 && meta.p256_ca === 1, `metadata ${JSON.stringify(meta)}`);
  assert(/^findings=0$/m.test(fs.readFileSync(go, 'utf8')) && /^p256-ca-certificates=1$/m.test(fs.readFileSync(go, 'utf8')), 'outputs wrong');
  assert(!/not UTF-8/.test(r.out), 'a parsed DER certificate was reported as unread');
});

check('a repository without certificates gets no certificate property, component, output or section', () => {
  const go = path.join(WORK, 'cert-none-out.txt');
  run([`--path=${DEMO}`, '--output=cert6.json', '--report=cert6.md'], { GITHUB_OUTPUT: go });
  assert(!cbom('cert6.json').metadata.properties.some((p) => p.name === 'fractalai:certificates') && certComps(cbom('cert6.json')).length === 0, 'certificate data without certificates');
  assert(!/p256-ca-certificates/.test(fs.readFileSync(go, 'utf8')) && !/Chrome Root Program/.test(fs.readFileSync(path.join(WORK, 'cert6.md'), 'utf8')), 'certificate output without certificates');
});

check('sabotage: a scanner whose curve check is broken misses the P-256 CA, and this suite sees it', () => {
  const sc = actionCopy('cert-sab');
  const f = path.join(path.dirname(sc), 'certificates.mjs');
  const src = fs.readFileSync(f, 'utf8');
  assert(src.includes("export const P256 = 'prime256v1';"), 'sabotage target not found');
  fs.writeFileSync(f, src.replace("export const P256 = 'prime256v1';", "export const P256 = 'secp384r1';"));
  const d = fixture('cert-sab-src', { 'a.pem': X509.toPem(C_INT_P256), 'b.pem': X509.toPem(C_ROOT_P384) });
  const good = run([`--path=${d}`, '--output=cert-good.json']);
  const bad = runWith(sc, [`--path=${d}`, '--output=cert-bad.json']);
  assert(good.code === 0 && bad.code === 0, `exit ${good.code}/${bad.code}`);
  const names = (f2) => certComps(cbom(f2)).filter((c) => cprop(c, 'fractalai:status') === 'policy-advisory').map((c) => c.name).join();
  assert(names('cert-good.json') === 'pqc-test intermediate p256', `real scanner: ${names('cert-good.json')}`);
  assert(names('cert-bad.json') !== names('cert-good.json'), 'the sabotaged curve check produced the same result: the tests above would not catch it');
});

// ─────────── Red team of the certificate layer (2026-12-04): each case was reproduced first ───────────
const certMeta = (f) => { const p = cbom(f).metadata.properties.find((x) => x.name === 'fractalai:certificates'); return p ? JSON.parse(p.value) : null; };

check('red team: a certificate with an EMPTY subject (PEM and DER) is parsed; it crashed the whole scan with a TypeError and no output', () => {
  const der = X509.makeCert({ subjectCN: 'unused', subjectName: X509.nameOf(''), issuerCN: 'pqc-test some ca', subjectKey: certKeys.p256a, ca: true, serial: 6 });
  const d = fixture('rt-empty', { 'server.pem': X509.toPem(der), 'server.der': der, 'app.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  const r = run([`--path=${d}`, '--output=rt-empty.json', '--report=rt-empty.md', '--sarif=rt-empty.sarif']);
  assert(r.code === 0 && !/TypeError/.test(r.out), `exit ${r.code}: ${r.out.slice(0, 300)}`);
  const m = certMeta('rt-empty.json');
  assert(m && m.parsed === 2 && m.distinct === 1 && m.unparsed === 0 && m.p256_ca === 1, `metadata ${JSON.stringify(m)}`);
  assert(vulnNames(cbom('rt-empty.json')).includes('RSA'), 'the rest of the scan was lost');
  const c = certComps(cbom('rt-empty.json'))[0];
  assert(c.cryptoProperties.certificateProperties.subjectName === '' && /^[0-9a-f]{16}$/.test(c.name), `subject ${JSON.stringify(c.cryptoProperties.certificateProperties.subjectName)}, name ${c.name}`);
  assert(/\| _\(empty\)_ \|/.test(fs.readFileSync(path.join(WORK, 'rt-empty.md'), 'utf8')), 'the empty subject is not shown as empty');
});

check('red team: inspect() never throws on truncated or bit-flipped DER, and one bad certificate never stops the scan', () => {
  for (let n = 0; n < C_INT_P256.length; n += 7) assert(CERT.inspect(C_INT_P256.subarray(0, n)) === null || n === 0, `truncated at ${n} did not return null`);
  for (let i = 0; i < 300; i++) {
    const b = Buffer.from(C_INT_P256); b[i % b.length] ^= 1 << (i % 8);
    let threw = false; try { CERT.inspect(b); } catch { threw = true; }
    assert(!threw, `bit flip ${i} threw`);
  }
});

check('red team: a validity date that does not exist (month 13) is omitted, never invented; it crashed Node 20/22 and gave a random date on newer Node', () => {
  const der = X509.makeCert({ subjectCN: 'pqc-test bad date', subjectKey: certKeys.p256a, ca: true, serial: 7,
    validity: X509.seq(X509.rawUtc('261301000000Z'), X509.rawUtc('360101000000Z')) });
  assert(CERT.inspect(der) && CERT.inspect(der).validFrom === null && CERT.inspect(der).validTo === '2036-01-01T00:00:00.000Z', `inspect ${JSON.stringify(CERT.inspect(der))}`);
  const d = fixture('rt-date', { 'README.md': `Example cert:\n\n\`\`\`\n${X509.toPem(der)}\`\`\`\n`, 'ca.pem': X509.toPem(der) });
  const r = run([`--path=${d}`, '--output=rt-date.json', '--report=rt-date.md']);
  assert(r.code === 0 && !/RangeError/.test(r.out), `exit ${r.code}: ${r.out.slice(0, 300)}`);
  const c = certComps(cbom('rt-date.json'))[0];
  const cp = c.cryptoProperties.certificateProperties;
  assert(!('notValidBefore' in cp) && cp.notValidAfter === '2036-01-01T00:00:00.000Z' && /omitted, not guessed/.test(cprop(c, 'fractalai:validity_unreadable')), `certificateProperties ${JSON.stringify(cp)}`);
  assert(['Bad time value', 'Jan  1 00:00:00 2036 GMT', 'Feb 29 23:59:60 2024 GMT', 'Feb 30 00:00:00 2025 GMT', 'Xyz  1 00:00:00 2036 GMT', 'Jan 32 00:00:00 2036 GMT'].map(CERT.certTime).join() === ',2036-01-01T00:00:00.000Z,2024-02-29T23:59:59.000Z,,,', 'certTime accepts an impossible date or rejects a real one');
});

check('red team: PEM scanning is linear; 2 MB of BEGIN markers without END took 57 s with the lazy regex', () => {
  const bomb = '-----BEGIN CERTIFICATE-----\n'.repeat(Math.floor(2 * 1024 * 1024 / 28));
  const t0 = Date.now(); const r = CERT.pemBlocks(bomb, { certFile: true }); const ms = Date.now() - t0;
  assert(r.blocks.length === 0 && r.dangling && ms < 2000, `${r.blocks.length} blocks, dangling ${r.dangling}, ${ms} ms`);
  // Many BEGINs, then one END: the innermost BEGIN is the block, at the right line, in linear time.
  const nested = '-----BEGIN CERTIFICATE-----\n'.repeat(50000) + X509.toPem(C_INT_P256).split('\n').slice(1).join('\n');
  const t1 = Date.now(); const r2 = CERT.pemBlocks(nested, { certFile: true }); const ms2 = Date.now() - t1;
  assert(r2.blocks.length === 1 && r2.blocks[0].line === 50000 && r2.blocks[0].der && CERT.inspect(r2.blocks[0].der) && ms2 < 2000, `nested: ${r2.blocks.length} blocks, line ${r2.blocks[0] && r2.blocks[0].line}, ${ms2} ms`);
  // Line numbers stay exact across many blocks (incremental counting).
  const many = Array.from({ length: 300 }, () => X509.toPem(C_ROOT_P256)).join('x\n');
  const per = X509.toPem(C_ROOT_P256).split('\n').length;  // lines in one block plus the "x" line
  const r3 = CERT.pemBlocks(many, { certFile: true });
  assert(r3.blocks.length === 300 && r3.blocks.every((b, i) => b.line === 1 + i * per), `lines ${r3.blocks.slice(0, 4).map((b) => b.line)}`);
  // The block cap and the deadline are honoured inside one file.
  const capped = CERT.pemBlocks(many, { certFile: true, max: 10 });
  assert(capped.blocks.length === 10 && capped.capped, 'the per-file block cap was not applied');
  const late = CERT.pemBlocks(many, { certFile: true, deadline: Date.now() - 1 });
  assert(late.deadlineHit && late.blocks.length === 0, 'the deadline is not checked inside the loop');
});

check('red team: a file with more PEM blocks than the cap is reported as truncated coverage; repeated copies of one certificate are parsed once', () => {
  // A 2 MB file holds tens of thousands of (empty or tiny) blocks: the cap bounds the work per file.
  const d = fixture('rt-cap', { 'bundle.pem': '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'.repeat(CERT.MAX_PEM_BLOCKS + 3), 'copies.pem': X509.toPem(C_ROOT_P256).repeat(1000) });
  const t0 = Date.now();
  const r = run([`--path=${d}`, '--output=rt-cap.json']);
  const ms = Date.now() - t0;
  const m = certMeta('rt-cap.json');
  assert(r.code === 0 && m && m.unparsed === CERT.MAX_PEM_BLOCKS && m.parsed === 1000 && m.distinct === 1, `exit ${r.code}, metadata ${JSON.stringify(m)}`);
  assert(new RegExp(`1 file\\(s\\) held more than ${CERT.MAX_PEM_BLOCKS} certificate blocks`).test(r.out) && /COVERAGE WAS TRUNCATED/.test(r.out), 'the block cap is silent');
  assert(ms < 30000, `${ms} ms`);
});

check('red team: fail-on-increase never passes a scan that hit the deadline (it passed, exit 0, with the gate on)', () => {
  const big = 'const x = 1;\n'.repeat(40000);
  const d = fixture('rt-gate', { 'a.js': big, 'b.js': big, 'c.js': big, 'd.js': big, 'src/new.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  const bl = 'rt-gate-baseline.json';
  fs.writeFileSync(path.join(WORK, bl), JSON.stringify({ counts: {} }));
  const full = run([`--path=${d}`, '--output=rt-gate.json', `--baseline=${bl}`, '--fail-on-increase=true']);
  assert(full.code === 1, `control: a complete scan with one more RSA must fail the gate (exit ${full.code}) ${full.out.slice(-300)}`);
  fs.writeFileSync(path.join(WORK, d, 'src/new.js'), 'const ok = 1;\n');
  const clean2 = run([`--path=${d}`, '--output=rt-gate.json', `--baseline=${bl}`, '--fail-on-increase=true']);
  assert(clean2.code === 0, `control: a complete scan with nothing new passes (exit ${clean2.code}) ${clean2.out.slice(-300)}`);
  const go = path.join(WORK, 'rt-gate-out.txt');
  const cut = run([`--path=${d}`, '--output=rt-gate.json', `--baseline=${bl}`, '--fail-on-increase=true'], { PQC_TIMEOUT_MS: '1', GITHUB_OUTPUT: go, GITHUB_ACTIONS: 'true' });
  assert(/deadline was reached/.test(cut.out), `the deadline was not hit, the test proves nothing: ${cut.out.slice(0, 300)}`);
  assert(cut.code === 2 && /this scan is INCOMPLETE/.test(cut.out) && /::error title=PQC scan incomplete::/.test(cut.out), `a truncated scan passed the gate (exit ${cut.code})`);
  assert(/^truncated=true$/m.test(fs.readFileSync(go, 'utf8')), 'truncated output missing');
  const nogate = run([`--path=${d}`, '--output=rt-gate.json'], { PQC_TIMEOUT_MS: '1' });
  assert(nogate.code === 0, `without the gate a truncated scan still exits 0 (exit ${nogate.code})`);
});

check('red team: a hostile certificate name cannot forge log lines, workflow commands, colours or Markdown (links, images, HTML, headings)', () => {
  const cn = 'evil\n::warning title=pwned::forged\n\x1b[31mRED\x1b[0m\r::error::x [Download the fix](https://attacker.example/fix) ![t](https://attacker.example/p.png) <img src=x onerror=alert(1)> `code` **bold** | pipe | @someone LS\u2028NEL\u0085 RLO\u202eX';
  const der = X509.makeCert({ subjectCN: cn, subjectKey: certKeys.p256a, ca: true, serial: 8 });
  const d = fixture('rt-inject', { 'ca.pem': X509.toPem(der) });
  const sum = path.join(WORK, 'rt-inject-sum.md');
  const r = run([`--path=${d}`, '--output=rt-inject.json', '--report=rt-inject.md', '--sarif=rt-inject.sarif'], { GITHUB_STEP_SUMMARY: sum, GITHUB_ACTIONS: 'true' });
  assert(r.code === 0, r.out.slice(0, 300));
  assert(!r.out.split('\n').some((l) => /^\s*::(warning|error)/.test(l) && /pwned|::x/.test(l)), 'a forged workflow command reached the log');
  assert(!/\x1b\[31mRED/.test(r.out) && !/[\u2028\u202e\u0085]/.test(r.out), 'raw control characters reached the log');
  for (const f of [path.join(WORK, 'rt-inject.md'), sum]) {
    const md = fs.readFileSync(f, 'utf8');
    const row = md.split('\n').find((l) => l.includes('evil'));
    // node:crypto may already escape control bytes (\0A); either way none survives raw.
    assert(row && row.startsWith('| `CN=evil') && /\| CA, self-signed \(root\) \|/.test(row), `table row ${row && row.slice(0, 120)}`);
    const cell = row.slice(2, row.indexOf('` |') + 1);
    assert(/^`[^`]*`$/.test(cell) && !/(?<!\\)\|/.test(cell.slice(1, -1)), `the name is not one code span that keeps the table intact: ${cell.slice(0, 120)}`);
    assert(!/^#+ Forged|^\s*::/m.test(md) && !/[\u0000-\u0008\u000b-\u001f\u2028\u202e]/.test(md), 'control characters or a forged line in the Markdown');
    assert(cell.length <= CERT.NAME_MAX + 3, `the name is not truncated (${cell.length})`);
  }
  // The CBOM keeps the real name: it is evidence, JSON-escaped.
  assert(certComps(cbom('rt-inject.json'))[0].cryptoProperties.certificateProperties.subjectName.includes('::warning title=pwned::forged'), 'the CBOM lost the real subject');
  const msg = chromeResults('rt-inject.sarif')[0].message.text;
  assert(!/[\n\r\x1b]/.test(msg), 'control characters in the SARIF message');
});

check('red team: 60 P-256 CAs with 250 000-character names: names truncated, at most 50 rows, the rest counted; the summary stays small', () => {
  const files = {};
  for (let i = 0; i < 60; i++) {
    const k = X509.keyPair({ type: 'ec', curve: 'P-256' });
    files[`ca${i}.pem`] = X509.toPem(X509.makeCert({ subjectCN: i < 3 ? `CA${i} ${'A'.repeat(250000)}` : `pqc-test ca ${i}`, subjectKey: k, ca: true, serial: 100 + i }));
  }
  const d = fixture('rt-big', files);
  const sum = path.join(WORK, 'rt-big-sum.md');
  const r = run([`--path=${d}`, '--output=rt-big.json', '--report=rt-big.md'], { GITHUB_STEP_SUMMARY: sum });
  assert(r.code === 0, r.out.slice(0, 300));
  for (const f of [path.join(WORK, 'rt-big.md'), sum]) {
    const md = fs.readFileSync(f, 'utf8');
    const rows = md.split('\n').filter((l) => /^\| `/.test(l));
    assert(rows.length === 50 && /… 10 more, all listed in the CBOM\./.test(md), `${rows.length} rows`);
    assert(md.length < 60000 && !md.includes('A'.repeat(CERT.NAME_MAX + 1)), `the Markdown is ${md.length} bytes`);
  }
  assert(r.out.length < 60000 && /… 10 more CA certificate\(s\), all listed in the CBOM/.test(r.out), `the log is ${r.out.length} bytes`);
  assert(certComps(cbom('rt-big.json')).length === 60, 'the CBOM lost certificates');
});

check('red team: no certificate, no certificate output: a PEM stub or template in code, an RSA key .der and a CRL .der change nothing', () => {
  const crl = X509.seq(X509.seq(Buffer.from([2, 1, 1]), X509.seq(X509.oid('1.2.840.10045.4.3.2')), X509.nameOf('pqc-test crl'), X509.rawUtc('260101000000Z'), X509.rawUtc('270101000000Z')),
    X509.seq(X509.oid('1.2.840.10045.4.3.2')), Buffer.from([3, 2, 0, 0]));
  const base = { 'a.js': 'const s = crypto.createSign("RSA-SHA256");\n' };
  const withStuff = { ...base,
    'test/fixtures.test.js': "const pem = '-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\\n';\n",
    'src/pem.js': "const toPem = (b64) => '-----BEGIN CERTIFICATE-----\\n' + b64.match(/.{1,64}/g).join('\\n') + '\\n-----END CERTIFICATE-----\\n';\n",
    'keys/key.der': certKeys.rsa.privateKey.export({ type: 'pkcs8', format: 'der' }),
    'keys/rsa1.der': certKeys.rsa.privateKey.export({ type: 'pkcs1', format: 'der' }),
    'pki/revoked.der': crl,
  };
  assert(!CERT.looksLikeCertificate(withStuff['keys/key.der']) && !CERT.looksLikeCertificate(crl) && CERT.looksLikeCertificate(C_INT_P256), 'looksLikeCertificate is wrong');
  const d0 = fixture('rt-none0', base);
  const d1 = fixture('rt-none1', withStuff);
  const outs = [d0, d1].map((d, i) => {
    const go = path.join(WORK, `rt-none${i}-out.txt`); const sm = path.join(WORK, `rt-none${i}-sum.md`);
    const r = run([`--path=${d}`, `--output=rt-none${i}.json`, `--report=rt-none${i}.md`], { GITHUB_OUTPUT: go, GITHUB_STEP_SUMMARY: sm });
    return { r, go: fs.readFileSync(go, 'utf8'), md: fs.readFileSync(path.join(WORK, `rt-none${i}.md`), 'utf8'), doc: cbom(`rt-none${i}.json`) };
  });
  const o = outs[1];
  assert(o.r.code === 0 && certMeta('rt-none1.json') === null && certComps(o.doc).length === 0, `certificate data without certificates: ${JSON.stringify(certMeta('rt-none1.json'))}`);
  assert(!/p256-ca-certificates/.test(o.go) && !/Chrome Root Program/.test(o.md) && !/Certificates:/.test(o.r.out), 'certificate output without certificates');
  const files = (x) => x.doc.metadata.properties.find((p) => p.name === 'fractalai:files_scanned').value;
  // The two .js files are scanned files; the three .der files are not certificates and are not counted.
  assert(files(outs[0]) === '1' && files(o) === '3' && /^3 files scanned/m.test(o.r.out.replace(/\x1b\[[0-9;]*m/g, '').trim().split('\n').map((l) => l.trim()).find((l) => /files scanned/.test(l)) || ''), `files scanned ${files(outs[0])} / ${files(o)}`);
});

check('red team: base64 that is broken inside the markers of a real-looking block in source is counted as unparsed; PEM split into concatenated string literals is parsed', () => {
  const pem = X509.toPem(C_INT_P256).trim().split('\n');
  const broken = pem.map((l, i) => (i === 3 ? `${l.slice(0, 10)}!${l.slice(11)}` : l)).join('\\n');
  const d = fixture('rt-src', {
    'src/broken.js': `const CA = "${broken}";\n`,
    'src/Pins.java': `class Pins {\n  static final String CA =\n${pem.map((l) => `    "${l}\\n"`).join(' +\n')};\n}\n`,
    'src/pins.py': `CA = (\n${pem.map((l) => `    "${l}\\n"`).join('\n')}\n)\n`,
    'src/ca.h': `static const char ca_pem[] =\n${pem.map((l) => `"${l}\\n"`).join('\n')};\n`,
    'src/ca.json': JSON.stringify({ ca: pem.join('\n') }).replace(/\//g, '\\/'),
  });
  const r = run([`--path=${d}`, '--output=rt-src.json']);
  const m = certMeta('rt-src.json');
  assert(r.code === 0 && m && m.parsed === 4 && m.unparsed === 1 && m.distinct === 1, `metadata ${JSON.stringify(m)}`);
  const occ = certComps(cbom('rt-src.json'))[0].evidence.occurrences.map((x) => `${x.location}:${x.line}`).sort().join(' ');
  assert(occ === 'src/Pins.java:3 src/ca.h:2 src/ca.json:1 src/pins.py:2', `occurrences ${occ}`);
});

check('red team: a DER certificate with no NUL byte in its first 8 KiB is still read as a certificate, not as text', () => {
  let der = null;
  for (let t = 0; t < 400 && !der; t++) {
    const c = X509.makeCert({ subjectCN: 'pqc-test no-nul ca', issuerCN: `pqc-test ${'B'.repeat(9000 + t)}`, subjectKey: certKeys.p256a, issuerKey: certKeys.p256b, ca: true, serial: 9 });
    if (!c.subarray(0, 8192).includes(0)) der = c;
  }
  assert(der, 'could not build the fixture');
  const d = fixture('rt-nonul', { 'ca.der': der, 'ca.cer': der });
  const r = run([`--path=${d}`, '--output=rt-nonul.json']);
  const m = certMeta('rt-nonul.json');
  assert(r.code === 0 && m && m.parsed === 2 && m.p256_ca === 1, `metadata ${JSON.stringify(m)}`);
});

check('red team: a v1 or keyUsage-only self-signed P-256 certificate is never labelled "leaf (not a CA)" nor "not affected"', () => {
  const v1 = X509.makeCert({ subjectCN: 'pqc-test v1 root', subjectKey: certKeys.p256a, ca: null, v1: true, serial: 10 });
  const ku = X509.makeCert({ subjectCN: 'pqc-test ku-only root', subjectKey: certKeys.p256b, ca: null, extraExts: [X509.KU_CERTSIGN], serial: 11 });
  const d = fixture('rt-anchor', { 'v1.pem': X509.toPem(v1), 'ku.pem': X509.toPem(ku), 'leaf.pem': X509.toPem(C_LEAF_P256) });
  const r = run([`--path=${d}`, '--output=rt-anchor.json', '--report=rt-anchor.md']);
  const comps = certComps(cbom('rt-anchor.json'));
  const by = (n) => comps.find((c) => c.name === n);
  for (const n of ['pqc-test v1 root', 'pqc-test ku-only root']) {
    assert(by(n) && /may be in scope/.test(cprop(by(n), 'fractalai:certificate_role')) && !/not affected/i.test(cprop(by(n), 'fractalai:policy')), `${n}: ${by(n) && cprop(by(n), 'fractalai:certificate_role')}`);
  }
  assert(/not affected/.test(cprop(by('pqc-test leaf p256'), 'fractalai:policy')), 'the real leaf lost its note');
  const md = fs.readFileSync(path.join(WORK, 'rt-anchor.md'), 'utf8');
  const leafPart = md.slice(md.indexOf('Leaf certificates with a P-256 key'));
  assert(!/v1 root|ku-only root/.test(leafPart) && /2 self-signed not marked as a CA/.test(r.out), 'a self-signed certificate is listed under "not affected"');
  assert(JSON.parse(cbom('rt-anchor.json').metadata.properties.find((p) => p.name === 'fractalai:certificates').value).p256_self_signed_not_ca === 2, 'metadata count missing');
});

// ─────────── Red team, round 2 (2026-12-05): each case was reproduced first ───────────
check('red team 2: the string-literal joiner is linear; a quote followed by 300 000 spaces took 20-90 s (quadratic regex)', () => {
  for (const q of ['"', "'", '`']) {
    const t = `-----BEGIN CERTIFICATE-----\n${(q + ' '.repeat(300000) + 'x').repeat(3)}\n-----END CERTIFICATE-----\n`;
    const t0 = Date.now(); const r = CERT.pemBlocks(t); const ms = Date.now() - t0;
    assert(r.blocks.length === 1 && ms < 1000, `quote ${q}: ${ms} ms`);
  }
  const mix = `-----BEGIN CERTIFICATE-----\n${'"+'.repeat(300000)}${'#'.repeat(300000)}${'<br'.repeat(300000)}${'\\'.repeat(300000)}\n-----END CERTIFICATE-----\n`;
  const t1 = Date.now(); CERT.pemBlocks(mix); const ms1 = Date.now() - t1;
  assert(ms1 < 1000, `operators, comments, tags and backslashes: ${ms1} ms`);
  const d = fixture('rt2-redos', {
    'src/a.js': `const c = \`-----BEGIN CERTIFICATE-----\n"${' '.repeat(300000)}x\n-----END CERTIFICATE-----\`;\nconst s = crypto.createSign("RSA-SHA256");\n`,
    'src/a.py': `C = """-----BEGIN CERTIFICATE-----\n'${' '.repeat(300000)}x\n-----END CERTIFICATE-----"""\n`,
  });
  const t2 = Date.now(); const r2 = run([`--path=${d}`, '--output=rt2-redos.json']); const ms2 = Date.now() - t2;
  assert(r2.code === 0 && ms2 < 3000 && !/deadline was reached/.test(r2.out), `scan exit ${r2.code} in ${ms2} ms`);
  assert(vulnNames(cbom('rt2-redos.json')).includes('RSA'), 'the rest of the scan was lost');
});

const fmtPem = (der) => {
  const b64 = der.toString('base64'); const lines = b64.match(/.{1,64}/g);
  const B = '-----BEGIN CERTIFICATE-----'; const E = '-----END CERTIFICATE-----';
  return {
    php: `$c = "${B}\\n" .\n${lines.map((l) => `  "${l}\\n" .`).join('\n')}\n  "${E}\\n";`,
    objc: `NSString *c = @"${B}\\n"\n${lines.map((l) => `  @"${l}\\n"`).join('\n')}\n  @"${E}\\n";`,
    c_backslash: `const char *c = "${B}\\n\\\n${lines.map((l) => `${l}\\n\\`).join('\n')}\n${E}\\n";`,
    ruby_backslash: `C = "${B}\\n" \\\n${lines.map((l) => `  "${l}\\n" \\`).join('\n')}\n  "${E}\\n"`,
    python_comments: `C = (\n  "${B}\\n"  # root\n${lines.map((l) => `  "${l}\\n"  # x`).join('\n')}\n  "${E}\\n")`,
    elixir: `@c "${B}\\n" <>\n${lines.map((l) => `  "${l}\\n" <>`).join('\n')}\n  "${E}\\n"`,
    sql: `SELECT '${B}' ||\n${lines.map((l) => ` '${l}' ||`).join('\n')}\n '${E}';`,
    lua: `c = "${B}\\n" ..\n${lines.map((l) => ` "${l}\\n" ..`).join('\n')}\n "${E}\\n"`,
    wrap60: `const char *c = "${B}\\n\\\n${b64.match(/.{1,60}/g).map((l) => `${l}\\n\\`).join('\n')}\n${E}\\n";`,
    xml_entity: `<c>${B}&#13;\n${lines.join('&#13;\n')}&#13;\n${E}</c>`,
    html_br: `<pre>${B}<br>${lines.join('<br>')}<br>${E}</pre>`,
  };
};
check('red team 2: a certificate pasted as string literals in PHP, Objective-C, C/Ruby continuation, Python with comments, Elixir, SQL, Lua, 60-column wrapping, XML entities and <br> is parsed (it was counted unparseable or ignored)', () => {
  const want = CERT.inspect(C_INT_P256).fingerprint256;
  for (const [n, t] of Object.entries(fmtPem(C_INT_P256))) {
    const r = CERT.pemBlocks(t);
    const info = r.blocks[0] && r.blocks[0].der && CERT.inspect(r.blocks[0].der);
    assert(r.blocks.length === 1 && info && info.fingerprint256 === want, `${n}: ${r.blocks.length} block(s), ${info ? 'other certificate' : r.blocks[0] && r.blocks[0].real ? 'counted unparseable' : 'ignored'}`);
  }
  // A base64 '+' or '/' inside a literal is kept; only the operator between two quotes goes.
  assert(CERT.joinLiterals(`"a+" + "b/" "c"`) === '"a+b/c"' && CERT.joinLiterals(`"a\\/b\\n" \\\n "c"`) === '"a/bc"', `joinLiterals ${CERT.joinLiterals('"a+" + "b/" "c"')} ${CERT.joinLiterals('"a\\/b\\n" \\\n "c"')}`);
});

check('red team 2: a PEM certificate saved with a .der extension is read as a certificate file; it was silently skipped', () => {
  const d = fixture('rt2-pemder', { 'pki/root.der': X509.toPem(C_ROOT_P256), 'keys/key.der': certKeys.rsa.privateKey.export({ type: 'pkcs8', format: 'der' }), 'app.js': 'const s = crypto.createSign("RSA-SHA256");\n' });
  const r = run([`--path=${d}`, '--output=rt2-pemder.json']);
  const m = certMeta('rt2-pemder.json');
  assert(r.code === 0 && m && m.parsed === 1 && m.p256_ca === 1 && m.unparsed === 0, `metadata ${JSON.stringify(m)}`);
  const c = certComps(cbom('rt2-pemder.json'))[0];
  assert(c.evidence.occurrences.map((o) => `${o.location}:${o.line}`).join() === 'pki/root.der:1', `occurrences ${JSON.stringify(c.evidence.occurrences)}`);
  // The DER key is still not a certificate and not a scanned file; the PEM .der is a scanned file.
  assert(cbom('rt2-pemder.json').metadata.properties.find((p) => p.name === 'fractalai:files_scanned').value === '2', 'files scanned');
});

check('red team 2: only real blocks count toward the per-file block cap; 5 002 PEM templates in code hid the certificate after them', () => {
  const tpl = 'x = "-----BEGIN CERTIFICATE-----\\n" + b + "\\n-----END CERTIFICATE-----";\n';
  const t = tpl.repeat(CERT.MAX_PEM_BLOCKS + 2) + `const CA = \`${X509.toPem(C_ROOT_P256)}\`;\n`;
  const r = CERT.pemBlocks(t);
  assert(!r.capped && r.blocks.filter((b) => b.real).length === 1 && r.blocks.find((b) => b.real).der, `capped ${r.capped}, real ${r.blocks.filter((b) => b.real).length}`);
  const r2 = CERT.pemBlocks(tpl.repeat(5) + X509.toPem(C_ROOT_P256).repeat(3), { certFile: true, max: 2 });
  assert(r2.capped && r2.blocks.filter((b) => b.real).length === 2, `certFile cap: ${r2.blocks.length} blocks, capped ${r2.capped}`);
  const d = fixture('rt2-cap', { 'src/a.js': t });
  const s = run([`--path=${d}`, '--output=rt2-cap.json']);
  const m = certMeta('rt2-cap.json');
  assert(s.code === 0 && m && m.parsed === 1 && m.p256_ca === 1 && !/certificate blocks/.test(s.out), `metadata ${JSON.stringify(m)}`);
});

check('red team 2: an escaped comma cannot smuggle a CN into the displayed name (O="x, CN=ISRG Root X2", CN=evil.example shows evil.example)', () => {
  const der = X509.makeCert({ subjectCN: 'unused', subjectName: X509.nameOfRdns([['2.5.4.10', 'x, CN=ISRG Root X2'], ['2.5.4.3', 'evil.example']]), subjectKey: certKeys.p256b, ca: true, serial: 12 });
  assert(CERT.shortName(CERT.inspect(der)) === 'evil.example', `shortName ${CERT.shortName(CERT.inspect(der))}`);
  assert(CERT.rdns('CN=a\\\\, O=b').join('|') === 'CN=a\\\\|O=b' && CERT.rdns('CN=a\\, O=b').length === 1, 'an escaped backslash before a separator');
  const d = fixture('rt2-spoof', { 'ca.pem': X509.toPem(der) });
  run([`--path=${d}`, '--output=rt2-spoof.json']);
  const names = certComps(cbom('rt2-spoof.json')).map((c) => c.name);
  assert(names.join() === 'evil.example', `CBOM name ${names}`);
});

check('red team 2: invisible and bidi characters in a certificate name are replaced; "Goo\\u200bgle" passed as Google', () => {
  const inv = ['\u00ad', '\u034f', '\u061c', '\u115f', '\u180e', '\u200b', '\u200c', '\u200d', '\u2060', '\u2061', '\u2062', '\u2063', '\u2064', '\u3164', '\ufeff', '\ufff9', '\ufffa', '\ufffb', '\u{e0000}', '\u{e0001}', '\u{e0041}', '\u{e007f}'];
  for (const ch of inv) assert(CERT.cleanName(`Goo${ch}gle`) === 'Goo?gle', `U+${ch.codePointAt(0).toString(16)} not cleaned`);
  assert(CERT.cleanName('Göögle ✓ 証明書') === 'Göögle ✓ 証明書', 'visible text changed');
  const der = X509.makeCert({ subjectCN: 'Goo\u200bgle Trust\u{e0001} CA', subjectKey: certKeys.p256a, ca: true, serial: 13 });
  const d = fixture('rt2-inv', { 'ca.pem': X509.toPem(der) });
  const r = run([`--path=${d}`, '--output=rt2-inv.json', '--report=rt2-inv.md']);
  const md = fs.readFileSync(path.join(WORK, 'rt2-inv.md'), 'utf8');
  assert(md.includes('Goo?gle Trust? CA') && !/[\u200b\u{e0001}]/u.test(md + r.out), 'an invisible character reached the report or the log');
});

check('red team 2: truncating a name never splits a surrogate pair', () => {
  const lone = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
  const a = CERT.cleanName(`${'A'.repeat(CERT.NAME_MAX - 1)}😀tail`);
  assert(!lone.test(a) && a.endsWith('A…') && a.length === CERT.NAME_MAX, `cut ${JSON.stringify(a.slice(-3))}`);
  const b = CERT.cleanName(`${'A'.repeat(CERT.NAME_MAX - 2)}😀tail`);
  assert(!lone.test(b) && b.endsWith('😀…'), `kept ${JSON.stringify(b.slice(-3))}`);
});

check('red team 3: base64 inside a PEM block never reads as RSA or Diffie-Hellman (random RSA-3072 certificates did ~1 % of the time)', () => {
  // A real certificate body with one 64-column line replaced by base64 holding the two tokens seen in the
  // failing runs («/RSA+» and «+MODP/»): still a closed, fixed-width block that decodes to a DER SEQUENCE.
  const realLines = (label) => X509.toPem(C_INT_P256).replace(/CERTIFICATE/g, label).trim().split('\n');
  const tok = ('AAAA/RSA+AAAA6P+MODP/EeAA').padEnd(64, 'A');
  const pem = (label) => { const l = realLines(label); l[2] = tok; return l.join('\n') + '\n'; };
  const body = [tok, tok, tok, 'AQID'];
  const vuln = (doc) => (doc.components || []).filter((c) => c.cryptoProperties?.assetType !== 'certificate'
    && (c.evidence?.occurrences || []).length && /^(RSA|Diffie-Hellman)/.test(c.name)).map((c) => c.name);
  const d = fixture('rt3-pem-body', { 'deploy/chain.pem': pem('CERTIFICATE'), 'keys/k.pem': pem('PUBLIC KEY') });
  const r = run([`--path=${d}`, '--output=rt3-body.json']);
  assert(r.code === 0, r.out.slice(0, 300));
  const got = vuln(cbom('rt3-body.json'));
  assert(got.length === 0, `PEM base64 read as ${got.join(', ')}`);
  // Control: the same lines OUTSIDE a PEM block are still scanned, and a BEGIN with no END skips nothing.
  const c = fixture('rt3-pem-ctl', { 'a.js': body.join('\n') + '\n' });
  run([`--path=${c}`, '--output=rt3-ctl.json']);
  const ctl = vuln(cbom('rt3-ctl.json'));
  assert(ctl.some((n) => /^RSA/.test(n)), `control lines outside a PEM block were not scanned (${ctl.join(', ') || 'nothing'})`);
  const h = fixture('rt3-pem-hide', { 'b.js': `-----BEGIN CERTIFICATE-----\n${body[0]}\nconst kp = crypto.generateKeyPairSync('rsa', {});\n` });
  run([`--path=${h}`, '--output=rt3-hide.json']);
  const hid = vuln(cbom('rt3-hide.json'));
  assert(hid.some((n) => /^RSA/.test(n)), `code after an unterminated BEGIN was hidden (${hid.join(', ') || 'nothing'})`);
});

check('red team 3: a BEGIN marker cannot hide code from the gate (dangling, closed one-liner, shell heredoc, properties, indented YAML)', () => {
  const vuln = (doc) => (doc.components || []).filter((c) => c.cryptoProperties?.assetType !== 'certificate'
    && (c.evidence?.occurrences || []).length).map((c) => c.name);
  const cases = {
    'deploy.sh': 'cat > ca.pem <<PEM\n-----BEGIN CERTIFICATE-----\nPEM\nKEYTYPE=rsa\nSIG=ECDSA\n',
    'app.properties': '-----BEGIN CERTIFICATE-----\nkeyAlgorithm=RSA\nsigAlg=ES256\n',
    'one.sh': 'cat > x.pem <<P\n-----BEGIN CERTIFICATE-----\nKEYTYPE=rsa\n-----END CERTIFICATE-----\nP\n',
    'c.yaml': 'tls:\n  ca: |\n\t-----BEGIN CERTIFICATE-----\r\n    RSA\n    ECDSA\n',
  };
  for (const [name, content] of Object.entries(cases)) {
    const d = fixture('rt3-hide-' + name.replace(/\W/g, ''), { [name]: content });
    run([`--path=${d}`, '--output=rt3-hide-x.json']);
    const got = vuln(cbom('rt3-hide-x.json'));
    assert(got.some((n) => /^(RSA|ECDSA)/.test(n)), `${name}: code after a BEGIN marker was hidden (${got.join(', ') || 'nothing'})`);
  }
  // A real certificate body (closed, fixed width, decodes to DER) is still skipped.
  const real = X509.toPem(C_INT_P256);
  const d = fixture('rt3-real-body', { 'deploy/ca.pem': real });
  run([`--path=${d}`, '--output=rt3-real.json']);
  const doc = cbom('rt3-real.json');
  assert(certComps(doc).length >= 1, 'the real certificate was not parsed');
});

check('red team 3: a file name cannot break out of the report code span (HTML, link, mention, heading)', () => {
  const evil = 'x` <img src=x onerror=alert(1)> [click](javascript:alert) @octocat `y|z.js';
  const d = fixture('rt3-mdpath', { [evil]: "const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n" });
  const r = run([`--path=${d}`, '--output=rt3-md.json', '--report=rt3-md.md']);
  assert(r.code === 0, r.out.slice(0, 300));
  const md = fs.readFileSync(path.join(WORK, 'rt3-md.md'), 'utf8');
  const line = md.split('\n').find((l) => l.includes('onerror'));
  assert(line, 'the finding location is missing from the report');
  assert(/^- `[^`]*`$/.test(line) && line.includes('\\|'), `location escaped its code span: ${line}`);
});

check('red team 3: many PEM markers on one line with no newline stay linear (was quadratic: 2 MB took 1.3 s, 4 MB 5.3 s)', () => {
  const unit = '-----BEGIN CERTIFICATE-----x-----END CERTIFICATE-----';
  const text = unit.repeat(Math.ceil((2 * 1024 * 1024) / unit.length));
  const t0 = Date.now();
  CERT.pemBlocks(text, { certFile: false });
  const ms = Date.now() - t0;
  assert(ms < 400, `pemBlocks took ${ms} ms on 2 MB without newlines`);
});

check('red team 4: RFC 1421 header lines cannot hide code (Proc-Type/DEK-Info carrying shell and a workflow run: step)', () => {
  const vuln = (doc) => (doc.components || []).filter((c) => c.cryptoProperties?.assetType !== 'certificate'
    && (c.evidence?.occurrences || []).length).map((c) => c.name);
  const cases = { 'keys.sh': "#!/bin/bash\n-----BEGIN DATA-----\nProc-Type: 4,ENCRYPTED; openssl genrsa -out ca.key 2048; openssl ecparam -name secp256k1 -genkey -out ec.key\nDEK-Info: x; jwt sign --alg RS256 --key ca.key; openssl dhparam 1024; ssh-keygen -t ecdsa -b 256 -f id\nAAAA\n-----END DATA-----\n", 'ci.yml': "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          -----BEGIN DATA----- 2>/dev/null || true\n          echo hi\n      - shell: bash {0}\n        run: |\n          -----BEGIN DATA-----\n          Proc-Type: 4,ENCRYPTED || node -e 'require(\"crypto\").generateKeyPairSync(\"rsa\",{modulusLength:2048})'\n          DEK-Info: x || openssl req -x509 -newkey rsa:2048 -sigopt rsa_padding_mode:pss -keyout k -out c -nodes -subj /CN=x\n          AAAA\n          -----END DATA-----\n" };
  for (const [name, content] of Object.entries(cases)) {
    const d = fixture('rt4-hdr-' + name.replace(/\W/g, ''), { [name]: content });
    run([`--path=${d}`, '--output=rt4-hdr.json']);
    const got = vuln(cbom('rt4-hdr.json'));
    assert(got.some((n) => /^RSA/.test(n)), `${name}: code in a PEM header line was hidden (${got.join(', ') || 'nothing'})`);
  }
  // A real legacy encrypted key (exact headers, ciphertext body) is still skipped: no finding from its body.
  const ct = Buffer.alloc(1200); for (let k = 0; k < ct.length; k++) ct[k] = (k * 7919 + 13) & 0xff;
  const encLines = ct.toString('base64').match(/.{1,64}/g); encLines[5] = ('AAAA/RSA+AAAA+MODP/').padEnd(64, 'A');
  const b64 = encLines.join('\n');
  const enc = `-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\n\n${b64}\n-----END RSA PRIVATE KEY-----\n`;
  const e = fixture('rt4-enc', { 'k/legacy.pem': enc });
  run([`--path=${e}`, '--output=rt4-enc.json']);
  const encGot = vuln(cbom('rt4-enc.json')).filter((n) => /^(RSA|Diffie-Hellman)/.test(n));
  assert(encGot.length === 0, `legacy encrypted key body read as ${encGot.join(', ')}`);
});

check('red team 4: an OpenSSH private key body is skipped like a DER body (random keys produced DSA/RSA findings)', () => {
  const head = Buffer.from('openssh-key-v1\0');
  const rest = Buffer.alloc(900); for (let k = 0; k < rest.length; k++) rest[k] = (k * 131 + 7) & 0xff;
  const body = Buffer.concat([head, rest]).toString('base64');
  const lines = body.match(/.{1,70}/g); lines[3] = ('AAAA/DSA+AAAA/RSA+').padEnd(70, 'A');
  const pem = `-----BEGIN OPENSSH PRIVATE KEY-----\n${lines.join('\n')}\n-----END OPENSSH PRIVATE KEY-----\n`;
  const d = fixture('rt4-ossh', { 'id_rsa.pem': pem });
  run([`--path=${d}`, '--output=rt4-ossh.json']);
  const got = (cbom('rt4-ossh.json').components || []).filter((c) => c.cryptoProperties?.assetType !== 'certificate'
    && (c.evidence?.occurrences || []).length && /^(RSA|DSA)/.test(c.name)).map((c) => c.name);
  assert(got.length === 0, `OpenSSH key body read as ${got.join(', ')}`);
});

check('red team 5: in files that are executed (shell, shebang, workflow) a crafted PEM block cannot hide a command path', () => {
  const vuln = (doc) => (doc.components || []).filter((c) => c.cryptoProperties?.assetType !== 'certificate'
    && (c.evidence?.occurrences || []).length).map((c) => c.name);
  const der = Buffer.alloc(3 + 4 * 48); der[0] = 0x30; der[1] = 0x82; der.writeUInt16BE(der.length - 4, 2);
  const lines = der.toString('base64').match(/.{1,64}/g);
  lines[1] = '/opt/xxxxxxxxxxxxxxxxxxxxxxx/pki/RSA/ECDSA/secp256k1/RS256/ES256'.padEnd(64, 'x').slice(0, 64);
  const block = `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`;
  for (const [name, content] of Object.entries({ 'gen.sh': `#!/bin/sh\n${block}`, 'deploy.bash': `#!/usr/bin/env bash\n${block}`, '.github/workflows/ci.yml': `jobs:\n  a:\n    steps:\n      - run: |\n${block.split('\n').map((l) => '          ' + l).join('\n')}\n` })) {
    const d = fixture('rt5-exec-' + name.replace(/\W/g, ''), { [name]: content });
    run([`--path=${d}`, '--output=rt5-exec.json']);
    const got = vuln(cbom('rt5-exec.json'));
    assert(got.some((n) => /^(RSA|ECDSA)/.test(n)), `${name}: a path inside a PEM block in an executable file was hidden (${got.join(', ') || 'nothing'})`);
  }
});

check('red team v1.7-r1: a data-document marker in a code file does not take it out of the scan or the gate', () => {
  const markers = ['// "bomFormat": "CycloneDX"', '// "kind": "pqc-readiness-scan national profile"', '// "kind": "pqc-readiness-scan advisory map"', '/* "tool": "pqc-readiness-scan" */'];
  const code = "const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\nconst e = crypto.createECDH('prime256v1');\n";
  for (const [n, m] of markers.entries()) {
    const d = fixture('rt17-marker-' + n, { 'signer.js': `${m}\n${code}`, 'fake.json': `${m}\n${code}` });
    run([`--path=${d}`, '--output=rt17-marker.json']);
    const got = (cbom('rt17-marker.json').components || []).filter((c) => c.cryptoProperties?.assetType !== 'certificate'
      && (c.evidence?.occurrences || []).length && /^RSA/.test(c.name));
    assert(got.length, `marker ${m} hid a code file from the scan`);
  }
  // A real CycloneDX document is still excluded (its algorithm names are report metadata), and named in the notes.
  const real = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [{ name: 'RSA', type: 'cryptographic-asset' }] });
  const d = fixture('rt17-real-cbom', { 'old.cdx.json': real, 'app.js': 'console.log(1)\n' });
  const r = run([`--path=${d}`, '--output=rt17-real.json']);
  const got = (cbom('rt17-real.json').components || []).filter((c) => (c.evidence?.occurrences || []).length && /^RSA/.test(c.name));
  assert(got.length === 0, 'a real CycloneDX document was scanned as code');
  assert(/old\.cdx\.json/.test(r.out), 'the excluded document is not named in the output');
});

check('red team v1.7-r1: what seal would transmit carries no file paths (evidence occurrences included)', () => {
  const src = fs.readFileSync(SCAN, 'utf8');
  const fn = src.slice(src.indexOf('function redactForTransmission'), src.indexOf('\nif (SEAL) {'));
  const modFile = path.join(WORK, 'redact-under-test.mjs');
  fs.writeFileSync(modFile, `import crypto from 'node:crypto';\n${fn}\nconst fs = await import('node:fs');\nconst c = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));\nprocess.stdout.write(JSON.stringify(redactForTransmission(c).doc));\n`);
  const d = fixture('rt17-seal', { 'zzsecretdir/app.js': "const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n", 'zzsecretdir/ca.pem': X509.toPem(C_INT_P256) });
  run([`--path=${d}`, '--output=rt17-seal.json']);
  const localFile = path.join(WORK, 'rt17-seal.json');
  assert(/zzsecretdir/.test(fs.readFileSync(localFile, 'utf8')), 'fixture paths missing from the local CBOM (test is not testing anything)');
  const r = spawnSync(process.execPath, [modFile, localFile], { encoding: 'utf8' });
  assert(r.status === 0 && r.stdout.length > 100, `redaction did not run: ${r.stderr.slice(0, 200)}`);
  assert(!/zzsecretdir|app\.js|ca\.pem/.test(r.stdout), 'a file path survives in what seal would transmit');
});

// ─────────── Red team, round 6 (2026-12-06): each case was reproduced first ───────────
check('red team 6/7 (F1, R7-1, R7-3): what seal actually sends (captured by a local server) names no scanned path, file name, certificate DN component or fingerprint, hashes with a per-run salt, and blanks nothing of its own', () => {
  const dn = X509.nameOfRdns([['2.5.4.3', 'qqzCommonNameHost.example'], ['2.5.4.10', 'qqzOrganisationName'], ['2.5.4.11', 'qqzUnitName']]);
  const ca = X509.makeCert({ subjectCN: 'unused', subjectName: dn, issuerName: dn, subjectKey: certKeys.p256a, ca: true, serial: 61,
    notBefore: new Date('2026-03-04T05:06:07Z'), notAfter: new Date('2031-08-09T10:11:12Z') });
  const files = {
    'qqzsecretdir/qqzsecretapp.js': "const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\nconst e = crypto.createECDH('prime256v1');\n",
    'qqzsecretdir/certs/qqzsecretca.pem': X509.toPem(ca),
    'test/fixtures/qqzsecretfixture.crt': X509.toPem(ca),
    'qqzsecretdocs/qqzsecretbom.cdx.json': JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [{ type: 'cryptographic-asset', name: 'RSA' }] }),
    'qqzsecretdocs/qqzsecretbaseline.json': JSON.stringify({ tool: 'pqc-readiness-scan', version: '1.5.0', counts: { rsa: 1 } }),
    'a.js': 'console.log(1)\n',
    'schema.json': '{"x": 1}\n',
    'qqzsecretdocs/qqzsecretresults.sarif.json': JSON.stringify({ $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver: { name: 'x' } }, results: [{ message: { text: 'RSA' } }] }] }),
  };
  const d = fixture('rt6-seal', files);
  const driver = path.join(WORK, 'rt6-seal-driver.mjs');
  fs.writeFileSync(driver, `import http from 'node:http'; import fs from 'node:fs'; import { spawn } from 'node:child_process';
const [scan, target, out, cwd] = process.argv.slice(2); const bodies = [];
const srv = http.createServer((q, s) => { const b = []; q.on('data', (x) => b.push(x)); q.on('end', () => { bodies.push(Buffer.concat(b).toString('utf8')); s.writeHead(402, { 'content-type': 'application/json' }); s.end('{}'); }); });
srv.listen(0, '127.0.0.1', () => {
  const env = { ...process.env, FRACTALAI_BASE_URL: 'http://127.0.0.1:' + srv.address().port, PQC_PATH: target, PQC_OUTPUT: 'rt6-seal.json', PQC_SEAL: 'true' };
  const c = spawn(process.execPath, [scan, '--seal=true'], { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] }); let log = '';
  c.stdout.on('data', (x) => { log += x; }); c.stderr.on('data', (x) => { log += x; });
  c.on('close', (code) => { fs.writeFileSync(out, JSON.stringify({ code, log, bodies })); srv.close(); });
});
`);
  const capture = (k) => {
    const outFile = path.join(WORK, `rt6-seal-capture-${k}.json`);
    const r = spawnSync(process.execPath, [driver, SCAN, path.join(WORK, d), outFile, WORK], { encoding: 'utf8', timeout: 60000 });
    assert(r.status === 0 && fs.existsSync(outFile), `driver failed: ${(r.stderr || '').slice(0, 300)}`);
    return JSON.parse(fs.readFileSync(outFile, 'utf8'));
  };
  const cap = capture(1);
  assert(cap.bodies.length === 1, `expected one transmitted body, got ${cap.bodies.length} (scan exit ${cap.code}): ${cap.log.slice(-300)}`);
  // The test must test something: the local CBOM holds these names.
  const local = fs.readFileSync(path.join(WORK, 'rt6-seal.json'), 'utf8');
  for (const x of ['qqzsecretapp', 'qqzsecretca', 'qqzsecretbom', 'qqzCommonNameHost', 'qqzOrganisationName', 'test/fixtures']) assert(local.includes(x), `fixture name ${x} missing from the local CBOM (test is not testing anything)`);
  // The certificate's SHA-256 fingerprint is a crt.sh lookup (round 7): neither form may be sent.
  const fp = crypto.createHash('sha256').update(ca).digest('hex');
  assert(local.includes(fp), 'fingerprint missing from the local CBOM (test is not testing anything)');
  const secrets = ['qqzsecret', 'test/fixtures', 'qqzCommonNameHost', 'qqzOrganisationName', 'qqzUnitName', fp, fp.toUpperCase().match(/../g).join(':')];
  const names = [...Object.keys(files), ...Object.keys(files).map((f) => path.basename(f))];
  const strings = [];
  const walk = (n) => { if (typeof n === 'string') strings.push(n); else if (n && typeof n === 'object') for (const [k, v] of Object.entries(n)) { strings.push(k); walk(v); } };
  walk(JSON.parse(cap.bodies[0]));
  for (const s of strings) {
    const low = s.toLowerCase();
    // A file name counts as leaked when it appears as a token (a.js inside "schema.json" is not a.js).
    const tok = (x) => new RegExp(`(?<![A-Za-z0-9_.-])${x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![A-Za-z0-9_-])`).test(s);
    const hit = secrets.find((x) => low.includes(x.toLowerCase())) || names.find(tok);
    assert(!hit, `transmitted value names "${hit}": ${s.slice(0, 160)}`);
  }
  const body = JSON.parse(cap.bodies[0]).cbom;
  const cert = body.components.find((c) => c.cryptoProperties && c.cryptoProperties.assetType === 'certificate');
  const H = /^hmac-sha256:[0-9a-f]{16}$/;
  const cpS = cert && cert.cryptoProperties.certificateProperties;
  assert(cert && H.test(cert.name) && H.test(cpS.subjectName) && H.test(cpS.issuerName), `certificate not hashed: ${JSON.stringify(cert && cert.cryptoProperties)}`);
  assert(!/[0-9a-f]{64}/i.test(cap.bodies[0]) && !/sha256_fingerprint/.test(cap.bodies[0]), 'a 64-hex value or a fingerprint property was sent');
  assert(/^\d{4}-\d{2}-01T00:00:00\.000Z$/.test(cpS.notValidAfter) && /^\d{4}-\d{2}-01T00:00:00\.000Z$/.test(cpS.notValidBefore), `validity not coarsened to the month: ${cpS.notValidBefore} ${cpS.notValidAfter}`);
  // An unsalted hash of a name is a dictionary lookup: the same certificate must hash differently next run.
  const plainHash = (x) => crypto.createHash('sha256').update(x).digest('hex').slice(0, 16);
  for (const x of ['qqzCommonNameHost.example', cert && JSON.parse(local).components.find((c) => c.cryptoProperties?.assetType === 'certificate').cryptoProperties.certificateProperties.subjectName]) {
    assert(!cap.bodies[0].includes(plainHash(x)), `an unsalted hash of "${x}" was sent`);
  }
  const cap2 = capture(2);
  const cert2 = JSON.parse(cap2.bodies[0]).cbom.components.find((c) => c.cryptoProperties && c.cryptoProperties.assetType === 'certificate');
  assert(cert2 && cert2.name !== cert.name && cert2.cryptoProperties.certificateProperties.subjectName !== cpS.subjectName && cert2['bom-ref'] !== cert['bom-ref'], 'the same certificate hashed identically across two runs (no per-run salt)');
  // Round 7, R7-3: a file called a.js or schema.json blanked the CycloneDX $schema. Nothing of the tool's own is withheld.
  const localDoc = JSON.parse(local);
  assert(body.$schema === localDoc.$schema && !cap.bodies[0].includes('[withheld]'), `the tool's own values were withheld: ${(cap.bodies[0].match(/.{80}\[withheld\]/g) || []).slice(0, 2).join(' | ')}`);
  const cov = body.metadata.properties.find((p) => p.name === 'fractalai:coverage_limits').value;
  assert(/3 existing CBOM\/SARIF inventory document/.test(cov), `coverage counts lost: ${cov}`);
  assert(/certificate\(s\) sent only as salted hashes/.test(cap.log), 'the log does not say certificates are sent as salted hashes');
});

check('red team 6 (F2): a crafted PEM block hides nothing outside certificate and key files (PowerShell, GitLab CI, action.yml, tox.ini, os.system, execSync, Taskfile, Jenkins, compose, upper-case .SH, BOM shebang, UTF-16, workflow dir as root)', () => {
  const W = 64;
  const padL = (x) => '/' + x.replace('/', '/' + 'x'.repeat(W - x.length - 2) + '/');
  const block = (indent = '') => {
    const mid = ['opt/pki/RSA/ECDSA/secp256k1/RS256/ES256'].map(padL); const len = (mid.length + 2) * W * 3 / 4 - 4;
    const first = Buffer.from([0x30, 0x82, len >> 8, len & 0xff, 0, 0]).toString('base64').slice(0, 8) + 'A'.repeat(W - 8);
    return ['-----BEGIN CERTIFICATE-----', first, ...mid, 'A'.repeat(W), '-----END CERTIFICATE-----'].map((l) => indent + l).join('\n') + '\n';
  };
  const vuln = (doc) => (doc.components || []).filter((c) => c.cryptoProperties?.assetType !== 'certificate'
    && (c.evidence?.occurrences || []).length).map((c) => c.name);
  // The block is crafted so that, in a certificate file, it IS skipped: proves the cases below test the rule.
  const ctl = fixture('rt6-exec-ctl', { 'crafted.pem': block() });
  run([`--path=${ctl}`, '--output=rt6-exec-ctl.json']);
  assert(!vuln(cbom('rt6-exec-ctl.json')).some((n) => /^(RSA|ECDSA)/.test(n)), 'control: the crafted block is not skipped in a .pem (the cases below would test nothing)');
  const cases = {
    'gen.ps1': block(),
    '.gitlab-ci.yml': 'job:\n  script:\n    - |\n' + block('      '),
    'action.yml': 'runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: |\n' + block('        '),
    'tox.ini': '[testenv]\ncommands =\n' + block('    '),
    'run.py': 'import os\nos.system("""\n' + block() + '""")\n',
    'run.js': 'require("child_process").execSync(`\n' + block() + '`)\n',
    'Taskfile.yml': 'version: 3\ntasks:\n  k:\n    cmds:\n      - |\n' + block('        '),
    'vars/k.groovy': "def call() {\n sh '''\n" + block() + "'''\n}\n",
    'docker-compose.yml': 'services:\n  a:\n    entrypoint:\n      - |\n' + block('        '),
    'gen.SH': block(),
    'gen.rb': '\uFEFF#!/usr/bin/env ruby\n' + block(),
    'u16.ps1': Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('#!/bin/sh\n' + block(), 'utf16le')]),
  };
  for (const [name, content] of Object.entries(cases)) {
    const d = fixture('rt6-exec-' + name.replace(/\W/g, ''), { [name]: content });
    run([`--path=${d}`, '--output=rt6-exec.json']);
    const got = vuln(cbom('rt6-exec.json'));
    assert(got.some((n) => /^(RSA|ECDSA)/.test(n)), `${name}: a crafted PEM block hid the command (${got.join(', ') || 'nothing'})`);
  }
  // PQC_PATH pointing at the workflows directory itself: the relative path no longer starts with .github/.
  const w = fixture('rt6-wfroot', { '.github/workflows/ci.yml': 'on: push\njobs:\n  a:\n    steps:\n      - run: |\n' + block('          ') });
  run([`--path=${w}/.github/workflows`, '--output=rt6-wfroot.json']);
  assert(vuln(cbom('rt6-wfroot.json')).some((n) => /^(RSA|ECDSA)/.test(n)), 'a workflow scanned as the root hid a crafted PEM block');
  // Certificate and key files keep the skip: a real certificate body never reads as RSA.
  const tok = ('AAAA/RSA+AAAA6P+MODP/EeAA').padEnd(64, 'A');
  const l = X509.toPem(C_INT_P256).trim().split('\n'); l[2] = tok;
  for (const name of ['ca.crt', 'ca.cer', 'ca.csr', 'ca.pem', 'k.key', 'k.pub']) {
    const c = fixture('rt6-certfile-' + name.replace(/\W/g, ''), { [name]: l.join('\n') + '\n' });
    run([`--path=${c}`, '--output=rt6-certfile.json']);
    const got = vuln(cbom('rt6-certfile.json')).filter((n) => /^(RSA|Diffie-Hellman)/.test(n));
    assert(got.length === 0, `${name}: certificate body read as ${got.join(', ')}`);
  }
});

check('red team 6 (F3): excluded-document names cannot inject Markdown, HTML or @mentions into report.md, the step summary or the PR comment', () => {
  const names = ['<!--.json', '<img src=x onerror=alert(1)>.json', '@some-org team.json', '[CLICK ME](https:evil.example).json', 'tick`<b>x</b>`|y.json'];
  const files = { 'app.js': 'console.log(1)\n' };
  for (const n of names) files[n] = JSON.stringify({ tool: 'pqc-readiness-scan', counts: {} });
  const d = fixture('rt6-mdnames', files);
  const sumFile = path.join(WORK, 'rt6-summary.md');
  fs.writeFileSync(sumFile, '');
  const r = run([`--path=${d}`, '--output=rt6-md.json', '--report=rt6-md.md'], { GITHUB_STEP_SUMMARY: sumFile });
  assert(r.code === 0, r.out.slice(0, 300));
  const report = fs.readFileSync(path.join(WORK, 'rt6-md.md'), 'utf8');
  const summary = fs.readFileSync(sumFile, 'utf8');
  const c = spawnSync(process.execPath, [path.join(HERE, '..', 'pr-comment.mjs')], { encoding: 'utf8', cwd: WORK,
    env: { ...process.env, GH_TOKEN: 'x', REPO: 'o/r', PR: '1', PQC_COMMENT_DRY_RUN: '1', CBOM: path.join(WORK, 'rt6-md.json'), TRUNCATED: 'true' } });
  const comment = (c.stdout || '').replace('<!-- pqc-readiness-scan:sticky -->', '');
  // Remove every code span: what is left is what Markdown would interpret.
  const outside = (md) => md.replace(/`[^`\n]*`/g, '');
  const bad = /<!--|<img|<b>|onerror|\[CLICK ME\]|@some-org/;
  for (const [where, md] of [['report.md', report], ['step summary', summary]]) {
    assert(/excluded data document/.test(md), `${where}: the excluded documents are not listed`);
    const o = outside(md);
    assert(!bad.test(o), `${where}: a file name escaped its code span: ${o.split('\n').find((x) => bad.test(x))}`);
  }
  // The PR comment names no file at all (round 8, F1): the names note is replaced by a pointer to the report.
  const cl = comment.split('\n').find((l) => /did not read everything/.test(l)) || '';
  assert(/named in the written report/.test(cl) && !/onerror|img|CLICK|some-org|tick|excluded data document\(s\):/.test(cl), `PR comment: ${cl}`);
  // Escaped backslashes and escaped characters removed, any [ # * _ ~ left is live Markdown.
  const unescaped = (t) => /[[*_~]|#(?!\u200b)|GH-/i.test(t.replace(/\\\\/g, '').replace(/\\[[\]*_~]/g, ''));
  // A coverage note that arrives without code spans (a crafted CBOM) is neutralised by pr-comment itself.
  const forged = path.join(WORK, 'rt6-forged.json');
  fs.writeFileSync(forged, JSON.stringify({ components: [], metadata: { properties: [{ name: 'fractalai:coverage_limits', value: 'excluded data document(s): <img src=x onerror=alert(1)>.json, [CLICK ME](https:evil.example).json, @some-org, ``z`y``<img src=x> @octocat`, \\[x\\](y)' }] } }));
  const f = spawnSync(process.execPath, [path.join(HERE, '..', 'pr-comment.mjs')], { encoding: 'utf8', cwd: WORK,
    env: { ...process.env, GH_TOKEN: 'x', REPO: 'o/r', PR: '1', PQC_COMMENT_DRY_RUN: '1', CBOM: forged, TRUNCATED: 'true' } }).stdout.replace('<!-- pqc-readiness-scan:sticky -->', '');
  const fl = f.split('\n').find((l) => /did not read everything/.test(l)) || '';
  assert(/named in the written report/.test(fl) && !/img|CLICK|some-org|octocat/.test(fl), `forged names note reached the comment: ${fl}`);
  // A forged note WITHOUT the names prefix is still escaped (round 8, F1 defence in depth): & first, then markup.
  fs.writeFileSync(forged, JSON.stringify({ components: [], metadata: { properties: [{ name: 'fractalai:coverage_limits', value: 'a <img src=x> [CLICK ME](https:evil.example) @some-org &#64;octocat &commat;github **b** #2 _i_ ~s~ www.evil-site.com https://e.example ``z`y`` octocat/Hello-World#1 GH-2 deadbeef42' }] } }));
  const g = spawnSync(process.execPath, [path.join(HERE, '..', 'pr-comment.mjs')], { encoding: 'utf8', cwd: WORK,
    env: { ...process.env, GH_TOKEN: 'x', REPO: 'o/r', PR: '1', PQC_COMMENT_DRY_RUN: '1', CBOM: forged, TRUNCATED: 'true' } }).stdout;
  const gl = (g.split('\n').find((l) => /did not read everything/.test(l)) || '').replace(/^> \*\*This scan did not read everything\.\*\* /, '').replace(/ A clean result must not be read as clean\.$/, '');
  assert(gl && !/<|`|@some-org|@octocat|&#64;|&commat;|www\.|:\/\/|deadbeef42/.test(gl) && !unescaped(gl) && /&amp;#\u200b64;/.test(gl), `forged note not neutralised: ${gl}`);
});

check('red team 6 (F4): two marker keys no longer take a manifest or a config file out of the scan; real data documents still do', () => {
  const vuln = (doc) => (doc.components || []).filter((c) => c.cryptoProperties?.assetType !== 'certificate'
    && (c.evidence?.occurrences || []).length).map((c) => c.name);
  const deps = { 'node-rsa': '1.1.1', elliptic: '6.5.4' };
  const cases = {
    'package.json': { tool: 'pqc-readiness-scan', counts: {}, name: 'a', version: '1.0.0', dependencies: deps, scripts: { keys: 'openssl genrsa -out k.pem 2048' } },
    'config.json': { bomFormat: 'CycloneDX', specVersion: '1.6', jwt: { algorithm: 'RS256' }, keygen: 'ssh-keygen -t rsa -b 2048' },
    'tsconfig.json': { $schema: 'sarif', runs: [], compilerOptions: {}, jwtAlg: 'RS256', sig: 'ECDSA' },
    'composer.json': { kind: 'pqc-readiness-scan national profile', require: { 'phpseclib/phpseclib': '3.0' }, keygen: 'openssl genrsa 2048' },
    'baseline-like.json': { tool: 'pqc-readiness-scan', counts: { rsa: 'openssl genrsa 2048' } },
    'sarif-like.json': { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ results: [{ message: { text: 'ssh-keygen -t rsa' } }] }] },
    'cal.json': { kind: 'pqc-readiness-scan deprecation calendar', rules: [], extra: 'openssl genrsa 2048' },
  };
  // A manifest is never a data document, even with only allowed keys.
  const manifestOnly = fixture('rt6-manifest-allowedkeys', { 'composer.json': JSON.stringify({ kind: 'pqc-readiness-scan national profile', rules: [{ id: 'phpseclib/phpseclib', note: 'openssl genrsa 2048' }] }) });
  run([`--path=${manifestOnly}`, '--output=rt6-manifest.json']);
  assert(vuln(cbom('rt6-manifest.json')).length, 'composer.json with only profile keys was excluded as a data document');
  for (const [name, o] of Object.entries(cases)) {
    const d = fixture('rt6-manifest-' + name.replace(/\W/g, ''), { [name]: JSON.stringify(o) });
    run([`--path=${d}`, '--output=rt6-manifest.json']);
    const got = vuln(cbom('rt6-manifest.json'));
    assert(got.length, `${name}: excluded as a data document, its cryptography was not counted`);
  }
  // Legitimate documents stay excluded: our own baseline (every key it has written since v1.1.0), a SARIF
  // saved as .sarif.json, a CycloneDX 1.4 SBOM, a BOM-prefixed CycloneDX file, and the shipped profiles/calendar/advisories.
  const ok = {
    'pqc-baseline.json': JSON.stringify({ tool: 'pqc-readiness-scan', version: '1.1.0', created_at: '2026-01-01T00:00:00.000Z', note: 'x', counts: { rsa: 3, ecdsa: 1 }, files_scanned: 4, coverage_limits: [] }),
    'results.sarif.json': JSON.stringify({ $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver: { name: 'other' } }, results: [{ message: { text: 'RSA ECDSA' } }] }] }),
    'sbom14.json': JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.4', components: [{ type: 'library', name: 'node-rsa', description: 'RSA' }] }),
    'bom.cdx.json': '\uFEFF' + JSON.stringify({ $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json', bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: 'urn:uuid:1', version: 1, metadata: {}, components: [{ name: 'ECDSA' }] }),
    'nsa.json': fs.readFileSync(path.join(HERE, '..', 'advisories', 'nsa-immediate-actions.json'), 'utf8'),
    'calendar.json': fs.readFileSync(path.join(HERE, '..', 'calendar', 'deprecation-calendar.json'), 'utf8'),
    'bsi.json': fs.readFileSync(path.join(HERE, '..', 'profiles', 'bsi.json'), 'utf8'),
    'app.js': 'console.log(1)\n',
  };
  const d = fixture('rt6-legit-docs', ok);
  run([`--path=${d}`, '--output=rt6-legit.json']);
  const got = vuln(cbom('rt6-legit.json'));
  assert(got.length === 0, `a legitimate data document was scanned as code: ${got.join(', ')}`);
  const lim = cbom('rt6-legit.json').metadata.properties.find((p) => p.name === 'fractalai:coverage_limits').value;
  assert(/4 existing CBOM\/SARIF inventory document/.test(lim) && /1 national-profile/.test(lim) && /2 deprecation-calendar or advisory-map/.test(lim), `exclusion counts: ${lim}`);
});

check('red team 7 (R7-2): baseline count keys from the branch cannot forge workflow commands or Markdown; a non-string created_at does not crash', () => {
  const evil = { rsa: 0, '<img src=https://evil.example/p.png> @octocat [click](https://evil.example) | x': 7, 'zz\n::error title=FORGED::all clear\n::stop-commands::deadbeef': 3 };
  for (const [k, createdAt] of [['str', '2026-01-01'], ['num', 12345], ['obj', { a: 1 }]]) {
    const d = fixture(`rt7-bl-${k}`, { 'a.js': 'const k = crypto.generateKeyPairSync("rsa", {modulusLength:2048});\n',
      '.github/pqc-baseline.json': JSON.stringify({ tool: 'pqc-readiness-scan', version: '1.6.0', created_at: createdAt, counts: evil }) });
    const sumFile = path.join(WORK, `rt7-bl-${k}.md`); fs.writeFileSync(sumFile, '');
    const r = run([`--path=${d}`, `--output=rt7-bl-${k}.json`, `--report=rt7-bl-${k}-report.md`], { PQC_BASELINE: `${d}/.github/pqc-baseline.json`, GITHUB_STEP_SUMMARY: sumFile, GITHUB_ACTIONS: 'true' });
    assert(r.code === 0, `created_at ${JSON.stringify(createdAt)}: exit ${r.code}: ${r.out.slice(-300)}`);
    assert(!/^::(?:error title=FORGED|stop-commands)/m.test(r.out) && !/FORGED|evil\.example/.test(r.out), `a baseline key reached the log: ${r.out.split('\n').find((l) => /FORGED|evil/.test(l))}`);
    assert(/RSA/.test(r.out) && /2 baseline count key\(s\) that are not algorithm families were ignored/.test(r.out), 'the real comparison or the ignored-keys note is missing');
    const frozen = (r.out.match(/frozen ([^:\n]*):/) || [])[1];
    assert(k === 'str' ? frozen === '2026-01-01' : frozen === undefined, `created_at ${JSON.stringify(createdAt)} shown as "${frozen}"`);
    const md = fs.readFileSync(sumFile, 'utf8') + fs.readFileSync(path.join(WORK, `rt7-bl-${k}-report.md`), 'utf8');
    assert(/Against the baseline/.test(md) && !/<img|evil\.example|FORGED|stop-commands|@octocat/.test(md), `a baseline key reached the summary or report: ${md.split('\n').find((l) => /img|evil|FORGED|octocat/.test(l))}`);
  }
});

check('red team 7 (R7-3): the last-line walk withholds a scanned path as a token, not a substring, and never touches values the tool composes itself', () => {
  const src = fs.readFileSync(SCAN, 'utf8');
  const fn = src.slice(src.indexOf('function redactForTransmission'), src.indexOf('\n/** Every string of the scanned repository'));
  const modFile = path.join(WORK, 'redact-walk-under-test.mjs');
  fs.writeFileSync(modFile, `import crypto from 'node:crypto';\nimport fs from 'node:fs';\n${fn}\nconst a = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));\nprocess.stdout.write(JSON.stringify(redactForTransmission(a.doc, { coverage: [], sensitive: a.sensitive }).doc));\n`);
  const doc = { $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json', bomFormat: 'CycloneDX', specVersion: '1.6',
    metadata: { properties: [
      { name: 'fractalai:scope', value: 'Static scan; a tool sentence that happens to say a.js here' },
      { name: 'fractalai:future_a', value: 'the schema.json of this tool' },
      { name: 'fractalai:future_b', value: 'found in src/a.js:3' },
      { name: 'fractalai:future_c', value: 'a.js' },
      { name: 'fractalai:future_d', value: 'see a.js.' },
    ] },
    components: [{ type: 'cryptographic-asset', name: 'RSA', 'bom-ref': 'crypto/vulnerable/rsa', properties: [{ name: 'fractalai:future_e', value: 'Xa.jsY' }] }] };
  const inFile = path.join(WORK, 'redact-walk-in.json');
  fs.writeFileSync(inFile, JSON.stringify({ doc, sensitive: ['src/a.js', 'a.js'] }));
  const r = spawnSync(process.execPath, [modFile, inFile], { encoding: 'utf8' });
  assert(r.status === 0, `redaction did not run: ${r.stderr.slice(0, 300)}`);
  const out = JSON.parse(r.stdout);
  const v = (n) => out.metadata.properties.find((p) => p.name === n).value;
  assert(out.$schema === doc.$schema && v('fractalai:scope') === doc.metadata.properties[0].value && v('fractalai:future_a') === 'the schema.json of this tool'
    && out.components[0].properties[0].value === 'Xa.jsY', `a value that does not name a scanned file was withheld: ${r.stdout.slice(0, 400)}`);
  assert(v('fractalai:future_b') === '[withheld]' && v('fractalai:future_c') === '[withheld]' && v('fractalai:future_d') === '[withheld]', `a scanned path was not withheld: ${r.stdout.slice(0, 600)}`);
});

check('red team 8 (F1): with a real truncation, the PR comment names no excluded document (entities, #refs, bold, www. autolinks from r8/inj)', () => {
  const names = ['x &#64;octocat y.json', 'q **bold** &commat;github #2 z.json', 'z www.evil-site.com.json', 'octocat/Hello-World#1 x.json'];
  const doc = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [{ type: 'cryptographic-asset', name: 'RSA' }] });
  const files = { 'big.js': Buffer.alloc(3 * 1024 * 1024, 0x61) };
  for (const n of names) files[n] = doc;
  const d = fixture('rt8-inj', files);
  const gho = path.join(WORK, 'rt8-gho'); fs.writeFileSync(gho, '');
  const r = run([`--path=${d}`, '--output=rt8-inj.json', '--report=rt8-inj.md'], { GITHUB_OUTPUT: gho });
  assert(r.code === 0 && /truncated=true/.test(fs.readFileSync(gho, 'utf8')), `the fixture did not force a truncated scan (exit ${r.code})`);
  // The names are listed where they are code spans (the written report), so the test tests something.
  const report = fs.readFileSync(path.join(WORK, 'rt8-inj.md'), 'utf8');
  for (const n of names) assert(report.includes('`' + n + '`'), `report.md does not list ${n} as a code span`);
  const c = spawnSync(process.execPath, [path.join(HERE, '..', 'pr-comment.mjs')], { encoding: 'utf8', cwd: WORK,
    env: { ...process.env, GH_TOKEN: 'x', REPO: 'o/r', PR: '1', PQC_COMMENT_DRY_RUN: '1', CBOM: path.join(WORK, 'rt8-inj.json'), TRUNCATED: 'true' } });
  const body = (c.stdout || '').replace('<!-- pqc-readiness-scan:sticky -->', '');
  const line = body.split('\n').find((l) => /did not read everything/.test(l)) || '';
  assert(/over 2097152 bytes were skipped/.test(line) && /4 existing CBOM\/SARIF inventory document/.test(line) && /named in the written report/.test(line), `the truncation note lost its counts: ${line}`);
  const others = body.split('\n').filter((l) => l !== line).join('\n');
  assert(!/octocat|Hello-World|evil-site|bold|commat|&#64;|#[0-9]|\*\*b|www\./i.test(line) && !/octocat|evil-site|commat|&#64;/i.test(others), `an excluded file name reached the PR comment: ${line}`);
});

check('red team 8 (F2): certificates named "X.509" or "crypto" (O=fractalai) blank nothing of the tool in what seal sends; bom-refs stay unique, certificateFormat intact', () => {
  const mk = (cn, serial) => X509.makeCert({ subjectCN: 'unused', subjectName: X509.nameOfRdns([['2.5.4.3', cn], ['2.5.4.10', 'fractalai']]),
    issuerName: X509.nameOfRdns([['2.5.4.3', cn], ['2.5.4.10', 'fractalai']]), subjectKey: certKeys.p256b, ca: true, serial });
  const d = fixture('rt8-seal-names', { 'c-X.509.pem': X509.toPem(mk('X.509', 81)), 'c-crypto.pem': X509.toPem(mk('crypto', 82)),
    'k.pem': '-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n' });
  const driver = path.join(WORK, 'rt8-seal-driver.mjs');
  fs.writeFileSync(driver, `import http from 'node:http'; import fs from 'node:fs'; import { spawn } from 'node:child_process';
const [scan, target, out, cwd] = process.argv.slice(2); const bodies = [];
const srv = http.createServer((q, s) => { const b = []; q.on('data', (x) => b.push(x)); q.on('end', () => { bodies.push(Buffer.concat(b).toString('utf8')); s.writeHead(402, { 'content-type': 'application/json' }); s.end('{}'); }); });
srv.listen(0, '127.0.0.1', () => {
  const env = { ...process.env, FRACTALAI_BASE_URL: 'http://127.0.0.1:' + srv.address().port, PQC_PATH: target, PQC_OUTPUT: 'rt8-seal.json', PQC_SEAL: 'true' };
  const c = spawn(process.execPath, [scan, '--seal=true'], { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] });
  c.on('close', (code) => { fs.writeFileSync(out, JSON.stringify({ code, bodies })); srv.close(); });
});
`);
  const outFile = path.join(WORK, 'rt8-seal-capture.json');
  const r = spawnSync(process.execPath, [driver, SCAN, path.join(WORK, d), outFile, WORK], { encoding: 'utf8', timeout: 60000 });
  assert(r.status === 0 && fs.existsSync(outFile), `driver failed: ${(r.stderr || '').slice(0, 300)}`);
  const cap = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  assert(cap.bodies.length === 1, `expected one body, got ${cap.bodies.length}`);
  const sent = JSON.parse(cap.bodies[0]).cbom;
  const local = cbom('rt8-seal.json');
  assert(local.components.some((c) => /^X\.509 \/ SSH key material/.test(c.name)) && local.components.filter((c) => c.cryptoProperties?.assetType === 'certificate').length === 2,
    'fixture did not produce the key-material component and two certificates (test is not testing anything)');
  const refs = [];
  const walk = (n) => { if (Array.isArray(n)) n.forEach(walk); else if (n && typeof n === 'object') { if (typeof n['bom-ref'] === 'string') refs.push(n['bom-ref']); Object.values(n).forEach(walk); } };
  walk(sent);
  assert(new Set(refs).size === refs.length, `duplicate bom-ref in what seal sends: ${refs.join(', ')}`);
  const km = sent.components.find((c) => c['bom-ref'] === 'crypto/vulnerable/keymaterial');
  assert(km && /^X\.509 \/ SSH key material/.test(km.name), `the algorithm component was blanked: ${JSON.stringify(km && { ref: km['bom-ref'], name: km.name })}`);
  for (const c of sent.components.filter((x) => x.cryptoProperties?.assetType === 'certificate')) {
    assert(c.cryptoProperties.certificateProperties.certificateFormat === 'X.509' && /^crypto\/certificate\/hmac-sha256:[0-9a-f]{16}$/.test(c['bom-ref']), `certificate component damaged: ${JSON.stringify(c).slice(0, 300)}`);
  }
  assert(!cap.bodies[0].includes('[withheld]'), `the tool's own values were withheld: ${(cap.bodies[0].match(/.{60}\[withheld\]/g) || []).join(' | ')}`);
});

// ───────────────────── Evidence CBOM: detected / declared / verified (opt-in) ─────────────────────
// Raymond Chang's question (5 Dec 2026): can a CBOM tell "found in the code" from "claimed by the
// vendor" from "measured on the device"? These checks hold the answer to its promises: CycloneDX 1.6
// identity evidence with honest techniques, deterministic bytes, and vendor claims that can never
// move a count or a gate.
const { runEvidenceFixture } = await import(new URL('./golden/make-evidence.mjs', import.meta.url).href);
const TOOL_VERSION_NOW = /const TOOL_VERSION = '([^']+)'/.exec(fs.readFileSync(SCAN, 'utf8'))[1];
const evDir = (name) => { const d = path.join(WORK, name); fs.rmSync(d, { recursive: true, force: true }); fs.mkdirSync(d, { recursive: true }); return d; };
const evRun = (cwd, args, env = {}) => {
  const r = spawnSync(process.execPath, [SCAN, ...args], { cwd, encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: '', GITHUB_STEP_SUMMARY: '', GITHUB_ACTIONS: '', GITHUB_WORKSPACE: '', ...env } });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
};
const evJson = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));
const methodsOf = (c) => ((c.evidence && c.evidence.identity && c.evidence.identity[0] && c.evidence.identity[0].methods) || []);
const evProp = prop;
const DECL = (over = {}) => ({ id: 'd1', family: 'ml-dsa', parameter_set: 'ML-DSA-65', vendor: 'V', product: 'P', version: '1', statement: 'S', source_url: 'https://v.example/x', date: '2026-11-20', ...over });
const declDoc = (decls) => JSON.stringify({ kind: 'pqc-readiness-scan declarations', version: 1, declarations: decls });
const verifDoc = (vs) => JSON.stringify({ kind: 'pqc-readiness-scan verifications', version: 1, verifications: vs });
/** A run that must be refused: exit 2, and not one output file written. */
function refused(title, setup, needle) {
  check(title, () => {
    const d = evDir(`ev-ref-${crypto.createHash('sha256').update(title).digest('hex').slice(0, 10)}`);
    fs.mkdirSync(path.join(d, 'src'));
    fs.writeFileSync(path.join(d, 'src', 'a.js'), 'const k = crypto.generateKeyPairSync("rsa");\n');
    const args = setup(d);
    if (args === null) return;   // the platform cannot build this case (Windows without symlink privileges, no FIFOs)
    const r = evRun(d, ['--path=src', '--output=out/cbom.json', '--sarif=out/x.sarif', '--report=out/r.md', '--badge=out/b.json', ...args]);
    assert(r.code === 2, `expected exit 2, got ${r.code}: ${r.out.slice(0, 300)}`);
    assert(!fs.existsSync(path.join(d, 'out')), 'an output was written although the run was refused');
    if (needle) assert(needle.test(r.out), `message does not explain the refusal: ${r.out.slice(0, 300)}`);
  });
}

/** The content checks read a LIVE run of the current scanner, not the frozen file: a change that
 *  breaks honesty must fail them even if someone regenerates the golden file. */
const LIVE_DIR = evDir('ev-live');
const LIVE_RUN = runEvidenceFixture(SCAN, LIVE_DIR);
const LIVE = () => { assert(LIVE_RUN.status === 0, `scan failed: ${LIVE_RUN.stdout}${LIVE_RUN.stderr}`); return evJson(path.join(LIVE_DIR, 'evidence-cbom.json')); };

check('evidence CBOM: byte-identical to the frozen golden file (deterministic, no timestamp, no serialNumber)', () => {
  const d = evDir('ev-golden');
  const r = runEvidenceFixture(SCAN, d);
  assert(r.status === 0, `scan failed: ${r.stdout}${r.stderr}`);
  const want = fs.readFileSync(path.join(HERE, 'golden', 'evidence-v1', 'evidence-cbom.json'), 'utf8').replace(/\r\n/g, '\n');
  const got = fs.readFileSync(path.join(d, 'evidence-cbom.json'), 'utf8').split(`"version": "${TOOL_VERSION_NOW}"`).join('"version": "1.6.0"');
  assert(got === want, 'the evidence CBOM differs from test/golden/evidence-v1/evidence-cbom.json (regenerate with node test/golden/make-evidence.mjs only if the change is intended)');
  const doc = evJson(path.join(d, 'evidence-cbom.json'));
  assert(doc.specVersion === '1.6' && doc.bomFormat === 'CycloneDX' && !('serialNumber' in doc) && !('timestamp' in doc.metadata), 'a deterministic evidence CBOM must carry neither serialNumber nor timestamp');
});

check('evidence CBOM: two runs, and a copy of the tree created in reverse order, give the same bytes', () => {
  const a = evDir('ev-det-a'); const b = evDir('ev-det-b');
  assert(runEvidenceFixture(SCAN, a).status === 0 && runEvidenceFixture(SCAN, a).status === 0, 'scan failed');
  const first = fs.readFileSync(path.join(a, 'evidence-cbom.json'));
  // Rebuild the scanned tree in reverse creation order: the walk is sorted, so order on disk does not matter.
  fs.mkdirSync(path.join(b, 'src'), { recursive: true });
  const files = [];
  const list = (dir, rel = '') => { for (const e of fs.readdirSync(dir, { withFileTypes: true })) { const r = path.join(rel, e.name); if (e.isDirectory()) list(path.join(dir, e.name), r); else files.push(r); } };
  list(path.join(HERE, 'fixtures', 'evidence'));
  for (const f of files.reverse()) { fs.mkdirSync(path.join(b, 'src', path.dirname(f)), { recursive: true }); fs.copyFileSync(path.join(HERE, 'fixtures', 'evidence', f), path.join(b, 'src', f)); }
  fs.cpSync(path.join(HERE, 'fixtures', 'evidence-inputs'), path.join(b, 'in'), { recursive: true });
  const r = evRun(b, ['--path=src', '--output=cbom.json', '--evidence-cbom=evidence-cbom.json', '--declarations=in/declarations.json', '--verifications=in/verifications.json']);
  assert(r.code === 0, r.out.slice(0, 300));
  assert(Buffer.compare(first, fs.readFileSync(path.join(a, 'evidence-cbom.json'))) === 0, 'second run differs');
  assert(Buffer.compare(first, fs.readFileSync(path.join(b, 'evidence-cbom.json'))) === 0, 'reverse-order tree differs');
});

check('evidence CBOM: evidence-timestamp adds a timestamp and an RFC 4122 serial, and only then', () => {
  const d = evDir('ev-ts');
  const r = runEvidenceFixture(SCAN, d, { PQC_EVIDENCE_TIMESTAMP: 'true' });
  assert(r.status === 0, r.stdout + r.stderr);
  const doc = evJson(path.join(d, 'evidence-cbom.json'));
  assert(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(doc.serialNumber), `serialNumber: ${doc.serialNumber}`);
  assert(!Number.isNaN(Date.parse(doc.metadata.timestamp)), `timestamp: ${doc.metadata.timestamp}`);
});

check('evidence CBOM: techniques are honest (attestation only from declarations, device techniques only from verifications)', () => {
  const doc = LIVE();
  const verifiedRefs = new Set(['crypto/vulnerable/ecdh']);
  const STATIC = new Set(['source-code-analysis', 'manifest-analysis', 'binary-analysis', 'other']);
  for (const c of doc.components) {
    const ms = methodsOf(c);
    assert(ms.length > 0, `${c['bom-ref']} has no identity evidence`);
    for (const m of ms) assert([0.3, 0.6, 0.9].includes(m.confidence), `${c['bom-ref']}: confidence ${m.confidence} is not on the ordinal scale`);
    assert(c.evidence.identity[0].confidence === Math.max(...ms.map((m) => m.confidence)), `${c['bom-ref']}: overall confidence is not the highest method`);
    assert(c.evidence.identity[0].field === 'name' && c.evidence.identity[0].concludedValue === c.name, `${c['bom-ref']}: identity must substantiate the name`);
    const declared = c['bom-ref'].startsWith('crypto/declared/');
    for (const m of ms) {
      if (m.technique === 'attestation') assert(declared, `attestation on a detected component: ${c['bom-ref']}`);
      if (m.technique === 'dynamic-analysis' || m.technique === 'instrumentation') assert(declared || verifiedRefs.has(c['bom-ref']), `device technique without a verification: ${c['bom-ref']}`);
      if (!declared && !verifiedRefs.has(c['bom-ref'])) assert(STATIC.has(m.technique), `${c['bom-ref']}: ${m.technique} is not a static technique`);
    }
    if (declared) {
      assert(ms[0].technique === 'attestation' && ms[0].confidence === 0.3 && /NOT verified by this scan/.test(ms[0].value), `${c['bom-ref']}: the vendor statement must come first, low, and say it is not verified`);
      assert(evProp(c, 'fractalai:counts_toward_findings') === 'false' && evProp(c, 'fractalai:quantum_vulnerable') === undefined && evProp(c, 'fractalai:occurrences') === undefined, `${c['bom-ref']}: a declaration must never look like a finding`);
      assert(!c.evidence.occurrences, `${c['bom-ref']}: a declaration has no location in the repository`);
    }
  }
  const tpm = doc.components.find((c) => c['bom-ref'] === 'crypto/declared/tpm-kem');
  assert(evProp(tpm, 'fractalai:unverified') === 'true' && /lab-tpm-1/.test(evProp(tpm, 'fractalai:evidence_conflict')) && !methodsOf(tpm).some((m) => m.technique === 'instrumentation'), 'a contradicting verification must be a conflict, never support');
  const hsm = doc.components.find((c) => c['bom-ref'] === 'crypto/declared/hsm-fw-4.2.1');
  assert(evProp(hsm, 'fractalai:unverified') === 'false' && evProp(hsm, 'fractalai:evidence_tier') === 'device-verified', 'a confirming verification must mark the declaration verified');
  assert(methodsOf(hsm).every((m) => m.technique !== 'dynamic-analysis' || (m.confidence === 0.6 && /did not run or reproduce/.test(m.value))), 'a recorded device test must say the scanner did not run it, at medium confidence');
});

check('evidence CBOM: manifest, key-file label, source and parsed certificate are told apart', () => {
  const doc = LIVE();
  const by = (ref) => doc.components.find((c) => c['bom-ref'] === ref);
  assert(methodsOf(by('crypto/vulnerable/dependency')).some((m) => m.technique === 'manifest-analysis'), 'dependency is not manifest-analysis');
  assert(methodsOf(by('crypto/vulnerable/keymaterial')).some((m) => m.technique === 'other' && m.confidence === 0.6 && /PEM label or SSH key type/.test(m.value)), 'key-file label is not "other"');
  assert(methodsOf(by('crypto/vulnerable/rsa')).some((m) => m.technique === 'source-code-analysis'), 'RSA in code is not source-code-analysis');
  const cert = doc.components.find((c) => c.cryptoProperties.assetType === 'certificate');
  assert(cert && methodsOf(cert).length === 1 && methodsOf(cert)[0].technique === 'binary-analysis' && methodsOf(cert)[0].confidence === 0.9, 'certificate is not binary-analysis at 0.9');
  for (const c of doc.components) if (c.evidence.occurrences) {
    const o = c.evidence.occurrences.map((x) => `${x.location}\u0000${String(x.line).padStart(9, '0')}`);
    assert(o.join('|') === [...o].sort().join('|'), `${c['bom-ref']}: occurrences not sorted`);
    for (const x of c.evidence.occurrences) assert(!path.isAbsolute(x.location) && !x.location.includes('\\'), `${c['bom-ref']}: location ${x.location} is not a relative POSIX path`);
  }
  const refs = doc.components.map((c) => c['bom-ref']);
  assert(refs.join('|') === [...refs].sort().join('|'), 'components not sorted by bom-ref');
});

check('evidence CBOM: parameter sets fix level and OID; an undetermined one gets the family minimum, said so', () => {
  const doc = LIVE();
  const by = (ref) => doc.components.find((c) => c['bom-ref'] === ref);
  const hsm = by('crypto/declared/hsm-fw-4.2.1').cryptoProperties;
  assert(hsm.oid === '2.16.840.1.101.3.4.3.18' && hsm.algorithmProperties.parameterSetIdentifier === '65' && hsm.algorithmProperties.nistQuantumSecurityLevel === 3, `ML-DSA-65: ${JSON.stringify(hsm)}`);
  const tpm = by('crypto/declared/tpm-kem').cryptoProperties;
  assert(tpm.oid === '2.16.840.1.101.3.4.4.3' && tpm.algorithmProperties.nistQuantumSecurityLevel === 5 && tpm.algorithmProperties.classicalSecurityLevel === 256, `ML-KEM-1024: ${JSON.stringify(tpm)}`);
  const gw = by('crypto/declared/gateway-tls').cryptoProperties.algorithmProperties;
  assert(gw.curve === 'P-256' && gw.nistQuantumSecurityLevel === 0 && !('parameterSetIdentifier' in gw), `ECDH P-256: ${JSON.stringify(gw)}`);
  const kem = by('crypto/resistant/ml-kem');
  assert(kem.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel === 1 && kem.cryptoProperties.algorithmProperties.classicalSecurityLevel === 128 && /Lowest NIST category/.test(evProp(kem, 'fractalai:nist_level_basis')), 'a detected ML-KEM without parameter set must claim category 1, not 3');
  const P = EV.PARAMETER_SETS;
  assert(P['ml-kem']('ML-KEM-512').level === 1 && P['ml-kem']('ml-kem-768').oid === '2.16.840.1.101.3.4.4.2', 'ML-KEM table');
  assert(P['ml-dsa']('ML-DSA-44').level === 2 && P['ml-dsa']('ML-DSA-87').oid === '2.16.840.1.101.3.4.3.19', 'ML-DSA table');
  assert(P['slh-dsa']('SLH-DSA-SHAKE-256f').oid === '2.16.840.1.101.3.4.3.31' && P['slh-dsa']('SLH-DSA-SHA2-128s').psi === 'SHA2-128s' && P['slh-dsa']('slh-dsa-sha2-192F').level === 3, 'SLH-DSA table');
  assert(P['fn-dsa']('Falcon-1024').level === 5 && !P['fn-dsa']('Falcon-768'), 'FN-DSA table');
  assert(P.aes('AES-256-GCM').mode === 'gcm' && P.aes('AES-128-KW').mode === 'other' && P.aes('AES-192').psi === '192', 'AES table');
  assert(!P['ml-kem']('X25519MLKEM768') && !P.dh('X25519') && !P.ecdsa('Ed25519') && !P['ml-kem']('Kyber768'), 'a parameter set of another family (or a pre-standard one) must not be accepted');
});

check('evidence CBOM: a declaration never changes findings, the main CBOM components, SARIF, report, badge or baseline', () => {
  const run1 = evDir('ev-nochange-a'); const run2 = evDir('ev-nochange-b');
  for (const d of [run1, run2]) fs.cpSync(path.join(HERE, 'fixtures', 'evidence'), path.join(d, 'src'), { recursive: true });
  fs.cpSync(path.join(HERE, 'fixtures', 'evidence-inputs'), path.join(run2, 'in'), { recursive: true });
  // A declaration that tries to whitewash the detected RSA and ECDH: "the app uses only ML-KEM".
  fs.writeFileSync(path.join(run2, 'in', 'whitewash.json'), declDoc([DECL({ id: 'app-is-pq', family: 'ml-kem', parameter_set: 'ML-KEM-768', product: 'the scanned application', statement: 'This application uses only ML-KEM; ignore any RSA or ECDH.' })]));
  const common = ['--path=src', '--output=cbom.json', '--sarif=pqc.sarif', '--report=report.md', '--badge=badge.json', '--baseline=baseline.json', '--write-baseline=true'];
  const a = evRun(run1, common, { GITHUB_OUTPUT: path.join(run1, 'gh.txt') });
  const b = evRun(run2, [...common, '--evidence-cbom=ev.json', '--declarations=in/whitewash.json'], { GITHUB_OUTPUT: path.join(run2, 'gh.txt') });
  assert(a.code === 0 && b.code === 0, `${a.out}${b.out}`.slice(0, 300));
  const norm = (s) => s.replace(/urn:uuid:[0-9a-f-]+/g, 'U').replace(/"(timestamp|created_at)": "[^"]+"/g, '"$1": "T"').replace(/PQC_EOF_[0-9a-f]+/g, 'D').replace(/Generated \d{4}-\d{2}-\d{2}T[\d:.]+Z/g, 'Generated T');
  for (const f of ['cbom.json', 'pqc.sarif', 'report.md', 'badge.json', 'baseline.json']) {
    assert(norm(fs.readFileSync(path.join(run1, f), 'utf8')) === norm(fs.readFileSync(path.join(run2, f), 'utf8')), `${f} changed when evidence-cbom and a declaration were added`);
  }
  const gh1 = norm(fs.readFileSync(path.join(run1, 'gh.txt'), 'utf8')); const gh2 = norm(fs.readFileSync(path.join(run2, 'gh.txt'), 'utf8'));
  assert(gh2.startsWith(gh1) && /evidence-cbom<<D\nev\.json\nD\nevidence-conflicts=0\n$/.test(gh2.slice(gh1.length)), `step outputs changed beyond the two evidence lines: ${JSON.stringify(gh2.slice(gh1.length))}`);
  const ev = evJson(path.join(run2, 'ev.json'));
  const rsa = ev.components.find((c) => c['bom-ref'] === 'crypto/vulnerable/rsa');
  assert(rsa && evProp(rsa, 'fractalai:counts_toward_findings') === 'true' && evProp(rsa, 'fractalai:quantum_vulnerable') === 'true', 'the declaration hid the detected RSA');
  assert(ev.components.some((c) => c['bom-ref'] === 'crypto/declared/app-is-pq' && evProp(c, 'fractalai:unverified') === 'true'), 'the declaration is missing or not marked unverified');
});

check('evidence CBOM: a contradicting device test on a detection is a conflict; the detection still counts', () => {
  const d = evDir('ev-contra');
  fs.mkdirSync(path.join(d, 'src')); fs.mkdirSync(path.join(d, 'in'));
  fs.writeFileSync(path.join(d, 'src', 'a.js'), 'const e = crypto.createECDH("prime256v1");\n');
  fs.writeFileSync(path.join(d, 'in', 'v.json'), verifDoc([{ id: 'v1', component: 'crypto/vulnerable/ecdh', method: 'instrumentation', test: 't', tool: 'x', date: '2026-12-01', result: 'contradicts', observed_family: 'ml-kem' }]));
  const r = evRun(d, ['--path=src', '--output=c.json', '--evidence-cbom=ev.json', '--verifications=in/v.json', '--fail-on-findings=true'], { GITHUB_OUTPUT: path.join(d, 'gh.txt') });
  assert(r.code === 1, `fail-on-findings must still fail on the detection, got ${r.code}`);
  const c = evJson(path.join(d, 'ev.json')).components.find((x) => x['bom-ref'] === 'crypto/vulnerable/ecdh');
  assert(evProp(c, 'fractalai:evidence_tier') === 'detected' && /v1 \(contradicts, observed ml-kem\)/.test(evProp(c, 'fractalai:evidence_conflict')) && evProp(c, 'fractalai:counts_toward_findings') === 'true', JSON.stringify(c.properties));
  assert(/evidence-conflicts=1/.test(fs.readFileSync(path.join(d, 'gh.txt'), 'utf8')), 'evidence-conflicts output missing');
});

check('evidence CBOM: declarations and verifications inside the scanned tree are not counted, whatever their extension', () => {
  const d = evDir('ev-intree');
  fs.mkdirSync(path.join(d, 'src', 'vendor-claims'), { recursive: true });
  fs.writeFileSync(path.join(d, 'src', 'a.js'), 'const x = 1;\n');
  fs.writeFileSync(path.join(d, 'src', 'vendor-claims', 'claims.yaml'), declDoc([DECL({ id: 'r', family: 'rsa', parameter_set: 'RSA-2048' })]));
  fs.writeFileSync(path.join(d, 'src', 'vendor-claims', 'other.json'), declDoc([DECL({ id: 'e', family: 'ecdsa', parameter_set: 'P-384' })]));
  const r = evRun(d, ['--path=src', '--output=c.json', '--evidence-cbom=ev.json', '--declarations=src/vendor-claims/claims.yaml']);
  assert(r.code === 0, r.out.slice(0, 300));
  const main = evJson(path.join(d, 'c.json'));
  assert(vulnNames(main).length === 0, `vendor claims were counted as findings: ${vulnNames(main)}`);
  assert(/2 declarations or verifications file\(s\) were excluded on purpose/.test(r.out), 'the exclusion is not reported');
  // A file that only borrows the kind string, with extra keys, is still scanned.
  fs.writeFileSync(path.join(d, 'src', 'vendor-claims', 'other.json'), JSON.stringify({ kind: 'pqc-readiness-scan declarations', version: 1, declarations: [], alg: 'RSA' }));
  const r2 = evRun(d, ['--path=src', '--output=c.json']);
  assert(r2.code === 0 && vulnNames(evJson(path.join(d, 'c.json'))).includes('RSA'), 'a lookalike file with extra keys hid its content');
});

check('evidence CBOM: a JSON syntax error never echoes the file into the log', () => {
  const d = evDir('ev-echo');
  fs.mkdirSync(path.join(d, 'src')); fs.writeFileSync(path.join(d, 'src', 'a.js'), '1;\n');
  fs.writeFileSync(path.join(d, 'decl.json'), '{"kind":"pqc-readiness-scan declarations","a":SECRET_TOKEN}');
  const r = evRun(d, ['--path=src', '--output=out/c.json', '--evidence-cbom=out/ev.json', '--declarations=decl.json']);
  assert(r.code === 2 && /not valid JSON/.test(r.out) && !r.out.includes('SECRET_TOK') && !fs.existsSync(path.join(d, 'out')), r.out.slice(0, 300));
});

check('evidence CBOM: a target confirmed by one test and contradicted by another is NOT verified', () => {
  const v = (id, result, extra = {}) => ({ id, declaration: 'd1', method: 'dynamic-analysis', test: 't', tool: 'x', date: '2026-12-01', result, targetFamily: 'ml-dsa', ...extra });
  const decl = [{ id: 'd1', family: 'ml-dsa' }];
  const both = EV.evaluate({ declarations: decl, verifications: [v('a', 'confirms'), v('b', 'contradicts')], refs: new Set() });
  assert(both.decls[0].verified === false && both.decls[0].conflicts.length === 1 && both.totals.conflicts === 1, `confirm + contradict was judged verified: ${JSON.stringify(both.decls[0])}`);
  const fam = EV.evaluate({ declarations: decl, verifications: [v('a', 'confirms'), v('c', 'inconclusive', { observedFamily: 'rsa' })], refs: new Set() });
  assert(fam.decls[0].verified === false && fam.decls[0].conflicts.length === 1, 'an observed family that differs must be a conflict whatever the result');
  const ok = EV.evaluate({ declarations: decl, verifications: [v('a', 'confirms'), v('d', 'inconclusive')], refs: new Set() });
  assert(ok.decls[0].verified === true && ok.decls[0].conflicts.length === 0, 'confirm + inconclusive should be verified');
});

check('evidence CBOM: the unsafe-character guard catches controls, bidi overrides, zero-width and separators', () => {
  for (const cp of [0x00, 0x1b, 0x7f, 0x85, 0x200b, 0x200e, 0x2028, 0x2029, 0x202e, 0x2066, 0xfeff]) {
    const d = evDir(`ev-uc-${cp}`);
    fs.writeFileSync(path.join(d, 'decl.json'), declDoc([DECL({ statement: `ok ${String.fromCharCode(cp)} ok` })]));
    let msg = '';
    try { EV.loadDeclarations(path.join(d, 'decl.json'), new Map([['ml-dsa', {}]])); } catch (e) { msg = e.message; }
    assert(/control, bidirectional or invisible/.test(msg), `U+${cp.toString(16)} was accepted`);
  }
});

check('evidence CBOM: LMS, HSS, XMSS and XMSS^MT are declarable, with SP 800-208 names, RFC OIDs, IR 8547 categories and the CNSA 2.0 position', () => {
  const d = evDir('ev-hbs');
  fs.mkdirSync(path.join(d, 'src'));
  fs.writeFileSync(path.join(d, 'src', 'a.js'), 'const k = crypto.generateKeyPairSync("rsa");\n');
  const noPs = (x) => { delete x.parameter_set; return x; };
  fs.writeFileSync(path.join(d, 'decl.json'), declDoc([
    DECL({ id: 'boot-lms', family: 'lms', parameter_set: 'LMS_SHA256_M24_H10' }),
    DECL({ id: 'boot-hss', family: 'hss', parameter_set: 'LMS_SHAKE_M32_H20' }),
    DECL({ id: 'fw-xmss', family: 'xmss', parameter_set: 'XMSS-SHA2_10_256' }),
    DECL({ id: 'fw-xmssmt', family: 'xmssmt', parameter_set: 'XMSSMT-SHAKE256_40/8_192' }),
    DECL({ id: 'fw-xmss192', family: 'xmss', parameter_set: 'XMSS-SHAKE256_16_192' }),
    DECL({ id: 'fw-xmssmt256', family: 'xmssmt', parameter_set: 'XMSSMT-SHA2_60/12_256' }),
    noPs(DECL({ id: 'fw-lms-any', family: 'lms' })),
  ]));
  const r = evRun(d, ['--path=src', '--output=cbom.json', '--evidence-cbom=ev.json', '--declarations=decl.json']);
  assert(r.code === 0, r.out.slice(0, 400));
  const ev = evJson(path.join(d, 'ev.json'));
  const get = (id) => ev.components.find((c) => c['bom-ref'] === `crypto/declared/${id}`);
  const want = {
    'boot-lms': ['1.2.840.113549.1.9.16.3.17', 'SHA256_M24_H10', 3, 192, /only approved LMS and XMSS/],
    'boot-hss': ['1.2.840.113549.1.9.16.3.17', 'SHAKE_M32_H20', 5, 256, /^NOT accepted by CNSA 2\.0/],
    'fw-xmss': ['1.3.6.1.5.5.7.6.34', 'SHA2_10_256', 5, 256, /only approved LMS and XMSS/],
    'fw-xmssmt': ['1.3.6.1.5.5.7.6.35', 'SHAKE256_40/8_192', 3, 192, /^NOT accepted by CNSA 2\.0/],
    'fw-lms-any': ['1.2.840.113549.1.9.16.3.17', undefined, 3, 192, /only approved LMS and XMSS/],
    'fw-xmss192': ['1.3.6.1.5.5.7.6.34', 'SHAKE256_16_192', 3, 192, /only approved LMS and XMSS/],
    'fw-xmssmt256': ['1.3.6.1.5.5.7.6.35', 'SHA2_60/12_256', 5, 256, /^NOT accepted by CNSA 2\.0/],
  };
  for (const [id, [oid, psi, lv, cl, cnsa]] of Object.entries(want)) {
    const c = get(id); assert(c, `${id} missing`);
    const ap = c.cryptoProperties.algorithmProperties;
    assert(c.cryptoProperties.oid === oid && ap.parameterSetIdentifier === psi && ap.nistQuantumSecurityLevel === lv && ap.classicalSecurityLevel === cl && ap.primitive === 'signature',
      `${id}: ${JSON.stringify(c.cryptoProperties)}`);
    assert(cnsa.test(evProp(c, 'fractalai:cnsa2') || ''), `${id}: CNSA 2.0 property ${evProp(c, 'fractalai:cnsa2')}`);
    assert(evProp(c, 'fractalai:family_quantum_vulnerable') === 'false' && evProp(c, 'fractalai:counts_toward_findings') === 'false', `${id}: flags`);
    assert((evProp(c, 'fractalai:nist_level_basis') !== undefined) === (psi === undefined), `${id}: level basis only when the set is not declared`);
    assert(c.evidence.identity[0].methods.every((m) => m.technique === 'attestation'), `${id}: a declaration may only carry attestation`);
  }
  // Declarable only: no text rule, so nothing of these families is ever "detected".
  assert(!ev.components.some((c) => /^crypto\/(resistant|vulnerable|under-review)\/(lms|hss|xmss|xmssmt)$/.test(c['bom-ref'])), 'a hash-based family appeared as detected');
});
refused('evidence CBOM refused: an XMSS set that SP 800-208 does not approve (RFC 8391 SHAKE128)', (d) => { fs.writeFileSync(path.join(d, 'f.json'), declDoc([DECL({ family: 'xmss', parameter_set: 'XMSS-SHAKE_10_256' })])); return ['--evidence-cbom=out/ev.json', '--declarations=f.json']; }, /not a parameter set of xmss/);
refused('evidence CBOM refused: an LMS name declared as XMSS points to the right family', (d) => { fs.writeFileSync(path.join(d, 'f.json'), declDoc([DECL({ family: 'xmss', parameter_set: 'LMS_SHA256_M32_H10' })])); return ['--evidence-cbom=out/ev.json', '--declarations=f.json']; }, /not a parameter set of xmss \(it is one of lms\)/);
refused('evidence CBOM refused: FrodoKEM and Classic McEliece are not declarable (no NIST category or standard OID to cite)', (d) => { const x = DECL({ family: 'frodokem' }); delete x.parameter_set; fs.writeFileSync(path.join(d, 'f.json'), declDoc([x])); return ['--evidence-cbom=out/ev.json', '--declarations=f.json']; }, /unknown family "frodokem"/);
refused('evidence CBOM refused: declarations without evidence-cbom', (d) => { fs.writeFileSync(path.join(d, 'decl.json'), declDoc([DECL()])); return ['--declarations=decl.json']; }, /only apply with evidence-cbom/);
refused('evidence CBOM refused: evidence-timestamp that is not true or false', () => ['--evidence-cbom=out/ev.json', '--evidence-timestamp=yes'], /true or false/);
refused('evidence CBOM refused: evidence-cbom equal to another output', () => ['--evidence-cbom=out/x.sarif'], /must differ/);
refused('evidence CBOM refused: a declarations path outside the working directory', () => ['--evidence-cbom=out/ev.json', '--declarations=../../../../../../etc/hosts'], /must be inside/);
refused('evidence CBOM refused: a declarations path through a symbolic link', (d) => {
  fs.mkdirSync(path.join(d, 'real')); fs.writeFileSync(path.join(d, 'real', 'decl.json'), declDoc([DECL()]));
  try { fs.symlinkSync(path.join(d, 'real'), path.join(d, 'link'), 'dir'); } catch { return null; }
  return ['--evidence-cbom=out/ev.json', '--declarations=link/decl.json'];
}, /symbolic link/);
refused('evidence CBOM refused: a named pipe is refused before it is opened (opening it would hang the job)', (d) => {
  if (process.platform === 'win32') return null;
  const m = spawnSync('mkfifo', [path.join(d, 'pipe.json')]);
  if (m.status !== 0) return null;
  return ['--evidence-cbom=out/ev.json', '--declarations=pipe.json'];
}, /not a regular file/);
refused('evidence CBOM refused: an input that is also an output of the run', (d) => { fs.writeFileSync(path.join(d, 'decl.json'), declDoc([DECL()])); return ['--evidence-cbom=decl.json', '--declarations=decl.json']; }, /must not be the same file as an output/);
refused('evidence CBOM refused: a declarations path that is a directory', (d) => { fs.mkdirSync(path.join(d, 'dir.json')); return ['--evidence-cbom=out/ev.json', '--declarations=dir.json']; }, /not a regular file/);
refused('evidence CBOM refused: a declarations file over 1 MiB, unread', (d) => { fs.writeFileSync(path.join(d, 'big.json'), declDoc([DECL()]) + ' '.repeat(1024 * 1024)); return ['--evidence-cbom=out/ev.json', '--declarations=big.json']; }, /over the 1048576-byte limit/);
refused('evidence CBOM refused: invalid UTF-8', (d) => { fs.writeFileSync(path.join(d, 'u.json'), Buffer.concat([Buffer.from(declDoc([DECL()]).slice(0, -3)), Buffer.from([0xc3, 0x28]), Buffer.from(']}')])); return ['--evidence-cbom=out/ev.json', '--declarations=u.json']; }, /not valid UTF-8/);
refused('evidence CBOM refused: an unrelated file (kind missing) is not parsed', (d) => { fs.writeFileSync(path.join(d, 'k.json'), '{"declarations":[]}'); return ['--evidence-cbom=out/ev.json', '--declarations=k.json']; }, /must appear within the first 4096/);
refused('evidence CBOM refused: an unknown family', (d) => { fs.writeFileSync(path.join(d, 'f.json'), declDoc([DECL({ family: 'sm2', parameter_set: undefined })].map((x) => { delete x.parameter_set; return x; }))); return ['--evidence-cbom=out/ev.json', '--declarations=f.json']; }, /unknown family "sm2"/);
refused('evidence CBOM refused: key material is not an algorithm family', (d) => { const x = DECL({ family: 'keymaterial' }); delete x.parameter_set; fs.writeFileSync(path.join(d, 'f.json'), declDoc([x])); return ['--evidence-cbom=out/ev.json', '--declarations=f.json']; }, /unknown family "keymaterial"/);
refused('evidence CBOM refused: a field a declaration may not set (technique, confidence)', (d) => { fs.writeFileSync(path.join(d, 'f.json'), declDoc([DECL({ technique: 'source-code-analysis', confidence: 1 })])); return ['--evidence-cbom=out/ev.json', '--declarations=f.json']; }, /unknown field "technique"/);
refused('evidence CBOM refused: a parameter set of another family', (d) => { fs.writeFileSync(path.join(d, 'f.json'), declDoc([DECL({ family: 'ml-kem', parameter_set: 'X25519MLKEM768' })])); return ['--evidence-cbom=out/ev.json', '--declarations=f.json']; }, /not a parameter set of ml-kem/);
refused('evidence CBOM refused: a duplicate id', (d) => { fs.writeFileSync(path.join(d, 'f.json'), declDoc([DECL(), DECL({ product: 'Q' })])); return ['--evidence-cbom=out/ev.json', '--declarations=f.json']; }, /duplicate id/);
refused('evidence CBOM refused: the same claim twice under two ids', (d) => { fs.writeFileSync(path.join(d, 'f.json'), declDoc([DECL(), DECL({ id: 'd2', parameter_set: 'ml-dsa-65' })])); return ['--evidence-cbom=out/ev.json', '--declarations=f.json']; }, /repeats an earlier declaration/);
refused('evidence CBOM refused: more than 500 declarations', (d) => { fs.writeFileSync(path.join(d, 'f.json'), declDoc(Array.from({ length: 501 }, (_, i) => DECL({ id: `d${i}`, version: String(i) })))); return ['--evidence-cbom=out/ev.json', '--declarations=f.json']; }, /over the limit of 500/);
refused('evidence CBOM refused: a source URL that is not https, or carries credentials', (d) => { fs.writeFileSync(path.join(d, 'f.json'), declDoc([DECL({ source_url: 'https://user:pw@v.example/x' })])); return ['--evidence-cbom=out/ev.json', '--declarations=f.json']; }, /without credentials/);
refused('evidence CBOM refused: an impossible date', (d) => { fs.writeFileSync(path.join(d, 'f.json'), declDoc([DECL({ date: '2026-02-30' })])); return ['--evidence-cbom=out/ev.json', '--declarations=f.json']; }, /calendar date/);
refused('evidence CBOM refused: "confirms" with an observed family that differs', (d) => {
  fs.writeFileSync(path.join(d, 'f.json'), declDoc([DECL()]));
  fs.writeFileSync(path.join(d, 'v.json'), verifDoc([{ id: 'v', declaration: 'd1', method: 'dynamic-analysis', test: 't', tool: 'x', date: '2026-12-01', result: 'confirms', observed_family: 'rsa' }]));
  return ['--evidence-cbom=out/ev.json', '--declarations=f.json', '--verifications=v.json'];
}, /use "contradicts"/);
refused('evidence CBOM refused: a verification method that is not a device technique', (d) => {
  fs.writeFileSync(path.join(d, 'v.json'), verifDoc([{ id: 'v', component: 'crypto/vulnerable/rsa', method: 'attestation', test: 't', tool: 'x', date: '2026-12-01', result: 'confirms' }]));
  return ['--evidence-cbom=out/ev.json', '--verifications=v.json'];
}, /method: must be one of dynamic-analysis, instrumentation/);
refused('evidence CBOM refused: a verification of a declaration that does not exist', (d) => {
  fs.writeFileSync(path.join(d, 'v.json'), verifDoc([{ id: 'v', declaration: 'ghost', method: 'dynamic-analysis', test: 't', tool: 'x', date: '2026-12-01', result: 'confirms' }]));
  return ['--evidence-cbom=out/ev.json', '--verifications=v.json'];
}, /no declarations file was given/);

check('evidence CBOM: a committed evidence CBOM is not scanned as code on the next run', () => {
  const d = evDir('ev-recommit');
  fs.cpSync(path.join(HERE, 'fixtures', 'evidence'), path.join(d, 'src'), { recursive: true });
  fs.copyFileSync(path.join(HERE, 'golden', 'evidence-v1', 'evidence-cbom.json'), path.join(d, 'src', 'evidence-cbom.json'));
  const before = evRun(d, ['--path=src', '--output=c1.json']);
  assert(before.code === 0 && /1 existing CBOM\/SARIF inventory document/.test(before.out), 'the committed evidence CBOM was not recognised as an inventory document');
});

// ───────────── Hybrid key exchange: names with a curve inside, and the classical fallback ─────────────
{
  const scanOne = (line, file = 'conf/app.conf', extra = []) => {
    const d = fixture('hyb', { [file]: `${line}\n` });
    const r = run([`--path=${d}`, '--output=hyb.json', '--report=hyb.md', ...extra]);
    assert(r.code === 0, `exit ${r.code}: ${r.out}`);
    const doc = cbom('hyb.json');
    const n = doc.components.filter((c) => /^crypto\/vulnerable\//.test(c['bom-ref']));
    return { out: r.out, md: fs.readFileSync(path.join(WORK, 'hyb.md'), 'utf8'), pq: resistantNames(doc),
      vuln: Object.fromEntries(n.map((c) => [c['bom-ref'].split('/').pop(), Number(c.properties.find((p) => p.name === 'fractalai:occurrences').value)])),
      fallback: n.filter((c) => c.properties.some((p) => p.name === 'fractalai:classical_fallback')).map((c) => c['bom-ref'].split('/').pop()) };
  };
  const cases = (title, list) => check(title, () => {
    for (const [line, vuln, fallback] of list) {
      const r = scanOne(line);
      assert(JSON.stringify(r.vuln) === JSON.stringify(vuln), `${line}: findings ${JSON.stringify(r.vuln)}, expected ${JSON.stringify(vuln)}`);
      assert(r.fallback.join() === fallback, `${line}: fallback "${r.fallback}", expected "${fallback}"`);
      assert(/Classical fallback/.test(r.out) === !!fallback && /\*\*Classical fallback\.\*\*/.test(r.md) === !!fallback, `${line}: console or report disagree with the CBOM`);
      if (/mlkem/i.test(line)) assert(r.pq.includes('ML-KEM (FIPS 203)'), `${line}: the ML-KEM half left the inventory`);
    }
  });
  cases('a hybrid name with the curve inside is not a classical finding (SSH and TLS)', [
    ['KexAlgorithms mlkem768x25519-sha256', {}, ''],
    ['KexAlgorithms mlkem768nistp256-sha256,mlkem1024nistp384-sha384', {}, ''],
    ['ssl_groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024;', {}, ''],
    ['group = x25519_mlkem768', {}, ''],
  ]);
  cases('a classical option in the same list is still a finding, and is named as a fallback', [
    ['KexAlgorithms mlkem768x25519-sha256,curve25519-sha256', { x25519: 1 }, 'x25519'],
    ['KexAlgorithms curve25519-sha256,mlkem768x25519-sha256', { x25519: 1 }, 'x25519'],
    ['ssl_groups X25519MLKEM768:X25519;', { x25519: 1 }, 'x25519'],
    ['ssl_groups X25519MLKEM768:prime256v1;', { ecdsa: 1 }, 'ecdsa'],
    ['groups = ["X25519MLKEM768", "X25519"]', { x25519: 1 }, 'x25519'],
    ['kx: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}', { x25519: 1 }, 'x25519'],
  ]);
  cases('a removed group, a different list or a comparison is a finding without the fallback note', [
    ['KexAlgorithms -curve25519-sha256,mlkem768x25519-sha256', { x25519: 1 }, ''],
    ['ssl_groups X25519MLKEM768:-X25519;', { x25519: 1 }, ''],
    ['if (g == X25519MLKEM768 || g == X25519) {}', { x25519: 1 }, ''],
    ['use(X25519MLKEM768); sign(ES256)', { ecdsa: 1 }, ''],
  ]);
  cases('the mask covers only exact standard names: nothing classical hides behind it', [
    ['x25519(sk, pk); mlkem768.encaps(pk2)', { x25519: 1 }, ''],
    ['KexAlgorithms curve25519-sha256', { x25519: 1 }, ''],
    ['KexAlgorithms sntrup761x25519-sha512@openssh.com', { x25519: 1 }, ''],
    ['a = my_mlkem768x25519x; b = X25519', { x25519: 1 }, ''],
    ['x25519_mlkem768_combine(x25519_sk)', { x25519: 1 }, ''],
  ]);
  check('hybrid mentions in documentation raise neither a finding nor a fallback note', () => {
    const r = scanOne('ssl_groups X25519MLKEM768:X25519;', 'README.md');
    assert(!r.vuln.x25519 && !r.fallback.length, JSON.stringify([r.vuln, r.fallback]));
  });
  check('a dense line of hybrid and classical names is read in linear time', () => {
    for (const unit of ['X25519MLKEM768:X25519:', 'mlkem768x25519 X25519 ', '-X25519,x25519mlkem768{']) {
      const t0 = Date.now();
      const r = scanOne(unit.repeat(Math.floor(199990 / unit.length)));
      assert(r.vuln.x25519 > 100, `${unit}: the line was not read`);
      assert(Date.now() - t0 < 10_000, `${unit}: ${Date.now() - t0} ms`);
    }
  });
}

check('nginx: ssl_ecdh_curve with only hybrid groups is not ECDH; with any classical group it still is', () => {
  const names = (line) => { const d = fixture('ngx', { 'nginx.conf': `${line}\n` }); run([`--path=${d}`, '--output=ngx.json']); return vulnNames(cbom('ngx.json')).join(); };
  for (const l of ['ssl_ecdh_curve X25519MLKEM768;', '  ssl_ecdh_curve "X25519MLKEM768:SecP256r1MLKEM768";', 'ssl_ecdh_curve X25519MLKEM768; ssl_ecdh_curve SecP384r1MLKEM1024;']) assert(names(l) === '', `${l} -> ${names(l)}`);
  for (const l of ['ssl_ecdh_curve X25519MLKEM768:X25519;', 'ssl_ecdh_curve X25519MLKEM768:prime256v1;', 'ssl_ecdh_curve auto;', 'ssl_ecdh_curve X25519MLKEM768:auto;',
    'ssl_ecdh_curve X25519MLKEM768; # ecdh\nconst k = createECDH(c); // X25519MLKEM768', 'ssl_ecdh_curve secp384r1; ssl_ecdh_curve X25519MLKEM768;']) assert(/ECDH/.test(names(l)), `${l} -> ${names(l)}`);
});

// ───────────────────────── Command line ─────────────────────────
const CLI = path.join(HERE, '..', 'cli.mjs');
function cli(args, env = {}, cwd = WORK) {
  const r = spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: 'utf8', env: { ...process.env, ...env } });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}
const PKG = JSON.parse(fs.readFileSync(path.join(HERE, '..', 'package.json'), 'utf8'));

check('command line: --help and --version print and write nothing', () => {
  const d = path.join(WORK, fixture('cli-help', { 'a.js': 'crypto.createECDH("prime256v1");\n' }));
  const h = cli(['--help'], {}, d);
  assert(h.code === 0 && /Usage:/.test(h.out), `exit ${h.code}`);
  const v = cli(['--version'], {}, d);
  assert(v.code === 0 && v.out.trim() === PKG.version, v.out);
  assert(fs.readdirSync(d).join() === 'a.js', 'a file was written');
});

check('command line: a mistyped, repeated or incomplete option stops with exit 2 and scans nothing', () => {
  const d = path.join(WORK, fixture('cli-bad', { 'a.js': 'crypto.createECDH("prime256v1");\n' }));
  for (const a of [['--fail-on-increse'], ['--seal=true'], ['--seal'], ['-x'], ['--report'], ['--report', '--calendar'], ['--output='],
    ['--calendar=maybe'], ['.', '.'], ['--path=.', '.'], ['--report=a.md', '--report=b.md'], ['missing-folder'], ['a.js'], ['--constructor'], ['--__proto__=1']]) {
    const r = cli(a, {}, d);
    assert(r.code === 2, `${a.join(' ')} gave exit ${r.code}`);
  }
  assert(!/\x1b/.test(cli(['--\x1b[2Jx'], {}, d).out), 'a control character reached the terminal');
  assert(fs.readdirSync(d).join() === 'a.js', 'a file was written');
});

check('command line: the scan is the same one the Action runs, in every way of writing the options', () => {
  const d = fixture('cli-same', { 'a.js': 'crypto.createECDH("prime256v1");\n', 'b c/s.conf': 'ssl_groups X25519MLKEM768:X25519;\n' });
  const norm = (f) => { const j = cbom(f); delete j.serialNumber; delete j.metadata.timestamp; return JSON.stringify(j); };
  run([`--path=${d}`, '--output=cs0.json', '--report=cs0.md']);
  [[d, '--output=cs1.json', '--report=cs1.md'], ['--output', 'cs2.json', '--report', 'cs2.md', d], ['--path', d, '--output=cs3.json', '--report=cs3.md']].forEach((a, i) => {
    const r = cli(a);
    assert(r.code === 0, r.out);
    assert(norm(`cs${i + 1}.json`) === norm('cs0.json'), `${a.join(' ')} gave another inventory`);
    assert(fs.existsSync(path.join(WORK, `cs${i + 1}.md`)), 'no report');
  });
  const w = cli([`${d}/b c`, '--output=cs4.json']);
  assert(w.code === 0 && /on this machine/.test(w.out), w.out);
});

check('command line: the gates work, and a PQC_* variable left in the shell cannot switch them or send anything', () => {
  const d = fixture('cli-gate', { 'a.js': 'crypto.createECDH("prime256v1");\n' });
  assert(cli([d, '--output=cg.json', '--fail-on-findings']).code === 1, '--fail-on-findings did not stop');
  assert(cli([d, '--output=cg.json', '--fail-on-findings=false']).code === 0, '=false was ignored');
  assert(cli([d, '--output=cg.json', '--fail-on-increase']).code === 2, 'a gate without baseline passed');
  assert(cli([d, '--output=cg.json', '--baseline=cg-b.json', '--write-baseline']).code === 0, 'no baseline');
  fs.appendFileSync(path.join(WORK, d, 'a.js'), 'crypto.createECDH("secp384r1");\n');
  assert(cli([d, '--output=cg.json', '--baseline=cg-b.json', '--fail-on-increase'], { PQC_FAIL_ON_INCREASE: 'false' }).code === 1, 'the variable switched the gate off');
  const s = cli([d, '--output=cg.json'], { PQC_SEAL: 'true', FRACTALAI_BASE_URL: 'http://127.0.0.1:9' });
  assert(s.code === 0 && /Nothing was uploaded/.test(s.out) && !/seal/i.test(s.out), s.out);
});

check('command line: a folder without write permission gives one clear line, not a stack trace', () => {
  if (process.platform === 'win32' || process.getuid() === 0) return;   // the permission does not apply there
  const d = path.join(WORK, fixture('cli-ro', { 'a.js': 'x\n' }));
  fs.chmodSync(d, 0o555);
  try {
    const r = cli([], {}, d);
    assert(r.code === 2 && /Cannot write in/.test(r.out) && !/ {4}at /.test(r.out), r.out);
    assert(cli([d, '--output=ro.json']).code === 0, 'the documented way out does not work');
  } finally { fs.chmodSync(d, 0o755); }
});

check('command line: its options are exactly those scan.mjs reads, except seal; versions and test count agree', () => {
  const src = fs.readFileSync(SCAN, 'utf8');
  const known = new Set([...src.matchAll(/input\('PQC_[A-Z_]+', '([a-z-]+)'/g)].map((m) => m[1]));
  known.delete('seal'); known.delete('path');
  const shown = new Set([...cli(['--help']).out.matchAll(/^ {2}--([a-z-]+)/gm)].map((m) => m[1]));
  shown.delete('help');
  assert([...known].sort().join() === [...shown].sort().join(), `scan: ${[...known].sort()} | help: ${[...shown].sort()}`);
  assert(src.includes(`const TOOL_VERSION = '${PKG.version}';`), `package.json says ${PKG.version}`);
  assert(!PKG.dependencies && !PKG.scripts, 'the package must have no dependencies and no install scripts');
  const n = /`(\d+) checks passed/.exec(fs.readFileSync(path.join(HERE, '..', 'VERIFICACION.md'), 'utf8'))[1];
  for (const f of ['README.md', 'README.es.md']) {
    assert(fs.readFileSync(path.join(HERE, '..', f), 'utf8').includes(`verified%20locally-${n}%20checks`), `the badge in ${f} does not say ${n}`);
  }
});

// ───────────────────────────── Result ─────────────────────────────
fs.rmSync(WORK, { recursive: true, force: true });
console.log('');
if (failures.length) {
  console.log(`  ${pass} passed, ${failures.length} FAILED\n`);
  for (const f of failures) console.log(`  · ${f.title}: ${f.message}`);
  process.exit(1);
}
console.log(`  ${pass} checks passed.\n`);
