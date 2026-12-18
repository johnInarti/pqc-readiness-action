/**
 * Evidence CBOM (opt-in): a second CycloneDX 1.6 document that says HOW each cryptographic asset is
 * known: DETECTED by this static scan, DECLARED by a vendor, or VERIFIED by a test on the device.
 *
 * Why: for cryptography bound to hardware (an HSM, a smart card, a TPM, the firmware of a device),
 * the three lead to three different decisions. A detection in source is a code or configuration
 * change. A vendor declaration that a firmware supports ML-DSA is, at best, a firmware update, and
 * only if the claim is true. A device test that contradicts the declaration may mean the hardware
 * has to be replaced. A CBOM that mixes the three hides exactly that difference.
 *
 * How it is written down: CycloneDX 1.6 component identity evidence (`evidence.identity`, an array of
 * `componentIdentityEvidence`: `field`, `confidence`, `concludedValue`, `methods[{technique,
 * confidence, value}]`, `tools`), as defined by the official schema bom-1.6.schema.json (tag 1.6.2,
 * definitions `componentEvidence.identity` and `componentIdentityEvidence`). The techniques used are
 * values of that schema's enum and nothing else:
 *   - detected:        source-code-analysis, manifest-analysis, binary-analysis (a parsed X.509 DER),
 *                      other (the text label of a key file; mentions that are not counted)
 *   - vendor-declared: attestation (ONLY from the declarations file given by the user)
 *   - device-verified: dynamic-analysis or instrumentation (ONLY from the verifications file given by
 *                      the user; this scanner never runs a device test itself)
 *
 * The design follows the v1.7 "evidence tiers" work that went through four red-team rounds in
 * December 2026 (fail-closed input, ordinal confidence, declarations never counted as findings).
 * One deliberate difference: the evidence lives in a SEPARATE, deterministic file (`evidence-cbom`),
 * so the default `cbom.json` stays byte for byte what v1.6.0 wrote.
 *
 * Declaration and verification files are UNTRUSTED input. They are refused (exit 2, nothing written)
 * unless they match the strict schema below. Their path must stay inside the working directory (or
 * the Actions workspace) and must not be a symbolic link; the size is checked before the file is
 * read; every text field is length-capped and checked for control and bidirectional characters
 * before any regular expression touches it (all of which are anchored and linear); a JSON syntax
 * error is reported by position only, never by echoing the file.
 *
 * Imported only when `evidence-cbom` is set: without it no module is loaded and no output changes
 * (the golden tests prove it byte for byte).
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { cleanName } from './certificates.mjs';

/**
 * Confidence. CycloneDX requires a number from 0 to 1 ("where 1 is 100% confidence"). This tool has
 * no measured probability to put there, and inventing one (0.87) would be false precision. So the
 * numbers are an ORDINAL scale with three fixed steps, assigned by the kind of evidence and never
 * computed per finding. The steps mirror the SARIF `precision` this tool already declares for the
 * same rules (`medium` for text rules, `high` for the certificate rule).
 *   high   0.9  the artefact was parsed structurally (an X.509 DER). 1.0 is never used: no single
 *               observation here proves deployment.
 *   medium 0.6  a text pattern matched in code, a manifest or a key-file label; or a device test
 *               RECORDED in the verifications file (this scanner did not run or reproduce it).
 *   low    0.3  a mention that is not counted (comment, documentation, test material, a forbidding
 *               line), or a vendor statement nobody has verified.
 * The overall `confidence` of an identity object is the highest of its methods.
 */
export const CONFIDENCE = Object.freeze({ high: 0.9, medium: 0.6, low: 0.3 });
export const TOOL_REF = 'tool/pqc-readiness-scan';

export const DECL_KIND = 'pqc-readiness-scan declarations';
export const VERIF_KIND = 'pqc-readiness-scan verifications';
export const MAX_FILE_BYTES = 1024 * 1024;
export const MAX_ENTRIES = 500;
/** The `kind` must appear in the first 4096 characters. It is checked BEFORE the JSON is parsed, so a
 *  path that points at an unrelated file (a key, /etc/passwd) is refused without being parsed. */
export const KIND_WINDOW = 4096;
export const LOG_MAX_ROWS = 50;

const COMPONENT_TYPES = ['device', 'firmware', 'device-driver', 'library', 'application', 'operating-system', 'platform'];
const METHODS = ['dynamic-analysis', 'instrumentation'];
const RESULTS = ['confirms', 'contradicts', 'inconclusive'];
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const COMPONENT_REF_RE = /^crypto\/(vulnerable|resistant|under-review)\/([a-z0-9-]{1,32})$|^crypto\/certificate\/[0-9a-f]{64}$/;
/** C0/C1 controls, bidirectional overrides and isolates, zero-width and other invisible format characters, line/paragraph separators. */
const UNSAFE_RANGES = [[0x00, 0x1f], [0x7f, 0x9f], [0xad, 0xad], [0x61c, 0x61c], [0x180e, 0x180e], [0x200b, 0x200f], [0x2028, 0x202e], [0x2060, 0x2064], [0x2066, 0x206f], [0xfeff, 0xfeff], [0xfff9, 0xfffb]];
const hex4 = (n) => n.toString(16).padStart(4, '0');
const UNSAFE_TEXT = new RegExp(`[${UNSAFE_RANGES.map(([a, b]) => (a === b ? `\\u${hex4(a)}` : `\\u${hex4(a)}-\\u${hex4(b)}`)).join('')}]`);

/**
 * Parameter sets a declaration may name, per family, and what each one fixes. A parameter set that
 * belongs to another family is refused (an `ml-kem` declaration with `X25519MLKEM768`, a `dh`
 * declaration with `X25519`): the family and the parameter set would contradict each other.
 * `level` is the NIST security category stated by the standard; `oid` the identifier assigned by
 * NIST CSOR. Both are emitted only when the parameter set fixes them.
 *   FIPS 203 (ML-KEM) Table 2: 512 -> 1, 768 -> 3, 1024 -> 5.
 *   FIPS 204 (ML-DSA) Table 1: 44 -> 2, 65 -> 3, 87 -> 5.
 *   FIPS 205 (SLH-DSA) Table 2: 128 -> 1, 192 -> 3, 256 -> 5.
 *   Falcon specification v1.2 / FIPS 206 draft: 512 -> 1, 1024 -> 5.
 */
const SLH_OID = { 'SHA2-128s': 20, 'SHA2-128f': 21, 'SHA2-192s': 22, 'SHA2-192f': 23, 'SHA2-256s': 24, 'SHA2-256f': 25,
  'SHAKE-128s': 26, 'SHAKE-128f': 27, 'SHAKE-192s': 28, 'SHAKE-192f': 29, 'SHAKE-256s': 30, 'SHAKE-256f': 31 };
const AES_MODE = { GCM: 'gcm', CCM: 'ccm', CBC: 'cbc', CTR: 'ctr', CFB: 'cfb', OFB: 'ofb', ECB: 'ecb', XTS: 'other', KW: 'other', KWP: 'other', 'GCM-SIV': 'other' };
/**
 * Each function returns what the parameter set fixes, written where CycloneDX 1.6 puts it:
 *   id      the canonical full name, kept in `fractalai:declared_parameter_set` for people;
 *   psi     `parameterSetIdentifier`, in the form the schema's own examples use ("128" in AES128,
 *           "256" in SHA256, "SHA2-128s" in SLH-DSA): the part after the family name;
 *   curve   `curve`, for ECDSA and ECDH, with names from the catalogue the schema recommends;
 *   mode    `mode`, for AES, from the schema's enum ("other" when the mode is not in it);
 *   level   `nistQuantumSecurityLevel`; oid the NIST CSOR identifier of that exact parameter set.
 */
export const PARAMETER_SETS = {
  'ml-kem': (p) => { const m = /^ML-KEM-(512|768|1024)$/i.exec(p); if (!m) return null;
    return { id: `ML-KEM-${m[1]}`, psi: m[1], level: { 512: 1, 768: 3, 1024: 5 }[m[1]], oid: `2.16.840.1.101.3.4.4.${{ 512: 1, 768: 2, 1024: 3 }[m[1]]}` }; },
  'ml-dsa': (p) => { const m = /^ML-DSA-(44|65|87)$/i.exec(p); if (!m) return null;
    return { id: `ML-DSA-${m[1]}`, psi: m[1], level: { 44: 2, 65: 3, 87: 5 }[m[1]], oid: `2.16.840.1.101.3.4.3.${{ 44: 17, 65: 18, 87: 19 }[m[1]]}` }; },
  'slh-dsa': (p) => { const m = /^SLH-DSA-(SHA2|SHAKE)-(128|192|256)([sf])$/i.exec(p); if (!m) return null;
    const k = `${m[1].toUpperCase()}-${m[2]}${m[3].toLowerCase()}`;
    return { id: `SLH-DSA-${k}`, psi: k, level: { 128: 1, 192: 3, 256: 5 }[m[2]], oid: `2.16.840.1.101.3.4.3.${SLH_OID[k]}` }; },
  'fn-dsa': (p) => { const m = /^(?:FN-DSA|Falcon)-(512|1024)$/i.exec(p); if (!m) return null;
    return { id: `FN-DSA-${m[1]}`, psi: m[1], level: { 512: 1, 1024: 5 }[m[1]] }; },
  // Stateful hash-based signatures: names exactly as in NIST SP 800-208 Tables 2, 4, 6, 8 (LMS) and
  // 10-17 (XMSS, XMSS^MT); only the sets SP 800-208 approves (RFC 8391's SHAKE128 and 512-bit sets
  // are not). Category from NIST IR 8547 Table 3: 192-bit output (M24, _192) is 3, 256-bit is 5. No
  // per-set OID exists: the family OID (RFC 9708 / RFC 9802) comes from the scanner's table.
  // HSS has no parameter-set names of its own: the set declared is the LMS type of the top-level tree;
  // SP 800-208 §4 requires the same hash function in every tree, so it fixes the category.
  lms: (p) => lmsSet(p),
  hss: (p) => lmsSet(p),
  xmss: (p) => { const m = /^XMSS-(SHA2|SHAKE256)_(10|16|20)_(192|256)$/i.exec(p); if (!m) return null;
    const k = `${m[1].toUpperCase()}_${m[2]}_${m[3]}`;
    return { id: `XMSS-${k}`, psi: k, level: m[3] === '192' ? 3 : 5 }; },
  xmssmt: (p) => { const m = /^XMSSMT-(SHA2|SHAKE256)_(20\/2|20\/4|40\/2|40\/4|40\/8|60\/3|60\/6|60\/12)_(192|256)$/i.exec(p); if (!m) return null;
    const k = `${m[1].toUpperCase()}_${m[2]}_${m[3]}`;
    return { id: `XMSSMT-${k}`, psi: k, level: m[3] === '192' ? 3 : 5 }; },
  rsa: (p) => { const m = /^RSA-(1024|2048|3072|4096|6144|8192|15360)$/i.exec(p); return m ? { id: `RSA-${m[1]}`, psi: m[1], level: 0 } : null; },
  ecdsa: (p) => { const c = curveOf(p); return c ? { id: c, curve: c, level: 0 } : null; },
  ecdh: (p) => { const c = curveOf(p); return c ? { id: c, curve: c, level: 0 } : null; },
  x25519: (p) => { const m = /^(X25519|X448)$/i.exec(p); return m ? { id: m[1].toUpperCase(), psi: m[1].toUpperCase(), level: 0 } : null; },
  eddsa: (p) => { const m = /^Ed(25519|448)$/i.exec(p); return m ? { id: `Ed${m[1]}`, psi: `Ed${m[1]}`, level: 0 } : null; },
  dh: (p) => { const m = /^(?:ffdhe(2048|3072|4096|6144|8192)|MODP-(2048|3072|4096|6144|8192))$/i.exec(p); if (!m) return null;
    return m[1] ? { id: `ffdhe${m[1]}`, psi: `ffdhe${m[1]}`, level: 0 } : { id: `MODP-${m[2]}`, psi: `MODP-${m[2]}`, level: 0 }; },
  dsa: (p) => { const m = /^DSA-(1024|2048|3072)$/i.exec(p); return m ? { id: `DSA-${m[1]}`, psi: m[1], level: 0 } : null; },
  aes: (p) => { const m = /^AES-(128|192|256)(?:-(GCM-SIV|GCM|CCM|CBC|CTR|CFB|OFB|ECB|XTS|KWP|KW))?$/i.exec(p); if (!m) return null;
    const mode = m[2] ? m[2].toUpperCase() : null;
    return { id: `AES-${m[1]}${mode ? `-${mode}` : ''}`, psi: m[1], ...(mode ? { mode: AES_MODE[mode] } : {}) }; },
  sha2: (p) => { const m = /^SHA-?(224|256|384|512|512\/224|512\/256)$/i.exec(p); return m ? { id: `SHA-${m[1]}`, psi: m[1] } : null; },
  sha3: (p) => { const m = /^(?:SHA3-(224|256|384|512)|SHAKE(128|256))$/i.exec(p); if (!m) return null;
    return m[1] ? { id: `SHA3-${m[1]}`, psi: m[1] } : { id: `SHAKE${m[2]}`, psi: m[2] }; },
};
function lmsSet(p) {
  const m = /^LMS_(SHA256|SHAKE)_M(24|32)_H(5|10|15|20|25)$/i.exec(p);
  if (!m) return null;
  const k = `${m[1].toUpperCase()}_M${m[2]}_H${m[3]}`;
  return { id: `LMS_${k}`, psi: k, level: m[2] === '24' ? 3 : 5 };
}
/** Curve names as in the std-curves catalogue (neuromancer.sk/std), which the CycloneDX schema recommends. */
function curveOf(p) {
  const m = /^(P-256|P-384|P-521|secp256r1|secp384r1|secp521r1|prime256v1|secp256k1|brainpoolP256r1|brainpoolP384r1|brainpoolP512r1)$/i.exec(p);
  if (!m) return null;
  const l = m[1].toLowerCase();
  if (l === 'p-256' || l === 'secp256r1' || l === 'prime256v1') return 'P-256';
  if (l === 'p-384' || l === 'secp384r1') return 'P-384';
  if (l === 'p-521' || l === 'secp521r1') return 'P-521';
  if (l === 'secp256k1') return 'secp256k1';
  return `brainpoolP${l.slice(10, 13)}r1`;
}

/**
 * When a static match or a declaration names a post-quantum family but not its parameter set, the
 * NIST category is not determined. The level written is then the LOWEST the family offers (ML-KEM-512
 * is category 1, ML-DSA-44 category 2), never a middle value that a weaker parameter set would not
 * reach; `fractalai:nist_level_basis` says so. The integer is still written: CycloneDX's protobuf
 * round-trip turns an absent integer into 0, which would read as "not post-quantum".
 */
export const FAMILY_MIN_LEVEL = Object.freeze({ 'ml-kem': 1, 'ml-dsa': 2, 'slh-dsa': 1, 'fn-dsa': 1, lms: 3, hss: 3, xmss: 3, xmssmt: 3 });
export const LEVEL_BASIS = 'Lowest NIST category of the family: the parameter set was not determined, so a higher category is not claimed.';
/** Classical security in bits that goes with a NIST category (categories 1 and 2 are at least 128 bits, 3 and 4 at least 192, 5 at least 256). */
export const CLASSICAL_BY_LEVEL = Object.freeze({ 1: 128, 2: 128, 3: 192, 4: 192, 5: 256 });
export function withFamilyMinimum(cp, def) {
  const lv = FAMILY_MIN_LEVEL[def.id];
  if (lv === undefined) return cp;
  return { ...cp, algorithmProperties: { ...cp.algorithmProperties, nistQuantumSecurityLevel: lv, classicalSecurityLevel: CLASSICAL_BY_LEVEL[lv] } };
}

class DeclError extends Error {}
const fail = (msg) => { throw new DeclError(msg); };

const isDate = (x) => typeof x === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(x) && !Number.isNaN(Date.parse(`${x}T00:00:00Z`))
  && new Date(`${x}T00:00:00Z`).toISOString().slice(0, 10) === x && x >= '1990-01-01';

/** Length and character set are checked BEFORE anything else looks at the string. */
function text(where, v, max, { re = null, reMsg = '' } = {}) {
  if (typeof v !== 'string') fail(`${where}: must be a string`);
  if (v.length > max) fail(`${where}: longer than ${max} characters (${v.length})`);
  if (UNSAFE_TEXT.test(v)) fail(`${where}: contains a control, bidirectional or invisible formatting character`);
  if (!v.trim()) fail(`${where}: must not be empty`);
  if (re && !re.test(v)) fail(`${where}: ${reMsg}`);
  return v;
}

function onlyKeys(where, obj, allowed) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) fail(`${where}: must be a JSON object`);
  for (const k of Object.keys(obj)) if (!allowed.includes(k)) fail(`${where}: unknown field "${cleanName(k, 40)}" (allowed: ${allowed.join(', ')})`);
}

/**
 * The path of an INPUT file, confined like the output paths: inside the working directory, or inside
 * the Actions workspace when the working directory is in it; never a symbolic link (lstat); always a
 * regular file. Without the confinement `declarations: ../../etc/x` would read outside the checkout.
 */
export function safeInPath(raw, label) {
  if (typeof raw !== 'string' || !raw.trim()) fail(`${label}: empty path`);
  if (/[\r\n\0]/.test(raw)) fail(`${label}: the path must not contain line breaks or NUL bytes`);
  const cwd = process.cwd();
  const ws = process.env.GITHUB_WORKSPACE ? path.resolve(process.env.GITHUB_WORKSPACE) : null;
  const inWorkspace = ws && (cwd === ws || cwd.startsWith(ws + path.sep));
  const base = inWorkspace ? ws : cwd;
  const abs = path.resolve(cwd, raw);
  if (abs === base || !abs.startsWith(base + path.sep)) fail(`${label}: the file must be inside ${cleanName(base, 200)}`);
  // Every component between the base and the file, not only the last one: a symlinked DIRECTORY
  // (`decl/ -> /etc`) would otherwise lead outside the base with a path that looks confined.
  let cur = base;
  for (const part of path.relative(base, abs).split(path.sep)) {
    cur = path.join(cur, part);
    let st;
    try { st = fs.lstatSync(cur); } catch { fail(`${label}: cannot open the file`); }
    if (st.isSymbolicLink()) fail(`${label}: the path goes through a symbolic link; refused`);
    // The last component must be a regular file BEFORE it is opened: opening a FIFO blocks until a
    // writer appears, which would hang the job.
    if (cur === abs && !st.isFile()) fail(`${label}: not a regular file`);
  }
  return abs;
}

/** Reads a declarations or verifications file: confinement, size first, then strict UTF-8, kind, JSON. */
function readDoc(abs, kind, label) {
  let fd;
  try { fd = fs.openSync(abs, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0)); } catch { fail(`${label}: cannot open the file`); }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) fail(`${label}: not a regular file`);
    if (st.size > MAX_FILE_BYTES) fail(`${label}: ${st.size} bytes, over the ${MAX_FILE_BYTES}-byte limit; refused unread`);
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) { const n = fs.readSync(fd, buf, off, st.size - off, off); if (!n) break; off += n; }
    let s;
    try { s = new TextDecoder('utf-8', { fatal: true }).decode(buf.subarray(0, off)); } catch { fail(`${label}: not valid UTF-8`); }
    if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
    if (!s.slice(0, KIND_WINDOW).includes(`"${kind}"`)) fail(`${label}: "kind": "${kind}" must appear within the first ${KIND_WINDOW} characters (put it first)`);
    let doc;
    // The engine's message quotes the input around the error; it is not repeated, so no line of the
    // file reaches the log.
    try { doc = JSON.parse(s); } catch { fail(`${label}: not valid JSON`); }
    return doc;
  } finally { fs.closeSync(fd); }
}

/**
 * Loads and validates a declarations file. `families` is a Map id -> family definition (the
 * scanner's own tables, algorithm families only). Throws with a precise message on the first problem.
 */
export function loadDeclarations(abs, families, label = 'declarations') {
  const doc = readDoc(abs, DECL_KIND, label);
  onlyKeys(label, doc, ['kind', 'version', 'declarations']);
  if (doc.kind !== DECL_KIND) fail(`${label}: "kind" must be "${DECL_KIND}"`);
  if (doc.version !== 1) fail(`${label}: "version" must be 1`);
  if (!Array.isArray(doc.declarations)) fail(`${label}: "declarations" must be an array`);
  if (!doc.declarations.length) fail(`${label}: "declarations" is empty`);
  if (doc.declarations.length > MAX_ENTRIES) fail(`${label}: ${doc.declarations.length} declarations, over the limit of ${MAX_ENTRIES}`);
  const seen = new Set();
  const same = new Set();
  return doc.declarations.map((d, i) => {
    const w = `${label}.declarations[${i}]`;
    onlyKeys(w, d, ['id', 'family', 'parameter_set', 'component_type', 'vendor', 'product', 'version', 'statement', 'source_url', 'source_document', 'date']);
    for (const k of ['id', 'family', 'vendor', 'product', 'version', 'statement', 'date']) if (!(k in d)) fail(`${w}: missing required field "${k}"`);
    const id = text(`${w}.id`, d.id, 64, { re: ID_RE, reMsg: 'letters, digits, ".", "_" and "-" only, starting with a letter or digit' });
    if (seen.has(id)) fail(`${w}.id: duplicate id "${id}"`);
    seen.add(id);
    const family = text(`${w}.family`, d.family, 32);
    if (!families.has(family)) fail(`${w}.family: unknown family "${cleanName(family, 32)}" (known: ${[...families.keys()].join(', ')}); an algorithm this tool has no family for cannot be declared yet`);
    const out = {
      id, family,
      vendor: text(`${w}.vendor`, d.vendor, 200),
      product: text(`${w}.product`, d.product, 200),
      version: text(`${w}.version`, d.version, 64),
      statement: text(`${w}.statement`, d.statement, 2000),
      date: d.date,
    };
    if (!isDate(d.date)) fail(`${w}.date: must be a calendar date YYYY-MM-DD, not before 1990-01-01`);
    if ('parameter_set' in d) {
      const p = text(`${w}.parameter_set`, d.parameter_set, 64);
      const ps = PARAMETER_SETS[family](p);
      if (!ps) {
        const other = Object.keys(PARAMETER_SETS).find((f) => f !== family && PARAMETER_SETS[f](p));
        fail(`${w}.parameter_set: "${cleanName(p, 64)}" is not a parameter set of ${family}${other ? ` (it is one of ${other})` : ''}`);
      }
      out.parameterSet = ps;
    }
    if ('component_type' in d) {
      if (!COMPONENT_TYPES.includes(d.component_type)) fail(`${w}.component_type: must be one of ${COMPONENT_TYPES.join(', ')}`);
      out.componentType = d.component_type;
    }
    const hasUrl = 'source_url' in d; const hasDoc = 'source_document' in d;
    if (hasUrl === hasDoc) fail(`${w}: exactly one of "source_url" or "source_document" is required`);
    if (hasUrl) {
      const u = text(`${w}.source_url`, d.source_url, 500, { re: /^https:\/\/[^\s"'<>`\\]+$/, reMsg: 'must be an https URL with no spaces, quotes, angle brackets, backticks or backslashes' });
      let ok = false;
      try { const url = new URL(u); ok = url.protocol === 'https:' && !url.username && !url.password; } catch { ok = false; }
      if (!ok) fail(`${w}.source_url: not a valid https URL without credentials`);
      out.source = { url: u };
    } else {
      out.source = { document: text(`${w}.source_document`, d.source_document, 300) };
    }
    // The same claim twice under two ids would show two components for one fact.
    const key = JSON.stringify([family, out.parameterSet ? out.parameterSet.id : '', out.vendor, out.product, out.version]);
    if (same.has(key)) fail(`${w}: repeats an earlier declaration (same family, parameter set, vendor, product and version)`);
    same.add(key);
    return out;
  });
}

/**
 * Loads and validates a verifications file. `declById` is a Map of the loaded declarations (empty
 * when no declarations file was given). A verification that names an unknown declaration is refused;
 * one that names a scanner component is checked syntactically here and against the scan later (a
 * component this scan did not produce is reported, not fatal: the code may have changed).
 */
export function loadVerifications(abs, families, declById, label = 'verifications') {
  const doc = readDoc(abs, VERIF_KIND, label);
  onlyKeys(label, doc, ['kind', 'version', 'verifications']);
  if (doc.kind !== VERIF_KIND) fail(`${label}: "kind" must be "${VERIF_KIND}"`);
  if (doc.version !== 1) fail(`${label}: "version" must be 1`);
  if (!Array.isArray(doc.verifications)) fail(`${label}: "verifications" must be an array`);
  if (!doc.verifications.length) fail(`${label}: "verifications" is empty`);
  if (doc.verifications.length > MAX_ENTRIES) fail(`${label}: ${doc.verifications.length} verifications, over the limit of ${MAX_ENTRIES}`);
  const seen = new Set();
  return doc.verifications.map((v, i) => {
    const w = `${label}.verifications[${i}]`;
    onlyKeys(w, v, ['id', 'declaration', 'component', 'method', 'test', 'tool', 'date', 'result', 'observed', 'observed_family']);
    for (const k of ['id', 'method', 'test', 'tool', 'date', 'result']) if (!(k in v)) fail(`${w}: missing required field "${k}"`);
    const id = text(`${w}.id`, v.id, 64, { re: ID_RE, reMsg: 'letters, digits, ".", "_" and "-" only, starting with a letter or digit' });
    if (seen.has(id)) fail(`${w}.id: duplicate id "${id}"`);
    seen.add(id);
    if (!METHODS.includes(v.method)) fail(`${w}.method: must be one of ${METHODS.join(', ')} (CycloneDX 1.6 techniques for a test on the device)`);
    if (!RESULTS.includes(v.result)) fail(`${w}.result: must be one of ${RESULTS.join(', ')}`);
    if (!isDate(v.date)) fail(`${w}.date: must be a calendar date YYYY-MM-DD, not before 1990-01-01`);
    const out = { id, method: v.method, result: v.result, date: v.date,
      test: text(`${w}.test`, v.test, 500), tool: text(`${w}.tool`, v.tool, 200) };
    const hasDecl = 'declaration' in v; const hasComp = 'component' in v;
    if (hasDecl === hasComp) fail(`${w}: exactly one of "declaration" or "component" is required`);
    let targetFamily = null;
    if (hasDecl) {
      const ref = text(`${w}.declaration`, v.declaration, 64, { re: ID_RE, reMsg: 'must be a declaration id' });
      if (!declById.size) fail(`${w}.declaration: references "${ref}" but no declarations file was given`);
      if (!declById.has(ref)) fail(`${w}.declaration: no declaration has the id "${ref}"`);
      out.declaration = ref;
      targetFamily = declById.get(ref).family;
    } else {
      const ref = text(`${w}.component`, v.component, 96);
      const m = COMPONENT_REF_RE.exec(ref);
      if (!m) fail(`${w}.component: must be a bom-ref this scanner writes (crypto/vulnerable/<family>, crypto/resistant/<family>, crypto/under-review/<family> or crypto/certificate/<sha256>)`);
      if (m[2] && !families.has(m[2])) fail(`${w}.component: unknown family "${m[2]}"`);
      out.component = ref;
      targetFamily = m[2] || null;
    }
    if ('observed' in v) out.observed = text(`${w}.observed`, v.observed, 500);
    if ('observed_family' in v) {
      const f = text(`${w}.observed_family`, v.observed_family, 32);
      if (!families.has(f)) fail(`${w}.observed_family: unknown family "${cleanName(f, 32)}"`);
      out.observedFamily = f;
      if (v.result === 'confirms' && targetFamily && f !== targetFamily) fail(`${w}: "result" is "confirms" but "observed_family" (${f}) differs from the family it verifies (${targetFamily}); use "contradicts"`);
    }
    out.targetFamily = targetFamily;
    return out;
  });
}

// ───────────────────────────── Identity evidence ─────────────────────────────

function identity(name, methods, tools = [TOOL_REF]) {
  const confidence = methods.length ? Math.max(...methods.map((m) => m.confidence)) : CONFIDENCE.low;
  return [{ field: 'name', confidence, concludedValue: name, methods, ...(tools.length ? { tools } : {}) }];
}

/** Identity evidence for a component found by text rules. `c` = {source, manifest, keyfile, aside}. */
export function textIdentity(name, c) {
  const methods = [];
  if (c.source) methods.push({ technique: 'source-code-analysis', confidence: CONFIDENCE.medium, value: `${c.source} occurrence(s) in source code matched by this scanner's text rule (a pattern match, not a parse of the program)` });
  if (c.manifest) methods.push({ technique: 'manifest-analysis', confidence: CONFIDENCE.medium, value: `${c.manifest} occurrence(s) in a manifest or lockfile matched by this scanner's text rule` });
  if (c.keyfile) methods.push({ technique: 'other', confidence: CONFIDENCE.medium, value: `${c.keyfile} occurrence(s) in the text of a key or certificate file (a PEM label or SSH key type, not a parsed key)` });
  if (c.aside) methods.push({ technique: 'other', confidence: CONFIDENCE.low, value: `${c.aside} mention(s) in comments, documentation, test material or lines that forbid the algorithm; not counted as findings` });
  return identity(name, methods);
}

/** Identity evidence for a certificate parsed with node:crypto X509Certificate. */
export function certificateIdentity(name, nLocations) {
  return identity(name, [{ technique: 'binary-analysis', confidence: CONFIDENCE.high,
    value: `X.509 certificate parsed as DER with node:crypto X509Certificate (subject, issuer, validity and public key read from the structure); ${nLocations} location(s)` }]);
}

const verifValue = (v) => `${v.method === 'instrumentation' ? 'Instrumentation' : 'Dynamic analysis'} on the device, as recorded in the verifications file (this scanner did not run or reproduce the test): ${v.test}; tool: ${v.tool}; date ${v.date}; result: ${v.result}${v.observed ? `; observed: ${v.observed}` : ''}${v.observedFamily ? `; observed family: ${v.observedFamily}` : ''} (verification ${v.id})`;
const sourceOf = (d) => (d.source.url ? d.source.url : `document: ${d.source.document}`);

// ───────────────────────────── Evaluation ─────────────────────────────

/**
 * Joins declarations, verifications and the scanner's components (`refs`, a Set of bom-refs).
 * Tier rules: a target with at least one verification that `confirms` and none that `contradicts` is
 * device-verified; otherwise a declaration stays vendor-declared. A conflict is a verification whose
 * result is `contradicts`, or whose observed_family differs from the family it verifies.
 */
export function evaluate({ declarations = [], verifications = [], refs }) {
  const byTarget = new Map();
  for (const v of verifications) {
    const key = v.declaration ? `decl:${v.declaration}` : `comp:${v.component}`;
    if (!byTarget.has(key)) byTarget.set(key, []);
    byTarget.get(key).push(v);
  }
  const conflictOf = (v) => v.result === 'contradicts' || (v.observedFamily && v.targetFamily && v.observedFamily !== v.targetFamily);
  const judge = (vs = []) => {
    const confirms = vs.filter((v) => v.result === 'confirms' && !conflictOf(v));
    const conflicts = vs.filter(conflictOf);
    const inconclusive = vs.filter((v) => v.result === 'inconclusive' && !conflictOf(v));
    return { confirms, conflicts, inconclusive, verified: confirms.length > 0 && conflicts.length === 0 };
  };
  const decls = declarations.map((d) => ({ d, ...judge(byTarget.get(`decl:${d.id}`)) }));
  const comps = new Map(); const dangling = [];
  for (const [key, vs] of byTarget) {
    if (!key.startsWith('comp:')) continue;
    const ref = key.slice(5);
    if (!refs.has(ref)) { dangling.push(...vs); continue; }
    comps.set(ref, judge(vs));
  }
  const all = [...decls, ...comps.values()];
  return {
    decls, comps, dangling,
    totals: {
      declarations: decls.length,
      declared_unverified: decls.filter((x) => !x.verified).length,
      declarations_verified_on_device: decls.filter((x) => x.verified).length,
      detections_verified_on_device: [...comps.values()].filter((x) => x.verified).length,
      verifications: verifications.length,
      conflicts: all.reduce((n, x) => n + x.conflicts.length, 0),
      verifications_without_component: dangling.length,
    },
  };
}

const conflictText = (vs) => vs.map((v) => `verification ${v.id} (${v.result}${v.observedFamily ? `, observed ${v.observedFamily}` : ''})`).join('; ');

/**
 * Adds identity evidence and tier properties to a detected component, in place. Only confirming
 * verifications become identity methods (they substantiate the concluded name); contradicting and
 * inconclusive ones are recorded as properties, never as support. The detection always stays: a
 * verification can neither remove it nor change any count.
 */
export function annotateDetected(c, x) {
  const tiers = ['detected'];
  if (x && x.verified) {
    const idn = c.evidence.identity[0];
    for (const v of x.confirms) idn.methods.push({ technique: v.method, confidence: CONFIDENCE.medium, value: verifValue(v) });
    idn.confidence = Math.max(...idn.methods.map((m) => m.confidence));
    tiers.push('device-verified');
  }
  c.properties.push({ name: 'fractalai:evidence_tier', value: tiers.join(', ') });
  if (x) {
    for (const v of [...x.conflicts, ...x.inconclusive]) c.properties.push({ name: 'fractalai:verification', value: verifValue(v) });
    if (x.conflicts.length) c.properties.push({ name: 'fractalai:evidence_conflict', value: conflictText(x.conflicts) });
  }
}

/** One CycloneDX cryptographic-asset per declaration. Never carries fractalai:quantum_vulnerable or
 *  fractalai:occurrences, so nothing that counts findings can read it as one. */
export function declaredComponent(x, def, assetBase) {
  const { d } = x;
  const name = `${def.name}, declared for ${d.product} ${d.version}`;
  const cp = withFamilyMinimum(assetBase(def), def);
  // The family OID of ECDSA in the scanner's table is ecdsa-with-SHA256: right for most code, but a
  // vendor that declares P-384 did not say SHA-256. A declaration carries an OID only when the
  // parameter set fixes it (ML-KEM, ML-DSA, SLH-DSA) or the family OID names no hash.
  if (def.id === 'ecdsa') delete cp.oid;
  if (d.parameterSet) {
    const ps = d.parameterSet;
    const ap = { ...cp.algorithmProperties };
    if (ps.psi) ap.parameterSetIdentifier = ps.psi;
    if (ps.curve) ap.curve = ps.curve;
    if (ps.mode) ap.mode = ps.mode;
    if (ps.level !== undefined) ap.nistQuantumSecurityLevel = ps.level;
    if (ps.level && FAMILY_MIN_LEVEL[def.id] !== undefined) ap.classicalSecurityLevel = CLASSICAL_BY_LEVEL[ps.level];
    cp.algorithmProperties = ap;
    if (ps.oid) cp.oid = ps.oid;
  }
  const methods = [{ technique: 'attestation', confidence: CONFIDENCE.low,
    value: `Vendor statement by ${d.vendor}, dated ${d.date}, NOT verified by this scan: "${d.statement}" Source: ${sourceOf(d)}` }];
  for (const v of x.confirms) methods.push({ technique: v.method, confidence: CONFIDENCE.medium, value: verifValue(v) });
  const tier = x.verified ? 'device-verified' : 'vendor-declared';
  return {
    type: 'cryptographic-asset',
    'bom-ref': `crypto/declared/${d.id}`,
    name,
    cryptoProperties: cp,
    evidence: { identity: identity(name, methods, []) },
    properties: [
      { name: 'fractalai:status', value: tier },
      { name: 'fractalai:evidence_tier', value: tier },
      { name: 'fractalai:unverified', value: x.verified ? 'false' : 'true' },
      { name: 'fractalai:counts_toward_findings', value: 'false' },
      { name: 'fractalai:declaration_id', value: d.id },
      { name: 'fractalai:declared_family', value: d.family },
      ...(d.parameterSet ? [{ name: 'fractalai:declared_parameter_set', value: d.parameterSet.id }] : []),
      { name: 'fractalai:family_quantum_vulnerable', value: String(def.nistQuantum === 0) },
      ...(def.cnsa2 ? [{ name: 'fractalai:cnsa2', value: def.cnsa2 }] : []),
      ...(FAMILY_MIN_LEVEL[def.id] !== undefined && !(d.parameterSet && d.parameterSet.level !== undefined) ? [{ name: 'fractalai:nist_level_basis', value: LEVEL_BASIS }] : []),
      { name: 'fractalai:declared_vendor', value: d.vendor },
      { name: 'fractalai:declared_product', value: d.product },
      { name: 'fractalai:declared_version', value: d.version },
      ...(d.componentType ? [{ name: 'fractalai:declared_component_type', value: d.componentType }] : []),
      { name: 'fractalai:declared_statement', value: d.statement },
      { name: 'fractalai:declared_source', value: sourceOf(d) },
      { name: 'fractalai:declared_date', value: d.date },
      ...[...x.conflicts, ...x.inconclusive].map((v) => ({ name: 'fractalai:verification', value: verifValue(v) })),
      ...(x.conflicts.length ? [{ name: 'fractalai:evidence_conflict', value: conflictText(x.conflicts) }] : []),
    ],
  };
}

/** Deterministic order: components by bom-ref, occurrences by location then line. */
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
export function sortDocument(components) {
  for (const c of components) {
    const occ = c.evidence && c.evidence.occurrences;
    if (Array.isArray(occ)) occ.sort((a, b) => cmp(a.location, b.location) || (a.line || 0) - (b.line || 0));
  }
  return components.sort((a, b) => cmp(a['bom-ref'], b['bom-ref']));
}

/** Refuses to write a document with a repeated bom-ref (CycloneDX: every bom-ref must be unique). */
export function assertUniqueRefs(doc) {
  const refs = [];
  const walk = (n) => { if (Array.isArray(n)) n.forEach(walk); else if (n && typeof n === 'object') { if (typeof n['bom-ref'] === 'string') refs.push(n['bom-ref']); Object.values(n).forEach(walk); } };
  walk(doc);
  const dup = refs.find((r, i) => refs.indexOf(r) !== i);
  if (dup) fail(`internal: repeated bom-ref ${cleanName(dup, 120)}; nothing written`);
}

export function metadataProperty(ev) {
  return { name: 'fractalai:evidence_tiers', value: JSON.stringify({
    tiers: ['detected', 'vendor-declared', 'device-verified'],
    techniques: 'detected = source-code-analysis | manifest-analysis | binary-analysis | other (from this scan); vendor-declared = attestation (only from the declarations file); device-verified = dynamic-analysis | instrumentation (only from the verifications file; never run by this scanner)',
    confidence_scale: 'ordinal, not a measured probability: high 0.9 (parsed X.509 structure), medium 0.6 (text rule in code, manifest or key-file label; device test recorded in the verifications file), low 0.3 (uncounted mention or unverified vendor statement)',
    ...ev.totals,
    counts_toward_findings: 'detected only',
  }) };
}

/** A random serial for the dated variant; a deterministic document has none (the specification asks
 *  for a unique serial per BOM, "even if the contents of the BOM have not changed", which a value
 *  derived from the contents could not honour). */
export const randomSerial = () => `urn:uuid:${crypto.randomUUID()}`;

// ───────────────────────────── Log ─────────────────────────────

/** For the log: control, bidi and invisible characters replaced, and "::" broken so no line can be read
 *  as a workflow command. */
export const logText = (s, max = 200) => cleanName(s, max).replace(/::/g, ': :');

export const DECLARED_ONLY_LINE = 'Declared items are vendor claims, not scan results: nothing in this repository or on a device was checked to produce them. They change no finding count, badge, baseline or gate.';

export function logLines(ev, detectedFamilies) {
  const t = ev.totals;
  const L = [`  Evidence: ${detectedFamilies} family(ies) detected by this scan · ${t.declarations} vendor declaration(s), ${t.declared_unverified} unverified · ${t.declarations_verified_on_device + t.detections_verified_on_device} verified on a device (as recorded) · ${t.conflicts} conflict(s)`];
  if (t.declarations) L.push(`      ${DECLARED_ONLY_LINE}`);
  for (const x of ev.decls.slice(0, LOG_MAX_ROWS)) {
    L.push(`      ${x.conflicts.length ? 'CONFLICT' : x.verified ? 'verified' : 'declared (unverified)'}  ${x.d.id}: ${x.d.family}${x.d.parameterSet ? ` ${x.d.parameterSet.id}` : ''} in ${logText(x.d.product)} ${logText(x.d.version, 64)} (${logText(x.d.vendor)}, ${x.d.date})`);
  }
  if (ev.decls.length > LOG_MAX_ROWS) L.push(`      … ${ev.decls.length - LOG_MAX_ROWS} more declaration(s), all listed in the evidence CBOM`);
  for (const [ref, x] of ev.comps) if (x.conflicts.length) L.push(`      CONFLICT  ${ref}: contradicted by ${x.conflicts.map((v) => v.id).join(', ')}`);
  if (ev.dangling.length) L.push(`      ${ev.dangling.length} verification(s) name a component this scan did not produce; not applied.`);
  return L;
}

/** Ids only (restricted charset): safe inside a workflow command. */
export function annotation(ev) {
  const parts = [...ev.decls.flatMap((x) => x.conflicts.map((v) => `declaration ${x.d.id} contradicted by verification ${v.id}`)),
    ...[...ev.comps].flatMap(([ref, x]) => x.conflicts.map((v) => `component ${ref} contradicted by verification ${v.id}`))];
  return parts.length ? `::warning title=PQC evidence conflict::${parts.slice(0, 20).join('; ')}${parts.length > 20 ? `; … ${parts.length - 20} more` : ''}` : null;
}

export { DeclError };
