/**
 * National profiles — evaluate one scan against several national post-quantum migration guides.
 *
 * Loaded ONLY when `profile` is set. Without it, scan.mjs never imports this file and its output is
 * the v1.3.0 output (the suite proves it against frozen golden files).
 *
 * The profiles are DATA (profiles/<id>.json). Every rule carries a verbatim quote, the source URL,
 * the document version and the section/page it comes from. `validateProfile` refuses a profile in
 * which any rule, hybrid posture or target lacks one: a rule we cannot cite is a rule we do not
 * ship. The full record of what was read, when, and what could NOT be verified is in
 * FUENTES-PERFILES-2026-12.md.
 *
 * Three outcomes, and the wording is deliberate. "matches" means the detected algorithm coincides
 * with what the guide lists for that use (quoted). It is never "compliant" or "certified": a static
 * scan cannot see the system boundary, the data classification or the protocol context that decide
 * whether a guide applies at all.
 *   matches         — coincides with the guide (section quoted)
 *   does-not-match  — the guide does not list it for that use, or sets an end date for it (quoted)
 *   decision        — depends on context a static scan cannot see (use case, combination with a
 *                     classical exchange, parameter set not visible); a human has to decide
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const PROFILE_DIR = path.join(HERE, 'profiles');

export const PROFILE_KIND = 'pqc-readiness-scan national profile';
export const OUTCOMES = ['matches', 'does-not-match', 'decision'];
export const OUTCOME_LABEL = { matches: 'matches', 'does-not-match': 'does not match', decision: 'requires decision' };
export const HYBRID_POSTURES = ['required', 'recommended', 'permitted', 'not-recommended', 'not-stated'];
export const POSTURE_LABEL = { required: 'required', recommended: 'recommended', permitted: 'permitted', 'not-recommended': 'not recommended', 'not-stated': 'not stated' };
/** Hybrid posture is stated per kind of mechanism: key establishment and signatures differ in some guides. */
export const HYBRID_USES = ['kex', 'signature'];
const HYBRID_USE_LABEL = { kex: 'Hybrid key establishment (ML-KEM combined with a classical exchange)', signature: 'Hybrid signatures (a post-quantum signature combined with a classical one)' };
export const postureOf = (p, use) => p.hybrid[use === 'firmware-signature' ? 'signature' : use === 'signature' ? 'signature' : 'kex'];
export const USES = ['kex', 'signature', 'firmware-signature', 'symmetric', 'hash'];

/**
 * What the profile evaluation can see. Classical families reuse the scanner's own code counts
 * (same numbers as the headline). Post-quantum PARAMETER SETS are detected here, because the guides
 * differ precisely on the parameter set (ML-KEM-768 vs ML-KEM-1024), which the base scan does not
 * distinguish.
 *
 * Hybrid group names are matched FIRST and masked out of the line, so `X25519MLKEM768` counts as a
 * hybrid key exchange and not also as a pure ML-KEM-768 use.
 */
export const SUBJECTS = {
  // classical, from the base scan (code occurrences only)
  rsa: { label: 'RSA', use: 'classical', from: 'rsa' },
  ecdsa: { label: 'ECDSA', use: 'classical', from: 'ecdsa' },
  eddsa: { label: 'Ed25519 / Ed448 (EdDSA)', use: 'classical', from: 'eddsa' },
  dsa: { label: 'DSA', use: 'classical', from: 'dsa' },
  ecdh: { label: 'ECDH', use: 'classical', from: 'ecdh' },
  x25519: { label: 'X25519 / X448', use: 'classical', from: 'x25519' },
  dh: { label: 'Diffie-Hellman (finite field)', use: 'classical', from: 'dh' },
  // post-quantum, detected here
  // Hybrid group names (IETF TLS / SSH code points). Split by ML-KEM level, because the guides differ
  // on the level. Pre-standard Kyber drafts (X25519Kyber768Draft00) are deliberately NOT matched:
  // they are not ML-KEM, and no guide read here lists them.
  // `groups`: the components of each named combination, for the profiles that rate a combination by
  // its weakest component (see `security_level` below). Only read when a profile declares one.
  'hybrid-kex-768': { label: 'Hybrid key exchange with ML-KEM-768 (X25519MLKEM768, SecP256r1MLKEM768)', use: 'kex',
    groups: [['curve25519', 'ml-kem-768'], ['p-256', 'ml-kem-768']],
    re: /(?<![A-Za-z0-9])(?:X25519[-_]?MLKEM[-_]?768|SecP256r1[-_]?MLKEM[-_]?768|mlkem768[-_]?x25519)(?![A-Za-z0-9])/gi },
  'hybrid-kex-1024': { label: 'Hybrid key exchange with ML-KEM-1024 (SecP384r1MLKEM1024)', use: 'kex',
    groups: [['p-384', 'ml-kem-1024']],
    re: /(?<![A-Za-z0-9])SecP384r1[-_]?MLKEM[-_]?1024(?![A-Za-z0-9])/gi },
  'ml-kem-512': { label: 'ML-KEM-512', use: 'kex', family: 'ml-kem', re: /(?<![A-Za-z])ML[-_]?KEM[-_]?512(?![0-9])/gi },
  'ml-kem-768': { label: 'ML-KEM-768', use: 'kex', family: 'ml-kem', re: /(?<![A-Za-z])ML[-_]?KEM[-_]?768(?![0-9])/gi },
  'ml-kem-1024': { label: 'ML-KEM-1024', use: 'kex', family: 'ml-kem', re: /(?<![A-Za-z])ML[-_]?KEM[-_]?1024(?![0-9])/gi },
  'ml-kem': { label: 'ML-KEM (parameter set not visible)', use: 'kex', generic: 'ml-kem',
    re: /(?<![A-Za-z])ML[-_]?KEM(?![-_]?(?:512|768|1024))(?![A-Za-z0-9])/gi },
  frodokem: { label: 'FrodoKEM', use: 'kex', re: /(?<![A-Za-z])Frodo[-_]?KEM(?:[-_]?(?:640|976|1344))?(?![A-Za-z])/gi },
  'classic-mceliece': { label: 'Classic McEliece', use: 'kex',
    re: /(?<![A-Za-z])(?:Classic[-_ ]?McEliece|mceliece\d{6,7}f?)(?![A-Za-z])/gi },
  'ml-dsa-44': { label: 'ML-DSA-44', use: 'signature', family: 'ml-dsa', re: /(?<![A-Za-z])ML[-_]?DSA[-_]?44(?![0-9])/gi },
  'ml-dsa-65': { label: 'ML-DSA-65', use: 'signature', family: 'ml-dsa', re: /(?<![A-Za-z])ML[-_]?DSA[-_]?65(?![0-9])/gi },
  'ml-dsa-87': { label: 'ML-DSA-87', use: 'signature', family: 'ml-dsa', re: /(?<![A-Za-z])ML[-_]?DSA[-_]?87(?![0-9])/gi },
  'ml-dsa': { label: 'ML-DSA (parameter set not visible)', use: 'signature', generic: 'ml-dsa',
    re: /(?<![A-Za-z])ML[-_]?DSA(?![-_]?(?:44|65|87))(?![A-Za-z0-9])/gi },
  'slh-dsa': { label: 'SLH-DSA', use: 'signature', re: /(?<![A-Za-z])SLH[-_]?DSA(?![A-Za-z])/gi },
  // `LMS` alone is a Learning Management System far more often than a signature: context required.
  lms: { label: 'LMS / HSS (SP 800-208)', use: 'firmware-signature',
    re: /(?<![A-Za-z])(?:HSS[-_/]LMS|LMS[-_]SHA256(?:[-_]M\d+[-_]H\d+)?|LMOTS[-_]SHA256\w*|lms[-_]hss|hss[-_]lms)(?![A-Za-z])/gi },
  xmss: { label: 'XMSS / XMSS^MT (SP 800-208)', use: 'firmware-signature', re: /(?<![A-Za-z])XMSS(?:[-_^]?MT)?(?![A-Za-z])/gi },
  'aes-128': { label: 'AES-128', use: 'symmetric', re: /(?<![A-Za-z])AES[-_]?128(?![0-9])/gi },
  'aes-256': { label: 'AES-256', use: 'symmetric', re: /(?<![A-Za-z])AES[-_]?256(?![0-9])/gi },
  'sha-256': { label: 'SHA-256', use: 'hash', re: /(?<![A-Za-z0-9])SHA-?256(?![A-Za-z0-9])/gi },
  'sha-384-512': { label: 'SHA-384 / SHA-512', use: 'hash', re: /(?<![A-Za-z0-9])SHA-?(?:384|512)(?![A-Za-z0-9])/gi },
};
const DETECTED = Object.entries(SUBJECTS).filter(([, s]) => s.re);

/** The parts a hybrid combination is made of, for the weakest-component rule. */
export const COMPONENTS = {
  curve25519: 'X25519 (Curve25519)',
  'p-256': 'NIST P-256',
  'p-384': 'NIST P-384',
  'ml-kem-768': 'ML-KEM-768',
  'ml-kem-1024': 'ML-KEM-1024',
};
export const NOT_LISTED = 'not-listed';

/**
 * Weakest-component rule. A guide that defines strength levels (NCA NCS-2: MODERATE, ADVANCED) rates
 * a combination by the weakest of its components: "all cryptographic components must satisfy" the
 * target level. Given a profile with `security_level`, returns the level of a hybrid subject: the
 * lowest level of any component of any group the subject stands for (the scan cannot tell which
 * group of the family it saw, so the worst one decides). `null` when not applicable.
 */
export function weakestLevel(p, sid) {
  const sl = p && p.security_level;
  const groups = SUBJECTS[sid] && SUBJECTS[sid].groups;
  if (!sl || !groups) return null;
  const rank = (lvl) => (lvl === NOT_LISTED ? -1 : sl.order.indexOf(lvl));
  let worst = null;
  for (const g of groups) {
    for (const c of g) {
      const d = sl.components[c];
      const r = d ? rank(d.level) : -1;
      if (!worst || r < worst.rank) worst = { rank: r, level: d ? d.level : NOT_LISTED, component: c, label: COMPONENTS[c] || c };
    }
  }
  return { ...worst, target: sl.target, meetsTarget: worst.rank >= sl.order.indexOf(sl.target) };
}
const HYBRID_IDS = new Set(['hybrid-kex-768', 'hybrid-kex-1024']);

/** Detect profile subjects on one line. `kindAt(idx)` is the scanner's own evidence classifier. */
export function detectLine(line, kindAt, counts) {
  let masked = line;
  const here = new Set();
  for (const [id, s] of DETECTED) {
    const hybrid = HYBRID_IDS.has(id);
    // A bare `ML-KEM` / `ML-DSA` on a line that already names a parameter set is the module path of
    // the same use (`import { ml_kem768 } from '@noble/post-quantum/ml-kem'`), not a second use.
    if (s.generic && here.has(s.generic)) continue;
    s.re.lastIndex = 0;
    for (const m of (hybrid ? line : masked).matchAll(s.re)) {
      if (kindAt(m.index) !== 'code') continue;
      counts[id] = (counts[id] || 0) + 1;
      if (s.family) here.add(s.family);
    }
    if (hybrid) { s.re.lastIndex = 0; masked = masked.replace(s.re, (x) => ' '.repeat(x.length)); }
  }
}

// ───────────────────────────── loading and validation ─────────────────────────────

const isStr = (x) => typeof x === 'string' && x.trim().length > 0;
const isUrl = (x) => isStr(x) && /^https:\/\/[^\s]+$/.test(x);

function checkCite(c, where, sources, errs) {
  if (!c || typeof c !== 'object') { errs.push(`${where}: missing cite`); return; }
  if (!isStr(c.quote)) errs.push(`${where}: cite has no verbatim quote`);
  else if (c.quote.split(/(?<=[.!?])\s+(?=[A-Z«"(])/).length > 3) errs.push(`${where}: quote longer than two sentences`);
  if (!isStr(c.section)) errs.push(`${where}: cite has no section/page`);
  if (!isStr(c.source) || !sources.has(c.source)) errs.push(`${where}: cite points to unknown source "${c.source}"`);
}

/** Returns a list of problems; empty means the profile is usable. */
export function validateProfile(p) {
  const errs = [];
  if (!p || typeof p !== 'object') return ['profile is not an object'];
  // The marker is also what lets the scanner recognise a profile file by CONTENT and not count the
  // algorithm names it quotes as call sites (same treatment as a committed CBOM).
  if (p.kind !== PROFILE_KIND) errs.push(`kind must be "${PROFILE_KIND}"`);
  for (const k of ['id', 'name', 'country', 'authority', 'scope', 'disclaimer']) if (!isStr(p[k])) errs.push(`missing ${k}`);
  if (isStr(p.id) && !/^[a-z0-9-]+$/.test(p.id)) errs.push('id must be lowercase [a-z0-9-]');
  const sources = new Map();
  if (!Array.isArray(p.sources) || !p.sources.length) errs.push('no sources');
  for (const s of p.sources || []) {
    if (!isStr(s.id)) { errs.push('a source has no id'); continue; }
    for (const k of ['title', 'version', 'read_on']) if (!isStr(s[k])) errs.push(`source ${s.id}: missing ${k}`);
    if (!isUrl(s.url)) errs.push(`source ${s.id}: url must be https`);
    if (isStr(s.read_on) && !/^\d{4}-\d{2}-\d{2}$/.test(s.read_on)) errs.push(`source ${s.id}: read_on must be YYYY-MM-DD`);
    sources.set(s.id, s);
  }
  if (!p.hybrid || typeof p.hybrid !== 'object') errs.push('no hybrid postures');
  for (const u of HYBRID_USES) {
    const h = p.hybrid && p.hybrid[u];
    if (!h || !HYBRID_POSTURES.includes(h.posture)) { errs.push(`hybrid.${u}.posture must be one of ${HYBRID_POSTURES.join(', ')}`); continue; }
    if (h.posture !== 'not-stated') checkCite(h.cite, `hybrid.${u}`, sources, errs);
  }
  if (!p.targets || typeof p.targets !== 'object') errs.push('no targets');
  for (const [use, t] of Object.entries(p.targets || {})) {
    if (!USES.includes(use)) errs.push(`targets.${use}: unknown use`);
    if (!Array.isArray(t.accepts) || !t.accepts.length) errs.push(`targets.${use}: accepts must list subjects`);
    for (const a of t.accepts || []) if (!SUBJECTS[a]) errs.push(`targets.${use}: unknown subject "${a}"`);
    checkCite(t.cite, `targets.${use}`, sources, errs);
  }
  if (p.security_level !== undefined) {
    const sl = p.security_level;
    if (!sl || typeof sl !== 'object') errs.push('security_level must be an object');
    else {
      if (!Array.isArray(sl.order) || sl.order.length < 2 || !sl.order.every(isStr)) errs.push('security_level.order must list the levels, weakest first');
      else if (!sl.order.includes(sl.target)) errs.push(`security_level.target must be one of ${sl.order.join(', ')}`);
      checkCite(sl.cite, 'security_level', sources, errs);
      if (!sl.components || typeof sl.components !== 'object') errs.push('security_level.components missing');
      for (const [c, d] of Object.entries(sl.components || {})) {
        if (!COMPONENTS[c]) errs.push(`security_level.components.${c}: unknown component`);
        if (!d || !(d.level === NOT_LISTED || (Array.isArray(sl.order) && sl.order.includes(d.level)))) errs.push(`security_level.components.${c}: level must be one of the order or "${NOT_LISTED}"`);
        checkCite(d && d.cite, `security_level.components.${c}`, sources, errs);
      }
      for (const [sid, s] of Object.entries(SUBJECTS)) for (const g of s.groups || []) for (const c of g) {
        if (!(sl.components || {})[c]) errs.push(`security_level.components.${c}: needed to rate ${sid}, not declared`);
      }
    }
  }
  if (!Array.isArray(p.rules) || !p.rules.length) errs.push('no rules');
  const seen = new Set();
  for (const r of p.rules || []) {
    const where = `rule ${r.id || '?'}`;
    if (!isStr(r.id)) errs.push('a rule has no id');
    if (!OUTCOMES.includes(r.outcome)) errs.push(`${where}: outcome must be one of ${OUTCOMES.join(', ')}`);
    if (!USES.includes(r.use) && r.use !== 'classical') errs.push(`${where}: unknown use "${r.use}"`);
    if (!Array.isArray(r.subjects) || !r.subjects.length) errs.push(`${where}: no subjects`);
    for (const s of r.subjects || []) {
      if (!SUBJECTS[s]) errs.push(`${where}: unknown subject "${s}"`);
      if (seen.has(s)) errs.push(`${where}: subject "${s}" is already ruled by another rule`);
      seen.add(s);
    }
    if (!isStr(r.summary)) errs.push(`${where}: no summary`);
    checkCite(r.cite, where, sources, errs);
    // The weakest-component rule, enforced: a combination cannot "match" a level that one of its
    // components does not reach. (Exceptions the guide grants go through "decision", with their quote.)
    if (p.security_level && r.outcome === 'matches' && Array.isArray(p.security_level.order) && p.security_level.components) {
      for (const s of r.subjects || []) {
        const w = weakestLevel(p, s);
        if (w && !w.meetsTarget) errs.push(`${where}: "${s}" cannot match ${p.security_level.target}: its weakest component, ${w.label}, is ${w.level === NOT_LISTED ? 'not listed' : w.level}`);
      }
    }
  }
  return errs;
}

export function listProfiles() {
  return fs.readdirSync(PROFILE_DIR).filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5)).sort();
}

/** Load and validate. Unknown ids and invalid profiles are refused, never skipped. */
export function loadProfiles(ids) {
  const out = [];
  const available = listProfiles();
  for (const id of ids) {
    if (!available.includes(id)) throw new Error(`unknown profile "${id}". Available: ${available.join(', ')}`);
    const p = JSON.parse(fs.readFileSync(path.join(PROFILE_DIR, `${id}.json`), 'utf8'));
    const errs = validateProfile(p);
    if (errs.length) throw new Error(`profile "${id}" failed validation: ${errs.join('; ')}`);
    if (p.id !== id) throw new Error(`profile file ${id}.json declares id "${p.id}"`);
    out.push(p);
  }
  return out;
}

/** `cnsa2, bsi` -> ['cnsa2','bsi'];  `all` -> every profile. */
export function parseProfileList(raw) {
  const ids = String(raw || '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean);
  if (ids.includes('all')) return listProfiles();
  return [...new Set(ids)];
}

// ───────────────────────────── evaluation ─────────────────────────────

const srcOf = (p, c) => p.sources.find((s) => s.id === c.source);
export function citeLink(p, c) {
  const s = srcOf(p, c);
  return { title: s.title, version: s.version, url: c.url || s.url, section: c.section, quote: c.quote };
}

/**
 * counts: { subjectId: occurrencesInCode }. Returns per-profile rows and the conflicts between them.
 */
export function evaluate(profiles, counts) {
  const present = Object.keys(SUBJECTS).filter((id) => (counts[id] || 0) > 0);
  const results = profiles.map((p) => {
    const rows = [];
    for (const sid of present) {
      const rule = p.rules.find((r) => r.subjects.includes(sid));
      if (!rule) { rows.push({ subject: sid, label: SUBJECTS[sid].label, count: counts[sid], outcome: null, rule: null }); continue; }
      const w = weakestLevel(p, sid);
      rows.push({ subject: sid, label: SUBJECTS[sid].label, count: counts[sid], outcome: rule.outcome, rule, cite: citeLink(p, rule.cite), ...(w ? { weakest: w } : {}) });
    }
    const tally = { matches: 0, 'does-not-match': 0, decision: 0, 'not-covered': 0 };
    for (const r of rows) tally[r.outcome || 'not-covered']++;
    return { profile: p, rows, tally };
  });

  // Conflicts: the same detected subject, judged differently by two or more selected profiles.
  const conflicts = [];
  if (profiles.length > 1) {
    for (const sid of present) {
      const per = results.map((r) => ({ profile: r.profile, row: r.rows.find((x) => x.subject === sid) }));
      const outcomes = new Set(per.filter((x) => x.row.outcome).map((x) => x.row.outcome));
      if (outcomes.size > 1) conflicts.push({ subject: sid, label: SUBJECTS[sid].label, count: counts[sid], per, path: commonPath(profiles, SUBJECTS[sid].use) });
    }
  }
  // Hybrid posture divergence is a conflict in its own right, even if nothing hybrid was detected:
  // it decides how the replacement has to be built.
  const hybridConflicts = [];
  if (profiles.length > 1) {
    for (const use of HYBRID_USES) {
      const postures = profiles.map((p) => ({ profile: p, posture: p.hybrid[use].posture, cite: p.hybrid[use].cite ? citeLink(p, p.hybrid[use].cite) : null }));
      const pset = new Set(postures.map((x) => x.posture));
      if ((pset.has('required') || pset.has('recommended')) && pset.has('not-recommended')) {
        hybridConflicts.push({ use, label: HYBRID_USE_LABEL[use], postures, path: commonPath(profiles, use) });
      }
    }
  }
  return { results, conflicts, hybridConflicts, paths: profiles.length > 1 ? { kex: commonPath(profiles, 'kex'), signature: commonPath(profiles, 'signature') } : null };
}

/**
 * The configuration that satisfies every selected profile at once for one use, or an honest "none".
 * Intersection of what each guide accepts for that use, then the hybrid postures must be compatible.
 */
export function commonPath(profiles, use) {
  if (use === 'classical') return commonPath(profiles, 'kex');
  const withTarget = profiles.filter((p) => p.targets && p.targets[use]);
  const silent = profiles.filter((p) => !(p.targets && p.targets[use])).map((p) => p.id);
  if (!withTarget.length) return { exists: false, text: `None of the selected profiles states a target for ${use}.`, silent };
  let common = withTarget[0].targets[use].accepts.slice();
  for (const p of withTarget.slice(1)) common = common.filter((a) => p.targets[use].accepts.includes(a));
  if (!common.length) {
    return { exists: false, silent,
      text: `No single algorithm is listed by all of ${withTarget.map((p) => p.name).join(', ')} for ${use}.` };
  }
  const labels = common.map((a) => SUBJECTS[a].label);
  const alg = labels.join(' or ');
  const silentNote = silent.length ? ` (${silent.join(', ')} state(s) no target for ${use})` : '';
  if (use !== 'kex' && use !== 'signature' && use !== 'firmware-signature') return { exists: true, accepts: common, silent, text: `${alg} is listed by every selected profile that states a target for ${use}${silentNote}.` };
  const names = (posture) => profiles.filter((p) => postureOf(p, use).posture === posture).map((p) => p.name).join(', ');
  const ps = new Set(profiles.map((p) => postureOf(p, use).posture));
  const classical = use === 'kex' ? 'a classical exchange' : 'a classical signature';
  // Two levels, kept apart on purpose: a configuration can meet every REQUIREMENT while still going
  // against one guide's RECOMMENDATION. Saying "no path" there would be false; saying "satisfies
  // every guide" would hide the disagreement. The text says which of the two it is.
  if (ps.has('required') && ps.has('not-recommended')) {
    return { exists: true, followsAll: false, accepts: common, hybrid: true, silent,
      text: `${alg} in a hybrid construction meets the requirement of ${names('required')} and is permitted, though not recommended, by ${names('not-recommended')}. No configuration follows every recommendation at once${silentNote}.` };
  }
  if (ps.has('recommended') && ps.has('not-recommended')) {
    return { exists: false, followsAll: false, accepts: common, silent,
      text: `${alg} is accepted by every selected profile, but ${names('recommended')} recommends a hybrid construction and ${names('not-recommended')} does not: no single configuration follows both recommendations. Either choice is permitted by all; record it as a decision, per jurisdiction if needed (crypto-agility)${silentNote}.` };
  }
  if (ps.has('required')) return { exists: true, followsAll: true, accepts: common, hybrid: true, silent, text: `${alg} combined with ${classical} (hybrid) follows every selected profile; ${names('required')} requires the hybrid form${silentNote}.` };
  if (ps.has('recommended')) return { exists: true, followsAll: true, accepts: common, hybrid: true, silent, text: `${alg} in a hybrid construction follows every selected profile; ${names('recommended')} recommends it and none advises against it${silentNote}.` };
  if (ps.has('not-recommended')) return { exists: true, followsAll: true, accepts: common, hybrid: false, silent, text: `${alg} on its own (not hybrid) follows every selected profile; ${names('not-recommended')} does not recommend hybrid${silentNote}.` };
  return { exists: true, followsAll: true, accepts: common, silent, text: `${alg}, pure or hybrid, follows every selected profile${silentNote}.` };
}

// ───────────────────────────── rendering ─────────────────────────────

export const DISCLAIMER = 'These profiles compare what the scan detected with what each national guide lists, quoting the guide. "Matches" means coincides with the quoted text, not compliant, certified or approved: a static scan cannot see the system boundary, data classification or protocol context that decide whether a guide applies. Not legal advice.';

const esc = (s) => String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const q = (c) => `"${esc(c.quote)}" — [${esc(c.title)}, ${esc(c.section)}](${c.url})`;

const weakestNote = (w) => `Weakest component: ${esc(w.label)} (${w.level === NOT_LISTED ? 'not listed' : w.level}; target ${w.target}).`;

export function renderMarkdown(ev, { heading = '##' } = {}) {
  const L = [];
  L.push(`${heading} National profiles`, '', `_${DISCLAIMER}_`, '');
  for (const r of ev.results) {
    const p = r.profile;
    L.push(`${heading}# ${p.name} (${p.country})`, '');
    L.push(`${esc(p.scope)} Sources: ${p.sources.map((s) => `[${esc(s.title)} (${esc(s.version)})](${s.url})`).join('; ')}.`, '');
    L.push(`Hybrid posture: key establishment **${POSTURE_LABEL[p.hybrid.kex.posture]}**, signatures **${POSTURE_LABEL[p.hybrid.signature.posture]}**.`, '');
    if (!r.rows.length) { L.push('No algorithm this profile rules on was detected in code.', ''); continue; }
    L.push(`${r.tally.matches} match · ${r.tally['does-not-match']} do not match · ${r.tally.decision} require a decision${r.tally['not-covered'] ? ` · ${r.tally['not-covered']} not covered by this profile` : ''}`, '');
    L.push('| Detected | Occurrences | Outcome | Why (quoted) |', '|---|---:|---|---|');
    for (const row of r.rows) {
      if (!row.outcome) { L.push(`| ${esc(row.label)} | ${row.count} | not covered | This profile has no verified rule for it. |`); continue; }
      L.push(`| ${esc(row.label)} | ${row.count} | **${OUTCOME_LABEL[row.outcome]}** | ${esc(row.rule.summary)} ${q(row.cite)}${row.weakest ? ` ${weakestNote(row.weakest)}` : ''} |`);
    }
    L.push('');
  }
  if (ev.results.length > 1) {
    L.push(`${heading}# Conflicts between profiles`, '');
    if (!ev.conflicts.length && !ev.hybridConflicts.length) L.push('The selected profiles judge every detected algorithm the same way.', '');
    for (const h of ev.hybridConflicts) {
      L.push(`**${h.label}.** The guides disagree on whether to combine:`, '');
      for (const x of h.postures) L.push(`- ${esc(x.profile.name)}: **${POSTURE_LABEL[x.posture]}**${x.cite ? ` — ${q(x.cite)}` : ''}`);
      L.push('', `Path that satisfies all: ${h.path.exists ? '' : '**none.** '}${esc(h.path.text)}`, '');
    }
    for (const c of ev.conflicts) {
      L.push(`**${esc(c.label)}** (${c.count} occurrence(s) in code):`, '');
      for (const x of c.per) {
        L.push(x.row.outcome ? `- ${esc(x.profile.name)}: **${OUTCOME_LABEL[x.row.outcome]}** — ${q(x.row.cite)}` : `- ${esc(x.profile.name)}: not covered`);
      }
      L.push('', `Path that satisfies all: ${c.path.exists ? '' : '**none.** '}${esc(c.path.text)}`, '');
    }
    if (ev.paths) {
      L.push('Common targets across the selected profiles:', '');
      L.push(`- Key establishment: ${ev.paths.kex.exists ? '' : '**none.** '}${esc(ev.paths.kex.text)}`);
      L.push(`- Signatures: ${ev.paths.signature.exists ? '' : '**none.** '}${esc(ev.paths.signature.text)}`, '');
    }
  }
  return L.join('\n') + '\n';
}

/** CBOM metadata properties: one compact JSON per profile, plus conflicts. */
export function cbomProperties(ev) {
  const props = [{ name: 'fractalai:profiles_disclaimer', value: DISCLAIMER }];
  for (const r of ev.results) {
    props.push({ name: `fractalai:profile:${r.profile.id}`, value: JSON.stringify({
      name: r.profile.name, country: r.profile.country, hybrid_kex: r.profile.hybrid.kex.posture, hybrid_signature: r.profile.hybrid.signature.posture, tally: r.tally,
      rows: r.rows.map((x) => ({ subject: x.subject, occurrences: x.count, outcome: x.outcome || 'not-covered',
        ...(x.cite ? { section: x.cite.section, url: x.cite.url, quote: x.cite.quote } : {}),
        ...(x.weakest ? { weakest_component: x.weakest.component, weakest_level: x.weakest.level, target_level: x.weakest.target } : {}) })),
    }) });
  }
  if (ev.results.length > 1) {
    props.push({ name: 'fractalai:profile_conflicts', value: JSON.stringify({
      hybrid: ev.hybridConflicts.map((h) => ({ use: h.use, postures: Object.fromEntries(h.postures.map((x) => [x.profile.id, x.posture])), path_exists: h.path.exists, path: h.path.text })),
      subjects: ev.conflicts.map((c) => ({ subject: c.subject, outcomes: Object.fromEntries(c.per.map((x) => [x.profile.id, x.row.outcome || 'not-covered'])), path_exists: c.path.exists, path: c.path.text })),
    }) });
  }
  return props;
}

/** Per-component property: how each selected profile reads this classical family. */
export function componentProperty(ev, familyId) {
  const parts = [];
  for (const r of ev.results) {
    const row = r.rows.find((x) => x.subject === familyId);
    if (row) parts.push(`${r.profile.id}=${row.outcome || 'not-covered'}`);
  }
  return parts.length ? { name: 'fractalai:profiles', value: parts.join(' ') } : null;
}

/** SARIF: notes per profile on the run, never a change of level. */
export function sarifNotes(ev) {
  const notes = [];
  for (const r of ev.results) {
    for (const row of r.rows) {
      if (!row.outcome) continue;
      notes.push({
        level: 'note',
        message: { text: `[${r.profile.name}] ${row.label}: ${OUTCOME_LABEL[row.outcome]}. ${row.rule.summary} "${row.cite.quote}" (${row.cite.title}, ${row.cite.section}) ${row.cite.url}` },
        descriptor: { id: `pqc/profile/${r.profile.id}` },
      });
    }
  }
  for (const c of ev.conflicts) {
    notes.push({ level: 'note', message: { text: `Conflict on ${c.label}: ${c.per.map((x) => `${x.profile.id}=${x.row.outcome || 'not-covered'}`).join(', ')}. ${c.path.text}` }, descriptor: { id: 'pqc/profile/conflict' } });
  }
  for (const h of ev.hybridConflicts) {
    notes.push({ level: 'note', message: { text: `Conflict on ${h.label}: ${h.postures.map((x) => `${x.profile.id}=${x.posture}`).join(', ')}. ${h.path.text}` }, descriptor: { id: 'pqc/profile/conflict' } });
  }
  return notes;
}
