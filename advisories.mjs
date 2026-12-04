/**
 * Advisory maps (v1.5.0) — for each action of a government advisory, which findings of this scan
 * bear on it, quoting the advisory, and what a static scan cannot see.
 *
 * Loaded ONLY when `advisory` is set. Without it scan.mjs never imports this file.
 *
 * advisories/<id>.json quotes every item of the advisory verbatim. Each item is either
 *   observable: "partial" (or "yes") — lists the scanner evidence ids that bear on it, what that
 *                                       evidence contributes, and its limits;
 *   observable: "no"                  — states why a scan of source text cannot know.
 * `validateAdvisory` refuses a map in which an item has no quote, or a partial item has no evidence
 * or no limits, or a "no" item has no reason: an item we cannot quote is an item we do not map, and
 * "not observable" has to be said, not implied by silence.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ADVISORY_DIR = path.join(HERE, 'advisories');
export const ADVISORY_KIND = 'pqc-readiness-scan advisory map';

/** Evidence the scanner can provide. `family:` = scanner families, `resistant:` = post-quantum
 * families of the base scan, `subject:` = profile subjects (parameter sets, hybrid groups, LMS). */
export const EVIDENCE = {
  'family:rsa': 'RSA', 'family:ecdsa': 'ECDSA', 'family:eddsa': 'Ed25519 / Ed448 (EdDSA)', 'family:dsa': 'DSA',
  'family:ecdh': 'ECDH', 'family:x25519': 'X25519 / X448', 'family:dh': 'Diffie-Hellman (finite field)',
  'family:keymaterial': 'X.509 / SSH key material', 'family:dependency': 'Dependency implementing classical cryptography',
  'resistant:ml-kem': 'ML-KEM (FIPS 203)', 'resistant:ml-dsa': 'ML-DSA (FIPS 204)', 'resistant:slh-dsa': 'SLH-DSA (FIPS 205)',
  'subject:hybrid-kex-768': 'Hybrid key exchange with ML-KEM-768 (RFC 10024 group name)',
  'subject:hybrid-kex-1024': 'Hybrid key exchange with ML-KEM-1024 (RFC 10024 group name)',
  'subject:lms': 'LMS / HSS (SP 800-208)', 'subject:xmss': 'XMSS / XMSS^MT (SP 800-208)',
  baseline: 'Comparison against a committed baseline',
};
export const OBSERVABLE = ['yes', 'partial', 'no'];
export const OUTCOME_LABEL = { supported: 'evidence found', 'nothing-matched': 'nothing matched', 'not-observable': 'not observable' };

const isStr = (x) => typeof x === 'string' && x.trim().length > 0;
const isUrl = (x) => isStr(x) && /^https:\/\/[^\s]+$/.test(x);

export function validateAdvisory(a) {
  const errs = [];
  if (!a || typeof a !== 'object') return ['advisory map is not an object'];
  if (a.kind !== ADVISORY_KIND) errs.push(`kind must be "${ADVISORY_KIND}"`);
  for (const k of ['id', 'name', 'disclaimer']) if (!isStr(a[k])) errs.push(`missing ${k}`);
  const s = a.source || {};
  for (const k of ['title', 'version']) if (!isStr(s[k])) errs.push(`source: missing ${k}`);
  if (!isUrl(s.url)) errs.push('source: url must be https');
  if (!isStr(s.read_on) || !/^\d{4}-\d{2}-\d{2}$/.test(s.read_on)) errs.push('source: read_on must be YYYY-MM-DD');
  if (!Array.isArray(a.actions) || !a.actions.length) errs.push('no actions');
  for (const act of a.actions || []) {
    const where = `action ${act.n ?? '?'}`;
    if (!Number.isInteger(act.n)) errs.push('an action has no number');
    if (!isStr(act.title)) errs.push(`${where}: no title (quoted heading)`);
    if (!isStr(act.section)) errs.push(`${where}: no section/page`);
    if (!Array.isArray(act.items) || !act.items.length) errs.push(`${where}: no items`);
    (act.items || []).forEach((it, i) => {
      const w = `${where}, item ${i + 1}`;
      if (!isStr(it.quote)) errs.push(`${w}: no verbatim quote`);
      if (!OBSERVABLE.includes(it.observable)) errs.push(`${w}: observable must be one of ${OBSERVABLE.join(', ')}`);
      if (it.observable === 'no') {
        if (!isStr(it.reason)) errs.push(`${w}: "not observable" must say why`);
        if (it.evidence && it.evidence.length) errs.push(`${w}: a "not observable" item cannot list evidence`);
      } else {
        if (!Array.isArray(it.evidence) || !it.evidence.length) errs.push(`${w}: an observable item must list evidence`);
        for (const e of it.evidence || []) if (!EVIDENCE[e]) errs.push(`${w}: unknown evidence "${e}"`);
        if (!isStr(it.contributes)) errs.push(`${w}: must say what the evidence contributes`);
        if (it.observable === 'partial' && !isStr(it.limits)) errs.push(`${w}: a partial item must state its limits`);
      }
    });
  }
  return errs;
}

export function listAdvisories() {
  return fs.readdirSync(ADVISORY_DIR).filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5)).sort();
}

export function loadAdvisories(raw) {
  const ids = [...new Set(String(raw || '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean))];
  if (!ids.length) throw new Error('no advisory id given');
  const available = listAdvisories();
  return ids.map((id) => {
    if (!available.includes(id)) throw new Error(`unknown advisory "${id}". Available: ${available.join(', ')}`);
    const a = JSON.parse(fs.readFileSync(path.join(ADVISORY_DIR, `${id}.json`), 'utf8'));
    const errs = validateAdvisory(a);
    if (errs.length) throw new Error(`advisory "${id}" failed validation: ${errs.join('; ')}`);
    if (a.id !== id) throw new Error(`advisory file ${id}.json declares id "${a.id}"`);
    return a;
  });
}

/** present: { evidenceId: count } (count > 0 means the scan has it). */
export function evaluate(advisories, present) {
  return advisories.map((a) => {
    const tally = { supported: 0, 'nothing-matched': 0, 'not-observable': 0 };
    const actions = a.actions.map((act) => ({
      ...act,
      items: act.items.map((it) => {
        let outcome; let found = [];
        if (it.observable === 'no') outcome = 'not-observable';
        else {
          found = it.evidence.filter((e) => (present[e] || 0) > 0).map((e) => ({ id: e, label: EVIDENCE[e], count: present[e] }));
          outcome = found.length ? 'supported' : 'nothing-matched';
        }
        tally[outcome]++;
        return { ...it, outcome, found };
      }),
    }));
    return { advisory: a, actions, tally };
  });
}

const esc = (s) => String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const ev = (f) => f.map((x) => (x.id === 'baseline' ? x.label : `${x.label} (${x.count})`)).join(', ');

export function renderMarkdown(results, { heading = '##' } = {}) {
  const L = [];
  for (const r of results) {
    const a = r.advisory;
    L.push(`${heading} ${esc(a.name)}: what this scan can and cannot support`, '');
    L.push(`_${esc(a.disclaimer)}_ Source: [${esc(a.source.title)} (${esc(a.source.version)})](${a.source.url}).`, '');
    L.push(`${r.tally.supported} item(s) with evidence in this scan · ${r.tally['nothing-matched']} observable but nothing matched · ${r.tally['not-observable']} not observable by a static scan`, '');
    for (const act of r.actions) {
      L.push(`${heading}# ${act.n}) ${esc(act.title)}`, '', `_${esc(act.section)}_`, '');
      L.push('| Advisory item (quoted) | This scan | What it shows, and what it cannot |', '|---|---|---|');
      for (const it of act.items) {
        let what;
        if (it.outcome === 'not-observable') what = esc(it.reason);
        else if (it.outcome === 'supported') what = `${esc(ev(it.found))}. ${esc(it.contributes)} Limits: ${esc(it.limits || 'none stated')}`;
        else what = `Nothing matched (not a proof of absence). Would show: ${esc(it.contributes)} Limits: ${esc(it.limits || 'none stated')}`;
        L.push(`| "${esc(it.quote)}" | **${OUTCOME_LABEL[it.outcome]}** | ${what} |`);
      }
      L.push('');
    }
  }
  return L.join('\n') + '\n';
}

export function cbomProperties(results) {
  return results.map((r) => ({ name: `fractalai:advisory_map:${r.advisory.id}`, value: JSON.stringify({
    name: r.advisory.name, url: r.advisory.source.url, version: r.advisory.source.version, tally: r.tally,
    items: r.actions.flatMap((act) => act.items.map((it) => ({ action: act.n, section: act.section, quote: it.quote, outcome: it.outcome,
      evidence: it.found.map((x) => x.id), ...(it.outcome === 'not-observable' ? { reason: it.reason } : {}) }))),
  }) }));
}

export function logLines(results) {
  return results.map((r) => `  ${r.advisory.name}: ${r.tally.supported} item(s) with evidence, ${r.tally['nothing-matched']} with nothing matched, ${r.tally['not-observable']} not observable by a static scan.`);
}
