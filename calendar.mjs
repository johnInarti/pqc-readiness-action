/**
 * Deprecation calendar (v1.5.0) — the retirement and prohibition dates as DATA, not as literals.
 *
 * Loaded ONLY when `calendar: true`. Without it scan.mjs never imports this file and every output
 * is the v1.4.0 output (the suite proves it against frozen golden files).
 *
 * calendar/deprecation-calendar.json holds one rule per (class of system, event, set of families):
 * "NIST: ECDSA deprecated after 2030", "EO 14412: federal high value assets must use PQC for key
 * establishment by 2030-12-31". Every rule, every class of system and every announced revision
 * carries a verbatim quote, a section and an https source; `validateCalendar` refuses the file
 * otherwise. When NIST publishes the revised timeline it announced on 2026-12-03, the change is an
 * edit of that JSON file and nothing else.
 *
 * "Years remaining" is never written down: it is computed from the date of the scan (or from
 * `calendar-as-of`, so a report can be reproduced), because a number like "4 years left" written
 * into a file is true for one day.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const CALENDAR_FILE = path.join(HERE, 'calendar', 'deprecation-calendar.json');
export const CALENDAR_KIND = 'pqc-readiness-scan deprecation calendar';

/** Scanner family ids a calendar rule may name (classical public-key families, see scan.mjs). */
export const FAMILIES = {
  rsa: 'RSA', ecdsa: 'ECDSA', eddsa: 'Ed25519 / Ed448 (EdDSA)', dsa: 'DSA', ecdh: 'ECDH', x25519: 'X25519 / X448', dh: 'Diffie-Hellman (finite field)',
};
export const EVENTS = {
  deprecated: 'deprecated',
  disallowed: 'disallowed',
  'pqc-required': 'post-quantum required',
  'required-in-new-acquisitions': 'CNSA 2.0 required in new acquisitions',
  'phase-out-unless-cnsa2': 'phased out unless it supports CNSA 2.0',
  'cnsa2-mandated': 'CNSA 2.0 mandated',
};
const USES = ['kex', 'signature', 'any'];
const BASES = ['table', 'general', 'text'];
const WHEN = ['after-year', 'by-date', 'from-date'];

/**
 * The years the FIXED v1.3.0 sentences state ("NIST IR 8547 deprecates ... after 2030 and
 * disallows them after 2035", "CNSA 2.0 brings that forward to 2027"). Those sentences are part of
 * the default output and stay byte for byte. If the calendar data stops agreeing with them, the
 * calendar section says so in the report, and the suite turns red until the release updates them.
 */
export const FIXED_SENTENCE_YEARS = { deprecated: 2030, disallowed: 2035, cnsa2: 2027 };

const isStr = (x) => typeof x === 'string' && x.trim().length > 0;
const isUrl = (x) => isStr(x) && /^https:\/\/[^\s]+$/.test(x);
const isDate = (x) => {
  if (!isStr(x) || !/^\d{4}-\d{2}-\d{2}$/.test(x)) return false;
  const d = new Date(`${x}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === x;
};

function checkCite(c, where, sources, errs) {
  if (!c || typeof c !== 'object') { errs.push(`${where}: missing cite`); return; }
  if (!isStr(c.quote)) errs.push(`${where}: cite has no verbatim quote`);
  if (!isStr(c.section)) errs.push(`${where}: cite has no section/page`);
  if (!isStr(c.source) || !sources.has(c.source)) errs.push(`${where}: cite points to unknown source "${c.source}"`);
}

/** Returns a list of problems; empty means the calendar is usable. */
export function validateCalendar(cal) {
  const errs = [];
  if (!cal || typeof cal !== 'object') return ['calendar is not an object'];
  if (cal.kind !== CALENDAR_KIND) errs.push(`kind must be "${CALENDAR_KIND}"`);
  if (!isDate(cal.compiled_on)) errs.push('compiled_on must be a YYYY-MM-DD date');
  const sources = new Map();
  if (!Array.isArray(cal.sources) || !cal.sources.length) errs.push('no sources');
  for (const s of cal.sources || []) {
    if (!isStr(s.id)) { errs.push('a source has no id'); continue; }
    for (const k of ['authority', 'title', 'version']) if (!isStr(s[k])) errs.push(`source ${s.id}: missing ${k}`);
    if (!isUrl(s.url)) errs.push(`source ${s.id}: url must be https`);
    if (!isDate(s.read_on)) errs.push(`source ${s.id}: read_on must be YYYY-MM-DD`);
    sources.set(s.id, s);
  }
  if (!cal.classes || typeof cal.classes !== 'object' || !Object.keys(cal.classes).length) errs.push('no classes of system');
  for (const [id, c] of Object.entries(cal.classes || {})) {
    if (!isStr(c.label)) errs.push(`class ${id}: no label`);
    checkCite(c.cite, `class ${id}`, sources, errs);
  }
  for (const p of cal.pending_revisions || []) {
    const where = `pending revision ${p.id || '?'}`;
    if (!isStr(p.id)) errs.push('a pending revision has no id');
    if (!isDate(p.announced_on)) errs.push(`${where}: announced_on must be YYYY-MM-DD`);
    for (const a of p.affects || []) if (!cal.classes || !cal.classes[a]) errs.push(`${where}: unknown class "${a}"`);
    checkCite(p.cite, where, sources, errs);
  }
  if (!Array.isArray(cal.rules) || !cal.rules.length) errs.push('no rules');
  const ids = new Set();
  for (const r of cal.rules || []) {
    const where = `rule ${r.id || '?'}`;
    if (!isStr(r.id)) errs.push('a rule has no id');
    else if (ids.has(r.id)) errs.push(`${where}: duplicate id`);
    ids.add(r.id);
    if (!cal.classes || !cal.classes[r.class]) errs.push(`${where}: unknown class "${r.class}"`);
    if (!USES.includes(r.use)) errs.push(`${where}: use must be one of ${USES.join(', ')}`);
    if (!EVENTS[r.event]) errs.push(`${where}: event must be one of ${Object.keys(EVENTS).join(', ')}`);
    if (!BASES.includes(r.basis)) errs.push(`${where}: basis must be one of ${BASES.join(', ')}`);
    if (!Array.isArray(r.families) || !r.families.length) errs.push(`${where}: no families`);
    for (const f of r.families || []) if (!FAMILIES[f]) errs.push(`${where}: unknown family "${f}"`);
    const w = r.when;
    if (!w || !WHEN.includes(w.type)) errs.push(`${where}: when.type must be one of ${WHEN.join(', ')}`);
    else if (w.type === 'after-year' && !(Number.isInteger(w.year) && w.year >= 2000 && w.year <= 2100)) errs.push(`${where}: when.year must be a year`);
    else if (w.type !== 'after-year' && !isDate(w.date)) errs.push(`${where}: when.date must be a YYYY-MM-DD date`);
    if (r.basis === 'table') {
      // A rule that says it comes from a table row must say which row, for every family it names.
      for (const f of r.families || []) {
        const row = r.table_rows && r.table_rows[f];
        if (!isStr(row)) { errs.push(`${where}: basis "table" but no table row for "${f}"`); continue; }
        // The row is the transcription of the cited table: it must state the same event and year
        // as the rule, so a date edited in one place and not the other is caught here.
        if (w && w.type === 'after-year' && !new RegExp(`${r.event} after ${w.year}$`, 'i').test(row)) errs.push(`${where}: table row for "${f}" does not say "${r.event} after ${w.year}"`);
      }
    }
    checkCite(r.cite, where, sources, errs);
  }
  return errs;
}

/** Load and validate. An invalid calendar is refused, never partially used. */
export function loadCalendar(file = CALENDAR_FILE) {
  const cal = JSON.parse(fs.readFileSync(file, 'utf8'));
  const errs = validateCalendar(cal);
  if (errs.length) throw new Error(`calendar failed validation: ${errs.join('; ')}`);
  return cal;
}

export function parseAsOf(raw, fallbackIso) {
  const v = String(raw || '').trim();
  if (!v) return fallbackIso.slice(0, 10);
  if (!isDate(v)) throw new Error(`calendar-as-of must be a YYYY-MM-DD date, got "${v}"`);
  return v;
}

const DAY = 86400000;
const utc = (iso) => Date.parse(`${iso}T00:00:00Z`);
const addDays = (iso, n) => new Date(utc(iso) + n * DAY).toISOString().slice(0, 10);

/**
 * The first day on which the rule bites. "Deprecated after 2030" bites on 2031-01-01; "by
 * December 31, 2030" means done by the end of that day, so it also bites on 2031-01-01; "from
 * January 1, 2027" bites on that day.
 */
export function bitesOn(when) {
  if (when.type === 'after-year') return `${when.year + 1}-01-01`;
  if (when.type === 'by-date') return addDays(when.date, 1);
  return when.date;
}
export function whenText(when) {
  if (when.type === 'after-year') return `after ${when.year}`;
  if (when.type === 'by-date') return `by ${when.date}`;
  return `from ${when.date}`;
}
/** Years (one decimal) and days from `asOf` to the day the rule bites. Negative once it has. */
export function remaining(when, asOf) {
  const days = Math.round((utc(bitesOn(when)) - utc(asOf)) / DAY);
  return { days, years: Math.round((days / 365.2425) * 10) / 10 };
}
export function remainingText(rem) {
  if (rem.days > 0) return `${rem.years.toFixed(1)} (${rem.days} days)`;
  if (rem.days === 0) return 'from today';
  return `in effect (${(-rem.years).toFixed(1)} years ago)`;
}

const srcOf = (cal, c) => cal.sources.find((s) => s.id === c.source);
function citeLink(cal, c) {
  const s = srcOf(cal, c);
  return { authority: s.authority, title: s.title, version: s.version, url: c.url || s.url, section: c.section, quote: c.quote };
}

/** What the fixed v1.3.0 sentences would have to say for the data in this calendar. */
export function nistYears(cal) {
  const yearsOf = (event) => [...new Set(cal.rules.filter((r) => r.class === 'nist-all' && r.event === event && r.when.type === 'after-year').map((r) => r.when.year))];
  const cnsa = cal.rules.find((r) => r.event === 'required-in-new-acquisitions');
  return { deprecated: yearsOf('deprecated'), disallowed: yearsOf('disallowed'), cnsa2: cnsa ? [Number(bitesOn(cnsa.when).slice(0, 4))] : [] };
}
export function fixedSentenceDrift(cal) {
  const y = nistYears(cal);
  const drift = [];
  for (const k of ['deprecated', 'disallowed', 'cnsa2']) {
    if (y[k].length !== 1 || y[k][0] !== FIXED_SENTENCE_YEARS[k]) drift.push({ what: k, fixed: FIXED_SENTENCE_YEARS[k], data: y[k] });
  }
  return drift;
}

/**
 * detected: { familyId: occurrencesInCode }. Returns the rules that apply to at least one detected
 * family, each with years remaining from `asOf`, plus the earliest rule per detected family.
 */
export function evaluate(cal, detected, asOf) {
  const present = Object.keys(FAMILIES).filter((f) => (detected[f] || 0) > 0);
  const rows = [];
  for (const r of cal.rules) {
    const fams = r.families.filter((f) => present.includes(f));
    if (!fams.length) continue;
    rows.push({ rule: r, cls: cal.classes[r.class], families: fams, bites: bitesOn(r.when), when: whenText(r.when), rem: remaining(r.when, asOf), cite: citeLink(cal, r.cite) });
  }
  rows.sort((a, b) => (a.bites < b.bites ? -1 : a.bites > b.bites ? 1 : a.rule.id < b.rule.id ? -1 : 1));
  const perFamily = present.map((f) => {
    const mine = rows.filter((x) => x.families.includes(f));
    return { family: f, label: FAMILIES[f], count: detected[f], earliest: mine[0] || null,
      nist: { deprecated: mine.find((x) => x.rule.class === 'nist-all' && x.rule.event === 'deprecated') || null,
        disallowed: mine.find((x) => x.rule.class === 'nist-all' && x.rule.event === 'disallowed') || null } };
  });
  const pending = (cal.pending_revisions || []).map((p) => ({ ...p, link: citeLink(cal, p.cite) }));
  return { asOf, compiledOn: cal.compiled_on, rows, perFamily, pending, drift: fixedSentenceDrift(cal), cal };
}

// ───────────────────────────── rendering ─────────────────────────────

export const DISCLAIMER = 'Each date is quoted from its source. A date applies to a class of system, and which class a system belongs to is not visible in code: read every row as "if this system is in that class". Not legal advice.';

const esc = (s) => String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const q = (c) => `"${esc(c.quote)}" — [${esc(c.title)}, ${esc(c.section)}](${c.url})`;
const famList = (x) => x.families.map((f) => {
  const row = x.rule.table_rows && x.rule.table_rows[f];
  return `${FAMILIES[f]}${x.rule.basis === 'general' ? ' (general statement, not a table row)' : row ? ` (${row.split(',')[0]})` : ''}`;
}).join(', ');

export function renderMarkdown(ev, { heading = '##' } = {}) {
  const L = [];
  L.push(`${heading} Deprecation calendar`, '');
  L.push(`_Years remaining are counted from **${ev.asOf}**, the date of this scan. Dates come from calendar data compiled on ${ev.compiledOn}. ${DISCLAIMER}_`, '');
  for (const p of ev.pending) {
    L.push(`> **Revision announced (${esc(p.authority)}, ${p.announced_on}).** ${q(p.link)}. The ${esc(p.authority)} dates below are the ones in force when this calendar was compiled; the announced revision may move them earlier.`, '');
  }
  if (ev.drift.length) {
    L.push(`**The fixed sentence under "The deadline" is out of date.** It keeps the v1.3.0 wording (${ev.drift.map((d) => `${d.what} ${d.fixed}`).join(', ')}); the calendar data now says ${ev.drift.map((d) => `${d.what} ${d.data.join('/') || 'nothing'}`).join(', ')}. Follow the dated table below.`, '');
  }
  if (!ev.perFamily.length) {
    L.push('No quantum-vulnerable public-key family was detected in code, so no date applies to this scan (not a proof of absence).', '');
    return L.join('\n') + '\n';
  }
  L.push('| Detected | Occurrences | Earliest date in any class | Years remaining | NIST: deprecated / disallowed |', '|---|---:|---|---:|---|');
  for (const f of ev.perFamily) {
    const e = f.earliest;
    const nist = [f.nist.deprecated, f.nist.disallowed].map((x) => (x ? `${x.when} (${x.rem.years.toFixed(1)} y)` : '—')).join(' / ');
    L.push(`| ${esc(f.label)} | ${f.count} | ${e ? `${e.when}: ${EVENTS[e.rule.event]} — ${esc(e.cls.label)}` : '—'} | ${e ? remainingText(e.rem) : '—'} | ${nist} |`);
  }
  L.push('');
  L.push(`${heading}# By class of system`, '');
  L.push('| Class of system | Event | Date | Years remaining | Detected families it covers | Source (quoted) |', '|---|---|---|---:|---|---|');
  for (const x of ev.rows) {
    L.push(`| ${esc(x.cls.label)} | ${EVENTS[x.rule.event]} | ${x.when} | ${remainingText(x.rem)} | ${esc(famList(x))} | ${q(x.cite)}${x.rule.note ? ` ${esc(x.rule.note)}` : ''} |`);
  }
  L.push('');
  const classes = [...new Set(ev.rows.map((x) => x.rule.class))];
  L.push('Who each class covers, in the words of the source:', '');
  for (const c of classes) L.push(`- **${esc(ev.cal.classes[c].label)}**: ${q(citeLink(ev.cal, ev.cal.classes[c].cite))}`);
  L.push('');
  return L.join('\n') + '\n';
}

export function cbomProperties(ev) {
  return [{ name: 'fractalai:deprecation_calendar', value: JSON.stringify({
    as_of: ev.asOf, compiled_on: ev.compiledOn, disclaimer: DISCLAIMER,
    pending_revisions: ev.pending.map((p) => ({ id: p.id, authority: p.authority, announced_on: p.announced_on, url: p.link.url, quote: p.link.quote })),
    fixed_sentence_drift: ev.drift,
    rules: ev.rows.map((x) => ({ rule: x.rule.id, class: x.rule.class, event: x.rule.event, when: x.when, bites_on: x.bites,
      days_remaining: x.rem.days, years_remaining: x.rem.years, families: x.families, section: x.cite.section, url: x.cite.url, quote: x.cite.quote })),
  }) }];
}

/** Per-component property: the earliest date that applies to this family, with years remaining. */
export function componentProperty(ev, familyId) {
  const f = ev.perFamily.find((x) => x.family === familyId);
  if (!f || !f.earliest) return null;
  const e = f.earliest;
  return { name: 'fractalai:calendar_earliest', value: `${e.when} ${e.rule.id} (${e.cls.label}); ${e.rem.days} days from ${ev.asOf}` };
}

export function logLines(ev) {
  const L = [`  Deprecation calendar (years remaining from ${ev.asOf}${ev.pending.length ? `; ${ev.pending.map((p) => `${p.authority} announced a revision on ${p.announced_on}`).join('; ')}` : ''}):`];
  if (!ev.perFamily.length) L.push('    no quantum-vulnerable public-key family detected in code.');
  for (const f of ev.perFamily) {
    const e = f.earliest;
    const nist = [f.nist.deprecated, f.nist.disallowed].filter(Boolean).map((x) => `NIST ${x.rule.event} ${x.when} (${x.rem.years.toFixed(1)} y)`).join(', ');
    L.push(`    ${f.label}: earliest ${e.when}, ${EVENTS[e.rule.event]} (${e.cls.label}) — ${remainingText(e.rem)}${nist ? `; ${nist}` : ''}`);
  }
  if (ev.drift.length) L.push('    the fixed "Deadline" sentence is out of date against the calendar data; see the report.');
  return L;
}
