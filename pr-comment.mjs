#!/usr/bin/env node
/**
 * pr-comment.mjs — un comentario FIJO en el pull request con lo que este cambio hace al inventario.
 *
 * Por qué esto y no una línea más en el log. Un informe que vive en la pestaña de un pase de CI lo
 * lee quien ya fue a buscarlo, es decir casi nadie. Un comentario en el pull request aparece donde
 * la decisión se toma de verdad, mientras alguien revisa el cambio, y convierte el inventario en
 * parte de la conversación en vez de un archivo que se archiva.
 *
 * Es FIJO a propósito: busca su propio comentario por una marca invisible y lo REESCRIBE. Veinte
 * comentarios idénticos en un pull request largo es la forma más rápida de que alguien desactive la
 * herramienta, y entonces se pierde la señal entera por un problema de modales.
 *
 * Degrada en silencio y con el motivo dicho: si falta `pull-requests: write` avisa y sale con
 * éxito. Un vigilante al que le faltan permisos no puede romper la obra de otro.
 *
 * Entorno: GH_TOKEN, REPO (owner/name), PR (número), FINDINGS, INCREASED, DECREASED, TRUNCATED, CBOM.
 */
import fs from 'node:fs';

const MARKER = '<!-- pqc-readiness-scan:sticky -->';
const {
  GH_TOKEN, REPO, PR, FINDINGS = '0', INCREASED = '0', DECREASED = '0', TRUNCATED = 'false', CBOM = '',
} = process.env;

const note = (msg) => console.log(`::notice title=PQC scan::${msg}`);
const warn = (msg) => console.log(`::warning title=PQC scan: pull-request comment skipped::${msg}`);

if (!GH_TOKEN || !REPO || !PR) { note('not a pull request with a token, nothing to comment'); process.exit(0); }

async function api(method, url, body) {
  const r = await fetch(`https://api.github.com${url}`, {
    method,
    headers: {
      authorization: `Bearer ${GH_TOKEN}`,
      accept: 'application/vnd.github+json',
      'x-github-api-version': '2022-11-28',
      'content-type': 'application/json',
      'user-agent': 'pqc-readiness-scan',
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(30000),
  });
  return { status: r.status, json: await r.json().catch(() => null) };
}

/** Las familias presentes, leídas del propio CBOM: una sola fuente para el log y el comentario. */
function familiesFromCbom() {
  if (!CBOM || !fs.existsSync(CBOM)) return { vulnerable: [], resistant: [], review: [], limits: '', profiles: [], conflicts: null };
  try {
    const doc = JSON.parse(fs.readFileSync(CBOM, 'utf8'));
    const prop = (c, n) => (c.properties || []).find((p) => p.name === n)?.value;
    const vulnerable = (doc.components || [])
      .filter((c) => prop(c, 'fractalai:quantum_vulnerable') === 'true')
      .map((c) => ({
        name: c.name,
        count: Number(prop(c, 'fractalai:occurrences') || 0),
        // Leida del documento, NO inferida del `primitive`: inferirla daba mal RSA, cuyo primitive
        // es `pke` y cuya urgencia es `harvest`.
        urgency: prop(c, 'fractalai:urgency') || 'deadline',
        whyNow: prop(c, 'fractalai:why_now') || '',
      }))
      .filter((f) => f.count > 0)
      .sort((a, b) => b.count - a.count);
    // Un componente en revision lleva `quantum_vulnerable: false` (no se afirma que sea vulnerable),
    // pero NO puede salir en «ya resistente» sin matiz: eso es justo lo que el aviso existe para no
    // afirmar. Se separa por `fractalai:status`.
    const resistant = (doc.components || [])
      .filter((c) => prop(c, 'fractalai:quantum_vulnerable') === 'false')
      .filter((c) => !['en-revision', 'pre-standard'].includes(prop(c, 'fractalai:status')))
      .map((c) => c.name);
    const review = (doc.components || [])
      .filter((c) => ['en-revision', 'pre-standard'].includes(prop(c, 'fractalai:status')))
      .filter((c) => Number(prop(c, 'fractalai:occurrences') || 0) > 0)
      .map((c) => ({ name: c.name, label: prop(c, 'fractalai:status') === 'pre-standard' ? 'Pre-standard, migrate' : 'Under review', advisory: prop(c, 'fractalai:advisory') || '', sources: (prop(c, 'fractalai:advisory_sources') || '').split(' ').filter(Boolean) }));
    const limits = (doc.metadata?.properties || []).find((p) => p.name === 'fractalai:coverage_limits')?.value || '';
    // Perfiles nacionales (v1.4.0): solo existen si el pase se corrio con `profile`. Sin ellos el
    // comentario es exactamente el de v1.3.0.
    const meta = doc.metadata?.properties || [];
    const profiles = meta.filter((p) => p.name.startsWith('fractalai:profile:'))
      .map((p) => { try { return { id: p.name.slice('fractalai:profile:'.length), ...JSON.parse(p.value) }; } catch { return null; } })
      .filter(Boolean);
    let conflicts = null;
    try { conflicts = JSON.parse(meta.find((p) => p.name === 'fractalai:profile_conflicts')?.value || 'null'); } catch { conflicts = null; }
    return { vulnerable, resistant, review, limits, profiles, conflicts };
  } catch {
    return { vulnerable: [], resistant: [], review: [], limits: '', profiles: [], conflicts: null };
  }
}

/**
 * File names never reach the pull-request comment (red team round 8, F1). The coverage notes end with the
 * names of the excluded data documents, and a fork controls those names: escaping them for Markdown kept
 * losing to GitHub's renderer (entities like `&#64;` decode to @, `#2` cross-references an issue, `www.`
 * autolinks). The comment keeps the counts and points to the report, where each name is a code span.
 * scan.mjs always writes that note LAST, and every note before it is fixed text with counts.
 */
const NAMES_NOTE = 'excluded data document(s): ';
function withoutNames(s) {
  const t = String(s);
  const i = t.indexOf(NAMES_NOTE);
  if (i === -1) return t;
  return `${t.slice(0, i).replace(/[;\s]+$/, '')}${i ? '; ' : ''}the excluded data documents are named in the written report and the job summary, not here.`;
}
/**
 * Defence in depth for whatever text still reaches the comment: `&` first (so no entity can decode into a
 * character the later steps escaped), then backslash, backticks, angle brackets, the inline-markup
 * characters, and every @, #, GH-, SHA-like hex run, `www.` and `://` broken with a zero-width space so
 * nothing mentions, cross-references or links.
 */
function safeLimits(s) {
  return withoutNames(s).replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/\\/g, '\\\\').replace(/`/g, "'").replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/([[\]*_~])/g, '\\$1').replace(/@/g, '@\u200b')
    // A backslash does not stop GitHub's reference autolinker (`\#2` and `owner/repo\#1` still link, checked
    // with the markdown API): # and GH- are broken with a zero-width space like @, and so is a hex run
    // that could be read as a commit SHA.
    .replace(/#/g, '#\u200b').replace(/\bGH-/gi, (m) => `${m.slice(0, 2)}\u200b-`)
    .replace(/\b(?=[0-9a-f]*[a-f])[0-9a-f]{7,}\b/gi, (m) => `${m.slice(0, 4)}\u200b${m.slice(4)}`)
    .replace(/www\./gi, (m) => `${m.slice(0, 3)}\u200b.`).replace(/:\/\//g, ':\u200b//');
}

const { vulnerable, resistant, review, limits, profiles, conflicts } = familiesFromCbom();
const up = Number(INCREASED) || 0;
const down = Number(DECREASED) || 0;
const truncated = TRUNCATED === 'true';

const lines = [MARKER, '', '### Post-quantum readiness'];

if (up > 0) {
  lines.push('', `**${up} algorithm family(ies) went up against the baseline.** Nothing here asks you to fix the existing inventory; it asks this change not to add to it.`);
} else if (down > 0) {
  lines.push('', `**${down} algorithm family(ies) went down.** That is the direction the deadline needs.`);
} else if (vulnerable.length) {
  lines.push('', 'No change to the inventory in this pull request.');
} else {
  lines.push('', 'No quantum-vulnerable cryptography matched in what was scanned.');
}

if (vulnerable.length) {
  const harvest = vulnerable.filter((f) => f.urgency === 'harvest');
  lines.push('', '| Algorithm | Occurrences | Why now |', '|---|---:|---|');
  for (const f of vulnerable.slice(0, 12)) {
    const why = f.whyNow || (f.urgency === 'harvest'
      ? 'Harvest now, decrypt later: traffic recorded today is decryptable later.'
      : 'Risk arrives at the 2030/2035 deadline, earlier for long-lived artefacts.');
    lines.push(`| ${f.name} | ${f.count} | ${why.replace(/\|/g, '\\|')} |`);
  }
  if (vulnerable.length > 12) lines.push(`| … and ${vulnerable.length - 12} more | | |`);
  if (harvest.length) {
    lines.push('', `The ${harvest.length} key-agreement family(ies) above are the ones that cannot wait for the deadline: migrating in 2029 does not repair traffic an adversary recorded in 2026.`);
  }
}

if (resistant.length) lines.push('', `Already quantum-resistant here: ${resistant.join(', ')}.`);

for (const r of review) {
  const links = r.sources.map((u, i) => `[${i + 1}](${u})`).join(' ');
  lines.push('', `> **${r.label} (advisory, not counted):** ${r.name}. ${r.advisory}${links ? ` Sources: ${links}` : ''}`);
}

if (profiles.length) {
  const cell = (s) => String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
  lines.push('', '#### National profiles', '', '| Guide | Matches | Does not match | Requires decision |', '|---|---:|---:|---:|');
  for (const p of profiles) lines.push(`| ${cell(p.name)} | ${p.tally?.matches ?? 0} | ${p.tally?.['does-not-match'] ?? 0} | ${p.tally?.decision ?? 0} |`);
  const short = (s) => (s.length > 220 ? s.slice(0, 217) + '…' : s);
  const nConf = conflicts ? (conflicts.subjects || []).length + (conflicts.hybrid || []).length : 0;
  if (nConf) {
    lines.push('', `**Conflicts between profiles (${nConf}).** The same finding is judged differently:`, '');
    for (const h of (conflicts.hybrid || [])) {
      lines.push(`- Hybrid ${h.use === 'kex' ? 'key establishment' : 'signatures'}: ${Object.entries(h.postures).map(([k, v]) => `${k} ${v}`).join(', ')}. ${cell(short(h.path))}`);
    }
    for (const c of (conflicts.subjects || []).slice(0, 8)) {
      lines.push(`- ${c.subject}: ${Object.entries(c.outcomes).map(([k, v]) => `${k} ${v}`).join(', ')}.`);
    }
  }
  lines.push('', '<sub>Each outcome is tied to a verbatim quote of the guide, with section and link, in the CBOM and the written report. "Matches" means coincides with the quoted text: not compliance, not certification, not legal advice.</sub>');
}

if (truncated) {
  lines.push('', `> **This scan did not read everything.** ${safeLimits(limits)} A clean result must not be read as clean.`);
}

lines.push(
  '',
  `<sub>${FINDINGS} occurrence(s) in code. Static scan: evidence to start a migration from, **not** a proof of absence and not a compliance certification. NIST IR 8547 deprecates these algorithms after 2030 and disallows them after 2035. · [PQC Readiness Scan](https://github.com/johnInarti/pqc-readiness-action)</sub>`,
);

const body = lines.join('\n');

// Solo para la bateria de pruebas: imprime el cuerpo y no toca la red.
if (process.env.PQC_COMMENT_DRY_RUN === '1') { process.stdout.write(body + '\n'); process.exit(0); }

// Reescribir el propio comentario si ya existe, para no apilar duplicados en cada push.
const list = await api('GET', `/repos/${REPO}/issues/${PR}/comments?per_page=100`);
if (list.status === 403) { warn("the job is missing 'pull-requests: write'; add it to your job's permissions block"); process.exit(0); }
if (list.status >= 400) { warn(`HTTP ${list.status} listing comments`); process.exit(0); }

const mine = (list.json || []).find((c) => typeof c.body === 'string' && c.body.includes(MARKER));
const res = mine
  ? await api('PATCH', `/repos/${REPO}/issues/comments/${mine.id}`, { body })
  : await api('POST', `/repos/${REPO}/issues/${PR}/comments`, { body });

if (res.status === 403) { warn("the job is missing 'pull-requests: write'; add it to your job's permissions block"); process.exit(0); }
if (res.status >= 400) { warn(`HTTP ${res.status} posting the comment`); process.exit(0); }
console.log(mine ? 'Updated the existing pull-request comment.' : 'Posted the pull-request comment.');
