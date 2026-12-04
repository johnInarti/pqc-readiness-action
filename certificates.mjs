/**
 * X.509 certificates committed in the repository, and the Chrome Root Program policy on CA
 * certificates with an ECDSA P-256 key (announced on the CCADB public list on 2026-12-03).
 *
 * Imported by scan.mjs ONLY when a scanned file contains a certificate (a PEM block, or a binary
 * .der/.cer/.crt file). A repository without certificates never loads it, so its outputs are the
 * same bytes as before.
 *
 * What it does: parses every certificate with node:crypto X509Certificate (no dependency), and
 * reports the ones whose public key is ECDSA P-256 (namedCurve 'prime256v1'):
 *   - CA certificates (basicConstraints cA=TRUE): an advisory, quoting the policy;
 *   - leaf certificates: an informational note, because the policy says subscriber keys are not
 *     affected at this time.
 *
 * What it cannot know, and every output says so: whether the certificate is ever served in a TLS
 * chain that leads to a root of the Chrome Root Store. A private CA, a test CA or a CA used for
 * mTLS between services is outside the policy as written. A repository scan sees a file, not a
 * deployment, so it never says "Chrome will block your site".
 *
 * Every quoted sentence below is verbatim from the post and is checked against
 * FUENTES-CHROME-P256-2026-12.md by the test suite; `validatePolicy` refuses the object when a
 * quote, the https source or a date is missing.
 */
import crypto from 'node:crypto';

export const CHROME_P256_POLICY = Object.freeze({
  id: 'chrome-p256-ca',
  name: 'Chrome Root Program: certificate chains with P-256 CA keys',
  source: Object.freeze({
    title: 'Chrome will soon block certificate chains that include P-256 CA keys',
    author: 'Chrome Root Program',
    where: 'CCADB public mailing list (public@ccadb.org)',
    url: 'https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o/m/F3coxh88BgAJ',
    posted_on: '2026-12-03',
    read_on: '2026-12-04',
  }),
  /** First moment of enforcement, as stated in the post. */
  enforcement: Object.freeze({ starts: '2027-03-15T00:00:00Z', chrome_version: 164 }),
  quotes: Object.freeze({
    scope: 'starting at 00:00:00 UTC on March 15, 2027, Chrome plans to block TLS server authentication certificates that chain to a root in the Chrome Root Store if any CA certificate in the chain has an ECDSA P-256 (secp256r1) key.',
    version: 'Chrome expects to enforce this change in version 164 and higher.',
    covers: 'This covers roots and subordinate CAs (including cross-certificates).',
    any_date: 'The change applies to all certificates, regardless of when they were issued or when they expire.',
    subscriber: 'Subscriber keys are not affected at this time. A leaf certificate with a P-256 key will continue to work as long as no CA certificate in its chain uses P-256.',
    ca_keys: 'Aligned with CNSA 1.0, we recommend P-384, or RSA with a modulus of at least 3072 bits.',
    operators: 'site operators can independently check if any certificate in their chain has an ECDSA P-256 CA key. If so, they should work with their CA or hosting provider to acquire and install a replacement certificate before March 15, 2027.',
    own_keys: 'We also strongly encourage website operators to migrate their own server\'s keys away from ECDSA P-256, and to adopt hybrid ML-KEM key agreement (X25519MLKEM768) to ensure your website\'s traffic is secure from emerging attacks.',
    may_change: 'That could mean moving this date earlier, or restricting additional algorithms or key sizes, including for subscriber certificates.',
  }),
  cannot_know: 'Whether this certificate is ever served in a TLS server-authentication chain that leads to a root in the Chrome Root Store cannot be known from a repository scan. A private, test or mTLS-only CA is outside the policy as written; a copy of a public CA certificate in the repository is not proof that it is in use.',
});

export const POLICY_SOURCE_FILE = 'FUENTES-CHROME-P256-2026-12.md';
export const RULE_CA = 'pqc/chrome-p256-ca-key';
export const P256 = 'prime256v1';

const isStr = (x) => typeof x === 'string' && x.trim().length > 0;
const isDate = (x) => isStr(x) && /^\d{4}-\d{2}-\d{2}$/.test(x) && !Number.isNaN(Date.parse(`${x}T00:00:00Z`))
  && new Date(`${x}T00:00:00Z`).toISOString().slice(0, 10) === x;

/** Refuses a policy object whose claims are not carried by a quote, an https source and dates. */
export function validatePolicy(p) {
  const errs = [];
  if (!p || typeof p !== 'object') return ['policy is not an object'];
  for (const k of ['id', 'name', 'cannot_know']) if (!isStr(p[k])) errs.push(`missing ${k}`);
  const s = p.source || {};
  for (const k of ['title', 'author', 'where']) if (!isStr(s[k])) errs.push(`source: missing ${k}`);
  if (!isStr(s.url) || !/^https:\/\/[^\s]+$/.test(s.url)) errs.push('source: url must be https');
  if (!isDate(s.posted_on)) errs.push('source: posted_on must be YYYY-MM-DD');
  if (!isDate(s.read_on)) errs.push('source: read_on must be YYYY-MM-DD');
  const e = p.enforcement || {};
  if (!isStr(e.starts) || Number.isNaN(Date.parse(e.starts))) errs.push('enforcement: starts must be a date-time');
  if (!Number.isInteger(e.chrome_version)) errs.push('enforcement: chrome_version must be an integer');
  const q = p.quotes || {};
  for (const k of ['scope', 'version', 'covers', 'any_date', 'subscriber', 'ca_keys', 'operators', 'own_keys', 'may_change']) {
    if (!isStr(q[k])) errs.push(`quotes.${k}: no verbatim quote`);
  }
  // The stated date and version must be the ones in the quoted sentences, not a re-typed literal.
  if (isStr(q.scope) && isStr(e.starts)) {
    const d = new Date(e.starts);
    const months = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
    const spoken = `${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')}:00 UTC on ${months[d.getUTCMonth()]} ${d.getUTCDate()}, ${d.getUTCFullYear()}`;
    if (!q.scope.includes(spoken)) errs.push(`enforcement: the quoted scope does not say "${spoken}"`);
  }
  if (isStr(q.version) && Number.isInteger(e.chrome_version) && !q.version.includes(`version ${e.chrome_version} and higher`)) {
    errs.push(`enforcement: the quoted sentence does not say "version ${e.chrome_version} and higher"`);
  }
  return errs;
}

/**
 * PEM blocks in a text, with the 1-based line of each BEGIN marker. Tolerates PEM written inside a
 * string literal with "\n" escapes; anything else between the markers that is not base64 makes the
 * block unparseable, and it is counted as such rather than guessed at.
 */
export function pemBlocks(text) {
  const out = [];
  const re = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  let m;
  while ((m = re.exec(text))) {
    const line = text.slice(0, m.index).split('\n').length;
    const body = m[1].replace(/\\r|\\n/g, '').replace(/\s+/g, '');
    out.push({ line, der: /^[A-Za-z0-9+/]+={0,2}$/.test(body) ? Buffer.from(body, 'base64') : null });
  }
  return out;
}

/** Parses one DER certificate. Returns null when it is not one. */
export function inspect(der) {
  if (!der || !der.length) return null;
  let x;
  try { x = new crypto.X509Certificate(der); } catch { return null; }
  let keyType = 'unknown'; let curve = null; let bits = null;
  try {
    const k = x.publicKey;
    keyType = k.asymmetricKeyType || 'unknown';
    const d = k.asymmetricKeyDetails || {};
    curve = d.namedCurve || null;
    bits = d.modulusLength || null;
  } catch { /* a key type node:crypto cannot load: reported as unknown, never as P-256 */ }
  let selfSigned = false;
  try { selfSigned = x.checkIssued(x) && x.verify(x.publicKey); } catch { selfSigned = false; }
  return {
    fingerprint256: x.fingerprint256.replace(/:/g, '').toLowerCase(),
    ca: x.ca === true,
    keyType, curve, bits, selfSigned,
    subject: x.subject.replace(/\n/g, ', '),
    issuer: x.issuer.replace(/\n/g, ', '),
    validFrom: x.validFromDate ? x.validFromDate.toISOString() : new Date(x.validFrom).toISOString(),
    validTo: x.validToDate ? x.validToDate.toISOString() : new Date(x.validTo).toISOString(),
  };
}

/** 'ca' for a CA certificate with an ECDSA P-256 key, 'leaf' for any other P-256 certificate. */
export function classify(info) {
  if (!info || info.keyType !== 'ec' || info.curve !== P256) return null;
  return info.ca ? 'ca' : 'leaf';
}

export const roleLabel = (info) => (info.ca
  ? (info.selfSigned ? 'CA, self-signed (root)' : 'CA, not self-signed (subordinate or cross-certificate)')
  : (info.selfSigned ? 'not marked as a CA (no basicConstraints cA=TRUE), self-signed' : 'leaf (not a CA)'));
const shortName = (info) => {
  const cn = /(?:^|, )CN=([^,]+)/.exec(info.subject);
  return cn ? cn[1] : info.subject || info.fingerprint256.slice(0, 16);
};

/**
 * certs: Map fingerprint -> { info, role, format, locations: [{ file, line, context }] }
 * context is 'repo', 'test' (test path) or 'doc' (documentation file).
 */
export function summarize(certs, stats) {
  const all = [...certs.values()];
  const ca = all.filter((c) => c.role === 'ca');
  const leaf = all.filter((c) => c.role === 'leaf');
  return { ca, leaf, stats };
}

const P = CHROME_P256_POLICY;
const esc = (s) => String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const loc = (l) => `\`${l.file}:${l.line}\`${l.context === 'test' ? ' (test material)' : l.context === 'doc' ? ' (documentation)' : ''}`;

export function renderMarkdown(sum, { heading = '##' } = {}) {
  const { ca, leaf, stats } = sum;
  const L = [];
  L.push(`${heading} Certificates with ECDSA P-256 keys (Chrome Root Program policy)`, '');
  L.push(`${stats.parsed} X.509 certificate(s) parsed in this repository (${stats.distinct} distinct)${stats.unparsed ? `; ${stats.unparsed} certificate block(s) or .der file(s) could not be parsed and were not checked` : ''}. **${ca.length} CA certificate(s) and ${leaf.length} leaf certificate(s) have an ECDSA P-256 key.** This is an advisory: it changes no count, badge, baseline or gate.`, '');
  L.push(`What the policy states ([${esc(P.source.author)}, "${esc(P.source.title)}"](${P.source.url}), ${esc(P.source.where)}, posted ${P.source.posted_on}, read ${P.source.read_on}):`, '');
  L.push(`> "${P.quotes.scope}" "${P.quotes.version}" "${P.quotes.covers}" "${P.quotes.any_date}"`, '');
  L.push(`**What this scan cannot know.** ${P.cannot_know}`, '');
  if (ca.length) {
    L.push(`${heading}# CA certificates with a P-256 key`, '');
    L.push('| Certificate | Role | Valid until | SHA-256 fingerprint | Where |', '|---|---|---|---|---|');
    for (const c of ca) L.push(`| ${esc(c.info.subject)} | ${esc(roleLabel(c.info))} | ${c.info.validTo.slice(0, 10)} | \`${c.info.fingerprint256.slice(0, 16)}…\` | ${c.locations.slice(0, 5).map(loc).join(', ')}${c.locations.length > 5 ? `, … ${c.locations.length - 5} more` : ''} |`);
    L.push('');
    L.push(`If one of these is part of a chain your servers present to Chrome, the post asks operators to replace that chain before the date: "${P.quotes.operators}" For CA keys it recommends: "${P.quotes.ca_keys}" It also says: "${P.quotes.own_keys}"`, '');
    L.push(`The date may move: "${P.quotes.may_change}"`, '');
  }
  if (leaf.length) {
    L.push(`${heading}# Leaf certificates with a P-256 key (informational)`, '');
    L.push(`Not affected by this policy at this time, in the post's words: "${P.quotes.subscriber}" Listed so the inventory is complete, because the post also says the restriction could later extend to subscriber certificates.`, '');
    for (const c of leaf) L.push(`- ${esc(shortName(c.info))} (${esc(roleLabel(c.info))}), valid until ${c.info.validTo.slice(0, 10)}: ${c.locations.slice(0, 5).map(loc).join(', ')}${c.locations.length > 5 ? `, … ${c.locations.length - 5} more` : ''}`);
    L.push('');
  }
  return L.join('\n') + '\n';
}

const occurrences = (c) => c.locations.map((l) => ({ location: l.file, line: l.line }));

/** One CycloneDX 1.6 cryptographic-asset component (assetType certificate) per distinct P-256 certificate. */
export function cbomComponents(sum) {
  return [...sum.ca, ...sum.leaf].map((c) => ({
    type: 'cryptographic-asset',
    'bom-ref': `crypto/certificate/${c.info.fingerprint256}`,
    name: shortName(c.info),
    cryptoProperties: {
      assetType: 'certificate',
      certificateProperties: {
        subjectName: c.info.subject,
        issuerName: c.info.issuer,
        notValidBefore: c.info.validFrom,
        notValidAfter: c.info.validTo,
        certificateFormat: 'X.509',
        certificateExtension: c.format,
      },
    },
    evidence: { occurrences: occurrences(c) },
    properties: [
      { name: 'fractalai:status', value: c.role === 'ca' ? 'policy-advisory' : 'informational' },
      { name: 'fractalai:certificate_role', value: roleLabel(c.info) },
      { name: 'fractalai:public_key', value: 'ECDSA P-256 (prime256v1 / secp256r1)' },
      { name: 'fractalai:sha256_fingerprint', value: c.info.fingerprint256 },
      { name: 'fractalai:counts_toward_findings', value: 'false' },
      { name: 'fractalai:policy', value: c.role === 'ca'
        ? `${P.source.author}, posted ${P.source.posted_on}: "${P.quotes.scope}" "${P.quotes.covers}"`
        : `${P.source.author}, posted ${P.source.posted_on}: "${P.quotes.subscriber}"` },
      { name: 'fractalai:policy_source', value: P.source.url },
      { name: 'fractalai:policy_read_on', value: P.source.read_on },
      ...(c.role === 'ca' ? [{ name: 'fractalai:policy_enforcement', value: `${P.enforcement.starts} (Chrome ${P.enforcement.chrome_version} and higher, as stated)` }] : []),
      { name: 'fractalai:cannot_know', value: P.cannot_know },
      ...(c.locations.some((l) => l.context !== 'repo') ? [{ name: 'fractalai:locations_context',
        value: c.locations.map((l) => `${l.file}:${l.line}=${l.context}`).join(' ') }] : []),
    ],
  }));
}

export function cbomMetadata(sum) {
  return [{ name: 'fractalai:certificates', value: JSON.stringify({
    parsed: sum.stats.parsed, distinct: sum.stats.distinct, unparsed: sum.stats.unparsed,
    p256_ca: sum.ca.length, p256_leaf: sum.leaf.length, policy: P.source.url, posted_on: P.source.posted_on, read_on: P.source.read_on,
  }) }];
}

/** SARIF: one rule, level note, only for CA certificates outside test material and documentation. */
export function sarifRule() {
  const text = `A CA certificate in this repository has an ECDSA P-256 key. ${P.source.author}, ${P.source.posted_on}: "${P.quotes.scope}" "${P.quotes.covers}" ${P.cannot_know}`;
  return {
    id: RULE_CA,
    name: 'ChromeP256CaKey',
    shortDescription: { text: 'CA certificate with an ECDSA P-256 key (Chrome Root Program policy, advisory)' },
    fullDescription: { text },
    help: {
      text: `${text}\n\nSource: ${P.source.url} (posted ${P.source.posted_on}, read ${P.source.read_on}).\n\nThis advisory does not change the finding count, the badge, the baseline or any gate.`,
      markdown: [
        '**CA certificate with an ECDSA P-256 key**', '',
        `> "${P.quotes.scope}" "${P.quotes.covers}"`, '',
        `${P.cannot_know}`, '',
        `Source: [${P.source.title}](${P.source.url}), ${P.source.author}, posted ${P.source.posted_on}, read ${P.source.read_on}.`, '',
        '_Advisory only: it does not change the finding count, the badge, the baseline or any gate._',
      ].join('\n'),
    },
    defaultConfiguration: { level: 'note' },
    properties: { tags: ['cryptography', 'x509', 'policy/chrome-root-program'], precision: 'high' },
  };
}

export function sarifResults(sum) {
  const results = [];
  for (const c of sum.ca) {
    for (const l of c.locations) {
      if (l.context !== 'repo') continue;
      results.push({
        ruleId: RULE_CA,
        level: 'note',
        message: { text: `CA certificate "${c.info.subject}" has an ECDSA P-256 key. The Chrome Root Program states that from ${P.enforcement.starts} Chrome plans to block TLS server certificates chaining to a Chrome Root Store root through a P-256 CA certificate. Whether this certificate is served in such a chain cannot be known from a repository scan.` },
        locations: [{ physicalLocation: { artifactLocation: { uri: l.file, uriBaseId: 'SRCROOT' }, region: { startLine: l.line } } }],
        partialFingerprints: { pqcCertificate: crypto.createHash('sha256').update(`${RULE_CA} ${l.file} ${c.info.fingerprint256}`).digest('hex').slice(0, 32) },
      });
    }
  }
  return results;
}

export function logLines(sum) {
  const L = [`  Certificates: ${sum.stats.parsed} parsed${sum.stats.unparsed ? `, ${sum.stats.unparsed} unparseable` : ''}; ${sum.ca.length} CA and ${sum.leaf.length} leaf certificate(s) with an ECDSA P-256 key (advisory, changes no count).`];
  for (const c of sum.ca) L.push(`      CA ${c.info.subject} — ${c.locations.slice(0, 3).map((l) => `${l.file}:${l.line}`).join(', ')}`);
  if (sum.ca.length) L.push(`      ${P.source.author} (${P.source.posted_on}) plans to block chains through P-256 CA keys from ${P.enforcement.starts}; whether these are served to Chrome is not knowable from the repository.`);
  return L;
}
