/**
 * X.509 certificates committed in the repository, and the Chrome Root Program policy on CA
 * certificates with an ECDSA P-256 key (announced on the CCADB public list on 2026-12-03).
 *
 * Imported by scan.mjs lazily, the first time a scanned file MAY hold a certificate: a text file with
 * a "-----BEGIN CERTIFICATE-----" marker, or a binary file with a certificate extension (.der, .cer,
 * .crt) that starts like DER. Importing it changes no output by itself: the certificate section,
 * CBOM property and step output appear only when a block parses as X.509, or when a block that is
 * shaped like a certificate cannot be parsed (counted, never guessed). A repository whose only
 * "certificates" are a short PEM stub in code, or whose only .der files are keys or CRLs, gets the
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

/** Blocks per file at most. A 2 MB bundle of a 300-byte certificate holds about 7 000. */
export const MAX_PEM_BLOCKS = 5000;
/**
 * Below this many base64 characters between the markers, a block in source code (not in a
 * certificate file) is code that BUILDS a PEM ("-----BEGIN CERTIFICATE-----\n" + b64 + ...), a
 * stub or a test placeholder, and is not counted. The smallest real certificate is about 250 bytes,
 * over 330 base64 characters.
 */
export const MIN_SOURCE_B64 = 128;
const PEM_B = '-----BEGIN CERTIFICATE-----';
const PEM_E = '-----END CERTIFICATE-----';
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * PEM blocks in a text, with the 1-based line of each BEGIN marker.
 *
 * Linear: one indexOf scan, lines counted incrementally. (A lazy regex rescanned to the end of the
 * file for every BEGIN without an END: 57 s for a 2 MB file.) A BEGIN with no END after it ends the
 * scan, and is reported as `dangling`. Stops at `max` blocks (`capped`) and at the `deadline`
 * timestamp (`deadlineHit`); both are reported by the caller as truncated coverage.
 *
 * Each block: { line, der, real }.
 *   - der: the DER bytes, when the text between the markers is base64 once line breaks and "\n"
 *     escapes are removed or, only when that fails, once `joinLiterals` has removed string-literal
 *     concatenation; otherwise null.
 *   - real: whether the block should be counted as an unparseable certificate if it does not parse.
 *     In a certificate file (`certFile`) every block is real. In any other file a block is real
 *     only with at least MIN_SOURCE_B64 base64 characters: below that it is a template or a stub.
 *     Only real blocks count toward `max`: a file of templates is not "more blocks than the cap".
 */
export function pemBlocks(text, { certFile = false, max = MAX_PEM_BLOCKS, deadline = 0 } = {}) {
  const blocks = [];
  let pos = 0; let line = 1; let counted = 0; let real = 0; let dangling = false; let capped = false; let deadlineHit = false;
  for (;;) {
    const b = text.indexOf(PEM_B, pos);
    if (b < 0) break;
    const e = text.indexOf(PEM_E, b + PEM_B.length);
    if (e < 0) { dangling = true; break; }        // no END after this BEGIN, so none after any later one
    if (deadline && Date.now() > deadline) { deadlineHit = true; break; }
    const nb = text.lastIndexOf(PEM_B, e);          // the innermost BEGIN before this END
    const raw = text.slice(nb + PEM_B.length, e);
    const plain = raw.replace(/\\r|\\n/g, '').replace(/\s+/g, '');
    let der = null; let n = 0;
    if (plain && B64.test(plain)) { der = Buffer.from(plain, 'base64'); n = plain.length; }
    else {
      const joined = joinLiterals(raw);
      if (joined && B64.test(joined) && joined.length >= MIN_SOURCE_B64) { der = Buffer.from(joined, 'base64'); n = joined.length; }
      else n = Math.max(b64Run(plain), b64Run(joined));
    }
    const isReal = certFile || n >= MIN_SOURCE_B64;
    if (isReal) {
      if (real >= max) { capped = true; break; }
      real++;
    }
    for (let i = text.indexOf('\n', counted); i !== -1 && i < nb; i = text.indexOf('\n', i + 1)) line++;
    counted = nb;
    blocks.push({ line, der: isReal ? der : null, real: isReal });
    pos = e + PEM_E.length;
  }
  return { blocks, dangling, capped, deadlineHit };
}

/** Base64 characters in runs of at least 64 (one PEM line), summed. */
const b64Run = (s) => (s.match(/[A-Za-z0-9+/]{64,}/g) || []).reduce((a, r) => a + r.length, 0);

/**
 * The text between two PEM markers with string-literal concatenation removed, so a certificate
 * pasted into source code as one literal per line reads as base64. Every step is linear: whitespace
 * goes first, so the join below is a fixed-length pattern (at most five characters) that cannot
 * backtrack. (The previous pattern, a quote, \s*, an optional operator, \s* and a quote, was
 * quadratic: a quote followed by 300 000 spaces took minutes.)
 *
 * Removed, in order: the XML/HTML line-break entities &#13; &#10; and <br>; comments that start
 * with '#' (Python, Ruby, shell: '#' is not a base64 character, '//' is base64 and is kept);
 * "\r" and "\n" escapes; whitespace; backslash-escaped slashes (JSON); every other backslash (C,
 * Ruby and shell line continuation); and a closing quote, an optional operator and an opening
 * quote, where the operator is + , . & <> || .. (Java/JS/Go/C#, Python implicit, PHP, VB, Elixir,
 * SQL, Lua) with an optional @ (Objective-C @"..."). A bare + is a base64 character, so only an
 * operator BETWEEN two quotes is removed.
 */
export function joinLiterals(raw) {
  return raw
    .replace(/&#(?:13|10|x0?[aAdD]);/g, '')
    .replace(/#[^\n]*/g, '')
    .replace(/\\r|\\n/g, '')
    .replace(/\s+/g, '')
    .replace(/<br\/?>/gi, '')
    .replace(/\\\//g, '/')
    .replace(/\\/g, '')
    .replace(/["'`](?:[+,.&]|<>|\|\||\.\.)?@?["'`]/g, '');
}

/**
 * Whether a binary blob is SHAPED like an X.509 certificate, without parsing it: an outer SEQUENCE
 * whose first element (tbsCertificate) is a SEQUENCE holding, after the optional [0] version, an
 * INTEGER serial, an AlgorithmIdentifier, an issuer Name and a Validity SEQUENCE of two times. A
 * PKCS#8 or PKCS#1 key (first element an INTEGER) and a CRL (its thisUpdate is a bare time, not a
 * SEQUENCE) are not. Used only to decide whether an unparseable .der/.cer/.crt is counted.
 */
export function looksLikeCertificate(buf) {
  const tlvAt = (o, lim) => {
    if (o + 2 > lim) return null;
    const tag = buf[o]; let l = buf[o + 1]; let h = 2;
    if (l & 0x80) {
      const k = l & 0x7f; if (k < 1 || k > 4 || o + 2 + k > lim) return null;
      l = 0; for (let i = 0; i < k; i++) l = l * 256 + buf[o + 2 + i]; h = 2 + k;
    }
    if (o + h + l > lim) return null;
    return { tag, start: o + h, end: o + h + l };
  };
  try {
    const outer = tlvAt(0, buf.length); if (!outer || outer.tag !== 0x30) return false;
    const tbs = tlvAt(outer.start, outer.end); if (!tbs || tbs.tag !== 0x30) return false;
    const kids = []; let o = tbs.start;
    while (o < tbs.end && kids.length < 6) { const t = tlvAt(o, tbs.end); if (!t) break; kids.push(t); o = t.end; }
    const k = kids[0] && kids[0].tag === 0xa0 ? kids.slice(1) : kids;
    if (k.length < 4 || k[0].tag !== 0x02 || k[1].tag !== 0x30 || k[2].tag !== 0x30 || k[3].tag !== 0x30) return false;
    const t0 = tlvAt(k[3].start, k[3].end);
    return !!t0 && (t0.tag === 0x17 || t0.tag === 0x18);
  } catch { return false; }
}

/**
 * A validity time as an ISO string, or null. Parsed from the OpenSSL text form ("Jan  1 00:00:00
 * 2026 GMT") with every field checked, because the two runtime paths both fail on a bad encoding:
 * on Node 20/22 `new Date('Bad time value').toISOString()` throws a RangeError, and `validFromDate`
 * (newer Node) returns an Invalid Date. A date the certificate does not encode is never invented.
 */
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
export function certTime(s) {
  const m = /^([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d{2}):(\d{2}):(\d{2})(?:\.\d+)? (\d{4}) GMT$/.exec(String(s || ''));
  if (!m) return null;
  const mo = MONTHS.indexOf(m[1]); const d = Number(m[2]); const hh = Number(m[3]); const mi = Number(m[4]); const ss = Number(m[5]); const y = Number(m[6]);
  if (mo < 0 || d < 1 || d > 31 || hh > 23 || mi > 59 || ss > 60) return null;
  const t = new Date(Date.UTC(y, mo, d, hh, mi, Math.min(ss, 59)));
  if (Number.isNaN(t.getTime()) || t.getUTCFullYear() !== y || t.getUTCMonth() !== mo || t.getUTCDate() !== d) return null;
  return t.toISOString();
}

/** Text from a certificate, for a log or a document: control characters (C0, C1, line and
 *  paragraph separators, bidi marks, overrides and isolates) and invisible characters (soft hyphen,
 *  combining grapheme joiner, Hangul fillers, zero-width spaces and joiners, word joiner and
 *  invisible operators, BOM, interlinear annotation marks, tag characters) replaced by "?", so a
 *  name cannot hide text or pass for another one ("Goo\u200bgle"); at most `max` UTF-16 units,
 *  never cutting a surrogate pair in half. */
export const NAME_MAX = 200;
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\u3164\ufeff\uffa0\ufff9-\ufffb\u{e0000}-\u{e007f}]/gu;
export function cleanName(s, max = NAME_MAX) {
  const c = String(s ?? '').replace(UNSAFE, '?');
  if (c.length <= max) return c;
  let cut = c.slice(0, max);
  if (/[\ud800-\udbff]$/.test(cut)) cut = cut.slice(0, -1);
  return `${cut}…`;
}
/** The same text for a Markdown table cell or list item: a code span, so nothing in a certificate
 *  name can render as a link, an image, HTML, emphasis, a heading or a mention, with the pipe
 *  escaped so it cannot split the table. */
export function mdName(s) {
  const c = cleanName(s).replace(/`/g, "'").replace(/\|/g, '\\|');
  return c.trim() ? `\`${c}\`` : '_(empty)_';
}

/** Parses one DER certificate. Returns null when it is not one; never throws. */
export function inspect(der) {
  try { return inspectUnsafe(der); } catch { return null; }
}
function inspectUnsafe(der) {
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
    // An empty Name has no text form: node:crypto returns undefined, not ''.
    subject: (x.subject ?? '').replace(/\n/g, ', '),
    issuer: (x.issuer ?? '').replace(/\n/g, ', '),
    validFrom: certTime(x.validFrom),
    validTo: certTime(x.validTo),
  };
}

/**
 * 'ca' for a CA certificate with an ECDSA P-256 key; 'anchor' for a self-signed P-256 certificate
 * that is not marked as a CA (a v1 root, or one with keyUsage keyCertSign but no basicConstraints):
 * nothing in the file says it is not a trust anchor, so it is never called "not affected"; 'leaf'
 * for any other P-256 certificate.
 */
export function classify(info) {
  if (!info || info.keyType !== 'ec' || info.curve !== P256) return null;
  return info.ca ? 'ca' : info.selfSigned ? 'anchor' : 'leaf';
}

export const roleLabel = (info) => (info.ca
  ? (info.selfSigned ? 'CA, self-signed (root)' : 'CA, not self-signed (subordinate or cross-certificate)')
  : (info.selfSigned ? 'not marked as a CA (no basicConstraints cA=TRUE), self-signed: if used as a trust anchor it may be in scope' : 'leaf (not a CA)'));
/** The RDNs of a subject as node:crypto writes it (joined with ", " by inspect), split only on a
 *  separator that is not escaped: in `O=x\, CN=ISRG Root X2, CN=evil.example` the first comma is
 *  part of the O value, so the CN is evil.example, not the name smuggled into O. */
export function rdns(subject) {
  const out = []; let cur = '';
  for (let i = 0; i < subject.length; i++) {
    const ch = subject[i];
    if (ch === '\\' && i + 1 < subject.length) { cur += ch + subject[i + 1]; i++; continue; }
    if (ch === ',' && subject[i + 1] === ' ') { out.push(cur); cur = ''; i++; continue; }
    cur += ch;
  }
  out.push(cur);
  return out;
}
export const shortName = (info) => {
  const cn = rdns(info.subject).find((r) => r.startsWith('CN='));
  return cn ? cn.slice(3) : info.subject || info.fingerprint256.slice(0, 16);
};

/**
 * certs: Map fingerprint -> { info, role, format, locations: [{ file, line, context }] }
 * context is 'repo', 'test' (test path) or 'doc' (documentation file).
 */
export function summarize(certs, stats) {
  const all = [...certs.values()];
  const ca = all.filter((c) => c.role === 'ca');
  const anchor = all.filter((c) => c.role === 'anchor');
  const leaf = all.filter((c) => c.role === 'leaf');
  return { ca, anchor, leaf, stats };
}

const P = CHROME_P256_POLICY;
/** Rows listed per table or list in Markdown; the CBOM always has all of them. */
export const MD_MAX_ROWS = 50;
const esc = (s) => String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const mdFile = (f) => cleanName(f, 300).replace(/`/g, "'").replace(/\|/g, '\\|');
const loc = (l) => `\`${mdFile(l.file)}:${l.line}\`${l.context === 'test' ? ' (test material)' : l.context === 'doc' ? ' (documentation)' : ''}`;
const locs = (c) => `${c.locations.slice(0, 5).map(loc).join(', ')}${c.locations.length > 5 ? `, … ${c.locations.length - 5} more` : ''}`;
const day = (iso) => (iso ? iso.slice(0, 10) : 'unreadable');
const more = (n) => (n > MD_MAX_ROWS ? [`… ${n - MD_MAX_ROWS} more, all listed in the CBOM.`, ''] : []);

export function renderMarkdown(sum, { heading = '##' } = {}) {
  const { ca, leaf, stats } = sum;
  const anchor = sum.anchor || [];
  const L = [];
  L.push(`${heading} Certificates with ECDSA P-256 keys (Chrome Root Program policy)`, '');
  const counts = anchor.length
    ? `${ca.length} CA certificate(s), ${anchor.length} self-signed certificate(s) not marked as a CA, and ${leaf.length} leaf certificate(s) have an ECDSA P-256 key.`
    : `${ca.length} CA certificate(s) and ${leaf.length} leaf certificate(s) have an ECDSA P-256 key.`;
  L.push(`${stats.parsed} X.509 certificate(s) parsed in this repository (${stats.distinct} distinct)${stats.unparsed ? `; ${stats.unparsed} certificate block(s) or .der file(s) could not be parsed and were not checked` : ''}. **${counts}** This is an advisory: it changes no count, badge, baseline or gate.`, '');
  L.push(`What the policy states ([${esc(P.source.author)}, "${esc(P.source.title)}"](${P.source.url}), ${esc(P.source.where)}, posted ${P.source.posted_on}, read ${P.source.read_on}):`, '');
  L.push(`> "${P.quotes.scope}" "${P.quotes.version}" "${P.quotes.covers}" "${P.quotes.any_date}"`, '');
  L.push(`**What this scan cannot know.** ${P.cannot_know}`, '');
  if (ca.length) {
    L.push(`${heading}# CA certificates with a P-256 key`, '');
    L.push('| Certificate | Role | Valid until | SHA-256 fingerprint | Where |', '|---|---|---|---|---|');
    for (const c of ca.slice(0, MD_MAX_ROWS)) L.push(`| ${mdName(c.info.subject)} | ${esc(roleLabel(c.info))} | ${day(c.info.validTo)} | \`${c.info.fingerprint256.slice(0, 16)}…\` | ${locs(c)} |`);
    L.push('', ...more(ca.length));
    L.push(`If one of these is part of a chain your servers present to Chrome, the post asks operators to replace that chain before the date: "${P.quotes.operators}" For CA keys it recommends: "${P.quotes.ca_keys}" It also says: "${P.quotes.own_keys}"`, '');
    L.push(`The date may move: "${P.quotes.may_change}"`, '');
  }
  if (anchor.length) {
    L.push(`${heading}# Self-signed certificates with a P-256 key, not marked as a CA`, '');
    L.push(`These have no basicConstraints cA=TRUE (a v1 certificate, or a certificate that relies on keyUsage alone), so the scan does not call them CAs, and it does not call them "not affected" either: a self-signed certificate can be installed as a trust anchor, and if one of these is used as a root the policy's scope ("${P.quotes.covers}") may cover it.`, '');
    for (const c of anchor.slice(0, MD_MAX_ROWS)) L.push(`- ${mdName(shortName(c.info))}, valid until ${day(c.info.validTo)}: ${locs(c)}`);
    L.push('', ...more(anchor.length));
  }
  if (leaf.length) {
    L.push(`${heading}# Leaf certificates with a P-256 key (informational)`, '');
    L.push(`Not affected by this policy at this time, in the post's words: "${P.quotes.subscriber}" Listed so the inventory is complete, because the post also says the restriction could later extend to subscriber certificates.`, '');
    for (const c of leaf.slice(0, MD_MAX_ROWS)) L.push(`- ${mdName(shortName(c.info))} (${esc(roleLabel(c.info))}), valid until ${day(c.info.validTo)}: ${locs(c)}`);
    L.push('', ...more(leaf.length));
  }
  return L.join('\n') + '\n';
}

const occurrences = (c) => c.locations.map((l) => ({ location: l.file, line: l.line }));

/** One CycloneDX 1.6 cryptographic-asset component (assetType certificate) per distinct P-256 certificate. */
export function cbomComponents(sum) {
  return [...sum.ca, ...(sum.anchor || []), ...sum.leaf].map((c) => ({
    type: 'cryptographic-asset',
    'bom-ref': `crypto/certificate/${c.info.fingerprint256}`,
    name: shortName(c.info),
    cryptoProperties: {
      assetType: 'certificate',
      certificateProperties: {
        subjectName: c.info.subject,
        issuerName: c.info.issuer,
        // A validity the certificate does not encode readably is left out, never invented.
        ...(c.info.validFrom ? { notValidBefore: c.info.validFrom } : {}),
        ...(c.info.validTo ? { notValidAfter: c.info.validTo } : {}),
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
        : c.role === 'anchor'
          ? `${P.source.author}, posted ${P.source.posted_on}: "${P.quotes.scope}" "${P.quotes.covers}" Not marked as a CA, but self-signed: if it is used as a trust anchor it may be in scope.`
          : `${P.source.author}, posted ${P.source.posted_on}: "${P.quotes.subscriber}"` },
      { name: 'fractalai:policy_source', value: P.source.url },
      { name: 'fractalai:policy_read_on', value: P.source.read_on },
      ...(c.role === 'ca' ? [{ name: 'fractalai:policy_enforcement', value: `${P.enforcement.starts} (Chrome ${P.enforcement.chrome_version} and higher, as stated)` }] : []),
      ...(!c.info.validFrom || !c.info.validTo ? [{ name: 'fractalai:validity_unreadable', value: 'node:crypto could not read the validity dates of this certificate; they are omitted, not guessed' }] : []),
      { name: 'fractalai:cannot_know', value: P.cannot_know },
      ...(c.locations.some((l) => l.context !== 'repo') ? [{ name: 'fractalai:locations_context',
        value: c.locations.map((l) => `${l.file}:${l.line}=${l.context}`).join(' ') }] : []),
    ],
  }));
}

export function cbomMetadata(sum) {
  return [{ name: 'fractalai:certificates', value: JSON.stringify({
    parsed: sum.stats.parsed, distinct: sum.stats.distinct, unparsed: sum.stats.unparsed,
    p256_ca: sum.ca.length, ...(sum.anchor && sum.anchor.length ? { p256_self_signed_not_ca: sum.anchor.length } : {}),
    p256_leaf: sum.leaf.length, policy: P.source.url, posted_on: P.source.posted_on, read_on: P.source.read_on,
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
        message: { text: `CA certificate "${cleanName(c.info.subject)}" has an ECDSA P-256 key. The Chrome Root Program states that from ${P.enforcement.starts} Chrome plans to block TLS server certificates chaining to a Chrome Root Store root through a P-256 CA certificate. Whether this certificate is served in such a chain cannot be known from a repository scan.` },
        locations: [{ physicalLocation: { artifactLocation: { uri: l.file, uriBaseId: 'SRCROOT' }, region: { startLine: l.line } } }],
        partialFingerprints: { pqcCertificate: crypto.createHash('sha256').update(`${RULE_CA} ${l.file} ${c.info.fingerprint256}`).digest('hex').slice(0, 32) },
      });
    }
  }
  return results;
}

export function logLines(sum) {
  const anchor = sum.anchor || [];
  const L = [`  Certificates: ${sum.stats.parsed} parsed${sum.stats.unparsed ? `, ${sum.stats.unparsed} unparseable` : ''}; ${sum.ca.length} CA${anchor.length ? `, ${anchor.length} self-signed not marked as a CA` : ''} and ${sum.leaf.length} leaf certificate(s) with an ECDSA P-256 key (advisory, changes no count).`];
  // Names and paths come from the scanned repository: control characters are replaced, so a
  // certificate cannot forge a workflow command, an ANSI colour or a line of this log.
  const shown = sum.ca.slice(0, MD_MAX_ROWS);
  for (const c of shown) L.push(`      CA ${cleanName(c.info.subject)} — ${c.locations.slice(0, 3).map((l) => `${cleanName(l.file, 300)}:${l.line}`).join(', ')}`);
  if (sum.ca.length > shown.length) L.push(`      … ${sum.ca.length - shown.length} more CA certificate(s), all listed in the CBOM`);
  if (anchor.length) L.push(`      ${anchor.length} self-signed P-256 certificate(s) are not marked as a CA; if one is used as a trust anchor it may be in scope.`);
  if (sum.ca.length) L.push(`      ${P.source.author} (${P.source.posted_on}) plans to block chains through P-256 CA keys from ${P.enforcement.starts}; whether these are served to Chrome is not knowable from the repository.`);
  return L;
}
