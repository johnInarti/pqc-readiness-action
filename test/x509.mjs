/**
 * Minimal X.509 v3 certificate builder for the test suite, with node:crypto only.
 *
 * Exists so the suite never commits certificate material: every certificate the tests scan is
 * generated at test time from a fresh key, with a made-up name (CN=pqc-test ...), and signed by a
 * test key. Nothing here is, or chains to, a real CA. It runs the same on Linux, macOS and Windows,
 * where `openssl` may not be on the PATH.
 *
 * Only what the scanner reads is encoded: version, serial, signature algorithm, issuer, validity,
 * subject, subjectPublicKeyInfo and, optionally, basicConstraints.
 */
import crypto from 'node:crypto';

const len = (n) => {
  if (n < 0x80) return Buffer.from([n]);
  const b = []; while (n) { b.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | b.length, ...b]);
};
const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), len(body.length), body]);
const seq = (...xs) => tlv(0x30, Buffer.concat(xs));
const set = (...xs) => tlv(0x31, Buffer.concat(xs));
const int = (n) => { let h = n.toString(16); if (h.length % 2) h = `0${h}`; let b = Buffer.from(h, 'hex'); if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return tlv(0x02, b); };
const oid = (s) => {
  const p = s.split('.').map(Number);
  const out = [40 * p[0] + p[1]];
  for (const v of p.slice(2)) { const enc = [v & 0x7f]; let x = v >> 7; while (x) { enc.unshift(0x80 | (x & 0x7f)); x >>= 7; } out.push(...enc); }
  return tlv(0x06, Buffer.from(out));
};
const utf8 = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
const utc = (d) => tlv(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));
const bool = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0]));
const octet = (b) => tlv(0x04, b);
const bits = (b) => tlv(0x03, Buffer.concat([Buffer.from([0]), b]));
const explicit = (n, body) => tlv(0xa0 + n, body);
const name = (cn) => seq(set(seq(oid('2.5.4.3'), utf8(cn))));

const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'));
const RSA_SHA256 = seq(oid('1.2.840.113549.1.1.11'), Buffer.from([0x05, 0x00]));

/** A key pair: { type: 'ec', curve: 'P-256' | 'P-384' } or { type: 'rsa', bits: 3072 }. */
export function keyPair(spec) {
  if (spec.type === 'rsa') return crypto.generateKeyPairSync('rsa', { modulusLength: spec.bits || 2048 });
  return crypto.generateKeyPairSync('ec', { namedCurve: spec.curve });
}

/** A Name with one CN (any string, so a test can put hostile text in it), or the empty Name. */
export const nameOf = (cn) => (cn === '' ? seq() : name(cn));
/** A Name with one RDN per [oid, value] pair, in order (to put hostile text in any attribute). */
export const nameOfRdns = (pairs) => seq(...pairs.map(([o, v]) => set(seq(oid(o), utf8(v)))));
/** A UTCTime with arbitrary content, to encode a date that does not exist. */
export const rawUtc = (s) => tlv(0x17, Buffer.from(s, 'ascii'));
/** keyUsage (critical) with keyCertSign and cRLSign only. */
export const KU_CERTSIGN = seq(oid('2.5.29.15'), bool(true), octet(tlv(0x03, Buffer.from([1, 6]))));
export { seq, oid };

/**
 * Returns the DER of a certificate for `subjectKey`, issued (signed) by `issuerKey` under the
 * name `issuerCN`. With `ca: true` it carries basicConstraints cA=TRUE; with `ca: false` it
 * carries basicConstraints with cA absent (FALSE); with `ca: null` it has no extensions.
 */
export function makeCert({ subjectCN, subjectKey, issuerCN = subjectCN, issuerKey = subjectKey, ca = false, serial = 1,
  notBefore = new Date('2026-01-01T00:00:00Z'), notAfter = new Date('2036-01-01T00:00:00Z'),
  subjectName = null, issuerName = null, validity = null, v1 = false, extraExts = [] }) {
  const isEc = issuerKey.privateKey.asymmetricKeyType === 'ec';
  const sigAlg = isEc ? ECDSA_SHA256 : RSA_SHA256;
  const spki = subjectKey.publicKey.export({ type: 'spki', format: 'der' });
  // subjectName / issuerName: a raw DER Name; validity: a raw DER Validity; v1: no version, no extensions.
  const extList = [...(ca === null ? [] : [seq(oid('2.5.29.19'), bool(true), octet(ca ? seq(bool(true)) : seq()))]), ...extraExts];
  const exts = extList.length && !v1 ? [explicit(3, seq(...extList))] : [];
  const tbs = seq(...(v1 ? [] : [explicit(0, int(2))]), int(serial), sigAlg, issuerName || name(issuerCN),
    validity || seq(utc(notBefore), utc(notAfter)), subjectName || name(subjectCN), spki, ...exts);
  const sig = crypto.sign('sha256', tbs, issuerKey.privateKey);
  return seq(tbs, sigAlg, bits(sig));
}

export const toPem = (der) => `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
