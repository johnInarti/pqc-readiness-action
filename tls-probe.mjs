/**
 * Sondeo TLS opcional (v1.7): `tls-endpoints`.
 *
 * Para cada host:port que el USUARIO lista (y solo esos: no se resuelve, no se sigue ninguna
 * redireccion, no se prueba ningun otro host ni puerto) abre UNA conexion TLS de solo lectura y
 * anota lo que el servidor negocio:
 *   - version de TLS y suite de cifrado;
 *   - grupo de intercambio de claves, clasificado como hibrido post-cuantico (X25519MLKEM768,
 *     SecP256r1MLKEM768, SecP384r1MLKEM1024), ML-KEM puro, pre-estandar (X25519Kyber768Draft00) o
 *     clasico (X25519, P-256, ffdhe…);
 *   - algoritmo de firma del certificado hoja, tipo de clave publica y caducidad.
 *
 * Limitacion honesta, medida y documentada: el grupo depende de lo que OFRECE el cliente. Node con
 * OpenSSL 3.0 (Node 20) no puede ofrecer grupos ML-KEM, y Node 22/24 los ofrece pero
 * `getEphemeralKeyInfo()` devuelve `{}` para un grupo hibrido (Node 26 si lo nombra). Por eso:
 *   1. Node intenta ofrecer primero los grupos hibridos; si su OpenSSL no los conoce, lo anota.
 *   2. Si Node no puede nombrar el grupo, o no pudo ofrecer PQ, se usa `openssl s_client -groups`
 *      cuando hay un `openssl` en el PATH, y se lee «Negotiated TLS1.3 group» / «Server Temp Key».
 *   3. Si nada sirve, el grupo queda «undetermined» con el motivo. Nunca se informa «classical»
 *      de un servidor cuando el cliente no pudo ofrecerle un grupo post-cuantico: se dice que el
 *      resultado no prueba nada sobre su soporte PQ.
 *
 * Es informativo: no suma a `findings`, ni a la insignia, ni a la linea base, ni a ninguna puerta.
 * Un host inalcanzable no rompe el escaneo: queda en el CBOM con su error.
 */
import tls from 'node:tls';
import net from 'node:net';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';

export const MAX_ENDPOINTS = 32;
export const DEFAULT_TIMEOUT_MS = 10000;

/** Grupos ofrecidos, en orden de preferencia: hibridos PQ primero, luego clasicos. */
export const PQ_GROUPS = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'];
export const CLASSICAL_GROUPS = ['X25519', 'P-256', 'P-384'];

const clean = (s) => String(s ?? '').replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');

/**
 * `host:port` separados por coma, espacio o salto de linea. IPv6 entre corchetes. Lanza con un
 * mensaje claro ante cualquier entrada mal formada: un sondeo a un destino que no es el que el
 * usuario quiso escribir no se adivina.
 */
export function parseEndpoints(raw) {
  const items = String(raw || '').split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  if (items.length > MAX_ENDPOINTS) throw new Error(`at most ${MAX_ENDPOINTS} tls-endpoints, got ${items.length}`);
  const out = [];
  const seen = new Set();
  for (const it of items) {
    const m = it.match(/^(?:\[([0-9A-Fa-f:.]+)\]|([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)):([0-9]{1,5})$/);
    if (!m) throw new Error(`tls-endpoints entry is not host:port: ${clean(it).slice(0, 80)}`);
    const host = m[1] || m[2];
    const port = Number(m[3]);
    if (port < 1 || port > 65535) throw new Error(`tls-endpoints port out of range: ${clean(it).slice(0, 80)}`);
    if (m[1] && net.isIP(host) !== 6) throw new Error(`tls-endpoints bracketed host is not IPv6: ${clean(it).slice(0, 80)}`);
    if (!m[1] && /\.\./.test(host)) throw new Error(`tls-endpoints host is malformed: ${clean(it).slice(0, 80)}`);
    const key = `${host.toLowerCase()}:${port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ host, port, label: m[1] ? `[${host}]:${port}` : `${host}:${port}` });
  }
  return out;
}

/** Clase de un grupo de intercambio de claves por su nombre (OpenSSL / IANA). */
export function classifyGroup(name) {
  if (!name) return 'undetermined';
  const n = String(name).trim();
  if (/^(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X448MLKEM1024|curveSM2MLKEM768)$/i.test(n)) return 'hybrid-pq';
  if (/^(?:ML-?KEM-?(?:512|768|1024))$/i.test(n)) return 'pq';
  if (/kyber/i.test(n)) return 'pre-standard';
  if (/^(?:X25519|X448|P-?(?:256|384|521)|prime256v1|secp(?:256|384|521)r1|secp256k1|brainpool\w+|ffdhe\d+|DH)$/i.test(n)) return 'classical';
  return 'unknown';
}
const GROUP_ALIASES = { prime256v1: 'P-256', secp256r1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521' };
const canonGroup = (g) => (g ? GROUP_ALIASES[String(g).toLowerCase()] || String(g) : null);

export const CLASS_LABEL = {
  'hybrid-pq': 'hybrid post-quantum (ML-KEM + classical)',
  pq: 'post-quantum (ML-KEM)',
  'pre-standard': 'pre-standard Kyber draft group, migrate to X25519MLKEM768',
  classical: 'classical only (quantum-vulnerable key exchange: harvest now, decrypt later)',
  unknown: 'unrecognised group name',
  undetermined: 'undetermined',
};

/** Firma del certificado: OID -> nombre. Solo los que se reconocen; el resto se informa por OID. */
const SIG_OIDS = {
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption', '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption', '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
};
const PQ_SIG = /^(?:ML-DSA|SLH-DSA)/;

/** OID del signatureAlgorithm externo de un certificado DER (Node < 23 no lo expone). */
export function sigAlgOid(der) {
  try {
    let p = 0;
    const readLen = () => {
      let l = der[p++];
      if (l & 0x80) { const n = l & 0x7f; l = 0; for (let i = 0; i < n; i++) l = (l << 8) | der[p++]; }
      return l;
    };
    if (der[p++] !== 0x30) return null; readLen();           // Certificate
    if (der[p++] !== 0x30) return null; { const tl = readLen(); p += tl; } // tbsCertificate (saltado)
    if (der[p++] !== 0x30) return null; readLen();           // signatureAlgorithm
    if (der[p++] !== 0x06) return null;
    const l = readLen();
    const b = der.subarray(p, p + l);
    const parts = [Math.floor(b[0] / 40), b[0] % 40];
    let v = 0;
    for (let i = 1; i < b.length; i++) { v = (v * 128) + (b[i] & 0x7f); if (!(b[i] & 0x80)) { parts.push(v); v = 0; } }
    return parts.join('.');
  } catch { return null; }
}

/** Lo que el escaneo necesita de un certificado hoja. Nunca lanza. */
export function certInfo(der, now = Date.now()) {
  try {
    const x = new crypto.X509Certificate(der);
    const oid = x.signatureAlgorithmOid || sigAlgOid(der);
    const sigName = x.signatureAlgorithm || SIG_OIDS[oid] || null;
    let keyType = 'unknown'; let curve = null; let bits = null;
    try {
      const d = x.publicKey.asymmetricKeyDetails || {};
      keyType = x.publicKey.asymmetricKeyType || 'unknown';
      curve = d.namedCurve || null;
      bits = d.modulusLength || null;
    } catch { /* tipo de clave que node:crypto no carga: unknown, nunca adivinado */ }
    const notAfter = x.validToDate ? x.validToDate.toISOString() : new Date(x.validTo).toISOString();
    const notBefore = x.validFromDate ? x.validFromDate.toISOString() : new Date(x.validFrom).toISOString();
    const days = Math.floor((Date.parse(notAfter) - now) / 86400000);
    const keyLabel = keyType === 'rsa' ? `RSA ${bits || '?'}` : keyType === 'ec' ? `ECDSA ${curve || '?'}` : keyType;
    const keyPq = /^ml-dsa|^slh-dsa/i.test(keyType);
    return {
      subject: clean((x.subject ?? '').replace(/\n/g, ', ')).slice(0, 300),
      issuer: clean((x.issuer ?? '').replace(/\n/g, ', ')).slice(0, 300),
      fingerprint256: x.fingerprint256.replace(/:/g, '').toLowerCase(),
      sigAlg: sigName || (oid ? `OID ${oid}` : 'unknown'), sigAlgOid: oid || null,
      sigQuantumVulnerable: sigName ? !PQ_SIG.test(sigName) : null,
      keyType, curve, bits, keyLabel, keyQuantumVulnerable: keyType === 'unknown' ? null : !keyPq,
      notBefore, notAfter, daysToExpiry: days, expired: days < 0,
    };
  } catch { return null; }
}

/** ¿Puede el OpenSSL de este Node ofrecer los grupos PQ? Se comprueba, no se supone. */
export function nodePqGroups() {
  try { tls.createSecureContext({ ecdhCurve: PQ_GROUPS.join(':') }); return PQ_GROUPS.slice(); } catch { /* sigue */ }
  const ok = [];
  for (const g of PQ_GROUPS) { try { tls.createSecureContext({ ecdhCurve: g }); ok.push(g); } catch { /* no soportado */ } }
  return ok;
}

function nodeProbe(ep, { timeoutMs, pqGroups }) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (r) => { if (done) return; done = true; try { sock.destroy(); } catch { /* */ } resolve(r); };
    const groups = [...pqGroups, ...CLASSICAL_GROUPS].join(':');
    const opts = { host: ep.host, port: ep.port, rejectUnauthorized: false, ecdhCurve: groups, timeout: timeoutMs };
    if (!net.isIP(ep.host)) opts.servername = ep.host;
    const sock = tls.connect(opts, () => {
      let eph = {};
      try { eph = sock.getEphemeralKeyInfo() || {}; } catch { eph = {}; }
      let der = null;
      try { const c = sock.getPeerCertificate(false); if (c && c.raw) der = c.raw; } catch { /* */ }
      const cipher = sock.getCipher() || {};
      let authorized = sock.authorized;
      finish({ ok: true, protocol: sock.getProtocol(), cipher: cipher.standardName || cipher.name || null,
        group: eph.name ? canonGroup(eph.name) : null, der, authorized, authError: sock.authorizationError ? String(sock.authorizationError) : null });
    });
    sock.setTimeout(timeoutMs, () => finish({ ok: false, error: `timeout after ${timeoutMs} ms` }));
    sock.on('error', (e) => finish({ ok: false, error: clean(e.code || e.message).slice(0, 200) }));
    setTimeout(() => finish({ ok: false, error: `timeout after ${timeoutMs} ms` }), timeoutMs + 500).unref();
  });
}

/** `openssl s_client` con -groups; null si no hay openssl o no sirve. Nunca lanza. */
function opensslProbe(ep, { timeoutMs, opensslBin = 'openssl' }) {
  const run = (groups) => new Promise((resolve) => {
    const args = ['s_client', '-connect', `${net.isIP(ep.host) === 6 ? `[${ep.host}]` : ep.host}:${ep.port}`, '-groups', groups];
    if (!net.isIP(ep.host)) args.push('-servername', ep.host);
    let out = '';
    let child;
    try { child = spawn(opensslBin, args, { stdio: ['pipe', 'pipe', 'pipe'] }); } catch { resolve(null); return; }
    const t = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* */ } }, timeoutMs);
    child.stdout.on('data', (d) => { if (out.length < 200000) out += d; });
    child.stderr.on('data', (d) => { if (out.length < 200000) out += d; });
    child.on('error', () => { clearTimeout(t); resolve(null); });
    child.on('close', (code) => { clearTimeout(t); resolve({ code, out }); });
    try { child.stdin.end(); } catch { /* */ }
  });
  return (async () => {
    let r = await run([...PQ_GROUPS, ...CLASSICAL_GROUPS].join(':'));
    if (!r) return null;
    let offeredPq = true;
    // Un openssl sin ML-KEM rechaza la lista entera: se reintenta con los clasicos y se anota.
    if (/(?:Error with command|Call to SSL_CONF_cmd|unknown group|Invalid group|Failed to set groups)/i.test(r.out)) {
      offeredPq = false;
      r = await run(CLASSICAL_GROUPS.join(':'));
      if (!r) return null;
    }
    const g = r.out.match(/Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)/) || r.out.match(/(?:Server|Peer) Temp Key:\s*([A-Za-z0-9_-]+)/);
    const ver = r.out.match(/OpenSSL\s+([0-9.]+)/);
    if (!g) return { group: null, offeredPq, version: ver ? ver[1] : null };
    let group = g[1];
    if (/^ECDH$/i.test(group)) { const c = r.out.match(/Temp Key:\s*ECDH,\s*([A-Za-z0-9-]+)/); group = c ? c[1] : null; }
    return { group: canonGroup(group), offeredPq, version: ver ? ver[1] : null };
  })();
}

/**
 * Sondea los endpoints en serie (son pocos y asi el orden del CBOM es estable). Devuelve una fila
 * por endpoint, con o sin error.
 */
export async function probeAll(endpoints, { timeoutMs = DEFAULT_TIMEOUT_MS, useOpenssl = true, opensslBin = 'openssl', now = Date.now() } = {}) {
  const pqGroups = nodePqGroups();
  const rows = [];
  for (const ep of endpoints) {
    const n = await nodeProbe(ep, { timeoutMs, pqGroups });
    if (!n.ok) { rows.push({ endpoint: ep.label, ok: false, error: n.error }); continue; }
    let group = n.group;
    let source = group ? 'node' : null;
    let offeredPq = pqGroups.length > 0;
    const notes = [];
    if (!pqGroups.length) notes.push(`this Node (${process.version}, OpenSSL ${process.versions.openssl}) cannot offer ML-KEM groups`);
    if (!group) notes.push(`this Node (${process.version}) does not report the negotiated group`);
    // Node no nombro el grupo, o no pudo ofrecer PQ: openssl s_client, si esta.
    if ((!group || !offeredPq) && useOpenssl) {
      const o = await opensslProbe(ep, { timeoutMs, opensslBin });
      if (o && o.group && (o.offeredPq || !group)) {
        group = o.group; source = `openssl s_client${o.version ? ` ${o.version}` : ''}`; offeredPq = o.offeredPq;
        if (!o.offeredPq) notes.push('openssl on this runner cannot offer ML-KEM groups either');
      } else if (!o) notes.push('openssl s_client is not available');
      else if (!o.offeredPq) notes.push('openssl on this runner cannot offer ML-KEM groups either');
    }
    let cls = classifyGroup(group);
    // Clasico porque el cliente no ofrecio PQ no dice nada del servidor: no se afirma.
    if (cls === 'classical' && !offeredPq) {
      notes.push('the client offered no post-quantum group, so a classical result says nothing about the server\'s PQ support; to see what the server picks, run on Node 26+ (offers and names ML-KEM groups) or put OpenSSL 3.5+ on the PATH');
      cls = 'undetermined';
    }
    if (!group) cls = 'undetermined';
    rows.push({ endpoint: ep.label, ok: true, protocol: n.protocol, cipher: n.cipher, group, groupClass: cls,
      groupSource: source || 'unavailable', clientOfferedPq: offeredPq, notes,
      certificate: n.der ? certInfo(n.der, now) : null,
      chainVerified: n.authorized === true, chainError: n.authError });
  }
  return rows;
}

const prop = (name, value) => ({ name, value: String(value) });

/** Componentes CycloneDX 1.6: un activo `protocol` por endpoint y un `certificate` por hoja. */
export function cbomComponents(rows) {
  const comps = [];
  const certSeen = new Set();
  for (const r of rows) {
    comps.push({
      type: 'cryptographic-asset',
      'bom-ref': `crypto/tls-endpoint/${r.endpoint}`,
      name: `TLS ${r.endpoint}`,
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'tls',
          ...(r.ok && r.protocol ? { version: r.protocol.replace(/^TLSv/, '') } : {}),
          ...(r.ok && r.cipher ? { cipherSuites: [{ name: r.cipher }] } : {}),
        },
      },
      properties: [
        prop('fractalai:status', 'informational'),
        prop('fractalai:counts_toward_findings', 'false'),
        prop('fractalai:tls_endpoint', r.endpoint),
        ...(r.ok ? [
          prop('fractalai:tls_version', r.protocol || 'unknown'),
          prop('fractalai:tls_group', r.group || 'undetermined'),
          prop('fractalai:tls_group_class', r.groupClass),
          prop('fractalai:tls_group_source', r.groupSource),
          prop('fractalai:tls_client_offered_pq', r.clientOfferedPq),
          prop('fractalai:quantum_vulnerable', r.groupClass === 'classical' ? 'true' : r.groupClass === 'undetermined' || r.groupClass === 'unknown' ? 'unknown' : 'false'),
          ...(r.notes.length ? [prop('fractalai:tls_notes', r.notes.join('; '))] : []),
          ...(r.certificate ? [prop('fractalai:certificate_ref', `crypto/tls-certificate/${r.certificate.fingerprint256}`)] : []),
        ] : [prop('fractalai:tls_error', r.error)]),
      ],
    });
    const c = r.ok && r.certificate;
    if (!c || certSeen.has(c.fingerprint256)) continue;
    certSeen.add(c.fingerprint256);
    comps.push({
      type: 'cryptographic-asset',
      'bom-ref': `crypto/tls-certificate/${c.fingerprint256}`,
      name: `TLS certificate of ${r.endpoint}`,
      cryptoProperties: {
        assetType: 'certificate',
        certificateProperties: {
          subjectName: c.subject, issuerName: c.issuer, notValidBefore: c.notBefore, notValidAfter: c.notAfter,
          certificateFormat: 'X.509',
        },
      },
      properties: [
        prop('fractalai:status', 'informational'),
        prop('fractalai:counts_toward_findings', 'false'),
        prop('fractalai:tls_endpoint', r.endpoint),
        prop('fractalai:signature_algorithm', c.sigAlg),
        ...(c.sigAlgOid ? [prop('fractalai:signature_algorithm_oid', c.sigAlgOid)] : []),
        prop('fractalai:public_key', c.keyLabel),
        prop('fractalai:quantum_vulnerable', c.keyQuantumVulnerable === null ? 'unknown' : c.keyQuantumVulnerable),
        prop('fractalai:days_to_expiry', c.daysToExpiry),
        prop('fractalai:sha256_fingerprint', c.fingerprint256),
        prop('fractalai:chain_verified', r.chainVerified ? 'true' : `false${r.chainError ? ` (${clean(r.chainError).slice(0, 120)})` : ''}`),
      ],
    });
  }
  return comps;
}

export function cbomMetadata(rows) {
  const by = (k) => rows.filter((r) => r.ok && r.groupClass === k).length;
  return [prop('fractalai:tls_probe', JSON.stringify({
    endpoints: rows.length, unreachable: rows.filter((r) => !r.ok).length,
    hybrid_pq: by('hybrid-pq'), pq: by('pq'), pre_standard: by('pre-standard'), classical: by('classical'),
    undetermined: by('undetermined') + by('unknown'),
    note: 'Read-only handshake to the endpoints listed in tls-endpoints only. Informational: changes no finding, badge, baseline or gate.',
  }))];
}

const md = (s) => clean(s).replace(/([\\`*_[\]<>|#])/g, '\\$1');

export function renderMarkdown(rows, { heading = '##' } = {}) {
  const L = [`${heading} TLS endpoints (probe, informational)`, ''];
  L.push('One read-only TLS handshake per endpoint listed in `tls-endpoints`, and no other host. It changes no count, badge, baseline or gate.', '');
  L.push('| Endpoint | TLS | Key exchange group | Class | Certificate signature | Certificate key | Expires |', '|---|---|---|---|---|---|---|');
  for (const r of rows) {
    if (!r.ok) { L.push(`| ${md(r.endpoint)} | unreachable: ${md(r.error)} | | | | | |`); continue; }
    const c = r.certificate;
    L.push(`| ${md(r.endpoint)} | ${md(r.protocol)} | ${md(r.group || 'undetermined')} (${md(r.groupSource)}) | ${md(CLASS_LABEL[r.groupClass] || r.groupClass)} | ${c ? md(c.sigAlg) : ''} | ${c ? md(c.keyLabel) : ''} | ${c ? `${c.notAfter.slice(0, 10)} (${c.expired ? 'EXPIRED' : `${c.daysToExpiry} days`})` : ''} |`);
  }
  const notes = rows.filter((r) => r.ok && r.notes.length);
  if (notes.length) { L.push(''); for (const r of notes) L.push(`- ${md(r.endpoint)}: ${md(r.notes.join('; '))}`); }
  L.push('');
  return L.join('\n');
}

export function logLines(rows) {
  const out = ['  TLS endpoints (informational, changes no count):'];
  for (const r of rows) {
    if (!r.ok) { out.push(`    ${clean(r.endpoint)}: unreachable (${clean(r.error)})`); continue; }
    const c = r.certificate;
    out.push(`    ${clean(r.endpoint)}: ${clean(r.protocol)}, group ${clean(r.group || 'undetermined')} [${r.groupClass}] via ${clean(r.groupSource)}`
      + (c ? `; cert ${clean(c.sigAlg)}, key ${clean(c.keyLabel)}, expires ${c.notAfter.slice(0, 10)}${c.expired ? ' (EXPIRED)' : ''}` : ''));
    for (const n of r.notes) out.push(`      note: ${clean(n)}`);
  }
  return out;
}
