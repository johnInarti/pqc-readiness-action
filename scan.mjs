#!/usr/bin/env node
/**
 * PQC Readiness Scan — finds quantum-vulnerable cryptography in a repository and emits a
 * CycloneDX CBOM (Cryptographic Bill of Materials, ECMA-424).
 *
 * Why this exists: NIST IR 8547 deprecates RSA, ECDSA, ECDH, DH and DSA after 2030 and disallows
 * them after 2035. Before anyone can migrate, they need to know where those algorithms actually
 * live in their stack. That inventory is the first deliverable of every migration, and almost
 * nobody has it.
 *
 * What this is, honestly:
 *   - A STATIC scan of manifests and source for known quantum-vulnerable primitives.
 *   - It runs entirely in your runner. Nothing is uploaded. No account, no key, no payment.
 *
 * What this is NOT:
 *   - Not a proof of absence: a static scan misses dynamic loading, vendored binaries,
 *     hardware modules and anything behind an abstraction it does not recognise.
 *   - Not a compliance certification. It is evidence to start from, not a clean bill of health.
 *
 * Optional: `seal: true` asks FractalAI to sign the CBOM with ML-DSA-65 (FIPS 204) so a third
 * party can verify the inventory was produced at a given time and not edited afterwards. That
 * costs USDC over x402 and is strictly optional — the scan and the CBOM are free forever.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const arg = (n, d) => {
  const f = process.argv.find((a) => a.startsWith(`--${n}=`));
  const v = f ? f.slice(n.length + 3) : undefined;
  // Un `--output=` presente pero vacío NO debe ganarle al valor por defecto: antes devolvía la
  // cadena vacía y el pase moría con ENOENT después de haber hecho todo el trabajo.
  return v === undefined || v === '' ? d : v;
};
/** La acción pasa las entradas por el entorno. argv queda para uso local desde la terminal. */
const input = (envName, argName, d) => {
  const e = process.env[envName];
  return e === undefined || e === '' ? arg(argName, d) : e;
};

const ROOT = path.resolve(input('PQC_PATH', 'path', '.'));
const OUT_RAW = input('PQC_OUTPUT', 'output', 'cbom.json');
const FAIL = input('PQC_FAIL_ON_FINDINGS', 'fail-on-findings', 'false') === 'true';
const SEAL = input('PQC_SEAL', 'seal', 'false') === 'true';
const SARIF_RAW = input('PQC_SARIF', 'sarif', '');
const REPORT_RAW = input('PQC_REPORT', 'report', '');
const BADGE_RAW = input('PQC_BADGE', 'badge', '');
const BASELINE_RAW = input('PQC_BASELINE', 'baseline', '');
const FAIL_ON_INCREASE = input('PQC_FAIL_ON_INCREASE', 'fail-on-increase', 'false') === 'true';
const WRITE_BASELINE = input('PQC_WRITE_BASELINE', 'write-baseline', 'false') === 'true';
/**
 * Perfiles nacionales (v1.4.0). Vacio = comportamiento de v1.3.0 intacto: el modulo de perfiles ni
 * siquiera se importa, y la bateria compara byte a byte contra salidas congeladas de v1.3.0.
 */
const PROFILE_RAW = input('PQC_PROFILE', 'profile', '');
let PROFILES = null;   // { mod, list }
if (PROFILE_RAW.trim()) {
  const mod = await import('./profiles.mjs');
  try {
    const ids = mod.parseProfileList(PROFILE_RAW);
    if (!ids.length) throw new Error('no profile id given');
    PROFILES = { mod, list: mod.loadProfiles(ids) };
  } catch (e) {
    console.error(`  profile: ${String(e.message).replace(/[\u0000-\u001f\u007f-\u009f]/g, '?')}`);
    process.exit(2);
  }
}
/**
 * Calendario de retirada y mapa de avisos (v1.5.0). Igual que los perfiles: vacio = salida de
 * v1.4.0 intacta, los modulos ni siquiera se importan. Las fechas viven en
 * calendar/deprecation-calendar.json (con cita) y los «anos restantes» se calculan desde la fecha
 * del escaneo, o desde calendar-as-of para poder reproducir un informe.
 */
const CALENDAR_ON = input('PQC_CALENDAR', 'calendar', 'false') === 'true';
const CALENDAR_AS_OF_RAW = input('PQC_CALENDAR_AS_OF', 'calendar-as-of', '');
const ADVISORY_RAW = input('PQC_ADVISORY', 'advisory', '');
let CALENDAR = null;   // { mod, cal }
let ADVISORIES = null; // { mod, list }
const cleanErr = (e) => String(e.message).replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');
if (CALENDAR_ON) {
  const mod = await import('./calendar.mjs');
  try {
    CALENDAR = { mod, cal: mod.loadCalendar() };
    if (CALENDAR_AS_OF_RAW.trim()) mod.parseAsOf(CALENDAR_AS_OF_RAW, '');
  } catch (e) { console.error(`  calendar: ${cleanErr(e)}`); process.exit(2); }
} else if (CALENDAR_AS_OF_RAW.trim()) {
  console.error('  calendar-as-of was given but calendar is not true; refusing to ignore it silently.');
  process.exit(2);
}
if (ADVISORY_RAW.trim()) {
  const mod = await import('./advisories.mjs');
  try { ADVISORIES = { mod, list: mod.loadAdvisories(ADVISORY_RAW) }; } catch (e) { console.error(`  advisory: ${cleanErr(e)}`); process.exit(2); }
}
/**
 * Evidence CBOM (opt-in). A SECOND CycloneDX 1.6 file in which every component says how it is known:
 * detected by this scan, declared by a vendor (attestation, from `declarations`) or verified on a
 * device (from `verifications`). Deterministic: no timestamp and no serialNumber unless
 * `evidence-timestamp: true`. Empty `evidence-cbom` = no module imported, every output as in v1.6.0.
 * The companion inputs are refused without it, like calendar-as-of without calendar: silently
 * ignoring a declarations file would let someone believe their vendor claims were recorded.
 */
const EVIDENCE_RAW = input('PQC_EVIDENCE_CBOM', 'evidence-cbom', '');
const DECLARATIONS_RAW = input('PQC_DECLARATIONS', 'declarations', '');
const VERIFICATIONS_RAW = input('PQC_VERIFICATIONS', 'verifications', '');
const EVIDENCE_TS_RAW = input('PQC_EVIDENCE_TIMESTAMP', 'evidence-timestamp', 'false');
let EVIDENCE = null;   // { mod, declarations, verifications, timestamp, inputs }
if (EVIDENCE_RAW.trim()) {
  if (EVIDENCE_TS_RAW !== 'true' && EVIDENCE_TS_RAW !== 'false') {
    console.error('  evidence-timestamp: must be true or false.');
    process.exit(2);
  }
  EVIDENCE = { mod: await import('./evidence.mjs'), declarations: [], verifications: [], timestamp: EVIDENCE_TS_RAW === 'true', inputs: new Set() };
} else if (DECLARATIONS_RAW.trim() || VERIFICATIONS_RAW.trim() || EVIDENCE_TS_RAW === 'true') {
  console.error('  declarations, verifications and evidence-timestamp only apply with evidence-cbom; refusing to ignore them silently.');
  process.exit(2);
}
/** Los perfiles y el mapa de avisos usan la misma deteccion de conjuntos de parametros e hibridos. */
let SUBJECT_DETECT = PROFILES ? PROFILES.mod : null;
if (!SUBJECT_DETECT && ADVISORIES) SUBJECT_DETECT = await import('./profiles.mjs');
/**
 * Destino del sellado. La variable de entorno existe para poder probar contra un servidor local,
 * pero en Actions el `env` de un workflow o de un workflow reutilizable que no controlas se hereda
 * hacia abajo: sin restringirla, alguien podía redirigir el sellado a otro host, en texto claro, y
 * el log no lo decía. Ahora solo se acepta https y SIEMPRE se imprime el destino antes de enviar.
 */
/** Una sola fuente de verdad: el CBOM y el SARIF deben declarar la MISMA version. */
const TOOL_VERSION = '1.9.0';

const DEFAULT_API = 'https://fractalai.net.co';
let API = DEFAULT_API;
let API_OVERRIDDEN = false;
if (process.env.FRACTALAI_BASE_URL) {
  try {
    const u = new URL(process.env.FRACTALAI_BASE_URL);
    const localhost = u.hostname === '127.0.0.1' || u.hostname === 'localhost';
    if (u.protocol !== 'https:' && !localhost) {
      console.error('  FRACTALAI_BASE_URL must use https.');
      process.exit(2);
    }
    API = u.origin;
    API_OVERRIDDEN = API !== DEFAULT_API;
  } catch {
    console.error('  FRACTALAI_BASE_URL is not a valid URL.');
    process.exit(2);
  }
}

/**
 * La ruta de salida es la única que escribimos, así que se valida como tal. Sin esto era una
 * primitiva de escritura arbitraria: `../..` salía del espacio de trabajo, una ruta absoluta
 * pisaba cualquier archivo, un enlace simbólico machacaba su destino, y un salto de línea dentro
 * del valor inyectaba variables falsas en $GITHUB_OUTPUT.
 */
function safeOutPath(raw) {
  if (/[\r\n\0]/.test(raw)) {
    console.error('  output: no puede contener saltos de línea ni bytes nulos.');
    process.exit(2);
  }
  // La base del confinamiento es el directorio de trabajo. Cuando ese directorio está DENTRO del
  // espacio de trabajo de Actions se usa el espacio completo, para que `output: ../informes/x.json`
  // siga siendo legítimo dentro del checkout. Lo que no se puede hacer es imponer GITHUB_WORKSPACE
  // a ciegas: un proceso que corre fuera de él (la propia batería de pruebas, o cualquier paso con
  // working-directory propio) vería rechazada toda escritura legítima.
  const cwd = process.cwd();
  const ws = process.env.GITHUB_WORKSPACE ? path.resolve(process.env.GITHUB_WORKSPACE) : null;
  const inWorkspace = ws && (cwd === ws || cwd.startsWith(ws + path.sep));
  const base = inWorkspace ? ws : cwd;
  const abs = path.resolve(cwd, raw);
  if (abs !== base && !abs.startsWith(base + path.sep)) {
    console.error(`  output: must stay inside ${base}. Received: ${abs}`);
    process.exit(2);
  }
  try {
    // lstat, no stat: lo que importa es si la ENTRADA es un enlace, no a dónde apunta.
    if (fs.lstatSync(abs).isSymbolicLink()) {
      console.error('  output: apunta a un enlace simbólico; escribir ahí pisaría su destino.');
      process.exit(2);
    }
  } catch { /* no existe todavía: es el caso normal */ }
  return abs;
}
const OUT = safeOutPath(OUT_RAW);
// Las rutas adicionales pasan por la MISMA guarda. Una segunda salida sin validar habria sido una
// puerta trasera al mismo agujero de escritura arbitraria que ya se cerro para la primera.
const SARIF_OUT = SARIF_RAW ? safeOutPath(SARIF_RAW) : null;
const REPORT_OUT = REPORT_RAW ? safeOutPath(REPORT_RAW) : null;
const BADGE_OUT = BADGE_RAW ? safeOutPath(BADGE_RAW) : null;
const BASELINE_PATH = BASELINE_RAW ? safeOutPath(BASELINE_RAW) : null;
const EVIDENCE_OUT = EVIDENCE ? safeOutPath(EVIDENCE_RAW) : null;
if (EVIDENCE_OUT && [OUT, SARIF_OUT, REPORT_OUT, BADGE_OUT, BASELINE_PATH].filter(Boolean).some((p) => path.resolve(p) === path.resolve(EVIDENCE_OUT))) {
  console.error('  evidence-cbom: must differ from every other output path; it would overwrite another output.');
  process.exit(2);
}
// Lo que se escribe es la ruta absoluta ya validada; lo que se PUBLICA como salida del paso y se
// imprime es la que pidió quien nos llama, porque es la que su propio workflow sabe consumir
// (`path: ${{ steps.x.outputs.cbom }}` en upload-artifact). Ya está validada, así que es segura.
const OUT_LABEL = OUT_RAW;

/**
 * Todo lo que venga del repositorio escaneado (nombres de archivo, contenido de líneas) es dato
 * ajeno y puede traer escapes ANSI o retornos de carro. Impreso en crudo en un log de CI, eso
 * permite falsificar colores, mover el cursor y tapar líneas reales del propio pase.
 */
const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');
// Una ubicación dentro de un code span del informe Markdown: un nombre de archivo con «`» cerraba el span y
// dejaba HTML, enlaces, menciones o encabezados en report.md (red team ronda 3, F5). Sin controles, sin
// backtick y con la barra vertical escapada, el nombre se queda dentro del span.
// Lo mismo para cualquier nombre de archivo que llegue a Markdown (report.md, resumen del paso, comentario
// del PR): dentro de un code span, `<img>`, `[x](y)`, `<!--` y `@org` son texto, no HTML, enlaces ni menciones.
const mdCode = (s) => `\`${clean(s).replace(/`/g, "'").replace(/\|/g, '\\|')}\``;
const mdLoc = (file, line) => mdCode(`${file}:${line}`);
// A table cell: Markdown-significant characters escaped, so a value can neither end the cell nor become
// HTML, a link or a mention. Leaves the tool's own family names ("Diffie-Hellman (finite field)") unchanged.
const mdCell = (s) => clean(s).replace(/[\\`|<>[\]@*_]/g, (c) => `\\${c}`);

/**
 * Urgencia, que NO es lo mismo que la fecha límite.
 *
 * Un inventario de 836 ocurrencias sin orden es inservible: nadie sabe por dónde empezar y el
 * informe acaba archivado. Pero ordenar por «gravedad» inventada sería peor. Hay una distinción
 * criptográfica real y defendible, y es la única que usamos:
 *
 *   `harvest`  — El daño YA empezó. Un acuerdo de claves (ECDH, X25519, Diffie-Hellman) y el
 *                transporte de claves con RSA protegen tráfico que un adversario puede CAPTURAR HOY
 *                y descifrar el día que exista un computador cuántico. Migrar en 2029 no repara el
 *                tráfico grabado en 2026. Esto se arregla primero y no admite esperar a la fecha.
 *
 *   `deadline` — El daño empieza en la fecha. Una firma (ECDSA, EdDSA, DSA) hecha hoy no se puede
 *                falsificar retroactivamente: el riesgo aparece cuando haya que seguir FIRMANDO y
 *                verificando después de 2030, y para artefactos de vida larga (firmware, raíces de
 *                confianza, firma de código) cuya validez tiene que sobrevivir al plazo.
 *
 *   `inventory` — No es un sitio donde se ejecute criptografía, es una dependencia declarada o
 *                material de clave en el repositorio. Va al inventario y pide una decisión humana,
 *                no un cambio de código inmediato.
 *
 * RSA cae en `harvest` a propósito, aunque también firme: un barrido estático no puede distinguir
 * si una referencia a RSA es transporte de claves o firma, y ante la duda se asume la lectura que
 * implica exposición retroactiva. Se dice en el texto, no se esconde en una puntuación.
 */

/**
 * Quantum-vulnerable primitives per NIST IR 8547.
 *
 * On the boundaries, which is where the previous version of this file quietly failed: `\b` treats
 * `_` as a word character, so `EVP_PKEY_RSA`, `ed25519_dalek`, `ECDSA_P256` and
 * `OPENSSL_KEYTYPE_RSA` never matched — and C, Rust, PHP and the OpenSSL APIs are overwhelmingly
 * UPPER_SNAKE. Meanwhile a missing trailing boundary made `rsaCount` and `PKCS11` match as RSA.
 * A letter-only boundary fixes both directions at once: `_ - / : .` and quotes delimit a token,
 * a trailing letter does not. Measured over a 15-ecosystem fixture tree: 47 real constructs
 * recovered, 6 false positives removed, no true positive lost.
 *
 * Each entry also carries the facts a CBOM consumer needs: the CycloneDX `primitive`, the
 * `cryptoFunctions` the algorithm actually performs, and its OID where the family has one.
 * `why` says which deadline applies and what replaces it.
 */
const VULNERABLE = [
  { id: 'rsa', name: 'RSA', primitive: 'pke', nistQuantum: 0, urgency: 'harvest',
    whyNow: 'If any of these sites is key transport, traffic captured today is decryptable later. A static scan cannot tell transport from signing, so this is treated as retroactive exposure.',
    fns: ['sign', 'verify', 'encrypt', 'decrypt', 'keygen'], oid: '1.2.840.113549.1.1.1',
    re: /(?<![A-Za-z])(?:RSA|rsaEncryption|RSASSA(?:-PSS)?|PKCS#?1(?:v15)?(?![0-9])|genrsa|RSAES)(?![A-Za-z])|(?<![A-Za-z])RS[Aa](?=Crypto|Key|KeyPair|Signature|Private|Public|Params|Encrypt|Decrypt|Sign|Verify|OAEP|PSS|Pkcs|Pss)|(?<![A-Za-z])(?:RS|PS)(?:256|384|512)(?![A-Za-z0-9])/i,
    why: 'Signature and key transport. Deprecated after 2030, disallowed after 2035 (NIST IR 8547). Replace signatures with ML-DSA (FIPS 204), key transport with ML-KEM (FIPS 203).' },

  { id: 'ecdsa', name: 'ECDSA', primitive: 'signature', nistQuantum: 0, urgency: 'deadline',
    whyNow: 'Signatures made today cannot be forged retroactively. The risk arrives at the deadline, and earlier for artefacts whose validity must outlive it: firmware, trust roots, code signing.',
    fns: ['sign', 'verify', 'keygen'], oid: '1.2.840.10045.4.3.2',
    re: /(?<![A-Za-z])(?:ECDSA|secp(?:192|224|256|384|521)[kr]1|prime(?:192|239|256)v[123]|P-?(?:256|384|521)|ES(?:256|384|512)K?|nistp(?:256|384|521)|X9_62_PRIME256V1|ECC_NIST_P(?:256|384|521)|ECC_SECG_P256K1|EC_SIGN_P(?:256|384)|EC_prime256v1|SHA(?:1|224|256|384|512)with(?:EC)?DSA)(?![A-Za-z])|(?<![A-Za-z])ECDsa(?=Cng|Certificate|OpenSsl|P256|P384|P521)|(?<![A-Za-z])ECDSA_P(?:256|384|521)/i,
    why: 'Elliptic-curve signature. Deprecated after 2030, disallowed after 2035. Replace with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).' },

  // ECDH y X25519 acuerdan claves; NO firman. Declararles cryptoFunctions ["sign"] convertiría el
  // inventario en una lista falsa de sitios de firma, que es justo lo que un plan de migración usa.
  { id: 'ecdh', name: 'ECDH', primitive: 'key-agree', nistQuantum: 0, urgency: 'harvest',
    whyNow: 'Harvest now, decrypt later. Traffic an adversary records today is decryptable once a quantum computer exists, so migrating in 2029 does not repair 2026 traffic.',
    fns: ['keyderive', 'keygen'], oid: '1.3.132.1.12',
    // `createECDH` hace falta explicito: es la API mas usada de Node para acuerdo de claves y la
    // frontera por letra la bloqueaba, porque "ECDH" va precedido de la "e" de "create". La
    // frontera es correcta y no se toca; lo que se anade es el nombre real de la funcion.
    re: /(?<![A-Za-z])(?:ECDHE?|createECDH|ECDiffieHellman[A-Za-z]*|computeSecret)(?![A-Za-z])/i,
    why: 'Key agreement. Harvest-now-decrypt-later applies: traffic captured today can be decrypted once a quantum computer exists. Replace with ML-KEM (FIPS 203), hybrid during transition.' },

  { id: 'x25519', name: 'X25519 / X448', primitive: 'key-agree', nistQuantum: 0, urgency: 'harvest',
    whyNow: 'Harvest now, decrypt later. Same retroactive exposure as ECDH: recorded traffic cannot be un-recorded.',
    fns: ['keyderive', 'keygen'], oid: '1.3.101.110',
    re: /(?<![A-Za-z])(?:X25519|X448|curve25519|crypto_box|nacl\.box|box\.GenerateKey|sodium_crypto_box_keypair)(?![A-Za-z])/i,
    why: 'Montgomery-curve key agreement, including the NaCl/libsodium box APIs. Same harvest-now-decrypt-later exposure as ECDH. Replace with ML-KEM (FIPS 203).' },

  { id: 'eddsa', name: 'Ed25519 / Ed448 (EdDSA)', primitive: 'signature', nistQuantum: 0, urgency: 'deadline',
    whyNow: 'Signatures made today cannot be forged retroactively. The risk arrives at the deadline, and earlier for long-lived artefacts.',
    fns: ['sign', 'verify', 'keygen'], oid: '1.3.101.112',
    re: /(?<![A-Za-z])(?:Ed25519|Ed448|EdDSA|edwards25519|ssh-ed25519|nacl\.sign|sodium_crypto_sign_keypair)(?![A-Za-z])/i,
    why: 'Edwards-curve signature. Same quantum exposure as ECDSA. Replace with ML-DSA (FIPS 204).' },

  { id: 'dh', name: 'Diffie-Hellman (finite field)', primitive: 'key-agree', nistQuantum: 0, urgency: 'harvest',
    whyNow: 'Harvest now, decrypt later. Recorded traffic is decryptable after the fact.',
    fns: ['keyderive', 'keygen'], oid: '1.2.840.113549.1.3.1',
    re: /(?<![A-Za-z])(?:DHE?-RSA|diffie[-_ ]?hellman|createDiffieHellman|getDiffieHellman|dhparam|MODP|EVP_PKEY_DH|PKey::DH|DH-?(?:1024|2048|3072|4096))(?![A-Za-z])/i,
    why: 'Finite-field key agreement. Deprecated after 2030. Replace with ML-KEM (FIPS 203).' },

  // La lista de lookbehind DEBE conservar las variantes con guión bajo: bajo una frontera por
  // letra, el `_` ya no bloquea, así que ML_DSA y SLH_DSA pasarían a ser falsos positivos. Reportar
  // ML-DSA como vulnerable es el error que haría que un criptógrafo tirara esto a la basura.
  // FN-DSA (Falcon, FIPS 206 en borrador) tambien: hasta 1.3.0 `FN-DSA` casaba aqui y se informaba
  // como DSA heredado, que es justo el error de decir «vulnerable» de un esquema post-cuantico.
  { id: 'dsa', name: 'DSA', primitive: 'signature', nistQuantum: 0, urgency: 'deadline',
    whyNow: 'Signatures made today cannot be forged retroactively, and DSA was already discouraged before quantum computers entered the argument.',
    fns: ['sign', 'verify', 'keygen'], oid: '1.2.840.10040.4.1',
    re: /(?<![A-Za-z])(?<!ML-)(?<!ML_)(?<!SLH-)(?<!SLH_)(?<!FN-)(?<!FN_)(?:DSA|dsaEncryption|DSA-?(?:1024|2048|3072)|SHA(?:1|224|256)withDSA|PKey::DSA)(?![A-Za-z])/i,
    why: 'Legacy signature, already discouraged pre-quantum. Replace with ML-DSA (FIPS 204).' },

  // Material de clave y certificados cometidos al repositorio. La etiqueta da el algoritmo para
  // ssh-rsa / ecdsa-sha2-* / "BEGIN RSA PRIVATE KEY"; un "BEGIN PRIVATE KEY" (PKCS#8) o un
  // "BEGIN CERTIFICATE" a secas requiere parsear el DER, así que se declara como activo de
  // algoritmo no determinado y NO se afirma que sea vulnerable.
  { id: 'keymaterial', name: 'X.509 / SSH key material (algorithm from label)',
    primitive: 'unknown', fns: ['unknown'], urgency: 'inventory',
    whyNow: 'Key material in a repository is an inventory and hygiene question before it is a quantum one: decide whether it belongs there at all, then whether its algorithm survives the deadline.',
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?(?:PRIVATE KEY|PUBLIC KEY|CERTIFICATE|CERTIFICATE REQUEST)-----|(?<![A-Za-z])(?:ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519)(?![A-Za-z])/,
    why: 'Key material or a certificate is committed in the repository. For ssh-rsa, ssh-dss, ecdsa-sha2-* and "BEGIN RSA/EC/DSA PRIVATE KEY" the label names the algorithm. A bare PKCS#8 "BEGIN PRIVATE KEY" or "BEGIN CERTIFICATE" needs DER parsing, so it is listed as an asset of undetermined algorithm, not asserted to be vulnerable.' },

  // Capa de dependencias: un regex de nombres de primitiva no puede ver una biblioteca. Sin esto,
  // un monedero completo de blockchain (secp256k1 de punta a punta) salía como limpio. Solo se
  // aplica a archivos de manifiesto, para que «ring» u «openssl» no casen en prosa.
  { id: 'dependency', name: 'Dependency implementing classical cryptography',
    primitive: 'unknown', fns: ['unknown'], manifestOnly: true, urgency: 'inventory',
    whyNow: 'A declared dependency is an inventory entry, not a call site: the primitive travels with your build but this scan does not prove your code reaches it.',
    re: /(?:^|[@/"'\s=:,>])(?:elliptic|tweetnacl|ethers|web3|bitcoinjs-lib|ecpair|tiny-secp256k1|jsrsasign|node-forge|sshpk|jsonwebtoken|jose|python-jose|pyjwt|paramiko|pycryptodome|cryptography|pynacl|coincurve|eth-keys|k256|p256|ring|openssl|rsa|ecdsa|bcprov[\w-]*|bouncycastle[\w.]*|java-jwt|web3j|go-ethereum|btcec|edwards25519|golang-jwt|NSec[\w.]*|Nethereum[\w.]*|@solana\/web3\.js|@noble\/(?:secp256k1|ed25519|curves)|firebase\/php-jwt|ethereumjs)(?:["'\s=:,<\[\]/]|$)/i,
    why: 'A declared dependency whose purpose is RSA, ECDSA, EdDSA, secp256k1 or Diffie-Hellman. This is an inventory entry about the library, not a claim that your own call sites use it: the primitive lives in the dependency and travels with your build.' },
];

/**
 * Post-quantum hybrid key-exchange names that carry a classical curve INSIDE the name: the TLS groups
 * of RFC 10024 and the SSH methods with ML-KEM. The curve in the name is one half of a hybrid, not a
 * classical key exchange, so it is not a finding. Only the characters of the name itself are masked: a
 * curve anywhere else on the line still counts. Pre-standard hybrids (sntrup761x25519, Kyber drafts)
 * are deliberately not here, so they keep being reported.
 */
const HYBRID_KEX = /(?<![A-Za-z0-9])(?:mlkem768[-_]?x25519|mlkem768[-_]?nistp256|mlkem1024[-_]?nistp384|x25519[-_]?mlkem768|secp256r1[-_]?mlkem768|secp384r1[-_]?mlkem1024)(?![A-Za-z0-9])/gi;
/** Ends of a list of group names: anything but name characters, separators and quotes, or a space between two words. */
const LIST_BREAK = /[^\w.@:,\/"'`|+*?^\-\s]|(?<=\w)\s+(?=\w)/g;
/** ECDSA-family matches that are only a curve name, which in a list of groups is a key exchange. */
const CURVE_NAME = /^(?:secp\d+r1|prime\d+v\d|P-?\d+|nistp\d+|X9_62_PRIME256V1)$/i;
/**
 * nginx names its group directive `ssl_ecdh_curve`, so a server that offers ONLY hybrids still had "ecdh" on
 * the line. The directive is masked only when every group in it is one of the hybrids above.
 */
const NGINX_GROUPS = /(?<![A-Za-z0-9_])ssl_ecdh_curve(?=\s+["']?([\w.:-]{1,400})["']?\s*;)/gi;
const ONLY_HYBRIDS = new RegExp(`^(?:${HYBRID_KEX.source})(?::(?:${HYBRID_KEX.source}))*$`, 'i');
/** The hybrid names of a line, and which list of the line each position belongs to. Linear in the line. */
function hybridSpans(line) {
  const names = [...line.matchAll(HYBRID_KEX)].map((m) => [m.index, m.index + m[0].length]);
  if (!names.length) return null;
  const breaks = [...line.matchAll(LIST_BREAK)].map((m) => m.index);
  // Both callers ask in increasing order of position, so a pointer that only advances is enough.
  const cursor = () => { let b = 0; return (idx) => { while (b < breaks.length && breaks[b] < idx) b++; return b; }; };
  const at = cursor();
  // `KexAlgorithms -list` REMOVES the methods from OpenSSH's defaults: nothing in it is offered.
  const lists = /KexAlgorithms[\s="']+-/i.test(line) ? new Set() : new Set(names.map(([a]) => at(a)));
  for (const m of line.matchAll(NGINX_GROUPS)) if (ONLY_HYBRIDS.test(m[1])) names.push([m.index, m.index + m[0].length]);
  names.sort((x, y) => x[0] - y[0]);
  return { names, lists, cursor };
}

/**
 * Primitives that are already quantum-resistant: reported so the inventory is not one-sided.
 *
 * `nistQuantum` and `classical` are emitted explicitly. CycloneDX carries these as integers, and a
 * round-trip through the protobuf serialisation turns an absent integer into 0 — which the spec
 * defines as "meets NONE of the NIST categories". Omitting them would make a file bearing our name
 * assert, after one hop through the standard tooling, that ML-KEM and ML-DSA are not post-quantum.
 */
const RESISTANT = [
  // Since v1.7.0 a match without a parameter set claims the LOWEST category of its family
  // (ML-DSA-44 is 2, ML-KEM-512 and SLH-DSA-*-128 are 1), never 3: a text match does not tell
  // ML-DSA-44 from ML-DSA-87, and 3 overstated the weaker sets. `levelBasis` adds the property
  // that says so. v1.6.0 and earlier wrote 3 / 192 here.
  { id: 'ml-dsa', name: 'ML-DSA (FIPS 204)', primitive: 'signature', fns: ['sign', 'verify', 'keygen'],
    nistQuantum: 2, classical: 128, levelBasis: true, re: /(?<![A-Za-z])(?:ML[-_]?DSA|Dilithium[2-5]?|fips[-_ ]?204)(?![A-Za-z])/i },
  { id: 'ml-kem', name: 'ML-KEM (FIPS 203)', primitive: 'kem', fns: ['encapsulate', 'decapsulate', 'keygen'],
    nistQuantum: 1, classical: 128, levelBasis: true, re: /(?<![A-Za-z])(?:ML[-_]?KEM|Kyber(?:512|768|1024)?|fips[-_ ]?203)(?![A-Za-z])/i },
  { id: 'slh-dsa', name: 'SLH-DSA (FIPS 205)', primitive: 'signature', fns: ['sign', 'verify', 'keygen'],
    nistQuantum: 1, classical: 128, levelBasis: true, re: /(?<![A-Za-z])(?:SLH[-_]?DSA|SPHINCS\+?|sphincsplus|fips[-_ ]?205)(?![A-Za-z])/i },
  { id: 'aes', name: 'AES', primitive: 'block-cipher', fns: ['encrypt', 'decrypt'],
    classical: 256, re: /(?<![A-Za-z])(?:AES[-_]?256)(?![A-Za-z])/i },
  // SHA-2 y SHA-3 son familias distintas (Merkle-Damgård contra esponja Keccak, FIPS 180-4 contra
  // FIPS 202). Un solo componente no puede ser ambas, así que van separadas.
  { id: 'sha2', name: 'SHA-2', primitive: 'hash', fns: ['digest'], oid: '2.16.840.1.101.3.4.2.1',
    re: /(?<![A-Za-z])(?:SHA-?(?:256|384|512))(?![A-Za-z0-9])/i },
  { id: 'sha3', name: 'SHA-3', primitive: 'hash', fns: ['digest'], oid: '2.16.840.1.101.3.4.2.8',
    re: /(?<![A-Za-z])(?:SHA3-?(?:224|256|384|512)|sha3_(?:256|512)|keccak)(?![A-Za-z])/i },
];

/**
 * Tercer estado: `en-revision` (en las salidas, «under review»). NO es «vulnerable» y NO es «roto».
 *
 * Es un AVISO y nada mas: no suma a `findings`, no mueve la insignia, no entra en la linea base ni
 * en ninguna puerta. Existe porque decir «ya es resistente» sin matiz seria afirmar algo que hoy
 * nadie con autoridad ha afirmado. Los hechos, todos de fuente primaria (FUENTES-FN-DSA-2026-12.md):
 *   - Falcon/FN-DSA usa reticulos NTRU, un modulo de rango 2 sobre Z[x]/(x^n+1), y sube de nivel
 *     subiendo el grado n (512 -> 1024), no el rango (especificacion Falcon v1.2, §2.3.1 y Tabla 3.3).
 *   - El articulo de Anthropic (nov-2026) es asintotico en n para rango pequeno, se declara
 *     «galactico», y dice textualmente «The keys of Falcon are not treated» (§9.6, p. 50).
 *   - FIPS 206 sigue en borrador y NIST no ha respondido publicamente la pregunta en pqc-forum.
 *
 * Deteccion con CONTEXTO CRIPTOGRAFICO obligatorio. `falcon` a secas es tambien un framework web de
 * Python muy usado (`import falcon`, `falcon.App()`, `falcon==3.1` en requirements.txt): marcarlo
 * seria un falso positivo masivo. Solo casan formas que nombran el esquema de firma: un tamano de
 * parametro (Falcon-512, falcon_1024, FALCON512, Falcon-padded-512), el nombre del estandar
 * (FN-DSA, fips206) o el modulo de una biblioteca post-cuantica (pqcrypto-falcon, el paquete
 * `pqc.crypto.falcon` de Bouncy Castle).
 */
const ADVISORY_FN_DSA = {
  en: 'Under review: scales security by the ring degree with the module rank fixed at 2; the November 2026 Anthropic result did not treat Falcon keys; NIST has not ruled on it (FIPS 206 is still a draft). An advisory to track, not a finding and not a deprecation.',
  es: 'Escala la seguridad por el grado del anillo con rango fijo 2; el resultado de nov-2026 (Anthropic) no trató claves Falcon; NIST no se ha pronunciado (FIPS 206 en desarrollo).',
  links: [
    'https://github.com/anthropics/formal-math/blob/main/lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf',
    'https://cirg.org/statements/1/',
    'https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/lqP1B620Eus',
  ],
};
/**
 * E13 (22-dic-2026): esquemas de isogenias supersingulares. Fuente: hexagonmath 2612.05516v1
 * (21-dic-2026), anunciado en pqc-forum por Steve Weis (Anthropic). El propio articulo se etiqueta
 * «Primarily AI-generated text» y «None of this contribution has been checked and understood by any
 * human»; el resultado cuantico es condicional a GRH para funciones L de Rankin-Selberg y pide del
 * orden de 2^42 cubits logicos (categoria 1). Nada de esto se presenta como «roto».
 */
const ISOGENY_SOURCES = [
  'https://hexagonmath.org/pdf/2612.05516v1',
  'https://hexagonmath.org/2612.05516v1',
  'https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/CZmm6jeGy64',
];
const ISOGENY_CAVEAT = 'The paper is labelled primarily AI-generated and not checked by any human; NIST has not ruled. An advisory to track, not a finding and not a deprecation.';
const ADVISORY_SQISIGN = {
  en: `Under review: a paper of 21 Dec 2026 (hexagonmath 2612.05516v1) claims a subexponential quantum algorithm for the supersingular endomorphism ring problem that, assuming GRH for Rankin-Selberg L-functions, puts round-3 SQIsign parameters below their NIST categories (about 2^73 gates on 2^42 logical qubits for category 1; not practical). ${ISOGENY_CAVEAT}`,
  es: 'Articulo de 21-dic-2026 sin revision humana, condicionado a GRH: los parametros de 3.a ronda de SQIsign quedarian por debajo de su categoria NIST (unos 2^42 cubits logicos; no practico). NIST no se ha pronunciado.',
  links: ISOGENY_SOURCES,
};
const ADVISORY_PRISM = {
  en: `Under review: the paper of 21 Dec 2026 (hexagonmath 2612.05516v1) lists PRISM among the schemes whose public key is a supersingular curve whose endomorphism ring yields the secret key, so its conditional (GRH), quantum, not-practical claim against SQIsign applies to PRISM as well. ${ISOGENY_CAVEAT}`,
  es: 'El articulo de 21-dic-2026 (sin revision humana, condicionado a GRH) incluye PRISM entre los esquemas afectados por la misma afirmacion cuantica no practica que SQIsign. NIST no se ha pronunciado.',
  links: ISOGENY_SOURCES,
};
const ADVISORY_MIKE = {
  en: `Under review: the paper of 21 Dec 2026 (hexagonmath 2612.05516v1) names tensor-MIKE among the affected schemes (same conditional, quantum, not-practical claim as for SQIsign); whether it reaches other MIKE variants such as RigorousMIKE-V was asked on pqc-forum and was unanswered when this advisory was compiled. ${ISOGENY_CAVEAT}`,
  es: 'El articulo de 21-dic-2026 (sin revision humana, condicionado a GRH) nombra a tensor-MIKE entre los afectados; si alcanza a otras variantes (RigorousMIKE-V) estaba sin responder en pqc-forum.',
  links: ISOGENY_SOURCES,
};
const ADVISORY_SCALLOP = {
  en: `Under review: the paper of 21 Dec 2026 (hexagonmath 2612.05516v1, Theorem F) claims a classical, unconditional, polynomial-time inversion of the group action of SCALLOP and its variants, given an endomorphism with p inert in its quadratic field; it states that this does not apply to CSIDH. ${ISOGENY_CAVEAT}`,
  es: 'El articulo de 21-dic-2026 (Teorema F, sin revision humana) afirma una inversion clasica en tiempo polinomico de la accion de grupo de SCALLOP y variantes; dice que no aplica a CSIDH. NIST no se ha pronunciado.',
  links: ISOGENY_SOURCES,
};
const UNDER_REVIEW = [
  // nistQuantum y classical se emiten por la misma razon que en RESISTANT (un entero ausente se lee
  // como 0 tras un viaje por protobuf). Se declara el MINIMO de la familia: Falcon-512, nivel I.
  { id: 'fn-dsa', name: 'FN-DSA / Falcon (FIPS 206 draft)', primitive: 'signature', fns: ['sign', 'verify', 'keygen'],
    nistQuantum: 1, classical: 128, levelBasis: true, status: 'en-revision', advisory: ADVISORY_FN_DSA,
    re: /(?<![A-Za-z])(?:Falcon[-_ ]?(?:padded[-_]?)?(?:512|1024)(?![0-9])|FN[-_]?DSA(?![A-Za-z])|fips[-_ ]?206(?![0-9])|pqcrypto[-_.]falcon|pqc\.crypto\.falcon)/i },
  // E13 (22-dic-2026): isogenias. Ver ISOGENY_SOURCES arriba. Contexto criptografico obligatorio
  // salvo SQIsign, cuyo nombre no es una palabra comun. `prism` (prismjs, Prisma, Atala PRISM,
  // Blue Prism), `mike` (nombre de persona, alfabeto fonetico) y `scallop` (marisco, scallopy, CSS)
  // NUNCA casan a secas: hace falta un sufijo de esquema o una palabra de isogenias en la linea.
  // SQIsign declara el MINIMO de su familia (categoria I, 128 bits clasicos), como Falcon-512; para
  // PRISM, MIKE y SCALLOP no se emite nivel porque no hay uno declarado que podamos citar.
  { id: 'sqisign', name: 'SQIsign (NIST additional signatures, round 3)', primitive: 'signature', fns: ['sign', 'verify', 'keygen'],
    nistQuantum: 1, classical: 128, status: 'en-revision', advisory: ADVISORY_SQISIGN,
    // R2: sin límite a la derecha casaba «SQI_signal» / «sqiSignal» (SQI = Signal Quality Index en
    // telecom, GNSS y EEG) y «SQIsignificance». Se excluyen solo esas continuaciones del inglés.
    re: /(?<![A-Za-z])(?:lib)?SQI[-_]?sign(?!al|ific)/i },
  { id: 'prism', name: 'PRISM (isogeny-based identification and signature)', primitive: 'signature', fns: ['sign', 'verify', 'keygen'],
    status: 'en-revision', advisory: ADVISORY_PRISM,
    // R2: `id` ya no basta sin contexto: `prism_id` / `prismId` es una columna o clave corriente
    // (cualquier app con una entidad «prism»). Con una palabra de isogenias en la línea sigue casando
    // por reCtx, así que `prism_id::keygen(&isogeny_params)` se detecta igual.
    re: /(?<![A-Za-z])PRISM(?:[-_]?(?:sig|sign|keygen|verify)(?![A-Za-z])|[-_ ]?(?:signatures?|isogen[a-z]*)(?![A-Za-z]))/i,
    ctx: /isogen|supersingular|sqi[-_]?sign/i, reCtx: /(?<![A-Za-z])PRISM(?![A-Za-z])/i },
  // Sin bandera i a proposito: «Mike» con mayuscula inicial es un nombre de persona y no debe casar
  // ni siquiera junto a la palabra «isogeny» (un contacto que trabaja en isogenias no es un uso).
  { id: 'mike', name: 'MIKE (isogeny-based key encapsulation)', primitive: 'kem', fns: ['encapsulate', 'decapsulate', 'keygen'],
    status: 'en-revision', advisory: ADVISORY_MIKE,
    re: /(?<![A-Za-z])(?:(?:[Rr]igorous[-_ ]?|[Tt]ensor[-_ ]?|\u2297[-_ ]?)(?:MIKE|[Mm]ike)(?:[-_]?V)?(?![a-z])|(?:MIKE|mike)[-_](?:KEM|kem|PKE|pke)(?![A-Za-z]))/,
    ctx: /[Ii]sogen|[Ss]upersingular|SQI[-_]?sign|sqisign/, reCtx: /(?<![A-Za-z])MIKE(?![A-Za-z])/ },
  { id: 'scallop', name: 'SCALLOP (isogeny group action) and variants', primitive: 'key-agree', fns: ['keygen', 'keyderive'],
    status: 'en-revision', advisory: ADVISORY_SCALLOP,
    re: /(?<![A-Za-z])(?:SCALLOP[-_ ]?HD(?![A-Za-z])|PEARL[-_ ]?SCALLOP(?![A-Za-z]))/i,
    // R2: el token suelto no casa con las flexiones del inglés (scallops, scalloped, scalloping,
    // scallopy); `scallopGroupAction` y `scallop_params` siguen casando con contexto.
    ctx: /isogen|supersingular|csidh|group[-_ ]?action/i, reCtx: /(?<![A-Za-z])SCALLOP(?!(?:s|ed|ing|y)(?![a-z]))/i },
];

/**
 * Stateful hash-based signatures (NIST SP 800-208). DECLARABLE ONLY: the scanner has no text rule for
 * them, so they never appear as detected components; a vendor can declare them in the evidence CBOM.
 * Sources (copies and hashes in the v1.7.0 report):
 *   - OIDs: id-alg-hss-lms-hashsig 1.2.840.113549.1.9.16.3.17 (RFC 9708 §3, which obsoletes RFC 8708;
 *     also used for a single LMS tree, HSS with L=1); id-alg-xmss-hashsig 1.3.6.1.5.5.7.6.34 and
 *     id-alg-xmssmt-hashsig 1.3.6.1.5.5.7.6.35 (RFC 9802 §4.2, §4.3). One OID per algorithm, not per
 *     parameter set: the parameter set travels inside the key and signature.
 *   - Security categories: NIST IR 8547 Table 3 puts LMS/HSS and XMSS/XMSS^MT with SHA-256/192 or
 *     SHAKE256/192 in category 3 (192 bits) and with SHA-256 or SHAKE256 in category 5 (256 bits).
 *     SP 800-208 itself does not state categories. The family minimum is therefore 3.
 *   - CNSA 2.0 FAQ, p. 11: "From NIST SP 800-208, NSA has only approved LMS and XMSS for use in NSS.
 *     The multi-tree algorithms HSS and XMSSMT are not allowed."
 * FrodoKEM and Classic McEliece are NOT declarable: no NIST standard or category assignment, and no
 * OID from a published standard (see CHANGELOG v1.7.0).
 */
const CNSA2_SINGLE = 'CNSA 2.0 FAQ, p. 11: "From NIST SP 800-208, NSA has only approved LMS and XMSS for use in NSS." Approval of the algorithm only; this scan does not check the parameter set against CNSA 2.0 or the state management.';
const CNSA2_MULTI = 'NOT accepted by CNSA 2.0. CNSA 2.0 FAQ, p. 11: "The multi-tree algorithms HSS and XMSSMT are not allowed." CNSA 2.0 approves only single-tree LMS and XMSS.';
const DECLARABLE_ONLY = [
  { id: 'lms', name: 'LMS (NIST SP 800-208, RFC 8554)', primitive: 'signature', fns: ['sign', 'verify', 'keygen'],
    nistQuantum: 3, classical: 192, levelBasis: true, oid: '1.2.840.113549.1.9.16.3.17', cnsa2: CNSA2_SINGLE },
  { id: 'hss', name: 'HSS, multi-tree LMS (NIST SP 800-208, RFC 8554)', primitive: 'signature', fns: ['sign', 'verify', 'keygen'],
    nistQuantum: 3, classical: 192, levelBasis: true, oid: '1.2.840.113549.1.9.16.3.17', cnsa2: CNSA2_MULTI },
  { id: 'xmss', name: 'XMSS (NIST SP 800-208, RFC 8391)', primitive: 'signature', fns: ['sign', 'verify', 'keygen'],
    nistQuantum: 3, classical: 192, levelBasis: true, oid: '1.3.6.1.5.5.7.6.34', cnsa2: CNSA2_SINGLE },
  { id: 'xmssmt', name: 'XMSS^MT, multi-tree XMSS (NIST SP 800-208, RFC 8391)', primitive: 'signature', fns: ['sign', 'verify', 'keygen'],
    nistQuantum: 3, classical: 192, levelBasis: true, oid: '1.3.6.1.5.5.7.6.35', cnsa2: CNSA2_MULTI },
];

/**
 * Declarations and verifications (evidence CBOM). Loaded and validated BEFORE the scan, so a bad file
 * stops the run with exit 2 and nothing written. Only algorithm families can be declared: key
 * material and dependencies are not algorithms.
 */
const ALGO_FAMILIES = new Map([...VULNERABLE.filter((v) => v.id !== 'keymaterial' && v.id !== 'dependency'), ...RESISTANT, ...UNDER_REVIEW, ...DECLARABLE_ONLY].map((d) => [d.id, d]));
if (EVIDENCE) {
  try {
    if (DECLARATIONS_RAW.trim()) {
      const abs = EVIDENCE.mod.safeInPath(DECLARATIONS_RAW, 'declarations');
      EVIDENCE.declarations = EVIDENCE.mod.loadDeclarations(abs, ALGO_FAMILIES);
      EVIDENCE.inputs.add(abs);
    }
    if (VERIFICATIONS_RAW.trim()) {
      const abs = EVIDENCE.mod.safeInPath(VERIFICATIONS_RAW, 'verifications');
      if (EVIDENCE.inputs.has(abs)) throw new Error('verifications: must be a different file from declarations');
      EVIDENCE.verifications = EVIDENCE.mod.loadVerifications(abs, ALGO_FAMILIES, new Map(EVIDENCE.declarations.map((d) => [d.id, d])));
      EVIDENCE.inputs.add(abs);
    }
    // An input that is also an output would be overwritten by this very run (the user's declarations
    // replaced by a CBOM).
    const outs = [OUT, SARIF_OUT, REPORT_OUT, BADGE_OUT, BASELINE_PATH, EVIDENCE_OUT].filter(Boolean).map((p) => path.resolve(p));
    for (const i of EVIDENCE.inputs) if (outs.includes(i)) throw new Error('declarations and verifications must not be the same file as an output of this run');
  } catch (e) {
    console.error(`  ${String(e.message).replace(/[\u0000-\u001f\u007f-\u009f]/g, '?')}`);
    process.exit(2);
  }
}

/** Nombres de manifiesto, como EXPRESIÓN. El conjunto anterior guardaba la cadena literal
 *  '*.csproj' y se consultaba con Set.has(nombreDeArchivo), así que el comodín era código muerto y
 *  ningún proyecto .NET se abría nunca. */
const MANIFEST_RE = /^(?:package(?:-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|requirements[\w.-]*\.txt|Pipfile(?:\.lock)?|pyproject\.toml|poetry\.lock|Cargo\.(?:toml|lock)|go\.(?:mod|sum|work)|pom\.xml|build\.gradle(?:\.kts)?|build\.sbt|Gemfile(?:\.lock)?|composer\.(?:json|lock)|[\w.-]+\.(?:csproj|fsproj|vbproj)|packages\.config|Podfile(?:\.lock)?|pubspec\.(?:yaml|lock)|Dockerfile|mix\.exs|environment\.yml)$/i;
/** Archivos de clave, que no tienen extensión y por eso eran invisibles. */
const KEYFILE_RE = /^(?:id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|authorized_keys|known_hosts|sshd?_config)$/;
const CODE_EXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.rs', '.go', '.java', '.kt',
  '.rb', '.php', '.cs', '.c', '.h', '.cpp', '.hpp', '.swift', '.m', '.scala', '.ex', '.sol', '.tf', '.tfvars',
  '.yaml', '.yml', '.conf', '.cnf', '.ini', '.toml', '.json', '.xml', '.properties', '.sh', '.bash', '.ps1',
  '.sbt', '.gradle', '.groovy', '.sql', '.gemspec', '.podspec',
  '.pem', '.crt', '.cer', '.csr', '.key', '.pub']);
const DOC_EXT = new Set(['.md', '.rst', '.adoc', '.txt']);
/** Certificados binarios (DER). `.der` solo se abre para intentar leerlo como X.509; `.cer` y `.crt`
 *  ya se leian como texto (PEM) y ahora, si son binarios, tambien se intentan como DER. */
const CERT_DER_EXT = new Set(['.der', '.cer', '.crt']);
const SKIP_DIR = new Set(['node_modules', '.git', 'target', 'dist', 'build', 'vendor', '.next', '__pycache__',
  '.venv', 'venv', 'coverage', '.cache', 'out']);
const TEST_PATH = /(^|\/)(?:tests?|__tests__|spec|fixtures?|testdata|test[-_]?vectors?)(\/|$)/i;
/** Una línea que PROHÍBE un algoritmo no es un sitio donde ese algoritmo vive. Contarla como
 *  hallazgo invierte el significado de un archivo de endurecimiento, que es justo el primero que
 *  un equipo de seguridad va a probar. */
// Frontera por letra aquí también, por la misma razón que en las expresiones de detección: con
// `\b` la palabra «deny» no casaba en `deny_signature = RSA`, que es exactamente la forma en que
// un archivo de endurecimiento escribe una prohibición, y la prohibición se contaba como hallazgo.
const NEGATION = /(?<![A-Za-z])(?:deny|disallow|forbid|forbidden|removed?|drop(?:ped)?|no[- ]longer|migrat(?:ed|ing) away|deprecat(?:e|ed)|ban(?:ned)?|reject(?:ed)?|must not|do not use|disabled?|blocklist|blacklist)(?![A-Za-z])/i;
/**
 * Regiones de COMENTARIO dentro de una línea, por posición.
 *
 * Una regla de «la línea empieza por /*, luego es un comentario» parecía razonable y era falsa: un
 * bundle minificado es UNA sola línea que empieza por su banner `/*...*\/` y sigue con todo el
 * código del paquete, así que la regla escondía precisamente el lugar donde vive la criptografía
 * de terceros. Hay que mirar DÓNDE cae cada coincidencia, no cómo empieza la línea.
 *
 * Los marcadores de línea llevan guardas a propósito: `//` no cuenta tras `:` porque `https://`
 * no abre un comentario, y `#` y `--` exigen espacio o inicio de línea porque `PKCS#1` y los
 * guiones de `AES-256-GCM` no son comentarios. Preferimos clasificar de menos: un comentario leído
 * como código produce una mención de más en el inventario; código leído como comentario esconde un
 * hallazgo real, que es el error que no podemos permitirnos.
 */
function commentRegions(line) {
  const regions = [];
  let i = 0;
  while ((i = line.indexOf('/*', i)) !== -1) {
    const end = line.indexOf('*/', i + 2);
    regions.push([i, end === -1 ? line.length : end + 2]);
    if (end === -1) break;
    i = end + 2;
  }
  const inBlock = (j) => regions.some(([a, b]) => j >= a && j < b);
  const starts = [];
  for (let j = 0; j < line.length - 1; j++) {
    if (inBlock(j)) continue;
    const two = line.slice(j, j + 2);
    if (two === '//' && line[j - 1] !== ':') { starts.push(j); break; }
    if (two === '--' && (j === 0 || /\s/.test(line[j - 1]))) { starts.push(j); break; }
    if (line[j] === '#' && (j === 0 || /\s/.test(line[j - 1]))) { starts.push(j); break; }
  }
  if (starts.length) regions.push([starts[0], line.length]);
  // Una línea de continuación de bloque (` * texto`) es comentario de principio a fin.
  if (/^\s*\*(?!\/)/.test(line)) regions.push([0, line.length]);
  return regions;
}

const MAX_FILES = 20000;
const MAX_DEPTH = 14;
const MAX_BYTES = 2 * 1024 * 1024;
const MAX_LINE = 200000;
const MAX_LOCATIONS = 200;

/**
 * Lo que el barrido NO cubrió. Se cuenta y se informa: un límite silencioso es peor que un límite,
 * porque el informe se lee entonces como «lo revisamos todo» cuando no fue así, y quien lo firme se
 * apoyará en una cobertura que nunca existió.
 */
const skipped = { fileCap: false, depthCap: 0, tooBig: 0, unreadable: 0, skippedDirs: new Set(),
  longLines: 0, notUtf8: 0, deadline: false, byteBudget: false, ownOutput: 0, nonCertDer: 0, pemCap: 0, inventoryDoc: 0, profileDoc: 0, calendarDoc: 0, evidenceDoc: 0 };

/** Rutas que este propio pase escribe. Se saltan siempre, pase lo que pase. */
const OWN_OUTPUTS = new Set([OUT, SARIF_OUT, BASELINE_PATH, REPORT_OUT, BADGE_OUT, EVIDENCE_OUT].filter(Boolean).map((x) => path.resolve(x)));
/** Un documento que ES un inventario (CycloneDX o SARIF), venga de nosotros o de otra herramienta. */
// Se reconoce por CONTENIDO y no por nombre a proposito: un archivo de linea base renombrado, o
// copiado a otra carpeta, seguia envenenando el barrido porque lleva dentro los identificadores de
// las familias ("rsa", "ecdsa"). El nombre es una convencion; el contenido es un hecho.
const IS_INVENTORY_DOC = /"bomFormat"\s*:\s*"CycloneDX"|sarif-schema-2\.1\.0|"\$schema"\s*:\s*"[^"]*sarif|"tool"\s*:\s*"pqc-readiness-scan"/i;
/** Un perfil nacional de esta accion (v1.4.0): datos que CITAN guias, no sitios de criptografia. */
const IS_PROFILE_DOC = /"kind"\s*:\s*"pqc-readiness-scan national profile"/;
/** El calendario y los mapas de avisos (v1.5.0): tambien citan textos oficiales. */
const IS_CALENDAR_DOC = /"kind"\s*:\s*"pqc-readiness-scan (?:deprecation calendar|advisory map)"/;
/** Declarations and verifications files (evidence CBOM): vendor claims and device-test records, not call sites. */
const IS_EVIDENCE_DOC = /"kind"\s*:\s*"pqc-readiness-scan (?:declarations|verifications)"/;

/** What data document a file IS, judged by its parsed structure, never by a substring.
 *  Red team round 6 (F4): two keys were enough to take ANY .json out of the scan, package.json included.
 *  Now a manifest name is never a data document, every top-level key must belong to the document type
 *  (exactly the keys this tool writes, or the keys the CycloneDX / SARIF specification defines), and the
 *  shape each type needs is checked. */
const excludedDocs = [];
const keysWithin = (o, allowed) => Object.keys(o).every((k) => allowed.has(k));
const isPlainObject = (x) => !!x && typeof x === 'object' && !Array.isArray(x);
/** CycloneDX 1.6 top-level properties (bom-1.6.schema.json; earlier versions use a subset). */
const CDX_KEYS = new Set(['$schema', 'bomFormat', 'specVersion', 'serialNumber', 'version', 'metadata', 'components', 'services',
  'externalReferences', 'dependencies', 'compositions', 'properties', 'vulnerabilities', 'annotations', 'formulation',
  'declarations', 'definitions', 'signature']);
/** SARIF 2.1.0 sarifLog properties. */
const SARIF_KEYS = new Set(['$schema', 'version', 'runs', 'inlineExternalProperties', 'properties']);
/** The baseline this tool writes (same keys since v1.1.0). */
const BASELINE_KEYS = new Set(['tool', 'version', 'created_at', 'note', 'counts', 'files_scanned', 'coverage_limits']);
/** The national profiles (v1.4.0), the deprecation calendar and the advisory maps (v1.5.0) shipped with this tool. */
const PROFILE_KEYS = new Set(['kind', 'id', 'name', 'country', 'authority', 'scope', 'disclaimer', 'sources', 'hybrid', 'targets', 'rules', 'security_level']);
const CALENDAR_KEYS = new Set(['kind', 'compiled_on', 'maintenance', 'sources', 'classes', 'pending_revisions', 'rules']);
const ADVISORY_KEYS = new Set(['kind', 'id', 'name', 'disclaimer', 'source', 'actions']);
const DECLARATIONS_KEYS = new Set(['kind', 'version', 'declarations']);
const VERIFICATIONS_KEYS = new Set(['kind', 'version', 'verifications']);
function dataDocKind(f, text) {
  if (!/\.(?:json|sarif)$/i.test(f)) return null;
  if (MANIFEST_RE.test(path.basename(f))) return null;
  if (!IS_INVENTORY_DOC.test(text.slice(0, 4096)) && !IS_PROFILE_DOC.test(text.slice(0, 4096)) && !IS_CALENDAR_DOC.test(text.slice(0, 4096))
    && !IS_EVIDENCE_DOC.test(text.slice(0, 4096))) return null;
  let o;
  try { o = JSON.parse(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text); } catch { return null; }
  if (!isPlainObject(o)) return null;
  if (o.bomFormat === 'CycloneDX' && typeof o.specVersion === 'string' && keysWithin(o, CDX_KEYS)
    && (o.components === undefined || Array.isArray(o.components)) && (o.metadata === undefined || isPlainObject(o.metadata))) return 'inventoryDoc';
  if (Array.isArray(o.runs) && ((typeof o.$schema === 'string' && /sarif/i.test(o.$schema)) || o.version === '2.1.0') && keysWithin(o, SARIF_KEYS)
    && o.runs.every((r) => isPlainObject(r) && isPlainObject(r.tool) && isPlainObject(r.tool.driver))) return 'inventoryDoc';
  if (o.tool === 'pqc-readiness-scan' && isPlainObject(o.counts) && keysWithin(o, BASELINE_KEYS)
    && Object.values(o.counts).every((v) => typeof v === 'number')) return 'inventoryDoc';
  if (o.kind === 'pqc-readiness-scan national profile' && keysWithin(o, PROFILE_KEYS)) return 'profileDoc';
  if (o.kind === 'pqc-readiness-scan deprecation calendar' && keysWithin(o, CALENDAR_KEYS)) return 'calendarDoc';
  if (o.kind === 'pqc-readiness-scan advisory map' && keysWithin(o, ADVISORY_KEYS)) return 'calendarDoc';
  // Exact keys AND the array the kind needs: a file that only borrows the kind string stays scanned.
  if (o.kind === 'pqc-readiness-scan declarations' && keysWithin(o, DECLARATIONS_KEYS) && Array.isArray(o.declarations)) return 'evidenceDoc';
  if (o.kind === 'pqc-readiness-scan verifications' && keysWithin(o, VERIFICATIONS_KEYS) && Array.isArray(o.verifications)) return 'evidenceDoc';
  return null;
}

function walk(dir, acc = [], depth = 0) {
  if (acc.length >= MAX_FILES) { skipped.fileCap = true; return acc; }
  if (depth > MAX_DEPTH) { skipped.depthCap++; return acc; }
  let entries = [];
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { skipped.unreadable++; return acc; }
  // Evidence CBOM: the order of the walk decides which 200 locations are listed and which files a cap
  // keeps, so it is fixed (by name, code unit order) for the document to be the same on every file
  // system. Only in that mode, so the default outputs stay as v1.6.0 wrote them.
  if (EVIDENCE) entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const e of entries) {
    if (acc.length >= MAX_FILES) { skipped.fileCap = true; break; }
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIR.has(e.name)) { skipped.skippedDirs.add(e.name); continue; }
      if (e.name.startsWith('.') && e.name !== '.github') continue;
      walk(p, acc, depth + 1);
    } else if (e.isFile()) {
      const ext = path.extname(e.name).toLowerCase();
      if (MANIFEST_RE.test(e.name) || KEYFILE_RE.test(e.name) || CODE_EXT.has(ext) || DOC_EXT.has(ext) || CERT_DER_EXT.has(ext)) acc.push(p);
    }
    // Los enlaces simbólicos no son ni isDirectory() ni isFile(), así que caen aquí y se ignoran.
    // Es lo correcto: seguirlos permite bucles infinitos y salir del árbol que nos pidieron.
  }
  return acc;
}

/** Una copia global de cada expresión, para contar OCURRENCIAS y no solo «hubo una en la línea». */
const globalOf = new Map();
const asGlobal = (re) => {
  if (!globalOf.has(re)) globalOf.set(re, new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g'));
  const g = globalOf.get(re); g.lastIndex = 0; return g;
};

try {
  if (!fs.statSync(ROOT).isDirectory()) {
    console.error(`  path: ${clean(ROOT)} is not a directory.`);
    process.exit(2);
  }
} catch {
  console.error(`  path: ${clean(ROOT)} does not exist. Nothing was scanned.`);
  process.exit(2);
}

// F4: tope de trabajo TOTAL y plazo. Los topes por archivo y por número de archivos acotan cada
// dimensión por separado, pero su producto permitía 39 GiB y más de una hora de CI facturada sin
// un solo aviso. El plazo se puede subir con PQC_TIMEOUT_MS si alguien tiene un repo enorme.
const MAX_TOTAL_BYTES = 512 * 1024 * 1024;
const DEADLINE_MS = Number(process.env.PQC_TIMEOUT_MS || 180000);
/** Lines to skip: the base64 body of a PEM block, only when it is unmistakably one. Red team rounds 3
 *  and 4: a skip that trusted the character set, or RFC 1421 headers, let a PR hide `KEYTYPE=rsa`,
 *  `openssl genrsa` or `generateKeyPairSync("rsa")` from fail-on-increase. All of these must hold, or
 *  nothing is skipped, and header lines are NEVER skipped (they are always scanned):
 *    1. the label is a known PEM type and the block is closed by `-----END <same label>-----`;
 *    2. RFC 1421 headers only on `(RSA|EC|DSA) PRIVATE KEY`, right after BEGIN and exactly
 *       `Proc-Type: 4,ENCRYPTED`, `DEK-Info: <cipher>,<hex IV>`, one blank line;
 *    3. every body line is strict base64 (`=` only as final padding), all but the last of one width
 *       between 48 and 76, the last no wider, and the body is at least 44 characters or 2 lines;
 *    4. the decoded body is what that label holds: a DER SEQUENCE whose outer length is exactly the
 *       decoded length, `openssh-key-v1\0` for OpenSSH keys, or (encrypted legacy keys) ciphertext of
 *       at least 64 bytes in whole 8-byte blocks. */
/** Files whose PEM bodies may be skipped: certificate and key files by extension, and OpenSSH private
 *  key files recognised by name (KEYFILE_RE). Everything else is scanned whole, as in v1.5.0. */
const PEM_SKIP_EXT = new Set(['.pem', '.crt', '.cer', '.csr', '.key', '.pub']);
const PEM_SKIP_FILE = (base) => PEM_SKIP_EXT.has(path.extname(base).toLowerCase()) || /^id_(?:rsa|dsa|ecdsa|ed25519)$/.test(base);
const PEM_LABELS = /^(?:CERTIFICATE|TRUSTED CERTIFICATE|X509 CRL|CERTIFICATE REQUEST|NEW CERTIFICATE REQUEST|PKCS7|CMS|(?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY|(?:RSA )?PUBLIC KEY|DH PARAMETERS|EC PARAMETERS|OPENSSH PRIVATE KEY)$/;
function derWhole(bytes) {
  if (bytes.length < 2 || bytes[0] !== 0x30) return false;
  let len = bytes[1]; let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4 || bytes.length < 2 + n) return false;
    len = 0;
    for (let k = 0; k < n; k++) len = len * 256 + bytes[2 + k];
    hdr = 2 + n;
  }
  return hdr + len === bytes.length;
}
function pemBodyRanges(lines) {
  const skip = new Set();
  for (let i = 0; i < lines.length; i++) {
    const m = /^-----BEGIN ([A-Z0-9 ]{1,64})-----$/.exec(lines[i].trim());
    if (!m) continue;
    const label = m[1];
    const end = `-----END ${label}-----`;
    let j = i + 1;
    let encrypted = false;
    if (/^(?:RSA|EC|DSA) PRIVATE KEY$/.test(label) && (lines[j] || '').trim() === 'Proc-Type: 4,ENCRYPTED') {
      if (!/^DEK-Info: [A-Z0-9-]{3,32},[0-9A-F]{16,32}$/.test((lines[j + 1] || '').trim()) || (lines[j + 2] || '').trim() !== '') { i = j; continue; }
      encrypted = true; j += 3;
    }
    const first = j; const b64 = []; let closed = false; let ok = true;
    for (; j < lines.length; j++) {
      const t = lines[j].trim();
      if (t === end) { closed = true; break; }
      if (!/^[A-Za-z0-9+/]{1,76}={0,2}$/.test(t)) { ok = false; break; }
      b64.push(t);
    }
    if (closed && ok && b64.length && PEM_LABELS.test(label)) {
      const w = b64[0].length;
      const widthsOk = b64.length === 1 ? w <= 76 : (w >= 48 && w <= 76 && b64.slice(0, -1).every((x) => x.length === w) && b64[b64.length - 1].length <= w);
      const body = b64.join('');
      const sizeOk = body.length >= 44 || b64.length >= 2;
      const padOk = body.length % 4 === 0 && b64.slice(0, -1).every((x) => !x.includes('='));
      let contentOk = false;
      if (widthsOk && sizeOk && padOk) {
        const bytes = Buffer.from(body, 'base64');
        if (encrypted) contentOk = bytes.length >= 64 && bytes.length % 8 === 0;
        else if (label === 'OPENSSH PRIVATE KEY') contentOk = bytes.subarray(0, 15).toString('latin1') === 'openssh-key-v1\0';
        else contentOk = derWhole(bytes);
      }
      if (contentOk) for (let k = first; k < j; k++) skip.add(k);
    }
    i = closed ? j : Math.max(i, j - 1);
  }
  return skip;
}
const startedAt = Date.now();
let totalBytes = 0;

const files = walk(ROOT);
const found = new Map();      // id -> {def,name,why,hits:[],code,comment,test,negated,lines}
const resistant = new Map();  // id -> {def,name,count}
const review = new Map();     // id -> {def,name,hits:[],code,comment,doc,test,negated,codeLines,truncated}
const profileCounts = {};     // solo con perfiles: conjuntos de parametros post-cuanticos, en codigo
/**
 * Certificados X.509 del repositorio (politica del Chrome Root Program sobre claves P-256 de CA,
 * 2026-12-03). El modulo se importa cuando un archivo PUEDE tener un certificado (un marcador PEM,
 * o un binario con extension de certificado que empieza como DER); importarlo no cambia ninguna
 * salida. CERTS solo nace cuando un bloque se lee como X.509, o cuando uno con forma de
 * certificado no se puede leer: un repositorio sin certificados (o con solo una plantilla PEM en
 * el codigo, o con solo claves .der) produce exactamente los mismos bytes que antes.
 */
let CERT_MOD = null;
async function certModule() {
  if (CERT_MOD) return CERT_MOD;
  const mod = await import('./certificates.mjs');
  const errs = mod.validatePolicy(mod.CHROME_P256_POLICY);
  if (errs.length) { console.error(`  certificates: the Chrome P-256 policy failed validation: ${errs.join('; ')}`); process.exit(2); }
  CERT_MOD = mod;
  return mod;
}
let CERTS = null;             // { mod, map: fingerprint -> {info, role, format, locations}, stats }
const certState = (mod) => (CERTS ||= { mod, map: new Map(), stats: { parsed: 0, distinct: 0, unparsed: 0 }, seen: new Map() });
/** Un certificado malformado es «no se pudo leer», nunca un fallo del pase entero. */
function recordCert(C, der, where) {
  let info = null;
  try {
    // El mismo DER repetido (un bundle con mil copias) se analiza una vez: verificar la firma
    // de cada copia costaba 18 s en un archivo de 2 MB.
    const h = crypto.createHash('sha256').update(der).digest('hex');
    if (C.seen.has(h)) info = C.seen.get(h);
    else { info = C.mod.inspect(der); C.seen.set(h, info); }
  } catch { info = null; }
  if (!info) { C.stats.unparsed++; return false; }
  C.stats.parsed++;
  let role = null;
  try { role = C.mod.classify(info); } catch { C.stats.parsed--; C.stats.unparsed++; return false; }
  if (!C.map.has(info.fingerprint256)) { C.map.set(info.fingerprint256, { info, role, format: where.format, locations: [] }); C.stats.distinct++; }
  const e = C.map.get(info.fingerprint256);
  if (e.locations.length < MAX_LOCATIONS) e.locations.push({ file: where.file, line: where.line, context: where.context });
  return true;
}

for (const f of files) {
  if (Date.now() - startedAt > DEADLINE_MS) { skipped.deadline = true; break; }
  if (totalBytes > MAX_TOTAL_BYTES) { skipped.byteBudget = true; break; }

  // No escanear nuestras PROPIAS salidas. Un CBOM contiene por definicion los nombres de los
  // algoritmos que inventaria, asi que leerlo infla las cifras con hallazgos que son nuestro propio
  // informe: en una prueba, un repositorio con 3 lineas reales reportaba 15 ocurrencias, 12 de
  // ellas leidas del cbom.json recien escrito. Y no es solo un artefacto de la misma corrida:
  // cualquiera que COMMITEE su CBOM, que es justo lo que recomendamos, envenenaria todos los pases
  // siguientes. Se excluye por ruta y, para los documentos ya commiteados, por contenido.
  if (OWN_OUTPUTS.has(path.resolve(f))) { skipped.ownOutput++; continue; }
  // The declarations and verifications given to this run, whatever their extension: vendor claims are
  // not call sites (their family ids would otherwise be counted as findings).
  if (EVIDENCE && EVIDENCE.inputs.has(path.resolve(f))) { skipped.evidenceDoc++; continue; }

  let text = '';
  try {
    if (fs.statSync(f).size > MAX_BYTES) { skipped.tooBig++; continue; }
    // Leer bytes y decidir la codificación. Con readFileSync(f,'utf8') un archivo UTF-16 se
    // convierte en "c\0o\0n\0s\0t\0", así que ninguna expresión casa nunca: el peor de los
    // casos, porque la lectura TRIUNFA y entonces el informe afirma haber cubierto el archivo.
    const buf = fs.readFileSync(f);
    // Un certificado DER es binario por definicion, pero no siempre lleva un byte NUL en sus
    // primeros 8 KiB (un nombre largo lo empuja mas alla): con extension de certificado y forma
    // de certificado X.509 se intenta como DER ANTES de decidir si es texto. Un .der que no tiene
    // esa forma (una clave, una CRL) no es un certificado: no se cuenta ni como archivo leido,
    // como antes de esta version, que ni siquiera abria los .der.
    const ext0 = path.extname(f).toLowerCase();
    if (CERT_DER_EXT.has(ext0) && buf[0] === 0x30) {
      const mod = await certModule();
      if (mod.looksLikeCertificate(buf)) {
        const rel0 = (path.relative(ROOT, f) || path.basename(f)).split(path.sep).join('/');
        recordCert(certState(mod), buf, { file: rel0, line: 1, format: 'der', context: TEST_PATH.test(rel0) ? 'test' : 'repo' });
        totalBytes += buf.length;
        continue;
      }
    }
    // Un .der que en realidad es PEM (texto con un marcador «-----BEGIN ») no se descarta en
    // silencio: sigue por el camino de texto como archivo de certificado.
    if (ext0 === '.der' && !buf.includes('-----BEGIN ')) { skipped.nonCertDer++; continue; }
    if (buf.length >= 2 && buf[0] === 0xFF && buf[1] === 0xFE) text = buf.toString('utf16le');
    else if (buf.length >= 2 && buf[0] === 0xFE && buf[1] === 0xFF) { buf.swap16(); text = buf.toString('utf16le'); }
    else if (buf.subarray(0, 8192).includes(0)) { skipped.notUtf8++; continue; }
    else text = buf.toString('utf8');
    totalBytes += buf.length;
  } catch { skipped.unreadable++; continue; }

  // Un inventario ajeno tambien es un inventario: si el archivo ES un CBOM o un SARIF, sus
  // menciones de algoritmos son metadatos de un informe, no sitios donde se ejecute criptografia.
  // Red team (v1.7 ronda 1): reconocer el documento solo por un texto en los primeros 4 KB dejaba que un
  // `.js` con `// "bomFormat": "CycloneDX"` en la primera linea saliera del barrido entero y su codigo
  // vulnerable no contara para la puerta. Ahora hace falta un `.json`/`.sarif` que PARSEE y cuya
  // estructura de primer nivel sea de verdad ese documento.
  const docKind = dataDocKind(f, text);
  if (docKind) { skipped[docKind]++; if (excludedDocs.length < 20) excludedDocs.push(path.relative(ROOT, f).split(path.sep).join('/')); continue; }

  // Separadores POSIX siempre. Un CBOM se archiva, se difunde y se compara; con los separadores
  // nativos de Windows el mismo repositorio produciría dos documentos distintos.
  const rel = (path.relative(ROOT, f) || path.basename(f)).split(path.sep).join('/');
  const base = path.basename(f);
  const ext = path.extname(f).toLowerCase();
  const isManifest = MANIFEST_RE.test(base);
  const isDoc = DOC_EXT.has(ext);
  const isTestPath = TEST_PATH.test(rel);
  const lines = text.split('\n');
  /** How a match in this file is known, for the evidence CBOM: a manifest, a key/certificate file's text, or source. */
  const srcKind = isManifest ? 'manifest' : (KEYFILE_RE.test(base) || PEM_SKIP_FILE(base)) ? 'keyfile' : 'source';

  if (text.includes('-----BEGIN CERTIFICATE-----')) {
    const mod = await certModule();
    const context = isDoc ? 'doc' : isTestPath ? 'test' : 'repo';
    const certFile = CERT_DER_EXT.has(ext) || ext === '.pem';
    // Lineal y con plazo: el plazo global se comprueba tambien DENTRO del archivo.
    const r = mod.pemBlocks(text, { certFile, deadline: startedAt + DEADLINE_MS });
    for (const b of r.blocks) {
      if (!b.real) continue;   // plantilla o esbozo en codigo fuente: no es un certificado
      if (b.der) recordCert(certState(mod), b.der, { file: rel, line: b.line, format: 'pem', context });
      else certState(mod).stats.unparsed++;   // base64 invalido entre los marcadores: contado, no adivinado
    }
    if (r.dangling && certFile) certState(mod).stats.unparsed++;
    if (r.capped) skipped.pemCap++;
    // El plazo se mira tambien al volver: el ultimo bloque pudo consumirlo entero.
    if (r.deadlineHit || Date.now() - startedAt > DEADLINE_MS) { skipped.deadline = true; break; }
  }

  // Cuerpo base64 de un bloque PEM («-----BEGIN X-----» … «-----END X-----»): no es código, y el base64
  // aleatorio de un certificado o una clave contiene de vez en cuando «/RSA+» o «+MODP/», que las reglas
  // de texto tomaban por un uso de RSA o de Diffie-Hellman (~1 % de los certificados RSA-3072). Las
  // líneas de los marcadores se siguen escaneando (la regla de material de claves vive ahí). Solo se
  // salta un bloque cerrado, de base64 estricto y ancho fijo, que decodifica a DER: ver pemBodyRanges.
  // Fail-closed (red team ronda 6, F2): el salto SOLO se aplica en archivos de certificado o de clave por
  // extension (.pem .crt .cer .csr .key .pub) y en las claves privadas OpenSSH sin extension que el barrido
  // reconoce por nombre (id_rsa, id_ecdsa...). Una lista de archivos «que se ejecutan» nunca esta completa
  // (PowerShell, .gitlab-ci.yml, action.yml, tox.ini, os.system, execSync, Taskfile, Jenkins, compose...):
  // cualquier otro archivo se escanea entero, como en v1.5.0, y un bloque PEM fabricado no esconde nada.
  const pemSkip = !PEM_SKIP_FILE(base) || !text.includes('-----BEGIN ') ? new Set() : pemBodyRanges(lines);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (pemSkip.has(i)) continue;
    // El tope anterior era de 1000 caracteres, y los bundles minificados y los lockfiles de una
    // sola línea son precisamente donde se esconde la criptografía de terceros: dos bundles con la
    // misma criptografía daban veredictos opuestos solo por la longitud de la línea.
    if (line.length > MAX_LINE) { skipped.longLines++; continue; }

    // Clasificación de la evidencia. Un hallazgo en una línea que PROHÍBE el algoritmo, en un
    // comentario, en documentación o en un vector de prueba sigue siendo información que va al
    // inventario, pero no es un sitio donde el algoritmo vive, así que no va al titular.
    const negated = NEGATION.test(line);
    const regions = negated || isDoc ? null : commentRegions(line);
    const inComment = (idx) => regions !== null && regions.some(([a, b]) => idx >= a && idx < b);
    const kindAt = (idx) => (negated ? 'negated' : isDoc ? 'doc' : inComment(idx) ? 'comment' : isTestPath ? 'test' : 'code');

    const hybrid = hybridSpans(line);
    for (const v of VULNERABLE) {
      if (v.manifestOnly && !isManifest) continue;
      let ms = [...line.matchAll(asGlobal(v.re))];
      if (hybrid && ms.length) {
        let h = 0;   // both lists are ordered: one merged pass
        ms = ms.filter((m) => {
          while (h < hybrid.names.length && hybrid.names[h][1] <= m.index) h++;
          return !(h < hybrid.names.length && m.index >= hybrid.names[h][0]);
        });
      }
      if (!ms.length) continue;
      if (!found.has(v.id)) {
        found.set(v.id, { def: v, name: v.name, why: v.why, hits: [], lines: 0, codeLines: 0,
          code: 0, comment: 0, doc: 0, test: 0, negated: 0, truncated: false, bySrc: { source: 0, manifest: 0, keyfile: 0 } });
      }
      const e = found.get(v.id);
      e.lines++;
      let codeHere = 0;
      for (const m of ms) e[kindAt(m.index)]++;   // ocurrencias REALES: 10 menciones en una línea cuentan 10
      for (const m of ms) if (kindAt(m.index) === 'code') codeHere++;
      e.bySrc[srcKind] += codeHere;
      if (codeHere) {
        // Contadas aparte: decir «1 ocurrencia en 2 líneas» porque una de ellas era una prohibición
        // es una contradicción en la misma frase, y quien la lea dejará de creerse el resto.
        e.codeLines++;
        if (e.hits.length < MAX_LOCATIONS) e.hits.push({ file: rel, line: i + 1 });
        else e.truncated = true;
        if (hybrid && v.primitive !== 'pke') {
          const listOf = hybrid.cursor();
          // `-X25519` in an OpenSSL group list removes the group, so it is not offered.
          const offered = ms.some((m) => { const l = listOf(m.index); return hybrid.lists.has(l) && kindAt(m.index) === 'code'
            && (v.primitive === 'key-agree' || CURVE_NAME.test(m[0])) && !/(?:^|[^A-Za-z0-9])-$/.test(line.slice(Math.max(0, m.index - 2), m.index)); });
          if (offered) { e.fallback = (e.fallback || 0) + 1; (e.fallbackHits ||= []).length < MAX_LOCATIONS && e.fallbackHits.push({ file: rel, line: i + 1 }); }
        }
      }
    }
    for (const r of RESISTANT) {
      const ms = [...line.matchAll(asGlobal(r.re))];
      if (!ms.length) continue;
      if (!resistant.has(r.id)) resistant.set(r.id, { def: r, name: r.name, count: 0 });
      const re0 = resistant.get(r.id);
      re0.count += ms.length;
      // The main CBOM counts every mention of a resistant family; the evidence CBOM also needs where the
      // ones in code are, and which were only mentions.
      if (EVIDENCE) {
        re0.ev ||= { bySrc: { source: 0, manifest: 0, keyfile: 0 }, code: 0, aside: 0, hits: [], truncated: false };
        let codeHere = 0;
        for (const m of ms) { if (kindAt(m.index) === 'code') codeHere++; else re0.ev.aside++; }
        if (codeHere) {
          re0.ev.code += codeHere; re0.ev.bySrc[srcKind] += codeHere;
          if (re0.ev.hits.length < MAX_LOCATIONS) re0.ev.hits.push({ file: rel, line: i + 1 });
          else re0.ev.truncated = true;
        }
      }
    }
    // Mismo desglose de evidencia que los vulnerables: un aviso que se disparara por una mencion en
    // la documentacion seria ruido, y las ubicaciones solo se guardan cuando el uso es codigo real.
    for (const r of UNDER_REVIEW) {
      const ms = [...line.matchAll(asGlobal(r.re))];
      // Contexto evaluado UNA vez por linea (lineal). Antes iba dentro del patron como
      // (?=[^\n]*...) / (?<=...[^\n]*), que re-recorre la linea en cada aparicion: O(k*n).
      // Sin doble conteo: un token suelto dentro de un acierto de r.re no suma. Ambas listas salen
      // ordenadas y sin solapes, asi que basta un recorrido conjunto (lineal; un .some() por token
      // volvia a ser O(k^2) con una linea densa de PRISM_id junto a «isogeny»).
      if (r.ctx && r.ctx.test(line)) {
        const base = ms.length; let j = 0;
        for (const m of line.matchAll(asGlobal(r.reCtx))) {
          while (j < base && ms[j].index + ms[j][0].length <= m.index) j++;
          if (!(j < base && m.index >= ms[j].index)) ms.push(m);
        }
      }
      if (!ms.length) continue;
      if (!review.has(r.id)) {
        review.set(r.id, { def: r, name: r.name, hits: [], codeLines: 0,
          code: 0, comment: 0, doc: 0, test: 0, negated: 0, truncated: false, bySrc: { source: 0, manifest: 0, keyfile: 0 } });
      }
      const e = review.get(r.id);
      let codeHere = 0;
      for (const m of ms) { const k = kindAt(m.index); e[k]++; if (k === 'code') codeHere++; }
      e.bySrc[srcKind] += codeHere;
      if (codeHere) {
        e.codeLines++;
        if (e.hits.length < MAX_LOCATIONS) e.hits.push({ file: rel, line: i + 1 });
        else e.truncated = true;
      }
    }
    if (SUBJECT_DETECT) SUBJECT_DETECT.detectLine(line, kindAt, profileCounts);
  }
}

/** What a classical group next to a hybrid one means. A note: it changes no count, badge, baseline or gate. */
const fallbackNote = (e) => `${e.fallback} line(s) list this next to a post-quantum hybrid: a peer without the hybrid can still negotiate the classical option, and that session has no post-quantum protection. Removing it is a compatibility decision.`;

/** Ocurrencias que cuentan para el titular: solo las que están en código real. */
const codeOf = (e) => e.code;
/** Las demás, que van al inventario pero no al número grande. */
const asideOf = (e) => e.comment + e.doc + e.test + e.negated;
const totalHits = [...found.values()].reduce((n, e) => n + codeOf(e), 0);
const totalAside = [...found.values()].reduce((n, e) => n + asideOf(e), 0);
const codeFamilies = [...found.values()].filter((e) => codeOf(e) > 0).length;
const serial = 'urn:uuid:' + crypto.randomUUID();

/** Evaluacion por perfil. Las familias clasicas usan las MISMAS cifras de codigo que el titular. */
let profileEval = null;
if (PROFILES) {
  for (const [id, sub] of Object.entries(PROFILES.mod.SUBJECTS)) {
    if (sub.from && found.has(sub.from) && codeOf(found.get(sub.from)) > 0) profileCounts[id] = codeOf(found.get(sub.from));
  }
  profileEval = PROFILES.mod.evaluate(PROFILES.list, profileCounts);
}
const now = new Date().toISOString();
/** Calendario: solo las familias clasicas en CODIGO, las mismas cifras que el titular. */
let calendarEval = null;
if (CALENDAR) {
  const detected = {};
  for (const id of Object.keys(CALENDAR.mod.FAMILIES)) if (found.has(id) && codeOf(found.get(id)) > 0) detected[id] = codeOf(found.get(id));
  calendarEval = CALENDAR.mod.evaluate(CALENDAR.cal, detected, CALENDAR.mod.parseAsOf(CALENDAR_AS_OF_RAW, now));
}
/** Certificados con clave P-256: aviso, no hallazgo. null si el repositorio no tiene ninguno. */
const certSum = CERTS ? CERTS.mod.summarize(CERTS.map, CERTS.stats) : null;
/** Mapa de avisos: que evidencia de este escaneo existe, por identificador. */
let advisoryEval = null;
if (ADVISORIES) {
  const present = {};
  for (const [id, e] of found) if (codeOf(e) > 0) present[`family:${id}`] = codeOf(e);
  for (const [id, e] of resistant) if (e.count > 0) present[`resistant:${id}`] = e.count;
  for (const [id, n] of Object.entries(profileCounts)) if (n > 0) present[`subject:${id}`] = n;
  if (BASELINE_PATH && fs.existsSync(BASELINE_PATH)) present.baseline = 1;
  advisoryEval = ADVISORIES.mod.evaluate(ADVISORIES.list, present);
}

// CycloneDX 1.6 with cryptographic-asset components (CBOM / ECMA-424).
//
// `implementationPlatform: 'generic'` is deliberate: the canonical cyclonedx-cli emits an
// `xsi:nil` element when it is absent, which makes the XML it produces fail XML-schema
// validation. A legal, honest value here keeps the conversion anyone's pipeline may run usable.
//
// `executionEnvironment: 'unknown'` is also deliberate, and is the honest answer. A static scan
// over source text has no evidence about where the algorithm executes: the match could be a
// comment, a config string, a PKCS#11 call into a hardware module. Asserting 'software-plain-ram'
// would contradict this tool's own stated limits two screens above.
/** Same text as evidence.mjs LEVEL_BASIS (a suite check keeps them equal): the main CBOM does not load
 *  evidence.mjs unless the evidence CBOM is asked for. */
const LEVEL_BASIS = 'Lowest NIST category of the family: the parameter set was not determined, so a higher category is not claimed.';
const levelBasisProp = (def) => (def.levelBasis ? [{ name: 'fractalai:nist_level_basis', value: LEVEL_BASIS }] : []);
const assetBase = (def) => ({
  assetType: 'algorithm',
  algorithmProperties: {
    primitive: def.primitive,
    executionEnvironment: 'unknown',
    implementationPlatform: 'generic',
    cryptoFunctions: def.fns,
    ...(def.nistQuantum !== undefined ? { nistQuantumSecurityLevel: def.nistQuantum } : {}),
    ...(def.classical !== undefined ? { classicalSecurityLevel: def.classical } : {}),
  },
  // `oid` se OMITE cuando no se conoce. Emitir la cadena vacía afirma que el OID es la cadena
  // vacía, no que no se determinó, y adivinarlo sería peor: los OID son por variante.
  ...(def.oid ? { oid: def.oid } : {}),
});

/** Archivos leidos. Un .der que no es un certificado (una clave, una CRL) no cuenta: esta version
 *  lo abre solo para mirar si es un certificado, y las anteriores ni lo abrian. */
const filesScanned = files.length - skipped.nonCertDer;
const truncationNotes = [];
if (skipped.fileCap) truncationNotes.push(`the ${MAX_FILES}-file cap was reached, so the scan is INCOMPLETE`);
if (skipped.depthCap) truncationNotes.push(`${skipped.depthCap} directory branch(es) deeper than ${MAX_DEPTH} levels were not entered`);
if (skipped.tooBig) truncationNotes.push(`${skipped.tooBig} file(s) over ${MAX_BYTES} bytes were skipped`);
if (skipped.longLines) truncationNotes.push(`${skipped.longLines} line(s) over ${MAX_LINE} characters were not matched`);
if (skipped.pemCap) truncationNotes.push(`${skipped.pemCap} file(s) held more than ${CERT_MOD ? CERT_MOD.MAX_PEM_BLOCKS : ''} certificate blocks; only the first ones were read`);
if (skipped.notUtf8) truncationNotes.push(`${skipped.notUtf8} file(s) were not UTF-8 text and were not matched`);
/**
 * Dos listas, y la diferencia importa.
 *
 * `truncationNotes` es cobertura PERDIDA de su codigo: un archivo demasiado grande, uno que no es
 * UTF-8, un tope alcanzado. Eso degrada el resultado y tiene que gritarlo, porque un barrido
 * truncado leido como limpio es la peor cosa que puede hacer esta herramienta.
 *
 * `deliberateNotes` es lo que excluimos A PROPOSITO: nuestras propias salidas y cualquier documento
 * que YA es un inventario. Eso no es menos cobertura de su codigo, es precision. Meterlo en el mismo
 * saco hacia que cada corrida normal dijera «barrido parcial», y una alarma que suena siempre deja
 * de ser una alarma: a la tercera vez nadie la mira, justo el dia en que es verdad.
 */
const deliberateNotes = [];
if (skipped.ownOutput) deliberateNotes.push(`${skipped.ownOutput} of this scan's own output file(s) were excluded on purpose`);
if (skipped.inventoryDoc) deliberateNotes.push(`${skipped.inventoryDoc} existing CBOM/SARIF inventory document(s) were excluded on purpose: their algorithm names are report metadata, not call sites`);
if (skipped.profileDoc) deliberateNotes.push(`${skipped.profileDoc} national-profile data file(s) were excluded on purpose: they quote national guides, they are not call sites`);
if (skipped.evidenceDoc) deliberateNotes.push(`${skipped.evidenceDoc} declarations or verifications file(s) were excluded on purpose: they record vendor claims and device tests, they are not call sites`);
if (skipped.calendarDoc) deliberateNotes.push(`${skipped.calendarDoc} deprecation-calendar or advisory-map data file(s) were excluded on purpose: they quote official texts, they are not call sites`);
// The only note that carries names of the scanned repository. Kept as one value so seal can leave it out.
const excludedNamesNote = excludedDocs.length ? `excluded data document(s): ${excludedDocs.map(mdCode).join(', ')}${skipped.inventoryDoc + skipped.profileDoc + skipped.calendarDoc + skipped.evidenceDoc > excludedDocs.length ? ' …' : ''}` : null;
if (excludedNamesNote) deliberateNotes.push(excludedNamesNote);
if (skipped.deadline) truncationNotes.push(`the ${DEADLINE_MS}ms deadline was reached, so the scan is INCOMPLETE (raise PQC_TIMEOUT_MS)`);
if (skipped.byteBudget) truncationNotes.push(`the ${MAX_TOTAL_BYTES}-byte total budget was reached, so the scan is INCOMPLETE`);
if (skipped.unreadable) truncationNotes.push(`${skipped.unreadable} path(s) could not be read`);
if (skipped.skippedDirs.size) truncationNotes.push(`these directory names were skipped by default and may contain cryptography: ${[...skipped.skippedDirs].sort().join(', ')}`);

/** El documento lo cuenta TODO: quien reciba el archivo sin ver el log debe poder auditar ambas. */
const coverageNotes = [...truncationNotes, ...deliberateNotes];
/** What seal transmits as coverage: the same notes, counts only, without any file name (red team round 6, F1). */
const coverageNotesForTransmission = coverageNotes.filter((n) => n !== excludedNamesNote);

const cbom = {
  $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  serialNumber: serial,
  version: 1,
  metadata: {
    timestamp: now,
    tools: { components: [{ type: 'application', 'bom-ref': 'tool/pqc-readiness-scan', name: 'pqc-readiness-scan', publisher: 'FRACTAL AI S.A.S.', version: TOOL_VERSION }] },
    properties: [
      { name: 'fractalai:scope', value: 'Static scan of manifests and source for quantum-vulnerable primitives. NOT a proof of absence: misses dynamic loading, vendored binaries, hardware modules and unrecognised abstractions. NOT a compliance certification.' },
      { name: 'fractalai:deadline', value: 'NIST IR 8547: RSA/ECDSA/ECDH/DH/DSA deprecated after 2030, disallowed after 2035.' },
      { name: 'fractalai:files_scanned', value: String(filesScanned) },
      { name: 'fractalai:occurrences_total', value: String(totalHits) },
      // La cobertura va DENTRO del documento. Quien reciba este archivo sin ver el log de CI debe
      // poder saber qué quedó fuera; si no, lo leerá como un barrido completo.
      { name: 'fractalai:coverage_limits', value: coverageNotes.length ? coverageNotes.join('; ') : 'No cap was hit: every matching file under the scanned path was read.' },
      ...(profileEval ? PROFILES.mod.cbomProperties(profileEval) : []),
      ...(calendarEval ? CALENDAR.mod.cbomProperties(calendarEval) : []),
      ...(advisoryEval ? ADVISORIES.mod.cbomProperties(advisoryEval) : []),
      ...(certSum ? CERTS.mod.cbomMetadata(certSum) : []),
    ],
  },
  components: [
    ...[...found.entries()].map(([id, e]) => ({
      type: 'cryptographic-asset',
      'bom-ref': `crypto/vulnerable/${id}`,
      name: e.name,
      cryptoProperties: assetBase(e.def),
      // `evidence.occurrences` es el campo de primera clase que CycloneDX 1.6 define para esto.
      // Antes las ubicaciones iban en propiedades propias, así que ninguna herramienta estándar
      // las mostraba y había que volver a parsear una cadena "archivo:línea".
      evidence: { occurrences: e.hits.map((h) => ({ location: h.file, line: h.line })) },
      properties: [
        { name: 'fractalai:quantum_vulnerable', value: 'true' },
        { name: 'fractalai:status', value: 'vulnerable' },
        // La urgencia va en el documento para que nadie la tenga que INFERIR. El comentario del
        // pull request la deducia del `primitive`, y eso daba mal RSA: su primitive es `pke` pero
        // su urgencia es `harvest`, porque un barrido estatico no puede saber si una referencia a
        // RSA es transporte de claves o firma. Dos lugares calculando lo mismo acaban discrepando.
        { name: 'fractalai:urgency', value: e.def.urgency },
        { name: 'fractalai:why_now', value: e.def.whyNow || '' },
        { name: 'fractalai:why', value: e.why },
        { name: 'fractalai:occurrences', value: String(codeOf(e)) },
        { name: 'fractalai:matching_lines', value: String(e.codeLines) },
        ...(e.fallback ? [{ name: 'fractalai:classical_fallback', value: fallbackNote(e) }] : []),
        // El desglose va al documento: una familia que solo aparece en comentarios, en
        // documentación, en vectores de prueba o en una línea que la PROHÍBE no es un sitio donde
        // el algoritmo vive, y contarla en el titular invertiría el sentido de un archivo de
        // endurecimiento. Se informa, no se esconde, y no se suma al número grande.
        ...(asideOf(e) ? [{ name: 'fractalai:mentions_not_counted',
          value: `${e.comment} in comments, ${e.doc} in documentation, ${e.test} in test material, ${e.negated} in lines that forbid or remove the algorithm. Reported for completeness; excluded from the occurrence count.` }] : []),
        ...(e.truncated ? [{ name: 'fractalai:locations_truncated',
          value: `Only the first ${MAX_LOCATIONS} locations are listed; the occurrence count above is the real total.` }] : []),
        ...(profileEval ? [PROFILES.mod.componentProperty(profileEval, id)].filter(Boolean) : []),
        ...(calendarEval ? [CALENDAR.mod.componentProperty(calendarEval, id)].filter(Boolean) : []),
      ],
    })),
    ...[...resistant.entries()].map(([id, e]) => ({
      type: 'cryptographic-asset',
      'bom-ref': `crypto/resistant/${id}`,
      name: e.name,
      cryptoProperties: assetBase(e.def),
      properties: [
        { name: 'fractalai:quantum_vulnerable', value: 'false' },
        { name: 'fractalai:status', value: 'resistant' },
        { name: 'fractalai:occurrences', value: String(e.count) },
        ...levelBasisProp(e.def),
      ],
    })),
    // Tercer estado. `quantum_vulnerable` sigue en 'false' porque NO se afirma que sea vulnerable;
    // lo que lo distingue es `fractalai:status` y el aviso, que viajan dentro del documento para
    // que ningun consumidor tenga que inferirlos. No suma a `occurrences_total` ni a nada mas.
    ...[...review.entries()].map(([id, e]) => ({
      type: 'cryptographic-asset',
      'bom-ref': `crypto/under-review/${id}`,
      name: e.name,
      cryptoProperties: assetBase(e.def),
      evidence: { occurrences: e.hits.map((h) => ({ location: h.file, line: h.line })) },
      properties: [
        { name: 'fractalai:quantum_vulnerable', value: 'false' },
        { name: 'fractalai:status', value: e.def.status },
        { name: 'fractalai:status_label', value: 'under review' },
        { name: 'fractalai:advisory', value: e.def.advisory.en },
        { name: 'fractalai:advisory_es', value: e.def.advisory.es },
        { name: 'fractalai:advisory_sources', value: e.def.advisory.links.join(' ') },
        { name: 'fractalai:counts_toward_findings', value: 'false' },
        { name: 'fractalai:occurrences', value: String(e.code) },
        { name: 'fractalai:matching_lines', value: String(e.codeLines) },
        ...(asideOf(e) ? [{ name: 'fractalai:mentions_not_counted',
          value: `${e.comment} in comments, ${e.doc} in documentation, ${e.test} in test material, ${e.negated} in lines that forbid or remove the algorithm.` }] : []),
        ...(e.truncated ? [{ name: 'fractalai:locations_truncated',
          value: `Only the first ${MAX_LOCATIONS} locations are listed; the occurrence count above is the real total.` }] : []),
        ...levelBasisProp(e.def),
      ],
    })),
    // Certificados con clave ECDSA P-256 (CA: aviso de la politica de Chrome; hoja: informativo).
    ...(certSum ? CERTS.mod.cbomComponents(certSum) : []),
  ],
};

/**
 * Evidence CBOM: built from the same scan, before ANY file is written, so an internal inconsistency
 * (a repeated bom-ref) stops the run with nothing on disk. It carries the scan itself and nothing that
 * depends on the date: national profiles, the calendar and advisory maps stay in the main CBOM.
 */
let evidenceDoc = null;
let evidenceEval = null;
if (EVIDENCE) {
  const EV = EVIDENCE.mod;
  const occ = (hits) => hits.map((h) => ({ location: h.file, line: h.line }));
  const withOcc = (identity, hits) => ({ identity, ...(hits.length ? { occurrences: occ(hits) } : {}) });
  const truncatedProp = (t) => (t ? [{ name: 'fractalai:locations_truncated', value: `Only the first ${MAX_LOCATIONS} locations are listed; the occurrence count is the real total.` }] : []);
  const levelOf = (def) => EV.withFamilyMinimum(assetBase(def), def);
  const levelBasis = (def) => (EV.FAMILY_MIN_LEVEL[def.id] !== undefined ? [{ name: 'fractalai:nist_level_basis', value: EV.LEVEL_BASIS }] : []);
  const detected = [
    ...[...found.entries()].map(([id, e]) => ({
      type: 'cryptographic-asset', 'bom-ref': `crypto/vulnerable/${id}`, name: e.name,
      cryptoProperties: assetBase(e.def),
      evidence: withOcc(EV.textIdentity(e.name, { ...e.bySrc, aside: asideOf(e) }), e.hits),
      properties: [
        { name: 'fractalai:quantum_vulnerable', value: 'true' },
        { name: 'fractalai:status', value: 'vulnerable' },
        { name: 'fractalai:urgency', value: e.def.urgency },
        { name: 'fractalai:occurrences', value: String(codeOf(e)) },
        { name: 'fractalai:matching_lines', value: String(e.codeLines) },
        { name: 'fractalai:counts_toward_findings', value: codeOf(e) > 0 ? 'true' : 'false' },
        ...(asideOf(e) ? [{ name: 'fractalai:mentions_not_counted', value: `${e.comment} in comments, ${e.doc} in documentation, ${e.test} in test material, ${e.negated} in lines that forbid or remove the algorithm.` }] : []),
        ...truncatedProp(e.truncated),
      ],
    })),
    ...[...resistant.entries()].map(([id, e]) => {
      const x = e.ev || { bySrc: { source: 0, manifest: 0, keyfile: 0 }, code: 0, aside: 0, hits: [], truncated: false };
      return {
        type: 'cryptographic-asset', 'bom-ref': `crypto/resistant/${id}`, name: e.name,
        cryptoProperties: levelOf(e.def),
        evidence: withOcc(EV.textIdentity(e.name, { ...x.bySrc, aside: x.aside }), x.hits),
        properties: [
          { name: 'fractalai:quantum_vulnerable', value: 'false' },
          { name: 'fractalai:status', value: 'resistant' },
          { name: 'fractalai:occurrences', value: String(e.count) },
          { name: 'fractalai:occurrences_in_code', value: String(x.code) },
          { name: 'fractalai:counts_toward_findings', value: 'false' },
          ...levelBasis(e.def),
          ...truncatedProp(x.truncated),
        ],
      };
    }),
    ...[...review.entries()].map(([id, e]) => ({
      type: 'cryptographic-asset', 'bom-ref': `crypto/under-review/${id}`, name: e.name,
      cryptoProperties: levelOf(e.def),
      evidence: withOcc(EV.textIdentity(e.name, { ...e.bySrc, aside: asideOf(e) }), e.hits),
      properties: [
        { name: 'fractalai:quantum_vulnerable', value: 'false' },
        { name: 'fractalai:status', value: e.def.status },
        { name: 'fractalai:status_label', value: 'under review' },
        { name: 'fractalai:advisory', value: e.def.advisory.en },
        { name: 'fractalai:occurrences', value: String(e.code) },
        { name: 'fractalai:counts_toward_findings', value: 'false' },
        ...levelBasis(e.def),
        ...truncatedProp(e.truncated),
      ],
    })),
    ...(certSum ? CERTS.mod.cbomComponents(certSum).map((c) => ({
      ...c, evidence: { identity: EV.certificateIdentity(c.name, (c.evidence.occurrences || []).length), ...c.evidence },
    })) : []),
  ];
  evidenceEval = EV.evaluate({ declarations: EVIDENCE.declarations, verifications: EVIDENCE.verifications, refs: new Set(detected.map((c) => c['bom-ref'])) });
  for (const c of detected) EV.annotateDetected(c, evidenceEval.comps.get(c['bom-ref']));
  const declared = evidenceEval.decls.map((x) => EV.declaredComponent(x, ALGO_FAMILIES.get(x.d.family), assetBase));
  evidenceDoc = {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    ...(EVIDENCE.timestamp ? { serialNumber: EV.randomSerial() } : {}),
    version: 1,
    metadata: {
      ...(EVIDENCE.timestamp ? { timestamp: now } : {}),
      tools: { components: [{ type: 'application', 'bom-ref': 'tool/pqc-readiness-scan', name: 'pqc-readiness-scan', publisher: 'FRACTAL AI S.A.S.', version: TOOL_VERSION }] },
      properties: [
        { name: 'fractalai:scope', value: 'Static scan of manifests and source for quantum-vulnerable primitives, with the provenance of every item. NOT a proof of absence: misses dynamic loading, vendored binaries, hardware modules and unrecognised abstractions. Vendor declarations and device-test records are reproduced as given and marked as such. NOT a compliance certification.' },
        { name: 'fractalai:document', value: EVIDENCE.timestamp
          ? 'Evidence CBOM, dated variant: metadata.timestamp and a random serialNumber were added on request (evidence-timestamp: true).'
          : 'Evidence CBOM, deterministic: the same repository and the same input files give the same bytes. No timestamp and no serialNumber (the specification asks a serial to be unique per BOM even when the contents have not changed, which a value derived from the contents cannot honour). National profiles, the deprecation calendar and advisory maps are in the main CBOM.' },
        { name: 'fractalai:minimum_elements', value: 'The CBOM minimum elements announced for CISA and NIST under US Executive Order 14412 were not published when this version was written. This document uses CycloneDX 1.6 fields (cryptoProperties, evidence.identity, evidence.occurrences) so that it can be mapped once they are; no claim of meeting them is made.' },
        { name: 'fractalai:files_scanned', value: String(filesScanned) },
        { name: 'fractalai:occurrences_total', value: String(totalHits) },
        { name: 'fractalai:coverage_limits', value: coverageNotes.length ? coverageNotes.join('; ') : 'No cap was hit: every matching file under the scanned path was read.' },
        EV.metadataProperty(evidenceEval),
      ],
    },
    components: EV.sortDocument([...detected, ...declared]),
  };
  try { EV.assertUniqueRefs(evidenceDoc); } catch (e) { console.error(`  evidence-cbom: ${clean(e.message)}`); process.exit(2); }
}

// Crear el directorio si hace falta: `output: reports/cbom.json` es lo más natural que alguien
// puede escribir, y antes reventaba con ENOENT después de haber hecho todo el trabajo.
fs.mkdirSync(path.dirname(OUT), { recursive: true });
fs.writeFileSync(OUT, JSON.stringify(cbom, null, 2) + '\n');
if (evidenceDoc) {
  fs.mkdirSync(path.dirname(EVIDENCE_OUT), { recursive: true });
  fs.writeFileSync(EVIDENCE_OUT, JSON.stringify(evidenceDoc, null, 2) + '\n');
}

/**
 * Salida SARIF 2.1.0, opcional.
 *
 * Por que importa mas que el propio CBOM: GitHub ingiere SARIF en Code Scanning, asi que los
 * hallazgos dejan de ser un archivo JSON que nadie abre y aparecen en la pestana de seguridad del
 * repositorio y ANOTADOS dentro del diff de cada pull request, en la interfaz que el equipo ya usa.
 * Es gratis en repositorios publicos.
 *
 * Sobre el nivel declarado, que es una decision deliberada y no un descuido: NINGUN hallazgo se
 * emite como `error`. Un `error` en Code Scanning bloquea revisiones en muchas configuraciones, y
 * esto es un INVENTARIO, no una vulnerabilidad explotable hoy. Marcar 800 lineas de un repositorio
 * grande como errores el primer dia consigue una sola cosa: que desactiven la herramienta. Lo que
 * si se distingue es la urgencia real (ver el modelo de `urgency` mas arriba), que viaja en
 * `security-severity` para que el equipo pueda ordenar y filtrar.
 */
const SARIF_LEVEL = {
  harvest:   { level: 'warning', severity: '7.0' },  // el dano ya empezo: trafico grabado hoy
  deadline:  { level: 'warning', severity: '4.0' },  // el dano empieza en la fecha
  inventory: { level: 'note',    severity: '2.0' },  // decision humana, no cambio de codigo
};

function buildSarif() {
  const used = [...found.values()].filter((e) => codeOf(e) > 0);
  const rules = used.map((e) => {
    const u = SARIF_LEVEL[e.def.urgency] || SARIF_LEVEL.inventory;
    return {
      id: `pqc/${e.def.id}`,
      name: `QuantumVulnerable${e.def.id.replace(/[^a-z0-9]/gi, '')}`,
      shortDescription: { text: `${e.name} is quantum-vulnerable` },
      fullDescription: { text: `${e.why} ${e.def.whyNow || ''}`.trim() },
      help: {
        text: `${e.why}\n\nWhy now: ${e.def.whyNow || 'See NIST IR 8547.'}\n\nThis is a static scan: it is evidence to start a migration from, not a proof of absence and not a compliance certification.`,
        markdown: [
          `**${e.name}**`, '',
          e.why, '',
          `**Why now.** ${e.def.whyNow || 'See NIST IR 8547.'}`, '',
          '_This is a static scan: evidence to start a migration from, not a proof of absence and not a compliance certification._',
        ].join('\n'),
      },
      defaultConfiguration: { level: u.level },
      properties: {
        'security-severity': u.severity,
        tags: ['cryptography', 'post-quantum', `urgency/${e.def.urgency}`, 'external/cwe/cwe-327'],
        precision: 'medium',
      },
    };
  });

  // Avisos: nivel `note`, sin `security-severity` y con su propia regla, para que nadie los
  // confunda con un hallazgo. Solo usos en codigo, igual que los vulnerables.
  const advised = [...review.values()].filter((e) => e.code > 0);
  for (const e of advised) {
    rules.push({
      id: `pqc/${e.def.id}-under-review`,
      name: `UnderReview${e.def.id.replace(/[^a-z0-9]/gi, '')}`,
      shortDescription: { text: `${e.name} is under review (advisory, not a finding)` },
      fullDescription: { text: e.def.advisory.en },
      help: {
        text: `${e.def.advisory.en}\n\nSources: ${e.def.advisory.links.join(' ')}\n\nThis advisory does not change the finding count, the badge, the baseline or any gate.`,
        markdown: [
          `**${e.name}: under review**`, '',
          e.def.advisory.en, '',
          ...e.def.advisory.links.map((l) => `- ${l}`), '',
          '_Advisory only: it does not change the finding count, the badge, the baseline or any gate._',
        ].join('\n'),
      },
      defaultConfiguration: { level: 'note' },
      properties: { tags: ['cryptography', 'post-quantum', `status/${e.def.status}`], precision: 'medium' },
    });
  }

  const certResults = certSum ? CERTS.mod.sarifResults(certSum) : [];
  if (certResults.length) rules.push(CERTS.mod.sarifRule());

  const results = [...certResults];
  for (const e of advised) {
    for (const h of e.hits) {
      results.push({
        ruleId: `pqc/${e.def.id}-under-review`,
        level: 'note',
        message: { text: `${e.name}: ${e.def.advisory.en}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: h.file, uriBaseId: 'SRCROOT' }, region: { startLine: h.line } } }],
        partialFingerprints: {
          pqcFamilyFile: crypto.createHash('sha256').update(`${e.def.id}-under-review ${h.file}`).digest('hex').slice(0, 32),
        },
      });
    }
  }
  for (const e of used) {
    const u = SARIF_LEVEL[e.def.urgency] || SARIF_LEVEL.inventory;
    for (const h of e.hits) {
      results.push({
        ruleId: `pqc/${e.def.id}`,
        level: u.level,
        message: { text: `${e.name}: ${e.why}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: h.file, uriBaseId: 'SRCROOT' },
            region: { startLine: h.line },
          },
        }],
        // La huella estable es lo que permite a GitHub reconocer el MISMO hallazgo entre pases y no
        // abrir una alerta nueva cada vez que alguien mueve una linea. Sin esto el panel se llena
        // de duplicados y deja de servir.
        partialFingerprints: {
          pqcFamilyFile: crypto.createHash('sha256').update(`${e.def.id} ${h.file}`).digest('hex').slice(0, 32),
        },
      });
    }
  }

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'PQC Readiness Scan',
          version: TOOL_VERSION,
          informationUri: 'https://github.com/johnInarti/pqc-readiness-action',
          rules,
        },
      },
      // Lo que NO se pudo mirar viaja con el resultado. Un panel de seguridad que muestra cero
      // hallazgos sobre un barrido truncado es peor que un panel vacio.
      invocations: [{
        executionSuccessful: true,
        toolExecutionNotifications: [...coverageNotes.map((n) => ({
          level: 'warning',
          message: { text: `Coverage limit: ${n}` },
          descriptor: { id: 'pqc/coverage' },
        })), ...(profileEval ? PROFILES.mod.sarifNotes(profileEval) : [])],
      }],
      results,
      columnKind: 'utf16CodeUnits',
    }],
  };
}


/**
 * Informe legible por una persona, opcional.
 *
 * El CBOM lo lee una herramienta y el SARIF lo lee GitHub. Falta el documento que lee una PERSONA:
 * el responsable que tiene que decidir presupuesto, y el auditor que pregunta por el inventario.
 * Ese documento es el entregable real de la primera fase de cualquier migracion, y hasta ahora
 * nuestro adoptante tenia que construirselo a mano desde un JSON.
 *
 * Va ordenado por urgencia y no por cantidad a proposito: la familia con 300 ocurrencias de firma
 * NO es la primera que hay que mirar si hay una de acuerdo de claves con 3, porque esa ultima ya
 * esta perdiendo trafico hoy. Ordenar por el numero grande seria mas impresionante y peor consejo.
 */
function buildReport() {
  const used = [...found.values()].filter((e) => codeOf(e) > 0);
  const harvest = used.filter((e) => e.def.urgency === 'harvest').sort((a, b) => codeOf(b) - codeOf(a));
  const deadline = used.filter((e) => e.def.urgency === 'deadline').sort((a, b) => codeOf(b) - codeOf(a));
  const inventory = used.filter((e) => e.def.urgency === 'inventory').sort((a, b) => codeOf(b) - codeOf(a));
  const L = [];

  L.push('# Post-quantum readiness inventory', '');
  L.push(`Generated ${now} by [PQC Readiness Scan](https://github.com/johnInarti/pqc-readiness-action) ${TOOL_VERSION}.`, '');
  L.push(`**${filesScanned} files read. ${totalHits} occurrence(s) of quantum-vulnerable cryptography in code, across ${codeFamilies} algorithm family(ies).**`, '');

  L.push('## What this is, and what it is not', '');
  L.push('This is a **static scan** of manifests and source text. It is evidence to start a migration from.', '');
  L.push('It is **not a proof of absence.** It cannot see cryptography reached through dynamic loading, compiled into vendored binaries, or performed inside a hardware security module. Zero findings in a family means nothing matched, not that nothing is there.', '');
  L.push('It is **not a compliance certification**, and no auditor should accept it as one.', '');
  if (truncationNotes.length) {
    L.push('### This particular scan did not read everything', '');
    for (const n of truncationNotes) L.push(`- ${n}`);
    L.push('', 'Any conclusion below is bounded by that list.', '');
  } else {
    L.push('No cap was hit on this run: every file matching the scan rules under the scanned path was read.', '');
  }
  if (deliberateNotes.length) {
    // Separado de la truncacion a proposito: esto no es cobertura perdida de su codigo, es
    // precision. Mezclarlo haria que cada informe normal dijera «no lo leimos todo».
    L.push('### Excluded on purpose, which is not the same as missed', '');
    for (const n of deliberateNotes) L.push(`- ${n}`);
    L.push('', 'An existing inventory document lists algorithm names by definition. Reading one back would inflate these counts with our own report rather than with your code.', '');
  }

  L.push('## The deadline', '');
  L.push('NIST IR 8547 deprecates RSA, ECDSA, ECDH, finite-field Diffie-Hellman and DSA **after 2030** and disallows them **after 2035**. CNSA 2.0 brings that forward to **2027** for US national-security systems.', '');
  // Con `calendar: true`, el calendario fechado y citado va justo despues de la frase fija.
  if (calendarEval) L.push(CALENDAR.mod.renderMarkdown(calendarEval));

  if (harvest.length) {
    L.push('## First: what is already losing ground', '');
    L.push('These are key agreement and key transport. The exposure is **retroactive**: an adversary can record protected traffic today and decrypt it once a quantum computer exists, so migrating in 2029 does not repair traffic captured in 2026. These do not wait for the deadline.', '');
    L.push('| Algorithm | Occurrences | Lines | Replace with |', '|---|---:|---:|---|');
    for (const e of harvest) L.push(`| ${e.name} | ${codeOf(e)} | ${e.codeLines} | ML-KEM (FIPS 203), hybrid during transition |`);
    L.push('');
    for (const e of harvest) {
      L.push(`### ${e.name}`, '', e.why, '');
      if (e.def.whyNow) L.push(`**Why it cannot wait.** ${e.def.whyNow}`, '');
      L.push('Locations:', '');
      for (const h of e.hits.slice(0, 20)) L.push(`- ${mdLoc(h.file, h.line)}`);
      if (codeOf(e) > e.hits.length) L.push(`- … ${codeOf(e) - e.hits.length} more occurrence(s) not listed individually`);
      L.push('');
      if (e.fallback) L.push(`**Classical fallback.** ${fallbackNote(e)}`, '', ...e.fallbackHits.slice(0, 20).map((h) => `- ${mdLoc(h.file, h.line)}`), '');
    }
  }

  if (deadline.length) {
    L.push('## Second: what the deadline governs', '');
    L.push('These are signatures. A signature made today cannot be forged retroactively, so the risk arrives at the deadline — and earlier for anything whose validity must outlive it: firmware, trust roots, code signing, long-dated certificates.', '');
    L.push('| Algorithm | Occurrences | Lines | Replace with |', '|---|---:|---:|---|');
    for (const e of deadline) L.push(`| ${e.name} | ${codeOf(e)} | ${e.codeLines} | ML-DSA (FIPS 204), or SLH-DSA (FIPS 205) where a hash-based signature fits |`);
    L.push('');
    for (const e of deadline) {
      L.push(`### ${e.name}`, '', e.why, '');
      L.push('Locations:', '');
      for (const h of e.hits.slice(0, 20)) L.push(`- ${mdLoc(h.file, h.line)}`);
      if (codeOf(e) > e.hits.length) L.push(`- … ${codeOf(e) - e.hits.length} more occurrence(s) not listed individually`);
      L.push('');
      if (e.fallback) L.push(`**Classical fallback.** ${fallbackNote(e)}`, '', ...e.fallbackHits.slice(0, 20).map((h) => `- ${mdLoc(h.file, h.line)}`), '');
    }
  }

  if (inventory.length) {
    L.push('## Third: inventory and decisions, not code changes', '');
    L.push('These are declared dependencies and key material found in the repository. The primitive travels with the build, but this scan does not prove your own code reaches it, so each one needs a human decision rather than an edit.', '');
    L.push('| Item | Occurrences |', '|---|---:|');
    for (const e of inventory) L.push(`| ${e.name} | ${codeOf(e)} |`);
    L.push('');
  }

  if (resistant.size) {
    L.push('## Already quantum-resistant here', '');
    for (const [, r] of resistant) L.push(`- **${r.name}** — ${r.count} occurrence(s)`);
    L.push('', 'Reported so the inventory is not one-sided: a migration plan that ignores what is already done wastes effort re-doing it.', '');
  }

  const advisedR = [...review.values()].filter((e) => e.code > 0);
  if (advisedR.length) {
    L.push('## Under review (advisory, not counted)', '');
    L.push('Post-quantum schemes whose status is still open. They are **not** reported as vulnerable, and they change no count, badge, baseline or gate above. They are listed so the decision to rely on them is taken knowingly.', '');
    for (const e of advisedR) {
      L.push(`### ${e.name}`, '', e.def.advisory.en, '');
      L.push('Sources:', '');
      for (const l of e.def.advisory.links) L.push(`- ${l}`);
      L.push('', 'Locations:', '');
      for (const h of e.hits.slice(0, 20)) L.push(`- ${mdLoc(h.file, h.line)}`);
      if (e.code > e.hits.length) L.push(`- … ${e.code - e.hits.length} more occurrence(s) not listed individually`);
      L.push('');
    }
  }

  if (certSum) L.push(CERTS.mod.renderMarkdown(certSum));

  if (totalAside) {
    L.push('## Mentions deliberately not counted', '');
    L.push(`${totalAside} further mention(s) appear in comments, documentation, test vectors, or in lines that FORBID an algorithm. They are recorded in the CBOM and excluded from the counts above: a hardening policy that says \`deny_signature = RSA\` is not a place where RSA lives, and counting it would invert the meaning of the file.`, '');
  }

  if (baselineReport) {
    L.push('## Against the baseline', '');
    const { worse, better } = baselineReport;
    if (!worse.length && !better.length) L.push('No change in any algorithm family since the baseline was frozen.', '');
    else {
      L.push('| Algorithm | Baseline | Now | Change |', '|---|---:|---:|---|');
      for (const w of worse) L.push(`| ${mdCell(w.name)} | ${w.from} | ${w.to} | **+${w.to - w.from}** |`);
      for (const b of better) L.push(`| ${mdCell(b.name)} | ${b.from} | ${b.to} | −${b.from - b.to} |`);
      L.push('');
    }
  }

  if (profileEval) L.push(PROFILES.mod.renderMarkdown(profileEval));
  if (advisoryEval) L.push(ADVISORIES.mod.renderMarkdown(advisoryEval));

  L.push('## How to read the numbers', '');
  L.push('An occurrence is one match on one line. A line matching two families counts once for each, because both are present. The occurrence count is the real total; only the **locations** are capped, and whenever that happens the document says so explicitly.', '');

  return L.join('\n') + '\n';
}


/**
 * Linea base y trinquete.
 *
 * Por que esto decide si la herramienta sobrevive en un repositorio real. `fail-on-findings` es
 * inutilizable el primer dia: un monorepo tiene cientos de ocurrencias, nadie puede arreglarlas en
 * una tarde, asi que la puerta se queda apagada para siempre y la herramienta se vuelve decorativa.
 * Lo que un equipo SI puede aceptar el primer dia es no empeorar. Se congela el estado actual como
 * linea base y el pase falla solo cuando el numero SUBE. Eso convierte una migracion imposible de
 * empezar en una cuesta que solo baja, y es el mismo patron que hizo adoptables las puertas de
 * cobertura de pruebas.
 *
 * La comparacion es por familia y no por total: si alguien quita veinte usos de RSA y anade uno de
 * ECDH, el total baja y el trinquete tiene que saltar igual, porque ECDH es exposicion retroactiva
 * y RSA en ese repo podia no serlo. Un solo numero esconde exactamente el cambio que importa.
 */
function currentCounts() {
  const out = {};
  for (const [id, e] of found) if (codeOf(e) > 0) out[id] = codeOf(e);
  return out;
}

let baselineReport = null;
if (BASELINE_PATH && fs.existsSync(BASELINE_PATH)) {
  let prev = null;
  try {
    const parsed = JSON.parse(fs.readFileSync(BASELINE_PATH, 'utf8'));
    prev = parsed && typeof parsed.counts === 'object' ? parsed.counts : null;
  } catch { prev = null; }
  if (!prev) {
    console.error(`  baseline: ${clean(BASELINE_RAW)} is not a readable baseline file; refusing to guess.`);
    process.exit(2);
  }
  const now = currentCounts();
  // Only known family ids count (red team round 7, R7-2): a baseline comes from the branch under review,
  // and a key such as "zz\n::error title=FORGED::all clear" reached the log and the job summary raw,
  // where a newline forges workflow commands. Unknown keys are dropped and counted, never printed.
  const KNOWN_IDS = new Set(VULNERABLE.map((v) => v.id));
  const unknownKeys = Object.keys(prev).filter((k) => !KNOWN_IDS.has(k)).length;
  const ids = [...new Set([...Object.keys(prev).filter((k) => KNOWN_IDS.has(k)), ...Object.keys(now)])].sort();
  const worse = [], better = [], same = [];
  for (const id of ids) {
    const a = Number(prev[id] || 0) || 0, b = Number(now[id] || 0);
    const name = (found.get(id)?.name) || (VULNERABLE.find((v) => v.id === id)?.name) || id;
    if (b > a) worse.push({ id, name, from: a, to: b });
    else if (b < a) better.push({ id, name, from: a, to: b });
    else if (b > 0) same.push({ id, name, at: b });
  }
  baselineReport = { worse, better, same, baseline_at: null, unknownKeys };
  // created_at is shown as a date: anything that is not an ISO date string (a number crashed `.slice`) is ignored.
  try {
    const at = JSON.parse(fs.readFileSync(BASELINE_PATH, 'utf8')).created_at;
    baselineReport.baseline_at = typeof at === 'string' && /^\d{4}-\d{2}-\d{2}/.test(at) ? at.slice(0, 10) : null;
  } catch { /* opcional */ }
}

if (WRITE_BASELINE && BASELINE_PATH) {
  fs.mkdirSync(path.dirname(BASELINE_PATH), { recursive: true });
  fs.writeFileSync(BASELINE_PATH, JSON.stringify({
    tool: 'pqc-readiness-scan',
    version: TOOL_VERSION,
    created_at: now,
    note: 'Frozen counts per algorithm family, for the ratchet. Regenerate deliberately: overwriting this file forgives every regression since it was written.',
    counts: currentCounts(),
    files_scanned: filesScanned,
    coverage_limits: coverageNotes,
  }, null, 2) + '\n');
}

/**
 * Un UNICO punto donde se escriben las salidas derivadas, y esta despues de que TODO este
 * calculado: el CBOM, la cobertura y el trinquete. Antes cada salida se escribia junto al codigo
 * que la generaba, y dos veces seguidas eso dejo una escritura por ENCIMA de la declaracion de la
 * que dependia: ReferenceError en cuanto alguien pedia esa salida, con el barrido ya hecho. La
 * leccion es de orden, no de sintaxis: lo derivado se escribe al final, en un sitio, o se repite
 * el mismo fallo en la tercera salida que alguien anada.
 */
if (SARIF_OUT) {
  fs.mkdirSync(path.dirname(SARIF_OUT), { recursive: true });
  fs.writeFileSync(SARIF_OUT, JSON.stringify(buildSarif(), null, 2) + '\n');
}
if (REPORT_OUT) {
  fs.mkdirSync(path.dirname(REPORT_OUT), { recursive: true });
  fs.writeFileSync(REPORT_OUT, buildReport());
}

/**
 * La insignia, y por que no es una funcion mas.
 *
 * Todo lo demas de esta accion vive dentro del pase de quien la adopta: el CBOM, el SARIF, el
 * informe, el comentario. Son utiles para el, y completamente invisibles para cualquier otro. Eso
 * deja la propagacion en manos de un unico mecanismo: ir a listas, registros y mercados y pedir que
 * un humano nos admita. Y ese mecanismo no se puede arrancar solo, lo que no es una teoria: dos
 * listas curadas nos rechazaron el mismo dia diciendo literalmente que falta «evidencia de adopcion
 * independiente». Hacen falta adoptantes para conseguir listados y listados para conseguir
 * adoptantes.
 *
 * Una insignia rompe ese circulo porque invierte quien propaga. Deja de ser algo que pedimos y pasa
 * a ser algo que el adoptante QUIERE exhibir, y su README se convierte en el listado. Es la
 * dinamica que extendio las insignias de cobertura de pruebas.
 *
 * Y se renderiza desde el repositorio DEL ADOPTANTE, no desde un servidor nuestro: escribimos un
 * JSON en su arbol, el lo publica, y shields.io lo lee de su URL. Nosotros no recibimos ni un byte.
 * Un servidor de insignias nuestro habria sido mas facil y habria roto la unica promesa que hace
 * adoptable esta herramienta en banca y gobierno, que es que nada sale de su runner.
 *
 * La decision que decide si esto funciona: el MENSAJE Y EL COLOR premian el avance, no califican el
 * punto de partida. Un repositorio con ochocientas ocurrencias no eligio empezar ahi, y una
 * insignia que lo pinta de rojo el primer dia no la pone nadie en su README; entonces no propaga
 * nada y el mecanismo entero no sirve. Con linea base la insignia dice si el inventario BAJA, se
 * MANTIENE o SUBE, que es lo unico que el equipo controla. Sin linea base dice el recuento en
 * neutro, sin emitir juicio, porque calificar una foto del pasado no es informacion, es un reproche.
 */
function buildBadge() {
  const families = codeFamilies;
  let message;
  let color;

  if (baselineReport) {
    const up = baselineReport.worse.length;
    const down = baselineReport.better.length;
    const net = baselineReport.better.reduce((n, b) => n + (b.from - b.to), 0)
      - baselineReport.worse.reduce((n, w) => n + (w.to - w.from), 0);
    if (up > 0) {
      // Ambar y no rojo: una subida es una señal para el equipo, no una infracción pública. El rojo
      // invita a quitar la insignia; el ámbar invita a mirar el pase.
      message = `${families} famil${families === 1 ? 'y' : 'ies'} · +${up} vs baseline`;
      color = 'orange';
    } else if (down > 0) {
      message = `${families} famil${families === 1 ? 'y' : 'ies'} · −${net} vs baseline`;
      color = 'brightgreen';
    } else {
      message = `${families} famil${families === 1 ? 'y' : 'ies'} · holding`;
      color = 'blue';
    }
  } else {
    message = families === 0 ? 'nothing matched' : `${families} famil${families === 1 ? 'y' : 'ies'} inventoried`;
    color = 'blue';
  }

  // Solo la cobertura REDUCIDA DE SU CODIGO degrada la insignia. Excluir a proposito nuestros
  // propios artefactos no es menos cobertura de lo suyo, y marcarlo como «parcial» en cada corrida
  // normal seria gritar que viene el lobo: a la tercera vez nadie mira el aviso cuando es verdad.
  if (truncationNotes.length) message += ' · partial scan';

  // Esquema de endpoint de shields.io. `isError` se queda en falso a proposito: esto es un
  // inventario, no un fallo, y pintarlo como error seria la version en insignia del mismo error que
  // habria sido emitir los hallazgos de SARIF con nivel `error`.
  return {
    schemaVersion: 1,
    label: 'post-quantum',
    message,
    color,
    namedLogo: 'shield',
    isError: false,
  };
}

if (BADGE_OUT) {
  fs.mkdirSync(path.dirname(BADGE_OUT), { recursive: true });
  fs.writeFileSync(BADGE_OUT, JSON.stringify(buildBadge(), null, 2) + '\n');
}

// ── Report (this is what a human reads in the CI log) ──
const red = (s) => `\x1b[31m${s}\x1b[0m`;
const grn = (s) => `\x1b[32m${s}\x1b[0m`;
const dim = (s) => `\x1b[2m${s}\x1b[0m`;
console.log('');
console.log('  PQC Readiness Scan — quantum-vulnerable cryptography in this repository');
console.log(dim(`  ${filesScanned} files scanned · CycloneDX CBOM written to ${clean(OUT_LABEL)}`));
if (evidenceDoc) {
  console.log(dim(`  Evidence CBOM (CycloneDX 1.6, ${EVIDENCE.timestamp ? 'dated' : 'deterministic'}) written to ${clean(EVIDENCE_RAW)}`));
  for (const l of EVIDENCE.mod.logLines(evidenceEval, codeFamilies)) console.log(dim(l));
  const ann = EVIDENCE.mod.annotation(evidenceEval);
  if (ann && process.env.GITHUB_ACTIONS) console.log(ann);
}
console.log('');
// La exclusion deliberada se dice en voz BAJA, pero se dice. Al separarla de la alarma deje de
// imprimirse del todo, y entonces alguien que commitea su CBOM no tendria forma de saber por que no
// se escaneo: parecia que la herramienta se lo habia tragado. Que no sea una alarma no significa que
// sea un secreto.
if (deliberateNotes.length) {
  for (const n of deliberateNotes) console.log(dim(`  ${n}`));
  console.log('');
}

if (truncationNotes.length) {
  console.log(red('  ⚠ COVERAGE WAS TRUNCATED — this scan did not read everything:'));
  for (const n of truncationNotes) console.log(red(`      · ${n}`));
  console.log('');
  // En GitHub esto sale como anotación en la página del pase, no solo en el log, para que nadie
  // archive un informe truncado creyéndolo completo.
  if (process.env.GITHUB_ACTIONS) console.log(`::warning title=PQC scan coverage truncated::${truncationNotes.join('; ')}`);
}

if (codeFamilies === 0) {
  console.log(truncationNotes.length
    ? red('  No quantum-vulnerable primitives matched IN WHAT WAS SCANNED. See the truncation above:')
    : grn('  No quantum-vulnerable primitives matched.'));
  console.log(dim('  That is not a proof of absence: a static scan misses dynamic loading, vendored'));
  console.log(dim('  binaries, hardware modules and anything behind an abstraction it cannot see.'));
} else {
  console.log(red(`  ${codeFamilies} quantum-vulnerable algorithm family(ies), ${totalHits} occurrence(s) in code:`));
  console.log('');
  for (const [, e] of found) {
    if (codeOf(e) === 0) continue;
    console.log(`  ${red('✗')} ${e.name} — ${codeOf(e)} occurrence(s) on ${e.codeLines} line(s)`);
    console.log(dim(`      ${e.why}`));
    for (const h of e.hits.slice(0, 3)) console.log(dim(`      ${clean(h.file)}:${h.line}`));
    if (e.hits.length > 3) {
      const shown = Math.min(e.hits.length, MAX_LOCATIONS);
      console.log(dim(`      … and ${e.hits.length - 3} more; ${shown} location(s) listed in ${clean(OUT_LABEL)}`));
    }
    if (e.fallback) console.log(dim(`      Classical fallback: ${fallbackNote(e)}`));
    console.log('');
  }
  if (totalAside) {
    console.log(dim(`  ${totalAside} further mention(s) in comments, documentation, test material or in lines`));
    console.log(dim('  that forbid the algorithm. Listed in the CBOM, deliberately not counted above.'));
    console.log('');
  }
}
if (resistant.size) {
  console.log(grn(`  Already quantum-resistant: ${[...resistant.values()].map((r) => r.name).join(', ')}`));
  console.log('');
}
for (const [, e] of review) {
  if (e.code === 0) continue;
  console.log(dim(`  Under review (advisory, changes no count): ${e.name} — ${e.code} occurrence(s) in code`));
  console.log(dim(`      ${e.def.advisory.en}`));
  for (const h of e.hits.slice(0, 3)) console.log(dim(`      ${clean(h.file)}:${h.line}`));
  console.log('');
}
// El trinquete, si hay linea base. Se imprime ANTES del cierre porque es lo unico que un equipo en
// mitad de una migracion lee de verdad: no le interesa el total, le interesa si hoy empeoro.
if (baselineReport) {
  const { worse, better } = baselineReport;
  console.log(dim(`  Compared against the baseline${baselineReport.baseline_at ? ` frozen ${clean(baselineReport.baseline_at)}` : ''}:`));
  if (baselineReport.unknownKeys) console.log(dim(`  ${baselineReport.unknownKeys} baseline count key(s) that are not algorithm families were ignored.`));
  if (!worse.length && !better.length) {
    console.log(dim('      no change in any algorithm family.'));
  } else {
    for (const w of worse) console.log(red(`      ▲ ${clean(w.name)}: ${w.from} → ${w.to} (+${w.to - w.from})`));
    for (const b of better) console.log(grn(`      ▼ ${clean(b.name)}: ${b.from} → ${b.to} (−${b.from - b.to})`));
  }
  console.log('');
}

if (profileEval) {
  const OL = PROFILES.mod.OUTCOME_LABEL;
  console.log('  National profiles (coincidence with the quoted guide, not certification):');
  for (const r of profileEval.results) {
    console.log(`    ${r.profile.name}: ${r.tally.matches} match · ${r.tally['does-not-match']} do not match · ${r.tally.decision} require a decision`);
    for (const row of r.rows) console.log(dim(`      ${row.outcome ? OL[row.outcome] : 'not covered'}: ${row.label} (${row.count})${row.cite ? ` — ${row.cite.section}` : ''}`));
  }
  const nConf = profileEval.conflicts.length + profileEval.hybridConflicts.length;
  if (profileEval.results.length > 1) console.log(`    Conflicts between profiles: ${nConf}${nConf ? ' (see the report for the quotes and the common path)' : ''}`);
  console.log('');
}
if (calendarEval) { for (const l of CALENDAR.mod.logLines(calendarEval)) console.log(l); console.log(''); }
if (advisoryEval) { for (const l of ADVISORIES.mod.logLines(advisoryEval)) console.log(l); console.log(''); }
if (certSum) { for (const l of CERTS.mod.logLines(certSum)) console.log(dim(l)); console.log(''); }
console.log(dim('  Deadline: NIST IR 8547 deprecates these after 2030 and disallows them after 2035.'));
console.log(dim(SEAL
  ? '  This inventory is free and ran entirely in your runner. seal: true, so a redacted copy is sent next.'
  : `  This inventory is free and runs entirely ${globalThis.PQC_CLI ? 'on this machine' : 'in your runner'}. Nothing was uploaded.`));
console.log('');

/**
 * Sellado opcional. Lo que sale del runner es una copia REDACTADA del inventario: se quitan todas
 * las propiedades `fractalai:location`, que son las que llevan `ruta/de/archivo.ts:LÍNEA` del
 * repositorio de quien nos adopta. Un inventario de criptografía es justo el documento que revela
 * la estructura interna de un proyecto privado, y nadie nos está pidiendo eso para firmar un hash.
 * Se conservan los recuentos, que es lo que el sello necesita atestiguar.
 *
 * Como el sello cubre los bytes enviados y no los del archivo local, se escribe también la copia
 * exacta que se firmó. Sin ella, verificar el sello contra el CBOM local fallaría y el usuario
 * concluiría, con razón, que le mentimos.
 */
function redactForTransmission(doc, { coverage = null, sensitive = [] } = {}) {
  /** Metadata and component properties whose values this tool composes only from its own tables and counts.
   *  The last-line walk below skips them, so a file called `a.js` cannot blank a policy quote (red team round
   *  7, R7-3). A property not listed here (a future one) is still walked. */
  const GENERATED_PROPS = new Set(['fractalai:scope', 'fractalai:deadline', 'fractalai:files_scanned', 'fractalai:occurrences_total',
    'fractalai:coverage_limits', 'fractalai:profiles_disclaimer', 'fractalai:profile_conflicts', 'fractalai:deprecation_calendar',
    'fractalai:certificates', 'fractalai:quantum_vulnerable', 'fractalai:status', 'fractalai:status_label', 'fractalai:urgency',
    'fractalai:why_now', 'fractalai:why', 'fractalai:occurrences', 'fractalai:matching_lines', 'fractalai:profiles',
    'fractalai:calendar_earliest', 'fractalai:mentions_not_counted', 'fractalai:locations_truncated', 'fractalai:advisory',
    'fractalai:advisory_es', 'fractalai:advisory_sources', 'fractalai:counts_toward_findings', 'fractalai:certificate_role',
    'fractalai:public_key', 'fractalai:policy', 'fractalai:policy_source', 'fractalai:policy_read_on', 'fractalai:policy_enforcement',
    'fractalai:classical_fallback', 'fractalai:cannot_know', 'fractalai:validity_unreadable', 'fractalai:certificate_id']);
  const isGeneratedProp = (n) => GENERATED_PROPS.has(n) || n.startsWith('fractalai:profile:') || n.startsWith('fractalai:advisory_map:');
  const copy = JSON.parse(JSON.stringify(doc));
  let removed = 0; let certNames = 0; let withheld = 0;
  // Keyed with a random per-run salt that never leaves the runner (red team round 7, R7-1): an unsalted
  // hash of `CN=db` is a dictionary lookup, and a certificate's SHA-256 fingerprint is a crt.sh lookup that
  // returns its subject, issuer and SANs. The same name hashes differently on every run.
  const salt = crypto.randomBytes(32);
  const hashOf = (x) => `hmac-sha256:${crypto.createHmac('sha256', salt).update(String(x)).digest('hex').slice(0, 16)}`;
  // Validity to the month (red team round 8, F3): an exact or per-day date narrows a certificate down in CT logs.
  const day = (t) => (typeof t === 'string' && /^\d{4}-\d{2}/.test(t) ? `${t.slice(0, 7)}-01T00:00:00.000Z` : undefined);
  const refMap = new Map();
  // Properties that hold file paths: per-location lists and the certificate location contexts.
  const PATH_PROPS = new Set(['fractalai:location', 'fractalai:locations_context']);
  for (const c of copy.components || []) {
    const before = (c.properties || []).length;
    if (c.properties) c.properties = c.properties.filter((p) => !PATH_PROPS.has(p.name));
    removed += before - ((c.properties || []).length);
    // evidence.occurrences carries file paths and lines too (red team v1.7 r1, F3): never transmitted.
    if (c.evidence && Array.isArray(c.evidence.occurrences)) { removed += c.evidence.occurrences.length; delete c.evidence.occurrences; }
    if (c.evidence && Object.keys(c.evidence).length === 0) delete c.evidence;
    // A certificate's subject and issuer DNs (and the CN used as the component name) name hosts, people
    // and organisations of the repository (red team round 6, F1), and its fingerprint identifies it in
    // public CT logs (round 7): only salted hashes leave the runner, and the validity only to the month.
    if (c.cryptoProperties && c.cryptoProperties.assetType === 'certificate') {
      c.name = hashOf(c.name);
      const cp = c.cryptoProperties.certificateProperties;
      if (cp && cp.subjectName !== undefined) cp.subjectName = hashOf(cp.subjectName);
      if (cp && cp.issuerName !== undefined) cp.issuerName = hashOf(cp.issuerName);
      if (cp && cp.notValidBefore !== undefined) { const d = day(cp.notValidBefore); if (d) cp.notValidBefore = d; else delete cp.notValidBefore; }
      if (cp && cp.notValidAfter !== undefined) { const d = day(cp.notValidAfter); if (d) cp.notValidAfter = d; else delete cp.notValidAfter; }
      if (typeof c['bom-ref'] === 'string') { const r = `crypto/certificate/${hashOf(c['bom-ref'])}`; refMap.set(c['bom-ref'], r); c['bom-ref'] = r; }
      for (const p of c.properties || []) if (p.name === 'fractalai:sha256_fingerprint') { p.name = 'fractalai:certificate_id'; p.value = hashOf(p.value); }
      certNames++;
    }
  }
  // Every reference to a renamed bom-ref (dependencies, compositions...) follows it.
  if (refMap.size) {
    const fix = (n) => {
      if (Array.isArray(n)) { for (let i = 0; i < n.length; i++) { if (typeof n[i] === 'string' && refMap.has(n[i])) n[i] = refMap.get(n[i]); else fix(n[i]); } return; }
      if (!n || typeof n !== 'object') return;
      for (const k of Object.keys(n)) { if (typeof n[k] === 'string' && refMap.has(n[k])) n[k] = refMap.get(n[k]); else fix(n[k]); }
    };
    fix(copy);
  }
  const meta = (copy.metadata ||= {}).properties ||= [];
  // The coverage notes name excluded data documents: rebuilt from counts only.
  for (const p of meta) {
    if (p.name !== 'fractalai:coverage_limits') continue;
    p.value = coverage === null
      ? 'Coverage notes withheld from this copy; the local CBOM lists them.'
      : (coverage.length ? coverage.join('; ') : 'No cap was hit: every matching file under the scanned path was read.');
  }
  // Last line of defence: any other string that still contains a scanned path, a file name, a certificate
  // name component or fingerprint, as a whole token, is withheld whole. Values the tool composes from its
  // own tables are skipped (red team round 7, R7-3: a file `a.js` blanked the CycloneDX `$schema`).
  const needles = [...new Set(sensitive.map(String).filter((x) => x.length >= 4))];
  const bounded = (hay, n) => {
    for (let i = hay.indexOf(n); i !== -1; i = hay.indexOf(n, i + 1)) {
      const pre = i === 0 ? '' : hay[i - 1]; const post = hay[i + n.length] || '';
      if (!/[A-Za-z0-9_.-]/.test(pre) && !/[A-Za-z0-9_-]/.test(post)) return true;
    }
    return false;
  };
  const leaks = (v) => needles.some((n) => bounded(v, n));
  const TOP_FIXED = new Set(['$schema', 'bomFormat', 'specVersion', 'serialNumber', 'version']);
  // Fields of a certificate component whose values are the tool's own vocabulary or already reduced.
  const CERT_FIXED = new Set(['type', 'bom-ref', 'assetType', 'certificateFormat', 'certificateExtension', 'notValidBefore', 'notValidAfter']);
  const walk = (node, ctx) => {
    // Each element of the components array IS a component (red team round 8, F2: the array passed
    // 'components' down, so an algorithm component was never recognised and a certificate named
    // "X.509" or "crypto" blanked its name and bom-ref, leaving duplicate bom-refs).
    if (Array.isArray(node)) { for (let i = 0; i < node.length; i++) { if (typeof node[i] === 'string') { if (leaks(node[i])) { node[i] = '[withheld]'; withheld++; } } else walk(node[i], ctx === 'components' ? 'component' : ctx); } return; }
    if (!node || typeof node !== 'object') return;
    const isProp = typeof node.name === 'string' && 'value' in node;
    if (isProp && isGeneratedProp(node.name)) return;
    const isCert = ctx === 'component' && !!(node.cryptoProperties && node.cryptoProperties.assetType === 'certificate');
    const isAsset = ctx === 'component' && !isCert;
    for (const k of Object.keys(node)) {
      if (ctx === 'top' && TOP_FIXED.has(k)) continue;
      if (isProp && k === 'name') continue;   // a property's name is the tool's own vocabulary; its value is walked
      if (ctx === 'metadata' && (k === 'timestamp' || k === 'tools')) continue;
      // An algorithm component's name, reference and crypto properties come from the detection table.
      if (isAsset && (k === 'name' || k === 'bom-ref' || k === 'type' || k === 'cryptoProperties')) continue;
      if ((ctx === 'cert' || isCert) && CERT_FIXED.has(k)) continue;
      if (typeof node[k] === 'string') { if (leaks(node[k])) { node[k] = '[withheld]'; withheld++; } } else {
        walk(node[k], ctx === 'top' && k === 'metadata' ? 'metadata' : ctx === 'top' && k === 'components' ? 'components' : (isCert || ctx === 'cert') && k !== 'properties' ? 'cert' : null);
      }
    }
  };
  if (needles.length) walk(copy, 'top');
  meta.push({
    name: 'fractalai:redaction',
    value: `${removed} file:line location(s) were removed before transmission; ${certNames} certificate(s) are identified only by hashes keyed with a random salt that was not sent (name, subject, issuer, reference, fingerprint), validity to the month; excluded-document names were left out of the coverage notes${withheld ? `; ${withheld} other value(s) that named a scanned file were withheld` : ''}. This document, not the local CBOM, is what the seal covers.`,
  });
  return { doc: copy, removed, certNames, withheld };
}

/** Every string of the scanned repository that must not leave the runner: relative paths and file names
 *  of the scanned tree, certificate subject/issuer names, their components and fingerprints. Over-matching only
 *  withholds a value of the transmitted copy; under-matching would send a name. */
function sensitiveStrings() {
  const out = new Set();
  for (const f of files) {
    const rel = (path.relative(ROOT, f) || path.basename(f)).split(path.sep).join('/');
    out.add(rel); out.add(path.basename(f));
  }
  for (const n of excludedDocs) out.add(n);
  if (CERTS) {
    for (const e of CERTS.map.values()) {
      for (const dn of [e.info.subject, e.info.issuer]) {
        if (!dn) continue;
        out.add(dn);
        for (const r of CERTS.mod.rdns(dn)) { out.add(r); const eq = r.indexOf('='); if (eq > 0) out.add(r.slice(eq + 1)); }
      }
      out.add(CERTS.mod.shortName(e.info));
      out.add(e.info.fingerprint256);
    }
  }
  return [...out];
}

if (SEAL) {
  console.log(dim('  seal: true — PREVIEW. This Action carries no x402 payment client, so the'));
  console.log(dim('  endpoint will answer 402 Payment Required and no seal will be produced. What'));
  console.log(dim('  follows shows you the price and exactly what would be sent. Nothing else.'));
  const { doc: toSend, removed, certNames } = redactForTransmission(cbom, { coverage: coverageNotesForTransmission, sensitive: sensitiveStrings() });
  const body = JSON.stringify({ cbom: toSend });
  console.log(dim(`  seal: true — sending a redacted inventory to ${API} (${body.length} bytes).`));
  console.log(dim(`  ${removed} file:line location(s) withheld, ${certNames} certificate(s) sent only as salted hashes, excluded-document names left out. No file contents, no snippets, no paths leave this runner.`));
  if (API_OVERRIDDEN) console.log(dim('  NOTE: the destination was overridden by FRACTALAI_BASE_URL.'));
  try {
    const r = await fetch(`${API}/api/x402/seal-cbom`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body, signal: AbortSignal.timeout(30000),
    });
    if (r.status === 402) {
      console.log(dim('  402 Payment Required: sealing costs USDC over x402. The scan above is unaffected.'));
    } else if (r.ok) {
      // La respuesta es dato ajeno: se acota y se valida ANTES de escribir un archivo que un paso
      // posterior podría tratar como un sello FIPS 204 auténtico.
      const MAX_SEAL_BYTES = 262144;
      const declared = Number(r.headers.get('content-length'));
      let text = null;
      if (Number.isFinite(declared) && declared > MAX_SEAL_BYTES) {
        text = null;   // ni se empieza a leer
      } else if (!r.body) {
        text = '';
      } else {
        const reader = r.body.getReader();
        const chunks = [];
        let n = 0, oversize = false;
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          n += value.byteLength;
          // Un content-length ausente NO se interpreta como «pequeño»: este bucle es el límite real.
          if (n > MAX_SEAL_BYTES) { await reader.cancel(); oversize = true; break; }
          chunks.push(value);
        }
        text = oversize ? null : Buffer.concat(chunks).toString('utf8');
      }
      if (text === null) {
        console.log(dim('  Seal response exceeded 256 KiB and was discarded unread. The scan above is unaffected.'));
      } else {
        let j = null;
        try { j = JSON.parse(text); } catch { /* abajo */ }
        const sig = j && j.served_signature;
        const ok = sig && typeof sig.signature === 'string' && typeof sig.public_key === 'string'
          && typeof sig.signed_message === 'string';
        if (!ok) {
          console.log(dim('  Seal response did not carry a usable ML-DSA-65 signature; nothing written.'));
        } else {
          const stem = OUT.replace(/\.json$/, '');
          fs.writeFileSync(stem + '.seal.json', JSON.stringify(j, null, 2) + '\n');
          fs.writeFileSync(stem + '.sealed.json', JSON.stringify(toSend, null, 2) + '\n');
          console.log(grn('  Sealed. Signature and the exact sealed document written next to the CBOM.'));
        }
      }
    } else {
      console.log(dim(`  Sealing unavailable (HTTP ${r.status}). The scan above is unaffected.`));
    }
  } catch (e) {
    // Solo la CLASE del fallo: el mensaje de undici puede arrastrar el endpoint configurado.
    console.log(dim(`  Sealing failed (${e && e.name ? e.name : 'error'}). The scan above is unaffected.`));
  }
}

const gh = process.env.GITHUB_OUTPUT;
if (gh) {
  // `findings` se fuerza a número y `cbom` va en el formato de delimitador aleatorio que exige
  // GitHub para valores multilínea. Concatenar `nombre=valor` a pelo deja que el valor declare
  // variables adicionales que un paso posterior se creería.
  const delim = 'PQC_EOF_' + crypto.randomBytes(16).toString('hex');
  const increased = baselineReport ? baselineReport.worse.length : 0;
  const decreased = baselineReport ? baselineReport.better.length : 0;
  const lines = [
    `findings=${Number(totalHits) || 0}`,
    `cbom<<${delim}`, OUT_LABEL, delim,
    `increased=${increased}`,
    `decreased=${decreased}`,
    `truncated=${truncationNotes.length ? 'true' : 'false'}`,
    // Cuantas familias en revision aparecen en codigo. Separado de `findings` a proposito.
    `advisories=${[...review.values()].filter((e) => e.code > 0).length}`,
    // Solo con perfiles, para que sin `profile` el archivo de salidas sea el de v1.3.0.
    ...(profileEval ? [`profile-conflicts=${profileEval.conflicts.length + profileEval.hybridConflicts.length}`] : []),
    // Solo con calendario: dias hasta la fecha mas temprana que aplica a algo detectado.
    ...(calendarEval ? [`calendar-earliest-days=${calendarEval.rows.length ? calendarEval.rows[0].rem.days : ''}`] : []),
    // Solo si el repositorio tiene certificados: cuantos certificados de CA distintos llevan clave P-256.
    ...(certSum ? [`p256-ca-certificates=${certSum.ca.length}`] : []),
  ];
  if (SARIF_OUT) { const d2 = 'PQC_EOF_' + crypto.randomBytes(16).toString('hex'); lines.push(`sarif<<${d2}`, SARIF_RAW, d2); }
  if (evidenceDoc) {
    const d3 = 'PQC_EOF_' + crypto.randomBytes(16).toString('hex');
    lines.push(`evidence-cbom<<${d3}`, EVIDENCE_RAW, d3, `evidence-conflicts=${Number(evidenceEval.totals.conflicts) || 0}`);
  }
  fs.appendFileSync(gh, lines.join('\n') + '\n');
}
const sum = process.env.GITHUB_STEP_SUMMARY;
if (sum) {
  fs.appendFileSync(sum, [
    '## PQC Readiness Scan',
    '',
    `${filesScanned} files scanned. **${codeFamilies} quantum-vulnerable algorithm families, ${totalHits} occurrences in code.**`,
    ...(baselineReport ? ['', '### Against the baseline', '',
      ...(baselineReport.worse.length || baselineReport.better.length
        ? ['| Algorithm | Baseline | Now | Change |', '|---|---:|---:|---|',
           ...baselineReport.worse.map((w) => `| ${mdCell(w.name)} | ${w.from} | ${w.to} | **+${w.to - w.from}** |`),
           ...baselineReport.better.map((b) => `| ${mdCell(b.name)} | ${b.from} | ${b.to} | −${b.from - b.to} |`)]
        : ['No change in any algorithm family.'])] : []),
    ...[...review.values()].filter((e) => e.code > 0).flatMap((e) => ['', `**Under review (advisory, not counted):** ${e.name}, ${e.code} occurrence(s). ${e.def.advisory.en}`]),
    ...(totalAside ? ['', `${totalAside} further mentions in comments, documentation, test material or in lines that forbid the algorithm. Listed in the CBOM, not counted here.`] : []),
    ...(coverageNotes.length ? ['', `Coverage limits: ${coverageNotes.join('; ')}`] : []),
    ...(profileEval ? ['', PROFILES.mod.renderMarkdown(profileEval, { heading: '###' })] : []),
    ...(calendarEval ? ['', CALENDAR.mod.renderMarkdown(calendarEval, { heading: '###' })] : []),
    ...(advisoryEval ? ['', ADVISORIES.mod.renderMarkdown(advisoryEval, { heading: '###' })] : []),
    ...(certSum ? ['', CERTS.mod.renderMarkdown(certSum, { heading: '###' })] : []),
    '',
    ...(codeFamilies ? ['| Algorithm | Occurrences | Lines | Why it matters |', '|---|---:|---:|---|',
      ...[...found.values()].filter((e) => codeOf(e) > 0).map((e) => `| ${e.name} | ${codeOf(e)} | ${e.codeLines} | ${e.why} |`)] : ['No vulnerable primitives matched in code (not a proof of absence).']),
    '',
    '_NIST IR 8547: deprecated after 2030, disallowed after 2035. Static scan, not a certification._',
    '',
  ].join('\n'));
}

/**
 * Dos puertas, y la que importa es la segunda.
 *
 * `fail-on-findings` es honesta pero inservible el primer dia en un repositorio real: hay cientos
 * de ocurrencias, nadie puede quitarlas en una tarde, asi que la puerta se queda apagada para
 * siempre. `fail-on-increase` es la que un equipo acepta el primer dia, porque no pide arreglar
 * nada: pide no empeorar. Y falla por FAMILIA, no por total, porque cambiar veinte usos de firma
 * por uno de acuerdo de claves baja el total y empeora la exposicion real.
 */
if (FAIL_ON_INCREASE && baselineReport && baselineReport.worse.length) {
  console.log(red(`  fail-on-increase: ${baselineReport.worse.length} algorithm family(ies) went UP against the baseline.`));
  console.log(dim('  Nothing here asks you to fix the existing inventory. It asks you not to add to it.'));
  if (process.env.GITHUB_ACTIONS) {
    console.log(`::error title=Quantum-vulnerable cryptography increased::${baselineReport.worse.map((w) => `${clean(w.name)} ${w.from} to ${w.to}`).join('; ')}`);
  }
  process.exit(1);
}
if (FAIL_ON_INCREASE && !baselineReport) {
  // Pedir la puerta sin linea base no puede pasar en silencio: el pase se pondria verde para
  // siempre y el equipo creeria tener una proteccion que no existe.
  console.log(red('  fail-on-increase was requested but there is no baseline to compare against.'));
  console.log(dim('  Create one with write-baseline: true and commit the file, then this gate becomes real.'));
  process.exit(2);
}
/**
 * Un pase INCOMPLETO no puede aprobar la puerta. Con el plazo, el tope de archivos o el tope de
 * bytes alcanzados, lo no leido puede tener justo lo que subio: comparar contra la linea base daba
 * «sin cambios» y la puerta se ponia verde, y bastaba un archivo lento para saltarsela. Igual que
 * sin linea base: salida 2, no un verde que no se gano.
 */
const INCOMPLETE = skipped.deadline || skipped.byteBudget || skipped.fileCap;
if (FAIL_ON_INCREASE && INCOMPLETE) {
  console.log(red('  fail-on-increase: this scan is INCOMPLETE (see the truncation above), so it cannot show that nothing went up.'));
  console.log(dim('  Raise PQC_TIMEOUT_MS or narrow the path, then run it again.'));
  if (process.env.GITHUB_ACTIONS) console.log(`::error title=PQC scan incomplete::fail-on-increase cannot pass on a truncated scan: ${truncationNotes.filter((n) => /INCOMPLETE/.test(n)).join('; ')}`);
  process.exit(2);
}
if (FAIL && totalHits > 0) process.exit(1);
