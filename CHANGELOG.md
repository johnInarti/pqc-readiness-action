# Changelog

Pin a full commit SHA rather than a moving tag. This action has no dependencies at all — only Node
built-ins and its own files — so the SHA is the entire trust boundary.

---

## v1.9.0 (2026-12-30)

**English.** One command outside GitHub: `npx github:johnInarti/pqc-readiness-action [folder] [options]`.
- New `cli.mjs` and `package.json`, with no dependencies and no install scripts. The Action still runs `scan.mjs` directly.
- In the command, an unknown, repeated or incomplete option stops with exit code 2. `scan.mjs` ignored it, so `--help` ran a scan and a mistyped gate passed. `scan.mjs` itself still ignores unknown arguments.
- The command has no `--seal` option and ignores `PQC_SEAL`: nothing it accepts sends data.
- nginx: `ssl_ecdh_curve` with only hybrid groups is no longer reported as ECDH.
- New front page, also in Spanish (`README.es.md`).

**Español.** Un solo comando fuera de GitHub: `npx github:johnInarti/pqc-readiness-action [carpeta] [opciones]`.
- `cli.mjs` y `package.json` nuevos, sin dependencias ni scripts de instalación. La acción sigue ejecutando `scan.mjs` directamente.
- En el comando, una opción desconocida, repetida o incompleta se detiene con código 2. `scan.mjs` la ignoraba: `--help` escaneaba y un control mal escrito pasaba. `scan.mjs` por sí solo sigue ignorando los argumentos desconocidos.
- El comando no tiene la opción `--seal` e ignora `PQC_SEAL`: nada de lo que acepta envía datos.
- nginx: `ssl_ecdh_curve` con solo grupos híbridos ya no se reporta como ECDH.
- Portada nueva, también en español (`README.es.md`).

---

## v1.8.1 (2026-12-30)

### Hybrid names with a curve inside, and the classical fallback / Nombres híbridos con una curva dentro, y la alternativa clásica

**English.** `mlkem768x25519-sha256`, `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` (SSH), and the
TLS names written with a separator (`x25519_mlkem768`), were reported as classical X25519 or ECDSA because the
name of the curve is part of the name of the hybrid. They no longer are. Only the characters of those exact
names are masked: a curve anywhere else on the line still counts. **`findings` can go down** in repositories
that name them.

- **New note, no change to any count, badge, baseline or gate:** when a classical group is in the same list as
  a hybrid (`X25519MLKEM768:X25519`), the finding says that a peer without the hybrid can still negotiate it.
  In the console, the report and the CBOM (`fractalai:classical_fallback`).
- **Not covered:** a list written over several lines; pre-standard hybrids (`sntrup761x25519`, Kyber drafts)
  are still reported as X25519; P-256 in a list of groups is still filed under ECDSA.
- Measured on openssh-portable@fe2fff0: X25519 173 to 145 occurrences, ECDSA 1463 to 1462. CIRCL, rustls,
  Caddy and oqs-provider: counts unchanged.

**Español.** Los nombres híbridos de SSH con ML-KEM y los de TLS escritos con separador se contaban como X25519
o ECDSA clásicos, porque llevan el nombre de la curva dentro. Ya no. Solo se tapa ese nombre exacto: una curva en
otra parte de la línea sigue contando. **`findings` puede bajar.** Además, si una opción clásica está en la misma
lista que un híbrido, el hallazgo avisa de que aún se puede negociar; esa nota no cambia ninguna cifra ni puerta.
No cubre listas en varias líneas, y los híbridos anteriores al estándar siguen contando como X25519.

---

## v1.8.0 (2026-12-22)

### Isogeny schemes under review: SQIsign, PRISM, MIKE, SCALLOP / Esquemas de isogenias en revisión

**English.** Four families join FN-DSA / Falcon in the third status, `en-revision`: SQIsign, PRISM,
MIKE and SCALLOP. A paper of 21 December 2026 (hexagonmath 2612.05516v1) claims a subexponential
quantum algorithm for the supersingular endomorphism ring problem that, assuming GRH for
Rankin-Selberg L-functions, would put round-3 SQIsign parameters below their NIST categories (about
2^73 gates on 2^42 logical qubits for category 1: not practical), names PRISM and tensor-MIKE among the affected
schemes, and claims a classical polynomial-time inversion of the SCALLOP group action (Theorem F; not
CSIDH). The paper page says it is primarily AI-generated and not checked by any human; NIST has not
ruled. Each advisory (English and Spanish, with sources) says that and nothing more: no scheme is
called broken.

- An advisory only, as for FN-DSA: SARIF level `note` with no security severity, its own
  `advisories` output, and **no change** to `findings`, the badge, the baseline or any gate.
- Detection requires cryptographic context, because PRISM, MIKE and SCALLOP are ordinary words:
  SQIsign by name (including `libsqisign`); PRISM only with a scheme suffix or an isogeny word on the
  line; MIKE only in its scheme spellings or upper-case with an isogeny word (`Mike`, a person, never
  matches); SCALLOP only as `SCALLOP-HD`, `PEARL-SCALLOP` or with an isogeny / CSIDH / group-action
  word. Mentions in documentation and comments are not counted. No OID is emitted (none assigned).
- Measured on fractal-ai@904d30c24 (`git archive`): `findings` 856 before and after; SARIF results,
  badge and baseline unchanged apart from the tool version string; the CBOM only gains the
  `sqisign` component with 0 occurrences in code.

### Fixed before release: a linear-time context check (ReDoS) / Corregido antes de publicar: contexto en tiempo lineal

The first version of the PRISM, MIKE and SCALLOP rules put the context inside the pattern as
`(?=[^\n]*…)` / `(?<=…[^\n]*)`, which re-reads the whole line for every candidate token: O(k·n). A
crafted 2 MB file of bare tokens took about 157 s against 0 s before, and the deadline is only checked
between files, so a pull request could stall the job. The context word is now tested **once per
line** and the bare token matched on its own; a bare token inside a scheme match is not counted twice,
and that overlap check is a single merged pass (a per-token check was still quadratic: a dense 2 MB line
of `PRISM_id` next to "isogeny" took 16 s). Both files now scan in well under a second. `libsqisign`
(missed because of the `lib` prefix) is now detected. Three checks cover this, and each fails against
the rules it replaces.

A second review removed three false positives, all advisory notes that never touched a count: `SQI`
as "Signal Quality Index" (`SQI-signal`, `SQIsignificance`), `prism_id` / `prismId` without an
isogeny word on the line (an ordinary column or key name), and the English inflections of a bare
`scallop` (`scallops`, `scalloped`, `scalloping`). One more check covers it (suite: 200 checks). The
context word is still read on the whole line, so an unrelated `PRISM` or upper-case `MIKE` on a line
that also says "isogeny" or "supersingular" is flagged: a known limit of the rule, for a note only.

### Receipt hardening (experiment tooling, not part of the action) / Recibo endurecido

The ML-DSA-65 receipt produced alongside this change (outside this repository) was hardened: the
verifier now requires the issuer key fingerprint (`--clave-esperada`) from a channel independent of the
receipt and refuses to run without it; it rejects duplicate JSON keys, takes every value from the signed
canonical form and checks the signed `under_review` list against the CBOM; signatures use a non-empty
FIPS 204 context (the receipt type). `signed_at_utc` remains a statement by the signer, not a
third-party timestamp: the receipt does not prove *when* anything was known.

**Español.** Cuatro familias se suman a FN-DSA / Falcon en el tercer estado, `en-revision`: SQIsign,
PRISM, MIKE y SCALLOP, por el artículo del 21-dic-2026 (hexagonmath 2612.05516v1), sin revisión humana
y condicionado a GRH salvo el resultado clásico sobre SCALLOP (Teorema F); no es práctico y NIST no se
ha pronunciado. Es solo un aviso: no cambia `findings`, insignia, línea base ni puertas, y exige
contexto criptográfico (PRISM, MIKE y SCALLOP son palabras comunes). Antes de publicar se corrigió un
ReDoS: el contexto se evalúa una vez por línea y el control de solapes es un solo recorrido (los archivos
patológicos de 2 MB pasan de ~157 s y ~16 s a menos de un segundo) y se detecta
`libsqisign`. Una segunda revisión quitó tres falsos positivos (solo avisos, nunca recuentos):
`SQI-signal` / `SQIsignificance`, `prism_id` / `prismId` sin palabra de isogenias en la línea y las
flexiones inglesas de `scallop` suelto. La palabra de contexto se sigue leyendo en toda la línea:
un `PRISM` o un `MIKE` en mayúsculas ajenos, en una línea que diga «isogeny» o «supersingular», se
marcan; es un límite conocido de la regla, solo para un aviso. El recibo del
experimento exige ahora la huella de la clave del emisor obtenida por otro canal, rechaza claves JSON duplicadas, contrasta el CBOM y firma con contexto FIPS 204; `signed_at_utc`
sigue siendo una afirmación del firmante, no un sello de tiempo.

---

## v1.7.0 (2026-12-18)

### Correction: the main CBOM overstated the level of ML-KEM, ML-DSA and SLH-DSA / Corrección: el CBOM principal exageraba el nivel de ML-KEM, ML-DSA y SLH-DSA

**English.** Up to v1.6.0, `cbom.json` wrote `nistQuantumSecurityLevel: 3` and
`classicalSecurityLevel: 192` for every detected ML-KEM, ML-DSA and SLH-DSA. That was wrong: a text
match does not tell the parameter set, and the families span categories 1 to 5. ML-KEM-512 and
SLH-DSA-*-128 are category 1 and ML-DSA-44 is category 2 (FIPS 203/204/205; NIST IR 8547 Table 3), so
"3" claimed more than the code may deliver. From v1.7.0 a detection without a parameter set carries the
**lowest** category of its family (ML-KEM 1, ML-DSA 2, SLH-DSA 1, with 128 classical bits) and
`fractalai:nist_level_basis` says why, as the evidence CBOM already did. FN-DSA keeps 1 and gains the
same property. This changes `cbom.json` only (no finding, count, badge, baseline, SARIF, report or gate
changes); the golden files `test/golden/v1.3.0/{resistant,profiles-demo}/cbom.json` and
`test/golden/v1.4.0/profiles-demo-all/cbom.json` were updated on purpose for exactly this, and a check
keeps them from returning to 3. If a consumer reads these levels, it will see lower numbers: that is
the correction, not a regression.

**Español.** Hasta la v1.6.0, `cbom.json` escribía `nistQuantumSecurityLevel: 3` y
`classicalSecurityLevel: 192` para todo ML-KEM, ML-DSA y SLH-DSA detectado. Estaba mal: una
coincidencia de texto no dice el conjunto de parámetros, y las familias van de la categoría 1 a la 5.
ML-KEM-512 y SLH-DSA-*-128 son categoría 1 y ML-DSA-44 es categoría 2 (FIPS 203/204/205; NIST IR 8547,
tabla 3), así que «3» afirmaba más de lo que el código puede dar. Desde la v1.7.0, una detección sin
conjunto de parámetros lleva la categoría **mínima** de su familia (ML-KEM 1, ML-DSA 2, SLH-DSA 1, con
128 bits clásicos) y `fractalai:nist_level_basis` explica por qué, como ya hacía el CBOM de evidencias.
FN-DSA sigue en 1 y gana la misma propiedad. Solo cambia `cbom.json` (ni hallazgos, ni recuentos, ni
insignia, línea base, SARIF, informe o puertas); los archivos dorados
`test/golden/v1.3.0/{resistant,profiles-demo}/cbom.json` y `test/golden/v1.4.0/profiles-demo-all/cbom.json`
se actualizaron a propósito solo por esto, y una comprobación impide que vuelvan a 3. Quien lea estos
niveles verá números más bajos: es la corrección, no una regresión.

### Declarable stateful hash-based signatures: LMS, HSS, XMSS, XMSS^MT

Families `lms`, `hss`, `xmss` and `xmssmt` can be declared in the evidence CBOM (never detected), with
the parameter-set names of NIST SP 800-208 (only the sets it approves). OIDs from RFC 9708 §3
(id-alg-hss-lms-hashsig `1.2.840.113549.1.9.16.3.17`, also for a single LMS tree) and RFC 9802 §4.2/4.3
(id-alg-xmss-hashsig `1.3.6.1.5.5.7.6.34`, id-alg-xmssmt-hashsig `1.3.6.1.5.5.7.6.35`); there is no
per-parameter-set OID. Categories from NIST IR 8547 Table 3 (192-bit output: 3; 256-bit: 5; SP 800-208
itself states none), family minimum 3. `fractalai:cnsa2` records the CNSA 2.0 FAQ (p. 11): LMS and XMSS
approved, HSS and XMSS^MT **not accepted**. FrodoKEM and Classic McEliece were left out on purpose: no
NIST standard or category, only the designers' target levels, and no OID from a published standard.

### Evidence CBOM: found in the code, claimed by the vendor, measured on the device (opt-in)

New input `evidence-cbom: <path>` writes a second CycloneDX 1.6 file in which every component says how
it is known, in the standard `evidence.identity` (`componentIdentityEvidence`) field, with file:line
`evidence.occurrences`. Asked for publicly on 5 December 2026: a CBOM that tells "detected" from
"declared" from "verified".

- **Detected** by this scan: `source-code-analysis` or `manifest-analysis` (text rules, confidence
  0.6), `binary-analysis` (parsed X.509 DER, 0.9), `other` for key-file labels (0.6) and for mentions
  that are not counted (0.3). The confidence is an ordinal scale with three fixed steps, not a measured
  probability.
- **Vendor-declared**: new input `declarations`, a JSON file of vendor claims for cryptography a
  repository scan cannot see (HSM, firmware, devices). Each claim becomes `crypto/declared/<id>` with
  technique `attestation`, confidence 0.3, `fractalai:unverified: true`. Never merged into a detection
  and never counted: findings, badge, baseline, SARIF, report and gates are byte for byte the same with
  or without it (a test proves it with a declaration that tries to whitewash a detected RSA).
- **Device-verified**: new input `verifications`, records of `dynamic-analysis` or `instrumentation`
  tests against a declaration or a detected component. The scanner does not run or reproduce them; it
  records them as given (0.6) and says so. A contradicting result is a conflict
  (`fractalai:evidence_conflict`, output `evidence-conflicts`), never support, and never fails the step.
- **Deterministic**: no timestamp and no serialNumber, components sorted by bom-ref, occurrences by path
  and line, the walk sorted by name. Same input, same bytes (golden file
  `test/golden/evidence-v1/evidence-cbom.json`). `evidence-timestamp: true` adds both.
- **Parameter sets** in declarations fix `parameterSetIdentifier` (`curve` for ECDSA/ECDH, `mode` for
  AES), the NIST category (FIPS 203/204/205 tables) and the NIST OID for ML-KEM, ML-DSA and SLH-DSA. A
  parameter set of another family, or a pre-standard name, is refused. In the evidence CBOM a
  post-quantum family whose parameter set is not known gets the lowest category of the family (ML-KEM 1,
  ML-DSA 2, SLH-DSA 1) with `fractalai:nist_level_basis`; from v1.7.0 the main CBOM does the same (see the correction above).
- **Fail-closed input**: strict keys, 1 MiB and 500 entries, strict UTF-8, no control, bidirectional or
  invisible characters, `kind` checked before parsing, paths confined to the working directory or the
  workspace and never through a symbolic link, JSON errors reported without echoing the file. Exit 2
  and nothing written on any problem. Declaration and verification files inside the scanned tree are
  excluded from the scan and the exclusion is reported.
- **Validated** against the official CycloneDX 1.6 schema (tag 1.6.2, `bom-1.6.schema.json` sha256
  `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d`) by `test/schema-validate.mjs`,
  which pins the schema files and checks that broken copies are rejected. Ajv is not a dependency of
  the action.
- The CBOM minimum elements announced for CISA and NIST under US Executive Order 14412 were not
  published when this was written; the evidence CBOM uses only standard CycloneDX 1.6 fields so it can
  be mapped once they are.
- Without `evidence-cbom` no evidence file is written and evidence.mjs is not imported. The
  companion inputs are refused without it. (The level correction above is separate and applies to
  every run.)

### National profile for Saudi Arabia: NCA NCS-2:2026, MODERATE and ADVANCED

Two new profiles, `nca-ncs2-moderate` and `nca-ncs2-advanced`, from the National Cryptographic
Standards NCS-2:2026 of Saudi Arabia's National Cybersecurity Authority (English version, published
on nca.gov.sa on 13 December 2026; the Arabic version is binding). 22 distinct quotes, 56 citations
across the two profiles, each found on the printed page given (169 citations across the nine
profiles). Hybrid is **required** (§2-5-2), and every system must be quantum-safe (§2-5-1).

- **Weakest-component rule.** A profile may now declare `security_level`: an ordered list of levels,
  its target, the quote that sets the rule, and the quoted level of each component a hybrid group is
  made of (X25519, P-256, P-384, ML-KEM-768, ML-KEM-1024). The CBOM rows and the report show the
  weakest component of each detected group, and `validateProfile` refuses a profile that says a
  group "matches" a level one of its parts does not reach. Profiles without `security_level` (the
  seven existing ones) are untouched: the frozen v1.4.0 outputs still match when those seven are
  selected.
- **SecP384r1MLKEM1024** matches MODERATE; at ADVANCED it requires a decision, because P-384 is a
  MODERATE curve accepted for ADVANCED only by footnote 8's exception. **X25519MLKEM768 /
  SecP256r1MLKEM768** require a decision at MODERATE (P-256 and Curve25519 were removed from §2-4-3;
  only the SSH list names them) and do not match ADVANCED.
- **Conflicts.** NCA + ASD now shows the same divergence as ANSSI + ASD: a hybrid with ML-KEM-1024
  meets NCA's requirement and is permitted, though not recommended, by ASD.
- The NCS-2:2025 PDF that circulated is the December 2025 consultation draft; it differs (curves,
  certificates, hybrid wording) and is not used. Comparison and verification:
  `FUENTES-NCA-NCS2-2026-12.md`.
- `profile: all` now includes the two NCA profiles. A profile file with `security_level` in a scanned
  repository is recognised as data, like the others.

---

## v1.6.0 (2026-12-06)

### Certificates with ECDSA P-256 CA keys (Chrome Root Program, 2026-12-03)

The scan now parses the X.509 certificates committed in the repository (PEM blocks in any file it
reads, binary DER in `.der`, `.cer` and `.crt`) with `node:crypto` `X509Certificate`, and reports
every certificate with an ECDSA P-256 key:

- **CA certificates** (basicConstraints `cA=TRUE`): an advisory quoting the Chrome Root Program post
  of 3 December 2026 on the CCADB public list (read 4 December 2026): *"starting at 00:00:00 UTC on
  March 15, 2027, Chrome plans to block TLS server authentication certificates that chain to a root
  in the Chrome Root Store if any CA certificate in the chain has an ECDSA P-256 (secp256r1) key."*
  In the report, in the CBOM (a `cryptographic-asset` component with `assetType: certificate`,
  `certificateProperties` and `fractalai:` properties carrying the quote, source, read date and
  what the scan cannot know), in SARIF (new rule `pqc/chrome-p256-ca-key`, level `note`, only
  outside test material and documentation), in the log, the job summary and the new
  `p256-ca-certificates` output.
- **Self-signed certificates not marked as a CA** (v1, or keyUsage-only): listed apart, never as
  "not affected": not marked as a CA; if used as a trust anchor it may be in scope.
- **Leaf certificates**: informational only, quoting *"Subscriber keys are not affected at this
  time."*

No output says that Chrome will block the user's site: whether a certificate in a repository is
served in a Chrome-trusted TLS chain cannot be known from a repository scan, and each output says
so. The advisory never changes `findings`, the badge, the baseline or a gate. A repository without
certificates produces the same bytes as before (also with a PEM stub or template in code, or a key
or CRL in a `.der`), and the
frozen v1.3.0 and v1.4.0 golden outputs still match. Quotes and how they were checked:
`FUENTES-CHROME-P256-2026-12.md`. The suite generates its test certificates at run time
(`test/x509.mjs`, fresh keys, made-up names); no certificate material is committed.

`.der` files are now opened, to see whether they are shaped like a certificate. One that is not (a
key, a CRL) is neither counted as a scanned file nor as an unparseable certificate.

Hardened after a red-team pass on 2026-12-04 (each case is now a test): a certificate with an empty
subject crashed the scan with no output; a validity date that does not exist (month 13) crashed it
on Node 20/22 and produced a random date on newer Node (now omitted, never invented); a BEGIN
without END made PEM scanning quadratic (2 MB in 57 s; now linear, at most 5 000 blocks per file,
deadline checked inside the file); certificate names could forge log lines and Markdown (now
sanitised, code spans, 200 characters, 50 rows per table); a self-signed P-256 certificate without
basicConstraints was called "not affected".

A second red-team pass (2026-12-05, each case now a test): the string-literal joiner was a
quadratic regex (a quote followed by 300 000 spaces: 20 s in a `.js`, 90 s in a `.py`; now linear,
about 3 ms, and run only when the plain block is not base64); a PEM certificate saved as `.der` was
silently skipped; PHP, Objective-C, backslash continuation, Elixir, SQL, Lua, `#`-commented,
60-column, XML-entity and `<br>` literals were counted unparseable or ignored (now parsed); 5 002
PEM templates in code used up the 5 000-block cap and hid a real certificate after them (only real
blocks count now); `O="x, CN=ISRG Root X2", CN=evil.example` was shown as "ISRG Root X2" (now
evil.example); zero-width, soft-hyphen, BOM, filler and tag characters passed through names; and
the 200-character cut could split a surrogate pair.

**False RSA / Diffie-Hellman findings inside PEM blocks (all versions up to v1.5.0):** the text rules
also ran over the base64 body of PEM certificates and keys, and random base64 sometimes contains
`/RSA+` or `+MODP/`. About 1 in 100 random RSA-3072 test certificates produced a spurious RSA or
finite-field DH finding (0 in 400 after the fix; 0 in 2,704 real PEM files of 49 kinds, including
OpenSSH private keys, which produced RSA/DSA findings in every earlier version). Only the base64 body of
an unmistakable PEM block is skipped by the text rules: a known label, closed by the matching END,
strict fixed-width base64 (48 to 76 columns) that decodes to exactly what the label holds — a DER
SEQUENCE whose outer length equals the decoded length, `openssh-key-v1` for OpenSSH keys, or whole
cipher blocks for a legacy encrypted key with the exact `Proc-Type: 4,ENCRYPTED` / `DEK-Info` headers.
Marker and header lines are always scanned. Two earlier versions of this fix were caught by red-team
passes before release: one trusted the base64 character set and let a dangling `BEGIN` hide
`KEYTYPE=rsa`; the next skipped RFC 1421 header lines, which could carry `openssl genrsa` or
`generateKeyPairSync("rsa")` past `fail-on-increase`. Those cases are tests. The skip applies **only in
certificate and key files**: `.pem`, `.crt`, `.cer`, `.csr`, `.key`, `.pub`, and OpenSSH private keys
named `id_rsa`, `id_dsa`, `id_ecdsa` or `id_ed25519`. Every other file is scanned whole, as in v1.5.0.
A fifth pass showed a crafted block could hide a bare command path in an executed file; the first answer,
a list of executed files (shell, shebang, Makefile, Dockerfile, workflows), was shown incomplete by a
sixth pass (PowerShell, `.gitlab-ci.yml`, `action.yml`, `tox.ini`, `os.system`, `execSync`, Taskfile,
Jenkins Groovy, docker-compose, upper-case `.SH`, a BOM before the shebang, UTF-16, and a workflow
directory given as the scan root), so the rule is now fail-closed by extension. What remains: a file
with a certificate or key extension that is itself executed (`sh deploy.pem`) can still carry a
crafted block; the command that runs it is in a scanned file.

A third red-team pass also found: `pemBlocks` was quadratic on a file with many PEM markers and no
newline (2 MB took 1.3 s, 4 MB 5.3 s; now about 16 ms); and a file name containing a backtick broke out
of its code span in `report.md`, letting it inject HTML, links, mentions or a heading (all versions;
locations are now cleaned and escaped like certificate names). `-----BEGIN TRUSTED CERTIFICATE-----`
(OpenSSL `-trustout`) is still not parsed, as the README states.

**Data documents can no longer hide code (all versions up to v1.5.0):** a file was taken out of the scan
when its first 4 KB contained a CycloneDX/SARIF/profile/calendar marker string, so a `.js` file starting
with `// "bomFormat": "CycloneDX"` hid its RSA and ECDH calls from `fail-on-increase`. A file is now
excluded only if it is a `.json`/`.sarif` that parses and whose top-level structure really is a CBOM,
SARIF log, baseline, national profile, calendar or advisory map; excluded files are named in the output.
A sixth pass showed that two keys were still enough to exclude any `.json`, `package.json` included
(`{"tool":"pqc-readiness-scan","counts":{}, ...dependencies}`). Now a manifest name (`package.json`,
`composer.json`, ...) is never a data document, and every top-level key must belong to the type: the
CycloneDX specification keys, the SARIF 2.1.0 `sarifLog` keys (with `tool.driver` in every run), the
exact keys of the baseline this tool has written since v1.1.0 (with numeric counts), and the exact
keys of the shipped profiles, calendar and advisory map. What remains: a config file that uses only
those keys (for example a CycloneDX-shaped file whose `metadata` an application reads) is still
treated as a CBOM.

**Excluded-document names could inject Markdown (v1.6.0 before release):** the names were written raw
into `report.md`, the job summary and, through the coverage notes, the pull-request comment, so a file
named `<img src=x onerror=alert(1)>.json` or `@some-org team.json` became HTML or a mention. Each name
is now a code span in `report.md` and the job summary (backticks replaced, `|` escaped, control
characters removed). The pull-request comment names no file at all: an eighth pass showed that escaping
names for GitHub's renderer kept losing (`&#64;` decodes to @, `#2` and `owner/repo\#1` cross-reference
issues even with a backslash, `www.` autolinks), and a fork can force the truncated-scan note that shows
them with one file over 2 MB. The comment keeps the counts and says the names are in the written report.
Whatever text still reaches it is escaped as defence in depth: `&` first, then backslash, backticks,
angle brackets, brackets, `*`, `_`, `~`, and every `@`, `#`, `GH-`, SHA-like hex run, `www.` and `://`
broken with a zero-width space (checked with GitHub's markdown API: no mention, reference, commit link,
emphasis or link survives).

**`seal: true` sent file paths (all versions up to v1.5.0):** the redacted copy kept
`evidence.occurrences` (path and line of every finding) while the log said no paths leave the runner.
They are now removed before transmission. A sixth pass found two more (v1.6.0 before release): the
coverage notes named excluded data documents, and certificate subject and issuer names (and the CN used
as the component name) were sent as is. The coverage notes are now rebuilt from counts only, certificate
names are sent as a SHA-256 prefix, certificate location contexts are removed, and any other value that
still contains a scanned path, file name or certificate name component is withheld. A test captures what
is actually sent with a local server and checks every string in it. A seventh pass found that the full
certificate SHA-256 fingerprint was still sent (in the component `bom-ref` and in
`fractalai:sha256_fingerprint`), and a crt.sh lookup of it returns the subject, issuer and SANs; and that
the name hashes were unsalted, so `CN=db` was `sha256("db")`. In the transmitted copy only, the name,
subject, issuer, `bom-ref` (and every reference to it) and fingerprint are now HMAC-SHA-256 values keyed
with a random salt drawn on every run and never sent (the fingerprint property becomes
`fractalai:certificate_id`), and the validity dates are cut to the month. The local CBOM is unchanged. The
last-line check now matches a path as a whole token and skips the values the tool composes from its own
tables: a file named `a.js` had blanked the CycloneDX `$schema`. An eighth pass found that a certificate
named `X.509` or `crypto` still blanked an algorithm component's name and `bom-ref` (leaving duplicate
`bom-ref`s) because the walk did not recognise array elements as components; fixed, and the validity
dates are now cut to the month.

**Baseline keys could forge workflow commands (all versions up to v1.5.0):** the `counts` keys of the
baseline, which comes from the branch under review, were printed raw in the log and the job summary, so
a key containing `\n::error title=...` or `::stop-commands::` forged workflow commands and a key with
`<img>` or `@org` became HTML or a mention; a non-string `created_at` crashed the scan. Keys that are not
algorithm family ids are now ignored and counted (never printed), names reach the log through the same
control-character filter as file names and Markdown escaped, and `created_at` is shown only when it is an
ISO date string.

**Gate change (all versions):** with `fail-on-increase`, an incomplete scan (deadline, file cap or
byte budget reached) now fails with exit 2 instead of passing. Before, one slow file could push the
scan past its deadline and the gate passed on what it had read.

---

## v1.5.0

### Deprecation calendar: the dates are data, the years remaining are computed

`calendar: true` (CLI `--calendar=true`) adds a dated calendar for every quantum-vulnerable
public-key family found in code, per class of system:

- **NIST IR 8547 (final, October 2026)**, any system following NIST standards: RSA, ECDSA and EdDSA
  (Table 2) and finite-field DH, ECDH and RSA key establishment (Table 4) deprecated after 2030 and
  disallowed after 2035. DSA and X25519 are not rows of either table in the final text; they are
  listed under the general statement on "all quantum-vulnerable cryptography", and say so.
- **Executive Order 14412, Sec. 4(b)**, quoted from the White House text: US federal high value
  assets and high impact systems (not NSS) to use PQC for key establishment by 2030-12-31 and for
  signatures by 2031-12-31.
- **CNSA 2.0 FAQ v2.2**, US national security systems: CNSA 2.0 in new acquisitions from
  2027-01-01, phase-out by 2030-12-31, mandated by 2031-12-31.
- The **NIST statement of 3 December 2026** announcing *"a revised and more aggressive deprecation
  timeline"* is carried as a pending revision and shown above the NIST rows.

Every rule, class of system and pending revision carries a verbatim quote, a section and an https
source, in `calendar/deprecation-calendar.json`; `calendar.mjs` refuses the file otherwise, and
refuses a table rule whose transcribed row states a different year. Years remaining are counted
from the scan date, or from `calendar-as-of` to reproduce a report. New output
`calendar-earliest-days`; new CBOM properties `fractalai:deprecation_calendar` and
`fractalai:calendar_earliest`.

### NSA "Immediate Actions" (PP-26-4956), item by item

`advisory: nsa-immediate-actions` quotes all 32 items of the six actions of the December 2026
advisory and, for each, lists the findings of this scan that bear on it or declares it **not
observable** by a static scan, with the reason (19 of 32). Evidence is not completion. The
mapping is data in `advisories/nsa-immediate-actions.json`, validated the same way.

### One correction to the `nist-ir-8547` profile

Checked against the final IR 8547: the profile's dates match Tables 2 and 4. Its `classical`
summary was imprecise and is corrected. It said "(Tables 2 and 4)" for all seven classical families,
but DSA and X25519 are not table rows. It also gave only the key-establishment date for federal high
value assets and high impact systems; the 31 December 2031 signature date is now included. The
quote and the outcome are unchanged.

### Without the new inputs, v1.4.0 byte for byte

`calendar.mjs` and `advisories.mjs` are not imported unless their input is set. The default
outputs are still compared with the frozen v1.3.0 files. In addition, the outputs of the v1.4.0
scanner itself (commit `ed5f3f4`) with `profile: all` are now frozen in `test/golden/v1.4.0/`, and
the suite requires the same bytes, except the one corrected NIST sentence above, which is replaced
explicitly. Calendar and advisory files in a scanned repository are recognised by content and
excluded, like profiles.

---

## v1.4.0

### National profiles: what each country's guide says about this repository

The new `profile` input (CLI: `--profile=`) evaluates one scan against the post-quantum migration
guidance of several countries at once. It takes one or more of `nist-ir-8547`, `cnsa2`, `bsi`,
`anssi`, `asd-ism`, `ncsc` and `cccs`, or `all`. Each detected algorithm gets one of three outcomes
per guide: **matches**, **does not match** or **requires decision**. Every outcome carries a
verbatim quote from the official document, with the URL, the version and the section.

- **Profiles are data.** Each one is a file in `profiles/<id>.json`, with sources, rules, targets
  and a hybrid posture for both key establishment and signatures. A profile in which any rule,
  target or posture lacks a quote, a section or an https source is **refused at load time**. The
  scan then exits with code 2 rather than run with an uncited rule.
- **113 citations** across the seven profiles were checked word for word against the text of the
  downloaded official documents on 3 December 2026. The record, including everything that could
  *not* be verified, is in `FUENTES-PERFILES-2026-12.md`. Saudi Arabia (NCA) has no profile: its
  only published standard defers post-quantum cryptography to a future version.
- **Conflicts between profiles.** With two or more profiles, the report lists every detected
  algorithm that the guides judge differently, with their quotes side by side. It then states the
  configuration that satisfies all of them, or says that none does. It also flags the hybrid
  postures when they diverge: ANSSI requires a hybrid, BSI recommends one, and ASD does not
  recommend one but does not prohibit it.
- **Where it appears:** a section in the report and in the job summary, a table and the conflicts
  in the pull-request comment, `fractalai:profile:<id>` and `fractalai:profile_conflicts` in the
  CBOM metadata, `fractalai:profiles` on each classical component, and `note`-level SARIF
  notifications. It also adds a new `profile-conflicts` output.
- **New detection, used only by profiles:** ML-KEM and ML-DSA parameter sets; the RFC 10024 hybrid
  groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), which are counted as
  hybrids and not also as pure ML-KEM; FrodoKEM; Classic McEliece; LMS/HSS and XMSS (a bare `LMS`
  never matches, because it is usually a Learning Management System); AES-128/256; and SHA-256
  versus SHA-384/512.
- **Never a compliance claim.** "Matches" means *coincides with the quoted text*. Every output
  carries a short disclaimer, and the suite fails if any rule summary claims compliance or
  certification.
- **Profiles change nothing else.** They never alter a finding, a count, the badge, the baseline or
  any gate.

### Without `profile`, v1.3.0 byte for byte

`profiles.mjs` is not even imported unless `profile` is set. The suite holds the outputs of the
v1.3.0 scanner itself (commit `3909a6c`, regenerated by `test/golden/make.mjs`) for three fixture
trees: CBOM, SARIF, report, badge, baseline, step outputs, job summary and log. It requires the
current scanner to produce the same bytes. The only things normalised are those that differ by
design: the serial UUID, timestamps, random step-output delimiters and the version string. The
pull-request comment is also checked to be identical when the CBOM has no profiles. The one deliberate exception is the next
section: a repository that contains this action's own profile files (in practice, this repository
or a fork of it) gets one extra exclusion note.

### A profile file is data, not a call site

The profile files quote the guides, so they contain "RSA" and "ECDSA" in prose. Like a committed
CBOM, they are recognised **by content** (`"kind": "pqc-readiness-scan national profile"`) and
excluded from the inventory, and the exclusion is reported.

---

## v1.3.0

### A third status: under review, for FN-DSA / Falcon

Until now a component was either quantum-vulnerable or quantum-resistant. FN-DSA / Falcon fits
neither honestly. It is a post-quantum signature and nobody with authority has said otherwise, but:
it scales security by the ring degree with the module rank fixed at 2 (Falcon specification v1.2,
§2.3.1 and Table 3.3); the November 2026 Anthropic paper on module lattices says in §9.6 (p. 50)
*"The keys of Falcon are not treated"*; and FIPS 206 is still a draft, with a public question to
NIST on pqc-forum (1 December 2026) not yet answered. Every quote, with its source and the date it
was read, is in `FUENTES-FN-DSA-2026-12.md`.

So FN-DSA / Falcon now gets `fractalai:status = en-revision` ("under review") with a one-line
reason and links. It is an **advisory**: it never adds to `findings`, the badge, the baseline or any
gate. It appears in the CBOM, in SARIF at level `note` without a security severity, in the report,
in the pull-request comment, in the job summary, and in a new `advisories` output. The wording never
says the scheme is broken, because nothing says it is.

Every component now also carries `fractalai:status` (`vulnerable`, `resistant` or `en-revision`), so
consumers no longer have to infer the status from `fractalai:quantum_vulnerable` alone.

### The trap: Falcon is also a web framework

A bare `falcon` would flag every service built on the Falcon WSGI framework. Detection requires
cryptographic context: a parameter size (`Falcon-512`, `falcon_1024`, `FALCON512`,
`Falcon-padded-512`), the standard's name (`FN-DSA`, `fn_dsa`, `FIPS 206`) or a post-quantum library
module (`pqcrypto-falcon`, Bouncy Castle's `pqc.crypto.falcon`). The suite checks `import falcon`,
`falcon.App()`, `falcon==3.1.3`, `falcon-cors`, "falconry", "Falcon 9" and `falconCount := 512`, and
none of them is flagged.

### Fixed: FN-DSA was reported as legacy DSA

The DSA rule excluded `ML-DSA` and `SLH-DSA` but not `FN-DSA`, so `FN-DSA` was matched and reported
as legacy DSA, a quantum-vulnerable signature. It no longer is.

---

## v1.2.0

One mechanism, and it is a different kind of thing from everything else in this action.

### A badge, because asking to be listed cannot bootstrap itself

Every other output of this action lives inside the adopter's pipeline: the CBOM, the SARIF, the
report, the pull-request comment. All useful to them, all invisible to everyone else. That left
propagation with exactly one mechanism — go to curated lists, registries and marketplaces and ask a
human to admit us — and that mechanism cannot start itself. Not as a theory: on the day v1.0.0 was
published, two curated lists declined it in almost the same words, saying there was not yet
"sufficient evidence of independent adoption" and that they would reconsider if it appeared. You
need adopters to get listings and listings to get adopters.

A badge inverts who propagates. It stops being something we ask for and becomes something the
adopter wants to display, and their README becomes the listing. It is the dynamic that spread test
coverage badges.

```yaml
      - uses: johnInarti/pqc-readiness-action@v1
        with:
          baseline: .github/pqc-baseline.json
          badge: pqc-badge.json
```

**It renders from the adopter's repository, not from a server of ours.** The action writes a
shields.io endpoint file into their tree and shields.io reads it from their raw URL. Nothing about
their code, their counts or their repository reaches us. A badge server of our own would have been
easier to build and would have broken the one promise that makes this adoptable inside a bank.

**The decision that determines whether it works at all:** the message and the colour reward
movement rather than grading the starting position. With a baseline it reads `3 families · holding`,
`3 families · −12 vs baseline`, or `4 families · +1 vs baseline`. Without one it reads
`3 families inventoried`, in neutral. It is never red and never calls a repository vulnerable or
insecure — not out of politeness: a repository with eight hundred occurrences did not choose to
start there, and a badge that shames it on day one never gets added to a README, so it would
communicate nothing to anyone. A regression shows amber, because going up is a signal for the team,
not a public infraction. Four regression tests hold this, including one that fails if the badge ever
renders red or accusatory on a first scan.

If the scan could not read everything the badge also says `partial scan`. A green badge over a
truncated scan would be the most dishonest thing this tool could produce.

### Fixed: a truncation alarm that was going off on every normal run

Deliberate exclusions — this action's own outputs, and any existing CycloneDX, SARIF or baseline
document — were being counted as lost coverage, so a perfectly complete scan of a repository that
commits its CBOM, which this README recommends, reported "COVERAGE WAS TRUNCATED" and the badge
said `partial scan`. An alarm that sounds every time stops being an alarm: by the third run nobody
reads it, which is exactly the run where it matters.

The two are now separate. Lost coverage of your code shouts, annotates the run and marks the badge.
A deliberate exclusion is precision, not a gap: it is printed quietly, recorded in the CBOM so the
document can still be audited, and reported in the written report under a heading that says so. It
is not an alarm, and it is not a secret either.

### Tests

61 regression checks, up from 55.

---

## v1.1.0

Three things this release adds, and one real detection bug it fixes.

### Findings where your team already looks

The action now emits **SARIF 2.1.0** and uploads it to GitHub code scanning, so the inventory stops
being a JSON file nobody opens and appears in the repository's Security tab and annotated inline on
pull-request diffs. Free on public repositories. Validated against the published SARIF 2.1.0 schema
in CI, because GitHub rejects an invalid SARIF whole and does not say why.

Deliberately, **no finding is emitted at `error` level**. An `error` blocks reviews in many
configurations, and this is an inventory, not a vulnerability exploitable today. Marking 800 lines
of a large repository as errors on day one achieves exactly one thing: the tool gets switched off.
What is distinguished instead is real urgency, carried in `security-severity`.

Also optional: a **sticky pull-request comment** with what the change does to the inventory,
rewritten rather than duplicated on every push, and a **Markdown report** a person can read and
hand to an auditor.

The upload and the comment need `security-events: write` and `pull-requests: write`. **Without
them nothing breaks:** each is skipped with a message naming the exact missing permission, and the
scan still succeeds. That is implemented through the GitHub API rather than by calling another
action, for a specific reason: composite-action steps do not support `continue-on-error`, so
invoking an action that hard-fails on a missing permission would break the build of an adopter who
did not know the permission existed.

### The ratchet: a gate that can actually be switched on

`fail-on-findings` is honest and unusable on day one. A real repository has hundreds of
occurrences, nobody clears them in an afternoon, so the gate stays off forever.

`baseline` + `fail-on-increase` freeze today's counts and fail only on regression. Nothing asks
anyone to fix the existing inventory; it asks this change not to add to it — the same shape that
made coverage gates adoptable.

The comparison is **per algorithm family, not per total**. Removing twenty signature sites while
adding one key-agreement site lowers the total and raises real exposure; a single number hides
exactly the change that matters. Two refusals are deliberate: asking for `fail-on-increase` with no
baseline **fails** instead of passing green, because a gate that silently protects nothing is worse
than no gate; and `write-baseline` is never automatic, since overwriting forgives every regression
since the file was written.

### Urgency, as a cryptographic fact rather than a score

An inventory of hundreds of occurrences with no order is unusable, and an invented severity scale
would be worse. One real distinction is used:

- **Harvest now, decrypt later** — key agreement and key transport (ECDH, X25519, finite-field
  Diffie-Hellman, and RSA where it carries keys). Traffic an adversary records today is decryptable
  once a quantum computer exists, so migrating in 2029 does not repair 2026 traffic. These do not
  wait for the deadline, and the written report leads with them even when another family has a far
  bigger count.
- **The deadline governs the rest** — signatures cannot be forged retroactively; the risk arrives
  at 2030/2035, and earlier for artefacts whose validity must outlive it.
- **Inventory** — declared dependencies and committed key material need a human decision, not an
  edit.

RSA is ranked with the first group although it also signs: a static scan cannot tell key transport
from signing, and where the readings differ we take the one implying retroactive exposure. The
urgency is written into the CBOM so nothing downstream has to infer it — inferring it from the
CycloneDX `primitive` got RSA wrong, and two places computing the same thing eventually disagree.

### Fixed: `crypto.createECDH` was never detected

The letter-only token boundary introduced in v1.0.0 fixed a 61% detection miss rate, and blocked
CamelCase function names as a side effect: in `crypto.createECDH(...)` the `ECDH` is preceded by the
`e` of `create`. That is the most common Node API for key agreement — the `harvest` case, the one
that cannot wait — and it was invisible. `createDiffieHellman`, `getDiffieHellman` and
`computeSecret` were missed the same way. The boundary is correct and unchanged; the real function
names are now listed explicitly. Found by the test suite itself while exercising the ratchet.

### Fixed: the scan was counting its own output

A CBOM contains, by definition, the names of the algorithms it inventories, so reading one back
inflated every number with findings that were our own report: a fixture with 3 real lines reported
15 occurrences, 12 of them read from the `cbom.json` written seconds earlier. Worse, it was not
only a same-run artefact — anyone who commits their CBOM, which this README recommends, would have
poisoned every later scan. Own outputs are now excluded by path, and any CycloneDX, SARIF or
baseline document is excluded **by content** under any filename. The exclusion is reported in the
coverage limits, not silent.

### Also

- The baseline file itself is excluded by content: it carries the family ids (`rsa`, `ecdsa`) and
  poisoned scans when renamed or copied.
- All derived outputs are now written at a single point, after everything is computed. Writing each
  one next to the code that produced it put two writes *above* the declaration they depended on,
  which threw a `ReferenceError` the moment anyone requested that output, with the scan already
  done. Twice. The lesson is about ordering, not syntax.
- New step outputs: `sarif`, `increased`, `decreased`, `truncated`.

### Tests

52 regression checks on ubuntu, windows and macos, up from 33. New coverage: SARIF schema validity,
stable fingerprints, no `error`-level findings, key agreement outranking signatures, coverage limits
travelling inside the SARIF, the ratchet in six directions including the swap that keeps the total
unchanged, self-pollution by path and by renamed content, lock-file transitive dependencies, the
report's ordering and its own limits, and the urgency recorded in the CBOM. CI also exercises the
ratchet and the report through the action itself on three operating systems, and the code-scanning
upload and pull-request comment on a real pull request with the permissions granted.

---

## v1.0.0

First release. A GitHub Action that statically scans a repository for quantum-vulnerable
cryptography and emits a CycloneDX 1.6 CBOM (ECMA-424). Free, runs entirely in the caller's runner,
uploads nothing, no account and no API key, zero dependencies. Apache-2.0.

Before publication an adversarial pass found **18 real defects**, each reproduced with a command,
all fixed and all covered by regression tests. The list is published rather than buried, because a
tool that asks you to trust its inventory owes you the record of what it got wrong:

- **Command execution on the adopter's runner.** The composite step interpolated `${{ inputs.* }}`
  into its `run:` body, so the runner pasted raw input text into the script before bash parsed it.
  Any workflow wiring an input from a pull-request title handed execution to whoever wrote it.
- Forgeable step outputs; writes outside the workspace via traversal and symlinks; CI log spoofing
  through filenames carrying ANSI escapes.
- **A 61% detection miss rate**, caused by a word boundary treating `_` as a word character, which
  hid most of the OpenSSL, Rust, C and PHP surface — plus six false positives (`rsaCount`,
  `PKCS11`, `PKCS12` reported as RSA).
- Occurrence counts silently capped at 25 and printed as totals; ten mentions on one line counted
  as one.
- Truncated scans and UTF-16 files reported as clean full sweeps.
- ECDH and Diffie-Hellman declared with `cryptoFunctions: ["sign"]` when they do not sign; every
  algorithm primitive declared `unknown`.
- A paid signing option that could never be bought, since the action carries no x402 payment
  client.
- Unbounded buffering of the signing endpoint's response, measured at 1.42 GiB of resident memory
  against a hostile peer.

No ReDoS was found (worst adversarial line 7.93 microseconds across every regex) and symlink
handling was already correct.
