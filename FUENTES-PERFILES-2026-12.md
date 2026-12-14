# Fuentes de los perfiles nacionales (v1.4.0)

Leídas el **3 de diciembre de 2026**. Cada regla de `profiles/*.json` sale de una cita de aquí. Las
citas se copian tal cual, en su idioma original, del texto extraído del documento oficial
(`pdftotext` para los PDF, texto de la página para el HTML). En los PDF, una palabra partida con
guion al final de línea se cita entera («Rè-gleSécuAsym» → «RègleSécuAsym»). Las páginas son las
**impresas** en el documento, salvo que se diga otra cosa.

**Cómo se comprobó.** Se descargaron todas las fuentes y se convirtieron a texto. Después, un script
buscó cada una de las 113 citas de los siete perfiles (reglas, objetivos y posturas híbridas) dentro
del texto de su fuente, normalizando solo espacios, saltos de línea y cabeceras o pies de página.
**Resultado: 113 de 113 encontradas literalmente.** Las dos citas que cruzan un salto de página
(NIST §3.2 y ANSSI Frodo-KEM) también se comprobaron a ojo.

**Qué significa cada resultado.** El escáner nunca dice «conforme» ni «certificado».
- **coincide:** lo detectado coincide con lo que la guía lista para ese uso, y se cita la sección.
- **no coincide:** la guía no lo lista para ese uso, o le pone fecha de fin. Por ejemplo, RSA «not
  approved beyond 2030».
- **requiere decisión:** depende de algo que un barrido estático no puede ver. Puede ser el caso de
  uso (firma de firmware), si va combinado con un algoritmo clásico (híbrido), o un conjunto de
  parámetros que no aparece en el código.

Una guía se aplica según el sistema, la clasificación de los datos y la jurisdicción, y nada de eso
está en el código. Por eso el resultado es una coincidencia textual, no un dictamen.

---

## 1. Lo que se verificó del mensaje de Almin Ibrahimovic (pqc-forum, 3-dic-2026)

Son afirmaciones de un tercero. Cada una se contrastó con la fuente primaria.

| Afirmación | Veredicto | Fuente primaria |
|---|---|---|
| La NSA publicó en diciembre de 2026 una guía llamada «Immediate Actions to Push Toward Post-Quantum». | **Confirmada.** Es el Cybersecurity Advisory «PP-26-4956 \| December 2026 Ver 1.0», de 7 páginas, en https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF. Propone seis acciones: inventario, TLS 1.3, CA y raíces de confianza PQC, certificados, PKI y firma de código, actualizar software y firmware, y triaje de lo que no se puede actualizar. | p. 1-7 |
| Esa guía menciona RFC 10024 para el intercambio híbrido. | **Confirmada.** p. 2, acción 2: «If needing a hybrid key exchange, configure according to IETF RFC 10024 specifications.» Es la única mención a los híbridos, y no los exige. | p. 2 |
| …junto a los plazos de CNSA 2.0. | **Matizada.** El aviso **no** fija ninguna fecha de CNSA 2.0. Remite al FAQ de CNSA 2.0 v2.2 (octubre de 2026), y es en ese FAQ donde están los plazos vigentes. | referencia [2] del aviso |
| Qué es RFC 10024. | **Verificado.** «Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3», de agosto de 2026, Proposed Standard. Autores: Kwiatkowski, Kampanakis, Westerbaan y Stebila. Define X25519MLKEM768, SecP256r1MLKEM768 y SecP384r1MLKEM1024, solo para TLS 1.3. https://www.rfc-editor.org/rfc/rfc10024.html | Abstract, §7 |
| Guía PQC del BSI de octubre de 2026. | **Matizada.** No es una guía del BSI solo. Es la «Gemeinsame Leitlinie von BMDS, BMI und BSI», fechada el 11-sep-2026 y anunciada por el BSI el **12-oct-2026**. No trae una lista nueva de algoritmos: remite a TR-02102. | Leitlinie, portada; nota de prensa del 12.10.2026 |
| TR-02102: postura híbrida y cripto-agilidad. | **Confirmada.** TR-02102-1 2026-01, §2.1, p. 28: «The quantum-safe mechanisms recommended in Section 2.4 should be used in “hybrid” form […]». §1.2, p. 20: «[…] (cryptoagility).» La Leitlinie, §4.4, p. 7, dice: «Das BSI empfiehlt die Verwendung hybrider Verfahren». | |
| ASD (Australia) desaconseja los esquemas híbridos antes de su meta de 2030. | **Cierta en parte e imprecisa.** ASD dice que **no los recomienda, pero tampoco los prohíbe**. Esa postura no va ligada a «antes de 2030»: es general y no tiene fecha. Lo que sí tiene fecha (fin de 2030) es el fin de RSA, DH, ECDH, ECDSA, ML-KEM-768 y ML-DSA-65. ISM de diciembre de 2026, p. 253: «The use of post-quantum traditional hybrid schemes is not recommended; however, it is not prohibited.» «Planning for post-quantum cryptography» (septiembre de 2025): «ASD does not recommend, but does not prohibit, the use of post-quantum/ traditional (PQ/T) hybrid schemes. For interoperability and resiliency reasons, organisations may consider a PQ/T hybrid scheme in their PQC transition.» | ISM p. 253; Planning |
| Guías de Arabia Saudí. | **Actualización 13-dic-2026:** la NCA publicó NCS-2:2026 y ya hay perfil; ver `FUENTES-NCA-NCS2-2026-12.md`. Lo que sigue es lo leído el 3-dic. **No verificada.** La NCA solo publica NCS-1:2020, que en §7.2 dice: «Post-Quantum Cryptography will be considered in the upcoming versions of the NCS.» No se encontró ninguna guía PQC oficial de la NCA, así que **no hay perfil de Arabia Saudí**. | https://nca.gov.sa/ncs_en.pdf |

---

## 2. Hallazgos que cambian lo que se suele dar por cierto

- **NIST IR 8547 ya es final** (octubre de 2026, aprobada el 2026-10-21), y el borrador de noviembre
  de 2024 está retirado. En la versión final, Tabla 2 (p. 15) y Tabla 4 (p. 16-17), **todo**
  ECDSA, EdDSA, RSA, DH y ECDH queda «Deprecated after 2030 / Disallowed after 2035», sea cual sea su
  nivel. La fila del borrador que dejaba ≥128 bits sin deprecar ha desaparecido. Los sistemas
  federales de alto impacto tienen además fechas anteriores, por OMB M-26-15: establecimiento de
  claves PQC antes del 31-dic-2030 y firmas antes del 31-dic-2031 (p. 13).
- **Los plazos de CNSA 2.0 que se repiten (2025/2030/2033) son los del aviso de 2022.** El FAQ
  v2.2 de octubre de 2026 (p. 17) da otros:
  - 1-ene-2027: CNSA 2.0 en toda adquisición nueva.
  - 31-dic-2030: retirar lo que no lo soporte.
  - 31-dic-2031: CNSA 2.0 obligatorio.
- **CNSA 2.0 restringe las firmas basadas en hash más de lo que se suele creer.** Solo admite LMS y
  XMSS, no HSS ni XMSS^MT (FAQ p. 11), y SLH-DSA «is not approved for any use in NSS».
- **El BSI dejó de aconsejar Classic McEliece para desarrollos nuevos** el 29-sep-2026 («Hinweise zu
  aktuellen Entwicklungen um Classic McEliece»), aunque TR-02102-1 2026-01 todavía lo lista.
- **ASD retira ML-KEM-768 y ML-DSA-65 después de 2030**, así como SHA-256 y AES-128 (ISM de diciembre
  de 2026, p. 250-252). Solo ML-KEM-1024, ML-DSA-87, SHA-384/512 y AES-256 llegan más allá
  (ISM-1917).

## 3. Divergencias reales entre guías (lo que muestra la sección «Conflicts between profiles»)

| Tema | Postura de cada guía |
|---|---|
| Híbrido en el intercambio de claves | ANSSI **obligatorio** (ML-KEM sin hibridar «ne respecte pas la règle RègleSécuAsym»). BSI **recomendado**. NIST, NSA y NCSC **permitido**. ASD **no recomendado, no prohibido**. CCCS **no lo trata**. |
| Híbrido en firmas | ANSSI **obligatorio** para ML-DSA (es opcional en las de hash). BSI **recomendado** (salvo las de hash). NIST, NSA y NCSC **permitido**. ASD **no recomendado**. CCCS **no lo trata**. |
| ML-KEM-768 | Aceptado por NIST (por defecto), NCSC (recomendado) y CCCS. ASD lo acepta solo hasta 2030. CNSA 2.0 no lo acepta (solo 1024). BSI y ANSSI, solo en forma híbrida. |
| ML-DSA-65 | Igual que ML-KEM-768: NIST, NCSC y CCCS sí; ASD hasta 2030; CNSA 2.0 no; BSI y ANSSI solo combinado con una firma clásica. |
| SLH-DSA | Aceptado por NIST, BSI (192/256 bits), ANSSI (incluso solo y después de 2030) y CCCS. **CNSA 2.0 lo excluye**, y ASD no lo lista. |

**La vía común existe en parte.** ML-KEM-1024 y ML-DSA-87 son los únicos que aceptan todas las guías
que fijan un objetivo. En cuanto a la forma, **ninguna configuración sigue a la vez todas las
recomendaciones**:
- ANSSI exige el híbrido y ASD no lo recomienda (aunque no lo prohíbe). Un híbrido con ML-KEM-1024
  **cumple el requisito de ANSSI y está permitido por ASD**, y la herramienta lo dice así.
- BSI recomienda el híbrido y ASD no lo recomienda. Ahí no hay configuración que siga las dos
  recomendaciones, y la herramienta lo dice: es una decisión que hay que documentar, por
  jurisdicción si hace falta (cripto-agilidad).

## 4. No verificado, y por eso fuera de los perfiles

- **Arabia Saudí (NCA):** no hay una guía PQC oficial accesible (ver §1). No hay perfil. *(Superado
  el 13-dic-2026: NCS-2:2026 publicada; perfiles `nca-ncs2-*`, fuentes en `FUENTES-NCA-NCS2-2026-12.md`.)*
- **NIST IR 8547:** no se descargaron EO 14412, OMB M-26-15, SP 800-227 ni SP 800-131A rev. 3. Solo
  se usa lo que dice IR 8547.
- **NSA:** media.defense.gov y nsa.gov respondían 403 a clientes automáticos. El FAQ v2.2 y el aviso
  de diciembre se leyeron en la copia del Internet Archive de esas **mismas URL oficiales**
  (capturas 20261016052150 y 20261203050913). Los metadatos de los PDF son coherentes: creados el
  13-oct-2026 y el 1-dic-2026. No se leyeron CNSSP 15 ni EO 14412.
- **NSA, firmas híbridas en PKI:** el FAQ dice «NSS systems using PKI should not use novel mechanisms
  to support multiple algorithms within a single certificate.» El perfil marca la postura de firma
  como «permitido», según la frase general («will not require NSS developers to use hybrid certified
  products»), y no convierte esta restricción de certificados en una regla, porque el escáner no
  distingue un certificado compuesto.
- **ANSSI:** no se descargaron las fichas de IPsec y SSHv2 (02-feb-2026). Tampoco se encontró una
  fecha de obligación para productos cualificados más allá de las fases de 2022-2023. La ficha de
  TLS 1.3 (FT-115) recomienda hibridar el intercambio de claves y la autenticación, y no aporta
  reglas nuevas.
- **ASD:** no se leyó «Post-quantum questions to ask your vendors». La ausencia de SLH-DSA, LMS,
  XMSS, EdDSA y X25519 en el ISM se comprobó buscando en todo el texto: no hay ninguna frase que los
  excluya, simplemente no están en la lista de AACA (por eso se cita ISM-0471). Los algoritmos de
  alta garantía no son públicos.
- **NCSC:** no existe una página titulada «PQC migration» (404). No se extrajeron el blog de
  cripto-agilidad ni la noticia «NCSC advises urgent action».
- **CCCS:** ITSP.40.111 no menciona los híbridos. Que el clásico siga permitido *combinado* después
  de 2035 se deduce de la expresión «without a post-quantum … scheme», no de una frase sobre
  híbridos. Por eso la postura híbrida es «no declarado» y los grupos híbridos dan «requiere
  decisión». ITSP.40.062 v3 no trata ML-KEM.
- **Simétricos y hash:** solo tienen regla en NIST, CNSA 2.0 y ASD, que son las guías que lo dicen
  de forma explícita y citable. En BSI, ANSSI, NCSC y CCCS salen como «not covered».
- **Kyber y Dilithium (nombres anteriores al estándar):** los perfiles no los evalúan, porque ninguna
  guía de las leídas los lista. Los grupos «X25519Kyber768Draft00» tampoco se tratan como ML-KEM.

## 5. Límites de detección que afectan a los perfiles

- Un barrido estático no ve si un uso de ML-KEM está combinado con un intercambio clásico. Por eso,
  en las guías que piden híbrido, ML-KEM puro sale como «requiere decisión» y no como «no coincide».
- `LMS` a secas no se detecta, porque suele ser «Learning Management System». Hace falta contexto:
  `HSS/LMS`, `LMS_SHA256…` o `LMOTS…`.
- Un `ML-KEM` sin conjunto de parámetros, en una línea que ya nombra uno, se toma como la ruta del
  módulo y no como un segundo uso.
- Las familias clásicas usan las mismas cifras de código que el titular del escáner.

---

## Anexo: cada regla, con su cita

### `nist-ir-8547` — NIST IR 8547 (final, Oct 2026)

- Fuente `ir8547`: *NIST IR 8547, Transition to Post-Quantum Cryptography Standards*, Final, October 2026 (approved by the NIST Editorial Review Board on 2026-10-21; the November 2024 draft is withdrawn). https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf (leída el 2026-12-03).

- Híbrido (intercambio de claves): **permitido** — `ir8547`, §3.2, pp. 10-11: «NIST leaves the decision to each specific application as to whether it can afford the implementation cost, performance reduction, and engineering complexity (including proper and independent security reviews) of a hybrid mode for key establishment or the use of dual signatures.»
- Híbrido (firmas): **permitido** — `ir8547`, §3.2.2, p. 12: «Existing NIST standards and guidelines accommodate their use provided that at least one component digital signature algorithm is NIST-approved.»

| Regla | Detecta | Resultado | Sección | Cita literal |
|---|---|---|---|---|
| `ml-kem` | ml-kem-512, ml-kem-768, ml-kem-1024, ml-kem | coincide | `ir8547` §4.1.2 and Table 5, p. 17 | «At this time, ML-KEM is the only approved post-quantum key-establishment scheme based on public-key cryptography. NIST recommends using ML-KEM-768 as the default parameter set, as it provides a large security margin at a reasonable performance cost.» |
| `hybrid-kex` | hybrid-kex-768, hybrid-kex-1024 | coincide | `ir8547` §3.2.1, p. 11 | «The generic composite key-establishment technique is allowed, even if T is derived from an unapproved source (including a disallowed algorithm).» |
| `other-kem` | frodokem, classic-mceliece | no coincide | `ir8547` §4.1.2, p. 17 | «At this time, ML-KEM is the only approved post-quantum key-establishment scheme based on public-key cryptography.» |
| `pq-signatures` | ml-dsa-44, ml-dsa-65, ml-dsa-87, ml-dsa, slh-dsa | coincide | `ir8547` §2.1.1, p. 3 | «FIPS 204 and 205 each specify quantum-resistant digital signature schemes.» |
| `stateful-hbs` | lms, xmss | requiere decisión | `ir8547` §2.1.1, p. 3 | «Due to this need to maintain state, which requires strict operational controls to track signature indices across distributed systems, stateful HBS schemes are not intended for general use but may be useful for applications like software and firmware signing.» |
| `classical` | rsa, ecdsa, eddsa, dsa, ecdh, x25519, dh | no coincide | `ir8547` §4.1.2, p. 17 | «Similar to the transition for digital signature algorithms, NIST will deprecate all quantum-vulnerable cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035.» |
| `symmetric` | aes-128, aes-256 | coincide | `ir8547` §4.1.3, p. 18 | «In particular, all NIST-approved symmetric primitives that provide at least 128 bits of classical security are believed to meet the requirements of at least Category 1 security within the system of five security strength categories for evaluating parameter sets in the NIST PQC standardization process (see Table 1).» |
| `hash` | sha-256, sha-384-512 | coincide | `ir8547` §2.1.3, p. 5 | «NIST does not expect to need to transition away from these standards as part of the PQC migration.» |

### `cnsa2` — NSA CNSA 2.0 (US national security systems)

- Fuente `faq`: *The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ*, U/OO/6072712-26 | PP-26-3194 | October 2026 Ver. 2.2. https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF (leída el 2026-12-03). media.defense.gov answered 403 to automated clients; the PDF was read from the Internet Archive copy of this exact URL (snapshot 20261016052150).
- Fuente `immediate`: *Immediate Actions to Push Toward Post-Quantum (Cybersecurity Advisory)*, PP-26-4956 | December 2026 Ver 1.0. https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF (leída el 2026-12-03). Read from the Internet Archive copy of this exact URL (snapshot 20261203050913).

- Híbrido (intercambio de claves): **permitido** — `faq`, Hybrids and composites, p. 28: «NSA has confidence in CNSA 2.0 algorithms and will not require NSS developers to use hybrid certified products for security purposes.»
- Híbrido (firmas): **permitido** — `faq`, Hybrids and composites, p. 28: «NSA has confidence in CNSA 2.0 algorithms and will not require NSS developers to use hybrid certified products for security purposes.»

| Regla | Detecta | Resultado | Sección | Cita literal |
|---|---|---|---|---|
| `ml-kem-1024` | ml-kem-1024 | coincide | `faq` Q: What is the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)?, algorithm table, p. 7 | «ML-KEM-1024 for all classification levels.» |
| `ml-kem-lower` | ml-kem-512, ml-kem-768, frodokem, classic-mceliece | no coincide | `faq` Q: What is the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)?, algorithm table, p. 7 | «ML-KEM-1024 for all classification levels.» |
| `ml-kem-unspecified` | ml-kem | requiere decisión | `faq` Q: What is the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)?, algorithm table, p. 7 | «ML-KEM-1024 for all classification levels.» |
| `hybrid-1024` | hybrid-kex-1024 | requiere decisión | `faq` Hybrids and composites, p. 28 | «In these cases, where NSA worked with SDO and provided public guidance on hybrid use, only the hybrid solution identified by NSA would be considered “CNSA 2.0 compliant.”» |
| `hybrid-768` | hybrid-kex-768 | no coincide | `faq` Q: What is the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)?, algorithm table, p. 7 | «ML-KEM-1024 for all classification levels.» |
| `ml-dsa-87` | ml-dsa-87 | coincide | `faq` Q: What is the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)?, algorithm table, p. 7 | «ML-DSA-87 for all classification levels.» |
| `ml-dsa-lower` | ml-dsa-44, ml-dsa-65 | no coincide | `faq` Q: What is the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)?, algorithm table, p. 7 | «ML-DSA-87 for all classification levels.» |
| `ml-dsa-unspecified` | ml-dsa | requiere decisión | `faq` Q: What is the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)?, algorithm table, p. 7 | «ML-DSA-87 for all classification levels.» |
| `slh-dsa` | slh-dsa | no coincide | `faq` Q: Can I use SLH-DSA (aka SPHINCS+) to sign software?, p. 11 | «While SLH-DSA is hash-based, it is not part of CNSA and is not approved for any use in NSS.» |
| `stateful-hbs` | lms, xmss | requiere decisión | `faq` Q: Can I use HSS or XMSSMT from NIST SP 800-208?, p. 11 | «From NIST SP 800-208, NSA has only approved LMS and XMSS for use in NSS. The multi-tree algorithms HSS and XMSSMT are not allowed.» |
| `classical-suite` | rsa, ecdsa, ecdh, dh | no coincide | `faq` Q: What is NSA’s recommended timeframe for CNSA 2.0 adoption?, p. 17 | «By December 31, 2031, CNSA 2.0 algorithms are mandated for use, unless otherwise noted, to achieve full QR for NSS.» |
| `not-cnsa` | eddsa, x25519, dsa | no coincide | `immediate` Action 1, p. 1 | «Record which algorithms each system uses for key establishment, signatures, and certificates, particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography).» |
| `aes-256` | aes-256 | coincide | `faq` Q: What is the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)?, algorithm table, p. 7 | «Use 256-bit keys for all classification levels.» |
| `aes-128` | aes-128 | no coincide | `faq` Q: What is the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)?, algorithm table, p. 7 | «Use 256-bit keys for all classification levels.» |
| `sha-384-512` | sha-384-512 | coincide | `faq` Q: What is the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)?, algorithm table, p. 7 | «Use SHA-384 or SHA-512 for all classification levels.» |
| `sha-256` | sha-256 | requiere decisión | `faq` Q: What is the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)?, algorithm table, p. 7 | «Use SHA-384 or SHA-512 for all classification levels.» |

### `bsi` — BSI TR-02102-1 (Germany)

- Fuente `tr02102`: *BSI TR-02102-1, Cryptographic Mechanisms: Recommendations and Key Lengths*, Version 2026-01 (as of January 23, 2026). https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile (leída el 2026-12-03).
- Fuente `leitlinie`: *Nationale Umsetzung der EU-Roadmap zur Umstellung auf Post-Quanten-Kryptografie – Gemeinsame Leitlinie von BMDS, BMI und BSI*, 11 September 2026 (announced by BSI on 12 October 2026). https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Krypto/Leitlinie-Umstellung-PQC.pdf?__blob=publicationFile&v=3 (leída el 2026-12-03).
- Fuente `mceliece`: *Hinweise zu aktuellen Entwicklungen um Classic McEliece*, Stand: 29.09.2026. https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Krypto/Hinweis_Classic_McEliece.pdf?__blob=publicationFile&v=2 (leída el 2026-12-03).

- Híbrido (intercambio de claves): **recomendado** — `tr02102`, §2.1, p. 28: «The quantum-safe mechanisms recommended in Section 2.4 should be used in “hybrid” form, i.e., in a suitable combination with a classical method.»
- Híbrido (firmas): **recomendado** — `tr02102`, §5.3.4, p. 54: «This Technical Guideline recommends the use of a quantum-safe signature scheme only in combination with a classic signature scheme.»

| Regla | Detecta | Resultado | Sección | Cita literal |
|---|---|---|---|---|
| `ml-kem-3-5` | ml-kem-768, ml-kem-1024 | requiere decisión | `tr02102` §2.1, p. 28 | «The quantum-safe mechanisms recommended in Section 2.4 should be used in “hybrid” form, i.e., in a suitable combination with a classical method.» |
| `ml-kem-512` | ml-kem-512 | no coincide | `tr02102` §2.4.3 and Table 2.7, p. 38 | «ML-KEM with the parameter sets corresponding to NIST Security Strength Categories 3 and 5 (see Table 2.7) from [110] is considered cryptographically suitable for the long-term protection of confidential information at the security level targeted in this Technical Guideline.» |
| `ml-kem-unspecified` | ml-kem | requiere decisión | `tr02102` §2.4.3 and Table 2.7, p. 38 | «ML-KEM with the parameter sets corresponding to NIST Security Strength Categories 3 and 5 (see Table 2.7) from [110] is considered cryptographically suitable for the long-term protection of confidential information at the security level targeted in this Technical Guideline.» |
| `hybrid-kex` | hybrid-kex-768, hybrid-kex-1024 | coincide | `tr02102` §2.1, p. 28 | «The quantum-safe mechanisms recommended in Section 2.4 should be used in “hybrid” form, i.e., in a suitable combination with a classical method.» |
| `frodokem` | frodokem | requiere decisión | `tr02102` §2.4.1 and Table 2.5, p. 38 | «FrodoKEM-976 and FrodoKEM-1344, see [4, Section 2.5].» |
| `classic-mceliece` | classic-mceliece | requiere decisión | `mceliece` p. 1 | «In Neuentwicklungen und bei der Planung neuer kryptographischer Anwendungen sollte Classic McEliece derzeit nicht mehr verwendet werden.» |
| `ml-dsa-3-5` | ml-dsa-65, ml-dsa-87 | requiere decisión | `tr02102` §5.3.4, p. 54 | «This Technical Guideline recommends the use of a quantum-safe signature scheme only in combination with a classic signature scheme.» |
| `ml-dsa-44` | ml-dsa-44 | no coincide | `tr02102` §5.3.4.2 and Table 5.7, p. 55 | «This Technical Guideline recommends the “hedged”-variant of ML-DSA and all parameter sets according to NIST Security Strength Categories 3 and 5 from [111], i.e.» |
| `ml-dsa-unspecified` | ml-dsa | requiere decisión | `tr02102` §5.3.4.2 and Table 5.7, p. 55 | «This Technical Guideline recommends the “hedged”-variant of ML-DSA and all parameter sets according to NIST Security Strength Categories 3 and 5 from [111], i.e.» |
| `slh-dsa` | slh-dsa | requiere decisión | `tr02102` §5.3.4, p. 54 | «hash-based signatures can, provided that the implementation security of stateful and stateless hash-based mechanisms is carefully considered, in principle also be used alone (i.e. not in hybrid form)» |
| `stateful-hbs` | lms, xmss | requiere decisión | `tr02102` §5.3.4.3, p. 56 | «Therefore, stateful signature schemes are only recommended in the special scenarios in which secure and error-free state management can be guaranteed. One such special scenario is, for example, the signing of software and firmware updates; see also [114].» |
| `classical-kex` | ecdh, x25519, dh, rsa | no coincide | `tr02102` §2.1, p. 28 | «The sole use of classic key agreement mechanisms is only recommended until the end of 2031,» |
| `classical-signature` | ecdsa, eddsa | no coincide | `tr02102` §2.1, p. 28 | «Based on current knowledge, the use of classic signature mechanisms is therefore only recommended until the end of 2035.» |
| `dsa` | dsa | no coincide | `tr02102` §5.3.2, Remark 5.5, p. 53 | «The use of the DSA signature method is in this Technical Guideline only recommended until 2029 due to its low prevalence and the discontinuation in [109].» |

### `anssi` — ANSSI (France)

- Fuente `guide`: *Règles et recommandations concernant le choix et le dimensionnement des mécanismes cryptographiques (ANSSI-PG-083)*, v3.00, 2026-03-20. https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-mecanismes-crypto-3.00.pdf (leída el 2026-12-03). Printed page numbers. Words hyphenated at a line break in the PDF are quoted unbroken.
- Fuente `followup`: *ANSSI views on the Post-Quantum Cryptography transition (2023 follow up)*, 21 December 2023. https://messervices.cyber.gouv.fr/documents-guides/follow_up_position_paper_on_post_quantum_cryptography.pdf (leída el 2026-12-03).

- Híbrido (intercambio de claves): **obligatorio** — `guide`, §2.2.2 Encapsulation de clé et chiffrement asymétrique, Mécanismes non conformes, p. 35: «Utilisé sans hybridation et quel que soit le jeu de paramètres utilisé, le mécanisme d’encapsulation de clés ML-KEM ne respecte pas la règle RègleSécuAsym.»
- Híbrido (firmas): **obligatorio** — `guide`, §2.2.3 Signature numérique, Mécanismes non conformes, p. 37: «Utilisé sans hybridation et quel que soit le jeu de paramètres utilisé, le mécanisme de signature numérique ML-DSA ne respecte pas la règle RègleSécuAsym.»

| Regla | Detecta | Resultado | Sección | Cita literal |
|---|---|---|---|---|
| `ml-kem` | ml-kem-512, ml-kem-768, ml-kem-1024, ml-kem | requiere decisión | `guide` §2.2.2 Encapsulation de clé et chiffrement asymétrique, Mécanismes non conformes, p. 35 | «Utilisé sans hybridation et quel que soit le jeu de paramètres utilisé, le mécanisme d’encapsulation de clés ML-KEM ne respecte pas la règle RègleSécuAsym.» |
| `hybrid-kex` | hybrid-kex-768, hybrid-kex-1024 | coincide | `guide` §2.2.2 Encapsulation de clé et chiffrement asymétrique, Mécanismes conformes, p. 34 | «Le mécanisme d’encapsulation de clé ML-KEM-512 défini dans le FIPS 203 est conforme au référentiel à condition de l’hybrider avec un mécanisme classique pour respecter la règle RègleSécuAsym. Il est toutefois préférable d’utiliser le niveau de sécurité supérieur, ML-KEM-768.» |
| `frodokem` | frodokem | requiere decisión | `guide` §2.2.2 Encapsulation de clé et chiffrement asymétrique, Mécanismes conformes, pp. 34-35 | «Le mécanisme d’encapsulation de clé Frodo-KEM-640 est conforme au référentiel à condition de l’hybrider avec un mécanisme classique pour respecter la règle RègleSécuAsym. Il est toutefois préférable d’utiliser le niveau de sécurité supérieur, Frodo-KEM-976.» |
| `ml-dsa` | ml-dsa-44, ml-dsa-65, ml-dsa-87, ml-dsa | requiere decisión | `guide` §2.2.3 Signature numérique, Mécanismes non conformes, p. 37 | «Utilisé sans hybridation et quel que soit le jeu de paramètres utilisé, le mécanisme de signature numérique ML-DSA ne respecte pas la règle RègleSécuAsym.» |
| `slh-dsa` | slh-dsa | coincide | `guide` §2.2.3 Signature numérique, Mécanismes conformes, p. 36 | «Le mécanisme de signature numérique SLH-DSA défini dans le FIPS 205 est conforme aux règles RègleSécuAsym et RèglePQSécuAsym car il repose sur la sécurité de la fonction de hachage sous-jacente, qui est conforme au référentiel, à la fois en tant que sécurité classique et post-quantique. Il peut donc être utilisé tel quel après 2030.» |
| `stateful-hbs` | lms, xmss | requiere decisión | `followup` §2, XMSS/LMS recommendations, p. 4 | «Hybridation (see Section 3 for more information) is optional for this signature.» |
| `classical` | rsa, ecdsa, eddsa, dsa, ecdh, x25519, dh | no coincide | `guide` Chapter 2, RecoSécuLongTerme, p. 8 | «En cas d’utilisation prévue au-delà du 1er janvier 2030 d’un mécanisme cryptographique ou de l’existence d’un risque d’attaque rétroactive sur celui-ci, il est recommandé de viser une sécurité post-quantique.» |

### `asd-ism` — ASD ISM (Australia)

- Fuente `ism`: *Information Security Manual (ISM), Guidelines for cryptography*, December 2026. https://www.cyber.gov.au/sites/default/files/2026-11/Information%20security%20manual%20%28December%202026%29.pdf (leída el 2026-12-03). Page numbers are the printed page numbers of this PDF. HTML chapter: https://www.cyber.gov.au/ism/2026-12/guidelines-for-cryptography
- Fuente `planning`: *Planning for post-quantum cryptography*, September 2025. https://www.cyber.gov.au/publication/planning-for-post-quantum-cryptography (leída el 2026-12-03).

- Híbrido (intercambio de claves): **no recomendado (no prohibido)** — `ism`, Post-quantum traditional hybrid schemes, p. 253: «The use of post-quantum traditional hybrid schemes is not recommended; however, it is not prohibited.»
- Híbrido (firmas): **no recomendado (no prohibido)** — `ism`, Post-quantum traditional hybrid schemes, p. 253: «The use of post-quantum traditional hybrid schemes is not recommended; however, it is not prohibited.»

| Regla | Detecta | Resultado | Sección | Cita literal |
|---|---|---|---|---|
| `ml-kem-1024` | ml-kem-1024 | coincide | `ism` Using the Module-Lattice-Based Key Encapsulation Mechanism, ISM-1995, p. 251 | «When using ML-KEM for encapsulating encryption session keys (and similar keys), ML-KEM-768 or ML-KEM-1024 is used, preferably ML-KEM-1024.» |
| `ml-kem-768` | ml-kem-768 | no coincide | `ism` Using the Module-Lattice-Based Key Encapsulation Mechanism, p. 250 | «For interoperability and maintainability reasons, ML-KEM-768 will not be approved beyond 2030.» |
| `ml-kem-512` | ml-kem-512 | no coincide | `ism` Using the Module-Lattice-Based Key Encapsulation Mechanism, p. 250 | «The use of ML-KEM-768 and ML-KEM-1024 is approved.» |
| `ml-kem-unspecified` | ml-kem | requiere decisión | `ism` Using the Module-Lattice-Based Key Encapsulation Mechanism, p. 250 | «The use of ML-KEM-768 and ML-KEM-1024 is approved.» |
| `hybrid-1024` | hybrid-kex-1024 | requiere decisión | `ism` Post-quantum traditional hybrid schemes, p. 253 | «The use of post-quantum traditional hybrid schemes is not recommended; however, it is not prohibited.» |
| `hybrid-768` | hybrid-kex-768 | no coincide | `ism` Using the Module-Lattice-Based Key Encapsulation Mechanism, p. 250 | «For interoperability and maintainability reasons, ML-KEM-768 will not be approved beyond 2030.» |
| `ml-dsa-87` | ml-dsa-87 | coincide | `ism` Using the Module-Lattice-Based Digital Signature Algorithm, ISM-1991, p. 250 | «When using ML-DSA for digital signatures, ML-DSA-65 or ML-DSA-87 is used, preferably ML-DSA-87.» |
| `ml-dsa-65` | ml-dsa-65 | no coincide | `ism` Using the Module-Lattice-Based Digital Signature Algorithm, p. 250 | «For interoperability and maintainability reasons, ML-DSA-65 will not be approved beyond 2030.» |
| `ml-dsa-44` | ml-dsa-44 | no coincide | `ism` Using the Module-Lattice-Based Digital Signature Algorithm, p. 250 | «The use of ML-DSA-65 and ML-DSA-87 is approved.» |
| `ml-dsa-unspecified` | ml-dsa | requiere decisión | `ism` Using the Module-Lattice-Based Digital Signature Algorithm, p. 250 | «The use of ML-DSA-65 and ML-DSA-87 is approved.» |
| `not-listed` | slh-dsa, lms, xmss, frodokem, classic-mceliece, eddsa, x25519, dsa | no coincide | `ism` Cryptographic algorithms, ISM-0471, p. 247 | «Only AACAs or high assurance cryptographic algorithms are used by cryptographic equipment, applications and libraries.» |
| `classical` | rsa, ecdsa, ecdh, dh | no coincide | `planning` Planning for post-quantum cryptography | «In the ISM, ASD recommends ceasing the use of traditional asymmetric cryptography by the end of 2030.» |
| `aes-256` | aes-256 | coincide | `ism` Using symmetric cryptographic algorithms, ISM-1769, p. 252 | «When using AES for encryption, AES-128, AES-192 or AES-256 is used, preferably AES-256.» |
| `aes-128` | aes-128 | no coincide | `ism` Using symmetric cryptographic algorithms, p. 252 | «For interoperability and maintainability reasons, AES-128 and AES-192 will not be approved beyond 2030.» |
| `sha-384-512` | sha-384-512 | coincide | `ism` Using Secure Hashing Algorithms, ISM-1766, p. 251 | «When using SHA-2 for hashing, an output size of at least 224 bits is used, preferably SHA-384 or SHA-512.» |
| `sha-256` | sha-256 | no coincide | `ism` Using Secure Hashing Algorithms, p. 251 | «For interoperability and maintainability reasons, SHA-224 and SHA-256 will not be approved beyond 2030.» |

### `ncsc` — NCSC (United Kingdom)

- Fuente `nextsteps`: *Next steps in preparing for post-quantum cryptography (whitepaper)*, Version 2.0, published 14 August 2024. https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography (leída el 2026-12-03).
- Fuente `timelines`: *Timelines for migration to post-quantum cryptography*, Version 1.0, published 20 March 2025. https://www.ncsc.gov.uk/guidance/pqc-migration-timelines (leída el 2026-12-03).

- Híbrido (intercambio de claves): **permitido** — `nextsteps`, Recommendations on PQ/T hybrid schemes: «If a PQ/T hybrid scheme is chosen, the NCSC recommends it is used as an interim measure, and it should be used within a flexible framework that enables a straightforward migration to PQC-only in the future.»
- Híbrido (firmas): **permitido** — `nextsteps`, Recommendations on PQ/T hybrid schemes: «If a PQ/T hybrid scheme is chosen, the NCSC recommends it is used as an interim measure, and it should be used within a flexible framework that enables a straightforward migration to PQC-only in the future.»

| Regla | Detecta | Resultado | Sección | Cita literal |
|---|---|---|---|---|
| `ml-kem` | ml-kem-512, ml-kem-768, ml-kem-1024, ml-kem | coincide | `nextsteps` Choosing algorithms and parameters for your use cases | «ML-KEM and ML-DSA are algorithms suitable for general purpose use. The NCSC recommends ML-KEM-768 and ML-DSA-65 as providing appropriate levels of security and efficiency for most use cases.» |
| `hybrid-kex` | hybrid-kex-768, hybrid-kex-1024 | coincide | `nextsteps` Recommendations on PQ/T hybrid schemes | «If a PQ/T hybrid scheme is chosen, the NCSC recommends it is used as an interim measure, and it should be used within a flexible framework that enables a straightforward migration to PQC-only in the future.» |
| `ml-dsa` | ml-dsa-44, ml-dsa-65, ml-dsa-87, ml-dsa | coincide | `nextsteps` Choosing algorithms and parameters for your use cases | «ML-KEM and ML-DSA are algorithms suitable for general purpose use. The NCSC recommends ML-KEM-768 and ML-DSA-65 as providing appropriate levels of security and efficiency for most use cases.» |
| `hash-based` | slh-dsa, lms, xmss | requiere decisión | `nextsteps` Hash-based signatures | «They are not suitable for general purpose use as the signatures are large and the algorithms are much slower than ML-DSA. However, these algorithms may be a good fit for use cases such as signing firmware and software where speed is not a bottleneck.» |
| `classical` | rsa, ecdsa, eddsa, dsa, ecdh, x25519, dh | no coincide | `timelines` The key milestones are (By 2035) | «Complete migration to PQC of all your systems, services and products» |

### `cccs` — CCCS ITSP.40.111 (Canada)

- Fuente `itsp`: *Cryptographic algorithms for UNCLASSIFIED, PROTECTED A, and PROTECTED B information (ITSP.40.111)*, Version 5, effective May 29, 2026. https://www.cyber.gc.ca/en/guidance/cryptographic-algorithms-unclassified-protected-protected-b-information-itsp40111 (leída el 2026-12-03).
- Fuente `roadmap`: *Roadmap for the migration to post-quantum cryptography for the Government of Canada (ITSM.40.001)*, Effective June 23, 2025. https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001 (leída el 2026-12-03).

- Híbrido (intercambio de claves): **no declarado** (la fuente no lo trata).
- Híbrido (firmas): **no declarado** (la fuente no lo trata).

| Regla | Detecta | Resultado | Sección | Cita literal |
|---|---|---|---|---|
| `ml-kem` | ml-kem-512, ml-kem-768, ml-kem-1024, ml-kem | coincide | `itsp` §5.4 Module-Lattice-Based Key-Encapsulation Mechanism | «We recommend the Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM) as a general-purpose, post-quantum key establishment scheme, as specified in NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard, with the following parameters:» |
| `hybrid-kex` | hybrid-kex-768, hybrid-kex-1024 | requiere decisión | `itsp` §5.3 Elliptic curve cryptography Cofactor Diffie-Hellman and Menezes-Qu-Vanstone | «The use of ECC CDH and ECC MQV without a post-quantum key establishment scheme should be phased out by the end of 2035.» |
| `ml-dsa` | ml-dsa-44, ml-dsa-65, ml-dsa-87, ml-dsa | coincide | `itsp` §6.5 Module-Lattice-Based Digital Signature Algorithm | «We recommend the Module-Lattice-Based Digital Signature scheme Algorithm (ML-DSA) as a general-purpose, post-quantum digital signature scheme as specified in NIST FIPS 204: Module-Lattice-Based Digital Signature Standard with the following parameters:» |
| `slh-dsa` | slh-dsa | coincide | `itsp` §6.6 Stateless Hash-Based Digital Signature Algorithm | «We recommend the Stateless Hash-Based Digital Signature Algorithm (SLH-DSA) as a post-quantum digital signature scheme as specified in NIST FIPS 205: Stateless Hash-Based Digital Signature Standard with the following parameters:» |
| `stateful-hbs` | lms, xmss | requiere decisión | `itsp` §6.7 Stateful hash-based signature schemes | «Stateful hash-based signatures should only be used when the signer is not required to rapidly produce signatures and is able to protect and manage private key state.» |
| `rsa` | rsa | no coincide | `itsp` §5.1 Rivest-Shamir-Adleman | «The use of RSA without a post-quantum key establishment scheme should be phased out by the end of 2035.» |
| `dh` | dh | no coincide | `itsp` §5.2 Finite Field Cryptography Diffie-Hellman and Menezes-Qu-Vanstone | «The use of FFC DH and FFC MQV without a post-quantum key establishment scheme should be phased out by the end of 2035.» |
| `ecdh` | ecdh | no coincide | `itsp` §5.3 Elliptic curve cryptography Cofactor Diffie-Hellman and Menezes-Qu-Vanstone | «The use of ECC CDH and ECC MQV without a post-quantum key establishment scheme should be phased out by the end of 2035.» |
| `ecdsa` | ecdsa | no coincide | `itsp` §6.3 Elliptic Curve Digital Signature Algorithm | «The use of ECDSA without a post-quantum digital signature scheme should be phased out by the end of 2035.» |
| `eddsa` | eddsa | no coincide | `itsp` §6.4 Edwards-Curve Digital Signature Algorithm | «The use of EdDSA without a post-quantum digital signature scheme should be phased out by the end of 2035.» |
| `dsa` | dsa | no coincide | `itsp` §6.2 Digital Signature Algorithm | «The use of Digital Signature Algorithm (DSA) should be phased out by the end of 2030.» |

