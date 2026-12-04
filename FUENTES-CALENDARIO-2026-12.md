# Fuentes del calendario de retirada y del mapa del aviso NSA (v1.5.0)

Leídas el **4 de diciembre de 2026** (el FAQ de CNSA 2.0, el 3 de diciembre). Cada regla de
`calendar/deprecation-calendar.json` y cada punto de `advisories/nsa-immediate-actions.json` sale de
una cita de aquí. Las citas se copian tal cual, en inglés, del texto extraído del documento oficial
(`pdftotext -layout` para los PDF, texto de la página para el HTML). Las páginas son las
**impresas** en el documento.

**Cómo se comprobó.** Se descargaron las fuentes y se convirtieron a texto. Un script buscó cada cita
dentro del texto de su fuente, normalizando solo espacios, saltos de línea y cabeceras o pies de
página. **Resultado: 65 de 65 comprobaciones encontradas.** Son 11 reglas, 3 clases de sistema, 1
revisión anunciada, 6 títulos y 32 puntos del aviso, y 12 filas de tabla. Como control, se cambió
una sola palabra de una cita y el script la marcó como no encontrada. Las 113 citas de los perfiles
de v1.4.0 se volvieron a comprobar sobre esta rama: 113 de 113.

## 1. Fuentes

| id | Documento | Versión | URL | Obtenido | SHA-256 |
|---|---|---|---|---|---|
| `ir8547` | NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* | Final, octubre de 2026 | https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf | descarga directa, 4-dic | `3049cdfd…b2dc280` (idéntico al leído el 3-dic) |
| `eo14412` | Executive Order 14412, *Securing the Nation Against Advanced Cryptographic Attacks* | 22 de junio de 2026 | https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/ | descarga directa (HTML), 4-dic | `6fb733bf…3922037` |
| `nist-statement` | *NIST Statement on Implications of Recent Research on Cryptographic Security* | 3 de diciembre de 2026 | https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security | descarga directa (HTML), 4-dic | `a3f5dba6…a192c60` |
| `cnsa2-faq` | *The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ* | U/OO/6072712-26, PP-26-3194, v2.2, octubre de 2026 | https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF | copia del Internet Archive de esa misma URL (instantánea 20261016052150), leída el 3-dic para v1.4.0 | `bc430341…01362c60d` |
| aviso NSA | *Immediate Actions to Push Toward Post-Quantum* | PP-26-4956, diciembre de 2026, v1.0 | https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF | **media.defense.gov devolvió 403** a la descarga automática; se leyó la copia del Internet Archive de esa misma URL (instantánea 20261203050913) | `5a774073…1ebbce786a` (idéntico al leído el 3-dic) |

## 2. ¿Refleja el perfil `nist-ir-8547` la tabla final de IR 8547?

**Las fechas, sí.** En la versión final (octubre de 2026), todas las filas de la Tabla 2 (firmas:
ECDSA ≥ 112 bits, EdDSA ≥ 128 bits, RSA ≥ 112 bits) y de la Tabla 4 (establecimiento de claves:
DH y MQV de campo finito, DH y MQV de curva elíptica, RSA de SP 800-56B, todas ≥ 112 bits) dicen
«Deprecated after 2030 / Disallowed after 2035». El borrador de noviembre de 2024 era distinto: solo
desaprobaba el nivel de 112 bits y para ≥ 128 bits ponía únicamente «Disallowed after 2035». El
perfil ya seguía la versión final.

**El resumen de la regla `classical`, no del todo. Se corrigió:**
- Decía «(Tables 2 and 4)» para las siete familias clásicas. **DSA y X25519 no son filas de ninguna
  de las dos tablas** del texto final. Les aplica la frase general «NIST will deprecate all
  quantum-vulnerable cryptography after 2030…», que es justo la cita de la regla. El resumen ahora
  lo dice, y el calendario las marca como «general statement, not a table row».
- Daba solo la fecha de establecimiento de claves para los sistemas federales de alto impacto
  (31-dic-2030). Le faltaba la de firmas, **31-dic-2031** (IR 8547 §4, p. 13, y EO 14412 Sec.
  4(b)(iii)). Ahora están las dos.
- La cita, la sección y el resultado («does not match») no cambian.

## 3. Calendario: citas verificadas

| Regla / clase | Fuente, sección | Cita |
|---|---|---|
| clase `nist-all` | `ir8547` §4, p. 13 | «The 2030-2035 deprecation window accommodates lower-risk systems and applications with legacy constraints while full migration concludes.» |
| clase `us-federal-hva` | `eo14412` Sec. 4(b)(i) | «review their inventory of HVAs and high impact systems, excluding National Security Systems;» |
| clase `us-nss` | `cnsa2-faq` Q: How does the recent Executive Order 14412 impact your guidance?, p. 22 | «Transition timelines within EO 14412 apply to non-NSS systems in the FCEB and do not change CNSS Policy 15 and its timeline for NSS transition to CNSA 2.0.» |
| revisión anunciada | `nist-statement`, 3-dic-2026 | «NIST is assessing the adequacy of current quantum-vulnerable encryption standards and will soon release a revised and more aggressive deprecation timeline that emphasizes PQC deployment.» |
| `nist-signature-deprecated` / `-disallowed` (RSA, ECDSA, EdDSA) | `ir8547` §4.1.1 y Tabla 2, p. 15 | «NIST will instead deprecate all quantum-vulnerable digital signature algorithms after 2030 and disallow their use under NIST standards and guidelines after 2035.» |
| `nist-kex-deprecated` / `-disallowed` (DH, ECDH, RSA) | `ir8547` §4.1.2 y Tabla 4, pp. 16-17 | «Similar to the transition for digital signature algorithms, NIST will deprecate all quantum-vulnerable cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035.» |
| `nist-other-deprecated` / `-disallowed` (DSA, X25519) | `ir8547` §4.1.2, p. 17 | la misma frase general |
| `eo14412-kex` | `eo14412` Sec. 4(b)(ii) | «transition all HVAs and high impact systems to use PQC for key establishment by December 31, 2030;» |
| `eo14412-signature` | `eo14412` Sec. 4(b)(iii) | «transition all HVAs and high impact systems to use PQC for digital signatures by December 31, 2031; and» |
| `cnsa2-new-acquisitions` | `cnsa2-faq` Q: What is NSA’s recommended timeframe for CNSA 2.0 adoption?, p. 17 | «CNSSP 15 states that by January 1, 2027, CNSA 2.0 algorithms will be required in all new acquisitions for NSS and NIAP Protection Profiles are being updated to enable QR certification before this date.» |
| `cnsa2-phase-out` | ídem, p. 17 | «By December 31, 2030, all NSS equipment and services that cannot support CNSA 2.0 must be phased out unless otherwise granted an exception.» |
| `cnsa2-mandated` | ídem, p. 17 | «By December 31, 2031, CNSA 2.0 algorithms are mandated for use, unless otherwise noted, to achieve full QR for NSS.» |

**Filas de tabla transcritas** (`table_rows`, 12): por ejemplo, «Table 2: EdDSA [FIPS186], ≥ 128
bits of classical security strength, Deprecated after 2030». El script comprueba que el nombre, la
referencia, el parámetro y el estado están en el bloque de su tabla, y que el nombre está a tres
líneas o menos del estado. **La correspondencia exacta entre cada fila y su parámetro se comprobó a
ojo** sobre la salida `-layout`, porque la maquetación en columnas no permite atarla por máquina.
Una de esas filas es justo la de EdDSA, que lleva ≥ 128 y no ≥ 112.

**EO 14412.** La orden **no** fija las fechas directamente para las agencias. Ordena a la OMB
emitir, en 90 días, una guía «requiring each agency to» cumplirlas. Cada regla lleva esa nota. El
texto de la orden se leyó en whitehouse.gov (fuente primaria). Las mismas fechas aparecen en IR 8547
§4, p. 13, y en el FAQ de CNSA 2.0, p. 22.

## 4. Mapa del aviso NSA PP-26-4956: citas verificadas

Los 6 títulos de acción y los 32 puntos se encontraron literalmente. Hay dos citas con una
intervención tipográfica, y se dicen aquí:
- Acción 2: «Upgrade and configure them, where possible, to use TLS 1.3». En el PDF sigue la
  llamada de nota «2» («TLS 1.32. [4]»). La cita termina antes.
- Acción 3: «Verify the use of RSA 3K … or P-384 as the base size for roots when updating
  infrastructure.». El «…» sustituye la llamada de nota «3» que el PDF pone tras «3K». El script
  comprueba los dos trozos en orden.

| Acción | Puntos | Con evidencia posible (`partial`) | No observable (`no`) |
|---|---:|---:|---:|
| 1) Inventory where cryptography is currently used (p. 1) | 5 | 3 | 2 |
| 2) Move TLS services to TLS 1.3 with approved crypto profiles (pp. 1-2) | 7 | 2 | 5 |
| 3) Stand up PQC Certificate Authorities and roots of trust (p. 2) | 2 | 1 | 1 |
| 4) Replace or reconfigure certificates, PKI, and code signing (p. 3) | 6 | 3 | 3 |
| 5) Update and upgrade software and firmware to enable PQC (pp. 3-4) | 6 | 2 | 4 |
| 6) Triage non-upgradable systems and add live detection for residual weak cryptography (p. 4) | 6 | 2 | 4 |
| **Total** | **32** | **13** | **19** |

Ningún punto se marca como «yes» (observable por completo). Hasta donde el escáner llega, siempre
hay un límite que se declara: no distingue P-384 de otras curvas, no lee tamaños de clave, un nombre
de grupo híbrido no prueba que se negocie, y no ve la configuración en ejecución. «Deploy live
traffic detection…» se declara explícitamente no observable: un barrido estático no es detección
en tráfico vivo.

## 5. Lo que NO se verificó o se dejó fuera

- **OMB M-26-15** no se leyó. Las fechas federales del calendario se citan de la EO 14412, que es
  la fuente primaria que se pedía. La exigencia de TLS 1.3 antes del 2-ene-2030 (EO 14306 / M-26-15)
  aparece en IR 8547, pero no se incluyó porque no retira ninguna familia.
- **El FAQ de CNSA 2.0 no se volvió a descargar** el 4-dic. Se usó el texto de la copia del
  Internet Archive leída el 3-dic para v1.4.0.
- **El calendario revisado de NIST no existe todavía.** El 4-dic solo estaba el anuncio. Las fechas
  NIST del calendario son las de IR 8547 final, y el informe avisa de que pueden adelantarse.
- **Qué clase de sistema es un repositorio** no se puede saber desde el código. Por eso cada fila
  se lee como «si este sistema es de esa clase».
- **«Earliest date»** (fecha más temprana) mezcla clases de sistema a propósito. Para la mayoría
  de los repositorios será la de CNSA 2.0, que aplica a adquisiciones nuevas de sistemas de
  seguridad nacional, no a todos los sistemas. La clase va siempre al lado de la fecha.
