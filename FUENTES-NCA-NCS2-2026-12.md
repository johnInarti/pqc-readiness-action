# Fuentes del perfil de Arabia Saudí: NCA NCS-2:2026

Leída el **13 de diciembre de 2026**. Cada regla de `profiles/nca-ncs2-moderate.json` y
`profiles/nca-ncs2-advanced.json` sale de una cita de aquí. Mismo método que
`FUENTES-PERFILES-2026-12.md`: se descargó el documento oficial, se convirtió a texto con
`pdftotext`, y un script buscó cada cita, página por página, normalizando solo espacios y saltos de
línea. Las páginas son las **impresas** en el documento.

## La fuente

- **National Cryptographic Standards (NCS-2:2026)**, versión inglesa, publicada por la National
  Cybersecurity Authority (NCA) del Reino de Arabia Saudí. Fichero «NCS-2-en_13-12-2026», 55 páginas.
  https://cdn.nca.gov.sa/api/public/cms/files/a97b87a7-6e9b-420b-b353-a2da2c0dedd0_NCS-2-en_13-12-2026-.pdf
  SHA-256 del PDF leído: `d3c540425fae64b7c5a3f5f735154a478e58b0e20a08c4a3349d95a498aefa71`.
- Enlazada desde la página oficial de la NCA:
  https://nca.gov.sa/en/regulatory-documents/frameworks-and-standard-list/ncs/ (fecha en la página:
  13/12/2026).
- Sustituye a NCS-1:2020 (p. 5: «This version of the document (NCS-2:2026) supersedes previous
  versions (NCS-1:2020).»).
- **La versión vinculante es la árabe.** Descargo de responsabilidad, p. 3: «the Arabic version will
  be the binding language for all matters relating to the meaning or interpretation of this
  document.» Citamos la versión inglesa y lo decimos en cada perfil. La versión árabe **no** se
  cotejó.

**Cómo se comprobó.** 22 citas distintas (56 usos en los dos perfiles: posturas híbridas,
objetivos, reglas y niveles de componentes). **Resultado: 22 de 22 encontradas en la página impresa
indicada.** 18 aparecen tal cual. En 4, el texto extraído lleva pegado un número de nota al pie en
superíndice («NIST P-3848», «FrodoKEM11», «SLH-DSA-SHAKE13-128») o un salto de línea tras un guion
real («Post-Quantum»); la cita lo omite, como se hace con los guiones de corte en los demás
perfiles. Esas 4 se comprobaron también a ojo.

## Ojo: el PDF que circuló en pqc-forum es el BORRADOR de 2025, no la norma

El PDF adjunto al mensaje de Almin Ibrahimovic en pqc-forum (11-dic-2026, «NCS-2-en.pdf») se titula
«NCS-2:2025», tiene 45 páginas y fecha de creación 9-dic-2025 (SHA-256
`859a6297ad658e2f68b456f9f66199c3bf8920d2f3ad8af1db02d3d5c535cfc4`). Coincide en fechas con la
consulta pública que la NCA abrió del 10 al 25 de diciembre de 2025. **La norma publicada,
NCS-2:2026, cambia puntos centrales.** El perfil usa solo la publicada. Lo que cambió y afecta al
escáner:

| Tema | Borrador NCS-2:2025 | NCS-2:2026 publicada |
|---|---|---|
| Curvas MODERATE | P-256, P-384, BrainpoolP256r1, BrainpoolP384r1, Curve25519 (2-4-3-1) | **Solo P-384 y BrainpoolP384r1** (2-4-3-1). Apéndice H: «Deletion of ECC NIST P-256, BrainpoolP256r1 and Curve25519» |
| P-384 en ADVANCED | No | Por excepción, nota 8: «NIST P-384 is accepted whenever any other accepted elliptic curve for ADVANCED are not implemented or used, such as in TLS, taking into consideration the residual risk.» |
| Híbrido | 2-5-5-1: «A post-quantum cryptosystem must be used in hybrid with approved classical cryptosystems.» | 2-5-2: «A post-quantum algorithm must be used with approved classical asymmetric algorithms in a hybrid encryption scheme that preserves the security properties of underlying algorithms.» Además 2-5-1 (todo debe ser «quantum-safe», también con PSK o QKD) y 2-5-3 (combinadores de claves) |
| Regla del mínimo (§1-2) | «The security level of a cryptosystem is based on the lowest cryptographic security level of any cryptographic component.» | Esa frase **ya no está**. Queda: «If the target security level is ADVANCED, all cryptographic components must satisfy the ADVANCED level, while if the target security level is MODERATE, all cryptographic components must satisfy either MODERATE or ADVANCED levels.» El efecto es el mismo |
| KEM | ML-KEM-512/768 MODERATE, 1024 ADVANCED; Classic McEliece | ML-KEM-768 MODERATE, 1024 ADVANCED; ML-KEM-512 solo por excepción (nota 10); **FrodoKEM** en lugar de Classic McEliece |
| ML-DSA | 44 y 65 MODERATE | 65 MODERATE; 44 solo por excepción (nota 10) |
| Firmas de hash con estado | «Merkle signatures» (3-8-4) | XMSS y LMS según SP 800-208 (3-8-3), con gestión del estado (3-8-3-5) |
| Certificados | Solo RSA y ECC (5-1) | **RSA, ECC y algoritmos post-cuánticos** (5-1-3, 5-1-6) y 5-1-7: «All certificates must include a post-quantum CA digital signature.» |
| SSH | Solo cifrado/MAC | Lista grupos de intercambio (4-5-3): MODERATE incluye mlkem768nistp256-sha256, mlkem768x25519-sha256, mlkem512-sha256 y mlkem768-sha256; ADVANCED, mlkem1024nistp384-sha384 y mlkem1024-sha384 |
| DSA | Aceptado en MODERATE | Eliminado (Apéndice H: «deletion of DSA») |

## Lo que se verificó de los puntos de Raymond Chang

Se contrastaron con el borrador (donde están tomados) y con la norma publicada.

| Punto | En el borrador 2025 | En NCS-2:2026 publicada |
|---|---|---|
| 1. §2-5-5-1, híbrido obligatorio, sin excepción para firmas de hash | **Literal y exacto.** No hay excepción para firmas de hash; tampoco dice expresamente que las «Merkle signatures» de 3-8-4 cuenten como «post-quantum cryptosystem» | **Cambió de número y de texto**: ahora §2-5-2 (cita arriba). Sigue sin excepción para SLH-DSA. Para XMSS/LMS (3-8-3) no se dice si les aplica: el perfil da «requiere decisión». La frase dice «hybrid encryption scheme»; el perfil la lee como aplicable a firmas porque el sujeto es «A post-quantum algorithm», y lo indica en el resumen |
| 2. MODERATE 128 / ADVANCED 256; regla del mínimo; P-384 solo MODERATE; ADVANCED = P-521, Curve448, BrainpoolP512r1 | **Literal y exacto** (§1-2, 2-4-3-1, 2-4-3-2) | Niveles y curvas ADVANCED **iguales**. La frase del mínimo **ya no está**, aunque la regla sigue (ver tabla). P-384 sigue siendo MODERATE, **pero con la excepción de la nota 8** |
| 2b. Ningún grupo de RFC 10024 alcanza ADVANCED | Correcto con el borrador | **Ya no es exacto.** SecP384r1MLKEM1024 llega a MODERATE, y a ADVANCED solo con la excepción de la nota 8 («such as in TLS»); en SSH, 4-5-3-2 lista expresamente mlkem1024nistp384-sha384 para ADVANCED. X25519MLKEM768 y SecP256r1MLKEM768 **no alcanzan ni MODERATE** fuera de SSH, porque P-256 y Curve25519 desaparecieron de 2-4-3 |
| 3. §5-1: certificados solo RSA y ECC; ML-DSA aceptado como primitiva (2-5-3) | Correcto con el borrador | **Ya no es así.** 5-1-3 y 5-1-6 admiten algoritmos post-cuánticos en certificados y 5-1-7 exige una firma post-cuántica de la CA en todo certificado. ML-DSA está ahora en 2-5-6 |
| 4. SLH-DSA (2-5-4) y firmas Merkle (3-8-4) aceptadas, sujetas al híbrido | SLH-DSA sí; que las Merkle estén sujetas al híbrido es interpretación | SLH-DSA en **2-5-7**, sujeta a 2-5-2. Las «Merkle signatures» pasan a ser XMSS/LMS (3-8-3); su relación con el híbrido no se dice |
| 5. Conflictos ANSSI+ASD y NCA+ASD «sin configuración común» | — | **Matizado.** ANSSI y NCA exigen híbrido; ASD «no lo recomienda, pero no lo prohíbe». Hay una configuración que cumple todos los **requisitos** (ML-KEM-1024 en híbrido), pero ninguna sigue todas las **recomendaciones**. Es lo que dice el escáner. Donde de verdad no hay configuración que siga ambas recomendaciones es BSI+ASD (recomienda frente a no recomienda) |

## Cómo lo modela el escáner

- **Dos perfiles**, uno por nivel, porque el resultado depende del nivel y cada entidad lo elige
  (§1-2): `nca-ncs2-moderate` y `nca-ncs2-advanced`.
- **Regla del componente más débil** (`security_level` en el JSON). Cada combinación híbrida
  detectada se descompone en sus partes (X25519MLKEM768 = Curve25519 + ML-KEM-768, SecP256r1MLKEM768
  = P-256 + ML-KEM-768, SecP384r1MLKEM1024 = P-384 + ML-KEM-1024), cada parte lleva su nivel citado,
  y el nivel de la combinación es el de la parte más débil. `validateProfile` **rechaza** un perfil
  que diga «coincide» para una combinación con una parte por debajo del nivel objetivo. Las
  excepciones que concede la norma (nota 8, lista SSH) pasan por «requiere decisión», con su cita.
  Solo se activa en perfiles que declaran `security_level`; los otros siete no cambian.
- Resultados clave: SecP384r1MLKEM1024 **coincide** en MODERATE y **requiere decisión** en ADVANCED
  (nota 8). X25519MLKEM768 / SecP256r1MLKEM768: **requiere decisión** en MODERATE (solo SSH los
  lista) y **no coincide** en ADVANCED. ML-KEM y ML-DSA puros: **requiere decisión** (falta ver el
  híbrido). Clásico solo: **no coincide** (2-5-1).

## No verificado, y por eso fuera del perfil

- **Versión árabe** (la vinculante): no se cotejó.
- **Certificados** (5-1-7, firma post-cuántica de la CA): el escáner no clasifica certificados por
  perfil nacional, así que no hay regla.
- **Nombres SSH** (`mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `mlkem768-sha256`…): el
  detector solo reconoce los nombres que ya reconocía (`X25519MLKEM768`, `SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024`, `mlkem768x25519`). Ampliarlo cambiaría resultados de los otros perfiles, y se
  deja para otra versión.
- **Parámetros de FrodoKEM y SLH-DSA**: el detector no los distingue; por eso «requiere decisión».
- **Algoritmos ligeros, protocolos (IPsec, TLS 1.2, Bluetooth, 5G…), KDF, RNG y QKD**: fuera del
  alcance del escáner.
- **Fechas**: NCS-2:2026 no fija fechas de migración. Solo avisa de que RSA, FFDH, ECIES y RSA-PSS
  «will not be accepted in a later version of this document» (notas 5, 6, 18 y 19).

---

## Anexo: cada regla, con su cita

### `nca-ncs2-moderate` — NCA NCS-2:2026, MODERATE (Saudi Arabia)

- Híbrido (intercambio de claves): **obligatorio** — §2-5-2 Post-Quantum Algorithms, p. 14: «A post-quantum algorithm must be used with approved classical asymmetric algorithms in a hybrid encryption scheme that preserves the security properties of underlying algorithms.»
- Híbrido (firmas): **obligatorio** — §2-5-2 Post-Quantum Algorithms, p. 14: «A post-quantum algorithm must be used with approved classical asymmetric algorithms in a hybrid encryption scheme that preserves the security properties of underlying algorithms.»
- Nivel objetivo: **MODERATE**. Regla del componente más débil — §1-2 Levels of Cryptographic Standards, p. 9: «If the target security level is ADVANCED, all cryptographic components must satisfy the ADVANCED level, while if the target security level is MODERATE, all cryptographic components must satisfy either MODERATE or ADVANCED levels.»

| Componente | Nivel | Sección | Cita literal |
|---|---|---|---|
| curve25519 | no listado | §2-4-3-1 Elliptic Curve, p. 14 | «Curves NIST P-384 and BrainpoolP384r1 for MODERATE.» |
| p-256 | no listado | §2-4-3-1 Elliptic Curve, p. 14 | «Curves NIST P-384 and BrainpoolP384r1 for MODERATE.» |
| p-384 | MODERATE | §2-4-3-1 Elliptic Curve, p. 14 | «Curves NIST P-384 and BrainpoolP384r1 for MODERATE.» |
| ml-kem-768 | MODERATE | §2-5-4-1 ML-KEM as in FIPS 203, p. 15 | «ML-KEM-768 for MODERATE.» |
| ml-kem-1024 | ADVANCED | §2-5-4-2 ML-KEM as in FIPS 203, p. 15 | «ML-KEM-1024 for ADVANCED.» |

| Objetivo | Acepta | Sección | Cita literal |
|---|---|---|---|
| kex | ml-kem-768, ml-kem-1024, frodokem | §2-5-4-1 ML-KEM as in FIPS 203, p. 15 | «ML-KEM-768 for MODERATE.» |
| signature | ml-dsa-65, ml-dsa-87, slh-dsa | §2-5-6-1 ML-DSA as in FIPS 204, p. 15 | «ML-DSA-65 for MODERATE.» |
| firmware-signature | lms, xmss, slh-dsa, ml-dsa-65, ml-dsa-87 | §3-8-3 Stateful hash-based signature schemes, p. 21 | «Stateful hash-based signature schemes as in NIST SP 800-208» |
| symmetric | aes-128, aes-256 | §2-2-1-1 Advanced Encryption Standard (AES), p. 12 | «128-bit and 192-bit key lengths for MODERATE.» |
| hash | sha-256, sha-384-512 | §2-3-1-1 SHA-2, p. 13 | «SHA2-256, SHA2-384 and SHA2-512/256 for MODERATE, taking into consideration the risk of length extension attacks.» |

| Regla | Detecta | Resultado | Sección | Cita literal |
|---|---|---|---|---|
| `ml-kem` | ml-kem-768, ml-kem-1024, ml-kem | requiere decisión | §2-5-2 Post-Quantum Algorithms, p. 14 | «A post-quantum algorithm must be used with approved classical asymmetric algorithms in a hybrid encryption scheme that preserves the security properties of underlying algorithms.» |
| `ml-kem-512` | ml-kem-512 | requiere decisión | §2-5-4 / §2-5-6, footnote 10, p. 15 | «ML-KEM-512 and ML-DSA-44 are accepted as an exception for resource-constrained systems.» |
| `hybrid-1024` | hybrid-kex-1024 | coincide | §1-2 Levels of Cryptographic Standards, p. 9 | «If the target security level is ADVANCED, all cryptographic components must satisfy the ADVANCED level, while if the target security level is MODERATE, all cryptographic components must satisfy either MODERATE or ADVANCED levels.» |
| `hybrid-768` | hybrid-kex-768 | requiere decisión | §4-5-3-1 SSH key exchange algorithms, p. 25 | «For MODERATE: ecdh-sha2-nistp384, mlkem768nistp256-sha256, mlkem768x25519-sha256, mlkem512-sha256, and mlkem768-sha256.» |
| `frodokem` | frodokem | requiere decisión | §2-5-5 FrodoKEM, p. 15 | «FrodoKEM for KEM as in ISO/IEC 18033-2:2006/Amd 2:2026:» |
| `not-listed` | classic-mceliece | no coincide | §4-1-1 General Requirements, p. 23 | «All protocols, whether or not listed below, must only use the accepted primitives and schemes in Section 2 and Section 3.» |
| `ml-dsa` | ml-dsa-65, ml-dsa-87, ml-dsa | requiere decisión | §2-5-2 Post-Quantum Algorithms, p. 14 | «A post-quantum algorithm must be used with approved classical asymmetric algorithms in a hybrid encryption scheme that preserves the security properties of underlying algorithms.» |
| `ml-dsa-44` | ml-dsa-44 | requiere decisión | §2-5-4 / §2-5-6, footnote 10, p. 15 | «ML-KEM-512 and ML-DSA-44 are accepted as an exception for resource-constrained systems.» |
| `slh-dsa` | slh-dsa | requiere decisión | §2-5-7-1 SLH-DSA as in FIPS 205, p. 15 | «SLH-DSA-SHA2-128, SLH-DSA-SHAKE-128, SLH-DSA-SHA2-192 and SLH-DSA-SHAKE-192 for MODERATE.» |
| `stateful-hbs` | lms, xmss | requiere decisión | §3-8-3-5 Stateful hash-based signature schemes, p. 21 | «Private keys must be stored and tracked in a way that prevents their reuse.» |
| `classical` | rsa, ecdsa, eddsa, dsa, ecdh, x25519, dh | no coincide | §2-5-1 Post-Quantum Algorithms, p. 14 | «All cryptographic systems or solutions must be quantum-safe, either using Post-Quantum algorithms (PQC), or any other quantum-safe solutions such as Pre-Shared Keys (PSK) or Quantum Key Distribution (QKD).» |
| `aes-128` | aes-128 | coincide | §2-2-1-1 Advanced Encryption Standard (AES), p. 12 | «128-bit and 192-bit key lengths for MODERATE.» |
| `aes-256` | aes-256 | coincide | §2-2-1-2 Advanced Encryption Standard (AES), p. 12 | «256-bit key length for ADVANCED.» |
| `sha-256` | sha-256 | coincide | §2-3-1-1 SHA-2, p. 13 | «SHA2-256, SHA2-384 and SHA2-512/256 for MODERATE, taking into consideration the risk of length extension attacks.» |
| `sha-384-512` | sha-384-512 | coincide | §2-3-1-1 SHA-2, p. 13 | «SHA2-256, SHA2-384 and SHA2-512/256 for MODERATE, taking into consideration the risk of length extension attacks.» |

### `nca-ncs2-advanced` — NCA NCS-2:2026, ADVANCED (Saudi Arabia)

- Híbrido (intercambio de claves): **obligatorio** — §2-5-2 Post-Quantum Algorithms, p. 14: «A post-quantum algorithm must be used with approved classical asymmetric algorithms in a hybrid encryption scheme that preserves the security properties of underlying algorithms.»
- Híbrido (firmas): **obligatorio** — §2-5-2 Post-Quantum Algorithms, p. 14: «A post-quantum algorithm must be used with approved classical asymmetric algorithms in a hybrid encryption scheme that preserves the security properties of underlying algorithms.»
- Nivel objetivo: **ADVANCED**. Regla del componente más débil — §1-2 Levels of Cryptographic Standards, p. 9: «If the target security level is ADVANCED, all cryptographic components must satisfy the ADVANCED level, while if the target security level is MODERATE, all cryptographic components must satisfy either MODERATE or ADVANCED levels.»

| Componente | Nivel | Sección | Cita literal |
|---|---|---|---|
| curve25519 | no listado | §2-4-3-1 Elliptic Curve, p. 14 | «Curves NIST P-384 and BrainpoolP384r1 for MODERATE.» |
| p-256 | no listado | §2-4-3-1 Elliptic Curve, p. 14 | «Curves NIST P-384 and BrainpoolP384r1 for MODERATE.» |
| p-384 | MODERATE | §2-4-3-1 Elliptic Curve, p. 14 | «Curves NIST P-384 and BrainpoolP384r1 for MODERATE.» |
| ml-kem-768 | MODERATE | §2-5-4-1 ML-KEM as in FIPS 203, p. 15 | «ML-KEM-768 for MODERATE.» |
| ml-kem-1024 | ADVANCED | §2-5-4-2 ML-KEM as in FIPS 203, p. 15 | «ML-KEM-1024 for ADVANCED.» |

| Objetivo | Acepta | Sección | Cita literal |
|---|---|---|---|
| kex | ml-kem-1024, frodokem | §2-5-4-2 ML-KEM as in FIPS 203, p. 15 | «ML-KEM-1024 for ADVANCED.» |
| signature | ml-dsa-87, slh-dsa | §2-5-6-2 ML-DSA as in FIPS 204, p. 15 | «ML-DSA-87 for ADVANCED.» |
| firmware-signature | lms, xmss, slh-dsa, ml-dsa-87 | §3-8-3 Stateful hash-based signature schemes, p. 21 | «Stateful hash-based signature schemes as in NIST SP 800-208» |
| symmetric | aes-256 | §2-2-1-2 Advanced Encryption Standard (AES), p. 12 | «256-bit key length for ADVANCED.» |
| hash | sha-384-512 | §2-3-1-2 SHA-2, p. 13 | «SHA2-512 for ADVANCED» |

| Regla | Detecta | Resultado | Sección | Cita literal |
|---|---|---|---|---|
| `ml-kem-1024` | ml-kem-1024, ml-kem | requiere decisión | §2-5-2 Post-Quantum Algorithms, p. 14 | «A post-quantum algorithm must be used with approved classical asymmetric algorithms in a hybrid encryption scheme that preserves the security properties of underlying algorithms.» |
| `ml-kem-lower` | ml-kem-512, ml-kem-768 | no coincide | §2-5-4-2 ML-KEM as in FIPS 203, p. 15 | «ML-KEM-1024 for ADVANCED.» |
| `hybrid-1024` | hybrid-kex-1024 | requiere decisión | §2-4-3-1, footnote 8, p. 14 | «NIST P-384 is accepted whenever any other accepted elliptic curve for ADVANCED are not implemented or used, such as in TLS, taking into consideration the residual risk.» |
| `hybrid-768` | hybrid-kex-768 | no coincide | §1-2 Levels of Cryptographic Standards, p. 9 | «If the target security level is ADVANCED, all cryptographic components must satisfy the ADVANCED level, while if the target security level is MODERATE, all cryptographic components must satisfy either MODERATE or ADVANCED levels.» |
| `frodokem` | frodokem | requiere decisión | §2-5-5 FrodoKEM, p. 15 | «FrodoKEM for KEM as in ISO/IEC 18033-2:2006/Amd 2:2026:» |
| `not-listed` | classic-mceliece | no coincide | §4-1-1 General Requirements, p. 23 | «All protocols, whether or not listed below, must only use the accepted primitives and schemes in Section 2 and Section 3.» |
| `ml-dsa-87` | ml-dsa-87, ml-dsa | requiere decisión | §2-5-2 Post-Quantum Algorithms, p. 14 | «A post-quantum algorithm must be used with approved classical asymmetric algorithms in a hybrid encryption scheme that preserves the security properties of underlying algorithms.» |
| `ml-dsa-lower` | ml-dsa-44, ml-dsa-65 | no coincide | §2-5-6-2 ML-DSA as in FIPS 204, p. 15 | «ML-DSA-87 for ADVANCED.» |
| `slh-dsa` | slh-dsa | requiere decisión | §2-5-7-2 SLH-DSA as in FIPS 205, p. 15 | «SLH-DSA-SHA2-256 and SLH-DSA-SHAKE-256 for ADVANCED.» |
| `stateful-hbs` | lms, xmss | requiere decisión | §3-8-3-5 Stateful hash-based signature schemes, p. 21 | «Private keys must be stored and tracked in a way that prevents their reuse.» |
| `classical` | rsa, ecdsa, eddsa, dsa, ecdh, x25519, dh | no coincide | §2-5-1 Post-Quantum Algorithms, p. 14 | «All cryptographic systems or solutions must be quantum-safe, either using Post-Quantum algorithms (PQC), or any other quantum-safe solutions such as Pre-Shared Keys (PSK) or Quantum Key Distribution (QKD).» |
| `aes-256` | aes-256 | coincide | §2-2-1-2 Advanced Encryption Standard (AES), p. 12 | «256-bit key length for ADVANCED.» |
| `aes-128` | aes-128 | no coincide | §2-2-1-2 Advanced Encryption Standard (AES), p. 12 | «256-bit key length for ADVANCED.» |
| `sha-384-512` | sha-384-512 | requiere decisión | §2-3, footnote 4, p. 13 | «SHA3-384 and SHA2-384 are accepted whenever any other accepted hash function for ADVANCED are not implemented or used, such as in TLS, taking into consideration the residual risk.» |
| `sha-256` | sha-256 | no coincide | §2-3-1-2 SHA-2, p. 13 | «SHA2-512 for ADVANCED» |
