# PQC Readiness Scan

[![post-quantum](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/johnInarti/pqc-readiness-action/main/pqc-badge.json)](https://github.com/johnInarti/pqc-readiness-action/blob/main/PQC-REPORT.md)
[![verified locally: 213 checks](https://img.shields.io/badge/verified%20locally-213%20checks-brightgreen)](VERIFICACION.md)

[English](README.md) · **Español**

**Encuentra en su código la criptografía que un computador cuántico rompería, y le dice con qué reemplazarla.**
Gratis y de código abierto. Se ejecuta en su equipo y no sube nada.

```sh
npx github:johnInarti/pqc-readiness-action
```

Ejecútelo dentro de la carpeta de su proyecto. Necesita Node.js 20 o posterior y Git. No pide cuenta ni clave.

```text
PQC Readiness Scan — quantum-vulnerable cryptography in this repository
2 files scanned · CycloneDX CBOM written to cbom.json

2 quantum-vulnerable algorithm family(ies), 2 occurrence(s) in code:

✗ X25519 / X448 — 1 occurrence(s) on 1 line(s)
    Montgomery-curve key agreement, including the NaCl/libsodium box APIs. Same …
    deploy/sshd_config.conf:1
    Classical fallback: 1 line(s) list this next to a post-quantum hybrid: a peer without the …

✗ RSA — 1 occurrence(s) on 1 line(s)
    Signature and key transport. Deprecated after 2030, disallowed after 2035 (NIST IR 8547). …
    src/pay.js:1

Already quantum-resistant: ML-KEM (FIPS 203), SHA-2

Deadline: NIST IR 8547 deprecates these after 2030 and disallows them after 2035.
This inventory is free and runs entirely on this machine. Nothing was uploaded.
```

<sub>Salida real de un ejemplo de dos archivos, recortada. El programa y sus informes están en inglés.</sub>

También escribe `cbom.json`, un inventario en formato CycloneDX que leen las herramientas de SBOM.

| Quiero… | Añada |
|---|---|
| Un informe para entregar a alguien | `--report=PQC-REPORT.md` |
| Revisar punto por punto el aviso de la NSA de diciembre de 2026 | `--advisory=nsa-immediate-actions --report=PQC-REPORT.md` |
| Comparar con guías nacionales (EE. UU., Alemania, Francia, Reino Unido, Australia, Canadá, Arabia Saudí) | `--profile=all --report=PQC-REPORT.md` |
| Revisar otra carpeta | la carpeta: `… pqc-readiness-action ../mi-servicio` |
| Ver todas las opciones | `--help` |

**Lo que no puede decirle.** Lee código y configuración, no servidores en marcha, tráfico de red, equipos
físicos ni programas cerrados. Cero hallazgos significa que nada coincidió, no que esté a salvo. No es una
certificación.

## Qué hacer primero

1. **El intercambio de claves** (ECDH, X25519, Diffie-Hellman y RSA cuando transporta claves). Quien grabe hoy
   ese tráfico podrá abrirlo cuando exista un computador cuántico capaz. Migrar más tarde no lo repara.
2. **Las firmas** (ECDSA, EdDSA, DSA). Una firma de hoy no se falsifica hacia atrás. Las gobierna la fecha:
   NIST IR 8547 las desaconseja después de 2030 y no las permite después de 2035.

## En cada cambio, con GitHub Actions

```yaml
- uses: johnInarti/pqc-readiness-action@v1
```

Una etiqueta se puede mover y un commit no. Si quiere saber con certeza qué código se ejecuta, fije el commit:

```yaml
- uses: johnInarti/pqc-readiness-action@8033654f2bf20e6c453716345ac7a48928ba9c5c  # v1.8.1
```

## Sin npx, o en un equipo sin internet

El escáner no tiene dependencias. Clone o copie este repositorio, léalo y ejecútelo con Node:

```sh
node pqc-readiness-action/cli.mjs /ruta/de/su/proyecto
```

## Más información

La referencia completa está en el [README en inglés](README.md): opciones, guías nacionales, calendario,
certificados y postura de seguridad. Lo mantiene [FractalAI S.A.S.](https://fractalai.net.co) (Colombia).
Si encuentra una falsa alarma o algo que se nos escapa, abra una incidencia. Licencia Apache-2.0.
