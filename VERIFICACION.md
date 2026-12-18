# Local verification / Verificación local

## English

GitHub Actions is not running on this repository at the moment, so the test badge could not show a real result. This file records a local run of the full test suite instead.

| | |
|---|---|
| Commit | `a2fb1ca6c48ea056976e822c496271731c0e747b` (branch feat/cbom-cyclonedx, evidence CBOM) |
| Node.js | v20.20.2 |
| Command | `node test/suite.mjs` |
| Result | `187 checks passed.` (exit code 0) |
| SHA-256 of the full output | `4aa4168fde24563b27fa9acc70fa9533432855c091ec0cbea29f02302e4506fc` |
| Date | 2026-12-17 |

The output is deterministic. Check it yourself:

```sh
git checkout a2fb1ca6c48ea056976e822c496271731c0e747b
node test/suite.mjs | shasum -a 256
```

Matching hash: same 187 checks, same output, byte for byte. This is a statement about one run on one machine. It does not replace CI on every commit; that comes back once Actions runs again.

## Español

GitHub Actions no está ejecutándose en este repositorio por ahora, así que la insignia de pruebas no podía mostrar un resultado real. Este archivo registra en su lugar una ejecución local de la suite completa.

| | |
|---|---|
| Commit | `a2fb1ca6c48ea056976e822c496271731c0e747b` (rama feat/cbom-cyclonedx, CBOM de evidencias) |
| Node.js | v20.20.2 |
| Comando | `node test/suite.mjs` |
| Resultado | `187 checks passed.` (código de salida 0) |
| SHA-256 de la salida completa | `4aa4168fde24563b27fa9acc70fa9533432855c091ec0cbea29f02302e4506fc` |
| Fecha | 2026-12-17 |

La salida es determinista. Compruébalo tú mismo:

```sh
git checkout a2fb1ca6c48ea056976e822c496271731c0e747b
node test/suite.mjs | shasum -a 256
```

Si el hash coincide, son las mismas 187 comprobaciones y la misma salida, byte a byte. Es la constancia de una ejecución en una máquina; no reemplaza la integración continua en cada commit, que vuelve cuando Actions funcione de nuevo.
