# Local verification / Verificación local

## English

GitHub Actions is not running on this repository at the moment, so the test badge could not show a real result. This file records a local run of the full test suite instead.

| | |
|---|---|
| Commit | `2029247d222b7287060e04d53e1728364e89cb61` (branch feat/cbom-cyclonedx, v1.7.0) |
| Node.js | v20.20.2 (same output and hash on v22.23.1, v24.18.0 and v26.5.0) |
| Command | `node test/suite.mjs` |
| Result | `192 checks passed.` (exit code 0) |
| SHA-256 of the full output | `3e82d394544cd53353a523f70793929b6c687a6833cbfbd4110ee0f5ce4f8136` |
| Date | 2026-12-18 |

The output is deterministic. Check it yourself:

```sh
git checkout 2029247d222b7287060e04d53e1728364e89cb61
node test/suite.mjs | shasum -a 256
```

Matching hash: same 192 checks, same output, byte for byte. This is a statement about one run on one machine. It does not replace CI on every commit; that comes back once Actions runs again.

## Español

GitHub Actions no está ejecutándose en este repositorio por ahora, así que la insignia de pruebas no podía mostrar un resultado real. Este archivo registra en su lugar una ejecución local de la suite completa.

| | |
|---|---|
| Commit | `2029247d222b7287060e04d53e1728364e89cb61` (rama feat/cbom-cyclonedx, v1.7.0) |
| Node.js | v20.20.2 (misma salida y hash en v22.23.1, v24.18.0 y v26.5.0) |
| Comando | `node test/suite.mjs` |
| Resultado | `192 checks passed.` (código de salida 0) |
| SHA-256 de la salida completa | `3e82d394544cd53353a523f70793929b6c687a6833cbfbd4110ee0f5ce4f8136` |
| Fecha | 2026-12-18 |

La salida es determinista. Compruébalo tú mismo:

```sh
git checkout 2029247d222b7287060e04d53e1728364e89cb61
node test/suite.mjs | shasum -a 256
```

Si el hash coincide, son las mismas 192 comprobaciones y la misma salida, byte a byte. Es la constancia de una ejecución en una máquina; no reemplaza la integración continua en cada commit, que vuelve cuando Actions funcione de nuevo.
