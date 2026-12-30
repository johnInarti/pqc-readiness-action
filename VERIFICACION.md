# Local verification / Verificación local

## English

GitHub Actions is not running on this repository at the moment, so the test badge could not show a real result. This file records a local run of the full test suite instead.

| | |
|---|---|
| Commit | `77c580af0d28a9d33679f1dcc1da084c5734bcb8` (v1.8.1 release commit) |
| Node.js | v20.20.2 (same output and hash on v24.22.1 and v26.5.0) |
| Command | `node test/suite.mjs` |
| Result | `206 checks passed.` (exit code 0) |
| SHA-256 of the full output | `19cee1c75aa0eceff3e331f68f1efd50752a57418c1860178d9d01ee55257c24` |
| Date | 2026-12-30 |

The output is deterministic. Check it yourself:

```sh
git checkout 77c580af0d28a9d33679f1dcc1da084c5734bcb8
node test/suite.mjs | shasum -a 256
```

Matching hash: same 206 checks, same output, byte for byte. This is a statement about one run on one machine. It does not replace CI on every commit; that comes back once Actions runs again.

## Español

GitHub Actions no está ejecutándose en este repositorio por ahora, así que la insignia de pruebas no podía mostrar un resultado real. Este archivo registra en su lugar una ejecución local de la suite completa.

| | |
|---|---|
| Commit | `77c580af0d28a9d33679f1dcc1da084c5734bcb8` (commit de publicación de v1.8.1) |
| Node.js | v20.20.2 (misma salida y hash en v24.22.1 y v26.5.0) |
| Comando | `node test/suite.mjs` |
| Resultado | `206 checks passed.` (código de salida 0) |
| SHA-256 de la salida completa | `19cee1c75aa0eceff3e331f68f1efd50752a57418c1860178d9d01ee55257c24` |
| Fecha | 2026-12-30 |

La salida es determinista. Compruébalo tú mismo:

```sh
git checkout 77c580af0d28a9d33679f1dcc1da084c5734bcb8
node test/suite.mjs | shasum -a 256
```

Si el hash coincide, son las mismas 206 comprobaciones y la misma salida, byte a byte. Es la constancia de una ejecución en una máquina; no reemplaza la integración continua en cada commit, que vuelve cuando Actions funcione de nuevo.
