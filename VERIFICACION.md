# Local verification / Verificación local

## English

GitHub Actions is not running on this repository at the moment, so the test badge could not show a real result. This file records a local run of the full test suite instead.

| | |
|---|---|
| Commit | `4e1dcc89d8f790806bdee6bfebb9bc7b00211360` (main, v1.6.0 README fix #16) |
| Node.js | v20.20.2 |
| Command | `node test/suite.mjs` |
| Result | `146 checks passed.` (exit code 0) |
| SHA-256 of the full output | `acf19dddef8ab179d1bbec8e31d5f30dbe9b73b250247f50d242ee4fadf7752c` |
| Date | 2026-12-13 |

The output is deterministic. Check it yourself:

```sh
git checkout 4e1dcc89d8f790806bdee6bfebb9bc7b00211360
node test/suite.mjs | shasum -a 256
```

Matching hash: same 146 checks, same output, byte for byte. This is a statement about one run on one machine. It does not replace CI on every commit; that comes back once Actions runs again.

## Español

GitHub Actions no está ejecutándose en este repositorio por ahora, así que la insignia de pruebas no podía mostrar un resultado real. Este archivo registra en su lugar una ejecución local de la suite completa.

| | |
|---|---|
| Commit | `4e1dcc89d8f790806bdee6bfebb9bc7b00211360` (main, arreglo del README v1.6.0, #16) |
| Node.js | v20.20.2 |
| Comando | `node test/suite.mjs` |
| Resultado | `146 checks passed.` (código de salida 0) |
| SHA-256 de la salida completa | `acf19dddef8ab179d1bbec8e31d5f30dbe9b73b250247f50d242ee4fadf7752c` |
| Fecha | 2026-12-13 |

La salida es determinista. Compruébalo tú mismo:

```sh
git checkout 4e1dcc89d8f790806bdee6bfebb9bc7b00211360
node test/suite.mjs | shasum -a 256
```

Si el hash coincide, son las mismas 146 comprobaciones y la misma salida, byte a byte. Es la constancia de una ejecución en una máquina; no reemplaza la integración continua en cada commit, que vuelve cuando Actions funcione de nuevo.
