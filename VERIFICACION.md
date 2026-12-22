# Local verification / Verificación local

## English

GitHub Actions is not running on this repository at the moment, so the test badge could not show a real result. This file records a local run of the full test suite instead.

| | |
|---|---|
| Commit | `b23d60f5ecc4d6a72960a70dc46d1db47622e01c` (v1.8.0 release commit) |
| Node.js | v20.20.2 (same output and hash on v22.23.1, v24.18.0 and v26.5.0) |
| Command | `node test/suite.mjs` |
| Result | `200 checks passed.` (exit code 0) |
| SHA-256 of the full output | `97fb1e02ba0accb8116e5a2fbc00d052562436a83fa8d77dff271f14dff4e99a` |
| Date | 2026-12-22 |

The output is deterministic. Check it yourself:

```sh
git checkout b23d60f5ecc4d6a72960a70dc46d1db47622e01c
node test/suite.mjs | shasum -a 256
```

Matching hash: same 200 checks, same output, byte for byte. This is a statement about one run on one machine. It does not replace CI on every commit; that comes back once Actions runs again.

## Español

GitHub Actions no está ejecutándose en este repositorio por ahora, así que la insignia de pruebas no podía mostrar un resultado real. Este archivo registra en su lugar una ejecución local de la suite completa.

| | |
|---|---|
| Commit | `b23d60f5ecc4d6a72960a70dc46d1db47622e01c` (commit de publicación de v1.8.0) |
| Node.js | v20.20.2 (misma salida y hash en v22.23.1, v24.18.0 y v26.5.0) |
| Comando | `node test/suite.mjs` |
| Resultado | `200 checks passed.` (código de salida 0) |
| SHA-256 de la salida completa | `97fb1e02ba0accb8116e5a2fbc00d052562436a83fa8d77dff271f14dff4e99a` |
| Fecha | 2026-12-22 |

La salida es determinista. Compruébalo tú mismo:

```sh
git checkout b23d60f5ecc4d6a72960a70dc46d1db47622e01c
node test/suite.mjs | shasum -a 256
```

Si el hash coincide, son las mismas 200 comprobaciones y la misma salida, byte a byte. Es la constancia de una ejecución en una máquina; no reemplaza la integración continua en cada commit, que vuelve cuando Actions funcione de nuevo.
