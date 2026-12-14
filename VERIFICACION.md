# Local verification / Verificación local

## English

GitHub Actions is not running on this repository at the moment, so the test badge could not show a real result. This file records a local run of the full test suite instead.

| | |
|---|---|
| Commit | `3207e7a1c95805a478228758cb21497c373756ab` (main, after the NCA NCS-2:2026 profile, #17) |
| Node.js | v20.20.2 |
| Command | `node test/suite.mjs` |
| Result | `151 checks passed.` (exit code 0) |
| SHA-256 of the full output | `8e5e7a756b24f7e11fa193583b2aa5b498b3d40aabf4b0f6803eb78186917be9` |
| Date | 2026-12-14 |

The output is deterministic. Check it yourself:

```sh
git checkout 3207e7a1c95805a478228758cb21497c373756ab
node test/suite.mjs | shasum -a 256
```

Matching hash: same 151 checks, same output, byte for byte. This is a statement about one run on one machine. It does not replace CI on every commit; that comes back once Actions runs again.

## Español

GitHub Actions no está ejecutándose en este repositorio por ahora, así que la insignia de pruebas no podía mostrar un resultado real. Este archivo registra en su lugar una ejecución local de la suite completa.

| | |
|---|---|
| Commit | `3207e7a1c95805a478228758cb21497c373756ab` (main, tras el perfil NCA NCS-2:2026, #17) |
| Node.js | v20.20.2 |
| Comando | `node test/suite.mjs` |
| Resultado | `151 checks passed.` (código de salida 0) |
| SHA-256 de la salida completa | `8e5e7a756b24f7e11fa193583b2aa5b498b3d40aabf4b0f6803eb78186917be9` |
| Fecha | 2026-12-14 |

La salida es determinista. Compruébalo tú mismo:

```sh
git checkout 3207e7a1c95805a478228758cb21497c373756ab
node test/suite.mjs | shasum -a 256
```

Si el hash coincide, son las mismas 151 comprobaciones y la misma salida, byte a byte. Es la constancia de una ejecución en una máquina; no reemplaza la integración continua en cada commit, que vuelve cuando Actions funcione de nuevo.
