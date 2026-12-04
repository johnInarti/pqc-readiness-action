# Fuentes del aviso sobre certificados de CA con clave P-256 (Chrome Root Program)

Leída el **4 de diciembre de 2026**. Cada frase entre comillas de `certificates.mjs` (objeto
`CHROME_P256_POLICY`) sale de aquí, copiada tal cual, en inglés, del texto de la página. La batería
(`test/suite.mjs`) comprueba que cada cita de `certificates.mjs` aparece literalmente en este
archivo, normalizando solo los espacios, y que cambiar una palabra la hace fallar.

**Cómo se comprobó contra la fuente.** Se descargó la página con `curl` (HTML servido, sin
JavaScript), se quitó el marcado y un script buscó cada cita dentro del texto, normalizando solo
espacios y saltos de línea. **Resultado: 9 de 9 citas encontradas**, más el título. Como control,
se cambió una sola palabra de la primera cita («block» por «warn») y el script la marcó como no
encontrada.

## 1. Fuente

| Campo | Valor |
|---|---|
| Título | *Chrome will soon block certificate chains that include P-256 CA keys* |
| Autor | Chrome Root Program |
| Dónde | Lista pública de CCADB (`public@ccadb.org`), Google Groups |
| URL | https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o/m/F3coxh88BgAJ |
| Publicada | La página la muestra como «Dec 3, 2026, 11:48:06 PM». La página no dice en qué zona horaria; contada en UTC puede caer ya en el 4 de diciembre. Se registra `posted_on: 2026-12-03`, la fecha que muestra la lista, y el propio texto dice «On December 3, we communicated the following points to CA Owners». |
| Leída | 2026-12-04, descarga directa |
| SHA-256 del HTML descargado | `76bab45acb41e60f69e8e07a300a877bf29c4f2fe5d10134d1a2e829bb63fdbc`. **No sirve para comprobar una descarga posterior**: la página lleva el número de visitas y «hace N horas», que cambian en cada carga. Lo que se puede volver a comprobar son las citas. |

El mensaje enlaza una entrada del blog de Google («See Google’s blog post here»,
https://blog.google/security/keeping-https-connections-safe-in-chrome/). **No se leyó** y nada del
escáner se apoya en ella.

## 2. Citas usadas, y dónde

Las claves son las de `CHROME_P256_POLICY.quotes`.

**`scope`**, primer párrafo («All,»). Va al informe, al CBOM (`fractalai:policy` de cada CA) y a la
regla SARIF:

> "starting at 00:00:00 UTC on March 15, 2027, Chrome plans to block TLS server authentication certificates that chain to a root in the Chrome Root Store if any CA certificate in the chain has an ECDSA P-256 (secp256r1) key."

`validatePolicy` exige que la fecha de `enforcement.starts` (2027-03-15T00:00:00Z) sea la que dice
esta cita.

**`version`**, mismo párrafo. Va al informe; `validatePolicy` exige que `enforcement.chrome_version`
(164) sea el de la cita:

> "Chrome expects to enforce this change in version 164 and higher."

**`covers`**, sección «What is changing». Informe, CBOM y SARIF:

> "This covers roots and subordinate CAs (including cross-certificates)."

**`any_date`**, sección «What is changing». Informe. Por esto el escáner no filtra por fechas de
validez: un certificado de CA caducado se informa igual.

> "The change applies to all certificates, regardless of when they were issued or when they expire."

**`subscriber`**, sección «What is changing». Nota informativa de los certificados hoja, en el
informe y en el CBOM:

> "Subscriber keys are not affected at this time. A leaf certificate with a P-256 key will continue to work as long as no CA certificate in its chain uses P-256."

**`ca_keys`**, sección «What we expect from CA Owners». Informe, como recomendación para claves de CA:

> "Aligned with CNSA 1.0, we recommend P-384, or RSA with a modulus of at least 3072 bits."

**`operators`**, sección «What site operators should expect». Informe:

> "site operators can independently check if any certificate in their chain has an ECDSA P-256 CA key. If so, they should work with their CA or hosting provider to acquire and install a replacement certificate before March 15, 2027."

**`own_keys`**, misma sección. Informe:

> "We also strongly encourage website operators to migrate their own server's keys away from ECDSA P-256, and to adopt hybrid ML-KEM key agreement (X25519MLKEM768) to ensure your website's traffic is secure from emerging attacks."

**`may_change`**, sección «Further action may be needed». Informe, y es la razón de listar también
los certificados hoja P-256:

> "That could mean moving this date earlier, or restricting additional algorithms or key sizes, including for subscriber certificates."

## 3. Lo que el escáner NO afirma

- No dice «Chrome bloqueará su sitio». La política habla de cadenas TLS de autenticación de servidor
  que llegan a una raíz del Chrome Root Store. Desde un repositorio no se sabe si un certificado se
  sirve en una cadena así: una CA privada, de pruebas o solo para mTLS queda fuera de la política
  tal como está escrita, y una copia de un certificado público en el repositorio no prueba que se
  use. Cada salida lo dice (`cannot_know`).
- Una CA se identifica por `basicConstraints cA=TRUE` (`X509Certificate.ca` de `node:crypto`). Un
  certificado P-256 sin esa extensión, autofirmado o no, se lista como informativo y se rotula
  «not marked as a CA», no como CA.
- El aviso no cambia `findings`, la insignia, la línea base ni ninguna puerta.
