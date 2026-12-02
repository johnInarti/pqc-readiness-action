# Fuentes del aviso «en revisión» para FN-DSA / Falcon

Leídas el **2 de diciembre de 2026**. Cada frase del aviso sale de una cita de aquí. Las citas en
inglés se copian tal cual del texto extraído (`pdftotext`) o de la página descargada; la página es
la impresa en el documento.

Aviso (una línea):

> Escala la seguridad por el grado del anillo con rango fijo 2; el resultado de nov-2026 (Anthropic)
> no trató claves Falcon; NIST no se ha pronunciado (FIPS 206 en desarrollo).

Nada en estas fuentes dice que FN-DSA/Falcon esté roto, y el aviso no lo dice.

---

## 1. Artículo de Anthropic

*Galactic quasi-polynomial quantum algorithms for integral and module lattices*, Anthropic,
noviembre de 2026, 283 páginas.
URL: https://github.com/anthropics/formal-math/blob/main/lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf
(descargado de `raw.githubusercontent.com/anthropics/formal-math/main/lattices/papers/…`, 2 777 948 bytes).

**(a) Resultado y coste (Tabla 2, p. 7).** Para retículos de módulo Λ de rango k sobre
Z[x]/(xⁿ+1), n potencia de dos:

> "The number of steps is at most 2^{C log² m∗} β^C, where m∗ = ⌈(2n)^{C k∗²} 2^{C k∗⁴}⌉"

Es decir, log m∗ crece como k⁴ (más k² log n) y el exponente del coste como (log m∗)²: con rango
fijo es cuasi-polinómico en n; con el rango creciendo es exponencial. §9.6 (p. 49):

> "Ranks. We have k⁴ ≤ ln m∗ ≤ C (k² ln 2n + k⁴). Hence m∗ is polynomial in n if the rank is
> bounded […] The bounds are quasi-polynomial in n if and only if k ≤ log^{O(1)} n."

Resumen (p. 1): "For module lattices of polylogarithmic rank over power-of-two cyclotomic rings, we
approximate SVP, SIVP and CVP within a factor linear in the dimension. […] for NTRU lattices modulo
q with a key of norm below √q we find the densest rank-one submodule, which contains the key."

**(b) Galácticos, no prácticos.** Resumen (p. 1):

> "The algorithms are galactic: the bounds on their running times are asymptotic, and the
> algorithms are not practical for the parameter sets of ML-KEM and ML-DSA."

Limitaciones del resumen general (p. 13): "The algorithms are galactic, that is, asymptotically fast
but too slow for inputs of realistic size; in particular, they are not practical for the parameter
sets of cryptographic standards."

**(c) Falcon/FN-DSA no tratado.** §9.6 «Limitations», viñeta «NTRU» (p. 50):

> "For an NTRU lattice modulo q (Definition 13.7) whose secret key lies in a saturated rank-one
> submodule L with nd(L) < √q, the algorithm of Theorem D(b) computes the submodule L […]; the
> computation of the key from L is not treated. […] The keys of Falcon are not treated. The rings of
> NTRU-HPS, NTRU-HRSS and NTRU Prime are not of the form R."

Y §9, introducción a la Parte 2 (p. 41): "whereas FN-DSA, which is in development and is based on
Falcon [FHK+20], uses NTRU lattices; the security of ML-KEM and ML-DSA is supported by the
conjectured hardness of finding short vectors in module lattices of fixed rank as n grows".
Tabla 2 (p. 7): Theorem D(b) es el caso «for k = 2, the saturated rank-one submodule L».

**(d) ML-KEM / ML-DSA.** §9.6 «Parameter sets» (p. 49) y §12.5 (p. 78):

> "The bounds for the numbers of steps are asymptotic, and the algorithms are not practical for the
> parameter sets of ML-KEM and ML-DSA. For ML-KEM-512, with n = 256 and d = m = 2, the canonical
> filtration of a module lattice of rank d + m + 1 = 5 is computed, and by Remark 23.9 some sampling
> instances have rank over Z greater than n^{52·5²} = 2^{10400}."

§9.6 «Parameter families» (p. 50): "The standards fix n = 256. The parameter families are defined in
Section 12.5 […] In a family n grows […] The Module-SIS parameters of ML-DSA are not treated."

## 2. Declaración de CIRG

*Initial Assessment of Anthropic's Findings on Lattice Cryptography*, Cryptography Incident Review
Group, 30 de noviembre de 2026. https://cirg.org/statements/1/

> "At present, when applied to NIST's structured-lattice standards (currently ML-KEM and ML-DSA),
> Anthropic's attack algorithm requires vastly more computation than the best previously known
> attacks. Those earlier attacks are already far beyond practical reach, and the scale of the new
> attack is galactic."

> "We recommend continuing the transition to post-quantum cryptography. At present, the reported
> attack falls far short of compromising the current NIST standards"

Nota 1: "the asymptotic running time is n^{poly(k) log(n)} for module lattices of rank k over
power-of-two cyclotomic rings of degree n; this is n^{O(log n)} for fixed rank k."
Nota 3: "the asymptotic speedup applies as the degree n of each structured component grows. By
contrast, ML-KEM and ML-DSA reach higher security levels by increasing the number of components
(the rank k) while keeping n=256 fixed."

La declaración **no menciona** Falcon ni FN-DSA.

## 3. pqc-forum (NIST, Google Group público)

**Hilo «FN-DSA standardization in light of Anthropic's recent lattice results»**, Сергій Кандій
(firma «Kandii Serhii»), 1 dic 2026, 4:30 AM.
https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/lqP1B620Eus

> "Unlike ML-KEM and ML-DSA, Falcon achieves higher security levels by increasing the ring degree
> while keeping the module rank fixed at two. This is precisely the direction of parameter scaling
> for which the new results appear particularly relevant. Furthermore, Section 9.6 of Anthropic's
> paper explicitly states that Falcon keys are not treated.
> Given that FIPS 206 is still under development, does NIST plan to conduct and publish a dedicated
> security assessment of FN-DSA in light of these results?"

Al leerlo (2 dic 2026) el hilo tenía **un solo mensaje**: ninguna respuesta, tampoco de NIST.

**Hilo «Upcoming Anthropic paper on module lattices: any details?»**, mensaje de Sophie Schmieg
(Google), 1 dic 2026, 4:18 PM. https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/zr7Vj3wRr9A

> "These algorithms? Probably no action. We scale the security of ML-KEM/ML-DSA via the rank of the
> module already, and not via the degree of the number field, so ignoring the fact that nothing is
> defined for more than exactly three points each, the result did not even change the exponential
> asymptotic of ML-KEM/ML-DSA."

En el mismo hilo, Gokul Sivasubramanian (1 dic, 2:46 PM): "Still open: […] the paper does not treat
Falcon keys (asked in the FN-DSA thread)".

**Estado de FIPS 206 (NIST).** Ray Perlner «on behalf of the NIST FIPS 206 team», hilo «New plan for
FN-DSA», 28 sep 2026: "update our plan for specifying FN-DSA in draft FIPS 206 […] produce a draft
(and eventually a final version) of FIPS 206" y, el mismo día: "we currently have approved 0
versions of the signing procedure, and our expectation is that after FIPS 206 is published, exactly
1 version will be approved." https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/7z-y5qp-W2Y

## 4. Hecho estructural

**FIPS 204 (ML-DSA), Tabla 1 «ML-DSA parameter sets»**, p. 15 impresa (§4).
https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf

> "(k, ℓ) - dimensions of A [see §6.1]  (4,4)  (6,5)  (8,7)" — ML-DSA-44 / -65 / -87, con
> q = 8380417 y ζ «a 512th root of unity», es decir n = 256 fijo. El nivel sube con el rango.

**Especificación de Falcon v1.2 (01/10/2020)**, https://falcon-sign.info/falcon.pdf

- §2.3.1 (p. 12): "Let ϕ = xⁿ + 1 for n = 2^κ a power of two […] f, g, F, G ∈ Z[x]/(ϕ) which verify
  the NTRU equation fG − gF = q mod ϕ"; la base secreta es la matriz 2×2 [[g, −f], [G, −F]]: un
  módulo de **rango 2** sobre Z[x]/(xⁿ+1).
- §3.13, Tabla 3.3 (p. 51): Falcon-512 «Target NIST Level I», «Ring degree n 512»; Falcon-1024
  «Level V», «Ring degree n 1024»; q = 12289. El nivel sube con el **grado** n.

## 5. Lo que NO se pudo verificar y por eso no se usa

- Una página de NIST (csrc.nist.gov) con el estado actual de FIPS 206: `csrc.nist.gov/pubs/fips/206/ipd`
  y `/final` devuelven 404. El estado «borrador» se apoya en el mensaje de Perlner (NIST) citado
  arriba y en el propio artículo («FN-DSA, which is in development»).
- «NIST no se ha pronunciado» significa exactamente esto: no hay respuesta pública de NIST en el
  hilo de pqc-forum a 2 dic 2026. No se revisó ningún otro canal de NIST.
- El encargo decía «resultado de dic-2026»: el artículo está fechado en **noviembre de 2026** y la
  declaración de CIRG es del 30 nov 2026; el aviso dice «nov-2026».
- Ninguna fuente afirma que el algoritmo se aplique a claves Falcon reales ni que FN-DSA esté
  comprometido. No se afirma.
