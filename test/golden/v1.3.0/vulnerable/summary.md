## PQC Readiness Scan

1 files scanned. **4 quantum-vulnerable algorithm families, 5 occurrences in code.**

3 further mentions in comments, documentation, test material or in lines that forbid the algorithm. Listed in the CBOM, not counted here.

| Algorithm | Occurrences | Lines | Why it matters |
|---|---:|---:|---|
| RSA | 1 | 1 | Signature and key transport. Deprecated after 2030, disallowed after 2035 (NIST IR 8547). Replace signatures with ML-DSA (FIPS 204), key transport with ML-KEM (FIPS 203). |
| ECDSA | 2 | 2 | Elliptic-curve signature. Deprecated after 2030, disallowed after 2035. Replace with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). |
| ECDH | 1 | 1 | Key agreement. Harvest-now-decrypt-later applies: traffic captured today can be decrypted once a quantum computer exists. Replace with ML-KEM (FIPS 203), hybrid during transition. |
| Ed25519 / Ed448 (EdDSA) | 1 | 1 | Edwards-curve signature. Same quantum exposure as ECDSA. Replace with ML-DSA (FIPS 204). |

_NIST IR 8547: deprecated after 2030, disallowed after 2035. Static scan, not a certification._
