## PQC Readiness Scan

4 files scanned. **2 quantum-vulnerable algorithm families, 2 occurrences in code.**

| Algorithm | Occurrences | Lines | Why it matters |
|---|---:|---:|---|
| ECDSA | 1 | 1 | Elliptic-curve signature. Deprecated after 2030, disallowed after 2035. Replace with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). |
| ECDH | 1 | 1 | Key agreement. Harvest-now-decrypt-later applies: traffic captured today can be decrypted once a quantum computer exists. Replace with ML-KEM (FIPS 203), hybrid during transition. |

_NIST IR 8547: deprecated after 2030, disallowed after 2035. Static scan, not a certification._
