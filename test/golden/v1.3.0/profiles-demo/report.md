# Post-quantum readiness inventory

Generated 2026-12-03T19:01:39.410Z by [PQC Readiness Scan](https://github.com/johnInarti/pqc-readiness-action) 1.3.0.

**4 files read. 2 occurrence(s) of quantum-vulnerable cryptography in code, across 2 algorithm family(ies).**

## What this is, and what it is not

This is a **static scan** of manifests and source text. It is evidence to start a migration from.

It is **not a proof of absence.** It cannot see cryptography reached through dynamic loading, compiled into vendored binaries, or performed inside a hardware security module. Zero findings in a family means nothing matched, not that nothing is there.

It is **not a compliance certification**, and no auditor should accept it as one.

No cap was hit on this run: every file matching the scan rules under the scanned path was read.

## The deadline

NIST IR 8547 deprecates RSA, ECDSA, ECDH, finite-field Diffie-Hellman and DSA **after 2030** and disallows them **after 2035**. CNSA 2.0 brings that forward to **2027** for US national-security systems.

## First: what is already losing ground

These are key agreement and key transport. The exposure is **retroactive**: an adversary can record protected traffic today and decrypt it once a quantum computer exists, so migrating in 2029 does not repair traffic captured in 2026. These do not wait for the deadline.

| Algorithm | Occurrences | Lines | Replace with |
|---|---:|---:|---|
| ECDH | 1 | 1 | ML-KEM (FIPS 203), hybrid during transition |

### ECDH

Key agreement. Harvest-now-decrypt-later applies: traffic captured today can be decrypted once a quantum computer exists. Replace with ML-KEM (FIPS 203), hybrid during transition.

**Why it cannot wait.** Harvest now, decrypt later. Traffic an adversary records today is decryptable once a quantum computer exists, so migrating in 2029 does not repair 2026 traffic.

Locations:

- `legacy.js:2`

## Second: what the deadline governs

These are signatures. A signature made today cannot be forged retroactively, so the risk arrives at the deadline — and earlier for anything whose validity must outlive it: firmware, trust roots, code signing, long-dated certificates.

| Algorithm | Occurrences | Lines | Replace with |
|---|---:|---:|---|
| ECDSA | 1 | 1 | ML-DSA (FIPS 204), or SLH-DSA (FIPS 205) where a hash-based signature fits |

### ECDSA

Elliptic-curve signature. Deprecated after 2030, disallowed after 2035. Replace with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).

Locations:

- `legacy.js:2`

## Already quantum-resistant here

- **SHA-2** — 1 occurrence(s)
- **ML-KEM (FIPS 203)** — 7 occurrence(s)
- **ML-DSA (FIPS 204)** — 5 occurrence(s)
- **AES** — 1 occurrence(s)

Reported so the inventory is not one-sided: a migration plan that ignores what is already done wastes effort re-doing it.

## How to read the numbers

An occurrence is one match on one line. A line matching two families counts once for each, because both are present. The occurrence count is the real total; only the **locations** are capped, and whenever that happens the document says so explicitly.

