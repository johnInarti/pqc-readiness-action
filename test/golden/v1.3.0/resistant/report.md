# Post-quantum readiness inventory

Generated 2026-12-03T19:01:39.351Z by [PQC Readiness Scan](https://github.com/johnInarti/pqc-readiness-action) 1.3.0.

**1 files read. 0 occurrence(s) of quantum-vulnerable cryptography in code, across 0 algorithm family(ies).**

## What this is, and what it is not

This is a **static scan** of manifests and source text. It is evidence to start a migration from.

It is **not a proof of absence.** It cannot see cryptography reached through dynamic loading, compiled into vendored binaries, or performed inside a hardware security module. Zero findings in a family means nothing matched, not that nothing is there.

It is **not a compliance certification**, and no auditor should accept it as one.

No cap was hit on this run: every file matching the scan rules under the scanned path was read.

## The deadline

NIST IR 8547 deprecates RSA, ECDSA, ECDH, finite-field Diffie-Hellman and DSA **after 2030** and disallows them **after 2035**. CNSA 2.0 brings that forward to **2027** for US national-security systems.

## Already quantum-resistant here

- **ML-DSA (FIPS 204)** — 5 occurrence(s)
- **ML-KEM (FIPS 203)** — 4 occurrence(s)
- **SHA-2** — 1 occurrence(s)

Reported so the inventory is not one-sided: a migration plan that ignores what is already done wastes effort re-doing it.

## How to read the numbers

An occurrence is one match on one line. A line matching two families counts once for each, because both are present. The occurrence count is the real total; only the **locations** are capped, and whenever that happens the document says so explicitly.

