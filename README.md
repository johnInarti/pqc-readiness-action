# PQC Readiness Scan

[![post-quantum](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/johnInarti/pqc-readiness-action/main/pqc-badge.json)](https://github.com/johnInarti/pqc-readiness-action/blob/main/PQC-REPORT.md)
[![verified locally: 213 checks](https://img.shields.io/badge/verified%20locally-213%20checks-brightgreen)](VERIFICACION.md)

**English** · [Español](README.es.md)

**Find the cryptography in your code that a quantum computer would break, and what to replace it with.**
Free and open source. It runs on your machine and uploads nothing.

```sh
npx github:johnInarti/pqc-readiness-action
```

Run it inside your project's folder. You need Node.js 20 or later and Git. No account and no key.

```text
PQC Readiness Scan — quantum-vulnerable cryptography in this repository
2 files scanned · CycloneDX CBOM written to cbom.json

2 quantum-vulnerable algorithm family(ies), 2 occurrence(s) in code:

✗ X25519 / X448 — 1 occurrence(s) on 1 line(s)
    Montgomery-curve key agreement, including the NaCl/libsodium box APIs. Same …
    deploy/sshd_config.conf:1
    Classical fallback: 1 line(s) list this next to a post-quantum hybrid: a peer without the …

✗ RSA — 1 occurrence(s) on 1 line(s)
    Signature and key transport. Deprecated after 2030, disallowed after 2035 (NIST IR 8547). …
    src/pay.js:1

Already quantum-resistant: ML-KEM (FIPS 203), SHA-2

Deadline: NIST IR 8547 deprecates these after 2030 and disallows them after 2035.
This inventory is free and runs entirely on this machine. Nothing was uploaded.
```

<sub>Real output for a two-file example, shortened.</sub>

It also writes `cbom.json`, an inventory in the CycloneDX format that SBOM tools read.

| I want to… | Add |
|---|---|
| Get a report I can hand to someone | `--report=PQC-REPORT.md` |
| Go through the NSA's December 2026 advisory item by item | `--advisory=nsa-immediate-actions --report=PQC-REPORT.md` |
| Compare with national guides (US, Germany, France, UK, Australia, Canada, Saudi Arabia) | `--profile=all --report=PQC-REPORT.md` |
| Scan another folder | the folder: `… pqc-readiness-action ../my-service` |
| See every option | `--help` |

**What it cannot tell you.** It reads source code and configuration, not running servers, network
traffic, hardware or closed software. Zero findings means nothing matched, not that you are safe. It is
not a certification. [More limits](#what-it-is-not).

### On every push, with GitHub Actions

```yaml
- uses: johnInarti/pqc-readiness-action@v1
```

A tag can be moved and a commit cannot, so pin the commit if you want to be sure which code runs:

```yaml
- uses: johnInarti/pqc-readiness-action@8033654f2bf20e6c453716345ac7a48928ba9c5c  # v1.8.1
```

[Full workflow and options](#usage) · [Stop new findings without fixing the old ones first](#the-ratchet-the-gate-you-can-actually-switch-on)

### Without downloading from npx, or on a machine with no internet

The scanner has no dependencies. Clone or copy this repository, read it, and run it with Node:

```sh
node pqc-readiness-action/cli.mjs /path/to/your/project
```

---

## Why you need this before 2030

NIST IR 8547 sets the dates: **RSA, ECDSA, ECDH, finite-field Diffie-Hellman and DSA are
deprecated after 2030 and disallowed after 2035.** CNSA 2.0 pulls the deadline to 2027 for
US national-security systems.

Every migration plan starts with the same question — *where is that cryptography in our
stack?* — and almost nobody can answer it. This Action answers it in your CI, on every
push, for free.

## What it does

- Puts the findings **in your repository's Security tab and inline on pull-request diffs**, by
  emitting SARIF and uploading it to GitHub code scanning. Free on public repositories.
- **Ratchets the inventory down.** Freeze today's counts as a baseline and the job fails only when
  a family goes *up*. Nobody can fix hundreds of occurrences in an afternoon, but every team can
  agree not to add more, so this is the gate you can switch on the first day.
- Writes a **report a person can read** and hand to an auditor, ordered by real urgency rather than
  by the biggest number.
- Scans your manifests and source for known quantum-vulnerable primitives: RSA, ECDSA,
  ECDH/X25519, Ed25519/EdDSA, Diffie-Hellman, DSA.
- Also reports what is **already quantum-resistant** (ML-DSA, ML-KEM, SLH-DSA, AES-256,
  SHA-2/3), so the inventory is not one-sided, and flags FN-DSA / Falcon and the isogeny schemes
  SQIsign, PRISM, MIKE and SCALLOP as **under review** (an advisory that changes no count; see below).
- Parses the **X.509 certificates committed in the repository** and flags CA certificates with an
  ECDSA P-256 key, which the Chrome Root Program plans to block in chains to its root store from
  15 March 2027 (an advisory that changes no count; see below).
- Emits a **CycloneDX 1.6 CBOM** (Cryptographic Bill of Materials, ECMA-424) with
  `cryptographic-asset` components — the format regulators and SBOM tooling already read.
- Writes a table to your GitHub job summary and exposes `findings` / `cbom` as outputs.

## What it is NOT

Stated plainly, because an inventory you can't trust is worse than none:

- **Not a proof of absence.** A static scan misses dynamic loading, vendored binaries,
  hardware security modules, and any cryptography behind an abstraction it does not
  recognise. Zero findings means "nothing matched", not "you are safe".
- **Not a compliance certification.** It is evidence to start a migration from, not a
  clean bill of health, and no auditor should treat it as one.
- **It skips some directories by default**, including `vendor`, `node_modules`, `dist`,
  `build`, `target` and `out`. A project whose cryptography lives in vendored code will get a
  clean-looking report. Every CBOM states which directory names were skipped, and the
  occurrence count is the true total even when only the first 25 locations are listed.
- **Not a secret collector.** It reads your files in your runner and uploads nothing.
  There is no account, no API key, and no telemetry. Read `scan.mjs` and the modules next to it.

## Not every finding is equally urgent

An inventory of 836 occurrences with no order is unusable, and inventing a severity score would be
worse. There is one real cryptographic distinction and it is the only one this tool uses:

**Harvest now, decrypt later.** Key agreement and key transport — ECDH, X25519, finite-field
Diffie-Hellman, and RSA where it carries keys — protect traffic an adversary can **record today**
and decrypt the day a quantum computer exists. Migrating in 2029 does not repair traffic captured
in 2026. These do not wait for the deadline.

**The deadline governs the rest.** A signature made today cannot be forged retroactively. ECDSA,
EdDSA and DSA matter when you must keep signing and verifying after 2030, and earlier for anything
whose validity must outlive it: firmware, trust roots, code signing, long-dated certificates.

RSA is ranked with the first group even though it also signs. A static scan cannot tell key
transport from signing, and where the two readings differ we take the one that implies retroactive
exposure. That is stated here rather than hidden inside a score.

## A third status: under review (FN-DSA / Falcon; SQIsign, PRISM, MIKE, SCALLOP)

Since v1.3.0 a component can be **vulnerable**, **resistant**, or **under review** (`en-revision`
in the CBOM). Today five families carry the third status: **FN-DSA / Falcon**, the
NTRU-lattice signature that NIST is standardising as FIPS 206, which is still a draft, and, since
v1.8.0, the isogeny schemes **SQIsign, PRISM, MIKE and SCALLOP** (see
[Isogeny schemes](#isogeny-schemes-sqisign-prism-mike-scallop-v180) below).

It is **not** reported as vulnerable, and nothing here says it is. The reason it is not listed as
plainly resistant either, in one line:

> Scales security by the ring degree with the module rank fixed at 2; the November 2026 Anthropic
> result did not treat Falcon keys; NIST has not ruled on it (FIPS 206 is still a draft).

Every part of that line comes from a primary source, quoted with section and page in
[`FUENTES-FN-DSA-2026-12.md`](FUENTES-FN-DSA-2026-12.md): the Falcon specification (rank-2 NTRU
module over Z[x]/(x^n+1), levels I and V by n = 512 and 1024), the Anthropic paper
(§9.6, p. 50: *"The keys of Falcon are not treated"*; it also calls its own algorithms galactic and
not practical for the ML-KEM and ML-DSA parameter sets), the
[CIRG statement](https://cirg.org/statements/1/) and the open
[question to NIST on pqc-forum](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/lqP1B620Eus).

What the advisory does and does not touch:

- It **never** adds to `findings`, the badge, the baseline, `fail-on-findings` or
  `fail-on-increase`. It has its own output, `advisories`.
- It appears in the CBOM (`fractalai:status = en-revision`, `fractalai:advisory`,
  `fractalai:advisory_es`, `fractalai:advisory_sources`), in SARIF at level `note` with no
  security severity, in the written report, in the pull-request comment and in the job summary.
- Detection requires **cryptographic context**: `Falcon-512`, `falcon_1024`, `FALCON512`,
  `Falcon-padded-512`, `FN-DSA`, `fn_dsa`, `FIPS 206`, `pqcrypto-falcon`,
  `org.bouncycastle.pqc.crypto.falcon`. A bare `falcon` never matches, because
  [Falcon](https://falconframework.org/) is also a widely used Python web framework:
  `import falcon`, `falcon.App()` and `falcon==3.1` in `requirements.txt` are not flagged, and the
  test suite proves it.
- Before v1.3.0, `FN-DSA` was matched by the DSA rule and reported as **legacy DSA**. That false
  positive is fixed.

### Isogeny schemes: SQIsign, PRISM, MIKE, SCALLOP (v1.8.0)

A paper of 21 December 2026 ([hexagonmath 2612.05516v1](https://hexagonmath.org/pdf/2612.05516v1),
discussed on [pqc-forum](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/CZmm6jeGy64)) claims
a subexponential quantum algorithm for the supersingular endomorphism ring problem that, assuming GRH
for Rankin-Selberg L-functions, would put round-3 SQIsign parameters below their NIST categories (about
2^73 gates on 2^42 logical qubits for category 1: not practical), names PRISM and tensor-MIKE among the affected
schemes, and claims a classical polynomial-time inversion of the SCALLOP group action (its Theorem F;
it says this does not apply to CSIDH). The paper page states that it is primarily AI-generated and not
checked by any human. NIST has not ruled on it. The advisory says exactly that: it never calls any of
these schemes broken.

Same rules as for FN-DSA: `note` level, no count, badge, baseline or gate moves. Detection requires
cryptographic context, because three of the four names are ordinary words:

- **SQIsign**: the name is enough (`sqisign`, `SQI-sign`, `SQIsignHD`, `libsqisign`, `OQS_SIG_alg_sqisign_*`).
- **PRISM**: only with a scheme suffix (`PRISM_sign`, `prism-sig`, `PRISM_keygen`, `PrismSignature`)
  or with an isogeny word on the same line (`isogen*`, `supersingular`, `SQIsign`). `prismjs`,
  Prisma and Atala PRISM are not flagged.
- **MIKE**: only `RigorousMIKE`, `tensor_mike` / `⊗-MIKE`, `mike_kem` / `MIKE-KEM` / `PKE`, or upper-case
  `MIKE` with an isogeny word on the line. `Mike` (a person's name) never matches, even next to
  "isogeny".
- **SCALLOP**: only `SCALLOP-HD`, `PEARL-SCALLOP`, or with `isogen*`, `supersingular`, `CSIDH` or
  `group action` on the line.

The context word is tested once per line, in linear time; a bare token is then matched on its own.
No OID is emitted: none is assigned to these schemes that we could cite.

## National profiles: one scan, every national guide

*New in v1.4.0, opt-in.* A multinational asks one question that no single guide answers: **for this
repository, what lines up with each country's post-quantum migration guidance, and where do those
guides disagree?** Set `profile` and the scan answers it, guide by guide. **Every rule is tied to a
verbatim quote from the official document**, with the URL, the version and the section.

```yaml
- uses: johnInarti/pqc-readiness-action@v1
  with:
    profile: cnsa2,bsi,anssi,asd-ism,ncsc   # or: all
    report: PQC-REPORT.md
```

```sh
npx github:johnInarti/pqc-readiness-action --profile=all --report=PQC-REPORT.md
```

| `profile` | Guide | Source read (3 Dec 2026) | Hybrid key exchange | Long-term targets it states |
|---|---|---|---|---|
| `nist-ir-8547` | NIST IR 8547 (US) | [IR 8547 final, Oct 2026](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) | permitted | ML-KEM (768 default), ML-DSA, SLH-DSA; classical deprecated after 2030, disallowed after 2035 |
| `cnsa2` | NSA CNSA 2.0 (US national security systems) | [CNSA 2.0 FAQ v2.2, Oct 2026](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF), [Immediate Actions, Dec 2026](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) | permitted | ML-KEM-1024, ML-DSA-87, LMS/XMSS for firmware, AES-256, SHA-384/512; mandated by 31 Dec 2031 |
| `bsi` | BSI TR-02102-1 (Germany) | [TR-02102-1 2026-01](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile), joint guideline Sep 2026, McEliece note Sep 2026 | recommended | ML-KEM-768/1024, FrodoKEM-976/1344, ML-DSA-65/87, SLH-DSA 192/256; classical key agreement alone until end of 2031 |
| `anssi` | ANSSI (France) | [ANSSI-PG-083 v3.00, Mar 2026](https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-mecanismes-crypto-3.00.pdf), 2023 follow-up | **required** (hash-based signatures exempt) | ML-KEM, FrodoKEM, ML-DSA hybridized; SLH-DSA alone |
| `asd-ism` | ASD ISM (Australia) | [ISM December 2026](https://www.cyber.gov.au/sites/default/files/2026-11/Information%20security%20manual%20%28December%202026%29.pdf), Planning for PQC | **not recommended** (not prohibited) | ML-KEM-1024, ML-DSA-87, SHA-384/512, AES-256 by 2030; classical asymmetric ceased by end of 2030 |
| `ncsc` | NCSC (UK) | [Next steps in preparing for PQC v2.0](https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography), [Timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) | permitted (interim) | ML-KEM-768 and ML-DSA-65 for most uses; 2028 / 2031 / 2035 |
| `cccs` | CCCS ITSP.40.111 (Canada) | [ITSP.40.111 v5, May 2026](https://www.cyber.gc.ca/en/guidance/cryptographic-algorithms-unclassified-protected-protected-b-information-itsp40111) | not stated | ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA; classical without PQC phased out by end of 2035 |
| `nca-ncs2-moderate` | NCA NCS-2:2026, MODERATE level (Saudi Arabia) | [NCS-2:2026, English version](https://cdn.nca.gov.sa/api/public/cms/files/a97b87a7-6e9b-420b-b353-a2da2c0dedd0_NCS-2-en_13-12-2026-.pdf) (read 13 Dec 2026; the Arabic version is binding) | **required** | ML-KEM-768/1024, FrodoKEM, ML-DSA-65/87, SLH-DSA, LMS/XMSS; curves P-384 and up (P-256 and Curve25519 removed); everything quantum-safe |
| `nca-ncs2-advanced` | NCA NCS-2:2026, ADVANCED level (Saudi Arabia) | same document | **required** | ML-KEM-1024, FrodoKEM-1344, ML-DSA-87, SLH-DSA-256, AES-256, SHA2-512; P-384 only by exception |

Each detected algorithm gets one of three outcomes per profile:

- **matches**: coincides with what the guide lists for that use (quote and section given).
- **does not match**: the guide does not list it for that use, or sets an end date for it (quoted).
- **requires decision**: it depends on something a static scan cannot see. That can be whether ML-KEM
  is combined with a classical exchange, the use case (firmware signing), or a parameter set that is
  not visible in the code.

The per-profile tables go into the report, the job summary and the pull-request comment. The CBOM
carries one `fractalai:profile:<id>` property per profile, with every row's quote and URL, plus
`fractalai:profiles` on each classical component. SARIF gets `note`-level notifications.
**Profiles never change a finding, a count, the badge, the baseline or a gate.**

### Conflicts between profiles

This is the part no single guide can give you. When two or more profiles are selected, the report
lists every detected algorithm that the guides judge differently, with each guide's quote side by
side. It then states the configuration that satisfies all of them, or says plainly that none does.
What the guides read on 3 December 2026 actually say:

| Topic | Where the guides diverge |
|---|---|
| Hybrid key exchange | ANSSI **requires** it (pure ML-KEM *"ne respecte pas la règle RègleSécuAsym"*); NCA (Saudi Arabia) **requires** it (*"A post-quantum algorithm must be used with approved classical asymmetric algorithms in a hybrid encryption scheme"*); BSI **recommends** it; NIST, NSA and NCSC **permit** it; ASD **does not recommend it, but does not prohibit it**; CCCS does not address it. |
| ML-KEM-768 / ML-DSA-65 | NIST, NCSC and CCCS accept them; ASD accepts them only until 2030; CNSA 2.0 does not (1024 / 87 only); BSI and ANSSI accept them only in hybrid form. |
| SLH-DSA | NIST, BSI (192/256-bit sets), ANSSI (even alone, after 2030) and CCCS list it; CNSA 2.0 excludes it from NSS; ASD does not list it. |

The common ground is narrow, and the tool reports it exactly as it is:

- **ML-KEM-1024 and ML-DSA-87** are the only algorithms that every guide stating a target accepts.
- **ANSSI + ASD** and **NCA + ASD:** a hybrid with ML-KEM-1024 *meets ANSSI's (or NCA's) requirement
  and is permitted, though not recommended, by ASD*. No configuration follows every recommendation at
  once, and the report says so.
- **BSI + ASD:** *no single configuration follows both recommendations*. Either choice is permitted
  by both, so it is a decision to record, per jurisdiction if needed. That is what crypto-agility
  is for.

### Saudi Arabia: two levels, and the weakest component decides

*Added after v1.6.0.* NCA's National Cryptographic Standards NCS-2:2026 (published 13 December 2026,
superseding NCS-1:2020) define two strength levels, MODERATE (128-bit) and ADVANCED (256-bit), and
each entity chooses its level. So there are two profiles, `nca-ncs2-moderate` and
`nca-ncs2-advanced`. NCS-2:2026 §1-2: *"If the target security level is ADVANCED, all cryptographic
components must satisfy the ADVANCED level, while if the target security level is MODERATE, all
cryptographic components must satisfy either MODERATE or ADVANCED levels."* A hybrid group is
therefore rated by its **weakest component**, and the scanner does that explicitly: each group is
split into its parts, each part carries its quoted level, and a profile that rates a group above its
weakest part is refused at load time.

| Group | MODERATE | ADVANCED |
|---|---|---|
| SecP384r1MLKEM1024 | **matches** (P-384 is MODERATE, ML-KEM-1024 ADVANCED) | **requires decision**: P-384 only by the exception of footnote 8 (*"such as in TLS, taking into consideration the residual risk"*) |
| X25519MLKEM768, SecP256r1MLKEM768 | **requires decision**: P-256 and Curve25519 are no longer listed in §2-4-3; only the SSH list (§4-5-3-1) names these combinations | **does not match** |

Two cautions. The text quoted is the English version; the Arabic version is the binding one. And
the PDF of "NCS-2:2025" that circulated in December 2026 is the **December 2025 public-consultation
draft**, which differs on exactly these points (P-256 and Curve25519 were MODERATE there, and
certificates were RSA/ECC only). The profiles use the published NCS-2:2026 only. Every quote, the
draft-versus-published comparison and what could not be verified are in
[`FUENTES-NCA-NCS2-2026-12.md`](FUENTES-NCA-NCS2-2026-12.md).

### What this is not

"Matches" means *coincides with the quoted text*. It never means compliant, certified, validated or
approved. Whether a guide applies at all depends on your system boundary, the classification of
your data and your jurisdiction, and none of that is in your source code. **This is not legal
advice.**

Every quote, with its section, page and the date it was read, is in
[`FUENTES-PERFILES-2026-12.md`](FUENTES-PERFILES-2026-12.md). The same file records what could
**not** be verified and was therefore left out. A profile
that lacks a quote, a section or an https source is refused at load time, and the test suite proves
it. Adding a country means adding a JSON file with citations, not code.

## Deprecation calendar: dates as data, years counted from the scan

*New in v1.5.0, opt-in.* `calendar: true` adds a dated calendar for every quantum-vulnerable family
found in code: when it is deprecated, when it is disallowed, and when each class of system has to be
off it, **each date quoted from its source** with section and link, and **the years remaining
counted from the date of the scan**. Nothing in the calendar is a countdown written into a file: a
sentence like "four years left" is true for one day.

```yaml
- uses: johnInarti/pqc-readiness-action@v1
  with:
    calendar: true
    # calendar-as-of: 2026-12-04   # optional: reproduce an earlier report
    report: PQC-REPORT.md
```

| Class of system | Source | Dates in the calendar today |
|---|---|---|
| Any system following NIST standards | [NIST IR 8547 final, Oct 2026](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), Tables 2 and 4 | RSA, ECDSA, EdDSA, DH, ECDH (table rows) and DSA, X25519 (general statement): deprecated after 2030, disallowed after 2035 |
| US federal high value assets and high impact systems | [Executive Order 14412](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/), Sec. 4(b) | PQC key establishment by 2030-12-31, PQC signatures by 2031-12-31 |
| US National Security Systems | [CNSA 2.0 FAQ v2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF), p. 17 | CNSA 2.0 required in new acquisitions from 2027-01-01, non-CNSA 2.0 equipment phased out by 2030-12-31, CNSA 2.0 mandated by 2031-12-31 |

On 3 December 2026 NIST [announced](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
that it *"will soon release a revised and more aggressive deprecation timeline"*. The calendar
carries that announcement as data too, and the report shows it above the NIST dates. **When the
revised timeline is published, the change is an edit of
[`calendar/deprecation-calendar.json`](calendar/deprecation-calendar.json)**: the year or date, the
quote, the section and the transcribed table row. A rule without a quote, a section or an https
source is refused (exit 2), and so is a table rule whose transcribed row does not state the same
year as the rule.

The v1.3.0 sentence under "The deadline" ("deprecates … after 2030 and disallows them after 2035")
stays byte for byte, because every default output does. If the calendar data stops agreeing with
it, the calendar section says so in the report, and the test suite turns red until the release
updates that sentence too.

Which class a system belongs to is not visible in code: read every row as *if this system is in
that class*. It adds a section to the report and the job summary, `fractalai:deprecation_calendar`
to the CBOM metadata, `fractalai:calendar_earliest` to each classical component, and the
`calendar-earliest-days` output. It never changes a finding, a count, the badge, the baseline or a
gate. Sources and verification: [`FUENTES-CALENDARIO-2026-12.md`](FUENTES-CALENDARIO-2026-12.md).

## The NSA "Immediate Actions" advisory, item by item

*New in v1.5.0, opt-in.* `advisory: nsa-immediate-actions` maps the scan onto NSA's
[*Immediate Actions to Push Toward Post-Quantum*](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
(PP-26-4956, December 2026). Every item of its six actions is quoted. For each one the report says
either which findings of this scan bear on it (for example the RFC 10024 hybrid group names for
*"configure according to IETF RFC 10024 specifications"*, or committed key material for *"Review all
X.509 certificates"*) and what that evidence cannot show, or that it is **not observable** by a
static scan, and why. Of the 32 items, 19 are not observable: servers, owners, mission criticality,
vendor engagement and live traffic detection are not in source text. That is said, not implied by
silence. **Evidence for an item is not completion of the item.**

## Certificates with ECDSA P-256 CA keys (Chrome Root Program, December 2026)

*Unreleased.* On 3 December 2026 the Chrome Root Program posted
[*"Chrome will soon block certificate chains that include P-256 CA keys"*](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o/m/F3coxh88BgAJ)
on the CCADB public list (read on 4 December 2026). In its words:

> "starting at 00:00:00 UTC on March 15, 2027, Chrome plans to block TLS server authentication
> certificates that chain to a root in the Chrome Root Store if any CA certificate in the chain has
> an ECDSA P-256 (secp256r1) key." "This covers roots and subordinate CAs (including
> cross-certificates)." "Subscriber keys are not affected at this time."

The scanner now parses every X.509 certificate committed in the repository, with
`node:crypto` `X509Certificate` and no dependency: PEM blocks in any file it reads (`.pem`, `.crt`,
`.cer`, chain files, CA bundles, a PEM pasted into source or documentation, including a string
literal with `\n` escapes) and binary DER in `.der`, `.cer` and `.crt` files. For each certificate
with an ECDSA P-256 key (`namedCurve` `prime256v1`):

- **CA certificate** (basicConstraints `cA=TRUE`, root, subordinate or cross-certificate, expired
  or not): an **advisory**, with the quote, the source URL and the dates. In the report; in the
  CBOM as a `cryptographic-asset` component with `assetType: certificate` and
  `certificateProperties` (subject, issuer, validity, format), plus `fractalai:status =
  policy-advisory`, the SHA-256 fingerprint, the quote, `fractalai:policy_source`,
  `fractalai:policy_read_on` and `fractalai:cannot_know`; in SARIF as rule
  `pqc/chrome-p256-ca-key` at level `note` with no security severity; and in the
  `p256-ca-certificates` output.
- **Self-signed certificate not marked as a CA** (a v1 certificate, or one with keyUsage
  `keyCertSign` but no basicConstraints): listed separately, never as "not affected". Nothing in the
  file says it is not a trust anchor, so the scan says: not marked as a CA; if used as a trust anchor
  it may be in scope. No SARIF result, no change to `p256-ca-certificates`.
- **Leaf certificate**: an **informational note** quoting *"Subscriber keys are not affected at
  this time"*. Listed because the same post says the restriction could later extend to subscriber
  certificates. No SARIF result.

What it never says: that Chrome will block your site. Whether a certificate found in a repository is
ever served in a TLS chain that leads to a root of the Chrome Root Store cannot be known from a
repository scan; a private, test or mTLS-only CA is outside the policy as written. Every output
says so. A CA in test material or documentation is listed in the CBOM and the report and raises no
SARIF note. The advisory never changes `findings`, the badge, the baseline or a gate. A repository
without certificates gets exactly the same output as before, including one whose only "certificate"
is a PEM template or stub in code (fewer than 128 base64 characters between the markers, in a file
that is not `.pem`, `.crt`, `.cer` or `.der`) or whose only `.der` files are keys or CRLs
(a `.der` not shaped like a certificate, and with no `-----BEGIN ` marker, is neither a certificate
nor a scanned file; a PEM saved as `.der` is read as a certificate file).

Certificate names come from the scanned repository and are treated as hostile: control, bidi and
invisible characters (zero-width spaces and joiners, soft hyphen, BOM, Hangul fillers, tag
characters) are replaced in the log and the report, the short name is the subject's own CN (a
comma escaped inside another attribute cannot smuggle one in), names are shown as code spans in Markdown (no link, image, HTML or heading
can render) and cut at 200 characters (never inside a surrogate pair), and tables list at most 50 certificates with the rest
counted; the CBOM keeps every certificate and its full name. A certificate whose validity dates
cannot be read gets no date in the CBOM, rather than an invented one. Quotes and verification:
[`FUENTES-CHROME-P256-2026-12.md`](FUENTES-CHROME-P256-2026-12.md).

What counts as "could not be parsed": a block between `BEGIN`/`END CERTIFICATE` markers whose
content is not base64 or is not an X.509 certificate, in a certificate file (`.pem`, `.crt`,
`.cer`), or anywhere else when it carries at least 128 base64 characters; a `BEGIN` with no `END`
in a certificate file; and a binary `.der`, `.cer` or `.crt` shaped like a certificate that
`node:crypto` cannot read. Those are counted and reported, never guessed. A PEM written as
adjacent string literals is joined and parsed: `+`, `,`, `.` (PHP), `&`, `<>` (Elixir), `||` (SQL),
`..` (Lua), Objective-C `@"..."`, Python and C implicit concatenation, C, Ruby and shell backslash
continuation, `#` comments after each line, a JSON string with `\/`, and `&#13;`, `&#10;` or
`<br>` line breaks; the join is linear (whitespace first, then a fixed-length pattern) and only runs
when the plain block is not base64. At most 5 000 real blocks are read per file (templates and
stubs do not count), and the scan deadline is checked inside the file and after it; either limit is
reported as truncated coverage.

Not covered, and not reported as unparsed (the scan cannot see them): PKCS#7 (`.p7b`, `BEGIN
PKCS7`) and PKCS#12 bundles; `TRUSTED CERTIFICATE` and `X509 CERTIFICATE` blocks; a PEM that is
itself base64-encoded again (a Kubernetes `Secret` `data:` field) or compressed; a PEM built at
run time from pieces, or with lowercase markers; DER in a `.pem` file (reported as not UTF-8 text);
and files whose extension the scan does not read (`.cert`, `.bundle`, `.tpl`, `.env`, `.html`).
A CA is recognised only by basicConstraints `cA=TRUE`: a self-signed certificate without it is
listed as possibly in scope (above), and a NOT self-signed certificate without it (an intermediate
that relies on keyUsage alone) is listed as a leaf.

## Evidence CBOM: found in the code, claimed by the vendor, measured on the device

A CBOM that lists "ML-DSA" does not say how anyone knows. For cryptography bound to hardware (an HSM,
a smart card, a TPM, the firmware of a device) the difference decides what you do next: a detection in
source is a code change, a vendor's claim is at best a firmware update if the claim is true, and a
device test that contradicts the claim may mean replacing the hardware.

`evidence-cbom: <path>` writes a **second** CycloneDX 1.6 file in which every component carries its
provenance in the standard `evidence.identity` field (`componentIdentityEvidence`), with file:line
`evidence.occurrences`:

| Tier | CycloneDX technique | Where it comes from | Confidence |
|---|---|---|---|
| detected | `source-code-analysis`, `manifest-analysis` | a text rule of this scanner matched code or a manifest | 0.6 |
| detected | `binary-analysis` | an X.509 certificate parsed as DER | 0.9 |
| detected | `other` | the text label of a key file (0.6); mentions in comments, docs, tests or forbidding lines, not counted (0.3) | 0.6 / 0.3 |
| vendor-declared | `attestation` | **only** the `declarations` file you give; marked `fractalai:unverified: true` | 0.3 |
| device-verified | `dynamic-analysis`, `instrumentation` | **only** the `verifications` file you give; this scanner does not run or reproduce the test | 0.6 |

The confidence values are an **ordinal scale** with three fixed steps, assigned by the kind of
evidence; they are not measured probabilities. A static match never gets `attestation` or a device
technique, and a vendor claim never gets a static one.

**Deterministic.** Same repository, same input files, same bytes: components sorted by `bom-ref`,
occurrences by path and line, the walk sorted by name, no `timestamp` and no `serialNumber` (the
specification asks for a serial that is unique per BOM even when the contents have not changed, which
a value derived from the contents cannot honour). `evidence-timestamp: true` adds both, and the file
then differs on every run. National profiles, the calendar and advisory maps stay in the main CBOM,
because the calendar depends on the date. If the scan hits its deadline (`PQC_TIMEOUT_MS`) the result
is truncated and says so in `fractalai:coverage_limits`; a truncated scan is not reproducible.

**Vendor declarations never move a number.** A declared component (`crypto/declared/<id>`) is listed
beside the detections, never merged into them: no declaration can remove, rename or lower a detected
algorithm, and none changes `findings`, the badge, the baseline, SARIF, the report or any gate. A
device test that contradicts a declaration or a detection is reported as `fractalai:evidence_conflict`
and counted in the `evidence-conflicts` output; it never fails the step.
`seal: true` signs and transmits only the main CBOM, as before; the evidence CBOM is never sent.

**Parameter sets.** A declaration may name one (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-SHA2-128s`,
`Falcon-512`, `RSA-3072`, `P-384`, `X25519`, `Ed25519`, `ffdhe3072`, `AES-256-GCM`, `SHA-384`,
`SHAKE256`...). It then fixes `parameterSetIdentifier` (or `curve` for ECDSA/ECDH, `mode` for AES),
`nistQuantumSecurityLevel` (FIPS 203/204/205 tables) and, for ML-KEM, ML-DSA and SLH-DSA, the NIST
OID. A parameter set of another family is refused (`X25519MLKEM768` under `ml-kem`, `X25519` under
`dh`), and so are pre-standard names (`Kyber768`). When only the family is known, the level written is
the **lowest** of the family (ML-KEM 1, ML-DSA 2, SLH-DSA 1), and `fractalai:nist_level_basis` says so.
Since v1.7.0 the main CBOM does the same for detections, which never carry a parameter set (v1.6.0 and
earlier wrote 3 there).

**Stateful hash-based signatures (declarable only).** Firmware and boot chains often sign with LMS or
XMSS, which a repository scan does not see. Families `lms`, `hss`, `xmss` and `xmssmt` can be declared
(they are never detected) with the parameter-set names of NIST SP 800-208 (`LMS_SHA256_M24_H10`,
`LMS_SHAKE_M32_H20`, `XMSS-SHA2_10_256`, `XMSSMT-SHAKE256_40/8_192`...); for `hss` the name is the LMS
type of the top-level tree, since SP 800-208 requires the same hash function in every tree. Sets that
SP 800-208 does not approve (RFC 8391's SHAKE128 and 512-bit sets) are refused.

| Family | OID (one per algorithm; the parameter set travels in the key) | NIST category (IR 8547 Table 3) | CNSA 2.0 (FAQ, p. 11) |
|---|---|---|---|
| `lms` | `1.2.840.113549.1.9.16.3.17` id-alg-hss-lms-hashsig (RFC 9708 §3) | 3 with SHA-256/192 or SHAKE256/192 (`_M24_`), 5 with the 256-bit output (`_M32_`) | approved |
| `hss` | same OID (RFC 9708 §3) | as LMS | **not accepted**: "The multi-tree algorithms HSS and XMSSMT are not allowed." |
| `xmss` | `1.3.6.1.5.5.7.6.34` id-alg-xmss-hashsig (RFC 9802 §4.2) | 3 with `_192`, 5 with `_256` | approved |
| `xmssmt` | `1.3.6.1.5.5.7.6.35` id-alg-xmssmt-hashsig (RFC 9802 §4.3) | 3 with `_192`, 5 with `_256` | **not accepted** |

Each declared component carries the CNSA 2.0 position in `fractalai:cnsa2`. That is the position on
the algorithm only: the scan does not check the parameter set against CNSA 2.0, nor the state
management these schemes require. FrodoKEM and Classic McEliece are **not** declarable: NIST has not
standardised them or assigned them a category (IR 8547 §4.1.2: ML-KEM is the only approved
post-quantum key-establishment scheme based on public-key cryptography), the levels in their
submissions are the designers' targets, and no published standard gives them an OID.

```json
{
  "kind": "pqc-readiness-scan declarations",
  "version": 1,
  "declarations": [
    {
      "id": "hsm-fw-4.2.1",
      "family": "ml-dsa",
      "parameter_set": "ML-DSA-65",
      "component_type": "firmware",
      "vendor": "Example Vendor",
      "product": "ExampleHSM 9000",
      "version": "4.2.1",
      "statement": "Firmware 4.2.1 signs attestation reports with ML-DSA-65.",
      "source_url": "https://vendor.example/advisories/2026-11",
      "date": "2026-11-20"
    }
  ]
}
```

```json
{
  "kind": "pqc-readiness-scan verifications",
  "version": 1,
  "verifications": [
    {
      "id": "lab-hsm-1",
      "declaration": "hsm-fw-4.2.1",
      "method": "dynamic-analysis",
      "test": "Captured an attestation report and verified its signature.",
      "tool": "lab harness 0.3",
      "date": "2026-12-01",
      "result": "confirms",
      "observed": "ML-DSA-65 signature verified with the vendor public key"
    }
  ]
}
```

`family` is one of the scanner's algorithm families: `rsa`, `ecdsa`, `ecdh`, `x25519`, `eddsa`, `dh`,
`dsa`, `ml-dsa`, `ml-kem`, `slh-dsa`, `aes`, `sha2`, `sha3`, `fn-dsa`. A verification targets either a
`declaration` id or a detected `component` bom-ref (`crypto/vulnerable/ecdh`, ...); `result` is
`confirms`, `contradicts` or `inconclusive`. Full examples: `test/fixtures/evidence-inputs/`.

Both files are **untrusted input** and fail closed (exit 2, nothing written): strict keys, sizes
checked before reading (1 MiB, 500 entries), strict UTF-8, no control, bidirectional or invisible
characters, `kind` required in the first 4096 characters (checked before the JSON is parsed), https
source URLs without credentials, real calendar dates, no duplicate ids or repeated claims. The path
must stay inside the working directory (or the Actions workspace) and must not go through a symbolic
link. A JSON syntax error is reported by its kind only; no line of the file reaches the log. If the
files live inside the scanned tree they are excluded from the scan and the exclusion is reported.

**Minimum elements.** US Executive Order 14412 has CISA and NIST publishing minimum elements for a
CBOM; they were not published when this version was written. The evidence CBOM uses only standard
CycloneDX 1.6 fields, so it is ready to be mapped once they are; it makes no claim of meeting them.

The output was validated against the official `bom-1.6.schema.json` (CycloneDX/specification, tag
1.6.2, sha256 `18f57f74…ca5b37d`) with `test/schema-validate.mjs`, which pins the schema files by
SHA-256 and also checks that the validator rejects broken copies.

## The ratchet: the gate you can actually switch on

`fail-on-findings` is honest and unusable on day one. A real repository has hundreds of
occurrences, nobody clears them in an afternoon, so the gate stays off forever and the tool becomes
decorative.

Freeze the current state instead, and fail only on regression:

```yaml
- uses: johnInarti/pqc-readiness-action@v1
  with:
    baseline: .github/pqc-baseline.json
    write-baseline: true     # once, then commit the file and remove this line
```

```yaml
- uses: johnInarti/pqc-readiness-action@v1
  with:
    baseline: .github/pqc-baseline.json
    fail-on-increase: true   # from now on
```

The comparison is **per algorithm family, not per total**, on purpose: removing twenty signature
sites and adding one key-agreement site lowers the total and raises your real exposure. A single
number hides exactly the change that matters.

Three deliberate refusals. Asking for `fail-on-increase` with no baseline **fails the job** (exit 2)
instead of passing green, because a gate that silently protects nothing is worse than no gate. An
**incomplete** scan (the deadline, the 20 000-file cap or the 512 MiB budget reached) also fails
the gate with exit 2, even when nothing went up in what was read: the part that was not read could
hold exactly the increase, and one slow file was enough to push a scan past its deadline. Raise
`PQC_TIMEOUT_MS` or narrow `path`. And
`write-baseline` is never automatic: overwriting the file forgives every regression since it was
written, so that has to be somebody's decision.

## Findings where your team already looks

```yaml
jobs:
  pqc:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write      # to upload to code scanning
      pull-requests: write        # to comment on the PR
    steps:
      - uses: actions/checkout@v4
      - uses: johnInarti/pqc-readiness-action@v1
        with:
          baseline: .github/pqc-baseline.json
          fail-on-increase: true
          comment-on-pr: true
          report: PQC-REPORT.md
```

That puts the inventory in three places: the Security tab, a sticky comment on the pull request
that is rewritten rather than duplicated on every push, and a committed Markdown report.

**If you do not grant those permissions, nothing breaks.** The upload and the comment are skipped
with a message naming the exact permission that was missing, and the scan still succeeds. A tool
that fails someone else's build over a permission they did not know about deserves to be uninstalled.

## A badge that rewards moving, not a grade for where you started

```markdown
[![post-quantum](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/OWNER/REPO/main/pqc-badge.json)](https://github.com/johnInarti/pqc-readiness-action)
```

```yaml
      - uses: johnInarti/pqc-readiness-action@v1
        with:
          baseline: .github/pqc-baseline.json
          badge: pqc-badge.json
```

Then commit `pqc-badge.json` the way you already commit any generated artefact.

**It renders from your repository, not from a server of ours.** The action writes a shields.io
endpoint file into your tree; shields.io reads it from your raw URL. Nothing about your code, your
counts or your repository reaches us, which keeps the one promise that makes this adoptable inside
a bank. A badge server of our own would have been easier to build and would have broken it.

**What it says, and what it refuses to say.** With a baseline it reads `3 families · holding`,
`3 families · −12 vs baseline`, or `4 families · +1 vs baseline`. Without one it reads
`3 families inventoried`, in neutral, passing no judgement.

It is never red, and it never calls your repository vulnerable or insecure. Not out of politeness:
a repository with eight hundred occurrences did not choose to start there, and a badge that shames
it on day one does not get added to a README — so it would communicate nothing to anyone. A
regression shows amber, because going up is a signal for your team, not a public infraction. What
the badge grades is the only thing a team actually controls, which is the direction.

If the scan could not read everything, the badge says `partial scan` as well. A green badge over a
truncated scan would be the most dishonest thing this tool could produce.

## Usage

```yaml
name: PQC readiness
on: [push, pull_request]

jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: johnInarti/pqc-readiness-action@v1
        id: pqc
      - uses: actions/upload-artifact@v4
        with:
          name: cbom
          path: ${{ steps.pqc.outputs.cbom }}
```

### Inputs

| Input | Default | What it does |
|---|---|---|
| `path` | `.` | Directory to scan. |
| `output` | `cbom.json` | Where to write the CycloneDX CBOM. |
| `sarif` | `pqc.sarif` | Where to write the SARIF report. Empty string to skip. |
| `upload-sarif` | `true` | Upload to GitHub code scanning. Needs `security-events: write`; skipped with an explanation if absent. |
| `baseline` | — | Baseline file with the frozen count per family. Commit it. |
| `write-baseline` | `false` | Write or overwrite the baseline from this run. Do it deliberately. |
| `fail-on-increase` | `false` | Fail only when a family goes up against the baseline. Requires `baseline`. |
| `report` | — | Where to write the human-readable Markdown report. |
| `badge` | — | Where to write the shields.io endpoint JSON for a README badge. |
| `comment-on-pr` | `false` | Keep one comment updated on the pull request. Needs `pull-requests: write`. |
| `fail-on-findings` | `false` | Fail if anything vulnerable is found at all. Honest but unusable on day one; prefer `fail-on-increase`. |
| `seal` | `false` | Preview, not yet usable. See below. |
| `profile` | — | National profiles to evaluate against, comma-separated or `all`: `nist-ir-8547`, `cnsa2`, `bsi`, `anssi`, `asd-ism`, `ncsc`, `cccs`, `nca-ncs2-moderate`, `nca-ncs2-advanced`. Empty leaves every output exactly as in v1.3.0, apart from the v1.7.0 level correction (see CHANGELOG). See [National profiles](#national-profiles-one-scan-every-national-guide). |
| `calendar` | `false` | Add the dated deprecation calendar (NIST IR 8547, EO 14412, CNSA 2.0), years counted from the scan date. See [Deprecation calendar](#deprecation-calendar-dates-as-data-years-counted-from-the-scan). |
| `calendar-as-of` | — | With `calendar`: count from this date (YYYY-MM-DD) instead of the scan date. |
| `advisory` | — | Map the scan onto an advisory item by item: `nsa-immediate-actions`. |
| `evidence-cbom` | — | Write a second, deterministic CycloneDX 1.6 CBOM with the provenance of every component (detected / vendor-declared / device-verified). Empty writes no evidence file and changes no other output. See [Evidence CBOM](#evidence-cbom-found-in-the-code-claimed-by-the-vendor-measured-on-the-device). |
| `declarations` | — | With `evidence-cbom`: JSON file of vendor declarations, emitted as `attestation`, marked unverified. |
| `verifications` | — | With `evidence-cbom`: JSON file recording device tests (`dynamic-analysis` / `instrumentation`) against declarations or detections. |
| `evidence-timestamp` | `false` | With `evidence-cbom`: add `metadata.timestamp` and a random `serialNumber` (the file is then no longer deterministic). |
| `token` | job token | Used only for the SARIF upload and the pull-request comment. |

### Outputs

| Output | What it is |
|---|---|
| `findings` | Total vulnerable occurrences found in code. |
| `cbom` | Path to the CBOM file. |
| `sarif` | Path to the SARIF file, empty if none was requested. |
| `increased` | Families that went up against the baseline. `0` with no baseline. |
| `decreased` | Families that went down. |
| `truncated` | `true` when the scan could not read everything, so a clean result must not be read as clean. |
| `profile-conflicts` | Only with two or more profiles: how many detected algorithms (plus hybrid postures) the selected guides judge differently. |
| `calendar-earliest-days` | Only with `calendar`: days to the earliest calendar date that applies to a family found in code. Negative once passed. |
| `advisories` | Post-quantum families found in code whose status is under review (today FN-DSA / Falcon, SQIsign, PRISM, MIKE and SCALLOP). Never part of `findings`. |
| `p256-ca-certificates` | Only when the repository contains X.509 certificates: distinct CA certificates with an ECDSA P-256 key (Chrome Root Program policy, advisory). Never part of `findings`. |
| `evidence-cbom` | Only with `evidence-cbom`: path to the evidence CBOM. |
| `evidence-conflicts` | Only with `evidence-cbom`: device verifications that contradict a declaration or a detection. Informational; never fails the step. |

### It never counts itself

A CBOM contains, by definition, the names of the algorithms it inventories. Reading one back would
inflate every number with findings that are our own report — and that is not only a same-run
artefact: anyone who commits their CBOM, which is exactly what we recommend, would poison every
later scan. This action's own outputs are excluded by path, and any CycloneDX, SARIF or baseline
document is excluded **by content**, under any filename. The exclusion is reported, not silent.
"By content" means a `.json` or `.sarif` file that parses and whose top-level keys are exactly those
of the document type (CycloneDX, SARIF 2.1.0, or this action's baseline, profiles, calendar and
advisory map); a dependency manifest such as `package.json` is never excluded, whatever it contains.

## Optional: a signed inventory — preview, not yet usable

The scan and the CBOM are free forever and that is the whole product today. The rest of this
section describes something you **cannot yet buy**, and we would rather say so here than let
you find a `402 Payment Required` in your own CI log.

The intent: if you need a **third party** to verify that a given inventory was produced at a
given time and was not edited afterwards, FractalAI signs it with **ML-DSA-65 (NIST FIPS 204,
security level 3)** and returns a re-verifiable certificate.

The honest state of it:

- The endpoint is live and prices the request in USDC over [x402](https://x402.org).
- **This Action carries no x402 payment client.** There is no key input and no payment step, so
  the endpoint always answers `402 Payment Required` and no seal is ever produced.
- Setting `seal: true` today therefore only prints the price and exactly what would be sent. It
  changes nothing about the scan, which already ran and already wrote your CBOM.

**What would leave your runner, precisely.** Not the CBOM you have on disk. Every
`fractalai:location` property, every `evidence.occurrences` entry and every certificate location
context is stripped first, so no `path/to/file.ts:LINE` from your repository crosses the wire. The
coverage notes are rebuilt from counts only (the names of excluded data documents stay on disk). A
certificate's name, subject, issuer, reference and SHA-256 fingerprint are sent only as HMAC-SHA-256
values keyed with a random salt that is drawn on every run and never sent, so they cannot be looked up
in Certificate Transparency logs or guessed from a dictionary, and the same certificate hashes
differently each time; its validity dates are sent to the month. As a last check, any other value that
still contains a scanned path, file name, certificate name component or fingerprint as a whole token is
replaced by `[withheld]`. What would be sent is the algorithm
families, their occurrence counts, and the file count. No file contents, no code snippets, no secret
values, no repository or organisation name, no identifier of you or your runner. When a seal is
returned, the exact redacted document is written next to the CBOM so you can read, diff and keep
what was sent.

If your repository paths are confidential, that is already handled, and with the default
`seal: false` the process opens **zero** network connections of any kind.

**Verification would be free, open and offline.** A seal is a plain ML-DSA-65 signature, so any
FIPS 204 implementation verifies it. You would never pay us to check our own work, and never
run our code to do it:

```js
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';   // third-party, not ours

const { served_signature: s } = JSON.parse(fs.readFileSync('cbom.seal.json', 'utf8'));

const ok = ml_dsa65.verify(
  Buffer.from(s.signature, 'base64'),        // 3309 bytes
  Buffer.from(s.signed_message, 'utf8'),     // domain-separated claim digest
  Buffer.from(s.public_key, 'base64'),       // 1952 bytes
);
```

The public key travels with the seal, so verification needs no network at all. To confirm the
key is ours and not substituted, compare it against the one we serve free at
`https://fractalai.net.co/api/x402/receipt-key`.

**One honest limit beyond that:** the public-key directory that lets you resolve our signing key
is served over TLS and is **not yet anchored on-chain**. Verifying a seal therefore means
trusting that TLS endpoint for the key, and the cryptography for everything after. We say so
here rather than let you discover it in an audit.

## Security posture

You are being asked to run someone else's code in your CI, so here is exactly what it does
and what was done to make it safe:

- **Inputs never touch a shell.** Every input reaches the scanner through the environment.
  A composite action that writes `--path="${{ inputs.path }}"` inside a `run:` block lets
  the runner paste raw input text into the script before bash parses it, which hands
  command execution to anyone who can influence that input (a pull-request title, an issue
  body, a dispatch field). This action does not do that, and a CI test asserts it on every
  push by feeding it a hostile input and failing if anything executes.
- **The output path is confined to your workspace.** Traversal, absolute paths and
  symlinks are refused, so the action cannot overwrite a file outside the checkout.
- **Step outputs cannot be forged.** The count is written as a number and the path with a
  random heredoc delimiter, so no input value can inject extra step outputs that a later
  step would trust.
- **Repository content never reaches your log unescaped.** Control characters and ANSI
  escapes coming from scanned filenames are stripped, so a hostile repo cannot spoof your
  CI log.
- **No network calls at all unless you set `seal: true`.** No token is read, no permission
  is requested, nothing is uploaded.

Found something we missed? Open an issue. Security reports are welcome and credited.


## Who made this

[FractalAI S.A.S.](https://fractalai.net.co) (Colombia) runs a layer-1 blockchain whose
consensus signs every block with ML-DSA-65 — post-quantum signatures in production, not a
roadmap. We built this scanner for our own migration and are publishing it because the
inventory problem is everyone's.

Found a false positive or a primitive we miss? Open an issue. That is the fastest way to
make this better for everyone.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
Use it, fork it, vendor it, sell services on top of it.
