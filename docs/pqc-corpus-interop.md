# Interop against the IETF Hackathon PQC certificate corpus

Status of interoperability between this provider and the multi-vendor artifact
repository [IETF-Hackathon/pqc-certificates](https://github.com/IETF-Hackathon/pqc-certificates),
driven by one tool,
[`test/pqc_corpus_interop.py`](../test/pqc_corpus_interop.py).

That repo is the canonical serialized-artifact interop corpus: each vendor
uploads, per algorithm/OID, self-signed trust-anchor certs (+ keys), composite
KEM decapsulation vectors, and CMS `EnvelopedData` (KEMRI) blobs, and CI
cross-verifies everyone against everyone — exactly the model this provider's
composite family targets.

## Capability-driven, no OID arc

The tool does **not** filter the corpus to a hand-curated OID arc. It walks every
artifact of every peer and asks one question per artifact — *can anything
currently loaded handle this?* — which partitions each algorithm OID:

- **ours** — the hybrid provider serves this OID (discovered at runtime by
  enumerating its algs and reading the OID its own keys embed). A corpus artifact
  for an OID we serve that we cannot verify / decapsulate / decrypt is a real
  **FAIL** (regression or drift). The LAMPS composite arc
  (`1.3.6.1.5.5.7.6.37`–`.66`) is must-pass too, so a brand-new composite OID the
  corpus ships is surfaced under `--strict` before `COMPOSITE_*_LIST` catches up.
- **peer non-conformance (NONCONF)** — an artifact we must read but cannot,
  because it breaks a spec rule our provider enforces. The tool finds the broken
  rule in the artifact's own bytes and prints it; it does not fail the run, and we
  do not relax the rule to read the artifact. Only a failure the tool can explain
  this way is a NONCONF: any other unread must-read artifact stays a FAIL. The
  detector (`explain_peer`) learns the component layout from a key of the same
  OID that our provider generates, so it hard-codes no component size or curve.
  Today it recognises one rule: an EC component public key that is not an
  uncompressed point (both composite specs, §4).
- **qualified** — not ours, but a loaded component provider handles it: interop
  with that component is confirmed. Loading `oqsprovider` thus qualifies its
  plain-PQ algorithms (Falcon, …) against the corpus for free — no arc to curate
  (`--providers "default hybrid oqsprovider=/path/oqsprovider.so"`).
- **failed outside our OIDs (N)** — not ours, and a loaded provider implements
  the algorithm (it decodes a key of the artifact and re-encodes it under the
  artifact's own OID), but the check failed. The tool assigns no fault: the
  peer's artifact or the implementing provider may be wrong, so each such line
  is untriaged until someone looks. Informational and never gating, but printed
  as its own `N` line so such a failure is not hidden among the not-served ones.
  Known causes are listed under
  [Failures outside our OIDs](#failures-outside-our-oids).
- **not-served** — nothing loaded implements the algorithm: informational (the
  corpus ships ~30 algorithm families; e.g. McEliece with no such provider).

"Served" means the **operation actually completed to the right answer**, not that
the key merely parsed — so an algorithm whose SPKI decodes but whose signature
OpenSSL cannot verify (e.g. pre-hash HashML-DSA on an OpenSSL that lacks it) is
correctly *not-served*, not a false failure: the key decodes only as the pure
algorithm, so the artifact's own (pre-hash) algorithm is not implemented here.

## The three artifact kinds

One walk covers all three overlaps the corpus and this provider share:

| Kind | Corpus artifact | Check | Floor |
|---|---|---|---|
| `sig` | `…_ta.der` trust-anchor cert | `openssl verify -check_ss_sig` the self-signed cert (without the flag OpenSSL trusts an anchor without checking its own signature) | 3.5+ |
| `kem` | `…_ciphertext.bin` + `…_ss.bin` + `…_priv.der` (+ `…_ee.der`) | decapsulate → match the shipped shared secret; the KEM certificate verifies under the shipped trust anchors (informational) | 3.5+ |
| `cms` | `…_kemri_*.der` — all RFC 9629 recipient variants (plain HKDF-SHA256, authenticated `_kemri_auth`, user-keying-material `_kemri_ukm`) | `cms -decrypt` → match `expected_plaintext.txt` | 3.6+ |

Composite components (ML-DSA/ML-KEM + RSA/ECDSA/EdDSA/ECDH/X25519/X448) come from
the default provider (OpenSSL 3.5+; the composite OIDs from hybrid-provider).
Composite FrodoKEM's FrodoKEM half comes from oqsprovider, loaded inside the
hybrid provider only (`--component-providers "default oqsprovider"`, which sets
the hybrid provider's `component-providers`; oqsprovider must sit in
`--module-dir`). The application never sees oqsprovider, so nothing but the
hybrid provider can serve a composite artifact. Without it the composite
FrodoKEM OIDs are not served, and their artifacts are skipped. CMS
KEMRI recipient auto-selection landed in OpenSSL **3.6.0**; below that the `cms`
kind self-skips per-kind — `sig` and `kem` still run.

*Which peers* ship a given kind is curated (it mirrors the corpus and keeps a
third party's mislabeled blob in a kind it does not really publish from reddening
the gate); `--peers` overrides all three at once.

## Modes

```sh
# read peers (default), generate ours, or both:
python3 ./test/pqc_corpus_interop.py --openssl <ossl> --libpath <libdir> \
    --module-dir <build> [verify|generate|all]
# check the curated peer lists against every corpus producer:
python3 ./test/pqc_corpus_interop.py ... --producers "<name> ..." peers
```

- **`verify`** (*they generate, we read*): download each peer's zip and classify
  every artifact as above. `--strict` turns an unreachable peer — and any
  composite OID we cannot read — from SKIP into FAIL.
- **`generate`** (*we generate, others read*): write this provider's composite
  artifacts in the layouts of the corpus readme ("Zip Format (R5)", "CMS --
  artifacts_cms_v3.zip"), as `artifacts_certs_r5.zip` and
  `artifacts_cms_v3.zip` (each also unpacked) under `--outdir`: those on the
  LAMPS composite arc and, with oqsprovider loaded, composite FrodoKEM's
  prototype OIDs (`OUR_ARCS` in `test/pqc_corpus_common.py`).
  - certs: per signature a self-signed `_ta.der` and its `_priv.der`; per KEM
    an `_ee.der` issued by one of those composite trust anchors, at the ML-DSA
    level of the KEM's NIST category (`GEN_KEM_TA`: MLDSA65-ECDSA-P256 for
    ML-KEM-768 and FrodoKEM-976, MLDSA87-ECDSA-P384 for ML-KEM-1024 and
    FrodoKEM-1344), its `_priv.der`, `_ciphertext.bin` and `_ss.bin`. Every
    artifact in the zip is thus a composition this provider performs; the
    readme's ML-DSA issuer rule is written for plain ML-KEM.
  - cms: an ML-DSA-44 `ta.der`, `expected_plaintext.txt`, and per KEM an
    `_ee.der` signed by it, its own `_priv.der` (not the certs zip's key), and
    four messages: `_kemri_id-alg-hkdf-with-sha256`, `_kemri_ukm`,
    `_kemri_auth` and `_kemri_auth_id-alg-hkdf-with-sha256` (HKDF-SHA256,
    AES-256 key wrap; AES-256-CBC, AES-256-GCM for the AuthEnvelopedData).

  Every artifact is self-checked as written: each trust anchor verifies, each
  `_ee.der` passes `openssl verify` under its anchor, each ciphertext
  decapsulates to its `_ss.bin` and each message decrypts with its key. The
  two zips are what a submission puts under `providers/hybrid-provider/`,
  after which the corpus CI verifies *us*.
- **`all`** — both.
- **`peers`**: the per-kind peer lists (`SIG_PEERS`, `KEM_PEERS`, `CMS_PEERS`)
  are curated, so a mislabelled artifact in a kind a producer does not really
  publish cannot redden the gate. This mode keeps them current: it reads the
  zips of every `--producers` name and FAILs each producer that ships our OIDs
  in a kind whose list leaves it out, unless `PEERS_EXCLUDED` names it with a
  reason.

Beyond verifying the cert / decapsulating / decrypting, the tool also checks
**every shipped private-key form** (`_priv`, and ML-DSA/ML-KEM's `_seed` /
`_expandedkey` / `_both`): each must load, yield the artifact's public key
("consistent"), and — for signatures — sign a message that verifies under it.
This exercises the PKCS#8 decoder and signer the cert verify never touches; a
form that does not load is a SKIP (peers ship encodings the spec does not
define), a loadable form that fails is a FAIL for an OID we must read.

For a KEM, "consistent" also covers the KEM certificate (`…_ee.der`): every
private key form and the certificate carry the same public key. The certificate
also gets the corpus's `cert` row, defined by its signature alone ("a valid
signature, by the associated ML-DSA TA"), from a plain `openssl verify` under
the trust anchors shipped in the same zip: `Y` when it verifies, `N` when
OpenSSL reports the signature itself bad, and no row otherwise. When OpenSSL
finds no issuer, an anchor matching in only one of issuer name and key
identifier is tried on the signature alone: `Y` if its key verifies it (`-v`
names the anchor and what matched). "Otherwise" covers no anchors shipped, a key
no loaded provider decodes, and any other verify error, e.g. no shipped anchor
that issued the certificate, which says nothing about the signature. The check is informational: the
signature is the issuer's algorithm, not this provider's code.

Useful flags: `--providers "name[=/path] …"` (what to load), `--propquery` (pin a
contested algorithm to a provider), `--provider-param NAME:KEY=VAL`, `--csv PATH`
(flat per-OID coverage table), `--compat-csv DIR` / `--csv-consumer NAME` (write
the corpus's own `compatMatrices` submission CSVs, `<peer>_<consumer>.csv`; the
consumer defaults to `hybrid-provider`, the name of our corpus folder; each row
ends in `zip_sha256`, the SHA-256 of the peer zip it was verified on, which
the corpus requires and uses to drop results once the peer updates its zip;
rows
only for the OIDs this provider serves, each the result of a composition it
performs: a plain algorithm a component provider serves directly is that
provider's result, not ours; a missing row means the check did not apply, `N`
that it ran and failed; keys shipped as `_seed` / `_expandedkey` / `_both` get
no row, since only plain ML-DSA/ML-KEM have those forms, but are still
checked),
`-v/--verbose` (per-artifact trail behind the summary — each line ends in
`PASS (ours)`, `PASS (component: <provider>)` naming the component that served
it, `FAIL (...)`, `NONCONF (...)` with the broken rule,
`N (implemented here: ...)`, or
`skip (not served: ...)`), `--workdir` / `--keep`,
`--round` / `--cms-version`.

## Results

Representative run — every default peer, 0 failures:

- **`sig` — composite ML-DSA** (RFC 10073, OIDs
  `.37`–`.54`, 18 combos): **18/18 distinct OIDs** verified from all 15
  composite providers (`bc`, `cht`, `composite-crypto`, `composite-sigs-ref-impl`,
  `crypto4a`, `cryptonext`, `entrust`, `openssl-composite-preliminary-impl`,
  `safelogic`, `sanctum-secops-llc`, `seventhsense.ai`, …;
  `carl-redhound`/`entrust-pkihub`/`leancrypto`/`qubip-aurora` ship subsets).
- **`kem` — composite ML-KEM** (`draft-ietf-lamps-pq-composite-kem`, OIDs
  `.55`–`.66`, 12 combos): **12/12** decapsulated from each of six independent
  impls (`composite-kem-ref-impl`, `bc`, `cht`, `crypto4a`, `cryptonext`,
  `entrust`) — the full matrix incl. brainpool `.61`/`.64`.
- **`cms` — composite ML-KEM KEMRI** (RFC 9629, 3.6+, all recipient variants incl.
  authenticated and UKM): **12/12** OIDs decrypted from
  each of three independent impls (`composite-crypto`, `bc`, `cryptonext`).
- **`kem` + `cms` — composite FrodoKEM** (`draft-song-lamps-pq-composite-frodokem`,
  prototype OIDs `1.3.6.1.4.1.22554.5.12.1`–`.8`, with oqsprovider loaded):
  **8/8** decapsulated and all 32 KEMRI messages (8 OIDs × 4 recipient
  variants) decrypted from `composite-frodokem-ref-impl`, the drafts' Python
  reference implementation and so far the corpus's only producer of these
  OIDs (local run, 2026-12-13: OpenSSL 4.2.0-dev 84f4b459b4, oqsprovider main;
  weekly in CI with the pinned oqsprovider).

### Peer non-conformance

Full conformance of every peer is not something this project can achieve, and a
release does not wait for it. Every peer failure must be explained instead: as a
NONCONF naming the spec rule the peer's artifact breaks, or else it is a FAIL that
blocks (see [release-checklist.md](release-checklist.md)). Current findings:

- **carl-redhound, composite ML-DSA with ECDSA** (`.40`, `.45`, `.46`, `.49`,
  `.54`, round r5): the ECDSA public key in each trust anchor is a compressed
  point (leading byte `0x02`/`0x03`). RFC 10073 §4 requires it uncompressed
  ("The public key MUST be encoded as an uncompressed X9.62 …, including the
  leading byte 0x04"), as did every draft revision since `-08`, and our
  provider refuses any other form.
  The corpus's r5 compat matrices show the split among other consumers, as run
  against carl-redhound's March 2026 zip (whose five certificates were also
  compressed; the current zip is from 2026-10-31): entrust and cryptonext
  record all five as not verified, composite-crypto and
  openssl-composite-preliminary-impl as verified. Drafts `-05` to `-19` also
  listed "Compressed vs uncompressed EC point" as a source of size variation
  in their size-table appendix, a bullet older than the §4 MUST; RFC 10073
  Appendix A drops it, and its Table 6 gives every ECDSA public key the fixed,
  uncompressed length.

### Failures outside our OIDs

An `N` line is a failure in another provider's algorithm, so it never blocks a
release, but each one is triaged by hand: whether the artifact breaks a spec
rule, or the implementing provider is at fault. Known causes, by the rule
involved (a line whose cause is not listed here is new: triage it, then add it):

- **CMS AuthEnvelopedData with an ML-KEM key in a KeyTransRecipientInfo.**
  RFC 9629 conveys a KEM through `KEMRecipientInfo` (`ori`, `id-ori-kem`); a
  KEM cannot do key transport, so OpenSSL finds no matching recipient although
  the private key loads. The same producer's messages that use
  `KEMRecipientInfo` decrypt. Seen for ML-KEM-512/768/1024 (round cms v3).

Pure ML-DSA/ML-KEM/SLH-DSA artifacts from the same corpus come out as
**qualified** (served by the default provider), demonstrating the plain-PQ
components this provider composes with; loading another component provider
qualifies its algorithms the same way. Write direction: `generate` produces and
self-verifies **18 sig + 20 kem + 20 cms** (×4 messages) composite artifact
sets (the 8 composite FrodoKEM ones with oqsprovider loaded).

## Our submission

All of these sets, made with release 0.1.0, and our results for the other producers
were submitted in
[pqc-certificates#381](https://github.com/IETF-Hackathon/pqc-certificates/pull/381)
(corpus `ac57d88`, January 2027). Read there by the corpus CI, without a failure:

| Verifier | Algorithms read |
|---|---|
| composite reference implementations | 18 composite ML-DSA, 12 composite ML-KEM |
| Bouncy Castle | 18 composite ML-DSA |
| pittv3 | 15 composite ML-DSA |
| qubip-aurora | 2 composite ML-DSA |

The corpus CI has no verifier for the composite FrodoKEM certificates or for
composite KEMs in CMS; for those it checks only the files' structure.

## Weekly drift guard

[`scripts/check-pqc-certs-drift.sh`](../scripts/check-pqc-certs-drift.sh)
(`.github/workflows/pqc-certs-interop.yml`, weekly) drives the tool's `generate`
(for the composite OIDs our encoder emits) and `--strict verify`, then diffs our
OIDs against the corpus's canonical `docs/oid_mapping.md`, flags a newer
artifact round, and runs `peers` over every producer in the corpus. It exits 0 in sync, 1 on drift (opens a tracking issue), 2 on a
tooling error. Run it locally with the same `OPENSSL_BIN` / `OPENSSL_LIBPATH` /
`MODULE_DIR` the tool takes.

Beyond this static corpus, the CMS KEMRI wire format is also checked **live, both
ways** against the independent
[kemri_toy](https://github.com/carl-wallace/kemri_toy) implementation by
[`test/pqc_kem_cms_interop.sh`](../test/pqc_kem_cms_interop.sh).
