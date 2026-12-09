# hybrid-provider

An external OpenSSL 3.x provider implementing **hybrid post-quantum KEM** and
**hybrid post-quantum signature** algorithms using only the public EVP API.

> ⚠️ **AI-generated — not for production use.** This provider was written by an
> AI coding assistant. Like
> [oqsprovider](https://github.com/open-quantum-safe/oqs-provider), it is a
> vehicle for experimentation, prototyping and interoperability research — it has
> **not** been developed, reviewed or audited to the standard required for
> productive use, and must not be relied upon to protect sensitive data.
> AI-assisted contributions are explicitly welcome, and the code is produced in
> close collaboration between its human maintainer and an AI assistant, with every
> change human-reviewed before merging (development review, not a security audit);
> see [CONTRIBUTING.md](CONTRIBUTING.md#ai-contributions).

## Motivation

Post-quantum algorithms like ML-KEM and ML-DSA are standardized, but the
transition demands hybrid constructions that combine classical and PQ
algorithms for defense-in-depth. This provider implements such hybrids as a
drop-in OpenSSL provider, composing sub-algorithms from *any* installed
provider (default,
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider), etc.) without
relying on internal OpenSSL headers.

## Supported Algorithms

**Algorithms served:** 55 hybrid KEMs + 30 hybrid signatures = 85 hybrid algorithms; with `-DHYBRID_COMPOSITE`, 31 composite signatures + 21 composite KEMs = 52 more, for 137 total. (This line is checked against the tables by `hybrid_count_test`; update it whenever a row is added.)

**Below OpenSSL 3.5:** the algorithms whose private key is a seed are withdrawn (no seed API): 3 hybrid KEMs (X-Wing and the two ML-KEM framework instances) and the standardized composite tiers. That leaves 82 hybrids and the *experimental* composites, 13 signatures + 9 KEMs, for 104 in total. (Also checked by `hybrid_count_test`.)

**Usable in TLS:** 48 of the 55 hybrid KEMs have a TLS group code point (also checked by `hybrid_count_test`); the rest (X-Wing and the research-only rows) are KEM-API only, as are all composite KEMs. How many groups a given installation actually offers is lower and decided at run time: groups the OpenSSL default provider already serves are left to it (cede-to-default), and a group is offered only if every component is available, which depends on the loaded component providers and the OpenSSL version (e.g. `curveSM2MLKEM768` needs OpenSSL 4.0+).

The full inventory is table-driven (`HYBRID_KEM_LIST` / `HYBRID_SIG_LIST` in
`hybrid_prov.h`, `COMPOSITE_SIG_LIST` in `composite_sig_prov.h`, `COMPOSITE_KEM_LIST`
in `composite_kem_prov.h`) — those tables are the single source of truth. Names, OIDs and TLS code points match their origins:
the MLX hybrids follow the OpenSSL default provider, and every OQS-legacy hybrid
follows [oqsprovider](https://github.com/open-quantum-safe/oqs-provider)
byte-for-byte (verified by the interop tests).

A hybrid is only usable when *both* components resolve: ML-KEM/ML-DSA from the
default provider (OpenSSL 3.5+) or
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) (3.4.x), and the
research bases (FrodoKEM, eFrodoKEM, BIKE, HQC, Falcon, MAYO, UOV, SNOVA, MQOM2)
from [oqsprovider](https://github.com/open-quantum-safe/oqs-provider) only.

### Hybrid KEMs

#### MLX

**Byte-compatible with OpenSSL's built-in MLX KEM**
([RFC 10024](STANDARDS.md#references), formerly [draft-ietf-tls-ecdhe-mlkem](STANDARDS.md#references)), interoperable with the default
provider. [RFC 10024](STANDARDS.md#references) defines the first three; `X448MLKEM1024` is an OpenSSL
default-provider extension (not in the RFC, no TLS code point); `curveSM2MLKEM768`
is a default-provider group added in OpenSSL 4.0 ([RFC 8998](STANDARDS.md#references) SM2 curve), served here
only where the default provider supplies the `curveSM2` component (OpenSSL 4.0+,
non-FIPS):

| Algorithm | Components |
|---|---|
| `X25519MLKEM768` | X25519 + ML-KEM-768 |
| `X448MLKEM1024` | X448 + ML-KEM-1024 |
| `SecP256r1MLKEM768` | ECDH P-256 + ML-KEM-768 |
| `SecP384r1MLKEM1024` | ECDH P-384 + ML-KEM-1024 |
| `curveSM2MLKEM768` | SM2 curve + ML-KEM-768 (OpenSSL 4.0+) |

Whatever the OpenSSL default provider already serves, this provider **cedes to
it by default**: on load it detects every algorithm the default provider
provides in the same library context — by name, TLS code point or OID — and
withdraws its own copies, so it only adds what the default provider lacks. That
is identifier-based rather than a fixed list, so it covers what the default
provider serves today (the standardized hybrid KEM groups above) and whatever it
may add later (e.g. native composite signatures). Ceding is switchable off
(`cede-to-default = no` / `HYBRID_CEDE_TO_DEFAULT=0`) to run both implementations
under the same identifiers for interoperability — see [USAGE.md](USAGE.md).

#### OQS-legacy hybrids

[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) naming/wire
format. ML-KEM variants compose from the default provider or
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider);
FrodoKEM/eFrodoKEM/BIKE/HQC need
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider):

| Family | Algorithms |
|---|---|
| ML-KEM | `x25519_mlkem512`, `SecP256r1MLKEM512`, `bp256_mlkem512`, `p384_mlkem768`, `x448_mlkem768`, `bp384_mlkem768`, `p521_mlkem1024`, `bp512_mlkem1024` |
| FrodoKEM | `p256_frodo640aes`, `x25519_frodo640aes`, `p256_frodo640shake`, `x25519_frodo640shake`, `p384_frodo976aes`, `x448_frodo976aes`, `p384_frodo976shake`, `x448_frodo976shake`, `p521_frodo1344aes`, `p521_frodo1344shake` |
| eFrodoKEM | `p256_efrodo640aes`, `x25519_efrodo640aes`, `p256_efrodo640shake`, `x25519_efrodo640shake`, `p384_efrodo976aes`, `x448_efrodo976aes`, `p384_efrodo976shake`, `x448_efrodo976shake`, `p521_efrodo1344aes`, `p521_efrodo1344shake` |
| BIKE | `p256_bikel1`, `x25519_bikel1`, `p384_bikel3`, `x448_bikel3`, `p521_bikel5` |
| HQC | `p256_hqc1`, `x25519_hqc1`, `p384_hqc3`, `x448_hqc3`, `p521_hqc5` |

#### X-Wing

[`draft-connolly-cfrg-xwing-kem`](STANDARDS.md#references) — the one **strongly-binding**
combiner: X25519 + ML-KEM-768 with `ss = SHA3-256(ss_M || ss_X || ct_X || pk_X ||
label)`, folding the X25519 ciphertext and public key into the KDF rather than
concatenating the component secrets. Same primitives as `X25519MLKEM768` but a
distinct KEM with its own OID and **no** TLS code point (KEM API only). Verified
against the draft's reference vectors (`xwing_kat_test`). See
[STANDARDS.md §2.5](STANDARDS.md).

| Algorithm | Components |
|---|---|
| `X-Wing` | X25519 + ML-KEM-768 (SHA3-256 strongly-binding combiner) |

X-Wing is the instance MLKEM768-X25519 of the CFRG hybrid KEM framework
([`draft-irtf-cfrg-hybrid-kems`](STANDARDS.md#references): C2PRI combiner,
SHAKE-256 expands the 32-byte seed that is the private key).

#### Experimental CFRG hybrid KEMs

The framework is implemented per table row (a label and a seed form), and two
instances no draft defines are offered for experimentation. They are **not**
standardized: operation-only, no TLS code point, no OID, no test vectors,
private keys as seeds only (OpenSSL 3.5+). Each has a combiner label of its own,
unregistered, so prefixed `hybrid-provider/`. See
[STANDARDS.md §3.5](STANDARDS.md).

| Algorithm | Components | Label |
|---|---|---|
| `mlkem1024_x25519_cfrgxwing` | ML-KEM-1024 + X25519 | `hybrid-provider/MLKEM1024-X25519` |
| `mlkem1024_x448_cfrgxwing` | ML-KEM-1024 + X448 | `hybrid-provider/MLKEM1024-X448` |

Two more rows use the same combiner but are not framework instances yet: they
still feed X-Wing's label into it and have no seed form
([#211](https://github.com/baentsch/hybrid-provider/issues/211)):

| Algorithm | Components |
|---|---|
| `xwing_p256_mlkem768` | ECDH P-256 + ML-KEM-768 (to be replaced by MLKEM768-P256) |
| `hqc3_mlkem768_expxwing` | ML-KEM-768 + HQC-3 — **PQ/PQ**, both post-quantum (needs oqsprovider) |

The last row is **PQ/PQ** ([RFC 9794](STANDARDS.md#references) terminology: both components post-quantum),
the first hybrid here with a native KEM in *both* slots rather than a classical
key exchange + PQ KEM. No PQ/PQ KEM is standardized anywhere — Chempat and
[`draft-irtf-cfrg-hybrid-kems`](STANDARDS.md#references) are both PQ/T — so it is operation-only with no
interop peer and no KAT; it exercises the component-agnostic combiner over two
post-quantum KEMs. See [STANDARDS.md §3.4](STANDARDS.md). It is **parked**
([#211](https://github.com/baentsch/hybrid-provider/issues/211)): without a seed
form it has no binding guarantee, since the combiner leaves out HQC's ciphertext
and public key.

Adding another is two central lines — a row in `HYBRID_KEM_LIST` and an entry in
`hybrid_kem_cfrg[]` (its label, and the group's seed length for a seed form) —
with no combiner-code change (see
[CONTRIBUTING.md](CONTRIBUTING.md)).

#### HQC-KEM groups

[`draft-preussmattsson-tls-hqckem`](STANDARDS.md#references) — six of the draft's
hybrids: four **2-component** (two PQ/T = HQC + ECDHE, two PQ/PQ = HQC + ML-KEM)
and two **3-component** PQ/PQ/T (HQC + ML-KEM + ECDHE). The combiner is [RFC 9954](STANDARDS.md#references)
fixed-length concatenation in name order (HQC first), which is our default concat
combiner — the 3-component groups exercise the 2→N-component generalization
(issue #135). HQC resolves from
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider); the ML-KEM half
from the default provider (3.5+) or oqsprovider. The draft is an individual
submission with its own code points still TBD, so the provider assigns
**private-use** TLS code points (`0xfe40…0xfe45`, RFC 8446 §11 range) to let the
groups be exercised in real TLS 1.3 handshakes (`hybrid_tls_test` self-handshake) —
provisional and local-only, to be replaced by the IANA-assigned values when the
draft advances. No OID (not key-file serializable). Standalone HQC is out of scope
here.

| Algorithm | Components |
|---|---|
| `HQCKEM192X25519` | HQC-192 + X25519 — **PQ/T** (needs oqsprovider) |
| `HQCKEM256X448` | HQC-256 + X448 — **PQ/T** (needs oqsprovider) |
| `HQCKEM192MLKEM768` | HQC-192 + ML-KEM-768 — **PQ/PQ** (needs oqsprovider) |
| `HQCKEM256MLKEM1024` | HQC-256 + ML-KEM-1024 — **PQ/PQ** (needs oqsprovider) |
| `HQCKEM192MLKEM768X25519` | HQC-192 + ML-KEM-768 + X25519 — **PQ/PQ/T**, 3-component (needs oqsprovider) |
| `HQCKEM256MLKEM1024X448` | HQC-256 + ML-KEM-1024 + X448 — **PQ/PQ/T**, 3-component (needs oqsprovider) |

### Hybrid Signatures

Two independent signatures over the same message, concatenated behind a
`uint32` length prefix on the first component (`uint32(len1) || sig1 || sig2`);
wire format matches
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider). The sign/verify
path is **slot-symmetric**: each component is handled by its own kind — a
digest-taking classical half (ECDSA on the named curve, or RSA-3072, signing an
externally-applied digest) or an md-less half (any PQ/EdDSA, signing the message
directly) — so either slot may be digest-taking or md-less. Construction is
slot-symmetric too: each slot carries its own curve (`alg1_group`/`alg2_group`),
so a classical **EC** half may occupy either slot, while RSA or any PQ algorithm
is groupless. The
oqsprovider-convention families below are classical-first; the ML-DSA hybrids
compose from the default provider or
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider), the research
families need [oqsprovider](https://github.com/open-quantum-safe/oqs-provider).

| Family | Algorithms |
|---|---|
| ML-DSA | `p256_mldsa44`, `rsa3072_mldsa44`, `p384_mldsa65`, `p521_mldsa87` |
| Falcon | `p256_falcon512`, `rsa3072_falcon512`, `p521_falcon1024` |
| Falcon-padded | `p256_falconpadded512`, `rsa3072_falconpadded512`, `p521_falconpadded1024` |
| MAYO | `p256_mayo1`, `p256_mayo2`, `p384_mayo3`, `p521_mayo5` |
| UOV | `p256_OV_Is_pkc`, `p256_OV_Ip_pkc`, `p256_OV_Is_pkc_skc`, `p256_OV_Ip_pkc_skc` |
| SNOVA | `p256_snova2454`, `p256_snova2454esk`, `p256_snova37172`, `p384_snova2455`, `p521_snova2965` |
| MQOM2 | `p256_mqom2cat1gf16fastr5`, `p384_mqom2cat3gf16fastr5`, `p521_mqom2cat5gf16fastr5` |

#### PQ/PQ and PQ-first

Four further rows have no oqsprovider counterpart. Three
are **PQ/PQ** ([RFC 9794](STANDARDS.md#references) terminology: both components post-quantum), the signature
analogue of `hqc3_mlkem768_expxwing` above — md-less in *both* slots rather than
classical + PQ; the fourth puts a classical **EC** half in slot 2 (PQ-first, the
mirror of the standardized classical-first order):

| Algorithm | Components |
|---|---|
| `mldsa65_falcon1024` | ML-DSA-65 + Falcon-1024 (needs oqsprovider) |
| `mldsa44_mayo1` | ML-DSA-44 + MAYO-1 (needs oqsprovider) |
| `falcon512_mayo1` | Falcon-512 + MAYO-1 (needs oqsprovider) |
| `mldsa65_p256` | ML-DSA-65 + P-256 (EC in slot 2) |

No PQ/PQ concatenation signature is standardized ([RFC 9955](STANDARDS.md#references) gives only the
taxonomy) and none of these four has an interop peer, so they carry **private-use
identifiers** — an OID in this provider's `1.3.9999.99.*` arc and a TLS
SignatureScheme in the private-use range (`0xFFE5..`) — which make them
serializable (X.509/PKCS8/CMS) and TLS-negotiable **within this provider only**
(no cross-provider interop). The advertised TLS security bits take the *min* of
the two components' NIST categories: a PQ/PQ pair guards against one scheme being
broken, so the honest floor is the weaker survivor. They exercise the
slot-symmetric path over two post-quantum signatures, including a variable-length
component 1 (`falcon512_mayo1`). The generic runtime-declared form of arbitrary
PQ/PQ pairs arrives with #112; see [STANDARDS.md §3.4](STANDARDS.md).

### Composite signatures (LAMPS) — optional, `-DHYBRID_COMPOSITE`

An implementation of composite ML-DSA
([RFC 10073](STANDARDS.md#references)), built as a **capability of this provider**
(not a separate module) when configured with `-DHYBRID_COMPOSITE=ON`. Unlike the
concatenation hybrids above, composite uses the draft's message-representative
construction (`M' = prefix || label || len(ctx) || ctx || PH(M)`) and raw-concat
serialization, and is validated against the draft's reference test vectors
(`composite_sig_kat_test`).

The **full [RFC 10073](STANDARDS.md#references) standardized matrix** (18 combos, OIDs `1.3.6.1.5.5.7.6.37`
… `.54`) is implemented and each combo is verified against the draft's reference
test vectors:

| Tier | Algorithms |
|---|---|
| ML-DSA-44 | `mldsa44_rsa2048_pss`, `mldsa44_rsa2048_pkcs15`, `mldsa44_ed25519`, `mldsa44_ecdsa_p256` |
| ML-DSA-65 | `mldsa65_rsa3072_pss`, `mldsa65_rsa3072_pkcs15`, `mldsa65_rsa4096_pss`, `mldsa65_rsa4096_pkcs15`, `mldsa65_ecdsa_p256`, `mldsa65_ecdsa_p384`, `mldsa65_ecdsa_bp256`, `mldsa65_ed25519` |
| ML-DSA-87 | `mldsa87_ecdsa_p384`, `mldsa87_ecdsa_bp384`, `mldsa87_ed448`, `mldsa87_rsa3072_pss`, `mldsa87_rsa4096_pss`, `mldsa87_ecdsa_p521` |
| Experimental (other PQ) | `exp_falconpadded512_ecdsa_p256`, `exp_falconpadded1024_ecdsa_p521`, `exp_mayo2_ecdsa_p256`, `exp_mayo3_ecdsa_p384`, `exp_mayo5_ecdsa_p521`, `exp_cross128bal_ecdsa_p256`, `exp_ovIspkc_ecdsa_p256`, `exp_snova2454_ecdsa_p256`, `exp_snova2455_ecdsa_p384`, `exp_snova2965_ecdsa_p521`, `exp_mqom2cat1_ecdsa_p256`, `exp_mqom2cat3_ecdsa_p384`, `exp_mqom2cat5_ecdsa_p521` |

Traditional components span RSA-2048/3072/4096 (both PSS and PKCS#1 v1.5), ECDSA
on P-256/P-384/P-521 and brainpoolP256r1/P384r1, and Ed25519/Ed448.

The **experimental tier** pairs one OQS signature per NIST level (where a
parameter set exists) from each family — Falcon (padded, so the signature is
fixed-length), MAYO, CROSS, UOV, SNOVA and MQOM2 — with a level-matched ECDSA
half (L1→P-256, L3→P-384, L5→P-521). These are **not** standardized: they carry
non-normative labels and OIDs in the private arc OQS uses for its own hybrids
(`1.3.9999.99.*`), and interoperate only with this provider (oqsprovider supplies
the PQ components but does not itself implement composites). Because they
serialize the raw PQ private key rather than a seed, they need no 3.5 seed API and
run from the oqsprovider floor (OpenSSL 3.2+) — unlike the standardized tiers,
which require 3.5. Their component sizes and cert-gen/verify costs are reported by
the `composite_sig_bench` benchmark (see [TESTING.md](TESTING.md)).

### Composite ML-KEM (LAMPS) — optional, `-DHYBRID_COMPOSITE`

An implementation of composite ML-KEM
([draft-ietf-lamps-pq-composite-kem](STANDARDS.md#references)), built into the same `hybrid.so` under the
same `-DHYBRID_COMPOSITE` flag. The KEM combiner is a single fixed KDF —
`ss = SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)` — with raw-concat
serialization (`mlkemPK || tradPK`, `mlkemSeed || tradSK`, `mlkemCT || tradCT`).

The **full [draft-ietf-lamps-pq-composite-kem-23](STANDARDS.md#references)
standardized matrix** (12 combos, OIDs `1.3.6.1.5.5.7.6.55`
… `.66`) is implemented, verified against the draft's reference test vectors
(`composite_kem_kat_test`) and interop-tested end-to-end against the LAMPS
composite-KEM reference implementation (see
[docs/pqc-corpus-interop.md](docs/pqc-corpus-interop.md)):

| ML-KEM level | Algorithms |
|---|---|
| ML-KEM-768 | `mlkem768_rsa2048`, `mlkem768_rsa3072`, `mlkem768_rsa4096`, `mlkem768_x25519`, `mlkem768_p256`, `mlkem768_p384`, `mlkem768_bp256` |
| ML-KEM-1024 | `mlkem1024_rsa3072`, `mlkem1024_p384`, `mlkem1024_bp384`, `mlkem1024_x448`, `mlkem1024_p521` |

Traditional components are RSA-OAEP-2048/3072/4096 (SHA-256), ECDH on
P-256/P-384/P-521 and brainpoolP256r1/P384r1, and X25519/X448.

The **experimental tier** pairs one OQS KEM per NIST level from each research
family — FrodoKEM, BIKE and HQC — with a level-matched ECDH half (L1→P-256,
L3→P-384, L5→P-521), the KEM analogue of the experimental composite-signature
tier:

| Family | Algorithms |
|---|---|
| Experimental (other PQ) | `exp_frodo640aes_p256`, `exp_frodo976aes_p384`, `exp_frodo1344aes_p521`, `exp_bikel1_p256`, `exp_bikel3_p384`, `exp_bikel5_p521`, `exp_hqc1_p256`, `exp_hqc3_p384`, `exp_hqc5_p521` |

Like the experimental signatures, these are **not** standardized: non-normative
labels and OIDs in the private `1.3.9999.99.*` arc, interoperable only with this
provider. Because they serialize the raw PQ private key (no seed), they run from
the oqsprovider floor (OpenSSL 3.2+), unlike the standardized ML-KEM tier (3.5+).
The combiner queries each component's shared-secret length rather than assuming
ML-KEM's 32 bytes, so families with a different SS length (e.g. HQC's 64) work.

## Key Principles

- **EVP-only** — all cryptographic operations delegate to sub-algorithms via
  the public EVP API. No internal OpenSSL headers are used.
- **Provider-agnostic composition** — sub-algorithms can come from any provider.
- **Interoperability** — verified, as applicable, against the OpenSSL default
  provider's hybrid KEMs, every hybrid KEM and signature supported by
  [oqsprovider](https://github.com/open-quantum-safe/oqs-provider), the
  composite RFC 10073 signature and draft-ietf-lamps-pq-composite-kem-23 ML-KEM
  known-answer tests (KATs), and the LAMPS composite-KEM reference
  implementation.

## Prerequisites

- OpenSSL **3.0+**. The provider itself uses only 3.0-era EVP; the *effective*
  floor is set by where each component comes from:
  - **Hybrid KEMs** — OpenSSL **3.0+** (the EVP KEM API is 3.0). The PQ half
    (ML-KEM, FrodoKEM, …) resolves from
    [oqsprovider](https://github.com/open-quantum-safe/oqs-provider) on 3.0–3.4,
    or from the default provider natively on 3.5+ (ML-KEM landed in 3.5.0).
  - **Hybrid signatures** — OpenSSL **3.2+** (the oqsprovider hybrid-signature
    floor); the PQ half resolves as above (ML-DSA natively from 3.5+).
  - **Composite signatures** and any use of the **default provider's native
    ML-KEM/ML-DSA** — OpenSSL **3.5+** only (composite needs the 3.5 ML-DSA seed
    API; native ML-KEM/ML-DSA did not exist before 3.5.0).
- CMake 3.16+
- C11 compiler
- 64-bit Linux. CI builds and tests on x86_64 Linux only. Other platforms,
  including 32-bit builds, are not tested and are supported on a best-effort
  basis: a 32-bit CI leg will be added if the community asks for it
  ([issue #51](https://github.com/baentsch/hybrid-provider/issues/51)).

## Build

```sh
mkdir build && cd build
cmake .. -DOPENSSL_ROOT_DIR=/path/to/openssl
make
```

This produces `hybrid.so` in the build directory.

### Build options

| Option | Default | Effect |
|--------|---------|--------|
| `HYBRID_KEM_ENCODERS` | `OFF` | Build encoders/decoders for hybrid **KEM** key files (SPKI + PKCS8) |
| `HYBRID_COMPOSITE` | `ON` | Build the composite (LAMPS) ML-DSA signature **and** ML-KEM families into the provider (needs OpenSSL 3.5+; auto-disabled below) |

`HYBRID_COMPOSITE` compiles the composite signature and ML-KEM families (see
[above](#composite-signatures-lamps--optional--dhybrid_composite)) into the same
`hybrid.so` — there is no separate composite module. It is **on by default**:
carrying pre-standardization algorithms is the point of this provider, so the
composite families ship by default (adding the composite keymgmt, signer, KEM,
encoders/decoders and TLS-SIGALG capability, plus the `composite_*` tests) and are
expected to be turned off once OpenSSL's default provider offers native composite
algorithms. Configure with `-DHYBRID_COMPOSITE=OFF` to exclude them. It requires
OpenSSL 3.5+ (for the ML-DSA/ML-KEM seed APIs); on OpenSSL 3.4.x the build
auto-disables it regardless of this flag.

`HYBRID_KEM_ENCODERS` mirrors
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider)'s
`OQS_KEM_ENCODERS` option, and off for the same reasons: KEM keys are usually
ephemeral, and only the hybrid KEMs that
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) assigns an OID
are key-file encodable (`SecP256r1MLKEM512`, `x25519_mlkem512`; `SecP384r1MLKEM1024`
on OpenSSL < 3.5). The MLX KEMs the default provider implements are TLS groups
with no key-file encoders on either side, so they are not serializable as key
files. X-Wing is the exception either way: its key files are the ones its draft
defines, so they are always built. Signature key files (needed for certificates) are always built. When
enabled, `hybrid_kem_encode_test` round-trips KEM SPKI/PKCS8 key files against
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) (built with
`OQS_KEM_ENCODERS=ON`); in the default build that part skips, saying so. CI
tests the encoders in a separate build (see [TESTING.md](TESTING.md)).

Once built, verify with `ctest` from the `build` directory. See
[TESTING.md](TESTING.md) for the full suite. All currently supported algorithms
and their test coverage are documented in [test/TESTING.md](test/TESTING.md).

## Documentation

| Document | Contents |
|---|---|
| [USAGE.md](USAGE.md) | Loading the provider, calling the algorithms, mixing components across providers, and `openssl.cnf` configuration |
| [TESTING.md](TESTING.md) | Test suite, cross-provider interop matrix, CLI harness, benchmark |
| [test/TESTING.md](test/TESTING.md) | Supported algorithms and their per-test coverage (which tests run, pass or skip each, and why) |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Code conventions, project layout, how to add a hybrid, coverage invariants |
| [design.md](design.md) | Full architecture and design decisions |
| [KEYS.md](KEYS.md) | Key formats and lifecycle of every key type: generation, use, import/export, key files, certificates (with diagrams) |
| [integrations/curl-nginx-3alg/](integrations/curl-nginx-3alg/README.md) | Downstream Docker demo, config-only: curl↔nginx TLS 1.3 showing hybrid-provider as an on-the-wire drop-in for oqsprovider's own hybrids (four-pairing interop check), plus one hybrid KEM composed from three providers (X25519+ML-KEM-768+HQC-192 from default+wolfProvider+oqsprovider) |
| [STANDARDS.md](STANDARDS.md) | Standards & standards-proposals catalogue by provenance: ceded, standard/draft-backed, convention-only, future work |
| [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Expected conduct (follows the spirit of the OpenSSL Code of Conduct) |
| [SECURITY.md](SECURITY.md) | Security status and how to report issues (experimental; no embargo or CVE process) |

## License

Apache-2.0 — see [LICENSE.md](LICENSE.md).
