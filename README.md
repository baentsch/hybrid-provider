# hybrid-provider

An external OpenSSL provider that serves **hybrid and composite post-quantum
KEMs and signatures** by combining algorithms from whichever providers are
loaded (OpenSSL's default provider, [oqsprovider][oqs], or others), using only
the public EVP API.

> ⚠️ **Experimental and AI-generated; not for production use.** Every change is
> reviewed by a human maintainer, and the code has had an internal security
> review ([#178](https://github.com/baentsch/hybrid-provider/issues/178)) and is
> tested under sanitizers and fuzzing, but it has not been independently
> audited. See [SECURITY.md](SECURITY.md) and
> [CONTRIBUTING.md](CONTRIBUTING.md#ai-contributions).

## Highlights

- **Interchangeable on the wire with OpenSSL and oqsprovider.** The `MLX` KEMs
  (`X25519MLKEM768`, …) match OpenSSL's built-in hybrids byte for byte. Every
  hybrid KEM and signature [oqsprovider][oqs] serves has the same name, OID,
  TLS code point and wire format here. A [curl ↔ nginx demo](integrations/curl-nginx-3alg/README.md)
  swaps one for the other with a config change.
- **Any component from any provider.** Each half of a hybrid is fetched through
  EVP, so ML-KEM can come from OpenSSL and HQC from oqsprovider. `openssl.cnf`
  can choose the provider for each component, and a KEM can have more than two
  components (the [3-provider demo](integrations/curl-nginx-3alg/THREE-PROVIDERS.md)
  composes X25519 + ML-KEM-768 + HQC-192 from three providers). A component
  can also come from a PKCS#11 token (an HSM, a smart card, a soft token)
  through pkcs11-provider, its private key staying on the token; tested with
  two soft tokens, Kryoptic and NSS softokn
  ([USAGE.md](USAGE.md#components-from-a-pkcs11-token), with the limits).
- **Standards checked against outside sources.** Composite ML-DSA (RFC 10073)
  and composite ML-KEM are implemented for every standardized combination,
  checked against the specifications' test vectors and the multi-vendor
  [IETF Hackathon certificate corpus](docs/pqc-corpus-interop.md). X-Wing is
  checked against its draft's vectors and, weekly, against BoringSSL.
- **Makes way for OpenSSL.** Anything the default provider already serves is
  withdrawn at load time, so loading this provider never takes over an
  algorithm OpenSSL already serves itself.
- **Room for experiments.** PQ/PQ hybrids (two post-quantum algorithms, no
  classical half), 3-component TLS groups and experimental composites cover
  combinations no standard defines yet. They carry private-use identifiers and
  are labelled as experimental throughout.
- **OpenSSL 3.0 to master.** CI runs every push on one release older than 3.5
  and one current release, and the full set of OpenSSL versions weekly.

## Quick start

```sh
mkdir build && cd build
cmake .. -DOPENSSL_ROOT_DIR=/path/to/openssl && make
export OPENSSL_MODULES=$PWD          # where the `hybrid` module was built
P="-provider default -provider hybrid"

openssl list $P -kem-algorithms                     # hybrids show as "@ hybrid"
openssl req $P -x509 -newkey p256_mldsa44 -subj /CN=demo -noenc \
    -keyout key.pem -out cert.pem                   # hybrid-signature certificate
openssl s_server $P -cert cert.pem -key key.pem -groups p384_mlkem768 -www &
openssl s_client $P -groups p384_mlkem768 -CAfile cert.pem -connect localhost:4433
```

These commands work as written on OpenSSL 3.5+, whose default provider includes
ML-KEM and ML-DSA. On older versions, also load `-provider oqsprovider`.
[USAGE.md](USAGE.md) covers the C API, choosing which provider serves each
component, and `openssl.cnf` configuration.

## Supported algorithms

<!-- The three bold-prefixed lines below are parsed by hybrid_count_test:
     keep each line's numbers in order and add no other digits before them. -->
**Algorithms served:** 57 hybrid KEMs + 46 hybrid signatures = 103 hybrid algorithms; with `-DHYBRID_COMPOSITE`, 31 composite signatures + 29 composite KEMs = 60 more, for 163 total.

**Usable in TLS:** 50 of the 57 hybrid KEMs have a TLS group code point; the rest, and all composite KEMs, are KEM-API only. A given installation offers fewer: a group is offered only if every component is available, and groups the default provider already serves are left to it, as, when configured, are those of other named providers (`cede-to-providers`).

**Below OpenSSL 3.5:** 5 seed-keyed hybrid KEMs and the standardized composites are withdrawn, leaving 98 hybrids plus the experimental and prototype composites (13 signatures + 17 KEMs), 128 in total.

| Family | Specification ([STANDARDS.md](STANDARDS.md)) | Checked against | OpenSSL |
|---|---|---|---|
| [MLX hybrid KEMs](#mlx-hybrid-kems) | RFC 10024 (`X25519MLKEM768`, …); draft-preussmattsson-tls-mlkem1024-x448 (`MLKEM1024X448`) | default provider (cross encaps/decaps, key bytes) | 3.0+ |
| [OQS-legacy hybrid KEMs](#oqs-legacy-hybrid-kems) | oqsprovider convention; mlkem512 groups: draft-rosomakho-tls-ecdhe-mlkem512 | oqsprovider | 3.0+ |
| [X-Wing and CFRG hybrid KEMs](#x-wing-and-cfrg-hybrid-kems) | draft-connolly-cfrg-xwing-kem, draft-irtf-cfrg-hybrid-kems | draft vectors; BoringSSL (X-Wing) | 3.5+ |
| [SecP384r1MLKEM768](#secp384r1mlkem768) | draft-stein-tls-secp384r1-mlkem768 | same KEM as `p384_mlkem768`, which is checked against oqsprovider | 3.0+ |
| [HQC-KEM groups](#hqc-kem-groups) | draft-preussmattsson-tls-hqckem | this provider only | 3.0+ |
| [Hybrid signatures](#hybrid-signatures) | oqsprovider convention | oqsprovider | 3.2+ |
| [PQ/PQ and PQ-first signatures](#pqpq-and-pq-first-signatures) | none (private-use identifiers) | this provider only | 3.2+ |
| [Composite ML-DSA](#composite-signatures-lamps) | RFC 10073 | test vectors; IETF Hackathon corpus | 3.5+ |
| [Composite ML-KEM](#composite-ml-kem-lamps) | draft-ietf-lamps-pq-composite-kem | draft test vectors; LAMPS reference implementation; corpus | 3.5+ |
| [Composite FrodoKEM](#composite-frodokem) | draft-song-lamps-pq-composite-frodokem (prototype OIDs) | draft test vectors; its reference implementation (corpus) | 3.2+ |
| Experimental composites (sig + KEM) | none (private-use identifiers) | this provider only | 3.2+ |

The tables in the source are the single source of truth for every name, OID and
TLS code point (`HYBRID_KEM_LIST` / `HYBRID_SIG_LIST` in `hybrid_prov.h`,
`COMPOSITE_SIG_LIST` / `COMPOSITE_KEM_LIST` in `composite_{sig,kem}_prov.h`).
[STANDARDS.md](STANDARDS.md) groups the same rows by where they come from, and
[KEYS.md](KEYS.md) gives their key formats.

### MLX hybrid KEMs

Byte-compatible with OpenSSL's built-in MLX KEMs. RFC 10024 defines the first
three; `MLKEM1024X448` is registered separately, and OpenSSL before 4.2 serves
it as `X448MLKEM1024`, without a TLS code point. `curveSM2MLKEM768` (OpenSSL
4.0+, non-FIPS) is served only where the default provider supplies the
`curveSM2` component. Where the default provider serves one of these KEMs itself
(3.5+; `MLKEM1024X448` from 4.2), this provider defers to it (switchable, see
[USAGE.md](USAGE.md#ceding-to-the-default-provider-cede-to-default)).

| Algorithm | Components |
|---|---|
| `X25519MLKEM768` | X25519 + ML-KEM-768 |
| `SecP256r1MLKEM768` | ECDH P-256 + ML-KEM-768 |
| `SecP384r1MLKEM1024` | ECDH P-384 + ML-KEM-1024 |
| `MLKEM1024X448` | ML-KEM-1024 + X448 |
| `curveSM2MLKEM768` | SM2 curve + ML-KEM-768 |

### OQS-legacy hybrid KEMs

[oqsprovider][oqs] names and wire format. ML-KEM comes from the default provider
(3.5+) or oqsprovider; FrodoKEM, eFrodoKEM, BIKE and HQC come from oqsprovider.

oqsprovider serves these hybrids too. If both are loaded in the same
application, set `cede-to-providers = oqsprovider`: each shared name then has one
implementation, oqsprovider's, and this provider adds only what it lacks (see
[USAGE.md](USAGE.md#ceding-to-other-providers-cede-to-providers)).

<details><summary>Algorithms</summary>

| Family | Algorithms |
|---|---|
| ML-KEM | `x25519_mlkem512`, `SecP256r1MLKEM512`, `bp256_mlkem512`, `p384_mlkem768`, `x448_mlkem768`, `bp384_mlkem768`, `p521_mlkem1024`, `bp512_mlkem1024` |
| FrodoKEM | `p256_frodo640aes`, `x25519_frodo640aes`, `p256_frodo640shake`, `x25519_frodo640shake`, `p384_frodo976aes`, `x448_frodo976aes`, `p384_frodo976shake`, `x448_frodo976shake`, `p521_frodo1344aes`, `p521_frodo1344shake` |
| eFrodoKEM | `p256_efrodo640aes`, `x25519_efrodo640aes`, `p256_efrodo640shake`, `x25519_efrodo640shake`, `p384_efrodo976aes`, `x448_efrodo976aes`, `p384_efrodo976shake`, `x448_efrodo976shake`, `p521_efrodo1344aes`, `p521_efrodo1344shake` |
| BIKE | `p256_bikel1`, `x25519_bikel1`, `p384_bikel3`, `x448_bikel3`, `p521_bikel5` |
| HQC | `p256_hqc1`, `x25519_hqc1`, `p384_hqc3`, `x448_hqc3`, `p521_hqc5` |

</details>

### SecP384r1MLKEM768

ECDH P-384 + ML-KEM-768 as a TLS 1.3 group, registered by IANA from an
individual draft, draft-stein-tls-secp384r1-mlkem768. oqsprovider serves the
same KEM as `p384_mlkem768`, under a private code point, so a TLS peer that
knows only that name needs the `p384_mlkem768` group.

### X-Wing and CFRG hybrid KEMs

These combine the component secrets with one SHA3-256 hash that also covers the
classical ciphertext and public key, rather than concatenating them. The
private key is a 32-byte seed (OpenSSL 3.5+). None of them has a TLS code point.

<details><summary>Algorithms</summary>

| Algorithm | Components | Status |
|---|---|---|
| `X-Wing` | X25519 + ML-KEM-768 | draft-connolly-cfrg-xwing-kem; own OID and key files |
| `mlkem1024_x25519_cfrgxwing` | ML-KEM-1024 + X25519 | experimental instance of the CFRG framework; no OID |
| `mlkem1024_x448_cfrgxwing` | ML-KEM-1024 + X448 | experimental instance of the CFRG framework; no OID |
| `MLKEM768-P256` | ML-KEM-768 + ECDH P-256 | draft-irtf-cfrg-concrete-hybrid-kems §4.1, checked against its vectors; no OID |
| `MLKEM1024-P384` | ML-KEM-1024 + ECDH P-384 | draft-irtf-cfrg-concrete-hybrid-kems §4.3, checked against its vectors; no OID |
| `hqc3_mlkem768_expxwing` | ML-KEM-768 + HQC-3 (PQ/PQ) | parked, no seed form ([#211](https://github.com/baentsch/hybrid-provider/issues/211)) |

</details>

### HQC-KEM groups

Six hybrids from draft-preussmattsson-tls-hqckem, combined by fixed-length
concatenation (RFC 9954) in name order. HQC comes from oqsprovider. The draft
has no code points yet, so these groups use provisional **private-use** TLS code
points (`0xfefa`–`0xfeff`) that work only between peers running this provider.
They have no OID and no key files.

<details><summary>Algorithms</summary>

| Algorithm | Components |
|---|---|
| `HQCKEM192X25519` | HQC-192 + X25519 (PQ/T) |
| `HQCKEM256X448` | HQC-256 + X448 (PQ/T) |
| `HQCKEM192MLKEM768` | HQC-192 + ML-KEM-768 (PQ/PQ) |
| `HQCKEM256MLKEM1024` | HQC-256 + ML-KEM-1024 (PQ/PQ) |
| `HQCKEM192MLKEM768X25519` | HQC-192 + ML-KEM-768 + X25519 (PQ/PQ/T) |
| `HQCKEM256MLKEM1024X448` | HQC-256 + ML-KEM-1024 + X448 (PQ/PQ/T) |

</details>

### Hybrid signatures

Two independent signatures over the same message, encoded as
`uint32(len1) || sig1 || sig2`, as [oqsprovider][oqs] encodes them. ML-DSA comes
from the default provider (3.5+) or oqsprovider; the other PQ families come from
oqsprovider.

<details><summary>Algorithms</summary>

| Family | Algorithms |
|---|---|
| ML-DSA | `p256_mldsa44`, `rsa3072_mldsa44`, `p384_mldsa65`, `p521_mldsa87` |
| Falcon | `p256_falcon512`, `rsa3072_falcon512`, `p521_falcon1024` |
| Falcon-padded | `p256_falconpadded512`, `rsa3072_falconpadded512`, `p521_falconpadded1024` |
| MAYO | `p256_mayo1`, `p256_mayo2`, `p384_mayo3`, `p521_mayo5` |
| UOV | `p256_ov_is_pkc`, `p256_ov_ip_pkc`, `p256_ov_is_pkc_skc`, `p256_ov_ip_pkc_skc` |
| SNOVA | `p256_snova1k`, `p256_snova1b`, `p256_snova1s`, `p384_snova3k`, `p384_snova3b`, `p384_snova3s`, `p521_snova5k`, `p521_snova5b`, `p521_snova5s` |
| MQOM3 | `p256_mqom3cat1gf16fastct`, `p384_mqom3cat3gf16fastct`, `p521_mqom3cat5gf16fastct` |
| FAEST | `p256_faest128f`, `p384_faest192f`, `p521_faest256f` |
| SDitH | `p256_sdith3l1gf2fast`, `p384_sdith3l3gf2fast`, `p521_sdith3l5gf2fast` |
| SQIsign | `p256_sqisignp3243`, `p384_sqisignp50027`, `p521_sqisignp66417` |
| QR-UOV | `p256_qruov1q31l10shake`, `p384_qruov3q31l10shake`, `p521_qruov5q31l10shake` |

</details>

### PQ/PQ and PQ-first signatures

No standard or other implementation defines these, so they use this provider's
private-use OIDs (`1.3.9999.99.*`) and TLS code points (`0xFFE5..`), and work only
with this provider. Their advertised TLS security level is the lower of the two
components'.

<details><summary>Algorithms</summary>

| Algorithm | Components |
|---|---|
| `mldsa65_falcon1024` | ML-DSA-65 + Falcon-1024 (PQ/PQ) |
| `mldsa44_mayo1` | ML-DSA-44 + MAYO-1 (PQ/PQ) |
| `falcon512_mayo1` | Falcon-512 + MAYO-1 (PQ/PQ) |
| `mldsa65_p256` | ML-DSA-65 + P-256 (EC half second) |

</details>

### Composite signatures (LAMPS)

RFC 10073 composite ML-DSA, full standardized matrix (OIDs
`1.3.6.1.5.5.7.6.37`–`.54`), each combination checked against the specification's
test vectors (`composite_sig_kat_test`). Built by default (`-DHYBRID_COMPOSITE`).

<details><summary>Algorithms</summary>

| Tier | Algorithms |
|---|---|
| ML-DSA-44 | `mldsa44_rsa2048_pss`, `mldsa44_rsa2048_pkcs15`, `mldsa44_ed25519`, `mldsa44_ecdsa_p256` |
| ML-DSA-65 | `mldsa65_rsa3072_pss`, `mldsa65_rsa3072_pkcs15`, `mldsa65_rsa4096_pss`, `mldsa65_rsa4096_pkcs15`, `mldsa65_ecdsa_p256`, `mldsa65_ecdsa_p384`, `mldsa65_ecdsa_bp256`, `mldsa65_ed25519` |
| ML-DSA-87 | `mldsa87_ecdsa_p384`, `mldsa87_ecdsa_bp384`, `mldsa87_ed448`, `mldsa87_rsa3072_pss`, `mldsa87_rsa4096_pss`, `mldsa87_ecdsa_p521` |
| Experimental | `exp_falconpadded512_ecdsa_p256`, `exp_falconpadded1024_ecdsa_p521`, `exp_mayo2_ecdsa_p256`, `exp_mayo3_ecdsa_p384`, `exp_mayo5_ecdsa_p521`, `exp_cross128bal_ecdsa_p256`, `exp_ovIspkc_ecdsa_p256`, `exp_snova1s_ecdsa_p256`, `exp_snova3s_ecdsa_p384`, `exp_snova5s_ecdsa_p521`, `exp_mqom3cat1_ecdsa_p256`, `exp_mqom3cat3_ecdsa_p384`, `exp_mqom3cat5_ecdsa_p521` |

</details>

The experimental tier pairs one oqsprovider signature per NIST level with a
level-matched ECDSA half. These rows use private-use OIDs (`1.3.9999.99.*`) and
work only with this provider. They store the raw PQ private key instead of a
seed, so they need only OpenSSL 3.2+.

### Composite ML-KEM (LAMPS)

draft-ietf-lamps-pq-composite-kem, full standardized matrix (OIDs
`1.3.6.1.5.5.7.6.55`–`.66`), checked against the draft's test vectors
(`composite_kem_kat_test`) and end to end against the LAMPS reference
implementation ([docs/pqc-corpus-interop.md](docs/pqc-corpus-interop.md)).

<details><summary>Algorithms</summary>

| Tier | Algorithms |
|---|---|
| ML-KEM-768 | `mlkem768_rsa2048`, `mlkem768_rsa3072`, `mlkem768_rsa4096`, `mlkem768_x25519`, `mlkem768_p256`, `mlkem768_p384`, `mlkem768_bp256` |
| ML-KEM-1024 | `mlkem1024_rsa3072`, `mlkem1024_p384`, `mlkem1024_bp384`, `mlkem1024_x448`, `mlkem1024_p521` |
| Experimental | `exp_frodo640aes_p256`, `exp_frodo976aes_p384`, `exp_frodo1344aes_p521`, `exp_bikel1_p256`, `exp_bikel3_p384`, `exp_bikel5_p521`, `exp_hqc1_p256`, `exp_hqc3_p384`, `exp_hqc5_p521` |

</details>

The experimental tier is the KEM counterpart of the experimental composite
signatures: private-use OIDs, works only with this provider, OpenSSL 3.2+.

### Composite FrodoKEM

draft-song-lamps-pq-composite-frodokem (an individual draft) and its CMS
companion: FrodoKEM-976/1344 paired with RSA-OAEP, X25519 or X448, with the
composite ML-KEM combiner. The draft's OIDs are not assigned yet, so these use
the prototype OIDs `1.3.6.1.4.1.22554.5.12.1`–`.8` of the IETF Hackathon OID
mapping, which change when final ones are. Checked against the draft's test
vectors (`composite_frodokem_kat_test`) and against its reference
implementation's corpus artifacts ([docs/pqc-corpus-interop.md](docs/pqc-corpus-interop.md)).
FrodoKEM comes from oqsprovider; OpenSSL 3.2+.

<details><summary>Algorithms</summary>

| FrodoKEM | Algorithms |
|---|---|
| FrodoKEM-976 | `frodo976shake_rsa3072`, `frodo976shake_x25519`, `frodo976aes_rsa3072`, `frodo976aes_x25519` |
| FrodoKEM-1344 | `frodo1344shake_rsa4096`, `frodo1344shake_x448`, `frodo1344aes_rsa4096`, `frodo1344aes_x448` |

</details>

## OpenSSL versions

| Algorithms | Minimum OpenSSL | Why |
|---|---|---|
| Hybrid KEMs (except below) | 3.0 | EVP KEM API |
| Hybrid signatures; experimental composites; composite FrodoKEM | 3.2 | TLS can use a provider's signatures from 3.2 (TLS-SIGALG); oqsprovider's floor |
| Standardized composites, X-Wing, CFRG KEMs | 3.5 | ML-KEM / ML-DSA seed import |
| `curveSM2MLKEM768` | 4.0 | `curveSM2` in the default provider |

ML-KEM and ML-DSA come from the default provider on 3.5+ and from
[oqsprovider][oqs] below that. All other PQ algorithms (FrodoKEM, BIKE, HQC,
Falcon, MAYO, UOV, SNOVA, MQOM3, CROSS, FAEST, SDitH, SQIsign, QR-UOV) always come from oqsprovider. Below 3.2
the provider serves the hybrid KEMs only. Algorithms whose components are missing
are simply not offered. [Component provider versions](#component-provider-versions)
says which oqsprovider to use. CI runs only on 64-bit x86
Linux; other platforms are best effort ([#51](https://github.com/baentsch/hybrid-provider/issues/51)).

## Component provider versions

The research algorithms change between releases of the libraries that implement
them: key sizes, identifiers, or the algorithm itself under the same name. This
provider is built and tested with the oqsprovider and liboqs in
[test/oqs_pins.env](test/oqs_pins.env); `test/setup_oqs_interop.sh` builds them.
Use these. Interoperability with other versions is not a goal: they are not
refused, but algorithms may fail or not match a peer's, sometimes without an
error that says why.

Key sizes are fixed in this provider's tables. Where a layout depends on them, a
component key of another size cannot be exported or saved, and the error names
the component and both sizes. Serving it needs regenerated tables
(`hybrid_sizes_test emit`) and a rebuild.

To check another version, run `hybrid_sizes_test` from the build directory, with
`OPENSSL_MODULES` set to the directory that holds that oqsprovider. It generates
a key for each component, compares the sizes with the tables and lists the
differences. It also counts hybrids as skipped if a component is missing; if most
are, oqsprovider was not loaded. It cannot detect an algorithm that changed but
kept its sizes.

To see what you run: `openssl list -providers -verbose -provider oqsprovider`
(`version`, and liboqs in `build info`). This is the liboqs that oqsprovider was
compiled with. **Beware:** an oqsprovider linked dynamically against liboqs may run
completely different versions of the algorithms: the ones in the shared
`liboqs.so` it finds at run time.

## Build

```sh
mkdir build && cd build
cmake .. -DOPENSSL_ROOT_DIR=/path/to/openssl
make
ctest
```

This builds the provider module `hybrid` (`hybrid.so` on Linux). Requires CMake
3.16+ and a C11 compiler. [TESTING.md](TESTING.md) describes the test suite.

| Option | Default | Effect |
|---|---|---|
| `CMAKE_BUILD_TYPE` | `Release` | CMake's own option; `Debug` for debugging. The sanitizer, coverage and fuzz builds set no default. |
| `HYBRID_COMPOSITE` | `ON` | Composite signatures and KEMs. Off below OpenSSL 3.2; below 3.5 only the experimental tiers and composite FrodoKEM are served. |
| `HYBRID_KEM_ENCODERS` | `OFF` | Key files (SPKI / PKCS#8) for hybrid KEMs that have an oqsprovider OID, like oqsprovider's `OQS_KEM_ENCODERS`. Key files for signatures and X-Wing are always built. See [KEYS.md](KEYS.md). |

## Versioning: no 1.0 planned

hybrid-provider is for experimenting with hybrids and testing their
interoperability before they are widely available. Its goal is not a 1.0, but to
become unnecessary: where OpenSSL or another provider serves an algorithm,
hybrid-provider can cede it.

Until then, releases stay at 0.x: names, identifiers, key formats and
configuration options can change between them. [CHANGES.md](CHANGES.md) lists
such changes.

## Documentation

| For | Document | Contents |
|---|---|---|
| Users | [USAGE.md](USAGE.md) | Loading, the C API, choosing which provider serves each component, `openssl.cnf` |
| | [KEYS.md](KEYS.md) | Key formats and lifecycle: generation, import/export, key files, certificates |
| | [STANDARDS.md](STANDARDS.md) | Every specification touched, grouped by where each algorithm comes from |
| | [integrations/curl-nginx-3alg/](integrations/curl-nginx-3alg/README.md) | Docker demo: curl ↔ nginx, drop-in for oqsprovider, 3-provider KEM |
| | [CHANGES.md](CHANGES.md) | Release notes |
| Contributors | [CONTRIBUTING.md](CONTRIBUTING.md) | Conventions, layout, adding a hybrid |
| | [TESTING.md](TESTING.md) | Test suite, interop matrix, CLI harness, benchmarks |
| | [design.md](design.md) | Architecture and design decisions |
| | [docs/](docs/) | Interop results, benchmarks, fuzzing, release checklist |
| Project | [SECURITY.md](SECURITY.md) | Security status and reporting (no embargo or CVE process) |
| | [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Expected conduct |
| | [GOVERNANCE.md](GOVERNANCE.md) | Principles, roles, decision making, redistributions and continuity |

## License

Apache-2.0; see [LICENSE.md](LICENSE.md).

[oqs]: https://github.com/open-quantum-safe/oqs-provider
