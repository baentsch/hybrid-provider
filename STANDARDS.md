# Standards & Conformance

This document is the single catalogue of every standard and standards-proposal
the provider touches, cut along **provenance** rather than algorithm family. Each
algorithm sits in exactly one of four buckets:

1. **[Ceded to the default provider](#1-ceded-to-the-default-provider-by-design)** —
   served by OpenSSL itself, so this provider withdraws its copies by design.
2. **[Standard / draft-backed](#2-backed-by-a-standard-or-draft)** — implemented
   against a named RFC or Internet-Draft, with registered identifiers.
3. **[Convention-only](#3-convention-only-non-normative)** — no standard; follows
   the oqsprovider wire/naming convention or this provider's own experimental arc.
4. **[Future work](#4-future-work--could-be-served)** — specs this design could
   serve but does not yet.

> The algorithm tables in the source
> (`HYBRID_KEM_LIST` / `HYBRID_SIG_LIST` in `hybrid_prov.h`, `COMPOSITE_SIG_LIST`
> in `composite_sig_prov.h`, `COMPOSITE_KEM_LIST` in `composite_kem_prov.h`) are the
> single source of truth for names, OIDs and TLS code points. This file groups
> those same rows by provenance; `hybrid_count_test` guards the totals. If a row
> is added, classify it here too.

---

## 1. Ceded to the default provider by design

The provider **cedes** whatever the default provider already serves in the same
library context: on load it enumerates the default provider's algorithms — **by
name, TLS code point or OID** — and withdraws its own duplicates (`hybrid_apply_cede()`).

**This bucket is deliberately not a fixed list.** It is computed at load time from
whatever the co-loaded default provider happens to offer, so it tracks the running
OpenSSL rather than a hard-coded set. On a current OpenSSL (3.5+) the default
provider serves the standardized hybrid TLS KEM groups, so those are what gets
ceded:

| Served natively by OpenSSL ≥ 3.5 | This provider's matching row | Origin |
|---|---|---|
| `X25519MLKEM768` | `x25519mlkem768` | RFC 10024 ([§2.1](#21-hybrid-kem-for-tls-13--rfc-10024-pqt-hybrid-ecdhe-mlkem)) |
| `SecP256r1MLKEM768` | `secp256r1mlkem768` | RFC 10024 |
| `SecP384r1MLKEM1024` | `secp384r1mlkem1024` | RFC 10024 |
| `MLKEM1024X448` | `mlkem1024x448` | [§2.7](#27-mlkem1024x448-tls-group--draft-preussmattsson-tls-mlkem1024-x448-04); OpenSSL ≥ 4.2 |

**Note on `MLKEM1024X448`.** OpenSSL 3.5 to 4.1 serve the same algorithm as
`X448MLKEM1024`, without a TLS code point; 4.2 renamed it after IANA registered
it, and keeps the old name as an alias. This provider uses only the new name, so
on 3.5 to 4.1 it is not ceded: the default provider has neither the name nor the
group there, and the provider offers the group itself. From 4.2 it is ceded like
the other three.

If a future OpenSSL adds more (e.g. native composite ML-DSA, tracked in
openssl#26121), those are ceded automatically by the same name/code-point/OID
match — no code change here.

Ceding is switchable **off** (`cede-to-default = no` / `HYBRID_CEDE_TO_DEFAULT=0`)
to run both implementations under the same identifiers for interop testing; the
test suite forces it off. See [USAGE.md](USAGE.md) and `design.md` §Cede-to-default.

---

## 2. Backed by a standard or draft

Each entry closes with a **Conformance evidence** block: what is tested against
the specification (its test vectors, worked examples and requirements) and what
is **not yet** tested. A claim of conformance covers only the tested part. The
blocks come from a release-readiness audit of every spec in this section against
the test suite (#183); the open items are tracked there.

### 2.1 Hybrid KEM for TLS 1.3 — **RFC 10024** (PQ/T hybrid ECDHE-MLKEM)

Formerly `draft-ietf-tls-ecdhe-mlkem`; published as **RFC 10024** (Proposed
Standard, August 2026). Byte-compatible with OpenSSL's built-in MLX KEM and the
interop baseline (cross-encaps/decaps + key round-trip against the default
provider). These are the rows ceded in §1 when the default provider serves them.

RFC 10024 defines exactly three groups:

| Algorithm | Components | TLS code point |
|---|---|---|
| `X25519MLKEM768` | X25519 + ML-KEM-768 | `0x11EC` (the only "Recommended" group) |
| `SecP256r1MLKEM768` | P-256 + ML-KEM-768 | `0x11EB` |
| `SecP384r1MLKEM1024` | P-384 + ML-KEM-1024 | `0x11ED` |

RFC 10024 left out the X448 pairing; it is registered separately, as
`MLKEM1024X448` ([§2.7](#27-mlkem1024x448-tls-group--draft-preussmattsson-tls-mlkem1024-x448-04)).

Underlying component standards: FIPS 203 (ML-KEM), RFC 7748 (X25519/X448),
RFC 5480/SEC1 (ECDH P-256/P-384).

**Conformance evidence.** RFC 10024 ships no test vectors. *Tested:* byte-level
interop with the default provider's implementation (cross encapsulation and
decapsulation both ways, key round-trip), TLS 1.3 handshakes against it, and
clean failure on a tampered ciphertext or malformed key. The §4.2 and §4.3
checks, through this provider (`hybrid_op_neg_test` K7, every row): a client key
share whose ML-KEM encapsulation key fails the FIPS 203 §7.2 check (a
coefficient ≥ q) gives no encapsulation; an ECDHE point of the right
size that is off the curve, or starts with `0x06` or `0x07` instead of `0x04`
(uncompressed), is refused in the client's key share and in the server's; and an X25519 or
X448 point of low order (u = 0 and u = 1), which gives the all-zero shared
secret, is refused on either side. Each refusal is a failure, never a secret.

### 2.2 mlkem512 TLS groups — `draft-rosomakho-tls-ecdhe-mlkem512-01`

Level-1 variant; code points (assigned in `-01`) and the `SecP256r1MLKEM512` name
follow the draft (adopted by oqsprovider #802). The X25519 group keeps
oqsprovider's name `x25519_mlkem512`; the draft calls it `MLKEM512X25519`. Both
use the draft's key_exchange order (ML-KEM first for X25519, P-256 first for
SecP256r1). The OIDs are oqsprovider's (see §3).

| Algorithm | Components | TLS code point |
|---|---|---|
| `SecP256r1MLKEM512` | P-256 + ML-KEM-512 | `0x11E9` |
| `x25519_mlkem512` | X25519 + ML-KEM-512 | `0x11EA` |

**Conformance evidence.** The draft ships no test vectors. *Tested:* TLS 1.3
interop with oqsprovider at these code points, and the same validation checks
as §2.1 (`hybrid_op_neg_test` K7).

### 2.3 Composite signatures — **RFC 10073** (Composite ML-DSA)

Formerly `draft-ietf-lamps-pq-composite-sigs`; published as **RFC 10073**
(Proposed Standard, November 2026). Its test vectors, worked M' examples and
§6 algorithm parameters are byte-identical to draft-19's, and its normative
text differs only editorially; it drops a size-table bullet that listed
compressed EC points. Full **18-combo standardized matrix**,
OIDs `1.3.6.1.5.5.7.6.37 … .54`, each verified against **every field** of the
RFC's test vectors (Appendix E, `composite_sig_kat_test`). ML-DSA (FIPS 204) only.
Message-representative construction `M' = prefix || label || len(ctx) || ctx ||
PH(M)` with a caller context string of up to 255 bytes (longer is refused),
raw-concat serialization. **Normative** (byte-exact vs. BouncyCastle /
future OpenSSL-native).

These composite signatures are also served through CMS `SignedData` — the
binding **RFC 10082** (formerly `draft-ietf-lamps-cms-composite-sigs`; its
normative text and Appendix B example are unchanged from the last draft
revision, apart from editorial changes) — in both SignerInfo modes
(signed attributes and `-noattr`), the signature counterpart to the composite
ML-KEM KEMRI coverage in §2.4. Each composite key names its prehash `PH` as its
mandatory digest, so CMS uses it as the SignerInfo `digestAlgorithm` (RFC
10082 §3.4 Table 1: SHA-256 for the three `*-SHA256` combos, SHAKE256 at 64 bytes
for `mldsa87_ed448`, SHA-512 otherwise) and refuses any other digest. With
signed attributes CMS hands the composite the encoded attributes; with
`-noattr` it hashes the content with `PH` and the composite signs that hash —
RFC 10073's "External Pre-hashing", which yields the same signature as signing
the content. Both modes work from OpenSSL 3.5.

This family takes part in the IETF Hackathon
[`pqc-certificates`](https://github.com/IETF-Hackathon/pqc-certificates)
multi-vendor interop in both roles via
[`test/pqc_corpus_interop.py`](test/pqc_corpus_interop.py): it reads/validates
peers' composite-signature certs and generates ours. What was submitted, and who
read it: [docs/pqc-corpus-interop.md](docs/pqc-corpus-interop.md#our-submission).

| Tier | Algorithms |
|---|---|
| ML-DSA-44 | `mldsa44_rsa2048_pss`, `mldsa44_rsa2048_pkcs15`, `mldsa44_ed25519`, `mldsa44_ecdsa_p256` |
| ML-DSA-65 | `mldsa65_rsa3072_pss`, `mldsa65_rsa3072_pkcs15`, `mldsa65_rsa4096_pss`, `mldsa65_rsa4096_pkcs15`, `mldsa65_ecdsa_p256`, `mldsa65_ecdsa_p384`, `mldsa65_ecdsa_bp256`, `mldsa65_ed25519` |
| ML-DSA-87 | `mldsa87_ecdsa_p384`, `mldsa87_ecdsa_bp384`, `mldsa87_ed448`, `mldsa87_rsa3072_pss`, `mldsa87_rsa4096_pss`, `mldsa87_ecdsa_p521` |

**TLS code points** for these are the one documented exception to "code points
match their origin": `draft-reddy-tls-composite-mldsa` (now `draft-ietf-tls-composite-mldsa`) proposed
points in a range that collided with OpenSSL 4.1 native SLH-DSA (`0x0912`), so the
provider assigns **private-use** points `0xFFE0…` (RFC 8446 §4.2.3) instead. See
`design.md` §get_capabilities.

**Conformance evidence.** *Tested:* for all 18 combos, every field of the
RFC 10073 reference vectors: `s` and `sWithContext` verify (the latter under the
draft's `ctx`, which must also be bound), `sk` imports to `pk` and signs, the
`sk_pkcs8` decode matches `sk` byte-for-byte, and the self-signed `x5c` carries
`pk` and verifies. A freshly generated key's private key encodes its traditional
component in §4's single form, the DER layout of `sk`'s (an ECPrivateKey without
`publicKey`; `composite_sig_kat_test` K6). M' matches the draft's two worked samples byte-for-byte
(`composite_sig_test`), and a context string over 255 bytes is refused. The
context string is bound whichever way it is delivered (init param, set after
init, a copied operation context, the streaming message-signature API;
`hybrid_op_neg_test` S4). External prehashing: `s` and `sWithContext` verify
over `PH(m)`, a signature made over `PH(m)` verifies over `m`, and a wrong-length
prehash or a digest other than `PH` is refused (`composite_sig_kat_test` K8).
CMS (RFC 10082): its Appendix B SignedData verifies under the RFC 10073
`x5c`, and fails with a flipped signature byte (K9). For every combo, in both
SignerInfo modes, `digestAlgorithm` is the §3.4 Table 1 digest with absent
parameters, the `messageDigest` attribute is `PH(content)` at `PH`'s length, a
`-noattr` signature verifies over the raw content outside CMS, tampered content
is rejected, and the other common digest (SHA-256 for SHA-512 combos, else
SHA-512) is refused (`composite_sig_cms_test`). A SignerInfo built as a
non-conforming peer would, with that other digest as `digestAlgorithm` and
everything else consistent with it (its `messageDigest`, a valid composite
signature), is rejected on verification in both modes (RFC 10082 §5
SHOULD-reject), while the same construction with `PH` verifies. An ECDSA public
key that is not an uncompressed point (§4: "MUST be encoded as an uncompressed
X9.62"), compressed or in hybrid form, is refused by the SPKI decoder and by raw
import (`hybrid_decode_neg_test` 8).

### 2.4 Composite ML-KEM — `draft-ietf-lamps-pq-composite-kem-24`

LAMPS standards-track (combiner stable since -14; reference vectors and
combiner examples byte-identical since -18). Full
**12-combo standardized matrix**, OIDs `1.3.6.1.5.5.7.6.55 … .66`, decapsulating
the draft's reference vectors (`composite_kem_kat_test`) and interop-tested against independent
implementations in both PKI roles: as X.509 recipients (raw composite-KEM decaps)
and as CMS `EnvelopedData` / `KEMRecipientInfo` recipients (RFC 9629, issue #108).
Single fixed KDF combiner `ss = SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)`.
PKI/CMS only — **no** TLS key-exchange code point. **Normative.**

This family takes part in the IETF Hackathon
[`pqc-certificates`](https://github.com/IETF-Hackathon/pqc-certificates)
multi-vendor interop in both roles via
[`test/pqc_corpus_interop.py`](test/pqc_corpus_interop.py), which reads/validates
peers' artifacts both as X.509 recipients (raw composite-KEM decaps vectors) and
as CMS `cms_v3` `EnvelopedData` / KEMRI recipients, and generates ours (what was
submitted, and who read it:
[docs/pqc-corpus-interop.md](docs/pqc-corpus-interop.md#our-submission)).
Beyond the static corpus, the CMS KEMRI wire format is also checked
**live, both ways** against the independent
[kemri_toy](https://github.com/carl-wallace/kemri_toy) implementation by
[`test/pqc_kem_cms_interop.sh`](test/pqc_kem_cms_interop.sh).

| ML-KEM level | Algorithms |
|---|---|
| ML-KEM-768 | `mlkem768_rsa2048`, `mlkem768_rsa3072`, `mlkem768_rsa4096`, `mlkem768_x25519`, `mlkem768_p256`, `mlkem768_p384`, `mlkem768_bp256` |
| ML-KEM-1024 | `mlkem1024_rsa3072`, `mlkem1024_p384`, `mlkem1024_bp384`, `mlkem1024_x448`, `mlkem1024_p521` |

Underlying: FIPS 203 (ML-KEM), RFC 8017 (RSA-OAEP), RFC 7748, RFC 5480.

**Conformance evidence.** *Tested:* for all 12 combos, every field of the
reference vectors (`composite_kem_kat_test`): `ek` and raw `dk` import, and
`dk`'s public key is `ek`; `dk_pkcs8` decodes to the same key, its raw private
export equal to `dk`; a freshly generated key's private key encodes its
traditional component in the draft's single form, the DER layout of `dk`'s (an
ECPrivateKey without `publicKey`; K3); decapsulating `c` with either key recovers `k`; a fresh
encapsulation to `ek` and to `x5c`'s key decapsulates under `dk` (the draft's
two tests); `x5c` carries `ek` and verifies under `cacert`, which verifies
itself. All three worked combiner examples the draft includes (X25519, P-256,
P-384) byte for byte, each label checked against our table
(`composite_kem_test`). The vendoring script refuses any vector field, test id
or combiner input it does not vendor. The RSA modulus size: a key of another
size is refused at import (`hybrid_decode_neg_test`), and a traditional
ciphertext of another length at decapsulation (`hybrid_op_neg_test` K3); one
that decrypts to a shared secret other than 32 bytes is refused too
(`composite_kem_test`). A
traditional ciphertext that is not an uncompressed point is refused at
decapsulation, compressed or in hybrid form (`hybrid_op_neg_test` K6). Corpus
decapsulation and CMS KEMRI interop as above. An ECDH public key that is not
an uncompressed point (§4: "MUST be encoded as an uncompressed elliptic curve
point"), compressed or in hybrid form, is refused by the SPKI decoder and by
raw import (`hybrid_decode_neg_test` 8).

### 2.5 X-Wing — [`draft-connolly-cfrg-xwing-kem-11`](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) (CFRG)

General-purpose hybrid KEM, X25519 + ML-KEM-768, with a **strongly-binding**
combiner — the provider's only non-concatenation combiner. The shared secret is

```
ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)   XWingLabel = 0x5c2e2f2f5e5c
```

i.e. the X25519 ciphertext and recipient public key are folded into the KDF
alongside both component secrets, so the output is bound to the ciphertext and
key (unlike the §2.1 concatenation). The ciphertext is still `ct_M || ct_X` and
the components come from the same providers as `X25519MLKEM768`, but X-Wing is a
**distinct KEM, not** the `X25519MLKEM768` TLS group (code point `0x11ec`): it
has its own OID `1.3.6.1.4.1.62253.25722` and deliberately **no TLS code point**
here (exposed via the KEM API only). X-Wing is the CG
instance MLKEM768-X25519 of `draft-irtf-cfrg-hybrid-kems-12`
(`draft-irtf-cfrg-concrete-hybrid-kems-04` §4.2); the framework is implemented
per row (`hybrid_kem_cfrg[]`: label and seed form), not as a code path per
algorithm. X-Wing is verified byte-for-byte against the draft's reference vectors by
`xwing_kat_test` (vendored `test/xwing_kat.txt`, pinned to the draft tag and
kept coherent with upstream by a weekly drift check): key generation from the
seed, derandomized encapsulation and decapsulation (see the evidence block
below). **Normative** (CFRG draft).

| Algorithm | Components | Combiner | Identifier |
|---|---|---|---|
| `X-Wing` | X25519 + ML-KEM-768 | SHA3-256 strongly-binding | OID `1.3.6.1.4.1.62253.25722`; no TLS code point |
| `MLKEM768-P256` | P-256 + ML-KEM-768 | the same, label `MLKEM768-P256` | none (KEM API only) |
| `MLKEM1024-P384` | P-384 + ML-KEM-1024 | the same, label `MLKEM1024-P384` | none (KEM API only) |

The implementation reads every segment length, the label and the seed form from
the algorithm's table row, so nothing in the code is tied to X25519 or
ML-KEM-768. `X-Wing` and the concrete draft's two other instances (below) are
standards-backed; the experimental rows built on the same code are in §3.5.

Underlying: FIPS 203 (ML-KEM), RFC 7748 (X25519), FIPS 202 (SHA-3).

**Conformance evidence.** *Tested:* each reference vector's 32-byte `sk`
(the draft's decapsulation key, the `seed` key parameter) derives the vector's
`pk` byte for byte, which checks both halves of the SHAKE-256 expansion, and
decapsulating `ct` under it recovers `ss`, which checks the combiner
byte-for-byte. The seed imports, exports and is reported by `get_params`; as a
keygen parameter it is the draft's `GenerateKeyPairDerand`, and keygen from the
vector's `seed` gives its `sk` and `pk`; a random keygen draws and expands a
seed (`GenerateKeyPair`). Derandomized encapsulation (`EncapsulateDerand`) takes
the vector's `eseed` as the KEM parameter `ikme` and gives its `ct` and `ss`
byte for byte; the eseed serves one encapsulation, and one of the wrong length
is refused. Every vector field is vendored, and the vendoring script refuses
any it does not know. A seed imported with a public key it does not derive is
refused, as is a seed of the wrong length or on a row without a seed form. The
key is the seed only, as the draft requires ("Keeping expanded decapsulation
key around": an expanded key MUST NOT be transmitted between implementations):
an expanded private key is refused at import, alone or beside the seed, is not
exported, its components cannot be extracted, and the text dump shows the seed
and the public key (`xwing_kat_test`, `hybrid_extract_test`,
`hybrid_text_test`). An encapsulation key failing the FIPS 203 §7.2 check gives
no encapsulation (§4: Encaps "MUST perform the encapsulation key check"), and
one of the wrong length is refused (`hybrid_op_neg_test` K7). The draft does
not say whether X25519 takes RFC 7748 §6.1's optional all-zero check; its
authors allow it but do not require it
([xwing-kem#28](https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem/issues/28)).
Here it is taken: the X25519 component (OpenSSL's, through EVP) refuses an
all-zero result, so a low-order `ct_X` fails decapsulation and a low-order
`pk_X` fails encapsulation, where an implementation without the check returns a
secret. A conformant peer never sends either, and none of the draft's vectors
contains one. The experimental X25519/X448 rows on X-Wing's combiner behave the
same. X-Wing is served from 3.5, where the default
provider's ML-KEM imports a seed. Key files follow the draft's §5.8: the SPKI
carries the raw encapsulation key and the PKCS#8 the 32-byte decapsulation key, both under
`id-XWing` with parameters absent. The draft's own example (`x509/xwing.priv`
and `x509/xwing.pub`, vendored verbatim in `test/xwing_x509.pem`) decodes to the
key of seed `00 01 … 1f` and re-encodes byte for byte, and SPKI and PKCS#8 with
parameters present, or with a key of the wrong length, are refused. These
encoders are built whether or not `HYBRID_KEM_ENCODERS` is on. Interop with
BoringSSL's X-Wing, weekly against its `main` (`test/xwing_interop.sh`): one
seed gives the same `pk`, one `pk` and `eseed` the same `ct` and `ss`, each
side decapsulates the other's random encapsulation, and both refuse an
encapsulation key failing the §7.2 check. On a low-order `ct_X` or `pk_X` both
refuse.

**MLKEM768-P256 and MLKEM1024-P384** —
`draft-irtf-cfrg-concrete-hybrid-kems-04` §4.1 and §4.3: the CG instances with
P-256 and P-384 as the nominal group, under the draft's names and labels. Their
group's `RandomScalar` is rejection sampling (§3.1.1): the first big-endian
`Nscalar`-byte candidate in `[1, order)`, from 128 seed bytes for P-256 (four
candidates) and 48 for P-384 (one). `ElementToSharedSecret` is the X
coordinate, which is what ECDH derives. The private key is the 32-byte seed
(OpenSSL 3.5+), and the derandomized encapsulation takes the ML-KEM randomness
and then the group's `Nseed` bytes, as X-Wing's does. The drafts assign no OID
and no TLS code point, so both are KEM-API only, without key files.

*Tested* (`cfrg_kat_test`, the draft's Appendix B vectors vendored in
`test/cfrg_kat.txt` by `test/regen_cfrg_kat.py` and kept coherent with the
pinned tag by the weekly drift check): for each vector of all three instances,
X-Wing included, the key from the seed has the vector's encapsulation key and
reports the seed as its decapsulation key; the seed expands to the vector's
`decapsulation_key_pq` and `decapsulation_key_t` (a reference in the test, with
the group order from OpenSSL's `EC_GROUP`); encapsulation with the vector's
randomness gives its ciphertext and shared secret byte for byte; decapsulation
recovers the shared secret. Rejection sampling, through the ephemeral seed: a
first candidate of zero or of the group order is skipped (P-256), and a seed
with no valid candidate is refused (P-256, P-384). A point in the
encapsulation key or the ciphertext that is off the curve, or not uncompressed,
is refused (`hybrid_op_neg_test` K7). *Not
yet tested:* a seed whose expansion needs a second candidate; none of the
vectors has one (probability below 2^-32), and the provider expands the seed
internally, so a test cannot choose it.

### 2.6 HQC-KEM hybrid TLS groups — [`draft-preussmattsson-tls-hqckem-03`](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-hqckem/)

Six hybrid KEM groups pairing **HQC** with a classical key exchange and/or ML-KEM,
from an individual-submission TLS draft (issue #131). Four are **2-component** —
two PQ/T (HQC + ECDHE) and two PQ/PQ (HQC + ML-KEM) — and two are **3-component**
PQ/PQ/T (HQC + ML-KEM + ECDHE). The combiner is the RFC 9954 fixed-length
concatenation of the component shared secrets in **name order (HQC first)** — the
provider's default concat combiner — and the two 3-component groups are the worked
example of its 2→N-component generalization (issue #135). HQC resolves from
oqsprovider; the ML-KEM half from the default provider (3.5+) or oqsprovider.

| Algorithm | Components | Type | TLS code point (private-use) |
|---|---|---|---|
| `HQCKEM192X25519` | HQC-192 + X25519 | PQ/T | `0xfefa` |
| `HQCKEM256X448` | HQC-256 + X448 | PQ/T | `0xfefb` |
| `HQCKEM192MLKEM768` | HQC-192 + ML-KEM-768 | PQ/PQ | `0xfefc` |
| `HQCKEM256MLKEM1024` | HQC-256 + ML-KEM-1024 | PQ/PQ | `0xfefd` |
| `HQCKEM192MLKEM768X25519` | HQC-192 + ML-KEM-768 + X25519 | PQ/PQ/T | `0xfefe` |
| `HQCKEM256MLKEM1024X448` | HQC-256 + ML-KEM-1024 + X448 | PQ/PQ/T | `0xfeff` |

The draft's own TLS code points are still **TBD** (un-assigned by IANA). So that the
groups can be exercised in real TLS 1.3 handshakes, this provider assigns them
**private-use** code points (`0xfefa…0xfeff`) from the top of the TLS Supported Groups
registry's `0xFE00…0xFEFF` private-use range (RFC 8446 §11). oqsprovider assigns its
private-use points from the bottom up, so the two can meet only once the range is full;
`hybrid_capability_test` fails if a peer advertises one of these points under another
name. These are **provisional and local-only**: they do not
interoperate with any other implementation's reading of the draft and must be
replaced with the IANA-assigned values once the draft advances. The groups carry
**no OID** (HQC does not serialize to a key file standalone; standalone HQC is out of
scope — only the hybrid groups are served). **Draft** (individual submission).

Proof of correctness here is **functional, not a KAT**: the draft ships no reference
vectors and there is no external interop peer (no other implementation serves these
`HQCKEM*` names), so instead of a known-answer oracle the component split and
HQC-first wire layout are exercised by per-component extraction
(`hybrid_extract_test`), encaps/decaps round-trips over the oqsprovider PQ base
(`hybrid_oqs_test`, `hybrid_matrix_test`), and — via the private-use code points
above — end-to-end TLS 1.3 **self-handshakes** (`hybrid_tls_test`), with byte sizes
and composition overhead pinned by `hybrid_sizes_test` / `hybrid_bench`.

Underlying: HQC (oqsprovider), FIPS 203 (ML-KEM), RFC 7748 (X25519/X448),
RFC 9954 (shared-secret concatenation).

**Conformance evidence.** The draft ships no test vectors. *Tested:* key share
and shared-secret sizes for all six groups match `-03` Table 1, plus the
functional checks above. `-03` also defines plain HQC groups
(`HQCKEM128/192/256`), which are PQ-only and out of scope. The §3.9 checks
(`hybrid_op_neg_test` K7, and K3 for the ciphertext length): a key share one
byte short or long is refused on both sides, an ML-KEM encapsulation key that
fails the FIPS 203 §7.2 check gives no encapsulation, and an X25519/X448 point
giving the all-zero shared secret is refused on both sides. *Not yet tested:*
HQC-KEM encapsulation key checks, which §3.9 defers to FIPS 207 (unpublished;
the draft's editor's note says it does not yet know of any).

### 2.7 MLKEM1024X448 TLS group — [`draft-preussmattsson-tls-mlkem1024-x448-04`](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-mlkem1024-x448/)

The X448 pairing that RFC 10024 left out, built the same way (RFC 9954
concatenation, ML-KEM first). IANA registered the group from `-01`.

| Algorithm | Components | TLS code point |
|---|---|---|
| `MLKEM1024X448` | ML-KEM-1024 + X448 | `0x11EF` |

OpenSSL 3.5 to 4.1 serve the same KEM as `X448MLKEM1024`, without the code
point; 4.2 renamed it and keeps the old name as an alias (see
[§1](#1-ceded-to-the-default-provider-by-design)). The draft's other group,
`MLKEM768X448`, has no code point yet (TBD in `-04`) and is not served under
that name; oqsprovider's `x448_mlkem768` ([§3.1](#31-oqs-legacy-hybrid-kems--oqsprovider-namingwire-format))
has the same layout.

**Conformance evidence.** The draft ships no test vectors. *Tested:* interop
with the default provider, whose bytes `-04` §3.1 and §3.2 describe: cross
encapsulation and decapsulation both ways against `X448MLKEM1024` (3.5+) and
`MLKEM1024X448` (4.2), and TLS 1.3 handshakes against the latter (4.2); key
share sizes 1624/1624 and the 88-byte shared secret (Table 1) through the
size table, which `hybrid_sizes_test` checks against live components. The §3.1
and §3.2 checks (`hybrid_op_neg_test` K7, K3 for the ciphertext): a key share
one byte short or long is refused on both sides, an encapsulation key failing
the FIPS 203 §7.2 check gives no encapsulation, and an X448 point giving the
all-zero shared secret is refused on both sides. *Not tested:* the TLS
alerts the draft names (`illegal_parameter`, `internal_error`). The provider's
part is to refuse the key share; the TLS stack (libssl) picks the alert.


### 2.8 Composite FrodoKEM — [`draft-song-lamps-pq-composite-frodokem-02`](https://datatracker.ietf.org/doc/draft-song-lamps-pq-composite-frodokem/)

An individual draft (not adopted by LAMPS) pairing standard FrodoKEM (the ISO
version; eFrodoKEM excluded, §3.2) with RSA-OAEP, X25519 or X448, and its CMS
companion [`draft-song-lamps-cms-composite-frodokem-02`](https://datatracker.ietf.org/doc/draft-song-lamps-cms-composite-frodokem/)
(KEMRecipientInfo, RFC 9629). All eight combinations of §5.1, in the
**prototype tier** of `COMPOSITE_KEM_LIST`. The combiner is composite ML-KEM's
(§2.4) with FrodoKEM's secret in place of ML-KEM's:
`ss = SHA3-256(frodo_ss || trad_ss || trad_ct || trad_pk || Label)` (§3.4).
The private key carries FrodoKEM's full expanded key, which holds its public
key (§3.1, §4.2); FrodoKEM comes from oqsprovider, so these run on OpenSSL 3.2+
with oqsprovider loaded. PKI/CMS only, no TLS code point.

The draft's OIDs are still TBD1 to TBD8. These rows use the **prototype OIDs**
`1.3.6.1.4.1.22554.5.12.1` … `.8` that the IETF Hackathon `pqc-certificates`
[OID mapping](https://github.com/IETF-Hackathon/pqc-certificates/blob/master/docs/oid_mapping.md)
lists for them, and that the draft's reference vectors and the corpus use. They
change when final OIDs are assigned.

| FrodoKEM | Algorithms |
|---|---|
| FrodoKEM-976 | `frodo976shake_rsa3072`, `frodo976shake_x25519`, `frodo976aes_rsa3072`, `frodo976aes_x25519` |
| FrodoKEM-1344 | `frodo1344shake_rsa4096`, `frodo1344shake_x448`, `frodo1344aes_rsa4096`, `frodo1344aes_x448` |

Underlying: draft-longa-cfrg-frodokem (FrodoKEM, ISO/IEC 18033-2:2006/Amd 2),
RFC 8017 (RSA-OAEP), RFC 7748 (X25519/X448).

**Conformance evidence.** *Tested:* for all 8 combos, every field of the
reference vectors the draft cites ([TestVectors](https://github.com/ligefeiBouncycastle/composite-frodokem-drafts),
vendored by [`regen_composite_frodokem_kat.py`](test/regen_composite_frodokem_kat.py)), with
the checks of §2.4 (`composite_frodokem_kat_test`): `ek` and raw `dk` import,
and `dk`'s public key is `ek`; `dk_pkcs8` and `dk_pkcs8_v2` (a version 2
OneAsymmetricKey carrying `ek`, §4.2: `publicKey` OPTIONAL) decode to the same
key, each raw private export equal to `dk`, so our encoding of a key is the
draft's (the FrodoKEM key in full, the RSA key in two-prime form); decapsulating
`c` with either key recovers `k`, the RSA-OAEP halves under the §2.2 parameters;
a fresh encapsulation to `ek` and to `x5c`'s key decapsulates under `dk`; `x5c`
carries `ek` and verifies under `cacert`. The combiner inputs of all 8 vectors
byte for byte, each `Label` checked against our table (`composite_kem_test`).
The §3.3 decapsulation checks: a ciphertext whose components have other lengths
is refused (`hybrid_op_neg_test` K3); an RSA key of another modulus size is
refused at import (`hybrid_decode_neg_test`); a traditional ciphertext that
decrypts to a secret other than 32 bytes is refused (`composite_kem_test`), so
the composite rejects explicitly whenever RSA-OAEP does. Corpus decapsulation
and CMS KEMRI (all recipient variants) against the draft's reference
implementation ([docs/pqc-corpus-interop.md](docs/pqc-corpus-interop.md)). As
§4.3 allows, the decoder checks the components no further than their sizes and
the RSA modulus. The key usage of §5.3 is the certificate issuer's.

### 2.9 SecP384r1MLKEM768 TLS group — [`draft-stein-tls-secp384r1-mlkem768-00`](https://datatracker.ietf.org/doc/draft-stein-tls-secp384r1-mlkem768/)

An individual draft that adds a fourth pairing to RFC 10024's three, built the
same way (RFC 9954 concatenation, P-384 first). IANA registered the group from
`-00`.

| Algorithm | Components | TLS code point |
|---|---|---|
| `SecP384r1MLKEM768` | P-384 + ML-KEM-768 | `0x11F0` |

oqsprovider's `p384_mlkem768` ([§3.1](#31-oqs-legacy-hybrid-kems--oqsprovider-namingwire-format))
has the same layout under the private code point `0xFE3B`. They are separate
groups, so that peers with either code point can connect.

**Conformance evidence.** The draft ships no test vectors. The evidence is for
the same KEM under its other name: the table entry has the components, order and
sizes of `p384_mlkem768`, which is tested against oqsprovider
(`hybrid_oqs_test`). The group itself is compared with another implementation
only where a loaded provider serves it (`hybrid_capability_test`,
`hybrid_matrix_test`).
*Tested:* key share sizes 1281/1185 and the 80-byte shared secret (Table 1)
through the size table, which `hybrid_sizes_test` checks against live
components; a TLS 1.3 handshake of this provider with itself; and the §2.2
checks (`hybrid_op_neg_test` K7): an encapsulation key failing the FIPS 203 §7.2
check gives no encapsulation, and a P-384 point that is off the curve or starts
with `0x06` or `0x07` is refused on both sides.

---

## 3. Convention-only (non-normative)

No governing standard. These interoperate with a specific ecosystem (oqsprovider)
or only with this provider; they carry private-enterprise / private-use
identifiers and must never be mistaken for standards-track.

### 3.1 OQS-legacy hybrid KEMs — oqsprovider naming/wire format

The components' shares concatenated in oqsprovider's order, without length
fields (only key files carry a `uint32` length prefix), oqsprovider names, OIDs
in the OQS private arc (`1.3.6.1.4.1.22554.*`) where assigned, TLS code points
in oqsprovider's private ranges (`0x2F00…`, `0xFE00…`). ML-KEM variants compose from the default
provider or oqsprovider; Frodo/eFrodo/BIKE/HQC need oqsprovider.

| Family | Algorithms |
|---|---|
| ML-KEM (non-RFC) | `bp256_mlkem512`, `p384_mlkem768`, `x448_mlkem768`, `bp384_mlkem768`, `p521_mlkem1024`, `bp512_mlkem1024` |
| FrodoKEM | `p256_frodo640aes`, `x25519_frodo640aes`, `p256_frodo640shake`, `x25519_frodo640shake`, `p384_frodo976aes`, `x448_frodo976aes`, `p384_frodo976shake`, `x448_frodo976shake`, `p521_frodo1344aes`, `p521_frodo1344shake` |
| eFrodoKEM | `p256_efrodo640aes`, `x25519_efrodo640aes`, `p256_efrodo640shake`, `x25519_efrodo640shake`, `p384_efrodo976aes`, `x448_efrodo976aes`, `p384_efrodo976shake`, `x448_efrodo976shake`, `p521_efrodo1344aes`, `p521_efrodo1344shake` |
| BIKE | `p256_bikel1`, `x25519_bikel1`, `p384_bikel3`, `x448_bikel3`, `p521_bikel5` |
| HQC | `p256_hqc1`, `x25519_hqc1`, `p384_hqc3`, `x448_hqc3`, `p521_hqc5` |

### 3.2 Hybrid (concatenation) signatures — oqsprovider convention

Classical first (ECDSA on the named curve, or RSA-3072), PQ second; wire format
matches oqsprovider (`uint32` classical-length prefix, classical sig, PQ sig).
No standard governs the concatenation; there is no composite binding. ML-DSA
variants compose from the default provider or oqsprovider; the research families
need oqsprovider.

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

### 3.3 Experimental composite tiers — this provider's private arc

The composite signature and KEM tables each carry an **experimental tier** that
reuses the standardized LAMPS *construction* but pairs non-ML PQ algorithms with a
level-matched classical half (L1→P-256, L3→P-384, L5→P-521). Non-normative labels
and OIDs in a **disjoint private arc `1.3.9999.99.*`** (a leaf of the arc OQS uses
for its own hybrids); they interoperate only with this provider (oqsprovider
supplies the PQ components but implements no composites). Because they serialize
the raw PQ private key rather than a seed, they run from the oqsprovider floor
(OpenSSL 3.2+), unlike the standardized tiers (3.5+).

| | Algorithms |
|---|---|
| Composite sigs (exp.) | `exp_falconpadded512_ecdsa_p256`, `exp_falconpadded1024_ecdsa_p521`, `exp_mayo2_ecdsa_p256`, `exp_mayo3_ecdsa_p384`, `exp_mayo5_ecdsa_p521`, `exp_cross128bal_ecdsa_p256`, `exp_ovIspkc_ecdsa_p256`, `exp_snova1s_ecdsa_p256`, `exp_snova3s_ecdsa_p384`, `exp_snova5s_ecdsa_p521`, `exp_mqom3cat1_ecdsa_p256`, `exp_mqom3cat3_ecdsa_p384`, `exp_mqom3cat5_ecdsa_p521` |
| Composite KEM (exp.) | `exp_frodo640aes_p256`, `exp_frodo976aes_p384`, `exp_frodo1344aes_p521`, `exp_bikel1_p256`, `exp_bikel3_p384`, `exp_bikel5_p521`, `exp_hqc1_p256`, `exp_hqc3_p384`, `exp_hqc5_p521` |

(Default-provider extensions such as `curveSM2MLKEM768` — standards-conforming MLX
pairings outside RFC 10024 — are not a separate provenance class; they are
default-provider algorithms, catalogued under
[§1](#1-ceded-to-the-default-provider-by-design).)

### 3.4 Experimentation surface

Carrying pre-/non-standardization constructions is the point of this provider, so
everything in §3 is deliberately available for experimentation. Two boundaries
keep that honest:

- **Operation-only vs serializable.** A combination can always be *exercised* via
  the public EVP API (keygen / encaps / decaps / sign / verify) and KATs. It is
  only **serializable** (SPKI/PKCS8 key files, X.509 certs, CMS) or
  **TLS-negotiable** when it carries an identifier — an OID for PKI/CMS, a code
  point for TLS. Standardized rows get these from their spec; convention-only rows
  reuse oqsprovider's or this provider's private `1.3.9999.99.*` arc; an *ad-hoc*
  pairing has none and is therefore operation-only (the same limitation the
  research KEMs already carry — see the HYBRID_KEM_ENCODERS notes in the README).
- **Security = weakest component.** A hybrid/composite is no stronger than its
  strongest-surviving half by design, but a deliberately odd or level-mismatched
  pairing (e.g. P-256 + ML-KEM-1024) carries the *lower* classical strength. These
  are non-normative and interoperate only with this provider.

**What is available today** is the curated, level-matched set that §3.1–§3.3
and §3.5 enumerate (following oqsprovider and the LAMPS experimental tiers) — **not** the
full classical×PQ cross-product. Pairings outside that set (e.g. X448 + ML-KEM-768
as a *concatenation* KEM, Ed448 + ML-DSA-44 composite, RSA + ML-DSA concatenation)
are not registered as static rows. Arbitrary KEM pairs can be declared in
config with `define-kem`
([#112](https://github.com/baentsch/hybrid-provider/issues/112); see
[USAGE.md](USAGE.md#declaring-an-experimental-hybrid-kem-define-kem)):
operation-only, `combiner=concat`, never shadowing a standardized identifier.
Private identifiers and declared signatures stay later work
([Tracking](#tracking)).

**PQ/PQ hybrids.** RFC 9794 defines *PQ/PQ* as a hybrid whose components are
**both** post-quantum. No PQ/PQ construction is standardized: for **KEMs** the
generic combiner drafts are explicitly PQ/T (Chempat and
`draft-irtf-cfrg-hybrid-kems` each pair one post-quantum with one *traditional*
component), and for **signatures** RFC 9955 supplies only the taxonomy
(concatenation / nesting / fusion, PQ/PQ permitted) with no concrete combiner.
So PQ/PQ lives entirely on this experimentation surface. One is now realized *by
construction*: `hqc3_mlkem768_expxwing` (§3.5) runs the X-Wing SHA3-256 combiner over
ML-KEM-768 + HQC-3 — a native KEM in both slots (`alg1_is_kem`) — operation-only,
no interop peer, no KAT. It is **not** X-Wing (PQ/T) and **not** Chempat (PQ/T);
it reuses their combiner shape off their scope, so the "security = weakest
component" caveat applies with no formal binding claim. It is parked (#211): with
no seed form, the binding properties MAL-BIND-K-PK/K-CT do not hold for it (the
combiner leaves out HQC's ciphertext and public key), until a component provider
generates HQC keys from a seed.

PQ/PQ *signatures* are now realized the same way. The hybrid-sig sign/verify path
is **slot-symmetric**: each component is handled as digest-taking (classical
ECDSA/RSA over an external digest) or md-less (any PQ/EdDSA, signing the message
directly) by its own kind, so either slot may be digest-taking or md-less
([#114](https://github.com/baentsch/hybrid-provider/issues/114) — the component-1
crypto-path generalization). Construction is slot-symmetric too: each slot carries
its own group (`alg1_group`/`alg2_group`), so a classical **EC** component may
occupy either slot, while RSA or any PQ algorithm is groupless
([#125](https://github.com/baentsch/hybrid-provider/issues/125) — the
construction-symmetry follow-up). Four provider-private rows exercise it, under the
same `uint32(len1) || sig1 || sig2` wire layout (the length prefix is on
component 1 regardless of kind, so a variable-length Falcon component 1 is handled
as naturally as ECDSA DER):

| Row | Components | Exercises |
|---|---|---|
| `mldsa65_falcon1024` | ML-DSA-65 + Falcon-1024 | md-less in both slots; variable-length component 2; a context string is refused (the Falcon half cannot honour it, so the hybrid fails closed) |
| `mldsa44_mayo1` | ML-DSA-44 + MAYO-1 | fixed+fixed md-less pair |
| `falcon512_mayo1` | Falcon-512 + MAYO-1 | variable-length md-less component 1; a pair whose components do **not** honour a context string, so the hybrid refuses one (fails closed) |
| `mldsa65_p256` | ML-DSA-65 + P-256 | a classical **EC** (digest-taking) half in slot 2, via `alg2_group`; md-less + digest-taking, PQ-first |

No standard defines a PQ/PQ concatenation signature (RFC 9955 gives only the
taxonomy) and there is no interop peer, so these carry **private-use identifiers**
— an OID in this provider's `1.3.9999.99.*` arc and a TLS SignatureScheme in the
private-use range (`0xFFE5..`, the sub-block after the composite signatures) —
which make them serializable (X.509/PKCS8/CMS) and TLS-negotiable **within this
provider only** ([#126](https://github.com/baentsch/hybrid-provider/issues/126);
the round-trips are self-consistency, not cross-provider, and the code point /
security bits are self-asserted against the private-use range only, with no origin
peer). The advertised TLS security bits take the **min** of the two components'
NIST categories: a concatenation signature's forgery resistance is max *while both
schemes stand*, but a PQ/PQ pair exists to survive one being cryptanalytically
broken, and a rational adversary breaks the stronger half — so the honest
guaranteed floor is the weaker survivor (consistent with the "security = weakest
component" rule above; the classical×PQ rows, by the same "trusted survivor"
logic, advertise the PQ half's level because the classical half is the one quantum
is expected to break). The context
string, when set, is applied to every md-less component (so both halves of a PQ/PQ
pair); a component that does not support one ignores it (no hard failure), which
is why `falcon512_mayo1` cannot enforce separation across both halves. Arbitrary
PQ/PQ KEM pairs can be declared with `define-kem`
([#112](https://github.com/baentsch/hybrid-provider/issues/112)); declared
signatures are still later work.

### 3.5 Experimental CFRG hybrid KEMs — [`draft-irtf-cfrg-hybrid-kems-12`](https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/)

KEMs built on the CG framework of the CFRG hybrid KEM draft (§5.5: a nominal
group as the traditional component, the C2PRI combiner), the generic
construction that X-Wing (§2.5) instantiates, over component pairs no draft
defines. They run X-Wing's code, driven by their table row (`hybrid_kem_cfrg[]`).
Only CG is served; the draft's other three frameworks (UG, UK, CK) are tracked
in #215. Like everything
in §3 they are **experimental**: non-normative, under names of this provider,
operation-only (no OID, no TLS code point), with no test vectors and no
cross-implementation interop target.

| Algorithm | Components | Combiner label | Private key |
|---|---|---|---|
| `mlkem1024_x25519_cfrgxwing` | ML-KEM-1024 + X25519 | `hybrid-provider/MLKEM1024-X25519` | 32-byte seed (3.5+) |
| `mlkem1024_x448_cfrgxwing` | ML-KEM-1024 + X448 | `hybrid-provider/MLKEM1024-X448` | 32-byte seed (3.5+) |
| `hqc3_mlkem768_expxwing` | HQC-3 + ML-KEM-768 (**PQ/PQ**) | X-Wing's | components |

**Instances.** A framework *instance* fixes the CG construction (§5.5: C2PRI
combiner, a nominal group as the traditional component) to one PQ KEM, one
group and one label. The two `*_cfrgxwing` rows are instances of this provider's
own. The combiner hashes the label into every shared secret, and the framework
requires distinct instances to have distinct labels (§6.5.1), so each has its
own. Those labels are not registered: the Hybrid KEM Labels registry (§7) has
no private-use range, so the `hybrid-provider/` prefix keeps them clear of any
label it assigns. Their private keys are seeds only, under the same rules as
X-Wing's (§2.5). The ML-KEM-1024 seed is `d || z` as for ML-KEM-768 (concrete
draft §3.2.1). X25519's `RandomScalar` is the identity with `Nseed` 32
(concrete draft §3.1.2); X448 takes the same by analogy with `Nseed` 56, which
no draft specifies. The derandomized encapsulation takes the ML-KEM randomness
and then the group's ephemeral scalar, as X-Wing's does.

**Not an instance.** `hqc3_mlkem768_expxwing` uses the C2PRI combiner but
feeds X-Wing's label into it and has no seed form (#211). It is a **PQ/PQ**
pair with a native KEM in *both* slots (`alg1_is_kem`, see §3.4), parked until
HQC keys come from a seed. (The former `xwing_p256_mlkem768` row is replaced by
the concrete draft's MLKEM768-P256, §2.5.)

**Evidence.** The two instances have no test vectors. `hybrid_cfrg_test` checks
every seeded row, X-Wing included, against a reference written from the
framework's pseudocode over the default provider's standalone components: the
key generated from a seed has the encapsulation key of `expandDecapsKeyG(seed)`,
a derandomized encapsulation gives `ct_PQ || ct_T` and the C2PRI combiner's
secret under the row's label, and decapsulation recovers it. It also checks
that the instances' labels, with those the concrete draft registers, are
suffix-free (§7, §6.5.1), so also distinct, and that ours carry the
`hybrid-provider/` prefix. X-Wing's vectors tie that reference to the
specification. The seed-only rules are per row, so the two instances follow
them too (`hybrid_extract_test`, `hybrid_text_test`).

---

## 4. Future work — could be served

Specs that combine classical + PQ and fit the EVP-composition model but are **not
yet implemented**. No such spec is open at present. The one open future-work item is
a mechanism, not a spec (see [Tracking](#tracking)).

**Out of scope** (not an OpenSSL-provider concern):

- *Different transport:* RFC 10042 (PQ/T hybrid KEX for SSH — same primitives,
  SSH wire), RFC 9370 (IKEv2 multiple key exchanges).
- *Dual / parallel hybrid X.509:* `draft-truskovsky-lamps-pq-hybrid-x509`,
  `draft-sun-lamps-hybrid-scheme`, ITU-T X.509 "catalyst"
  (`subjectAltPublicKeyInfo` / `altSignature*`). These put two independent,
  ordinary signatures in one certificate, and public `X509`/`EVP` APIs already
  verify each half with existing signers. The hybrid guarantee needs path
  validation to require both signatures (RFC 9955, stripping). That belongs in
  libcrypto's X.509 logic, and providers have no hook there. Decided in
  [#111](https://github.com/baentsch/hybrid-provider/issues/111).

**Informational anchors:** RFC 9958 (PQC for Engineers),
RFC 9955 (hybrid-signature taxonomy — concatenation / nesting / fusion, and the
stripping / non-separability considerations; explicitly covers PQ/PQ pairs; ex
`draft-ietf-pquip-hybrid-signature-spectrums`), NIST SP 800-227 / SP 800-56C
(combiner guidance).

### Tracking

Each future-work item above is tracked as an issue:

| Issue | Scope |
|---|---|
| [#112](https://github.com/baentsch/hybrid-provider/issues/112) Runtime "define-a-hybrid" config mechanism | KEM pairs are done (`define-kem`, operation-only; §3.4). Left: declared signatures, optional private IDs |
| [#215](https://github.com/baentsch/hybrid-provider/issues/215) CFRG hybrid KEM frameworks UG, UK, CK | Serve the draft's other three frameworks beside CG (§3.5), experimental, with the binding each row reaches stated; cnf-declared instances with #112 |

---

## References

Grouped by stability — published standards first, then RFCs, then
work-in-progress Internet-Drafts. Every draft/standard mention in the project
README links to this section.

This is a **bibliography, not a list of implemented algorithms** — inclusion here
means the provider *touches* a reference in one of several roles, and being listed
is **not** a claim that we implement it: some are **implemented** constructions
(e.g. RFC 10024, RFC 10073, the composite ML-KEM draft, X-Wing, the HQC draft), some are
**consumed** component primitives supplied by other providers (FIPS 203/204/202,
RFC 7748/8017/8998/8446), and some are **terminology, conformance or future-work
anchors** (RFC 9794/9955, NIST SP 800-227/800-56C, `draft-irtf-cfrg-hybrid-kems`).
Which role each plays — and, for the implemented ones, the KAT or interop test
that proves it — is given by the catalogue in [§1](#1-ceded-to-the-default-provider-by-design)–[§4](#4-future-work--could-be-served)
above, not here.

**Published standards (NIST)**

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) — ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) — ML-DSA (Module-Lattice-Based Digital Signature Algorithm)
- [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) — SHA-3 / SHAKE (X-Wing and composite combiners)
- [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) — Recommendations for Key-Encapsulation Mechanisms
- [NIST SP 800-56C Rev. 2](https://csrc.nist.gov/pubs/sp/800/56/c/r2/final) — Key-Derivation Methods in Key-Establishment Schemes

**RFCs**

- [RFC 7748](https://datatracker.ietf.org/doc/rfc7748/) — Elliptic Curves for Security (X25519 / X448)
- [RFC 8017](https://datatracker.ietf.org/doc/rfc8017/) — PKCS #1 v2.2 (RSA, incl. RSA-OAEP)
- [RFC 8446](https://datatracker.ietf.org/doc/rfc8446/) — TLS 1.3 (private-use code-point ranges)
- [RFC 8998](https://datatracker.ietf.org/doc/rfc8998/) — ShangMi (SM) cipher suites for TLS 1.3 (SM2 curve)
- [RFC 9629](https://datatracker.ietf.org/doc/rfc9629/) — Using KEMs with CMS
- [RFC 9794](https://datatracker.ietf.org/doc/rfc9794/) — Terminology for PQ/T hybrid schemes (defines PQ/PQ, PQ/T)
- [RFC 9954](https://datatracker.ietf.org/doc/rfc9954/) — Hybrid Key Exchange in TLS 1.3 (shared-secret concatenation; ex `draft-ietf-tls-hybrid-design`)
- [RFC 9955](https://datatracker.ietf.org/doc/rfc9955/) — Hybrid Signature Spectrums (taxonomy; ex `draft-ietf-pquip-hybrid-signature-spectrums`)
- [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/) — PQ/T Hybrid Key Agreement for TLS 1.3 (ex `draft-ietf-tls-ecdhe-mlkem`)
- [RFC 10073](https://datatracker.ietf.org/doc/rfc10073/) — Composite ML-DSA for use in X.509 PKI (ex `draft-ietf-lamps-pq-composite-sigs`)

**Internet-Drafts (work in progress)**

Each draft is cited at the revision pinned in
[`test/spec_pins.txt`](test/spec_pins.txt), the one record of those revisions.
`scripts/check-spec-drift.py` keeps every citation in the repository at its
pin, the vendored vectors equal to what their regeneration scripts produce at
it, and flags a newer revision or an RFC weekly
([`spec-drift.yml`](.github/workflows/spec-drift.yml)).

- [draft-ietf-lamps-pq-composite-kem-24](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/) — composite ML-KEM
- [RFC 10082](https://www.rfc-editor.org/rfc/rfc10082) — composite ML-DSA in CMS (formerly draft-ietf-lamps-cms-composite-sigs)
- [draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) — X-Wing strongly-binding KEM combiner
- [draft-preussmattsson-tls-hqckem-03](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-hqckem/) — HQC-KEM hybrid TLS groups
- [draft-rosomakho-tls-ecdhe-mlkem512-01](https://datatracker.ietf.org/doc/draft-rosomakho-tls-ecdhe-mlkem512/) — ML-KEM-512 TLS groups
- [draft-preussmattsson-tls-mlkem1024-x448-04](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-mlkem1024-x448/) — ML-KEM/X448 TLS groups (MLKEM1024X448)
- [draft-stein-tls-secp384r1-mlkem768-00](https://datatracker.ietf.org/doc/draft-stein-tls-secp384r1-mlkem768/) — P-384/ML-KEM-768 TLS group (SecP384r1MLKEM768)
- [draft-song-lamps-pq-composite-frodokem-02](https://datatracker.ietf.org/doc/draft-song-lamps-pq-composite-frodokem/) — Composite FrodoKEM for X.509 (prototype OIDs)
- [draft-song-lamps-cms-composite-frodokem-02](https://datatracker.ietf.org/doc/draft-song-lamps-cms-composite-frodokem/) — Composite FrodoKEM in CMS (KEMRecipientInfo)
- [draft-irtf-cfrg-hybrid-kems-12](https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/) — generic PQ/T hybrid KEM frameworks
- [draft-irtf-cfrg-concrete-hybrid-kems-04](https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/) — concrete instances (MLKEM768-P256, MLKEM768-X25519 = X-Wing, MLKEM1024-P384)
