# Hybrid Provider Design

## Overview

An external OpenSSL 3.x provider that implements hybrid post-quantum KEM and
hybrid post-quantum signature algorithms using **only the public EVP API**. By
delegating all cryptographic operations to sub-algorithms fetched via EVP, the
provider can combine algorithms from any installed provider (default, oqsprovider,
or others) in arbitrary pairings.

## Goals

1. Implement hybrid KEM: combine two component KEMs — typically a classical
   key-exchange/KEM with a PQ KEM, or (operation-only) two PQ KEMs
2. Implement hybrid signatures: combine two component signatures — a classical
   with a PQ one, or two PQ signatures (provider-private, under §3.4 identifiers)
3. Use only the public EVP API — no internal OpenSSL headers
4. Support arbitrary algorithm pairings from any provider
5. Interoperate with OpenSSL default provider's built-in hybrid KEMs
   (X25519MLKEM768, SecP256r1MLKEM768, MLKEM1024X448, SecP384r1MLKEM1024;
   OpenSSL before 4.2 names MLKEM1024X448 X448MLKEM1024)

## Design principles

Interoperability is the entire point of this work, split by algorithm family:

- **Hybrid family → interop with oqsprovider.** Names, TLS code points, X.509
  OIDs and wire formats are format-identical to upstream oqsprovider's GitHub
  `main`, exercised in-process (same OpenSSL libctx). The MLX KEM subset is the
  exception: it follows OpenSSL's default provider (IETF RFC 10024, ex
  draft-ietf-tls-ecdhe-mlkem, raw-concat), which is the interop peer for those
  three groups.
- **Composite family (LAMPS) → interop with external software** such as Bouncy
  Castle, out-of-process, validated via serialized DER/PEM artifacts and the
  draft's KAT vectors.
- **No newly-invented OID formats.** Every OID either matches an existing peer's
  assigned OID (oqsprovider's, or the LAMPS drafts') or reuses a private arc a peer
  already uses (the experimental composites live under `1.3.9999.99.*`, a leaf of
  the arc OQS uses for its own hybrids). Reusing an assigned or already-in-use
  private OID is interop; we never mint an OID no other implementation shares.

### Architecture constraint (both families)

The hybrid provider is a **composition layer only**, using the public EVP API. It
never assumes which provider supplies the PQ primitives:

- PQ primitives (ML-KEM/ML-DSA and the OQS research bases) come via EVP from
  **either oqsprovider or the default provider**, interchangeably — the default
  provider supplies ML-KEM/ML-DSA on OpenSSL 3.5+; oqsprovider supplies those plus
  FrodoKEM/BIKE/HQC/MAYO/… bases.
- **Classical crypto (ECDH/ECDSA/RSA/X25519/Ed25519) always comes from the
  default provider** via EVP.
- A combination is constructible as long as *some* loaded provider offers the
  named base PQ primitive.

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                   Application / TLS                  │
├─────────────────────────────────────────────────────┤
│                      EVP API                         │
├───────────┬───────────────────────┬─────────────────┤
│  default  │   hybrid-provider     │  oqsprovider    │
│  provider │                       │  (or any other) │
│           │  ┌─────────────────┐  │                 │
│  X25519   │  │ keymgmt:        │  │  ML-KEM-768    │
│  EC       │  │  HYBRID_KEY     │  │  ML-KEM-1024   │
│  Ed25519  │  │  {EVP_PKEY *a,  │  │  ML-DSA-65     │
│  RSA      │  │   EVP_PKEY *b}  │  │  ML-DSA-87     │
│  ML-KEM   │  │                 │  │  ...            │
│  ML-DSA   │  │ kem:            │  │                 │
│           │  │  encaps/decaps  │  │                 │
│           │  │  via EVP calls  │  │                 │
│           │  │                 │  │                 │
│           │  │ signature:      │  │                 │
│           │  │  sign/verify    │  │                 │
│           │  │  via EVP calls  │  │                 │
│           │  └─────────────────┘  │                 │
└───────────┴───────────────────────┴─────────────────┘
              ▲                   │
              │   EVP_PKEY_*()    │
              └───────────────────┘
           (calls back into EVP layer
            to reach sub-algorithms
            from ANY provider)
```

## Provider Initialization

```c
int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                       const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out,
                       void **provctx);
```

During init, the provider:
1. Extracts `OSSL_FUNC_core_get_libctx` from the `in` dispatch table
2. Obtains the application's `OSSL_LIB_CTX` — all subsequent EVP calls use this
3. Reads optional component property queries from its config section via
   `OSSL_FUNC_core_get_params` (see "Component provider selection")
4. Allocates a provider context holding `libctx` and configuration
5. Withdraws what it cannot or should not serve: the seed-keyed rows below 3.5
   (`OPENSSL_SEED_API_AVAILABLE`), every hybrid signature below 3.2
   (`HYBRID_HAVE_TLS_SIGALG`: no TLS-SIGALG there), and with cede-to-default what
   the default provider serves (see "Cede-to-default")
6. Returns the provider dispatch table via `out`

### Component provider selection

By default the hybrid provider fetches its sub-algorithms with whatever
property query the caller passes (the key's `propq`, e.g. from
`EVP_PKEY_CTX_set_params(OSSL_PKEY_PARAM_PROPERTIES)`). In flows that expose
only a single property query — notably TLS, where the `SSL_CTX` query selects
the hybrid group but is not propagated into key generation — that is not enough
to independently steer the PQ and classical components to specific providers.

To make this configurable without any change to OpenSSL itself, the provider
reads two optional keys from its config section:

```ini
[hybrid_sect]
module         = /path/to/hybrid.so
activate       = 1
alg1-propquery = provider=default        # component 1 (e.g. X25519 / EC)
alg2-propquery = provider=oqsprovider    # component 2 (e.g. ML-KEM / ML-DSA)
```

The mapping is **positional**: `alg1-propquery` is used for every fetch of the
first component (`alg1`) and `alg2-propquery` for the second (`alg2`) — in key
generation, import, TLS advertising, and the KEM/signature operations alike.
Naming the keys by slot rather than by "classical"/"PQ" keeps them correct for a PQ/PQ row (§3.4),
whose `alg1` is itself post-quantum. Each falls back to the key's `propq` when
its config key is absent, so the default behaviour is unchanged.
Because the values come from configuration (not the per-operation query), they
also take effect on the TLS path. This is preferred over propagating the
selection query into key generation in libcrypto, which would change keygen
semantics for every provider and break callers that use a mandatory
`provider=` query to select a composing algorithm.

The provider dispatch table exposes:
- `OSSL_FUNC_PROVIDER_TEARDOWN`
- `OSSL_FUNC_PROVIDER_GETTABLE_PARAMS` / `OSSL_FUNC_PROVIDER_GET_PARAMS`
- `OSSL_FUNC_PROVIDER_QUERY_OPERATION`
- `OSSL_FUNC_PROVIDER_GET_CAPABILITIES` (for TLS group/sigalg registration)

## Algorithm Configuration

Hybrid algorithm pairings are defined at compile time with a table-driven
approach. Each entry specifies:

Component **sizes are not stored in the identity table** — they live as
machine-generated constants (`hybrid_kem_sizes[]` / `hybrid_sig_sizes[]`,
CI-verified against live component keygens by `hybrid_sizes_test`), so a new
hybrid needs only its component identity in the master list, not hand-typed
lengths. The table rows carry only identity plus the parameters that fix the wire
format:

```c
typedef struct {
    const char *name;            /* e.g., "X25519" / "MLKEM768" */
    const char *group;           /* EC group (e.g. "P-256"); NULL otherwise */
    int         is_kem;          /* 0 = key-exchange, 1 = native KEM */
} HYBRID_KEM_COMPONENT;

typedef struct {
    const char *hybrid_name;     /* e.g., "X25519MLKEM768" */
    unsigned    n_comp;          /* component count (2 today; <= HYBRID_MAX_COMP) */
    HYBRID_KEM_COMPONENT component[HYBRID_MAX_COMP]; /* logical order */
    unsigned char wire[HYBRID_MAX_COMP]; /* wire position -> logical comp index */
    int         tls_codepoint;   /* TLS group code point, 0 if none */
    int         security_bits;   /* advertised for the TLS group */
    const char *oid;             /* X.509 OID, or NULL if not key-file encodable */
} HYBRID_KEM_INFO;
```

The components are listed in logical order; `wire[]` is the concatenation order
(it replaces the earlier single `alg2_slot` bit — the components taken in
`wire[]` order *are* the wire layout).

For signatures:

```c
typedef struct {
    const char *hybrid_name;     /* e.g., "p256_mldsa44" */
    const char *alg1_name;       /* "EC"/"RSA" or a PQ alg name (either slot) */
    const char *alg1_group;      /* EC group (e.g. "P-256"); NULL for RSA / PQ */
    const char *alg2_name;       /* e.g. "MLDSA44" (or a classical name) */
    const char *alg2_group;      /* EC group for an alg2 EC component; else NULL */
    int         nist_level;      /* digest for a digest-taking half; PQ/PQ: secbits (min) */
    const char *oid;             /* X.509 OID (private-use arc for §3.4 rows); NULL = op-only */
    int         tls_codepoint;   /* TLS SignatureScheme code point (0 if none) */
} HYBRID_SIG_INFO;
```

### KEM algorithms

The MLX hybrids below match the OpenSSL default provider's wire format
(RFC 10024, ex draft-ietf-tls-ecdhe-mlkem) and are the interop baseline:

| Hybrid Name          | Component 1 | Component 2   | Slot Order         |
|----------------------|-------------|---------------|--------------------|
| X25519MLKEM768       | X25519 (KX) | ML-KEM-768    | ML-KEM first       |
| MLKEM1024X448        | X448 (KX)   | ML-KEM-1024   | ML-KEM first       |
| SecP256r1MLKEM768    | EC P-256    | ML-KEM-768    | EC first           |
| SecP384r1MLKEM1024   | EC P-384    | ML-KEM-1024   | EC first           |
| curveSM2MLKEM768     | curveSM2    | ML-KEM-768    | curveSM2 first     |

`curveSM2MLKEM768` (RFC 8998 SM2 curve) is a default-provider group added in
OpenSSL 4.0. Its classical half is the dedicated `curveSM2` EVP keytype, present
only in the default provider of OpenSSL 4.0+ and absent under FIPS, so the row is
runtime-gated by the capability operability probe (like the oqsprovider-only
research KEMs): advertised and serveable only where `curveSM2` is fetchable.

Beyond these, the provider registers the full oqsprovider-compatible hybrid-KEM
matrix — ML-KEM (incl. brainpool curves), FrodoKEM, BIKE and HQC combinations —
matching oqsprovider's names, OIDs and TLS code points. The list also carries the
X-Wing-style rows that run X-Wing's C2PRI combiner
(`draft-irtf-cfrg-hybrid-kems`; the two `*_cfrgxwing` rows are framework
instances with unregistered labels and seed forms, `hybrid_kem_cfrg[]`; STANDARDS §3.5), including `hqc3_mlkem768_expxwing` — a **PQ/PQ** KEM with a native PQ KEM in *both*
slots (`alg1_is_kem`), operation-only with no OID or code point, the KEM analogue
of the PQ/PQ signature rows (§3.4). The authoritative list is `HYBRID_KEM_LIST`
in `hybrid_prov.h`; the README enumerates them.

### Signature algorithms

OpenSSL has no built-in hybrid signatures, so for the classical×PQ families the
provider uses oqsprovider's naming and wire format (classical component first, PQ
component second). The classical component is ECDSA on the named curve or
RSA-3072 — there are **no** EdDSA concatenation hybrids. The core ML-DSA set:

| Hybrid Name      | Component 1     | Component 2 |
|------------------|-----------------|-------------|
| p256_mldsa44     | ECDSA P-256     | ML-DSA-44   |
| rsa3072_mldsa44  | RSA-3072        | ML-DSA-44   |
| p384_mldsa65     | ECDSA P-384     | ML-DSA-65   |
| p521_mldsa87     | ECDSA P-521     | ML-DSA-87   |

The full matrix additionally pairs the same classical curves with the research
PQ signatures from oqsprovider — Falcon (incl. padded), MAYO, UOV, SNOVA and
MQOM3. Because the sign/verify path is slot-symmetric (see *Operation:
Signature*), the list also carries four provider-private rows that no other
provider serves: three **PQ/PQ** pairs (`mldsa65_falcon1024`, `mldsa44_mayo1`,
`falcon512_mayo1`) with a post-quantum algorithm in *both* slots — the signature
analogue of `hqc3_mlkem768_expxwing` — and `mldsa65_p256`, a PQ-first row with the
classical EC half in slot 2. Having no interop peer, these carry **private-use
identifiers** (an OID in the `1.3.9999.99.*` arc + a `0xFFE5..` TLS code point) so
they serialize and negotiate within this provider; their advertised TLS security
bits take the min of the two components' categories (§3.4). The authoritative list
is `HYBRID_SIG_LIST` in `hybrid_prov.h`.

### Composite signatures (LAMPS)

An optional, build-flag-gated (`-DHYBRID_COMPOSITE`, default on) capability *of
this same provider* implements composite ML-DSA
(RFC 10073). The **standardized** tier needs OpenSSL
3.5+ (it serializes the PQ private key as its ML-DSA/ML-KEM seed via the 3.5 seed
API); the **experimental** tier serializes the raw private key and so runs from
the oqsprovider floor (3.2+). Below
3.5 the standardized tiers self-deactivate at
registration (`OPENSSL_SEED_API_AVAILABLE` in `hybrid_prov.h`), leaving only the
experimental composite signatures and KEMs (the composite ML-KEM family has the
same two-tier split — standardized ML-KEM 3.5+, experimental FrodoKEM/BIKE/HQC
3.2+ — plus a third, **prototype** tier: composite FrodoKEM from
draft-song-lamps-pq-composite-frodokem under the corpus's prototype OIDs, raw
private key, 3.2+).

#### Precondition: a PQ component must be reconstructable from its serialized private

A composite key held only in private form (loaded from PKCS#8) must still yield
its public key: issuing a self-signed certificate, exporting the SPKI, or
re-publishing the public all need it. The composite public is `pqPub||tradPub`;
the classical half always re-derives its public from its private (EC/RSA/Ed, by
construction), so the **PQ component is the sole gate**. Hence the precondition
for any algorithm to serve as a composite PQ component: *its provider must be able
to reconstruct the full keypair — public included — from the serialized private
material.* Without it a loaded private key is write-only (can sign/decapsulate,
cannot produce its own certificate).

This is **not** a seed requirement. It is satisfied by any serialization the
provider can rebuild from: a seed it re-expands (ML-DSA/ML-KEM), a private that
structurally contains the public, or an explicit `priv||pub` concatenation. The
standardized tier meets it with the draft-mandated seed. The experimental research
algorithms do **not**: with the current component provider the public is
unrecoverable from the bare private — `OQS_SIG` exposes no private→public (nor any
deterministic keygen) and `OQS_KEM` only a seed-based `keypair_derand`, so
oqsprovider's private-only `fromdata` leaves the public empty for *every* research
alg tested (Falcon/MAYO/CROSS/OV/SNOVA/MQOM2, Frodo/BIKE/HQC). Closing that at the
provider is largely infeasible (per-scheme upstream liboqs work, some needing a
secret-key format change), and would anyway make our composability depend on one
provider's capability. So the experimental tier satisfies the precondition itself,
provider-agnostically, by carrying the public explicitly: the private encoding is
`pqPriv||pqPub||tradPriv` (keyed off `COMPOSITE_PQ_CARRIES_PUB`), reconstructed via the shared
`hybrid_component_load_privpub` — the same device the concatenation hybrids use
("the public handed to the provider so a research keytype that cannot re-derive it
still loads"). This is our own experimental arc, so there is no external interop to
honour; the standardized `seed||tradPriv` single-wrap stays byte-exact. The
prototype tier meets the precondition the second way: composite FrodoKEM's
private key is FrodoKEM's expanded key `s||pk||S^T||pkh`, so the public key is
taken from inside it at a fixed offset (`COMPOSITE_PQ_PUB_IN_PRIV`, the row's
`pq_pub_at`, which `hybrid_sizes_test` checks against a live key) and handed to
the provider the same way. The draft's `frodoSK||tradSK` stays byte-exact.

Unlike the concatenation hybrids, composite
uses the draft's message representative and raw-concat serialization, keyed off
`COMPOSITE_SIG_LIST` in `composite_sig_prov.h`:

```
M' = Prefix || Label || len(ctx) || ctx || PH(M)
  Prefix = "CompositeAlgorithmSignatures2025"   (fixed ASCII, whole-scheme separator)
  Label  = per-combo, e.g. "COMPSIG-MLDSA44-ECDSA-P256-SHA256"
  PH     = per-combo prehash (SHA-256/512, SHAKE256, …)
mldsaSig = ML-DSA.Sign(mldsaSK, M', ctx=Label)   tradSig = Trad.Sign(tradSK, M')
pubkey = mldsaPK || tradPK   privkey = mldsaSeed || tradSK   sig = mldsaSig || tradSig
```

The whole concatenation is wrapped in a single SPKI BIT STRING /
`OneAsymmetricKey` OCTET STRING under one composite OID (component sizes are fixed
per OID, so the split is unambiguous). It implements the **full RFC 10073
standardized matrix** — 18 combos, OIDs `1.3.6.1.5.5.7.6.37`…`.54`: ML-DSA-44/65/87
paired with RSA-2048/3072/4096 (both RSA-PSS and RSA-PKCS#1 v1.5), ECDSA on
P-256/P-384/P-521 and brainpoolP256r1/P384r1, and Ed25519/Ed448.

**Generic over the PQ component, two-tier.** The combiner has zero ML-DSA
hardcoding — it reads a `COMPOSITE_SIG_LIST` row (label, prehash, PQ private-key
form, tier) and delegates to both components via EVP, exactly like the hybrid
master list. This lets the same machinery span research PQ signatures. The tiers
are never blurred:

| Tier | PQ component | OID arc | Wire contract |
| --- | --- | --- | --- |
| **standardized** | ML-DSA only | IANA/LAMPS registered (`…6.37`–`.54`) | byte-exact vs BouncyCastle / future OpenSSL-native; normative |
| **experimental** | any other PQ sig — one per NIST level per OQS family: Falcon (padded), MAYO, CROSS, UOV, SNOVA, MQOM3 | disjoint private arc `1.3.9999.99.*` (a leaf of the arc OQS uses for its own hybrids) | non-normative; interop only with this provider (oqsprovider supplies the PQ components but implements no composites) |

The experimental tier reuses the draft's construction with one difference: its
PQ components (Falcon, MAYO, …) have no context-string input, so they sign `M'`
alone, with no `ctx=Label`. The Label still binds them, inside `M'`. The
standardized tier sets ML-DSA's `ctx=Label` after init, where a refusal fails
closed rather than being skipped.

The split keeps *cede-to-default* symmetric with the hybrid family (see Future
work): when OpenSSL ships native composite (ML-DSA only), the standardized subset
can be ceded cleanly while the experimental arc stays, and no experimental combo
can ever be mistaken for a standards-track OID.

**Packaged as a capability, not a separate provider.** Composite ships inside
this provider behind a build flag rather than as its own `composite.so`, because
the spec is published (RFC 10073), the matrix is bounded,
and deployment-surface isolation needs only a build flag (the `HYBRID_KEM_ENCODERS`
precedent) — a separate provider would just duplicate the shared two-`EVP_PKEY`
core. It is validated against the draft's published KAT vectors
(`composite_sig_kat_test`). See `composite_sig_prov.h`.

### Hybrid vs. composite: when to use which

Both families combine two algorithms (typically a classical and a PQ one) for the
same reason — defense-in-depth that is deployable now (if either component is later broken, the
other still holds). They are **not redundant**: they sit at different layers and
interoperate with different ecosystems, and neither is faster (both are
primitive-bound; composition glue is small — ~1.0×, up to ~1.2× for the fastest
KEMs, and the hybrid is at parity with oqsprovider's own hybrid — see *Performance*).

| | Hybrid (concatenation) | Composite (LAMPS) |
| --- | --- | --- |
| **KEM role** | TLS 1.3 hybrid key exchange (RFC 10024 / MLX); registered TLS named groups (`HYBRID_KEM_INFO.tls_codepoint`) | PKI / CMS only; SPKI OID, **no** TLS key-exchange codepoint (composite KEM rows leave `COMPOSITE_INFO.tls_codepoint` 0) |
| **Signature role** | oqsprovider-compatible concat sigs; any PQ family | X.509 / CMS certificate signatures; standardized tier is ML-DSA-only |
| **Binding** | two independent signatures with a length prefix (separable) | joint message representative `M'` — **non-separable** |
| **Interop peer** | default provider + oqsprovider (TLS wire, OQS ecosystem) | LAMPS implementations (BouncyCastle, future OpenSSL-native) in certificates |
| **Standardization** | MLX KEM is IETF-standard (RFC 10024); concat sigs follow the oqsprovider convention | IETF/LAMPS standards-track (composite-sigs RFC 10073, draft-ietf-lamps-pq-composite-kem-24) |
| **Performance** | primitive-bound; ~1.0× glue (up to ~1.2× fastest KEMs), at parity with oqsprovider's own hybrid | primitive-bound; ~1.0× glue incl. one SHA3-256 combiner pass (up to ~1.2× fastest KEM) |

**Can the hybrids be dropped in favour of composites only? No.**

- **Hybrid KEMs cannot be dropped.** They are the standardized TLS 1.3 hybrid
  key-exchange mechanism; composite ML-KEM is a PKIX/S-MIME (LAMPS) mechanism with
  no TLS key-exchange role or codepoint. Removing them would remove interoperable
  TLS hybrid key exchange — this provider's baseline mandate.
- **Hybrid signatures are the droppable family** for PKI, where composite is both
  standardized and cryptographically stronger (non-separable binding). They are
  retained for oqsprovider wire-format interop and for PQ breadth (many families
  in one concat format vs. standardized composite's ML-DSA-only) — not for speed.

So the two families are a *layer / ecosystem* choice (TLS wire + OQS interop vs.
PKI/CMS + LAMPS interop), not duplication.

## Hybrid Key Structure

```c
typedef struct hybrid_key_st {
    OSSL_LIB_CTX *libctx;
    char *propq;
    const void *info;        /* HYBRID_KEM_INFO or HYBRID_SIG_INFO */
    int is_kem;              /* 1 = KEM hybrid, 0 = SIG hybrid */
    const HYBRID_CFRG *cfrg; /* C2PRI combiner + seed form (hybrid_kem_cfrg[]);
                              * NULL: concatenation */
    EVP_PKEY *comp[HYBRID_MAX_COMP]; /* components in LOGICAL order; [0] == alg1,
                                      * [1] == alg2, … (issue #135) */
    unsigned n_comp;         /* component count (2 for most rows; <= HYBRID_MAX_COMP) */
    unsigned int state;      /* HYBRID_HAVE_NOKEYS / PUBKEY / PRVKEY */
    const HYBRID_SIZES *sizes; /* -> this variant's constant size-table row */
    const char *comp_propq[HYBRID_MAX_COMP]; /* per-component propq, by logical index */
} HYBRID_KEY;

#define HYBRID_HAVE_NOKEYS  0
#define HYBRID_HAVE_PUBKEY  1
#define HYBRID_HAVE_PRVKEY  2
```

Components are accessed only through `HYBRID_KEY_COMP(k, i)` / `HYBRID_KEY_NCOMP(k)`
(a logical-order array, sized to the `HYBRID_MAX_COMP` bound; only the first
`n_comp` entries are populated). Component sizes are compile-time constants
(`sizes` points at this variant's row in the constant `hybrid_kem_sizes[]` /
`hybrid_sig_sizes[]` table). `comp_propq[i]` are borrowed pointers into the
provider context that steer per-component (by logical slot) provider selection
(see "Component provider selection"), each falling back to `propq` when unset.

Each `EVP_PKEY` is obtained via EVP and may come from any provider.

## Operation: keymgmt

The keymgmt implementation manages the hybrid `HYBRID_KEY`.

### Key Generation (`keymgmt_gen`)

```c
key->key1 = EVP_PKEY_Q_keygen(libctx, propq, info->alg1_name, info->alg1_group);
key->key2 = EVP_PKEY_Q_keygen(libctx, propq, info->alg2_name, info->alg2_group);
```

This pattern is identical to what OpenSSL's MLX keymgmt uses internally.

### Key import and export (`keymgmt_import`, `keymgmt_export`)

[KEYS.md](KEYS.md) gives every family's public key, private key, ciphertext and
signature bytes, and diagrams each path a key takes: generation, use, import
and export as `OSSL_PARAM`s, and SPKI / PKCS#8 key files. The design choices
behind those layouts:

- **Hybrid KEMs** take the components' raw keys concatenated in wire order, as
  the default provider's hybrid KEMs (MLX) do, so keys move between the two.
  Their public key is the TLS key share of RFC 10024 (ex
  draft-ietf-tls-ecdhe-mlkem). An EC component's private key is an integer;
  its slot holds the scalar big-endian at the width MLX's tables give it
  (#162). Whether a component takes its private key as octets or as an
  integer is read from its own import types, so no key type is named.
- **Hybrid signatures** take oqsprovider's blobs, `UINT32(len1)` followed by the
  components, so a key can move between the two providers (as libcrypto does
  when one provider's key meets the other's operation). The one length prefix
  fits two components (`HYBRID_BLOB_NCOMP`); a hybrid with more would need a
  layout with more lengths.
- **Seeded CFRG rows** (`X-Wing`, `*_cfrgxwing`) take and give only the seed:
  the expanded key must not leave the provider (draft-connolly-cfrg-xwing-kem).
- **Composite** keys use the LAMPS drafts' layouts, the only specified key
  formats for hybrids; no spec defines a hybrid KEM private key or the
  signature blobs, which follow the implementations these keys move between.

Import fills an empty key only; it never replaces material. Each component is
loaded through EVP under its own slot's property query.

### Component extraction and composition

`keymgmt_export` and the SPKI/PKCS8 encoders emit the *combined* key. For callers
that need an individual component as a first-class, usable `EVP_PKEY` — not an
opaque slice of the concatenated blob — the key also exposes gettable,
provider-specific params (shared by the hybrid and composite families), for both
the public and the private half:

- `HYBRID_PKEY_PARAM_CLASSIC_PUB`  (`"hybrid-classic-pub-spki"`)  — SPKI DER
- `HYBRID_PKEY_PARAM_PQ_PUB`       (`"hybrid-pq-pub-spki"`)       — SPKI DER
- `HYBRID_PKEY_PARAM_CLASSIC_PRIV` (`"hybrid-classic-priv-pkcs8"`) — PKCS#8 DER
- `HYBRID_PKEY_PARAM_PQ_PRIV`      (`"hybrid-pq-priv-pkcs8"`)      — PKCS#8 DER

The classic/pq pair is the two-component view (classical == component 0, PQ ==
component 1). An N>2-component hybrid has no single classical/PQ half, so each
logical component `i` is *also* reachable under an index-keyed name
`"hybrid-comp{i}-pub-spki"` / `"hybrid-comp{i}-priv-pkcs8"` (0 ≤ `i` <
`HYBRID_MAX_COMP`; issue #135 item 11). The indexed names are populated for every
arity, so a caller that does not care about the classical/PQ distinction can use
them uniformly.

Each returns the component's own standalone encoding — the public half as a
`SubjectPublicKeyInfo` (`i2d_PUBKEY`), the private half as a PKCS#8
`PrivateKeyInfo` (`EVP_PKEY2PKCS8`) — produced by the underlying component's own
provider encoder, so this stays EVP-only and provider-agnostic. A caller
reconstructs a standalone key it can use directly:

```c
size_t n = 0;
EVP_PKEY_get_octet_string_param(hybrid, "hybrid-pq-pub-spki", NULL, 0, &n);
unsigned char *der = OPENSSL_malloc(n);
EVP_PKEY_get_octet_string_param(hybrid, "hybrid-pq-pub-spki", der, n, &n);
const unsigned char *p = der;
EVP_PKEY *pq = d2i_PUBKEY_ex(NULL, &p, n, libctx, NULL);   /* standalone ML-DSA/ML-KEM */
```

The private (PKCS#8) blobs carry key material; a caller must cleanse them after
use, as the provider does internally. Extraction requires the component's provider
to actually produce a standalone encoding for that algorithm: ML-KEM/ML-DSA
(default) and the oqs *signature* families do, but the oqs research *KEMs*
(FrodoKEM/BIKE/HQC) do not — no standalone `SubjectPublicKeyInfo`/PKCS#8 encoding
is available for them even with oqsprovider's `OQS_KEM_ENCODERS` build option
enabled (those algorithms carry no OID for the encode path), so those components
are not individually serializable and the combined PKCS8/SPKI encoders remain the
only way to serialize them. None of this is hardcoded: the extraction params
return whatever the component's provider encodes, and `hybrid_extract_test`
decides at runtime — a row skips only after proving a *standalone* key of that PQ
algorithm cannot itself be encoded, so a component that is serializable but fails
to extract is a hard failure, never a silent skip.

**Inner == standalone.** The bytes a component contributes to the container equal
that component's standalone encoding. For the hybrid family the concatenated
`OSSL_PKEY_PARAM_PUB_KEY` is exactly `raw(comp_a) || raw(comp_b)`; for the
composite family the SPKI `BIT STRING` is exactly `pqPub || tradPub` (RFC 10073).
`hybrid_extract_test` asserts this across every row of the master tables: it
extracts both halves (public and private) as standalone keys, checks the extracted
private and public agree (`EVP_PKEY_eq`), and **recomposes** the container by
concatenating the two components' raw public keys and re-importing them through
`EVP_PKEY_fromdata()`, then checks the result compares equal to the original — the
inverse of extraction.

### Other keymgmt functions

- `has`: checks `key->state`
- `match`: compares via `EVP_PKEY_eq()` on both components
- `dup`: uses `EVP_PKEY_dup()` on both components
- `get_params`: reports bits, security_bits, max_size from component info

## Operation: KEM

### Two sub-algorithm modes

Component 1 (`alg1`) may be either — the mode is recorded per row by
`alg1_is_kem`, not inferred from whether the component is classical or PQ (for a
PQ/PQ KEM such as `hqc3_mlkem768_expxwing`, `alg1` is itself a native PQ KEM):

1. **Native KEM** (has `EVP_PKEY_encapsulate`/`EVP_PKEY_decapsulate`) — used
   directly.

2. **Key Exchange** (X25519, ECDH — has `EVP_PKEY_derive`) — wrapped as KEM:
   - **Encapsulate**: generate ephemeral keypair, extract its public key as
     "ciphertext", derive shared secret via `EVP_PKEY_derive`. The ephemeral
     key is generated by the row's algorithm name and group, as keygen makes
     the component, not from the recipient key's parameters: a component
     provider without `OSSL_FUNC_KEYMGMT_GEN_SET_TEMPLATE` would otherwise
     generate its default curve.
   - **Decapsulate**: load peer's public key from "ciphertext", derive shared
     secret via `EVP_PKEY_derive`

In both KEM families, every ciphertext, shared secret and key-exchange public key
a component returns must have the expected length (`hybrid_kem_len_ok()`).
Otherwise the operation fails and names the component: with a secret of another
length, for example without its leading zero bytes, it would succeed here but not
match the peer's.

### Encapsulate

```
1. If alg1 is key-exchange:
     ctx = EVP_PKEY_CTX_new_from_name(libctx, alg1_name, propq)
     EVP_PKEY_keygen_init(ctx), set alg1_group → EVP_PKEY_keygen(ctx, &ephemeral)
     Extract ephemeral public key → ctext[slot1]
     EVP_PKEY_derive_init(ctx) on ephemeral
     EVP_PKEY_derive_set_peer(ctx, key1)
     EVP_PKEY_derive(ctx, ...) → shsec[slot1]
   If alg1 is native KEM:
     ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key1, propq)
     EVP_PKEY_encapsulate_init(ctx, NULL)
     EVP_PKEY_encapsulate(ctx, ctext[slot1], shsec[slot1])

2. Same for alg2 (always native KEM for PQ):
     EVP_PKEY_encapsulate_init / EVP_PKEY_encapsulate

3. Output:
     ctext = ctext[slot0] || ctext[slot1]
     shsec = shsec[slot0] || shsec[slot1]
```

### Decapsulate

```
1. If alg1 is key-exchange:
     Load peer public key from ctext[slot1]
     EVP_PKEY_derive_init on own private key
     EVP_PKEY_derive_set_peer(ctx, peer_pub)
     EVP_PKEY_derive → shsec[slot1]
   If alg1 is native KEM:
     EVP_PKEY_decapsulate_init / EVP_PKEY_decapsulate

2. Same for alg2 (PQ KEM):
     EVP_PKEY_decapsulate_init / EVP_PKEY_decapsulate

3. Output:
     shsec = shsec[slot0] || shsec[slot1]
```

### Wire Format Compatibility

For interoperability with OpenSSL's built-in MLX KEM, the byte layout must match
exactly. From analysis of `mlx_kem.c`:

| Algorithm          | ml_kem_slot | Ciphertext layout              | Shared secret layout        |
|--------------------|-------------|--------------------------------|-----------------------------|
| X25519MLKEM768     | 0           | mlkem_ct ‖ x25519_pub          | mlkem_ss ‖ x25519_ss        |
| MLKEM1024X448      | 0           | mlkem_ct ‖ x448_pub            | mlkem_ss ‖ x448_ss          |
| SecP256r1MLKEM768  | 1           | ec_pub ‖ mlkem_ct              | ec_ss ‖ mlkem_ss            |
| SecP384r1MLKEM1024 | 1           | ec_pub ‖ mlkem_ct              | ec_ss ‖ mlkem_ss            |
| curveSM2MLKEM768   | 1           | sm2_pub ‖ mlkem_ct             | sm2_ss ‖ mlkem_ss           |

### N-component concatenation (2→N generalization)

Historically the hybrid key held exactly two components (`key1`/`key2`,
`a1_*`/`a2_*` sizes, a single `alg2_slot` bit). That has been generalized to an
ordered list of *N* components, motivated by the project's experimentation goal
and concretely by draft-preussmattsson-tls-hqckem (issue #131), whose two
PQ/PQ/T groups (`HQCKEM192MLKEM768X25519`, `HQCKEM256MLKEM1024X448`) concatenate
three components (keygen/encaps/decaps and the raw `ENCODED_PUBLIC_KEY` key share).
The draft's IANA code points are still TBD, so these — and the four 2-component HQC
groups — carry provisional **private-use** TLS code points (`0xfefa…0xfeff`) so they
can be driven through real TLS 1.3 self-handshakes; `oid = NULL` (not key-file
serializable). The
generalization is deliberately scoped so it stays an *honest* mechanism rather
than a disguised third slot:

- **Only the concatenation combiner is N-ary.** RFC 9954/10024 concat is "fixed-
  length component blobs, in order," which maps 1:1 onto a wire-ordered list of
  any length. The C2PRI combiner (X-Wing and the other CFRG framework rows,
  `hybrid_kem_cfrg[]`) is defined for exactly one PQ + one traditional
  component and has no N-ary form; it asserts `n_comp == 2`. N applies to
  concat, not to every combiner.

- **The component list drives the wire layout.** Each component carries its own
  `{name, group, is_kem}` in a logical-order array, paired with a `wire[]`
  permutation (wire position → logical component index); the dispatch is a loop
  over wire positions resolved through `hybrid_wire_to_comp()`. This *removes*
  `alg2_slot`: the per-row 0/1 bit existed only because a two-element
  representation could not express wire order directly (hence `X25519MLKEM768` is
  PQ-first while `SecP256r1MLKEM768` is classical-first — same primitives,
  opposite order). An N-entry `wire[]` expresses any order uniformly, while the
  logical-order component/size arrays keep the `HYBRID_COMP_ALG1/ALG2` indexing
  (and the kind-based classical/PQ split) unchanged from the 2-component code.

- **Two components stay byte-identical.** A two-element list under the concat
  combiner produces exactly today's bytes, so MLX interop (the table above) and
  every existing oqsprovider-compatible layout are preserved unchanged.

- **`HYBRID_MAX_COMP` is a small single-sourced bound (4).** Components live in
  fixed-size stack arrays and the decoder's untrusted-length split checks are
  bounded by it. "Experimentation" requires that the count is not hardcoded to 2,
  not that it is unbounded.

- **The signature path keeps `n_comp == 2`.** `HYBRID_KEY` is shared between the
  KEM and signature families, so the *data model* (component array) is uniform,
  but no multi-component signature is specified anywhere today; the sign/verify
  path asserts two components until a draft earns the generalization. No
  speculative signature-concat work.

- **Key-file serialization stays a classical+PQ pair (future work otherwise).**
  The generalization above applies to the *combiner* (keygen/encaps/decaps) and
  the in-memory key. The SPKI/PKCS8 *key-file* blob is separate: it mirrors
  oqsprovider's hybrid layout — a single `UINT32` classical-length prefix plus a
  single trailing PQ public key — which structurally holds exactly one classical
  and exactly one PQ component (the encoder/decoder reject anything else). So
  PQ-only (classical-less) and N>2 hybrid KEMs cannot be serialized in this
  format; they are operation-only, carry `oid = NULL`, and are served purely
  through the combiner, never reaching the encoder/decoder. This is **not** a gap
  for #131: its draft-preussmattsson HQC groups are ephemeral KEM-API/TLS key
  exchanges that are never written to a key file (`cp = 0`, `oid = NULL`).
  Encoding experimental PQ-only / N-component KEMs would need a self-defined,
  kind-agnostic per-component format plus provider-assigned OIDs (byte-identical
  to nothing upstream) — deliberate **future work**, out of scope for #135/#131.

- **Component-accessor params.** The standalone-component params
  (`hybrid-classic-pub-spki` etc.) are a two-component contract shared with the
  composite family and external consumers; the standardized two-component rows
  keep them. N>2 rows additionally expose *indexed* params
  (`hybrid-comp0-pub-spki` … `hybrid-comp{N-1}-pub-spki` and the `-priv-pkcs8`
  counterparts, one per logical component up to `HYBRID_MAX_COMP`), so every
  component is individually extractable regardless of arity (issue #135 item 11).
  The extract/compose test (`hybrid_extract_test`) drives the N>2 rows through the
  indexed params, verifying per-component SPKI/PKCS8 round-trips and wire-order
  recomposition; a component whose provider has no standalone encoding (the oqs
  research KEMs Frodo/BIKE/HQC) still makes the row self-skip, exactly as the
  matching two-component rows do. The combiner path (keygen/encaps/decaps,
  whole-key export/import) is fully N-ary regardless.

## Operation: Signature

Wire format matches oqsprovider's hybrid signatures: a big-endian `uint32`
length of the component-1 signature, then component-1's signature, then
component-2's (`ENCODE_UINT32(comp1_len) || comp1_sig || comp2_sig`). This length
prefix (rather than a fixed maximum slot) accommodates a variable-length
component-1 signature without padding — ECDSA's DER, and equally a Falcon
signature.

The sign/verify path is **slot-symmetric**: each component is handled by its own
kind, not by assuming "slot 1 is classical" (`hybrid_sig.c`,
`hybrid_sig_component`). A component is either

- **digest-taking** — classical ECDSA or RSA: the provider pre-hashes `tbs` with a
  digest chosen by the hybrid's NIST level (1 → SHA-256, 2/3 → SHA-384, 4/5 →
  SHA-512) and signs the digest (`EVP_PKEY_sign`, RSA PKCS#1 v1.5 for RSA); or
- **md-less** — every PQ signature (ML-DSA, Falcon, MAYO, …) and EdDSA: it signs
  the message directly (`EVP_DigestSign` with a NULL digest).

The digest-taking set is the frozen pair `{EC, RSA}`; everything else is md-less.
Because the classification is per-component on the alg name, the crypto path is
**slot-symmetric** — a digest-taking or md-less component in either slot —
covering classical×PQ (oqsprovider convention) and PQ/PQ (provider-private, §3.4 /
RFC 9794) alike. Construction is slot-symmetric too: each slot carries its own
group (`alg1_group`/`alg2_group`), so a classical **EC** component may occupy
either slot (the `mldsa65_p256` row exercises EC-in-slot-2), while
RSA and the groupless PQ algorithms are groupless
([#125](https://github.com/baentsch/hybrid-provider/issues/125) lifted the former
`alg1`-only limit). A
per-operation context string, if set, is applied to every md-less component (both
halves of a PQ/PQ pair) and never to a digest-taking one, so for a classical x PQ
pair only the PQ half binds it. It is delivered at init and again through the
component's set_ctx_params; a component that cannot honour it refuses, and the
hybrid operation fails closed rather than drop it
([#178](https://github.com/baentsch/hybrid-provider/issues/178)).

### Sign

```
for slot in {0, 1}:                              (alg1-first; no slot swapping)
    if component[slot] is digest-taking:
        sig[slot] = EVP_PKEY_sign(key[slot], Digest(tbs))   (md per NIST level)
    else:
        sig[slot] = EVP_DigestSign(key[slot], tbs)          (md-less; +ctx string)
Output: sig = ENCODE_UINT32(len(sig[0])) || sig[0] || sig[1]
```

Both sub-signatures are over the same `tbs` (to-be-signed) data.

### Verify

```
1. Read the uint32 component-1 length prefix; split into sig[0], sig[1]
2. ok0 = verify component 0 (digest-taking or md-less, as on the sign side)
3. ok1 = verify component 1 (likewise)
4. Return success only if BOTH pass
```

### Caller digests

A hybrid has no digest of its own: each component's is fixed by the algorithm,
and the key reports UNDEF as its mandatory digest. Digest-sign may still name
one, at init or as the `digest` ctx-param (`hybrid_sig_set_md`). The hybrid then
hashes the message with it and runs the unchanged one-shot over the hash, so the
PQ component signs H(message) and a digest-taking component hashes that again
with its level digest. oqsprovider's hybrids do the same, which
`hybrid_oqs_digest_test` checks in both directions, directly and through CMS
SignedData. OpenSSL's CMS before 3.5
relies on it: it always names its SignerInfo digest and drives digest-sign
through update/final. From 3.5, CMS passes no digest for keys whose mandatory
digest is UNDEF.

- Any fetchable digest with a NID and a fixed output length; an XOF is refused.
- The raw `EVP_PKEY_sign` and the message-signature API take no digest and
  refuse one, rather than silently ignoring it.
- The digest is not listed among the settable parameters (it is no property of
  the algorithm, unlike a composite's prehash); libcrypto delivers it anyway.

### One-shot vs streaming

The provider implements the one-shot `digest_sign` / `digest_verify` dispatch
functions, their streaming `*_update` / `*_final` under a caller digest only
(the running hash is all they keep; without a digest there is nothing to stream
into, so they refuse), and, on OpenSSL builds that expose it (3.5+), the message-signature
API (`sign_message_init` / `verify_message_init`, one-shot `sign` / `verify`,
and streaming `*_message_update` / `*_message_final`). The message-signature
path is what OpenSSL routes attribute-free CMS content-signing through for
md-less algorithms (ML-DSA, and thus our hybrids); without it, `cms -sign
-noattr` fails at `sign_init`.

**The streaming path buffers the message and runs the one-shot at `final`,**
rather than driving the two component contexts fragment-by-fragment. This is a
deliberate tradeoff, not an algorithmic necessity: for the classical×PQ hybrids
both components *can* in fact stream — a digest-taking ECDSA/RSA half (never pure
EdDSA; see the sig info table) streams via `EVP_DigestSignUpdate`, and the ML-DSA
half's default-provider implementation absorbs the message incrementally into
`mu` (a SHAKE sponge) via `EVP_PKEY_sign_message_update` rather than buffering
internally, so a true end-to-end streaming design is possible there. Buffering is
also the only correct choice for a component that does *not* stream — the PQ/PQ
rows may pair research signatures (Falcon/MAYO/…) whose oqsprovider
implementations expose no message-update — which is one more reason it is the
common denominator. Buffer-then-one-shot was chosen because it:

- reuses the identical, already-tested one-shot assembly (the 4-byte component-1
  length prefix + concatenation, and the `sig == NULL` size query),
  instead of a second code path that reassembles the wire format from two
  separately-finalized halves;
- keeps `dupctx` / `freectx` managing a single owned byte buffer (a trivial
  `OPENSSL_memdup`), rather than duplicating two live crypto sub-contexts
  mid-stream (`EVP_MD_CTX_copy` plus an ML-DSA message-context dup);
- costs little in practice: the path is cold (CMS `-noattr` on ≥ 3.6, or a
  direct message-API caller), so the memory saving from true streaming is
  marginal for realistic message sizes; and
- a one-shot path must exist regardless (the size query, and to remain correct
  if a one-shot-only component such as pure EdDSA is ever composed), so
  buffering is the common denominator that always works.

The one real cost is memory: the accumulator holds the whole message. It grows
by doubling (amortized linear copying) up to `HYBRID_MSG_ACCUM_MAX` (256 MiB,
overridable at build time), past which `update()` fails. Any failed `update()`
poisons the stream: `final()` then refuses until the next init, so a caller
that ignores the error cannot sign or verify a prefix of its message. A larger
message can still be signed one-shot, or by a hybrid under a caller digest (its
digest-sign streams H(m)); large-message streaming would be the reason to
revisit and drive the component contexts directly.

### Composite signatures: the prehash as mandatory digest

A composite signature hashes the message with a fixed prehash `PH` before
building `M'`, and RFC 10073 allows that step to run outside the signer
("External Pre-hashing") as long as the output is the same. The CMS binding
(RFC 10082 §3.1, §3.4) requires the SignerInfo
`digestAlgorithm` to be `PH`. So a composite key reports `PH` as its mandatory
digest (`OSSL_PKEY_PARAM_MANDATORY_DIGEST`), unlike the hybrids, which report
none (`UNDEF`). OpenSSL's CMS layer then:

- picks `PH` when the caller names no digest, and passes it to the signature,
  which accepts exactly `PH` and refuses any other digest;
- with signed attributes, streams the encoded attributes through
  `digest_sign_update` / `digest_sign_final`, which buffer and sign the whole
  input (the combiner needs it all for `M'`);
- without signed attributes, hashes the content with `PH` and signs that hash
  through the raw `sign` / `verify` entry points, which take `ph = PH(M)` of
  exactly `PH`'s length. This is the external-prehash route.

The (PH, composite) → OID pair is registered, which CMS needs to name the
signature algorithm. X.509 verification maps the signature OID through the same
pair and fetches `PH` under the caller's property query, as it does for RSA and
ECDSA certificates: a query that excludes digest providers (such as
`provider=hybrid`) cannot verify composite certificates.

## Provider Registration

### query_operation

```c
static const OSSL_ALGORITHM hybrid_kems[] = {
    { "X25519MLKEM768", "provider=hybrid", hybrid_kem_functions, "..." },
    { "SecP256r1MLKEM768", "provider=hybrid", hybrid_kem_functions, "..." },
    ...
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM hybrid_keymgmts[] = {
    { "X25519MLKEM768", "provider=hybrid", hybrid_x25519mlkem768_kmgmt_fns, "..." },
    ...
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM hybrid_signatures[] = {
    { "p256_mldsa44", "provider=hybrid", hybrid_signature_functions, "..." },
    { "p384_mldsa65", "provider=hybrid", hybrid_signature_functions, "..." },
    ...
    { NULL, NULL, NULL, NULL }
};
```

Each keymgmt entry has its own dispatch table (via macro) because `keymgmt_new`
must know which algorithm variant to create.

### get_capabilities

The provider reports `TLS-GROUP` capabilities (`hybrid_caps.c`) so its KEMs are
negotiable in a TLS handshake, and `TLS-SIGALG` capabilities so its hybrid (and,
when built, composite) signatures are usable for TLS authentication. Every hybrid
whose table row carries a non-zero `tls_codepoint` is advertised: the three MLX
groups with standardized codepoints (RFC 10024 —
`X25519MLKEM768` 0x11EC, `SecP256r1MLKEM768` 0x11EB, `SecP384r1MLKEM1024`
0x11ED), `curveSM2MLKEM768` 0x11EE (default provider, OpenSSL 4.0+),
`MLKEM1024X448` 0x11EF (draft-preussmattsson-tls-mlkem1024-x448; default
provider from 4.2), `SecP384r1MLKEM768` 0x11F0
(draft-stein-tls-secp384r1-mlkem768), plus the oqsprovider-assigned code points for the
OQS-legacy KEM and signature hybrids. The
code points are kept in lockstep with their origins by `hybrid_capability_test`,
which compares them against the live default/oqsprovider capabilities, where
these offer the group.

The **standardized composite signatures** (`composite_sig_caps.c`) are the one
exception to "code points match their origin". `draft-reddy-tls-composite-mldsa`
(now `draft-ietf-tls-composite-mldsa`, not registered by IANA) enumerates which composite
combos become TLS sigalgs, but its own code points sit in IANA-managed
SignatureScheme space — where a later real allocation can overrun a provisional
value. That happened: OpenSSL 4.1 added native SLH-DSA at `0x0911`–`0x091C`,
colliding with draft-reddy's `0x0912` for `mldsa87_ed448`; libssl's sigalg dedup
then silently shadowed the provider's advertisement, so a server holding an
`mldsa87_ed448` certificate could find no usable sigalg (issue #38). Because these
combos are provisional and only interoperate between peers that agree out of band,
we assign them **private-use** code points (RFC 8446 SignatureScheme
`0xFE00`–`0xFFFF`, sub-block `0xFFE0`..) like the hybrid families — collision-proof
against future IANA allocations. `composite_sig_caps.c` enforces the private-use range
as a guard, refusing to advertise any composite code point outside it.

The MLX groups are advertised under their **canonical names and codepoints**,
identical to the default provider's. Because the default provider also
implements them, both would collide on the group name — so **by default the
provider cedes to the default provider** (see *Cede-to-default* below): it
detects the default provider's hybrids at load time and withdraws them, leaving
only what the default provider lacks. Ceding can be switched off, in which case
both implementations coexist under the same names and selection is driven by
property query: `?provider=hybrid` prefers the hybrid implementation for the
group while still resolving the X25519/EC/ML-KEM *components* from the default
provider (the `?` keeps the query optional so the components fall back). That
coexistence mode is what the interoperability tests use.

### Cede-to-default

Whatever the OpenSSL default provider already serves, this provider withdraws.
Those algorithms exist here only to be compared against that implementation for
interoperability; in production, running both is redundant. So on load
`hybrid_apply_cede()` works out which of this provider's algorithms the default
provider serves in the same library context and drops them from the query tables
(`hybrid_query`) and the TLS capabilities (`hybrid_caps.c`, `composite_sig_caps.c`)
alike, leaving only what the default provider lacks.

Detection is **identifier-based, not a fixed algorithm list**, matching on any
of the identifiers the default provider may share with us:

- **name** — a direct `provider=default` fetch of each KEM / signature name (and,
  for signatures, of its OID); catches algorithms served without a TLS capability;
- **TLS code point** and **OID** — a scan of the default provider's live
  `TLS-GROUP` and `TLS-SIGALG` capabilities (`OSSL_PROVIDER_get_capabilities`),
  catching a shared code point or OID the default provider exposes under a
  *different* name.

This open-endedness is deliberate: it covers what the default provider serves
today (the standardized MLX KEM groups) and whatever it may add later — most
notably native composite signatures (openssl#26121), which are handled by the
same code path with no new logic. Detection runs at init — the provider is not
yet active in the store, so the probing fetches and capability queries cannot
recurse into its own `hybrid_query`. When the default provider is absent from the
context, or serves none of our identifiers, nothing is withdrawn.

The behaviour is switchable off (`cede-to-default = no` /
`HYBRID_CEDE_TO_DEFAULT=0`) to get the coexistence mode above; `hybrid_cede_test`
covers both states across the whole inventory. This is symmetric with the
`OQS_CEDE_HYBRIDS` lever that makes oqsprovider cede *its* hybrids to this
provider (see the drop-in work).

**Cede-to-providers** (`cede-to-providers = <list>`) applies the same probe to
providers *named* in the config, so a setup that adds this provider next to one
carrying the same hybrids has exactly one implementation per name: the other
provider's. It needs no change on the other side, and when the other provider
drops a hybrid this provider takes it over at its next load. Each name is looked up as the instance already loaded
in the application context (so its own configuration counts), then in the
component context, else loaded into a private probe context at init, probed and
unloaded; so the result does not depend on load order, except where the other
provider's algorithm set depends on its cnf configuration: the probe instance
has none, so such a provider must be listed first (USAGE.md; deciding at the
first fetch instead is a follow-up). Deliberate choices:

- **name and OID only**, no code-point match: outside the IANA-assigned span
  code points are private-use, so a collision says nothing about the algorithm;
- **opt-in, by name**: another provider is not part of every installation.
  Ceding automatically to every provider loaded before this one was rejected:
  which implementation serves a name would then depend on load order, i.e. be
  accidental rather than configured, and it would silently do nothing when this
  provider is listed first;
- **init-time only**, like cede-to-default. Re-probing on later queries would
  need `no_cache = 1` on `hybrid_query`, the per-fetch tax this provider avoids,
  and fetching from other providers from inside our own query would re-enter
  method construction;
- **fail open**: an unloadable name cedes nothing;
- **config key only**: a fresh probe instance has no configuration, so it
  reports the provider's built-in algorithm set; an environment override would
  also reach a probe instance of this provider and could recurse. This
  provider's own module is recognised by its reported name and skipped.

`test/hybrid_tls_test.c` exercises this end to end: an in-process TLS 1.3
handshake between two `OSSL_LIB_CTX`s connected by memory BIOs — one peer
sourcing the group from the hybrid provider, the other from the default
provider — asserting handshake success, matching negotiated group, and
identical exported keying material in both directions.

## Build System

CMake-based, linking against `libcrypto`:

```
hybrid-provider/
├── CMakeLists.txt
├── design.md / CLAUDE.md / README.md / USAGE.md / TESTING.md / CONTRIBUTING.md
├── openssl/              ← reference checkout (not built)
├── hybrid_prov.{c,h}     ← provider init, query_operation, shared types + tables
├── hybrid_keymgmt.c      ← keymgmt dispatch (hybrid keys)
├── hybrid_kem.c          ← KEM dispatch (encaps/decaps)
├── hybrid_sig.c          ← signature dispatch (sign/verify)
├── hybrid_caps.c         ← TLS-GROUP / TLS-SIGALG capability advertising
├── hybrid_encoder.c      ← SPKI / PKCS8 encoders (DER + PEM)
├── hybrid_decoder.c      ← SPKI / PKCS8 decoders
├── composite_*.{c,h}     ← composite (LAMPS) family — only with -DHYBRID_COMPOSITE
└── test/                 ← hybrid_test, hybrid_tls_test, hybrid_cert_tls_test,
                            hybrid_encode/param/coexist/cms/matrix/capability
                            tests, composite_* tests, hybrid_bench, and the
                            hybrid_scenarios.sh CLI harness
```

The build always produces the `hybrid.so` provider module and the test/benchmark
executables; with `-DHYBRID_COMPOSITE=ON` the composite family is compiled into
the same `hybrid.so` (no separate module) and its tests are added. `-DHYBRID_KEM_ENCODERS=ON`
adds the hybrid-KEM key-file encoders/decoders.

## Interoperability Testing

The provider MUST be tested against the default provider's built-in hybrids:

1. **Cross-encapsulate**: Generate keypair with hybrid-provider, encapsulate
   with default provider's X25519MLKEM768, decapsulate with hybrid-provider
   — shared secrets must match.

2. **Cross-decapsulate**: Generate keypair with default provider, encapsulate
   with hybrid-provider, decapsulate with default provider — shared secrets
   must match.

3. **Key export/import round-trip**: Export key from hybrid-provider, import
   into default provider (and vice versa) — keys must match.

4. **Self-consistency**: For signature hybrids (no default-provider counterpart),
   test sign/verify round-trip within the hybrid-provider itself.

Since OpenSSL 3.5 does NOT include hybrid signatures in the default provider,
signature interop testing is limited to self-consistency.

Beyond the MLX baseline, the suite proves drop-in parity with oqsprovider by
cross-version interop against a **pinned oqsprovider `main` peer** (built by
`test/setup_oqs_interop.sh` into gitignored `.local`/`.interop`), both directions,
over the entire hybrid KEM + SIG inventory (driven off the master tables so
nothing is silently omitted). Each KEM is crossed against whichever second peer
implements the name — oqsprovider for the OQS-legacy hybrids, the default provider
for the standardized MLX groups. The hybrid slice of oqsprovider's own e2e tests
maps onto this project's suite as follows (pure-PQ rows stay in oqsprovider and
are out of scope):

| oqsprovider test | hybrid slice | our equivalent |
| --- | --- | --- |
| `oqs_test_kems` | hybrid encaps/decaps | `hybrid_test`, `hybrid_oqs_test` |
| `oqs_test_groups` | hybrid TLS handshake | `hybrid_tls_test`, `hybrid_compctx_test`, `hybrid_scenarios.sh` |
| `oqs_test_signatures` | hybrid sign/verify | `hybrid_test` sig path |
| `oqs_test_tlssig` | hybrid sig cert auth in TLS | `hybrid_cert_tls_test` |
| `oqs_test_endecode` | hybrid key-file round-trip | `hybrid_encode_test`, `hybrid_kem_encode_test` (gated) |
| `oqs_test_evp_pkey_params` | hybrid key param get/set | `hybrid_param_test` |
| `oqs_test_alg_overlap` | provider coexistence | `hybrid_coexist_test` |
| `*cmssign`/`*cmsverify` | hybrid sig in CMS | `hybrid_cms_test` |
| `test_tls_full.py` | external s_client/s_server matrix | `hybrid_scenarios.sh`, `hybrid_matrix_test` |

### Continuous integration tiers

CI is split by a hard rule: **push/PR CI stays fast and deterministic; anything
expensive or dependent on upstream drift runs weekly.**

The fast tier also runs *only when it can catch something*. A push or PR that
touches only documentation or other non-build files (`**.md`, `docs/**`,
`integrations/**`, `LICENSE*`, `.gitignore`) is skipped via `paths-ignore` on
the push/PR triggers; a mixed docs+code change still runs. The `integrations/`
demos count as non-build here: their Docker images take far longer than this
tier allows. `demo-images` builds the curl-nginx image for amd64 and arm64 on
native runners, checks it (`selftest`, `interop`) and publishes it to GHCR, on
every push to `main` that can change it and on release tags; never on PRs, so
a change to it is checked by hand first (CONTRIBUTING.md, "Docker code"). For
anything `paths-ignore` does not cover, a
`[skip ci]` / `[ci skip]` token in the HEAD commit message skips the run (GitHub
honours those natively for push/PR). `main` is unprotected, so a skipped run never
leaves a required check pending. `workflow_dispatch` and the weekly `schedule`
have no paths filter — they always run in full. A branch push whose exact
tree (git tree id) a successful push run already tested is skipped as well, so
squashing a branch or amending only a commit message does not re-run CI; pushes
to `main` always run.

- **regular** (push / PR / manual) — a minimal *pinned* matrix (one pre-3.5 and
  one ≥3.5 OpenSSL release, fixed liboqs / oqs-provider refs). It deliberately
  does **not** scale with the number of OpenSSL releases and does **not** track
  upstream `main`, so contributors get fast, repeatable signal that is
  independent of what OpenSSL / liboqs / oqs-provider do upstream. A red push/PR
  run always means *this* change broke something, never that an upstream moved.
- **weekly** (schedule / manual) — the exhaustive, bleeding-edge tier: the full
  per-OpenSSL-version floor matrix built against liboqs and oqs-provider `main`.
  This is where the drop-in replacement contract (`hybrid_replace_test`: hybrid
  KEMs / signatures / composite each usable from their respective OpenSSL floor)
  is re-validated as upstream moves, and where drift of the in-repo
  `OQS_CEDE_HYBRIDS` patch against oqs-provider `main` surfaces early. A weekly
  failure never blocks a PR. Because this tier is not watched like a PR, a failing
  leg opens (or bumps, deduped by title) a `weekly-ci`-labelled tracking issue in
  this repo — one per OpenSSL leg, since the legs fail for different reasons — and
  auto-closes it once that leg is green again (the same convention as the
  drift/tripwire workflows). This closes a real gap: neither dedicated workflow
  catches a weekly-matrix failure — the deprecation tripwire is a master *build*
  only (a runtime undefined-symbol at provider load stays green there), and the
  drift check is a buildless algorithm-set diff. A sibling buildless job,
  `spec-drift` (`scripts/check-spec-drift.py`), holds every cited draft
  revision and every vendored reference-vector file to `test/spec_pins.txt`,
  the one record of the pinned revisions. On each PR and push to main it
  checks that every draft citation in the tree is at its pin, that every data
  file under `test/` is either vendored (with the command that regenerates it)
  or listed as ours, and, when the change touches them, that each vendored
  file equals its regeneration script's output at the pin. Weekly it also asks
  the IETF datatracker for a newer revision or an RFC, and GitHub for a newer
  commit changing commit-pinned vectors, filing and
  auto-closing a tracking issue the same way (combiners and vectors are
  version-sensitive, so a newer draft is a prompt to evaluate a bump, never an
  auto-chase). A third weekly job, `pqc-certs-interop`
  (`scripts/check-pqc-certs-drift.sh`), keeps the composite OIDs aligned with the
  IETF Hackathon pqc-certificates corpus. It is the one watcher that builds
  OpenSSL and the provider, because OID alignment is only proven by reading
  other implementations' artifacts. It diffs the OIDs our encoder emits against
  the corpus's `docs/oid_mapping.md` in both directions, reads every default
  peer's sig certs, KEM decaps vectors and CMS KEMRI blobs in `--strict` mode
  (each artifact's embedded OID must match its filename), and flags a newer
  artifact round. A per-peer coverage table of our OIDs is informational only;
  a peer not shipping a combo is its gap, not drift. It files and auto-closes a
  `pqc-certs-drift` issue the same way. A fourth, `xwing-interop`
  (`test/xwing_interop.sh`), crosses our X-Wing with BoringSSL's, built from its
  `main`: keys, derandomized encapsulation and decapsulation both ways, and the
  peer-input cases. It files and auto-closes an `xwing-interop` issue. A fifth,
  `pkcs11-interop` (`hybrid_pkcs11_test`), takes the components from PKCS#11
  tokens through pkcs11-provider, once over the Kryoptic soft token (crypto:
  OpenSSL) and once over NSS softokn (crypto: NSS's own), all built from
  `test/pkcs11_pins.env`, with oqsprovider (PQ-only, `test/oqs_pins.env`) for
  the components no token has, and files and auto-closes a `pkcs11-interop`
  issue. A sixth, `link-check` (`scripts/check-links.py`), needs no build: it
  loads every outward URL in the tree and resolves the links between our files,
  and files and auto-closes a `stale-links` issue. It never runs on a PR,
  because links go stale through no change of ours.

The pinned tier caches its toolchain as **three independent `actions/cache`
entries**, not one bundle, so a pin that did not change is never rebuilt: OpenSSL
keyed on its resolved commit (which moves on every patch release), and the pinned
liboqs and oqs-provider each keyed on that commit plus their own refs and build
recipe: liboqs on `test/setup_liboqs.sh` alone, oqs-provider on that and
`test/setup_oqs_interop.sh`, so a change to how oqs-provider is built (such as
its KEM encoders) does not rebuild liboqs. Both are built against the leg's own
OpenSSL, as they are normally deployed: liboqs keeps its default
`OQS_USE_OPENSSL=ON` and takes its AES/SHA from that libcrypto. A liboqs built
against any other OpenSSL can pick up symbols the leg's OpenSSL lacks (from 3.3
on, liboqs calls `EVP_DigestSqueeze`, absent from 3.0/3.2). liboqs is therefore
rebuilt only when a pin moves; every other run is a cache hit.
Each leg builds OpenSSL and liboqs into separate staging prefixes, then merges
both into the single runtime prefix the build and tests expect. The earlier
single-bundle cache keyed on the OpenSSL SHA also rebuilt oqs-provider whenever
liboqs alone moved. `setup_liboqs.sh` (run on its own, with `LIBOQS_PREFIX`)
populates the standalone liboqs cache; `setup_oqs_interop.sh` sources it, and its
local-dev default (one shared prefix) is unchanged. The weekly tier
deliberately does the opposite — it caches only OpenSSL and rebuilds liboqs +
oqs-provider `main` fresh, which is its whole point.

#### Triaging a weekly failure (runbook)

A red weekly leg or an open `oqs-hybrid-drift` issue is a *leading indicator*,
not automatically a bug in this provider. The auto-filed issue asks the reader to
"triage whether it is our drift to fix or transient upstream breakage" — this is
that triage. The recurring case is liboqs / oqs-provider `main` churning the NIST
additional-signature onramp families (MAYO, UOV/OV, SNOVA, MQOM) ahead of any
liboqs release. It arrives in two shapes, with **different** correct responses:

- **Resize under the same algorithm name** (seen for MAYO, UOV/OV): `main`
  changes a parameter set, so the *same* hybrid name now emits a
  different-sized key/signature than the pinned liboqs release does.
  `hybrid_sizes_test` (and the capability / matrix tests) go red on the weekly
  legs. This is **not ours to fix in the size tables**: the constants in
  `hybrid_prov.h` are compile-time and single-valued, and they track the *pinned
  release*, so a value cannot satisfy both the pinned release and `main` at once.
  Editing them to `main`'s numbers would turn the green, release-gated **regular**
  tier red. **Hold.** The leg auto-closes when `main` settles or when the pinned
  `LIBOQS_REF` is bumped to a release that ships the new sizes — at which point
  the constants are regenerated in that same PR via `hybrid_sizes_test emit`.

- **Rename / re-parameterization** (seen for SNOVA, MQOM): `main` renames a
  hybrid family (e.g. SNOVA `snova2454…` → `snova{1,3,5}{b,k,s}`, MQOM
  `mqom2…r5` → `mqom3…ct`), which trips the buildless drift check. Following a
  rename is standard here (cf. the mlkem512 rename), **but only once it ships in a
  tagged liboqs release** — we followed mlkem512 *together with* the pinned-ref
  bump that shipped it. A `main`-only rename is held: adopting it early would
  advertise hybrids whose components do not exist in the pinned release and would
  need component sizes that are themselves still in flux. **Fold the table update
  (new names + OIDs + TLS code points, and regenerated sizes) into the PR that
  bumps `LIBOQS_REF` / `OQSPROV_REF`.** Capture the new OIDs/code points on the
  drift issue meanwhile so the follow-up is mechanical.

An open `pqc-certs-drift` issue splits the same way. An **OID-table diff** means
the corpus's canonical mapping changed: check the cited spec before touching
`COMPOSITE_SIG_LIST` / `COMPOSITE_KEM_LIST`, and follow a published RFC/draft,
not the table alone. A **peer FAIL** is either a regression here (it then fails
for every peer) or a peer-side change such as a renamed directory or an older
draft (it then fails for that peer only, and the fix is the script's default
peer list). A peer FAIL reading "embeds [X] instead of its filename OID Y" is a
mislabelled peer artifact, also peer-side: our tables are not at fault. A
peer artifact that breaks a spec rule we enforce is reported as **peer
non-conformance**, not FAIL, and does not open the issue; a new one is recorded
in docs/pqc-corpus-interop.md. A FAIL is a failure the tool cannot explain. A
**newer round** is a prompt to evaluate bumping `ROUND` / `VER`. A **peer list
out of date** names a producer that now ships our OIDs in a kind: add it to that
kind's list, or to `PEERS_EXCLUDED` with the reason it stays out.

Rule of thumb: the committed tables and size constants track the **pinned
release**, never `main`. The weekly tier is the signal that a future pin bump has
work waiting — it is not a request to chase `main` into `main`-independent code.

On top of the two behavioural tiers, a **sanitize** leg guards the hand-written
EVP glue for memory safety (issue #42): it builds the provider and every
in-process test with AddressSanitizer + UndefinedBehaviorSanitizer (LeakSanitizer
via ASan) against the latest OpenSSL and runs the suite under them
(`-DHYBRID_SANITIZE=ON`). OpenSSL/liboqs/oqsprovider are not instrumented, so
liboqs/oqsprovider init leaks are filtered via `test/lsan.supp`; the CLI scenario tests are
excluded because the uninstrumented `openssl` binary cannot dlopen an instrumented
provider. It runs **post-merge only** (on push to `main`), not on PRs: the
instrumented full-suite run is expensive, so it is kept off the PR critical path
for fast turnaround while still guarding every merge — and, unlike a scheduled
run, a failure is tied to a specific merge commit and needs no separate tracking
issue.

Its leak detection is as strict as the dependencies allow. Every test runs with
`test/lsan.supp`, which suppresses only the un-instrumented PQ dependencies'
init state (`liboqs`, `oqsprovider`) and has no `leak:libcrypto` rule. CI runs
LSan with the fast (frame-pointer) unwinder, so a leak's stack is captured only
as `[malloc, CRYPTO_malloc]`; since all provider heap goes through
`OPENSSL_malloc`, such a rule would also mask a leak in the provider's own code.
Leaving it out works because every test is unload-clean: it unloads the
providers it loaded before freeing their libctx (`test/prov_util.h`), so
`hybrid_teardown()` and the libctx's method-store cleanup run before LSan's
end-of-run check rather than at `OPENSSL_cleanup`. Unloading also unmaps a
provider's module, so the sanitizer build keeps every role provider's module
mapped (`test/lsan_pin_components.c`): state a component provider keeps for its
module's lifetime stays reachable, with no suppression. A leak in provider code
therefore fails whichever test reaches it. `hybrid_leakcheck_test` makes sure
every allocation path is reached: it exercises and frees keygen, import/export,
match, sign/verify, encaps/decaps and encode/decode across the whole inventory.

A **tsan** leg guards thread-safety (issue #43): it builds the provider and tests
with ThreadSanitizer (`-DHYBRID_TSAN=ON`, mutually exclusive with the ASan leg)
and runs `hybrid_threads_test` — many threads doing
keygen/encaps/decaps/sign/verify on shared algorithms and a shared key,
concurrent provider load/unload, and a fork-then-operate leg. It is scoped to
that one test because races inside the uninstrumented libcrypto would otherwise
dominate the report (`test/tsan.supp` filters any that still surface from library
frames); ASLR is disabled via `setarch -R` so TSan's shadow mapping does not
abort. Like the sanitize leg it runs **post-merge only** (on push to `main`).
`hybrid_threads_test` also runs under the ASan leg (full-suite), covering its
allocations for leaks and UB.

A **bench** leg guards against composition-overhead regressions. The three
benchmarks (`hybrid_bench`, `composite_sig_bench`, `composite_kem_bench`) each
assert a *minimum-latency ratio* of the composed operation against the sum of its
components (`HYBRID_BENCH_GUARD_ONLY`), so a regression in the provider's glue
trips the guard. They carry the ctest label `bench` and are `RUN_SERIAL` (their
timing skews under concurrent load), which makes them a poor fit for the fast PR
gate: the regular and sanitize legs therefore run `ctest -LE 'bench|slow'`
(functional only; the `slow` label marks `hybrid_alloc_fail_test`, the suite's
longest test, which runs in the weekly legs) while this leg runs `ctest -L bench` on an uninstrumented, non-hardened
build for representative timing. Like the sanitize and tsan legs it runs
**post-merge only** (on push to `main`): a composition-overhead regression only
appears when *we* change code, so running on every merge both guards `main` and
ties the regression to a specific merge commit — a red build the author sees at
once, with no scheduled run or tracking issue needed. The step retries once
before failing, so a single descheduled timing window under runner contention
clears on the retry and only a repeated trip reddens the build. (A nightly variant
that files a deduped tracking issue instead is possible — switch the trigger to a
schedule cron and reuse the create-or-comment/auto-close pattern from
`.github/workflows/oqs-hybrid-drift.yml` — but post-merge is preferred here for the
same commit-attribution reason as the sanitize leg.) Every algorithm stays
*functionally* covered on the PR gate; only the timing guard moves off it.

A **coverage** leg builds with `-DHYBRID_COVERAGE=ON` (gcov + gcovr) and runs
the functional suite, CLI scenarios included. It publishes line, function and
branch coverage of the provider sources as a job summary and an HTML/Cobertura
artifact (see [TESTING.md](TESTING.md#code-coverage)). It is informational and
has no threshold. It runs post-merge, like the other instrumented legs, and on
`workflow_dispatch` to measure a branch before merging.

A **fuzz** leg exercises the untrusted-input surfaces: bounded,
coverage-guided libFuzzer sessions (`CC=clang`, `-DHYBRID_FUZZ=ON`), one per
harness, with the provider itself built under AddressSanitizer so an
out-of-bounds access in provider code is caught. The decode harness (issue #41,
`test/hybrid_decode_fuzz.c`) drives raw bytes through the key-file decode paths —
`hybrid_decode()` (SPKI), `hybrid_decode_p8()` (PKCS#8) and the component sub-key
loading they drive. The operation harness (issue #178, `test/hybrid_op_fuzz.c`)
drives signature verify (the length-prefix split), decapsulate (the ciphertext
split), raw keymgmt import and `set_params(ENCODED_PUBLIC_KEY)` for every family,
each input carrying its own key so a crash reproduces anywhere. Both harnesses
generate their valid seeds rather than commit them (`-gen`): an SPKI and a PKCS#8
file per algorithm for decode, one valid operation per algorithm and target for
op, so the seeds follow the component providers' key sizes. A gcc build
wires both *standalone* shapes into `ctest`; this leg runs the *coverage-guided*
clang shape, which needs a real fuzzing session. It builds against the latest (≥3.5) OpenSSL so the PQ halves come from
the default provider (no oqsprovider), persists the corpus across runs via
`actions/cache` so coverage accumulates, and uploads any crashing input as an
artifact. On a crash it also opens (or bumps) a `fuzz`-labelled tracking issue in
this repo — the same convention as the drift/tripwire workflows — so a weekly
failure is actionable rather than lost in the Actions history. The session runs
30 min by default (overridable via a
`workflow_dispatch` input); that is sized against the per-run fixed cost — a cold
OpenSSL build plus the clang provider build is itself minutes, so a shorter fuzz
would be mostly setup. It runs **weekly only** (schedule / manual): a fuzzing session is
expensive and its signal is never a PR gate. OSS-Fuzz is the longer-term durable
option (continuous fuzzing + corpus management; see `docs/FUZZING.md`).

A 32-bit (ILP32) *test* leg is deliberately **not** run: the only 32-bit-specific
memory-safety hazard is `sizeof(struct)`-based serialized-size math, and the audit
found none (all serialized lengths derive from component byte sizes). A meaningful
run would need a full 32-bit build of the *same* OpenSSL + oqsprovider toolchain —
disproportionate for a class the code does not exhibit — so it is not
approximated by a system-OpenSSL cross-compile either. 32-bit builds are therefore
untested and supported on a best-effort basis; issue #51 tracks adding the leg if
the community asks for it.

### Concurrency, fork and teardown

A provider is long-lived shared state used by many threads and across `fork()`,
and torn down at unload and again at process exit, so it must be race-, fork- and
teardown-safe (issue #43). The design goal here is stronger than "lock it
correctly": the provider keeps **no shared mutable runtime state**, so its
operational paths take **no locks at all**, with one exception, the component
sizes of config-declared KEMs (below).

- **Cede-to-default runtime tables** — the withdrawn-algorithm-name list and the
  filtered query tables — are held **per `HYBRID_PROV_CTX`**, computed once during
  `OSSL_provider_init` (before `*provctx` is returned) and immutable until
  teardown. Because no reader and writer ever overlap, `hybrid_query()` and
  `hybrid_is_ceded()` read them lock-free, one instance's load/unload never
  touches another's tables (no cross-instance use-after-free), and the cede
  decision is re-evaluated per init — per libctx and per lever. The probing that
  computes the set (EVP fetches + capability callbacks) runs lock-free into a
  stack-local, so no lock is held across a call out of the provider.
- **Component sizes** are fixed per algorithm (pinned by the component names the
  hybrid name selects), so they are **compile-time constants**
  (`hybrid_kem_sizes[]` / `hybrid_sig_sizes[]`) copied into each key at
  construction — there is no lazily-computed, shared size cache to synchronize,
  and no throwaway keygens on the hot path. The composite families do the same
  with their PQ split lengths (`composite_sig_sizes[]` / `composite_kem_sizes[]`,
  which each info row points at), so decoding, importing and the encapsulate size
  query never run a component keygen or encapsulation. The values are
  machine-generated; `hybrid_sizes_test` re-derives them from live component
  keygens in CI and fails on any drift (a new parameter set or a changed
  private-key encoding), so the constants cannot silently diverge from what the
  components produce. At run time the component provider may still be another
  version. That is not refused: experimental algorithms change, and an update
  that keeps the sizes just works. Only writing a layout that is split at the
  table's sizes compares them (`hybrid_component_len_ok`), because it could not
  be read back, and the error says so. Component versions are not checked: peers
  can tell versions apart only by code point and OID, where a change brings new
  ones.
- **Component sizes of a config-declared KEM** (`define-kem`, #112) are in no
  table. They are measured on a throwaway key of each component when the first
  key is constructed (`hybrid_kem_define_find_sizes`), not at load: generating a
  key needs random numbers, which may not be there while the config is loading,
  and liboqs ends the process then. Each declaration has a read-write lock.
  Constructing a key takes it for reading; the first one takes it for writing
  and holds it while the components generate their keys, so other threads wait
  and the sizes are found once. Afterwards they never change and are read
  without the lock, through the key. No key is constructed without them, so no
  size accessor can see them unset. A failure is not stored. A process that
  forks while another thread is in that first use leaves the lock held in the
  child, so make a first key before forking from a multi-threaded process.
  The components must not lead back to a declared KEM while the lock is held:
  a thread would wait for its own lock, or two threads for each other's. So a
  declaration is dropped at load when a component is the same algorithm as a
  declared name (`hybrid_define_drop_reentrant`).

Teardown is flat: keys free their two component `EVP_PKEY`s and the provctx frees
its own tables, with no recursive free chains to bound and no shared object freed
out from under another instance. Operation contexts (`freectx`) hold only borrowed
key pointers, so cancelling an operation mid-flight and freeing the context is
safe. `hybrid_leakcheck_test` is the automated guard for these free paths: it
runs keygen/free, import/export, sign/verify, encaps/decaps and encode/decode for
the whole inventory under the suite's narrow LeakSanitizer suppressions (see the
sanitize-leg discussion above). After `fork()` the inherited
state is immutable per-instance memory, usable
in the child without re-initialization; `hybrid_threads_test` includes a
fork-then-operate leg proving this.

## Performance

The provider is a **low-cost EVP composition layer**: the glue it adds over the
two component operations is small. Measured by the machine-checked guard
(sum-of-components; see *Testing* and `test/bench_util.c`) across the full
algorithm table on the OpenSSL versions CI covers (a pre-3.5 release, a current
&ge;3.5 release, and `master`), a composed operation stays within
**~1.0× for signatures** and **up to ~1.2× for the fastest KEMs** of the sum of its
standalone components. The ~1.2× is the SHA3-256 combiner pass / provider dispatch
as a *fixed* cost on a tiny (~0.07 ms) base — negligible for anything ≳ 1 ms. A
hybrid runs at essentially the same cost as oqsprovider's own hybrid of the same
name (identical components, so comparing the composed times measures glue-vs-glue);
in one run, for example, `p256_ov_is_pkc` signed at ~0.048 ms versus ~0.049 ms for
oqsprovider's hybrid on 3.4. Numbers are hardware-specific — regenerate with
`test/hybrid_bench.c`. KEM encaps/decaps sit in the same ~1.0–1.2× band as their
standalone components; keygen is randomised and is not covered by the overhead
guard.

(An earlier internal measurement suggested a much larger, hybrid-specific glue —
including a ~13–18× RSA-verify figure — but that was a **benchmark artifact**:
signing/verifying a provider-native key with a NULL property query forced a per-op
cross-provider algorithm resolution that dwarfed the crypto for the fastest
primitives, RSA worst. With the explicit property query real callers use, every
hybrid, RSA included, sits at ~1.0×. No provider issue remains.)

The one non-obvious effect is a ~1.9× cost on *fast* PQ signatures (Falcon/MAYO/
SNOVA) when their PQ half is fetched from oqsprovider on OpenSSL ≥ 3.5, where the
method table is reconstructed per `EVP_DigestSignInit` rather than cached. This is
not composition overhead: our delegated M8 path pays exactly what an oqsprovider
native hybrid of the same name already pays, so M8 adds nothing here, and sourcing
the PQ half from a provider that caches its method table avoids it. The lever
available here is
primitive sourcing: `alg1-propquery` / `alg2-propquery` steer each component to
the fastest provider exposing the standalone EVP algorithm. Run
`test/hybrid_bench.c` in your own environment for numbers.

## Future work

- **M8 — become oqsprovider's hybrid backend.** The endgame is for oqsprovider to
  delete its own hybrid KEM/SIG logic and delegate to this provider (it keeps the
  base PQ primitives). Because this provider already matches oqsprovider's names,
  code points, OIDs and wire formats byte-for-byte, that is a drop-in replacement;
  it also dissolves the group-name collision that today forces the private
  component context for Frodo/BIKE/HQC (see Constraints). Validation is the
  cross-version interop sweep above against the pinned pre-removal peer.
- **Native composite in the default provider.** When OpenSSL ships native
  composite ML-DSA (openssl#26121), the standardized composite tier cedes to it
  automatically — `hybrid_apply_cede()` already matches by name / code point /
  OID across the composite table (see *Cede-to-default*), so the standardized
  combos drop out and only the experimental arc remains, with no code change.
- **oqsprovider `no_cache` fix** (see Performance) — a separate, pre-existing
  oqsprovider issue tracked for a later upstream code review, not a blocker.

## Constraints and Limitations

- **TLS-specific**: The initial KEM hybrids follow the TLS wire format
  (RFC 10024, ex draft-ietf-tls-ecdhe-mlkem). They concatenate shared secrets directly
  without an additional KDF — the TLS HKDF handles derivation.
- **Key serialization**: Signature keys encode/decode as X.509
  SubjectPublicKeyInfo and PKCS#8 PrivateKeyInfo (DER + PEM), byte-compatible
  with oqsprovider (`hybrid_encoder.c` / `hybrid_decoder.c`). KEM key files are
  supported behind the `HYBRID_KEM_ENCODERS` build option (off by default,
  mirroring oqsprovider's `OQS_KEM_ENCODERS`); only the few hybrid KEMs with an
  assigned OID are encodable. The human-readable `pkey -text` dump is *not* gated
  by that option (it is a diagnostic, needs no OID, and matches the signature
  hybrids): the provider always registers its own KEM text encoder, so a hybrid
  KEM key prints via the hybrid provider even when oqsprovider — which registers
  same-named encoders — is co-loaded. Keys can still be imported/exported via raw
  `OSSL_PARAM` octet strings for the runtime KEM/TLS paths.
- **Library context**: By default the provider uses the caller's `OSSL_LIB_CTX`,
  so sub-algorithm providers must be loaded there. Optionally, the
  `component-providers` config key makes the provider load its component
  providers into its own private context, so the application context need not
  hold them (used for Frodo/BIKE/HQC over TLS).

## References

- OpenSSL MLX KEM: `openssl/providers/implementations/kem/mlx_kem.c`
- OpenSSL MLX keymgmt: `openssl/providers/implementations/keymgmt/mlx_kmgmt.c`
- [provider-kem(7)](https://docs.openssl.org/3.5/man7/provider-kem/)
- [provider-keymgmt(7)](https://docs.openssl.org/3.5/man7/provider-keymgmt/)
- [provider-signature(7)](https://docs.openssl.org/3.5/man7/provider-signature/)
- [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/) — PQ/T Hybrid Key Agreement for TLS 1.3 (ex [draft-ietf-tls-ecdhe-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/))
- [EVP_PKEY-MLX-KEM(7)](https://docs.openssl.org/master/man7/EVP_PKEY-MLX-KEM/)
