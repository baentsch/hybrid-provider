# Keys: formats and lifecycle

This document follows every key type through its whole life: generation, use
(KEM, signature, TLS), import and export as `OSSL_PARAM`s, and persistence as
SPKI / PKCS#8 key files and in X.509 certificates. [design.md](design.md) gives
the reasons behind the choices; this document gives the bytes and the paths. The
row tables in `hybrid_prov.h` (`HYBRID_KEM_LIST`, `HYBRID_SIG_LIST`),
`composite_sig_prov.h` (`COMPOSITE_SIG_LIST`) and `composite_kem_prov.h` are
authoritative for which rows exist.

Notation: `‖` is concatenation, `UINT32(n)` a 4-byte big-endian length, *wire
order* the row's byte order of its components (`hybrid_wire_to_comp`), which may
differ from its logical order `alg1, alg2, …`.

## Key families

| Family | Example rows | Components | Combiner | Private key | Key files | TLS |
|---|---|---|---|---|---|---|
| Hybrid KEM, concatenation | `X25519MLKEM768`, `SecP256r1MLKEM768`, `p256_frodo640aes` | classical key exchange + PQ KEM, or PQ + PQ (`mlkem768_hqc3`) | secrets and ciphertexts concatenated (RFC 10024 / MLX) | components' private keys concatenated | oqsprovider OIDs, only with `-DHYBRID_KEM_ENCODERS=ON` | groups |
| Hybrid KEM, 3 components | `HQCKEM192MLKEM768X25519` | X25519 + ML-KEM + HQC | concatenated | concatenated | none (no OID) | groups (private-use) |
| CFRG KEM, seeded | `X-Wing`, `MLKEM768-P256`, `mlkem1024_x25519_cfrgxwing` | ML-KEM + X25519/X448/P-256/P-384 | C2PRI: one SHA3-256 | 32-byte seed | `X-Wing` only (its draft's form) | none |
| CFRG-style KEM, unseeded | `hqc3_mlkem768_expxwing` | PQ + PQ | C2PRI | concatenated | none | none |
| Hybrid signature | `p256_mldsa44`, `rsa3072_mldsa44`, `mldsa65_falcon1024` | 2, either slot classical or PQ | both sign the message | oqsprovider blob | oqsprovider OIDs (private arc for provider-only rows) | sigalgs |
| Composite signature | `mldsa44_ecdsa_p256` (standardized), `exp_mayo2_ecdsa_p256` (experimental) | PQ + classical | RFC 10073 | `seed ‖ tradSK` (std.), `pqPriv ‖ pqPub ‖ tradSK` (exp.) | LAMPS OIDs / private arc | sigalgs (private-use) |
| Composite KEM | `mlkem768_p256` (standardized), `exp_frodo640aes_p256` (experimental) | PQ + classical | LAMPS: one SHA3-256 | as composite signature | LAMPS OIDs / private arc | none |

The standardized composite tiers and the seeded CFRG rows need OpenSSL 3.5+
(ML-KEM / ML-DSA seed import).

## The lifecycle

Every family holds its components as separate `EVP_PKEY`s, each fetched under
its own slot's property query (`alg1-propquery` … `alg4-propquery`, see
[USAGE.md](USAGE.md)), so each can come from a different provider. Everything
below moves bytes between that in-memory key and the outside.

```mermaid
flowchart LR
  subgraph mem["in memory: HYBRID_KEY / COMPOSITE_KEY"]
    K["component EVP_PKEYs<br/>(one per slot, each from its algN-propquery provider)<br/>+ seed for seeded CFRG rows"]
  end
  G["keygen<br/>EVP_PKEY_keygen"] --> K
  K --> U["use<br/>encapsulate / decapsulate<br/>sign / verify"]
  K --> T["TLS<br/>group key share / sigalg"]
  P["OSSL_PARAM<br/>PUB_KEY · PRIV_KEY · seed<br/>EVP_PKEY_fromdata / todata"] <--> K
  F["key files<br/>SPKI · PKCS#8 (DER / PEM)<br/>OSSL_DECODER / OSSL_ENCODER"] <--> K
  K --> C["X.509 / CMS<br/>certificate subject key,<br/>signature, KEMRecipientInfo"]
  K --> E["component extraction<br/>hybrid-*-pub-spki / -priv-pkcs8<br/>(standalone EVP_PKEYs)"]
```

## Hybrid KEMs

### Bytes

| | Concatenation (2 or 3 components) | CFRG seeded (`X-Wing`, `MLKEM768-P256`, `MLKEM1024-P384`, `*_cfrgxwing`) | CFRG unseeded |
|---|---|---|---|
| Public key (`PUB_KEY`, `ENCODED_PUBLIC_KEY`, TLS key share) | `pub` of each component, wire order | `pk_ML-KEM ‖ pk_T` | as concatenation |
| Private key (`OSSL_PARAM`) | `PRIV_KEY`: `prv` of each component, wire order | `seed` (`HYBRID_PKEY_PARAM_SEED`): 32 bytes; `PRIV_KEY` refused | as concatenation |
| Ciphertext (TLS server share) | `ct` of each component, wire order; a key-exchange component's `ct` is an ephemeral public key | `ct_ML-KEM ‖ ct_T` | as concatenation |
| Shared secret | `ss` of each component, wire order | `SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ pk_T ‖ label)` | as seeded |
| SPKI `subjectPublicKey` | `UINT32(len alg1) ‖ pub`s in wire order (oqsprovider), 1 classical + 1 PQ only | `X-Wing`: the raw public key, no parameters | none |
| PKCS#8 `privateKey` | OCTET STRING of `UINT32(len classical) ‖ private parts in wire order ‖ pq pub` | `X-Wing`: the 32-byte seed | none |

The classical private part in a key file is DER (`i2d_PrivateKey`: ECPrivateKey
for EC), or raw for X25519/X448. In an `OSSL_PARAM` it is the component's own raw
`PRIV_KEY`; an EC-family component (EC, curveSM2), whose private key is an
integer, puts its scalar there big-endian at the curve order's width (32 bytes
for P-256): the width the default provider's MLX KEMs reserve for it, though
they cannot export or import such a key themselves (#162). A public key
imported beside the private key must be its pair (pairwise check). The private
key alone imports only where every component derives its public key from it:
OpenSSL's EC does from 4.0, so below that pass `PUB_KEY` too.

### Generation and use

```mermaid
flowchart TD
  subgraph gen["keygen (hybrid_gen)"]
    G1["concatenation / unseeded:<br/>EVP_PKEY_keygen per component<br/>(group for EC), under its algN-propquery"]
    G2["seeded: 32-byte seed (random, or given)<br/>seed_expand: SHAKE-256(seed) gives<br/>ML-KEM d‖z and the group scalar<br/>(RandomScalar: rejection sampling for P-256/P-384)"]
  end
  subgraph enc["encapsulate (hybrid_kem_encapsulate), per component in wire order"]
    E1["native KEM: EVP_PKEY_encapsulate → ct_i, ss_i"]
    E2["key exchange (X25519, X448, EC):<br/>ephemeral keygen, ct_i = its public key,<br/>ss_i = EVP_PKEY_derive(ephemeral, peer)"]
  end
  gen --> enc
  enc --> C1["concatenation:<br/>ct = ct_1 ‖ ct_2 [‖ ct_3]<br/>ss = ss_1 ‖ ss_2 [‖ ss_3]"]
  enc --> C2["C2PRI (hybrid_cfrg_combine):<br/>ss = SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ pk_T ‖ label)"]
```

Decapsulation mirrors this: each component decapsulates (or derives against the
ephemeral public key in its `ct` slice), then the same combiner runs. In TLS the
client's key share is the public key and the server's is the ciphertext.

## Hybrid signatures

| | Bytes |
|---|---|
| Public key (`PUB_KEY`, SPKI `subjectPublicKey`) | `UINT32(len pub1) ‖ pub1 ‖ pub2` |
| Private key, `OSSL_PARAM` (oqsprovider's raw form) | `UINT32(len prv1) ‖ prv1 ‖ prv2`: classical = private-key DER, PQ = raw private key; zero fill to oqsprovider's size (RSA) |
| Private key, PKCS#8 OCTET STRING | as above, but each PQ part is `raw private ‖ raw public` and there is no zero fill |
| Signature | `UINT32(len sig1) ‖ sig1 ‖ sig2` |

Either slot may hold the classical half (`mldsa65_p256`) or both may be PQ
(`mldsa65_falcon1024`): every step goes by each component's kind
(`hybrid_component_is_classical`), not its slot.

```mermaid
flowchart LR
  KG["keygen: EVP_PKEY_keygen per component<br/>(group for EC)"] --> S
  S{"component kind"} -->|"EC, RSA"| D["EVP_PKEY_sign(Digest(m))<br/>digest by NIST level"]
  S -->|"PQ (and EdDSA)"| M["EVP_DigestSign(m), no digest<br/>+ context string if set"]
  D --> SIG["sig = UINT32(len sig1) ‖ sig1 ‖ sig2"]
  M --> SIG
```

Verification splits at the length prefix and requires both components to verify.

## Composite signatures and KEMs (LAMPS)

| | Composite signature (RFC 10073) | Composite KEM (draft-ietf-lamps-pq-composite-kem) |
|---|---|---|
| Public key (`PUB_KEY`, SPKI) | `pqPub ‖ tradPub` | `mlkemPK ‖ tradPK` |
| Private key (`PRIV_KEY`, PKCS#8), standardized | `mldsaSeed ‖ tradSK` | `mlkemSeed ‖ tradSK` |
| Private key, experimental | `pqPriv ‖ pqPub ‖ tradSK` | `pqPriv ‖ pqPub ‖ tradSK` |
| Private key, composite FrodoKEM (prototype) | — | `frodoSK ‖ tradSK` (FrodoKEM's expanded key, which holds `frodoPK`) |
| Output | `sig = mldsaSig ‖ tradSig` over `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)` | `ct = mlkemCT ‖ tradCT`, `ss = SHA3-256(mlkemSS ‖ tradSS ‖ tradCT ‖ tradPK ‖ Label)` |

Routing numbers the halves the other way round from the name and the bytes:
`alg1-propquery` steers the traditional half and `alg2-propquery` the PQ half
(in `exp_mqom2cat1_ecdsa_p256`, `alg1` is ECDSA P-256 and `alg2` is MQOM2).

There are no length prefixes: each OID fixes its component sizes. `tradPub` and
`tradSK` are the drafts' encodings: an EC point, a raw X25519/X448/Ed25519/Ed448
key, or RSA's PKCS#1 DER. The experimental tier carries the PQ public key in the
private key because its research components cannot re-derive it
([design.md](design.md), "Precondition: a PQ component must be reconstructable").
Composite FrodoKEM (draft-song-lamps-pq-composite-frodokem) needs no copy: its
expanded FrodoKEM private key holds the public key, which the provider takes
from there.
The `OSSL_PARAM` bytes and the key-file contents are the same
(`composite_encode_pub_blob` / `composite_encode_priv_blob`, one implementation
for both families).

```mermaid
flowchart LR
  KG["keygen: PQ half (seed kept, std.)<br/>+ classical half, each under its slot's propquery"] --> OP
  OP{"operation"} -->|"sign"| SG["mldsaSig = ML-DSA.Sign(M', ctx=Label)<br/>tradSig = Trad.Sign(M')"]
  OP -->|"encapsulate"| EN["ML-KEM encaps + classical<br/>(ECDH/X25519/X448 ephemeral, or RSA-OAEP)"]
  EN --> CB["ss = SHA3-256(mlkemSS ‖ tradSS ‖ tradCT ‖ tradPK ‖ Label)"]
```

## Import: which loader takes which bytes

All entry points land in the same per-component loaders. An import fills an
empty key only.

```mermaid
flowchart TD
  subgraph entry["entry points"]
    FD["EVP_PKEY_fromdata<br/>hybrid_import"]
    SP["set_params ENCODED_PUBLIC_KEY<br/>(TLS peer share)"]
    DS["SPKI decoder"]
    DP["PKCS#8 decoder"]
    CI["composite_keymgmt.c<br/>key_import"]
  end
  FD -->|"signature, PRIV_KEY (+PUB_KEY)"| BS["hybrid_key_load_prv_blob_sig"]
  FD -->|"signature, PUB_KEY only"| BP["hybrid_key_load_pub_blob"]
  FD -->|"seeded KEM, seed (PRIV_KEY refused)"| IS["import_seed → seed_expand"]
  FD -->|"KEM, PRIV_KEY (+PUB_KEY)"| LK["load_concat_kem_keys<br/>slices at key_slot_offsets"]
  FD -->|"KEM, PUB_KEY only"| LK
  SP -->|"signature"| BP
  SP -->|"KEM"| LK
  DS -->|"X-Wing: raw public key"| LK
  DS -->|"other rows"| BP
  DP -->|"X-Wing: seed"| IS
  DP -->|"signature"| BS
  DP -->|"KEM: 1 classical + 1 PQ"| PK["hybrid_key_load_prv_components_kem"]
  CI --> CB2["import_prv_blob / import_pub_blob<br/>split at the OID's fixed sizes, each half<br/>loaded through EVP under its slot's propquery<br/>(experimental PQ: hybrid_component_load_privpub)"]
  subgraph comp["per component, under its algN-propquery"]
    LC["load_component<br/>EVP_PKEY_fromdata (PUB_KEY or PRIV_KEY, + group)"]
    LP["load_component_priv<br/>PRIV_KEY as octets, or as an integer<br/>where the component imports one (EC)"]
    PP["hybrid_component_load_privpub<br/>PQ private + public"]
    DD["hybrid_component_d2i_priv<br/>classical private-key DER<br/>(keymgmt fetch checked first)"]
    RAW["EVP_PKEY_new_raw_private_key_ex<br/>X25519 / X448"]
    SE["EVP_PKEY_fromdata<br/>ML-KEM seed d‖z"]
  end
  BS -->|"classical"| DD
  BS -->|"PQ, with its public key"| PP
  BS -->|"PQ, private only"| LC
  BP --> LC
  LK -->|"PQ, with its public key"| PP
  LK -->|"public key"| LC
  LK -->|"private key (+ public key, pairwise-checked)"| LP
  PK -->|"classical"| DD
  PK -->|"classical X25519 / X448"| RAW
  PK -->|"PQ, with its public key"| PP
  PK -->|"PQ, private only"| LC
  IS -->|"ML-KEM"| SE
  IS -->|"group scalar"| RAW
```

`hybrid_key_load_pub_blob` decodes an RSA public half from DER
(`hybrid_component_d2i_rsa_pub`). Below OpenSSL 3.5 libcrypto picks DER decoders
without the property query, so there the DER paths (`hybrid_component_d2i_priv`,
`hybrid_component_d2i_rsa_pub`) are the only ones a routing can't fully steer;
`hybrid_component_d2i_priv` therefore refuses a component whose keymgmt the
slot's property query can't fetch.

## Export and key files

| Route | Signature | Concatenation / unseeded KEM | Seeded KEM | Composite |
|---|---|---|---|---|
| `EVP_PKEY_todata` public | `hybrid_encode_pub_blob` | `extract_pubkey` (each component's raw public key) | as concatenation | `composite_encode_pub_blob` |
| `EVP_PKEY_todata` private | `hybrid_encode_priv_raw_sig` | `extract_prvkey` (each component's raw `PRIV_KEY`; EC: the scalar, big-endian at fixed width) | `seed` only | `composite_encode_priv_blob` |
| SPKI encoder | `hybrid_encode_pub_blob` | `hybrid_encode_pub_blob` | `hybrid_key_raw_pub` (`X-Wing`) | `composite_encode_pub_blob` |
| PKCS#8 encoder | `hybrid_encode_priv_blob` | `hybrid_encode_priv_blob` (1 classical + 1 PQ) | `xwing_to_p8info`: the seed | `composite_encode_priv_blob` |

Key files exist only for rows with an OID:

- Hybrid signatures: always.
- Hybrid KEMs: only with `-DHYBRID_KEM_ENCODERS=ON`, and only for rows with one
  classical and one PQ component. Rows with 3 components, two PQ components or
  no OID (the CFRG-style rows, TLS-only rows) have none.
- `X-Wing`: always, in its draft's own form (draft-connolly-cfrg-xwing-kem §5.8).
- Composite: always (the standardized tier from 3.5).

A seeded key never exports its expanded components: its private key is the seed
(draft-connolly-cfrg-xwing-kem, "Keeping expanded decapsulation key around").

## Certificates and CMS

Any key with an SPKI can be a certificate's subject key. Beyond that:

| Key | Signs certificates / CMS SignedData | CMS KEMRecipientInfo (RFC 9629) |
|---|---|---|
| Hybrid signature | yes | — |
| Composite signature | yes | — |
| Composite KEM, all tiers | — | yes, OpenSSL 3.6+ (`hybrid_cms_kem_test`) |
| Hybrid KEM with an OID, `X-Wing` | — | has an SPKI, but not tested as a recipient |

The signature `AlgorithmIdentifier` in a certificate or SignerInfo carries the
key's OID with absent parameters; the signature value is the family's signature
bytes above.

## Component extraction

Any key also gives each component as a standalone SPKI or PKCS#8 DER, made by
the component's own provider: `hybrid-classic-pub-spki`, `hybrid-pq-pub-spki`,
`hybrid-classic-priv-pkcs8`, `hybrid-pq-priv-pkcs8`, and per index
`hybrid-comp{i}-pub-spki` / `hybrid-comp{i}-priv-pkcs8`. The bytes a component
contributes to the combined public key equal its standalone raw public key, so a
caller can also recompose a key from its components with `EVP_PKEY_fromdata`.
oqsprovider's research KEMs (FrodoKEM, BIKE, HQC) have no standalone encoding;
their components can't be extracted this way. Details: [design.md](design.md),
"Component extraction and composition".
