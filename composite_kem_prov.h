/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Composite (LAMPS) ML-KEM family — shared types + master info table. The KEM
 * analogue of composite_sig_prov.h; a build-flag-gated capability *inside* this
 * provider (-DHYBRID_COMPOSITE), NOT a separate module.
 *
 * Construction (draft-ietf-lamps-pq-composite-kem-24, combiner stable since -14):
 *     ss = SHA3-256( mlkemSS || tradSS || tradCT || tradPK || Label )
 * One fixed KDF for every combo (always SHA3-256, always a 256-bit output); no
 * length-prefixing because each component is fixed-size per OID. This is markedly
 * simpler than the composite *signature* M' construction. `tradPK` is bound in to
 * defend against collisions when the traditional component lacks C2PRI.
 *   - mlkemSS : ML-KEM shared secret (32 bytes, both levels)
 *   - tradSS  : traditional shared secret
 *               EC/X : DH result (EC = X-coordinate Z; X25519/X448 = K per RFC 7748)
 *               RSA  : a freshly generated 32-byte value carried under RSA-OAEP
 *   - tradCT  : traditional ciphertext = the SAME encoding as the trad public key
 *               EC   : uncompressed point (leading 0x04)   [RFC 5480]
 *               X    : raw 32/56-byte value                [RFC 7748 §5]
 *               RSA  : the RSA-OAEP ciphertext (modulus length)
 *   - tradPK  : recipient's traditional public key, same encoding as tradCT
 *   - Label   : per-combo domain separator (see the master list). ASCII for most
 *               combos; the X25519 combo's label is the 6 RAW bytes 5c 2e 2f 2f
 *               5e 5c (a known draft quirk) — treated as bytes, not a mnemonic.
 * Composite serialization (raw CONCATENATION, PQ first, like the sig family):
 *     pubkey     = mlkemPK || tradPK
 *     privkey    = mlkemSK || tradSK
 *     ciphertext = mlkemCT || tradCT
 *
 * Three tiers (see the master list): standardized composite ML-KEM on the
 * LAMPS arc 1.3.6.1.5.5.7.6.55 .. .66, ceded to the default provider if
 * OpenSSL ships native composite ML-KEM, exactly like MLX; experimental
 * Frodo/BIKE/HQC combos on our private arc; and composite FrodoKEM
 * (draft-song-lamps-pq-composite-frodokem-02) under its prototype OIDs. The
 * FrodoKEM draft uses the same combiner, with frodoSS in place of mlkemSS.
 */
#ifndef HYBRID_COMPOSITE_KEM_PROV_H
#define HYBRID_COMPOSITE_KEM_PROV_H

#include <openssl/types.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>   /* OSSL_PKEY_PARAM_* used in the master list */
#include <stddef.h>
#include "composite_common.h"
#include "hybrid_prov.h"   /* composite is a capability OF the hybrid provider;
                            * it shares HYBRID_PROV_CTX (libctx + BIO up-calls). */

/* Composite ss and the ML-KEM component ss are both 256-bit
 * (draft-ietf-lamps-pq-composite-kem-24 §3.2/§3.4); RSA-OAEP also carries a
 * 32-byte tradSS "at all security levels". */
#define COMPOSITE_KEM_SS_BYTES  32

/* RSA-OAEP parameters for the RSA combos (draft-ietf-lamps-pq-composite-kem-24
 * §6.1 Table 2): SHA-256 hash, MGF1-SHA-256, empty pSource. Shared by all three
 * RSA levels. */
#define COMPOSITE_KEM_RSA_OAEP_MD  "SHA2-256"

/*
 * Master composite-ML-KEM list — single source of truth (mirrors
 * COMPOSITE_SIG_LIST). One row per combination. To add a combo, add one row.
 *
 * X(cfield, name, pq_alg, trad_alg, trad_group, rsa_bits, oid, label, secbits,
 *   pq_priv_param, tier)
 *
 * Two tiers, mirroring the composite-signature family:
 *   - standardized: the FULL draft-ietf-lamps-pq-composite-kem-24 matrix
 *     (12 combos, OIDs 1.3.6.1.5.5.7.6.55 .. .66), each field taken from
 *     lamps-wg/draft-composite-kem src/algParams.md and the draft §6.1
 *     parameter table. ML-KEM only; PQ private = ML-KEM seed
 *     (OSSL_PKEY_PARAM_ML_KEM_SEED), so 3.5+. Labels are verbatim; the X25519
 *     label is the raw 6-byte value, written as separate \x escapes so the
 *     compiler does not fold it into one over-long hex escape.
 *   - experimental: one combo per NIST level per OQS KEM family (Frodo/BIKE/HQC),
 *     paired with a level-matched ECDH half. Non-normative labels + a DISJOINT
 *     private OID arc (1.3.9999.99.<n>); PQ private = raw key
 *     (OSSL_PKEY_PARAM_PRIV_KEY), so no seed API — runs on 3.2+. Not registered
 *     as standards-track and never mistaken for one.
 *   - prototype: the eight composite FrodoKEM combos of
 *     draft-song-lamps-pq-composite-frodokem-02 §5.1 (an individual draft),
 *     labels verbatim. The draft's OIDs are still TBD1 .. TBD8; the rows carry
 *     the prototype OIDs 1.3.6.1.4.1.22554.5.12.1 .. .8 that the IETF Hackathon
 *     pqc-certificates OID mapping lists for them, and they change when final
 *     OIDs are assigned. PQ private = FrodoKEM's full private key, which holds
 *     the public key (COMPOSITE_PQ_PUB_IN_PRIV); the PQ half needs a provider
 *     serving FrodoKEM (oqsprovider), so no seed API — runs on 3.2+.
 */
#define COMPOSITE_KEM_OID(n)  "1.3.6.1.5.5.7.6." #n
#define COMPOSITE_KEM_PROTO_FRODO_OID(n)  "1.3.6.1.4.1.22554.5.12." #n

#define COMPOSITE_KEM_LIST(X)                                                  \
  X(mlkem768_rsa2048, "mlkem768_rsa2048", "ML-KEM-768", "RSA-OAEP", NULL,      \
      2048, COMPOSITE_KEM_OID(55), "MLKEM768-RSAOAEP2048", 192,                \
      OSSL_PKEY_PARAM_ML_KEM_SEED, COMPOSITE_TIER_STANDARD)                                                 \
  X(mlkem768_rsa3072, "mlkem768_rsa3072", "ML-KEM-768", "RSA-OAEP", NULL,      \
      3072, COMPOSITE_KEM_OID(56), "MLKEM768-RSAOAEP3072", 192,                \
      OSSL_PKEY_PARAM_ML_KEM_SEED, COMPOSITE_TIER_STANDARD)                                                 \
  X(mlkem768_rsa4096, "mlkem768_rsa4096", "ML-KEM-768", "RSA-OAEP", NULL,      \
      4096, COMPOSITE_KEM_OID(57), "MLKEM768-RSAOAEP4096", 192,                \
      OSSL_PKEY_PARAM_ML_KEM_SEED, COMPOSITE_TIER_STANDARD)                                                 \
  X(mlkem768_x25519, "mlkem768_x25519", "ML-KEM-768", "X25519", NULL,          \
      0, COMPOSITE_KEM_OID(58), "\x5c\x2e\x2f\x2f\x5e\x5c", 192,               \
      OSSL_PKEY_PARAM_ML_KEM_SEED, COMPOSITE_TIER_STANDARD)                                                 \
  X(mlkem768_p256, "mlkem768_p256", "ML-KEM-768", "EC", "P-256",               \
      0, COMPOSITE_KEM_OID(59), "MLKEM768-P256", 192,                          \
      OSSL_PKEY_PARAM_ML_KEM_SEED, COMPOSITE_TIER_STANDARD)                                                 \
  X(mlkem768_p384, "mlkem768_p384", "ML-KEM-768", "EC", "P-384",               \
      0, COMPOSITE_KEM_OID(60), "MLKEM768-P384", 192,                          \
      OSSL_PKEY_PARAM_ML_KEM_SEED, COMPOSITE_TIER_STANDARD)                                                 \
  X(mlkem768_bp256, "mlkem768_bp256", "ML-KEM-768", "EC", "brainpoolP256r1",   \
      0, COMPOSITE_KEM_OID(61), "MLKEM768-BP256", 192,                         \
      OSSL_PKEY_PARAM_ML_KEM_SEED, COMPOSITE_TIER_STANDARD)                                                 \
  X(mlkem1024_rsa3072, "mlkem1024_rsa3072", "ML-KEM-1024", "RSA-OAEP", NULL,   \
      3072, COMPOSITE_KEM_OID(62), "MLKEM1024-RSAOAEP3072", 256,               \
      OSSL_PKEY_PARAM_ML_KEM_SEED, COMPOSITE_TIER_STANDARD)                                                 \
  X(mlkem1024_p384, "mlkem1024_p384", "ML-KEM-1024", "EC", "P-384",            \
      0, COMPOSITE_KEM_OID(63), "MLKEM1024-P384", 256,                         \
      OSSL_PKEY_PARAM_ML_KEM_SEED, COMPOSITE_TIER_STANDARD)                                                 \
  X(mlkem1024_bp384, "mlkem1024_bp384", "ML-KEM-1024", "EC", "brainpoolP384r1",\
      0, COMPOSITE_KEM_OID(64), "MLKEM1024-BP384", 256,                        \
      OSSL_PKEY_PARAM_ML_KEM_SEED, COMPOSITE_TIER_STANDARD)                                                 \
  X(mlkem1024_x448, "mlkem1024_x448", "ML-KEM-1024", "X448", NULL,             \
      0, COMPOSITE_KEM_OID(65), "MLKEM1024-X448", 256,                         \
      OSSL_PKEY_PARAM_ML_KEM_SEED, COMPOSITE_TIER_STANDARD)                                                 \
  X(mlkem1024_p521, "mlkem1024_p521", "ML-KEM-1024", "EC", "P-521",            \
      0, COMPOSITE_KEM_OID(66), "MLKEM1024-P521", 256,                         \
      OSSL_PKEY_PARAM_ML_KEM_SEED, COMPOSITE_TIER_STANDARD)                    \
  /* --- experimental (non-ML-KEM PQ; DISJOINT arc; non-normative label) ---   \
   * One combo per NIST level per OQS KEM family (Frodo/BIKE/HQC), proving the  \
   * combiner is generic over the PQ KEM. Each PQ half is paired with a         \
   * level-matched ECDH classical half (L1->P-256, L3->P-384, L5->P-521).       \
   * OIDs live in the private experimental arc 1.3.9999.99.<n> (disjoint from   \
   * the sig experimental .1-.13 and the LAMPS standardized arc); labels are    \
   * our own non-normative strings. pq_priv_param = OSSL_PKEY_PARAM_PRIV_KEY:   \
   * raw PQ private keys (no seed API), so these run on the oqsprovider floor   \
   * (3.2+), unlike the seed-based standardized tier. Frodo/BIKE/HQC shared     \
   * secrets vary in length (16/24/32/64B); the combiner queries the length.  */\
  /* FrodoKEM (AES): L1 (640), L3 (976), L5 (1344) */                          \
  X(exp_frodo640aes_p256, "exp_frodo640aes_p256", "frodo640aes", "EC", "P-256",\
      0, "1.3.9999.99.50", "COMPKEM-EXP-FRODO640AES-P256", 128,                \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL)                   \
  X(exp_frodo976aes_p384, "exp_frodo976aes_p384", "frodo976aes", "EC", "P-384",\
      0, "1.3.9999.99.51", "COMPKEM-EXP-FRODO976AES-P384", 192,                \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL)                   \
  X(exp_frodo1344aes_p521, "exp_frodo1344aes_p521", "frodo1344aes", "EC",      \
      "P-521", 0, "1.3.9999.99.52", "COMPKEM-EXP-FRODO1344AES-P521", 256,      \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL)                   \
  /* BIKE: L1, L3, L5 */                                                       \
  X(exp_bikel1_p256, "exp_bikel1_p256", "bikel1", "EC", "P-256",               \
      0, "1.3.9999.99.53", "COMPKEM-EXP-BIKEL1-P256", 128,                     \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL)                   \
  X(exp_bikel3_p384, "exp_bikel3_p384", "bikel3", "EC", "P-384",               \
      0, "1.3.9999.99.54", "COMPKEM-EXP-BIKEL3-P384", 192,                     \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL)                   \
  X(exp_bikel5_p521, "exp_bikel5_p521", "bikel5", "EC", "P-521",               \
      0, "1.3.9999.99.55", "COMPKEM-EXP-BIKEL5-P521", 256,                     \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL)                   \
  /* HQC v5.1.0: L1 (hqc1), L3 (hqc3), L5 (hqc5); 64-byte shared secret,      \
   * 32-byte seed as the private key */                                        \
  X(exp_hqc1_p256, "exp_hqc1_p256", "hqc1", "EC", "P-256",                     \
      0, "1.3.9999.99.59", "COMPKEM-EXP-HQC1-P256", 128,                       \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL)                   \
  X(exp_hqc3_p384, "exp_hqc3_p384", "hqc3", "EC", "P-384",                     \
      0, "1.3.9999.99.60", "COMPKEM-EXP-HQC3-P384", 192,                       \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL)                   \
  X(exp_hqc5_p521, "exp_hqc5_p521", "hqc5", "EC", "P-521",                     \
      0, "1.3.9999.99.61", "COMPKEM-EXP-HQC5-P521", 256,                       \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL)                   \
  /* prototype: draft-song-lamps-pq-composite-frodokem-02 §5.1 */              \
  X(frodo976shake_rsa3072, "frodo976shake_rsa3072", "frodo976shake",           \
      "RSA-OAEP", NULL, 3072, COMPOSITE_KEM_PROTO_FRODO_OID(1),                \
      "FrodoKEM976-SHAKE-RSAOAEP3072", 192,                                    \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_PROTOTYPE)                      \
  X(frodo976shake_x25519, "frodo976shake_x25519", "frodo976shake",             \
      "X25519", NULL, 0, COMPOSITE_KEM_PROTO_FRODO_OID(2),                     \
      "FrodoKEM976-SHAKE-X25519", 192,                                         \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_PROTOTYPE)                      \
  X(frodo1344shake_rsa4096, "frodo1344shake_rsa4096", "frodo1344shake",        \
      "RSA-OAEP", NULL, 4096, COMPOSITE_KEM_PROTO_FRODO_OID(3),                \
      "FrodoKEM1344-SHAKE-RSAOAEP4096", 256,                                   \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_PROTOTYPE)                      \
  X(frodo1344shake_x448, "frodo1344shake_x448", "frodo1344shake",              \
      "X448", NULL, 0, COMPOSITE_KEM_PROTO_FRODO_OID(4),                       \
      "FrodoKEM1344-SHAKE-X448", 256,                                          \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_PROTOTYPE)                      \
  X(frodo976aes_rsa3072, "frodo976aes_rsa3072", "frodo976aes",                 \
      "RSA-OAEP", NULL, 3072, COMPOSITE_KEM_PROTO_FRODO_OID(5),                \
      "FrodoKEM976-AES-RSAOAEP3072", 192,                                      \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_PROTOTYPE)                      \
  X(frodo976aes_x25519, "frodo976aes_x25519", "frodo976aes",                   \
      "X25519", NULL, 0, COMPOSITE_KEM_PROTO_FRODO_OID(6),                     \
      "FrodoKEM976-AES-X25519", 192,                                           \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_PROTOTYPE)                      \
  X(frodo1344aes_rsa4096, "frodo1344aes_rsa4096", "frodo1344aes",              \
      "RSA-OAEP", NULL, 4096, COMPOSITE_KEM_PROTO_FRODO_OID(7),                \
      "FrodoKEM1344-AES-RSAOAEP4096", 256,                                     \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_PROTOTYPE)                      \
  X(frodo1344aes_x448, "frodo1344aes_x448", "frodo1344aes",                    \
      "X448", NULL, 0, COMPOSITE_KEM_PROTO_FRODO_OID(8),                       \
      "FrodoKEM1344-AES-X448", 256,                                            \
      OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_PROTOTYPE)

/* Per-algorithm table index, in list order (used to bind keymgmt thunks). */
#define COMPOSITE_KEM_IDX_ROW(cf, ...) COMPOSITE_KEM_IDX_##cf,
enum { COMPOSITE_KEM_LIST(COMPOSITE_KEM_IDX_ROW) COMPOSITE_KEM_ALG_COUNT_ENUM };
#undef COMPOSITE_KEM_IDX_ROW

/*
 * Constant component lengths, one row per combo, keyed by its list index.
 * MACHINE-GENERATED: do not hand-edit. Regenerate with `hybrid_sizes_test emit`
 * and paste. hybrid_sizes_test re-derives every row from live component keygens
 * and fails on drift; it also fails on a missing (all-zero) row. Fields:
 * { pq_pub, pq_priv, pq_ct, trad_ct[, pq_pub_at] } (pq_pub_at only for the
 * prototype tier, COMPOSITE_PQ_PUB_IN_PRIV).
 */
static const COMPOSITE_SIZES composite_kem_sizes[COMPOSITE_KEM_ALG_COUNT_ENUM] = {
    [COMPOSITE_KEM_IDX_mlkem768_rsa2048] = { 1184, 64, 1088, 256 },
    [COMPOSITE_KEM_IDX_mlkem768_rsa3072] = { 1184, 64, 1088, 384 },
    [COMPOSITE_KEM_IDX_mlkem768_rsa4096] = { 1184, 64, 1088, 512 },
    [COMPOSITE_KEM_IDX_mlkem768_x25519] = { 1184, 64, 1088, 32 },
    [COMPOSITE_KEM_IDX_mlkem768_p256] = { 1184, 64, 1088, 65 },
    [COMPOSITE_KEM_IDX_mlkem768_p384] = { 1184, 64, 1088, 97 },
    [COMPOSITE_KEM_IDX_mlkem768_bp256] = { 1184, 64, 1088, 65 },
    [COMPOSITE_KEM_IDX_mlkem1024_rsa3072] = { 1568, 64, 1568, 384 },
    [COMPOSITE_KEM_IDX_mlkem1024_p384] = { 1568, 64, 1568, 97 },
    [COMPOSITE_KEM_IDX_mlkem1024_bp384] = { 1568, 64, 1568, 97 },
    [COMPOSITE_KEM_IDX_mlkem1024_x448] = { 1568, 64, 1568, 56 },
    [COMPOSITE_KEM_IDX_mlkem1024_p521] = { 1568, 64, 1568, 133 },
    [COMPOSITE_KEM_IDX_exp_frodo640aes_p256] = { 9616, 19888, 9752, 65 },
    [COMPOSITE_KEM_IDX_exp_frodo976aes_p384] = { 15632, 31296, 15792, 97 },
    [COMPOSITE_KEM_IDX_exp_frodo1344aes_p521] = { 21520, 43088, 21696, 133 },
    [COMPOSITE_KEM_IDX_exp_bikel1_p256] = { 1541, 5223, 1573, 65 },
    [COMPOSITE_KEM_IDX_exp_bikel3_p384] = { 3083, 10105, 3115, 97 },
    [COMPOSITE_KEM_IDX_exp_bikel5_p521] = { 5122, 16494, 5154, 133 },
    [COMPOSITE_KEM_IDX_exp_hqc1_p256] = { 2241, 32, 4433, 65 },
    [COMPOSITE_KEM_IDX_exp_hqc3_p384] = { 4514, 32, 8978, 97 },
    [COMPOSITE_KEM_IDX_exp_hqc5_p521] = { 7237, 32, 14421, 133 },
    [COMPOSITE_KEM_IDX_frodo976shake_rsa3072] = { 15632, 31296, 15792, 384, 24 },
    [COMPOSITE_KEM_IDX_frodo976shake_x25519] = { 15632, 31296, 15792, 32, 24 },
    [COMPOSITE_KEM_IDX_frodo1344shake_rsa4096] = { 21520, 43088, 21696, 512, 32 },
    [COMPOSITE_KEM_IDX_frodo1344shake_x448] = { 21520, 43088, 21696, 56, 32 },
    [COMPOSITE_KEM_IDX_frodo976aes_rsa3072] = { 15632, 31296, 15792, 384, 24 },
    [COMPOSITE_KEM_IDX_frodo976aes_x25519] = { 15632, 31296, 15792, 32, 24 },
    [COMPOSITE_KEM_IDX_frodo1344aes_rsa4096] = { 21520, 43088, 21696, 512, 32 },
    [COMPOSITE_KEM_IDX_frodo1344aes_x448] = { 21520, 43088, 21696, 56, 32 },
};

/* Generate the info table from the master list. */
#define COMPOSITE_KEM_ROW(cf, nm, pq, tr, grp, bits, row_oid, lbl, sb,        \
                          pqpp, row_tier)                                     \
    { .family = COMPOSITE_FAMILY_KEM, .name = nm, .pq_alg = pq,               \
      .trad_alg = tr, .trad_group = grp, .trad_rsa_bits = bits,               \
      .oid = row_oid, .label = lbl, .pq_priv_param = pqpp, .tier = row_tier,  \
      .security_bits = sb,                                                    \
      .sizes = &composite_kem_sizes[COMPOSITE_KEM_IDX_##cf] },
static const COMPOSITE_INFO composite_kem_table[] = {
    COMPOSITE_KEM_LIST(COMPOSITE_KEM_ROW)
};
#undef COMPOSITE_KEM_ROW

#define COMPOSITE_KEM_ALG_COUNT \
    (sizeof(composite_kem_table) / sizeof(composite_kem_table[0]))

/* 1 iff composite KEM row *info can be served by this build (the standardized
 * tier's ML-KEM private key is a seed; see COMPOSITE_SIG_ROW_SERVABLE). */
#define COMPOSITE_KEM_ROW_SERVABLE(info) \
    (OPENSSL_SEED_API_AVAILABLE || (info)->tier != COMPOSITE_TIER_STANDARD)

/* --- Combiner + component KEM ops (composite_kem.c) ---
 *
 * The cryptographic core, independent of provider plumbing so it can be unit-
 * tested directly with EVP-generated component keys (test/composite_kem_test.c).
 */

/* ss_out (COMPOSITE_KEM_SS_BYTES) = SHA3-256(mlkemSS||tradSS||tradCT||tradPK||label). */
int composite_kem_combine(OSSL_LIB_CTX *libctx,
                          const unsigned char *mlkemss, size_t mlkemsslen,
                          const unsigned char *tradss, size_t tradsslen,
                          const unsigned char *tradct, size_t tradctlen,
                          const unsigned char *tradpk, size_t tradpklen,
                          const unsigned char *label, size_t labellen,
                          unsigned char *ss_out);

/* Encapsulate to (pq_pub, trad_pub): composite ct = mlkemCT||tradCT, ss via the
 * combiner. *ct and *ss are malloc'd; caller frees (*ss with clear). prov, if
 * not NULL, gets the provider that ran each half (composite_log_op order). */
int composite_kem_encaps(const COMPOSITE_INFO *info,
                         EVP_PKEY *pq_pub, EVP_PKEY *trad_pub,
                         OSSL_LIB_CTX *libctx, const char *alg2_propq,
                         const char *trad_propq,
                         unsigned char **ct, size_t *ctlen,
                         unsigned char **ss, size_t *sslen,
                         const OSSL_PROVIDER *prov[]);

/* Decapsulate composite ct with (pq_priv, trad_priv); recompute ss. *ss malloc'd.
 * The ct splits at the row's constant sizes->pq_ct. prov as for encaps. */
int composite_kem_decaps(const COMPOSITE_INFO *info,
                         EVP_PKEY *pq_priv, EVP_PKEY *trad_priv,
                         OSSL_LIB_CTX *libctx, const char *alg2_propq,
                         const char *trad_propq,
                         const unsigned char *ct, size_t ctlen,
                         unsigned char **ss, size_t *sslen,
                         const OSSL_PROVIDER *prov[]);

/* Provider KEM dispatch (wraps the combiner over a COMPOSITE_KEY). */
extern const OSSL_DISPATCH composite_kem_functions[];

/* Per-algorithm keymgmt dispatch tables (composite_keymgmt.c). */
#define COMPOSITE_KEM_KMGMT_EXTERN(cf, ...) \
    extern const OSSL_DISPATCH composite_##cf##_kem_kmgmt_functions[];
COMPOSITE_KEM_LIST(COMPOSITE_KEM_KMGMT_EXTERN)
#undef COMPOSITE_KEM_KMGMT_EXTERN

#endif /* HYBRID_COMPOSITE_KEM_PROV_H */
