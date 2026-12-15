/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Composite (LAMPS) signature family — shared types + master info table.
 *
 * Composite is a build-flag-gated capability *inside this provider*
 * (-DHYBRID_COMPOSITE), NOT a separate module.
 *
 * Construction (RFC 10073):
 *     M' = COMPOSITE_SIG_PREFIX || label || len(ctx) || ctx || PH(M)
 *     pqSig   = PQ.Sign(pqSK,   M', ctx = label)
 *     tradSig = Trad.Sign(tradSK, M')
 *     serialization is raw CONCATENATION (not ASN.1 SEQUENCE):
 *         pubkey  = pqPub  || tradPub
 *         privkey = pqPriv || tradPriv   (pqPriv = 32-byte seed for ML-DSA)
 *         sig     = pqSig  || tradSig
 *     component sizes are fixed per OID, so the split is unambiguous.
 *
 * The combiner is GENERIC over the PQ component: everything ML-DSA-specific lives
 * in a table row, so the family can span research PQ sigs (experimental tier).
 * Two tiers, never blurred:
 *   - standardized : PQ = ML-DSA only, IANA/LAMPS OID arc; byte-exact against the
 *                    RFC 10073 reference vectors. Ceded to the default provider if
 *                    OpenSSL ships native composite (openssl#26121), like MLX.
 *   - experimental : any other PQ sig, DISJOINT OID arc, non-normative labels.
 */
#ifndef HYBRID_COMPOSITE_SIG_PROV_H
#define HYBRID_COMPOSITE_SIG_PROV_H

#include <openssl/types.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>   /* OSSL_PKEY_PARAM_* used in the master list */
#include <stddef.h>
#include "composite_common.h"
#include "hybrid_prov.h"   /* composite is a capability OF the hybrid provider;
                            * it shares HYBRID_PROV_CTX (libctx + BIO up-calls). */

/*
 * The standardized composite tier serializes the PQ private key as its ML-DSA
 * seed (OSSL_PKEY_PARAM_ML_DSA_SEED, 3.5+). Below 3.5 hybrid_prov.h supplies the
 * name's stable value so the master list compiles; the standardized rows are not
 * registered there (OPENSSL_SEED_API_AVAILABLE), so it is never used. */

/* Whole-scheme domain separator (fixed ASCII, RFC 10073). Shared by every combo,
 * standardized and experimental; the per-combo `label` differentiates them. */
#define COMPOSITE_SIG_PREFIX "CompositeAlgorithmSignatures2025"
/* Caller context string bound into M': len(ctx) is a single octet (RFC 10073),
 * so at most 255 bytes, as for ML-DSA. */
#define COMPOSITE_SIG_CTX_MAX HYBRID_SIG_CTX_MAX
/* RFC 10073 uses SHAKE256 with a fixed 64-byte (512-bit) output for the one XOF
 * prehash (the Ed448 combo); a fixed-length digest just uses its natural size.
 * RFC 10082 sec. 3.4 fixes the same 64 bytes for messageDigest. */
#define COMPOSITE_SIG_XOF_PH_BYTES 64

/* Default RSA modulus for the combiner self-test (composite_sig_test); the
 * provider itself uses the per-combo COMPOSITE_INFO.trad_rsa_bits instead. */
#define COMPOSITE_SIG_RSA_TRAD_BITS 3072

/*
 * Master composite-signature list — single source of truth (mirrors
 * HYBRID_SIG_LIST). One row per combination drives the info table, the keymgmt
 * thunks and provider registration. To add a combo, add exactly one row.
 *
 * X(cfield, name, pq_alg, trad_alg, trad_group, rsa_bits, oid, label, prehash,
 *   trad_md, pq_priv_param, tier, tls_codepoint, security_bits)
 *
 * This is the FULL RFC 10073 standardized composite ML-DSA matrix (18 combos,
 * OIDs 1.3.6.1.5.5.7.6.37 .. .54), each field taken verbatim from RFC 10073:
 *   - OID, label, prehash (PH), ML-DSA variant, curve / RSA size and traditional
 *     signature algorithm: sec. 6, one entry per combo
 *   - RSA-PSS params: sec. 6.1 = SHA256/MGF1-SHA256/salt 32 (2048, 3072) and
 *     SHA384/MGF1-SHA384/salt 48 (4096) (salt == hash length, so trad_md fully
 *     determines them via RSA_PSS_SALTLEN_DIGEST).
 * The labels are what composite_sig_kat_test's reference signatures verify under.
 * `trad_md` is the traditional component's OWN hash, distinct from PH(M): for
 * ECDSA it is the curve-native hash (P-256/bp256 -> SHA-256, P-384/bp384 ->
 * SHA-384, P-521 -> SHA-512); for RSA-PKCS#1v1.5 it is the shaNNNWithRSAEncryption
 * hash; for RSA-PSS it is the PSS hash; NULL for the pure EdDSA combos. Every row
 * here is KAT-validated against src/testvectors.json (test/composite_sig_kat.txt).
 * `tls_codepoint` is the single source read by composite_sig_caps.c, set only for
 * the combos the TLS draft (draft-reddy-tls-composite-mldsa) enumerates and 0
 * otherwise; `security_bits` is the ML-DSA level's strength. NOTE: we do NOT use
 * draft-reddy's own code points. That individual draft (not WG-adopted, TBD in
 * IANA) places its values in IANA-managed SignatureScheme space, where a real
 * allocation can overrun them: OpenSSL 4.1 added native SLH-DSA at 0x0911-0x091C,
 * which collided with draft-reddy's 0x0912 for mldsa87_ed448 and silently
 * shadowed our advertisement (issue #38). Since these combos are provisional and
 * only interoperate between peers that agree out of band anyway, we assign
 * private-use code points (RFC 8446 SignatureScheme 0xFE00-0xFFFF, sub-block
 * 0xFFE0..) like the hybrid families -- collision-proof against future IANA
 * allocations. composite_sig_caps.c enforces the private-use range as a guard.
 */
#define COMPOSITE_SIG_LIST(X)                                                  \
  /* --- standardized (LAMPS Composite ML-DSA), OID order .37 .. .54 --- */    \
  X(mldsa44_rsa2048_pss, "mldsa44_rsa2048_pss", "ML-DSA-44", "RSA-PSS", NULL,  \
      2048, "1.3.6.1.5.5.7.6.37", "COMPSIG-MLDSA44-RSA2048-PSS-SHA256",        \
      "SHA256", "SHA256", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 128)                  \
  X(mldsa44_rsa2048_pkcs15, "mldsa44_rsa2048_pkcs15", "ML-DSA-44", "RSA", NULL,\
      2048, "1.3.6.1.5.5.7.6.38", "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256",     \
      "SHA256", "SHA256", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 128)                  \
  X(mldsa44_ed25519, "mldsa44_ed25519", "ML-DSA-44", "ED25519", NULL,          \
      0, "1.3.6.1.5.5.7.6.39", "COMPSIG-MLDSA44-Ed25519-SHA512",               \
      "SHA512", NULL, OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 128)                      \
  X(mldsa44_ecdsa_p256, "mldsa44_ecdsa_p256", "ML-DSA-44", "EC", "P-256",      \
      0, "1.3.6.1.5.5.7.6.40", "COMPSIG-MLDSA44-ECDSA-P256-SHA256",            \
      "SHA256", "SHA256", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0xFFE0, 128)             \
  X(mldsa65_rsa3072_pss, "mldsa65_rsa3072_pss", "ML-DSA-65", "RSA-PSS", NULL,  \
      3072, "1.3.6.1.5.5.7.6.41", "COMPSIG-MLDSA65-RSA3072-PSS-SHA512",        \
      "SHA512", "SHA256", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0xFFE1, 192)             \
  X(mldsa65_rsa3072_pkcs15, "mldsa65_rsa3072_pkcs15", "ML-DSA-65", "RSA", NULL,\
      3072, "1.3.6.1.5.5.7.6.42", "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512",     \
      "SHA512", "SHA256", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 192)                  \
  X(mldsa65_rsa4096_pss, "mldsa65_rsa4096_pss", "ML-DSA-65", "RSA-PSS", NULL,  \
      4096, "1.3.6.1.5.5.7.6.43", "COMPSIG-MLDSA65-RSA4096-PSS-SHA512",        \
      "SHA512", "SHA384", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 192)                  \
  X(mldsa65_rsa4096_pkcs15, "mldsa65_rsa4096_pkcs15", "ML-DSA-65", "RSA", NULL,\
      4096, "1.3.6.1.5.5.7.6.44", "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512",     \
      "SHA512", "SHA384", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 192)                  \
  X(mldsa65_ecdsa_p256, "mldsa65_ecdsa_p256", "ML-DSA-65", "EC", "P-256",      \
      0, "1.3.6.1.5.5.7.6.45", "COMPSIG-MLDSA65-ECDSA-P256-SHA512",            \
      "SHA512", "SHA256", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 192)                  \
  X(mldsa65_ecdsa_p384, "mldsa65_ecdsa_p384", "ML-DSA-65", "EC", "P-384",      \
      0, "1.3.6.1.5.5.7.6.46", "COMPSIG-MLDSA65-ECDSA-P384-SHA512",            \
      "SHA512", "SHA384", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 192)                  \
  X(mldsa65_ecdsa_bp256, "mldsa65_ecdsa_bp256", "ML-DSA-65", "EC",             \
      "brainpoolP256r1", 0, "1.3.6.1.5.5.7.6.47",                              \
      "COMPSIG-MLDSA65-ECDSA-BP256-SHA512",                                    \
      "SHA512", "SHA256", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 192)                  \
  X(mldsa65_ed25519, "mldsa65_ed25519", "ML-DSA-65", "ED25519", NULL,          \
      0, "1.3.6.1.5.5.7.6.48", "COMPSIG-MLDSA65-Ed25519-SHA512",               \
      "SHA512", NULL, OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0xFFE2, 192)                 \
  X(mldsa87_ecdsa_p384, "mldsa87_ecdsa_p384", "ML-DSA-87", "EC", "P-384",      \
      0, "1.3.6.1.5.5.7.6.49", "COMPSIG-MLDSA87-ECDSA-P384-SHA512",            \
      "SHA512", "SHA384", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0xFFE3, 256)             \
  X(mldsa87_ecdsa_bp384, "mldsa87_ecdsa_bp384", "ML-DSA-87", "EC",             \
      "brainpoolP384r1", 0, "1.3.6.1.5.5.7.6.50",                              \
      "COMPSIG-MLDSA87-ECDSA-BP384-SHA512",                                    \
      "SHA512", "SHA384", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 256)                  \
  X(mldsa87_ed448, "mldsa87_ed448", "ML-DSA-87", "ED448", NULL,                \
      0, "1.3.6.1.5.5.7.6.51", "COMPSIG-MLDSA87-Ed448-SHAKE256",               \
      "SHAKE256", NULL, OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0xFFE4, 256)               \
  X(mldsa87_rsa3072_pss, "mldsa87_rsa3072_pss", "ML-DSA-87", "RSA-PSS", NULL,  \
      3072, "1.3.6.1.5.5.7.6.52", "COMPSIG-MLDSA87-RSA3072-PSS-SHA512",        \
      "SHA512", "SHA256", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 256)                  \
  X(mldsa87_rsa4096_pss, "mldsa87_rsa4096_pss", "ML-DSA-87", "RSA-PSS", NULL,  \
      4096, "1.3.6.1.5.5.7.6.53", "COMPSIG-MLDSA87-RSA4096-PSS-SHA512",        \
      "SHA512", "SHA384", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 256)                  \
  X(mldsa87_ecdsa_p521, "mldsa87_ecdsa_p521", "ML-DSA-87", "EC", "P-521",      \
      0, "1.3.6.1.5.5.7.6.54", "COMPSIG-MLDSA87-ECDSA-P521-SHA512",            \
      "SHA512", "SHA512", OSSL_PKEY_PARAM_ML_DSA_SEED, COMPOSITE_TIER_STANDARD, 0, 256)                  \
  /* --- experimental (non-ML-DSA PQ; DISJOINT arc; non-normative label) ---   \
   * One combo per NIST level per OQS signature family, proving the combiner is \
   * generic over the PQ component. Each PQ half is paired with a level-matched  \
   * ECDSA classical half (L1->P-256, L3->P-384, L5->P-521), mirroring the       \
   * prehash/trad_md conventions of the standardized ECDSA rows above (L1:        \
   * SHA256/SHA256; L3: SHA512/SHA384; L5: SHA512/SHA512).                        \
   *                                                                             \
   * OIDs live in a dedicated leaf of the private arc OQS uses for its own       \
   * hybrids (1.3.9999): 1.3.9999.99.<n>, clearly marked experimental so they    \
   * never collide with the OQS per-family hybrid arcs (.3/.8/.9/.10/.11) or the  \
   * LAMPS standardized composite arc. Labels are our own non-normative strings; \
   * no TLS code point (0): experimental combos are not TLS sigalgs.             \
   *                                                                             \
   * The concat serialization splits the signature at the fixed PQ length        \
   * (EVP_PKEY_get_size), so every PQ component here MUST be fixed-length: Falcon \
   * therefore uses the *padded* variants (constant-size sig); MAYO/CROSS/OV/     \
   * SNOVA/MQOM are already fixed-length. pq_priv_param = OSSL_PKEY_PARAM_PRIV_KEY:\
   * raw PQ private keys (no seed API needed).                                    */\
  /* Falcon (padded, fixed-length): L1, L5 (no L3 parameter set) */             \
  X(exp_falconpadded512_ecdsa_p256, "exp_falconpadded512_ecdsa_p256",          \
      "falconpadded512", "EC", "P-256", 0, "1.3.9999.99.1",                    \
      "COMPSIG-EXP-FALCONPADDED512-ECDSA-P256-SHA256", "SHA256", "SHA256",     \
      OSSL_PKEY_PARAM_PRIV_KEY,  \
      COMPOSITE_TIER_EXPERIMENTAL, 0, 128)                                     \
  X(exp_falconpadded1024_ecdsa_p521, "exp_falconpadded1024_ecdsa_p521",        \
      "falconpadded1024", "EC", "P-521", 0, "1.3.9999.99.2",                   \
      "COMPSIG-EXP-FALCONPADDED1024-ECDSA-P521-SHA512", "SHA512", "SHA512",     \
      OSSL_PKEY_PARAM_PRIV_KEY, \
      COMPOSITE_TIER_EXPERIMENTAL, 0, 256)                                     \
  /* MAYO, NIST round-3 parameters: L1 (mayo2), L3 (mayo3), L5 (mayo5) */     \
  X(exp_mayo2_ecdsa_p256, "exp_mayo2_ecdsa_p256", "mayo2", "EC", "P-256",      \
      0, "1.3.9999.99.14", "COMPSIG-EXP-MAYO2-ECDSA-P256-SHA256",              \
      "SHA256", "SHA256", OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL, 0, 128)             \
  X(exp_mayo3_ecdsa_p384, "exp_mayo3_ecdsa_p384", "mayo3", "EC", "P-384",      \
      0, "1.3.9999.99.15", "COMPSIG-EXP-MAYO3-ECDSA-P384-SHA512",              \
      "SHA512", "SHA384", OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL, 0, 192)             \
  X(exp_mayo5_ecdsa_p521, "exp_mayo5_ecdsa_p521", "mayo5", "EC", "P-521",      \
      0, "1.3.9999.99.16", "COMPSIG-EXP-MAYO5-ECDSA-P521-SHA512",              \
      "SHA512", "SHA512", OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL, 0, 256)             \
  /* CROSS (RSDP, category-1 balanced): only L1 built in this oqsprovider */   \
  X(exp_cross128bal_ecdsa_p256, "exp_cross128bal_ecdsa_p256",                  \
      "CROSSrsdp128balanced", "EC", "P-256", 0, "1.3.9999.99.6",              \
      "COMPSIG-EXP-CROSSR128B-ECDSA-P256-SHA256", "SHA256", "SHA256",         \
      OSSL_PKEY_PARAM_PRIV_KEY,      \
      COMPOSITE_TIER_EXPERIMENTAL, 0, 128)                                     \
  /* UOV (ov_is, pkc): only category-1 built in this oqsprovider */            \
  X(exp_ovIspkc_ecdsa_p256, "exp_ovIspkc_ecdsa_p256", "ov_is_pkc", "EC",       \
      "P-256", 0, "1.3.9999.99.7", "COMPSIG-EXP-OVIS-ECDSA-P256-SHA256",      \
      "SHA256", "SHA256", OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL, 0, 128)             \
  /* SNOVA, NIST round-3 "S" sets: L1, L3, L5 */                              \
  X(exp_snova1s_ecdsa_p256, "exp_snova1s_ecdsa_p256", "snova1s", "EC",         \
      "P-256", 0, "1.3.9999.99.17", "COMPSIG-EXP-SNOVA1S-ECDSA-P256-SHA256",  \
      "SHA256", "SHA256", OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL, 0, 128)             \
  X(exp_snova3s_ecdsa_p384, "exp_snova3s_ecdsa_p384", "snova3s", "EC",         \
      "P-384", 0, "1.3.9999.99.18", "COMPSIG-EXP-SNOVA3S-ECDSA-P384-SHA512",  \
      "SHA512", "SHA384", OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL, 0, 192)             \
  X(exp_snova5s_ecdsa_p521, "exp_snova5s_ecdsa_p521", "snova5s", "EC",         \
      "P-521", 0, "1.3.9999.99.19", "COMPSIG-EXP-SNOVA5S-ECDSA-P521-SHA512",  \
      "SHA512", "SHA512", OSSL_PKEY_PARAM_PRIV_KEY, COMPOSITE_TIER_EXPERIMENTAL, 0, 256)             \
  /* MQOM3 (GF16, fast, ct): L1 (cat1), L3 (cat3), L5 (cat5) */              \
  X(exp_mqom3cat1_ecdsa_p256, "exp_mqom3cat1_ecdsa_p256",                      \
      "mqom3cat1gf16fastct", "EC", "P-256", 0, "1.3.9999.99.20",             \
      "COMPSIG-EXP-MQOM3C1-ECDSA-P256-SHA256", "SHA256", "SHA256",            \
      OSSL_PKEY_PARAM_PRIV_KEY,         \
      COMPOSITE_TIER_EXPERIMENTAL, 0, 128)                                     \
  X(exp_mqom3cat3_ecdsa_p384, "exp_mqom3cat3_ecdsa_p384",                      \
      "mqom3cat3gf16fastct", "EC", "P-384", 0, "1.3.9999.99.21",             \
      "COMPSIG-EXP-MQOM3C3-ECDSA-P384-SHA512", "SHA512", "SHA384",            \
      OSSL_PKEY_PARAM_PRIV_KEY,         \
      COMPOSITE_TIER_EXPERIMENTAL, 0, 192)                                     \
  X(exp_mqom3cat5_ecdsa_p521, "exp_mqom3cat5_ecdsa_p521",                      \
      "mqom3cat5gf16fastct", "EC", "P-521", 0, "1.3.9999.99.22",             \
      "COMPSIG-EXP-MQOM3C5-ECDSA-P521-SHA512", "SHA512", "SHA512",            \
      OSSL_PKEY_PARAM_PRIV_KEY,         \
      COMPOSITE_TIER_EXPERIMENTAL, 0, 256)

/* Per-algorithm table index, in list order (used to bind keymgmt thunks). */
#define COMPOSITE_SIG_IDX_ROW(cf, ...) COMPOSITE_SIG_IDX_##cf,
enum { COMPOSITE_SIG_LIST(COMPOSITE_SIG_IDX_ROW) COMPOSITE_SIG_ALG_COUNT_ENUM };
#undef COMPOSITE_SIG_IDX_ROW

/*
 * Constant PQ split lengths, one row per combo, keyed by its list index.
 * MACHINE-GENERATED: do not hand-edit. Regenerate with `hybrid_sizes_test emit`
 * and paste. hybrid_sizes_test re-derives every row from live component keygens
 * and fails on drift; it also fails on a missing (all-zero) row. Fields:
 * { pq_pub, pq_priv }.
 */
static const COMPOSITE_SIZES composite_sig_sizes[COMPOSITE_SIG_ALG_COUNT_ENUM] = {
    [COMPOSITE_SIG_IDX_mldsa44_rsa2048_pss] = { 1312, 32 },
    [COMPOSITE_SIG_IDX_mldsa44_rsa2048_pkcs15] = { 1312, 32 },
    [COMPOSITE_SIG_IDX_mldsa44_ed25519] = { 1312, 32 },
    [COMPOSITE_SIG_IDX_mldsa44_ecdsa_p256] = { 1312, 32 },
    [COMPOSITE_SIG_IDX_mldsa65_rsa3072_pss] = { 1952, 32 },
    [COMPOSITE_SIG_IDX_mldsa65_rsa3072_pkcs15] = { 1952, 32 },
    [COMPOSITE_SIG_IDX_mldsa65_rsa4096_pss] = { 1952, 32 },
    [COMPOSITE_SIG_IDX_mldsa65_rsa4096_pkcs15] = { 1952, 32 },
    [COMPOSITE_SIG_IDX_mldsa65_ecdsa_p256] = { 1952, 32 },
    [COMPOSITE_SIG_IDX_mldsa65_ecdsa_p384] = { 1952, 32 },
    [COMPOSITE_SIG_IDX_mldsa65_ecdsa_bp256] = { 1952, 32 },
    [COMPOSITE_SIG_IDX_mldsa65_ed25519] = { 1952, 32 },
    [COMPOSITE_SIG_IDX_mldsa87_ecdsa_p384] = { 2592, 32 },
    [COMPOSITE_SIG_IDX_mldsa87_ecdsa_bp384] = { 2592, 32 },
    [COMPOSITE_SIG_IDX_mldsa87_ed448] = { 2592, 32 },
    [COMPOSITE_SIG_IDX_mldsa87_rsa3072_pss] = { 2592, 32 },
    [COMPOSITE_SIG_IDX_mldsa87_rsa4096_pss] = { 2592, 32 },
    [COMPOSITE_SIG_IDX_mldsa87_ecdsa_p521] = { 2592, 32 },
    [COMPOSITE_SIG_IDX_exp_falconpadded512_ecdsa_p256] = { 897, 1281 },
    [COMPOSITE_SIG_IDX_exp_falconpadded1024_ecdsa_p521] = { 1793, 2305 },
    [COMPOSITE_SIG_IDX_exp_mayo2_ecdsa_p256] = { 2928, 24 },
    [COMPOSITE_SIG_IDX_exp_mayo3_ecdsa_p384] = { 2986, 32 },
    [COMPOSITE_SIG_IDX_exp_mayo5_ecdsa_p521] = { 5554, 40 },
    [COMPOSITE_SIG_IDX_exp_cross128bal_ecdsa_p256] = { 77, 32 },
    [COMPOSITE_SIG_IDX_exp_ovIspkc_ecdsa_p256] = { 66576, 348704 },
    [COMPOSITE_SIG_IDX_exp_snova1s_ecdsa_p256] = { 1016, 96 },
    [COMPOSITE_SIG_IDX_exp_snova3s_ecdsa_p384] = { 2032, 96 },
    [COMPOSITE_SIG_IDX_exp_snova5s_ecdsa_p521] = { 2716, 96 },
    [COMPOSITE_SIG_IDX_exp_mqom3cat1_ecdsa_p256] = { 64, 96 },
    [COMPOSITE_SIG_IDX_exp_mqom3cat3_ecdsa_p384] = { 96, 144 },
    [COMPOSITE_SIG_IDX_exp_mqom3cat5_ecdsa_p521] = { 128, 192 },
};

/* Generate the info table from the master list. */
#define COMPOSITE_SIG_ROW(cf, nm, pq, tr, grp, bits, row_oid, lbl, ph, tmd,   \
                          pqpp, row_tier, cp, sb)                             \
    { .family = COMPOSITE_FAMILY_SIG, .name = nm, .pq_alg = pq,               \
      .trad_alg = tr, .trad_group = grp, .trad_rsa_bits = bits,               \
      .oid = row_oid, .label = lbl, .pq_priv_param = pqpp, .tier = row_tier,  \
      .security_bits = sb,                                                    \
      .sizes = &composite_sig_sizes[COMPOSITE_SIG_IDX_##cf],                  \
      .prehash = ph, .trad_md = tmd, .tls_codepoint = cp },
static const COMPOSITE_INFO composite_sig_table[] = {
    COMPOSITE_SIG_LIST(COMPOSITE_SIG_ROW)
};
#undef COMPOSITE_SIG_ROW

#define COMPOSITE_SIG_ALG_COUNT \
    (sizeof(composite_sig_table) / sizeof(composite_sig_table[0]))

/* 1 iff composite signature row *info can be served by this build: the
 * standardized tier's private key is the ML-DSA seed, which needs OpenSSL's
 * seed API, so that tier is withdrawn below it (hybrid_prov.c). The provider
 * and the tests both ask this. */
#define COMPOSITE_SIG_ROW_SERVABLE(info) \
    (OPENSSL_SEED_API_AVAILABLE || (info)->tier != COMPOSITE_TIER_STANDARD)

/* Per-algorithm keymgmt dispatch tables (composite_keymgmt.c) + the shared
 * signature dispatch (composite_sig.c), bound to names in hybrid_prov.c. */
#define COMPOSITE_SIG_KMGMT_EXTERN(cf, ...) \
    extern const OSSL_DISPATCH composite_##cf##_sig_kmgmt_functions[];
COMPOSITE_SIG_LIST(COMPOSITE_SIG_KMGMT_EXTERN)
#undef COMPOSITE_SIG_KMGMT_EXTERN

extern const OSSL_DISPATCH composite_sig_functions[];

/* TLS 1.3 signature-algorithm capabilities (composite_sig_caps.c). */
int composite_sig_get_capabilities(void *provctx, const char *capability,
                                   OSSL_CALLBACK *cb, void *arg);

/* --- Combiner (composite_sig.c) ---
 *
 * The cryptographic core, independent of the provider plumbing so it can be
 * unit-tested directly with EVP-generated component keys. Builds the RFC 10073
 * message representative M' = PREFIX || label || len(ctx) || ctx || PH(M) (ctx
 * the caller's context string, NULL/0 for none), signs it with each component
 * (PQ one-shot with context = label; classic with trad_md, or pure for Ed), and
 * concatenates PQ-sig || trad-sig. Verify splits at the fixed ML-DSA signature
 * length. *sig is malloc'd; caller frees. */
/* M' alone into *out (caller frees); exposed for RFC 10073's M' examples. */
int composite_sig_build_mprime(const COMPOSITE_INFO *info,
                               OSSL_LIB_CTX *libctx,
                               const unsigned char *msg, size_t msglen,
                               const unsigned char *ctx, size_t ctxlen,
                               unsigned char **out, size_t *outlen);
int composite_sig_combiner_sign(const COMPOSITE_INFO *info, EVP_PKEY *pq,
                                EVP_PKEY *trad, OSSL_LIB_CTX *libctx,
                                const char *alg2_propq, const char *trad_propq,
                                const unsigned char *msg, size_t msglen,
                                const unsigned char *ctx, size_t ctxlen,
                                unsigned char **sig, size_t *siglen);
int composite_sig_combiner_verify(const COMPOSITE_INFO *info, EVP_PKEY *pq,
                                  EVP_PKEY *trad, OSSL_LIB_CTX *libctx,
                                  const char *alg2_propq,
                                  const char *trad_propq,
                                  const unsigned char *msg, size_t msglen,
                                  const unsigned char *ctx, size_t ctxlen,
                                  const unsigned char *sig, size_t siglen);

#endif /* HYBRID_COMPOSITE_SIG_PROV_H */
