/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Types and helpers shared by the two composite families (signatures,
 * composite_sig_prov.h; KEMs, composite_kem_prov.h): one row type, one key
 * type, one encoder core. Built only with -DHYBRID_COMPOSITE: the hybrid
 * families do not use them.
 */
#ifndef HYBRID_COMPOSITE_COMMON_H
#define HYBRID_COMPOSITE_COMMON_H

#include <stddef.h>
#include <string.h>
#include <openssl/types.h>
#include <openssl/core_dispatch.h>
#include "hybrid_prov.h"   /* HYBRID_PROV_CTX, hybrid_log_op_comps */

/* Which family a row belongs to: its operation (signature or KEM). */
enum {
    COMPOSITE_FAMILY_SIG = 1,
    COMPOSITE_FAMILY_KEM
};

/* Tier: governs the OID arc and the wire-format contract; never blurred.
 * Standardized rows use ML-DSA / ML-KEM under the LAMPS OIDs, with a seed as
 * the PQ private key (OpenSSL 3.5+); experimental rows use any other PQ
 * algorithm under our private arc, with its raw private key. Prototype rows
 * follow another party's draft under the prototype OIDs its implementers use
 * until final ones are assigned (the IETF Hackathon pqc-certificates
 * docs/oid_mapping.md), in that draft's own key format. */
enum {
    COMPOSITE_TIER_STANDARD = 0,
    COMPOSITE_TIER_EXPERIMENTAL,
    COMPOSITE_TIER_PROTOTYPE
};

/* The experimental tier's private key carries pqPriv || pqPub: its research
 * components cannot re-derive the public key (design.md, "Precondition"). */
#define COMPOSITE_PQ_CARRIES_PUB(info) \
    ((info)->tier == COMPOSITE_TIER_EXPERIMENTAL)

/* The prototype tier's private key is the PQ algorithm's full private key,
 * which holds the public key at sizes->pq_pub_at. Spec'd: FrodoKEM's secret
 * key is s || pk || S^T || pkh with pk = seedA || b (draft-longa-cfrg-frodokem
 * §7.1), carried in full (draft-song-lamps-pq-composite-frodokem-02 §3.1,
 * §4.2). The public key is taken from there and imported with the private key,
 * so no PQ provider has to supply it (oqsprovider, for one, imports a private-
 * only FrodoKEM key without a public key). */
#define COMPOSITE_PQ_PUB_IN_PRIV(info) \
    ((info)->tier == COMPOSITE_TIER_PROTOTYPE)

/* Key material states (parallels the hybrid family's HYBRID_HAVE_*). Ordered:
 * each includes the one before, so key->state < X means "lacks X". */
enum {
    COMPOSITE_HAVE_NOKEYS = 0,
    COMPOSITE_HAVE_PUBKEY,
    COMPOSITE_HAVE_PRVKEY
};

/*
 * Constant component lengths for one combo (bytes). Component sizes are fixed
 * per algorithm, so like the hybrid family's tables they are constants
 * (composite_sig_sizes[] / composite_kem_sizes[]), never learned at runtime
 * from a throwaway keygen: a key blob or ciphertext is split before any
 * component key exists. Only the PQ half needs a length; the traditional half
 * is the rest. The ciphertext lengths apply to KEMs only (0 for signatures).
 */
typedef struct {
    size_t pq_pub;   /* PQ public key (OSSL_PKEY_PARAM_PUB_KEY)              */
    size_t pq_priv;  /* PQ private material named by the row's pq_priv_param */
    size_t pq_ct;    /* KEM: PQ ciphertext                                   */
    size_t trad_ct;  /* KEM: traditional ciphertext, an ephemeral public key */
                     /* (ECDH/X) or the RSA-OAEP ciphertext (modulus bytes)  */
    size_t pq_pub_at;/* COMPOSITE_PQ_PUB_IN_PRIV rows: offset of the PQ      */
                     /* public key inside the PQ private key; 0 otherwise    */
} COMPOSITE_SIZES;

/*
 * One composite combination, signature or KEM. The operations read a row and
 * delegate to both components via EVP, with no ML-DSA / ML-KEM hardcoding:
 * adding a combination is one row in its family's master list.
 */
typedef struct {
    int         family;      /* COMPOSITE_FAMILY_SIG | _KEM                     */
    const char *name;        /* provider algorithm name we register             */
    const char *pq_alg;      /* PQ component EVP fetch name ("ML-DSA-44",      */
                             /* "ML-KEM-768", or a research algorithm)          */
    const char *trad_alg;    /* sig: "EC" | "RSA" (PKCS#1 v1.5) | "RSA-PSS" |   */
                             /* "ED25519" | "ED448"; KEM: "EC" | "X25519" |     */
                             /* "X448" | "RSA-OAEP"                             */
    const char *trad_group;  /* EC curve group (e.g. "P-256"), else NULL        */
    int         trad_rsa_bits;/* RSA modulus size (2048/3072/4096); 0 if not RSA */
    const char *oid;         /* composite OID                                   */
    const char *label;       /* domain separator: the signature label (ASCII)  */
                             /* or the KEM combiner label (no embedded NUL, so  */
                             /* strlen() gives its length, even for the X25519 */
                             /* raw-byte label 5c 2e 2f 2f 5e 5c)               */
    const char *pq_priv_param;/* OSSL_PKEY param naming the PQ private material */
                             /* to serialize: the ML-DSA / ML-KEM seed for the  */
                             /* standardized tier (the specs mandate it, hence  */
                             /* OpenSSL 3.5's seed API), the raw private key    */
                             /* (OSSL_PKEY_PARAM_PRIV_KEY) for the experimental */
                             /* tier. The code reads this param and never       */
                             /* assumes ML-DSA or ML-KEM; its length is         */
                             /* sizes->pq_priv. It touches only the PKCS#8      */
                             /* private key: SPKI, signatures and ciphertexts   */
                             /* are the same either way.                        */
    int         tier;        /* COMPOSITE_TIER_STANDARD | _EXPERIMENTAL |       */
                             /* _PROTOTYPE                                      */
    int         security_bits;/* strength (ML-DSA 44/65/87 -> 128/192/256;     */
                             /* ML-KEM 768/1024 -> 192/256)                     */
    const COMPOSITE_SIZES *sizes;/* -> this combo's row of its sizes table    */
    /* Signatures only (NULL / 0 for KEM rows): */
    const char *prehash;     /* PH(M) digest name ("SHA256"/"SHA512"/"SHAKE256")*/
    const char *trad_md;     /* the traditional component's OWN hash, distinct */
                             /* from prehash (e.g. RSA3072-PSS uses SHA256 even */
                             /* though the label says SHA512); NULL = pure (Ed) */
    int         tls_codepoint;/* TLS SignatureScheme code point (0 = none), the */
                             /* single source for composite_sig_caps.c          */
} COMPOSITE_INFO;

/*
 * Composite key, either family: a PQ component and a classical component as
 * EVP_PKEYs. alg2_propq / trad_propq select the provider for each half
 * (config-driven, see composite_key_new). Parallels HYBRID_KEY, but
 * kept apart from it: the composite serialization (raw concatenation, seed
 * private key) and combiners differ from the hybrid families'.
 */
typedef struct composite_key_st {
    OSSL_LIB_CTX *libctx;
    char *propq;
    const COMPOSITE_INFO *info;
    EVP_PKEY *pq_key;           /* PQ component                                 */
    EVP_PKEY *trad_key;         /* classical component                          */
    unsigned int state;         /* COMPOSITE_HAVE_*                             */
    const char *alg2_propq;     /* source for the PQ component                  */
    const char *trad_propq;     /* source for the classical component           */
} COMPOSITE_KEY;

/*
 * Key management shared by both families (composite_keymgmt.c).
 * composite_info_for_oid finds the row of either family that carries |oid|
 * (NULL if none); key_match compares rows by address, so a key's row must come
 * from here or from a keymgmt NEW. A new key is empty (COMPOSITE_HAVE_NOKEYS);
 * load_pub_blob / load_prv_blob rebuild both components from the serialized
 * form (composite_encode_{pub,priv}_blob below), split at the row's constant
 * PQ sizes. On failure a half may be left set: the caller frees the key.
 */
const COMPOSITE_INFO *composite_info_for_oid(const char *oid);

/* Whether the classical half is a raw-key algorithm (EdDSA, X25519/X448). */
static inline int composite_trad_is_raw(const COMPOSITE_INFO *info)
{
    static const char *const raw[] = { "ED25519", "ED448", "X25519", "X448" };
    size_t i;

    for (i = 0; i < sizeof(raw) / sizeof(raw[0]); i++)
        if (strcmp(info->trad_alg, raw[i]) == 0)
            return 1;
    return 0;
}

/* The key type the classical half is generated as: EC (on trad_group), the
 * raw-key algorithm itself, or RSA (of trad_rsa_bits) for every RSA padding,
 * which is chosen at use (composite_sig.c trad_op, composite_kem.c
 * rsa_oaep_ctx). */
static inline const char *composite_trad_keytype(const COMPOSITE_INFO *info)
{
    if (strcmp(info->trad_alg, "EC") == 0 || composite_trad_is_raw(info))
        return info->trad_alg;
    return "RSA";
}
COMPOSITE_KEY *composite_key_new(void *provctx, const COMPOSITE_INFO *info);
void composite_key_free(void *key);
/*
 * HYBRID_LOG_OPS line for one operation on `key` (hybrid_log_op_comps), in
 * slot order: the classical half (alg1-propquery) first, then the PQ half
 * (alg2-propquery); prov[HYBRID_COMP_ALG1] / [HYBRID_COMP_ALG2] served them.
 * composite_log_mask gives the provider instance's mask (0 for provctx NULL),
 * which each operation context copies when it is created. static inline, as
 * hybrid_log_op_comps.
 */
static inline void composite_log_op(unsigned int log_mask,
                                    const COMPOSITE_KEY *key, const char *op,
                                    const OSSL_PROVIDER *const prov[])
{
    const char *name[2], *group[2];

    name[HYBRID_COMP_ALG1] = key->info->trad_alg;
    group[HYBRID_COMP_ALG1] = key->info->trad_group;
    name[HYBRID_COMP_ALG2] = key->info->pq_alg;
    group[HYBRID_COMP_ALG2] = NULL;
    hybrid_log_op_comps(log_mask, op, key->info->name, 2, name, group, prov);
}

static inline unsigned int composite_log_mask(void *provctx)
{
    const HYBRID_PROV_CTX *pc = provctx;

    return pc != NULL ? pc->log_mask : 0;
}
int composite_key_load_pub_blob(COMPOSITE_KEY *key, const unsigned char *blob,
                                size_t len);
int composite_key_load_prv_blob(COMPOSITE_KEY *key, const unsigned char *blob,
                                size_t len);

/*
 * Key encoders shared by both families (composite_encoder.c). Both specs
 * serialize the PQ half first (RFC 10073 §4,
 * draft-ietf-lamps-pq-composite-kem-24 §4; carried in X.509/PKIX per §5):
 * the SPKI BIT STRING is pqPub || tradPub and the PKCS#8 privateKey OCTET
 * STRING is pqPriv || tradPriv (pqPriv = the ML-DSA / ML-KEM seed), under
 * the composite OID. Our experimental tier, which no spec covers, also
 * carries the PQ public key: pqPriv || pqPub || tradPriv. One set of dispatch
 * tables serves both families, as hybrid_*_encoder_functions do for the hybrid
 * families: a key's row says how to encode it.
 */
int composite_encode_pub_blob(const COMPOSITE_KEY *key, unsigned char **out,
                              size_t *outlen);
int composite_encode_priv_blob(const COMPOSITE_KEY *key, unsigned char **out,
                               size_t *outlen);

extern const OSSL_DISPATCH composite_spki_der_encoder_functions[];
extern const OSSL_DISPATCH composite_spki_pem_encoder_functions[];
extern const OSSL_DISPATCH composite_pkcs8_der_encoder_functions[];
extern const OSSL_DISPATCH composite_pkcs8_pem_encoder_functions[];
extern const OSSL_DISPATCH composite_text_encoder_functions[];

/* SPKI + PKCS#8 decoders shared by both families (composite_decoder.c): the
 * inverse of the encoders, finding the row by the AlgorithmIdentifier OID. */
extern const OSSL_DISPATCH composite_spki_der_decoder_functions[];
extern const OSSL_DISPATCH composite_pkcs8_der_decoder_functions[];

#endif /* HYBRID_COMPOSITE_COMMON_H */
