/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Coverage guard: every hybrid algorithm an *origin* provider advertises MUST
 * also be served by the hybrid provider (i.e. present in HYBRID_KEM_LIST /
 * HYBRID_SIG_LIST). The origins scanned:
 *
 *   - every peer provider in HYBRID_TEST_EXP_PEERS (prov_util.h; e.g. oqsprovider):
 *     its hybrid KEMs and signatures (the classical+PQ families).
 *   - every standardized-PQ provider in HYBRID_TEST_STD_PQ_PEERS (by default
 *     the OpenSSL default provider): its MLX hybrid KEMs. This is the
 *     safety net for OpenSSL growing the standardized MLX family — it is exactly
 *     what would have caught curveSM2MLKEM768 (added in OpenSSL 4.0) earlier
 *     (issue #116).
 *
 * This is the inverse of hybrid_matrix_test. The matrix test iterates OUR
 * master tables and crosses each entry against a peer, so it can only
 * check what we already list — a family missing from the tables is invisible
 * to it (exactly how the eFrodoKEM hybrids stayed absent from M6 until #25).
 * This test iterates an ORIGIN provider's advertised algorithms instead and
 * fails if any hybrid name is not in our tables, so a future upstream hybrid
 * family we forget to mirror breaks CI immediately. A KEM the origin advertises
 * as a TLS group at a code point one of our rows serves is covered under the
 * origin's own spelling: it is the same wire group, and the provider cedes it
 * by that code point too (hybrid_probe_cede in hybrid_prov.c).
 *
 * "Hybrid" is recognised structurally, so no name list needs hand-maintaining:
 *   - peer hybrids carry a classical <curve>_/<rsa>_ prefix (the naming
 *     convention of the OQS-legacy hybrids; oqsprovider's OQS_CEDE_HYBRIDS lever
 *     classifies them the same way); and
 *   - standardized MLX hybrids (X25519MLKEM768, …, curveSM2MLKEM768) have a name
 *     that embeds "MLKEM" but is not the bare ML-KEM primitive itself.
 * No standalone PQ or classical algorithm matches either rule.
 *
 * A configured provider of either role that cannot load fails the test.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include "hybrid_prov.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */

#define NELEM(x) (sizeof(x) / sizeof((x)[0]))

/*
 * Classical prefixes that mark an *oqsprovider* hybrid (KEM or signature): its
 * hybrids are spelled <classical>_<pq> (e.g. p256_mlkem768, rsa3072_falcon512).
 * This mirror of the classical set is not hand-invented — it is the same prefix
 * list oqsprovider itself uses to classify its hybrids in its generator input
 * (the per-algorithm ALGS yml files fed to oqs-template, surfaced via the
 * OQS_CEDE_HYBRIDS lever); if
 * oqsprovider adds a classical family, that shows up as a coverage MISS here,
 * which is the signal to extend this list (and our tables) to match. Other PQ
 * providers (wolfprovider, ...) do not use this spelling and are not scanned by
 * this predicate; the standardized MLX hybrids are matched structurally by
 * is_mlx_hybrid_name() below instead.
 */
static const char *const classical_hybrid_prefixes[] = {
    "p256_",  "p384_",  "p521_",   "x25519_",
    "x448_",  "bp256_", "bp384_",  "bp512_", "rsa3072_"};

/* Case-insensitive substring test (needle assumed non-empty). */
static int contains_ci(const char *hay, const char *needle)
{
    size_t nlen = strlen(needle);

    for (; *hay != '\0'; hay++)
        if (OPENSSL_strncasecmp(hay, needle, nlen) == 0)
            return 1;
    return 0;
}

/*
 * The bare ML-KEM primitive (NOT a hybrid), in the spellings the default
 * provider ("ML-KEM-768") and oqsprovider ("mlkem768") use. This list is
 * MANUALLY CURATED: it must be updated if an upstream provider renames the
 * primitive or a new NIST security level is standardized. That is deliberately
 * accepted here — ML-KEM is a finalized FIPS 203 standard, so both its three
 * parameter sets and their established names are frozen; a change is very
 * unlikely, and if it ever happens it is a conscious upstream event, not silent
 * drift. (A structural "ML/KEM-token + level" matcher was considered and
 * rejected as a more obfuscated way of hard-coding the very same assumption.)
 */
static int is_bare_mlkem(const char *name)
{
    static const char *const bare[] = {
        "mlkem512",   "mlkem768",   "mlkem1024",
        "ml-kem-512", "ml-kem-768", "ml-kem-1024"};
    size_t i;

    for (i = 0; i < NELEM(bare); i++)
        if (OPENSSL_strcasecmp(name, bare[i]) == 0)
            return 1;
    return 0;
}

/* A standardized MLX hybrid: embeds "MLKEM" but is not the bare primitive. This
 * matches every default-provider MLX group (X25519MLKEM768, SecP256r1MLKEM768,
 * MLKEM1024X448, SecP384r1MLKEM1024 and, on OpenSSL 4.0+, curveSM2MLKEM768)
 * without a hand-maintained name list. */
static int is_mlx_hybrid_name(const char *name)
{
    return !is_bare_mlkem(name) && contains_ci(name, "MLKEM");
}

static int is_hybrid_name(const char *name)
{
    size_t i;

    for (i = 0; i < NELEM(classical_hybrid_prefixes); i++)
        if (strncmp(name, classical_hybrid_prefixes[i],
                    strlen(classical_hybrid_prefixes[i])) == 0)
            return 1;
    return is_mlx_hybrid_name(name);
}

/* Per-scan state threaded through the enumeration callbacks. */
struct scan {
    const char *op;                 /* "KEM" or "SIG", for messages */
    const char *src;                /* origin provider name (as loaded) */
    const OSSL_PROVIDER *prov;      /* the origin, set per enumerated algorithm */
    /* the row of our table that serves an origin name, NULL if none */
    const char *(*in_table)(const char *, const struct scan *);
    int (*is_hybrid)(const char *); /* which names this origin can offer */
    int checked;                    /* origin hybrid names inspected */
    int missing;                    /* those absent from our table */
};

/* The TLS code point an origin advertises for the group one of whose names
 * (TLS, internal or algorithm name) is `name`; 0 if it advertises none. */
struct group_lookup {
    const char *name;
    unsigned int id;
};

static int group_lookup_cb(const OSSL_PARAM params[], void *arg)
{
    static const char *const keys[] = {
        OSSL_CAPABILITY_TLS_GROUP_NAME, OSSL_CAPABILITY_TLS_GROUP_NAME_INTERNAL,
        OSSL_CAPABILITY_TLS_GROUP_ALG};
    struct group_lookup *g = arg;
    const OSSL_PARAM *p;
    size_t i;

    for (i = 0; i < NELEM(keys); i++)
        if ((p = OSSL_PARAM_locate_const(params, keys[i])) != NULL
                && p->data_type == OSSL_PARAM_UTF8_STRING
                && strcmp(p->data, g->name) == 0) {
            if ((p = OSSL_PARAM_locate_const(params,
                                             OSSL_CAPABILITY_TLS_GROUP_ID)) != NULL)
                (void)OSSL_PARAM_get_uint(p, &g->id);
            return 0;               /* found: stop the enumeration */
        }
    return 1;
}

/* By name (a peer's older name for one of our rows, hybrid_test_renamed[],
 * counts too), or by the TLS code point the origin advertises for it. */
static const char *in_kem_table(const char *name, const struct scan *s)
{
    struct group_lookup g = {name, 0};
    const char *cur = hybrid_test_current_name(name);
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if (strcmp(cur, hybrid_kem_table[i].hybrid_name) == 0)
            return hybrid_kem_table[i].hybrid_name;
    (void)OSSL_PROVIDER_get_capabilities(s->prov, "TLS-GROUP",
                                         group_lookup_cb, &g);
    for (i = 0; g.id != 0 && i < HYBRID_KEM_ALG_COUNT; i++)
        if ((unsigned int)hybrid_kem_table[i].tls_codepoint == g.id)
            return hybrid_kem_table[i].hybrid_name;
    return NULL;
}

static const char *in_sig_table(const char *name, const struct scan *s)
{
    size_t i;

    (void)s;
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        if (strcmp(name, hybrid_sig_table[i].hybrid_name) == 0)
            return hybrid_sig_table[i].hybrid_name;
    return NULL;
}

static int prov_is(const OSSL_PROVIDER *prov, const char *name)
{
    return prov != NULL
           && strcmp(OSSL_PROVIDER_get0_name(prov), name) == 0;
}

static void name_cb(const char *name, void *arg)
{
    struct scan *s = arg;
    const char *ours;

    if (!s->is_hybrid(name))
        return;
    s->checked++;
    if ((ours = s->in_table(name, s)) != NULL) {
        if (strcmp(ours, name) == 0)
            printf("  ok:      %-24s served by hybrid provider\n", name);
        else
            printf("  ok:      %-24s served by hybrid provider as %s\n",
                   name, ours);
    } else {
        printf("  MISSING: %-24s advertised by %s, absent from HYBRID_%s_LIST\n",
               name, s->src, strcmp(s->op, "KEM") == 0 ? "KEM" : "SIG");
        s->missing++;
    }
}

/* The scan's origin provider's own KEMs / signatures (struct scan .src). */
static void peer_kem_cb(EVP_KEM *kem, void *arg)
{
    struct scan *s = arg;

    s->prov = EVP_KEM_get0_provider(kem);
    if (prov_is(s->prov, s->src))
        EVP_KEM_names_do_all(kem, name_cb, arg);
}

static void peer_sig_cb(EVP_SIGNATURE *sig, void *arg)
{
    struct scan *s = arg;

    s->prov = EVP_SIGNATURE_get0_provider(sig);
    if (prov_is(s->prov, s->src))
        EVP_SIGNATURE_names_do_all(sig, name_cb, arg);
}

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    HYBRID_TEST_LIST peers;
    size_t k;
    int missing = 0;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL
            || hybrid_test_load(ctx, HYBRID_TEST_PROV) == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    /* A standardized-PQ peer offers the MLX hybrids (the default provider's
     * built-ins), never the classical-prefixed ones, so it is scanned with the
     * narrower is_mlx_hybrid_name predicate. */
    if (hybrid_test_roles_require(ctx, HYBRID_TEST_STD, "hybrid_coverage_test",
                                  &peers) == 0) {
        missing++;                  /* the guard could not run: fail */
    } else {
        for (k = 0; k < peers.n; k++) {
            struct scan sk = {"KEM", peers.name[k], NULL, in_kem_table,
                              is_mlx_hybrid_name, 0, 0};

            printf("%s MLX coverage guard\n", peers.name[k]);
            printf("==============================\n");
            EVP_KEM_do_all_provided(ctx, peer_kem_cb, &sk);
            printf("Checked %d %s MLX hybrid names; %d missing.\n\n",
                   sk.checked, peers.name[k], sk.missing);
            missing += sk.missing;
        }
    }

    if (hybrid_test_roles_require(ctx, HYBRID_TEST_EXP, "hybrid_coverage_test", &peers) == 0) {
        missing++;                  /* the guard could not run: fail */
    } else {
        for (k = 0; k < peers.n; k++) {
            struct scan pk = {"KEM", peers.name[k], NULL, in_kem_table,
                              is_hybrid_name, 0, 0};
            struct scan ps = {"SIG", peers.name[k], NULL, in_sig_table,
                              is_hybrid_name, 0, 0};

            printf("%s hybrid coverage guard\n", peers.name[k]);
            printf("==============================\n");
            EVP_KEM_do_all_provided(ctx, peer_kem_cb, &pk);
            EVP_SIGNATURE_do_all_provided(ctx, peer_sig_cb, &ps);
            printf("\nChecked %d KEM + %d SIG %s hybrid names; "
                   "%d missing from our tables.\n\n", pk.checked, ps.checked,
                   peers.name[k], pk.missing + ps.missing);
            missing += pk.missing + ps.missing;
        }
    }

    hybrid_test_libctx_free(ctx);
    return missing == 0 ? 0 : 1;
}
