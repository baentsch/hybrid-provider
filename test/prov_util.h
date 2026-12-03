/*
 * Copyright 2026 The hybrid-provider Authors
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef HYBRID_TEST_PROV_UTIL_H
#define HYBRID_TEST_PROV_UTIL_H

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>

/*
 * Explicitly loaded providers, recorded per libctx so they are unloaded before
 * that libctx is freed. OSSL_LIB_CTX_free does not drop the reference that
 * OSSL_PROVIDER_load returned: a provider still held that way is torn down only
 * at OPENSSL_cleanup, after LeakSanitizer's end-of-run check, so it and all it
 * holds (provctx, the libctx's cached methods) would be reported as leaked.
 *
 * Load with hybrid_test_load() (or wrap any other load in hybrid_test_track())
 * and release with hybrid_test_libctx_free() on every exit, SKIP included.
 * A NULL libctx is the default one: its loads are unloaded the same way and
 * the libctx itself is left alone. Not thread-safe: load and free from one
 * thread (other threads may use the loaded providers in between).
 */
#define HYBRID_TEST_MAX_LOADS 32

static struct {
    OSSL_LIB_CTX *ctx;
    OSSL_PROVIDER *prov;
} hybrid_test_loads[HYBRID_TEST_MAX_LOADS];
static size_t hybrid_test_nloads;

/*
 * Record `prov` (the result of a load into `ctx`) for hybrid_test_libctx_free.
 * Returns prov; NULL passes through unrecorded. If the table is full the
 * provider is unloaded at once and NULL returned, so the test fails loudly
 * rather than leaking.
 */
static inline OSSL_PROVIDER *hybrid_test_track(OSSL_LIB_CTX *ctx,
                                               OSSL_PROVIDER *prov)
{
    if (prov == NULL)
        return NULL;
    if (hybrid_test_nloads == HYBRID_TEST_MAX_LOADS) {
        fprintf(stderr, "hybrid_test_track: more than %d provider loads\n",
                HYBRID_TEST_MAX_LOADS);
        OSSL_PROVIDER_unload(prov);
        return NULL;
    }
    hybrid_test_loads[hybrid_test_nloads].ctx = ctx;
    hybrid_test_loads[hybrid_test_nloads].prov = prov;
    hybrid_test_nloads++;
    return prov;
}

static inline OSSL_PROVIDER *hybrid_test_load(OSSL_LIB_CTX *ctx,
                                              const char *name)
{
    return hybrid_test_track(ctx, OSSL_PROVIDER_load(ctx, name));
}

/* Unload ctx's recorded providers, newest first (a composing provider before
 * the providers it composes from). The libctx stays usable. */
static inline void hybrid_test_unload_all(OSSL_LIB_CTX *ctx)
{
    size_t i = hybrid_test_nloads, kept = 0;

    while (i-- > 0)
        if (hybrid_test_loads[i].ctx == ctx)
            OSSL_PROVIDER_unload(hybrid_test_loads[i].prov);
    for (i = 0; i < hybrid_test_nloads; i++)
        if (hybrid_test_loads[i].ctx != ctx)
            hybrid_test_loads[kept++] = hybrid_test_loads[i];
    hybrid_test_nloads = kept;
}

/* Unload ctx's recorded providers, then free ctx. NULL-safe. */
static inline void hybrid_test_libctx_free(OSSL_LIB_CTX *ctx)
{
    hybrid_test_unload_all(ctx);
    OSSL_LIB_CTX_free(ctx);
}

/*
 * A required peer provider. A test whose purpose is interop with external
 * providers fails, not skips, without one: a run that cannot reach its peer has
 * tested nothing. Loads (tracked) or reports why on stderr; NULL means fail.
 */
static inline OSSL_PROVIDER *hybrid_test_require_peer(OSSL_LIB_CTX *ctx,
                                                      const char *name,
                                                      const char *test)
{
    OSSL_PROVIDER *p = hybrid_test_load(ctx, name);

    if (p == NULL) {
        fprintf(stderr, "FAIL: %s: peer provider %s unavailable (not on "
                "OPENSSL_MODULES?)\n", test, name);
        ERR_print_errors_fp(stderr);
    }
    return p;
}

/*
 * Provider roles (issue #221). A test names no provider for these roles; it
 * asks for the configured list of the role:
 *
 *   experimental peers   HYBRID_TEST_EXP_PEERS       research PQ (Frodo, BIKE,
 *                                                     HQC, Falcon, MAYO, ...):
 *                                                     component source and
 *                                                     same-name interop peer
 *   standardized PQ      HYBRID_TEST_STD_PQ_PEERS    ML-KEM / ML-DSA / SLH-DSA:
 *                                                     component source and peer
 *                                                     for the standardized
 *                                                     hybrids (MLX groups)
 *   classical            HYBRID_TEST_CLASSIC_PROVIDERS  EC, X25519/X448, RSA,
 *                                                     Ed25519/Ed448 components
 *
 * Each list is the space-separated provider names (as OSSL_PROVIDER_load takes
 * them) in the environment variable of that name, else the build's default
 * HYBRID_TEST_DEFAULT_<role> from the CMake cache variable of the same name
 * (the single place the defaults live). The platform base every context loads
 * (digests, certificate signing, DRBG) stays the default provider: a role
 * provider is preferred over it by name, not loaded instead of it.
 */
#define HYBRID_TEST_LIST_MAX 8
/* Room for a whole list; also bounds any one provider name. */
#define HYBRID_TEST_LIST_BUF 256
/* A property query naming one provider: "?provider=" + a name + NUL. */
#define HYBRID_TEST_PROPQ_MAX (sizeof("?provider=") + HYBRID_TEST_LIST_BUF)
/* A test message naming an algorithm and a provider plus fixed text
 * (snprintf truncates anything longer). */
#define HYBRID_TEST_LABEL_MAX (HYBRID_TEST_PROPQ_MAX + 128)
typedef struct {
    char buf[HYBRID_TEST_LIST_BUF];
    const char *name[HYBRID_TEST_LIST_MAX];
    size_t n;
} HYBRID_TEST_LIST;

/* Parse the list from env var `env`, else `dflt` (NULL: none). Returns the
 * count; 0 if empty, or on overflow (the caller treats it as a setup failure). */
static inline size_t hybrid_test_list(HYBRID_TEST_LIST *l, const char *env,
                                      const char *dflt)
{
    const char *v = getenv(env);
    char *p;

    l->n = 0;
    if (v == NULL || *v == '\0')
        v = dflt;
    if (v == NULL || strlen(v) >= sizeof(l->buf))
        return 0;
    memcpy(l->buf, v, strlen(v) + 1);
    for (p = l->buf; *p != '\0';) {
        while (*p == ' ' || *p == ',')
            *p++ = '\0';
        if (*p == '\0')
            break;
        if (l->n == HYBRID_TEST_LIST_MAX)
            return l->n = 0;
        l->name[l->n++] = p;
        while (*p != '\0' && *p != ' ' && *p != ',')
            p++;
    }
    return l->n;
}

#ifndef HYBRID_TEST_DEFAULT_EXP_PEERS
# define HYBRID_TEST_DEFAULT_EXP_PEERS NULL
#endif
#ifndef HYBRID_TEST_DEFAULT_STD_PQ_PEERS
# define HYBRID_TEST_DEFAULT_STD_PQ_PEERS NULL
#endif
#ifndef HYBRID_TEST_DEFAULT_CLASSIC_PROVIDERS
# define HYBRID_TEST_DEFAULT_CLASSIC_PROVIDERS NULL
#endif

static inline size_t hybrid_test_exp_peers(HYBRID_TEST_LIST *l)
{
    return hybrid_test_list(l, "HYBRID_TEST_EXP_PEERS",
                            HYBRID_TEST_DEFAULT_EXP_PEERS);
}

static inline size_t hybrid_test_std_pq_peers(HYBRID_TEST_LIST *l)
{
    return hybrid_test_list(l, "HYBRID_TEST_STD_PQ_PEERS",
                            HYBRID_TEST_DEFAULT_STD_PQ_PEERS);
}

static inline size_t hybrid_test_classic_providers(HYBRID_TEST_LIST *l)
{
    return hybrid_test_list(l, "HYBRID_TEST_CLASSIC_PROVIDERS",
                            HYBRID_TEST_DEFAULT_CLASSIC_PROVIDERS);
}

/* Append the names of `src` to `dst` that it does not hold yet. 0 on
 * overflow. */
static inline int hybrid_test_list_merge(HYBRID_TEST_LIST *dst,
                                         const HYBRID_TEST_LIST *src)
{
    size_t i, j, off = 0;

    for (j = 0; j < dst->n; j++)
        off = (size_t)(dst->name[j] - dst->buf) + strlen(dst->name[j]) + 1;
    for (i = 0; i < src->n; i++) {
        size_t len = strlen(src->name[i]) + 1;
        int dup = 0;

        for (j = 0; j < dst->n && !dup; j++)
            dup = strcmp(dst->name[j], src->name[i]) == 0;
        if (dup)
            continue;
        if (dst->n == HYBRID_TEST_LIST_MAX || off + len > sizeof(dst->buf))
            return 0;
        memcpy(dst->buf + off, src->name[i], len);
        dst->name[dst->n++] = dst->buf + off;
        off += len;
    }
    return 1;
}

/* "provider=<name>" (optional: "?provider=<name>") into buf of
 * HYBRID_TEST_PROPQ_MAX bytes. Returns buf. */
static inline char *hybrid_test_propq(char *buf, const char *name, int optional)
{
    snprintf(buf, HYBRID_TEST_PROPQ_MAX, "%sprovider=%s", optional ? "?" : "",
             name);
    return buf;
}

/* Every provider a test may source a PQ component from: the standardized-PQ
 * providers, then the experimental peers (no duplicates). Returns the count
 * (0 on overflow). */
static inline size_t hybrid_test_pq_sources(HYBRID_TEST_LIST *l)
{
    HYBRID_TEST_LIST e;

    hybrid_test_std_pq_peers(l);
    hybrid_test_exp_peers(&e);
    return hybrid_test_list_merge(l, &e) ? l->n : (l->n = 0);
}

/* Every role provider (classical, standardized PQ, experimental; no
 * duplicates) into buf, for a cnf "component-providers = ..." line: the hybrid
 * provider's private component context. Comma-terminated, so a lone "default"
 * is not read as a reference to the cnf's implicit "default" section. */
static inline const char *hybrid_test_component_providers(char *buf,
                                                          size_t bufsz)
{
    HYBRID_TEST_LIST all, l;
    size_t i;

    buf[0] = '\0';
    hybrid_test_classic_providers(&all);
    hybrid_test_std_pq_peers(&l);
    hybrid_test_list_merge(&all, &l);
    hybrid_test_exp_peers(&l);
    hybrid_test_list_merge(&all, &l);
    for (i = 0; i < all.n; i++) {
        OPENSSL_strlcat(buf, all.name[i], bufsz);
        OPENSSL_strlcat(buf, ",", bufsz);
    }
    return buf;
}

/*
 * Whether the provider `prop` selects offers key type `alg`. A peer that does
 * not offer a row is a legitimate per-row skip (its algorithm set varies by
 * version and build); one that offers it must then operate it, so a failing
 * keygen or operation is a FAIL, never a skip.
 */
static inline int hybrid_test_offers(OSSL_LIB_CTX *ctx, const char *alg,
                                     const char *prop)
{
    EVP_KEYMGMT *km = EVP_KEYMGMT_fetch(ctx, alg, prop);
    int r = km != NULL;

    EVP_KEYMGMT_free(km);
    ERR_clear_error();
    return r;
}

/* "provider=<first standardized-PQ provider>" / "provider=<first classical
 * provider>" into buf (HYBRID_TEST_PROPQ_MAX), for a test that needs one key of
 * that role rather than a pass per provider. "provider=" if the list is empty,
 * which selects nothing. Returns buf. */
static inline char *hybrid_test_std_pq_propq(char *buf)
{
    HYBRID_TEST_LIST l;

    return hybrid_test_propq(buf, hybrid_test_std_pq_peers(&l) ? l.name[0] : "",
                             0);
}

static inline char *hybrid_test_classic_propq(char *buf)
{
    HYBRID_TEST_LIST l;

    return hybrid_test_propq(buf,
                             hybrid_test_classic_providers(&l) ? l.name[0] : "",
                             0);
}

/* Whether any standardized-PQ provider offers key type `alg` in `ctx`. */
static inline int hybrid_test_std_pq_offers(OSSL_LIB_CTX *ctx, const char *alg)
{
    HYBRID_TEST_LIST l;
    char prop[HYBRID_TEST_PROPQ_MAX];
    size_t i;

    hybrid_test_std_pq_peers(&l);
    for (i = 0; i < l.n; i++)
        if (hybrid_test_offers(ctx, alg, hybrid_test_propq(prop, l.name[i], 0)))
            return 1;
    return 0;
}

/* A raw-concat (TLS key-share form) hybrid public key, imported into the
 * provider `prop` selects. NULL if it refuses every form. */
static inline EVP_PKEY *hybrid_test_import_encoded_pub(OSSL_LIB_CTX *ctx,
                                                       const char *alg,
                                                       const char *prop,
                                                       const unsigned char *enc,
                                                       size_t enclen)
{
    /* The raw-concat public key imports under different param names depending on
     * the provider: e.g. oqsprovider's hybrids take "encoded-pub-key", the
     * default provider's MLX KEM takes "pub" (and rejects mutating a generated
     * key). Try both fromdata forms, then fall back to the TLS key-share path:
     * set1_encoded_public_key on a fresh key (encaps uses only the public
     * part). */
    static const char *pnames[] = {
        OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY,
    };
    EVP_PKEY *pk = NULL;
    EVP_PKEY_CTX *c;
    size_t i;

    for (i = 0; i < sizeof(pnames) / sizeof(pnames[0]); i++) {
        OSSL_PARAM p[2];

        c = EVP_PKEY_CTX_new_from_name(ctx, alg, prop);
        p[0] = OSSL_PARAM_construct_octet_string(pnames[i],
                                                 (void *)enc, enclen);
        p[1] = OSSL_PARAM_construct_end();
        if (c != NULL && EVP_PKEY_fromdata_init(c) > 0
                && EVP_PKEY_fromdata(c, &pk, EVP_PKEY_PUBLIC_KEY
                                     | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,
                                     p) > 0) {
            EVP_PKEY_CTX_free(c);
            return pk;
        }
        EVP_PKEY_CTX_free(c);
        ERR_clear_error();
        pk = NULL;
    }
    c = EVP_PKEY_CTX_new_from_name(ctx, alg, prop);
    if (c == NULL || EVP_PKEY_keygen_init(c) <= 0
            || EVP_PKEY_keygen(c, &pk) <= 0) {
        EVP_PKEY_CTX_free(c);
        return NULL;
    }
    EVP_PKEY_CTX_free(c);
    if (EVP_PKEY_set1_encoded_public_key(pk, enc, enclen) <= 0) {
        EVP_PKEY_free(pk);
        return NULL;
    }
    return pk;
}

/*
 * Load every provider of list `l` into `ctx`, required (see
 * hybrid_test_require_peer). Returns the count, 0 (reported) if the list is
 * empty or any provider fails to load. `what` names the role in messages.
 */
static inline size_t hybrid_test_require_list(OSSL_LIB_CTX *ctx,
                                              const char *test,
                                              const char *what,
                                              const HYBRID_TEST_LIST *l)
{
    size_t i;

    if (l->n == 0) {
        fprintf(stderr, "FAIL: %s: no usable %s list\n", test, what);
        return 0;
    }
    for (i = 0; i < l->n; i++)
        if (hybrid_test_require_peer(ctx, l->name[i], test) == NULL)
            return 0;
    return l->n;
}

/*
 * Experimental peers, required (interop tests). Fills `l` for the caller to
 * iterate; returns the count, 0 (reported) on failure. Every CI job that runs
 * such a test builds the default peers as a required step
 * (test/setup_oqs_interop.sh builds oqsprovider).
 */
static inline size_t hybrid_test_require_exp_peers(OSSL_LIB_CTX *ctx,
                                                   const char *test,
                                                   HYBRID_TEST_LIST *l)
{
    hybrid_test_exp_peers(l);
    return hybrid_test_require_list(ctx, test, "HYBRID_TEST_EXP_PEERS", l);
}

/*
 * Load the standardized-PQ and classical providers into `ctx`, required: a test
 * that takes components or peers from these roles fails if one is missing.
 * Returns 1 on success.
 */
static inline int hybrid_test_require_std_roles(OSSL_LIB_CTX *ctx,
                                                const char *test)
{
    HYBRID_TEST_LIST l;

    hybrid_test_std_pq_peers(&l);
    if (hybrid_test_require_list(ctx, test, "HYBRID_TEST_STD_PQ_PEERS", &l) == 0)
        return 0;
    hybrid_test_classic_providers(&l);
    return hybrid_test_require_list(ctx, test, "HYBRID_TEST_CLASSIC_PROVIDERS",
                                    &l) != 0;
}

/*
 * Experimental peers into `ctx`, best effort: for tests that use them only as
 * component sources and self-skip rows whose components are absent. Returns
 * how many loaded.
 */
static inline size_t hybrid_test_load_exp_peers(OSSL_LIB_CTX *ctx)
{
    HYBRID_TEST_LIST l;
    size_t i, n = 0;

    hybrid_test_exp_peers(&l);
    for (i = 0; i < l.n; i++)
        n += hybrid_test_load(ctx, l.name[i]) != NULL;
    ERR_clear_error();
    return n;
}

#endif /* HYBRID_TEST_PROV_UTIL_H */
