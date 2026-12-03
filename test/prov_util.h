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
 * The oqsprovider interop peer. Every CI job that runs such a test builds
 * oqsprovider as a required step (test/setup_oqs_interop.sh builds it).
 */
static inline OSSL_PROVIDER *hybrid_test_require_oqs(OSSL_LIB_CTX *ctx,
                                                     const char *test)
{
    return hybrid_test_require_peer(ctx, "oqsprovider", test);
}

/*
 * The external PQ-providing peer providers a generic interop test runs against:
 * the space-separated provider names (as OSSL_PROVIDER_load takes them) in the
 * environment variable HYBRID_TEST_PEERS, else the build's default
 * HYBRID_TEST_DEFAULT_PEERS (CMake cache variable HYBRID_TEST_PEERS). E.g.
 * HYBRID_TEST_PEERS="oqsprovider libwolfprov". Returns the count (0 if none or
 * on overflow, which the caller treats as a setup failure).
 */
#define HYBRID_TEST_MAX_PEERS 8
#ifndef HYBRID_TEST_DEFAULT_PEERS
# define HYBRID_TEST_DEFAULT_PEERS "oqsprovider"
#endif
typedef struct {
    char buf[256];
    const char *name[HYBRID_TEST_MAX_PEERS];
    size_t n;
} HYBRID_TEST_PEER_LIST;

static inline size_t hybrid_test_peers(HYBRID_TEST_PEER_LIST *l)
{
    const char *env = getenv("HYBRID_TEST_PEERS");
    char *p;

    l->n = 0;
    if (env == NULL || *env == '\0')
        env = HYBRID_TEST_DEFAULT_PEERS;
    if (strlen(env) >= sizeof(l->buf))
        return 0;
    memcpy(l->buf, env, strlen(env) + 1);
    for (p = l->buf; *p != '\0';) {
        while (*p == ' ' || *p == ',')
            *p++ = '\0';
        if (*p == '\0')
            break;
        if (l->n == HYBRID_TEST_MAX_PEERS)
            return l->n = 0;
        l->name[l->n++] = p;
        while (*p != '\0' && *p != ' ' && *p != ',')
            p++;
    }
    return l->n;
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

#endif /* HYBRID_TEST_PROV_UTIL_H */
