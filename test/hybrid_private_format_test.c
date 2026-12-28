/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Saving a private key when the classical component's key cannot be written in
 * the one format that key files use for it. Saving must then fail and say so;
 * a key in another format would look fine but could not be read back:
 *
 *  - each libcrypto call that the provider makes to write that key fails in turn;
 *  - for composites with an EC key, its provider cannot leave the public key out
 *    of the encoding, which the composite specifications require.
 *
 * To make a call fail, this program defines the libcrypto functions below
 * itself. The provider module then uses these, because the symbols of a program
 * come before those of its libraries. They call the real function unless told to
 * fail.
 *
 * One algorithm is tested per family and type of classical key: the PQ component
 * does not matter here.
 */
#define _GNU_SOURCE     /* RTLD_NEXT */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include "../hybrid_prov.h"
#ifdef HYBRID_COMPOSITE
# include "../composite_kem_prov.h"
# include "../composite_sig_prov.h"
#endif
#include "prov_util.h"
#include "key_util.h"
#include "avail_util.h"

static int passed, failed, skipped;

static void report(const char *alg, const char *what, int ok)
{
    printf("  %s: %s ... %s\n", alg, what, ok ? "PASS" : "FAIL");
    if (ok)
        passed++;
    else
        failed++;
}

/* --- libcrypto functions the provider writes a private key with ----------- */

#define NEVER (-1)
static int fail_call = NEVER;       /* which call fails, counted from 0 */
static int calls;
static const char *failed_call;     /* the function that was made to fail */
static int hide_include_public;     /* EC keys cannot leave the public key out */

static int fails(const char *function)
{
    if (fail_call == NEVER || calls++ != fail_call)
        return 0;
    failed_call = function;
    return 1;
}

/* The real function, from libcrypto. */
#define REAL(name) ((__typeof__(&name))dlsym(RTLD_NEXT, #name))

int EVP_PKEY_get_raw_private_key(const EVP_PKEY *k, unsigned char *buf,
                                 size_t *len)
{
    return fails(__func__) ? 0 : REAL(EVP_PKEY_get_raw_private_key)(k, buf, len);
}

int i2d_PrivateKey(const EVP_PKEY *k, unsigned char **out)
{
    return fails(__func__) ? -1 : REAL(i2d_PrivateKey)(k, out);
}

EVP_PKEY *EVP_PKEY_dup(EVP_PKEY *k)
{
    return fails(__func__) ? NULL : REAL(EVP_PKEY_dup)(k);
}

int EVP_PKEY_set_int_param(EVP_PKEY *k, const char *name, int value)
{
    return fails(__func__) ? 0 : REAL(EVP_PKEY_set_int_param)(k, name, value);
}

const OSSL_PARAM *EVP_PKEY_settable_params(const EVP_PKEY *k)
{
    static const OSSL_PARAM none[] = { OSSL_PARAM_END };

    return hide_include_public ? none : REAL(EVP_PKEY_settable_params)(k);
}

/* --- saving a key --------------------------------------------------------- */

static int save_p8(EVP_PKEY *k)
{
    OSSL_ENCODER_CTX *e = OSSL_ENCODER_CTX_new_for_pkey(k, EVP_PKEY_KEYPAIR,
                              "DER", "PrivateKeyInfo", HYBRID_TEST_PROPQ);
    BIO *mem = BIO_new(BIO_s_mem());
    int ok = e != NULL && mem != NULL && OSSL_ENCODER_to_bio(e, mem) > 0;

    BIO_free(mem);
    OSSL_ENCODER_CTX_free(e);
    return ok;
}

static int save_raw(EVP_PKEY *k)
{
    OSSL_PARAM *params = NULL;
    int ok = EVP_PKEY_todata(k, EVP_PKEY_KEYPAIR, &params) > 0;

    OSSL_PARAM_free(params);
    return ok;
}

/* Whether an error in the queue contains the text. Empties the queue. */
static int queue_says(const char *text)
{
    const char *data;
    int flags, found = 0;

    while (ERR_get_error_all(NULL, NULL, NULL, &data, &flags) != 0)
        if ((flags & ERR_TXT_STRING) != 0 && strstr(data, text) != NULL)
            found = 1;
    return found;
}

#define REFUSED "cannot store the private key"

/* Save `k` with `save`, failing each call in turn. */
static void failing_calls(const char *alg, EVP_PKEY *k, const char *how,
                          int (*save)(EVP_PKEY *))
{
    char what[128];
    int ok;

    for (fail_call = 0; ; fail_call++) {
        calls = 0;
        failed_call = NULL;
        ERR_clear_error();
        ok = save(k);
        if (failed_call == NULL)
            break;
        snprintf(what, sizeof(what), "%s refused if %s (call %d) fails", how,
                 failed_call, fail_call);
        report(alg, what, !ok && queue_says(REFUSED));
    }
    /* No call left to fail: saving works, and there was at least one. */
    snprintf(what, sizeof(what), "%s works otherwise", how);
    report(alg, what, ok && fail_call > 0);
    fail_call = NEVER;
}

/* --- the algorithms ------------------------------------------------------- */

/* The types of classical key already tested in this family: key type, or curve. */
#define MAX_TYPES 16
static const char *done[MAX_TYPES];
static size_t n_done;

/* Test `alg` if it is the first available one with this type of classical key.
 * `composite`: its EC key must not contain the public key. */
static void test_alg(OSSL_LIB_CTX *ctx, const char *alg, const char *keytype,
                     const char *group, int key_file, int raw_export,
                     int composite)
{
    const char *type = group != NULL ? group : keytype;
    EVP_PKEY *k;
    size_t i;

    for (i = 0; i < n_done; i++)
        if (strcmp(done[i], type) == 0)
            return;
    /* Not available: another algorithm with this type may be (see finish()). */
    if (hybrid_test_unavailable(ctx, ctx, alg) != NULL)
        return;
    if (n_done == MAX_TYPES) {
        report(alg, "MAX_TYPES is large enough", 0);
        return;
    }
    done[n_done++] = type;
    if ((k = hybrid_test_keygen(ctx, alg)) == NULL) {
        report(alg, "keygen", 0);
        return;
    }
    if (key_file)
        failing_calls(alg, k, "key file", save_p8);
    if (raw_export)
        failing_calls(alg, k, "raw export", save_raw);
    if (composite && strcmp(keytype, "EC") == 0) {
        hide_include_public = 1;
        ERR_clear_error();
        report(alg, "key file refused if it would contain the EC public key",
               !save_p8(k) && queue_says("contains the public key"));
        hide_include_public = 0;
    }
    EVP_PKEY_free(k);
}

/* End of a family: it must have been tested, or its components are missing. */
static void finish(const char *family)
{
    if (n_done == 0) {
        printf("  %s ... SKIP (no provider offers their components)\n", family);
        skipped++;
    }
    n_done = 0;
}

#ifdef HYBRID_KEM_ENCODERS
static void test_kems(OSSL_LIB_CTX *ctx)
{
    size_t i;
    unsigned c;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const HYBRID_KEM_INFO *r = &hybrid_kem_table[i];

        for (c = 0; c < r->n_comp; c++)
            if (r->oid != NULL && !HYBRID_KEM_ROW_SEEDED(i)
                    && hybrid_component_is_classical(r->component[c].name,
                                                     r->component[c].group))
                test_alg(ctx, r->hybrid_name, r->component[c].name,
                         r->component[c].group, 1, 0, 0);
    }
    finish("hybrid KEMs");
}
#endif

static void test_sigs(OSSL_LIB_CTX *ctx)
{
    size_t i;

    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *r = &hybrid_sig_table[i];

        if (hybrid_component_is_classical(r->alg1_name, r->alg1_group))
            test_alg(ctx, r->hybrid_name, r->alg1_name, r->alg1_group,
                     r->oid != NULL, 1, 0);
        if (hybrid_component_is_classical(r->alg2_name, r->alg2_group))
            test_alg(ctx, r->hybrid_name, r->alg2_name, r->alg2_group,
                     r->oid != NULL, 1, 0);
    }
    finish("hybrid signatures");
}

#ifdef HYBRID_COMPOSITE
static void test_composites(OSSL_LIB_CTX *ctx, const char *family,
                            const COMPOSITE_INFO *table, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        test_alg(ctx, table[i].name, composite_trad_keytype(&table[i]),
                 table[i].trad_group, 1, 1, 1);
    finish(family);
}
#endif

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();

    printf("private key format\n==================\n");
    if (ctx == NULL || hybrid_test_load_platform(ctx) == NULL
            || hybrid_test_load(ctx, HYBRID_TEST_PROV) == NULL) {
        printf("FAIL: cannot load the providers\n");
        ERR_print_errors_fp(stdout);
        return EXIT_FAILURE;
    }
    hybrid_test_roles_load(ctx, HYBRID_TEST_ALL);   /* component sources */
    ERR_clear_error();

    test_sigs(ctx);
#ifdef HYBRID_KEM_ENCODERS
    test_kems(ctx);
#else
    /* Build option: no hybrid KEM has key files in this build. */
    printf("  hybrid KEMs ... SKIP (built without HYBRID_KEM_ENCODERS)\n");
    skipped++;
#endif
#ifdef HYBRID_COMPOSITE
    test_composites(ctx, "composite signatures", composite_sig_table,
                    COMPOSITE_SIG_ALG_COUNT);
    test_composites(ctx, "composite KEMs", composite_kem_table,
                    COMPOSITE_KEM_ALG_COUNT);
#endif
    printf("Results: %d passed, %d failed, %d skipped\n", passed, failed,
           skipped);
    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
