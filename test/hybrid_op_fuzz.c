/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Operation fuzz harness for the hybrid provider (issue #178): the inputs an
 * application takes from a peer after the key is loaded, plus raw key import.
 *
 *   - signature verify: the hybrid UINT32 length-prefix split and the
 *     composite fixed-PQ-length split, then each component's verify;
 *   - decapsulate: the hybrid and composite ciphertext splits, then each
 *     component's decapsulation and the composite combiner;
 *   - keymgmt import (EVP_PKEY_fromdata, raw PUB_KEY / PRIV_KEY);
 *   - keymgmt set_params(ENCODED_PUBLIC_KEY) on an empty key, the path a TLS
 *     key share takes (EVP_PKEY_set1_encoded_public_key).
 *
 * Every family is reached through the public EVP API by name, with the
 * provider built under AddressSanitizer (see CMakeLists.txt, HYBRID_FUZZ).
 *
 * Input layout (all integers big-endian):
 *   byte 0      target, modulo FUZZ_NTARGETS (enum fuzz_target)
 *   bytes 1-2   algorithm index, modulo the size of the target's list
 *   rest        payload:
 *     VERIFY      UINT32 publen || raw public key || signature over FUZZ_MSG
 *     DECAPS      UINT32 prvlen || raw private key || ciphertext
 *     IMPORT_PUB  raw public key
 *     IMPORT_PRV  raw private key
 *     ENCPUB      encoded public key
 * VERIFY and DECAPS carry their own key, so an input means the same thing in
 * every process: a crash reproduces, and seeds are valid operations.
 *
 * Build modes as in hybrid_decode_fuzz.c: libFuzzer (HYBRID_FUZZ_LIBFUZZER)
 * or standalone (fuzz_driver.h). The standalone build also writes the seed
 * corpus: `hybrid_op_fuzz -gen <dir>` (see docs/FUZZING.md).
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#include "hybrid_prov.h"
#include "prov_util.h"     /* hybrid_test_roles_load */
#ifdef HYBRID_COMPOSITE
# include "composite_sig_prov.h"
# include "composite_kem_prov.h"
# define FUZZ_COMPOSITE_SIGS COMPOSITE_SIG_ALG_COUNT
# define FUZZ_COMPOSITE_KEMS COMPOSITE_KEM_ALG_COUNT
#else
# define FUZZ_COMPOSITE_SIGS 0
# define FUZZ_COMPOSITE_KEMS 0
#endif

#define PROPQ HYBRID_TEST_PROPQ
#define FUZZ_MSG "hybrid-provider operation fuzz message"
/* A key, plus a signature or ciphertext, each within the decoder's key cap */
#define FUZZ_MAX_INPUT (2 * (size_t)HYBRID_MAX_KEY_DER)
#define FUZZ_HDR 3                   /* target byte + UINT16 algorithm index */

enum fuzz_target {
    T_VERIFY, T_DECAPS, T_IMPORT_PUB, T_IMPORT_PRV, T_ENCPUB, FUZZ_NTARGETS
};

#define N_SIGS (HYBRID_SIG_ALG_COUNT + FUZZ_COMPOSITE_SIGS)
#define N_KEMS (HYBRID_KEM_ALG_COUNT + FUZZ_COMPOSITE_KEMS)
#define N_HYBRID (HYBRID_SIG_ALG_COUNT + HYBRID_KEM_ALG_COUNT)

/* Per-target algorithm lists, in table order so an index is stable. ENCPUB
 * covers the hybrid keymgmt only: the composite keymgmts have no settable
 * encoded public key. */
static const char *sigs[N_SIGS], *kems[N_KEMS], *all[N_SIGS + N_KEMS];
static const char *hybrids[N_HYBRID];
static const char *const *list[FUZZ_NTARGETS];
static size_t list_len[FUZZ_NTARGETS];

static OSSL_LIB_CTX *g_libctx = NULL;

static void build_lists(void)
{
    size_t i, s = 0, k = 0, a = 0, h = 0;

    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        sigs[s++] = hybrids[h++] = hybrid_sig_table[i].hybrid_name;
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        kems[k++] = hybrids[h++] = hybrid_kem_table[i].hybrid_name;
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        sigs[s++] = composite_sig_table[i].name;
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        kems[k++] = composite_kem_table[i].name;
#endif
    for (i = 0; i < s; i++)
        all[a++] = sigs[i];
    for (i = 0; i < k; i++)
        all[a++] = kems[i];
    list[T_VERIFY] = sigs;       list_len[T_VERIFY] = s;
    list[T_DECAPS] = kems;       list_len[T_DECAPS] = k;
    list[T_IMPORT_PUB] = all;    list_len[T_IMPORT_PUB] = a;
    list[T_IMPORT_PRV] = all;    list_len[T_IMPORT_PRV] = a;
    list[T_ENCPUB] = hybrids;    list_len[T_ENCPUB] = h;
}

/* One-time setup, deliberately kept for the process (as in hybrid_decode_fuzz). */
static void ensure_init(void)
{
    const char *mods;

    if (g_libctx != NULL)
        return;
    /* Keep every algorithm served by us, so a table index always means the
     * same algorithm (an explicit setting in the environment wins). */
    setenv("HYBRID_CEDE_TO_DEFAULT", "0", 0);
    build_lists();
    if ((g_libctx = OSSL_LIB_CTX_new()) == NULL) {
        fprintf(stderr, "OSSL_LIB_CTX_new failed\n");
        exit(1);
    }
    mods = getenv("OPENSSL_MODULES");
    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(g_libctx, mods);
    if (OSSL_PROVIDER_load(g_libctx, HYBRID_TEST_PLATFORM) == NULL
            || OSSL_PROVIDER_load(g_libctx, "hybrid") == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers "
                        "(set OPENSSL_MODULES to the build dir)\n");
        ERR_print_errors_fp(stderr);
        exit(1);
    }
    /* Best effort: the role providers as component sources. */
    hybrid_test_roles_load(g_libctx, HYBRID_TEST_ALL);
    ERR_clear_error();
}

/* A raw key blob as a key of `alg`, via keymgmt import (NULL if refused). */
static EVP_PKEY *import_raw(const char *alg, int priv,
                            const uint8_t *k, size_t klen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(g_libctx, alg, PROPQ);
    EVP_PKEY *pk = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(priv ? OSSL_PKEY_PARAM_PRIV_KEY
                                                  : OSSL_PKEY_PARAM_PUB_KEY,
                                             (void *)k, klen);
    p[1] = OSSL_PARAM_construct_end();
    if (c == NULL || EVP_PKEY_fromdata_init(c) <= 0
            || EVP_PKEY_fromdata(c, &pk, priv ? EVP_PKEY_KEYPAIR
                                              : EVP_PKEY_PUBLIC_KEY, p) <= 0) {
        EVP_PKEY_free(pk);
        pk = NULL;
    }
    EVP_PKEY_CTX_free(c);
    return pk;
}

/* Split UINT32 keylen || key || rest. */
static int split_key(const uint8_t *d, size_t n, const uint8_t **k,
                     size_t *klen, const uint8_t **rest, size_t *rlen)
{
    if (n < 4)
        return 0;
    *klen = ((size_t)d[0] << 24) | ((size_t)d[1] << 16)
          | ((size_t)d[2] << 8) | d[3];
    if (*klen > n - 4)
        return 0;
    *k = d + 4;
    *rest = *k + *klen;
    *rlen = n - 4 - *klen;
    return 1;
}

/* Each run_* returns 1 when the operation succeeded (seeds must). */
static int run_verify(const char *alg, const uint8_t *d, size_t n)
{
    const uint8_t *k, *sig;
    size_t klen, siglen;
    EVP_PKEY *pk;
    EVP_MD_CTX *m = NULL;
    int ok = 0;

    if (!split_key(d, n, &k, &klen, &sig, &siglen)
            || (pk = import_raw(alg, 0, k, klen)) == NULL)
        return 0;
    if ((m = EVP_MD_CTX_new()) != NULL
            && EVP_DigestVerifyInit_ex(m, NULL, NULL, g_libctx, PROPQ, pk,
                                       NULL) > 0)
        ok = EVP_DigestVerify(m, sig, siglen, (const unsigned char *)FUZZ_MSG,
                              sizeof(FUZZ_MSG) - 1) == 1;
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(pk);
    return ok;
}

/* ss/sslen: the shared secret, for the seed writer's check (may be NULL). */
static int run_decaps(const char *alg, const uint8_t *d, size_t n,
                      unsigned char *ss, size_t *sslen)
{
    const uint8_t *k, *ct;
    size_t klen, ctlen, len = 0;
    unsigned char buf[256];
    EVP_PKEY *pk;
    EVP_PKEY_CTX *c = NULL;
    int ok = 0;

    if (!split_key(d, n, &k, &klen, &ct, &ctlen)
            || (pk = import_raw(alg, 1, k, klen)) == NULL)
        return 0;
    if ((c = EVP_PKEY_CTX_new_from_pkey(g_libctx, pk, PROPQ)) != NULL
            && EVP_PKEY_decapsulate_init(c, NULL) > 0
            && EVP_PKEY_decapsulate(c, NULL, &len, ct, ctlen) > 0
            && len <= sizeof(buf))
        ok = EVP_PKEY_decapsulate(c, buf, &len, ct, ctlen) > 0;
    if (ok && ss != NULL) {
        memcpy(ss, buf, len);
        *sslen = len;
    }
    OPENSSL_cleanse(buf, sizeof(buf));
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(pk);
    return ok;
}

static int run_import(const char *alg, int priv, const uint8_t *d, size_t n)
{
    EVP_PKEY *pk = import_raw(alg, priv, d, n);

    EVP_PKEY_free(pk);
    return pk != NULL;
}

/* An empty key of `alg` (domain parameters only), then the encoded public key,
 * as libssl sets a peer's TLS key share. */
static int run_encpub(const char *alg, const uint8_t *d, size_t n)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(g_libctx, alg, PROPQ);
    EVP_PKEY *pk = NULL;
    int ok = 0;

    if (c != NULL && EVP_PKEY_paramgen_init(c) > 0
            && EVP_PKEY_paramgen(c, &pk) > 0)
        ok = EVP_PKEY_set1_encoded_public_key(pk, d, n) > 0;
    EVP_PKEY_free(pk);
    EVP_PKEY_CTX_free(c);
    return ok;
}

static int run_one(const uint8_t *data, size_t size)
{
    unsigned t;
    size_t idx;
    const char *alg;
    const uint8_t *d = data + FUZZ_HDR;
    size_t n = size - FUZZ_HDR;

    if (size < FUZZ_HDR)
        return 0;
    t = data[0] % FUZZ_NTARGETS;
    if (list_len[t] == 0)
        return 0;
    idx = (((size_t)data[1] << 8) | data[2]) % list_len[t];
    alg = list[t][idx];
    switch (t) {
    case T_VERIFY:     return run_verify(alg, d, n);
    case T_DECAPS:     return run_decaps(alg, d, n, NULL, NULL);
    case T_IMPORT_PUB: return run_import(alg, 0, d, n);
    case T_IMPORT_PRV: return run_import(alg, 1, d, n);
    default:           return run_encpub(alg, d, n);
    }
}

#ifdef HYBRID_FUZZ_LIBFUZZER
/* Load the providers before fuzzing starts: libFuzzer's startup line then
 * lists the provider module's coverage counters too ("Loaded 2 modules"),
 * which shows the provider is instrumented, and provider init stays out of the
 * first input. (A module loaded later is tracked as well; it just isn't
 * listed.) */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    ensure_init();
    return 0;
}
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > FUZZ_MAX_INPUT)
        return 0;
    ensure_init();
    (void)run_one(data, size);
    /* Refused inputs raise errors; keep the queue from growing. */
    ERR_clear_error();
    return 0;
}

#ifndef HYBRID_FUZZ_LIBFUZZER
#include "fuzz_driver.h"

/* --- seed corpus writer (standalone build only) --- */

/* Seed file name prefix per target */
static const char *const target_name[FUZZ_NTARGETS] = {
    "verify", "decaps", "import_pub", "import_prv", "encpub"
};

static uint8_t *seed_buf;
static size_t seed_len;

/* Start a seed: target, the algorithm's index in that target's list. */
static int seed_begin(unsigned t, const char *alg)
{
    size_t i;

    for (i = 0; i < list_len[t] && strcmp(list[t][i], alg) != 0; i++)
        continue;
    if (i == list_len[t] || i > 0xffff)
        return 0;
    seed_buf[0] = (uint8_t)t;
    seed_buf[1] = (uint8_t)(i >> 8);
    seed_buf[2] = (uint8_t)i;
    seed_len = FUZZ_HDR;
    return 1;
}

static int seed_add(const void *p, size_t len)
{
    if (len > FUZZ_MAX_INPUT - seed_len)
        return 0;
    memcpy(seed_buf + seed_len, p, len);
    seed_len += len;
    return 1;
}

static int seed_add_key(const void *k, size_t klen)
{
    uint8_t l[4];

    if (klen > FUZZ_MAX_INPUT)
        return 0;
    l[0] = (uint8_t)(klen >> 24);
    l[1] = (uint8_t)(klen >> 16);
    l[2] = (uint8_t)(klen >> 8);
    l[3] = (uint8_t)klen;
    return seed_add(l, 4) && seed_add(k, klen);
}

/* Write the seed, after checking it runs as a successful operation. */
static int seed_write(const char *dir, const char *alg)
{
    char name[256];

    if (!run_one(seed_buf, seed_len)) {
        fprintf(stderr, "seed %s/%s does not run cleanly\n",
                target_name[seed_buf[0]], alg);
        ERR_print_errors_fp(stderr);
        return 0;
    }
    snprintf(name, sizeof(name), "%s-%s", target_name[seed_buf[0]], alg);
    return fuzz_write_seed(dir, name, seed_buf, seed_len);
}

/* One raw key of pk via keymgmt export (EVP_PKEY_todata): selection names the
 * part, pname the parameter. *out is NULL when the key does not export it. */
static int export_raw(EVP_PKEY *pk, int selection, const char *pname,
                      unsigned char **out, size_t *outlen)
{
    OSSL_PARAM *params = NULL, *p;
    int ok;

    *out = NULL;
    *outlen = 0;
    ok = EVP_PKEY_todata(pk, selection, &params) > 0
        && (p = OSSL_PARAM_locate(params, pname)) != NULL
        && OSSL_PARAM_get_octet_string(p, (void **)out, 0, outlen);
    if (params != NULL && (p = OSSL_PARAM_locate(params, pname)) != NULL
            && p->data != NULL)
        OPENSSL_cleanse(p->data, p->data_size);
    OSSL_PARAM_free(params);
    ERR_clear_error();
    return ok;
}

/* sign: 1 for a signature algorithm (VERIFY seed), 0 for a KEM (DECAPS). */
static int gen_alg(const char *dir, const char *alg, int sign, int hybrid)
{
    unsigned char *pub = NULL, *prv = NULL, *out = NULL, ss[256], ss2[256];
    size_t publen = 0, prvlen = 0, outlen = 0, sslen = sizeof(ss), ss2len = 0;
    EVP_PKEY *pk = EVP_PKEY_Q_keygen(g_libctx, PROPQ, alg);
    EVP_MD_CTX *m = NULL;
    EVP_PKEY_CTX *c = NULL;
    int ok = 0, have_prv;

    if (pk != NULL && !export_raw(pk, EVP_PKEY_PUBLIC_KEY,
                                  OSSL_PKEY_PARAM_PUB_KEY, &pub, &publen)) {
        EVP_PKEY_free(pk);
        pk = NULL;
    }
    if (pk == NULL) {
        unsigned long e = ERR_peek_last_error();

        printf("skipped %s (not available here: %s)\n", alg,
               e != 0 ? ERR_reason_error_string(e) : "no error");
        ERR_clear_error();
        return 1;
    }
    have_prv = export_raw(pk, EVP_PKEY_KEYPAIR, OSSL_PKEY_PARAM_PRIV_KEY,
                          &prv, &prvlen);
    if (sign) {
        ok = (m = EVP_MD_CTX_new()) != NULL
            && EVP_DigestSignInit_ex(m, NULL, NULL, g_libctx, PROPQ, pk, NULL) > 0
            && EVP_DigestSign(m, NULL, &outlen, (const unsigned char *)FUZZ_MSG,
                              sizeof(FUZZ_MSG) - 1) > 0
            && (out = OPENSSL_malloc(outlen)) != NULL
            && EVP_DigestSign(m, out, &outlen, (const unsigned char *)FUZZ_MSG,
                              sizeof(FUZZ_MSG) - 1) > 0
            && seed_begin(T_VERIFY, alg) && seed_add_key(pub, publen)
            && seed_add(out, outlen) && seed_write(dir, alg);
    } else if (!have_prv) {
        ok = 1;                          /* no raw private key: no DECAPS seed */
    } else {
        ok = (c = EVP_PKEY_CTX_new_from_pkey(g_libctx, pk, PROPQ)) != NULL
            && EVP_PKEY_encapsulate_init(c, NULL) > 0
            && EVP_PKEY_encapsulate(c, NULL, &outlen, NULL, &sslen) > 0
            && sslen <= sizeof(ss)
            && (out = OPENSSL_malloc(outlen)) != NULL
            && EVP_PKEY_encapsulate(c, out, &outlen, ss, &sslen) > 0
            && seed_begin(T_DECAPS, alg) && seed_add_key(prv, prvlen)
            && seed_add(out, outlen) && seed_write(dir, alg)
            /* the private key alone must recover the same secret */
            && run_decaps(alg, seed_buf + FUZZ_HDR, seed_len - FUZZ_HDR,
                          ss2, &ss2len)
            && ss2len == sslen && memcmp(ss, ss2, sslen) == 0;
    }
    ok = ok
        && seed_begin(T_IMPORT_PUB, alg) && seed_add(pub, publen)
        && seed_write(dir, alg)
        && (!have_prv || (seed_begin(T_IMPORT_PRV, alg)
                          && seed_add(prv, prvlen) && seed_write(dir, alg)))
        && (!hybrid || (seed_begin(T_ENCPUB, alg) && seed_add(pub, publen)
                        && seed_write(dir, alg)));
    printf("%s %s%s\n", ok ? "generated" : "FAILED", alg,
           have_prv ? "" : " (public only: no raw private key export)");
    if (!ok)
        ERR_print_errors_fp(stdout);
    ERR_clear_error();
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(ss2, sizeof(ss2));
    OPENSSL_free(out);
    OPENSSL_free(pub);
    OPENSSL_clear_free(prv, prvlen);
    EVP_MD_CTX_free(m);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(pk);
    return ok;
}

/* Seeds for one algorithm in `stride` of each family (all with stride 1). */
static int gen_seeds(const char *dir, size_t stride)
{
    size_t i;
    int ok = 1;

    ensure_init();
    if ((seed_buf = OPENSSL_malloc(FUZZ_MAX_INPUT)) == NULL)
        return 0;
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i += stride)
        ok &= gen_alg(dir, hybrid_sig_table[i].hybrid_name, 1, 1);
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i += stride)
        ok &= gen_alg(dir, hybrid_kem_table[i].hybrid_name, 0, 1);
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i += stride)
        ok &= gen_alg(dir, composite_sig_table[i].name, 1, 0);
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i += stride)
        ok &= gen_alg(dir, composite_kem_table[i].name, 0, 0);
#endif
    OPENSSL_free(seed_buf);
    return ok;
}

int main(int argc, char **argv)
{
    int i;

    if (argc >= 3 && strcmp(argv[1], "-gen") == 0) {
        size_t stride = argc >= 4 ? strtoul(argv[3], NULL, 10) : 1;

        return gen_seeds(argv[2], stride > 0 ? stride : 1) ? 0 : 1;
    }
    if (argc < 2) {
        fprintf(stderr,
                "usage: %s <file-or-dir> [more...]\n"
                "       %s -gen <dir> [stride]\n"
                "  runs each input through the operation targets once under\n"
                "  ASan, or writes seeds for every stride-th algorithm of each\n"
                "  family. Set OPENSSL_MODULES to the directory holding the\n"
                "  hybrid provider module\n",
                argv[0], argv[0]);
        ensure_init();
        printf("providers loaded OK; no inputs given\n");
        return 0;
    }
    for (i = 1; i < argc; i++)
        fuzz_run_path(argv[i]);
    printf("survived all inputs\n");
    return 0;
}
#endif /* HYBRID_FUZZ_LIBFUZZER */
