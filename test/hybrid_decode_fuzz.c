/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Decoder fuzz harness for the hybrid provider.
 *
 * Feeds attacker-controlled bytes through OpenSSL's OSSL_DECODER machinery with
 * the hybrid provider loaded, exercising the untrusted-key-material decode paths
 * hybrid_decode() (SubjectPublicKeyInfo) and hybrid_decode_p8() (PKCS#8
 * PrivateKeyInfo) in hybrid_decoder.c, plus the component sub-key loading they
 * drive (hybrid_key_load_pub_blob, hybrid_key_load_prv_blob_sig,
 * hybrid_key_load_prv_components_kem).
 *
 * This is the key-import attack surface: any application that decodes an
 * untrusted public key or PKCS#8 private key (PKI enrollment, key upload, CMS
 * key import, CLI on an untrusted file) reaches exactly this code. Build with
 * -fsanitize=address to catch out-of-bounds writes/reads of the classic
 * key-parsing kind — e.g. a serialization call that writes into a fixed-size
 * buffer before its produced length is checked, or a length taken from the DER
 * and used without bounding it against the destination.
 *
 * Two build modes, selected by CMake:
 *   - libFuzzer (HYBRID_FUZZ_LIBFUZZER defined): coverage-guided fuzzing, entry
 *     point LLVMFuzzerTestOneInput(); libFuzzer supplies main().
 *   - standalone (default): a plain main() that runs each file named on argv
 *     (or a directory of them) through the same entry point once. Lets CI and
 *     manual reproduction exercise the harness over a seed corpus without a
 *     fuzzing-capable compiler. `-gen <dir>` writes the valid seeds: an SPKI
 *     and a PKCS#8 file for every algorithm with an OID, each checked to
 *     decode back to the same key. test/corpus/decode holds only malformed
 *     inputs.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

#include "hybrid_prov.h"
#include "prov_util.h"     /* hybrid_test_roles_load */
#ifdef HYBRID_COMPOSITE
# include "composite_sig_prov.h"
# include "composite_kem_prov.h"
#endif

/* Larger inputs are skipped: the interesting structure is in the first few KB */
#define DECODE_MAX_INPUT 65536

/*
 * One-time provider setup, shared across all fuzz iterations. libFuzzer calls
 * the entry point in a tight loop, so loading providers per call would dominate
 * the run; do it once and leak it deliberately (the process is short-lived and
 * the allocation is a fixed one-off, so there is nothing for a leak checker to
 * flag as growth).
 */
static OSSL_LIB_CTX *g_libctx = NULL;

static void ensure_init(void)
{
    const char *mods;

    if (g_libctx != NULL)
        return;

    /* Keep every algorithm served by us, so the decoders for all our OIDs are
     * offered (an explicit setting in the environment wins). */
    setenv("HYBRID_CEDE_TO_DEFAULT", "0", 0);
    g_libctx = OSSL_LIB_CTX_new();
    if (g_libctx == NULL) {
        fprintf(stderr, "OSSL_LIB_CTX_new failed\n");
        exit(1);
    }
    /* Same module-discovery convention as the CTest suite (add_test sets
     * OPENSSL_MODULES=${CMAKE_BINARY_DIR}); the fuzzer inherits it. */
    mods = getenv("OPENSSL_MODULES");
    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(g_libctx, mods);

    if (OSSL_PROVIDER_load(g_libctx, HYBRID_TEST_PLATFORM) == NULL
            || OSSL_PROVIDER_load(g_libctx, HYBRID_TEST_PROV) == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers "
                        "(set OPENSSL_MODULES to the build dir)\n");
        ERR_print_errors_fp(stderr);
        exit(1);
    }
    /* Optional peers as component sources; absence is not fatal. */
    hybrid_test_roles_load(g_libctx, HYBRID_TEST_ALL);
    ERR_clear_error();
}

/*
 * Drive one decode attempt: hand the raw bytes to OSSL_DECODER as DER with no
 * keytype/structure constraint, so the framework offers them to every
 * registered decoder — including the hybrid provider's SPKI and PKCS#8
 * decoders. selection 0 means "public or private", so both hybrid_decode() and
 * hybrid_decode_p8() are reachable from a single input.
 */
static void decode_once(const uint8_t *data, size_t size)
{
    OSSL_DECODER_CTX *dctx;
    EVP_PKEY *pkey = NULL;
    const unsigned char *p = data;
    size_t plen = size;

    dctx = OSSL_DECODER_CTX_new_for_pkey(&pkey, "DER", NULL, NULL, 0,
                                         g_libctx, NULL);
    if (dctx != NULL) {
        (void)OSSL_DECODER_from_data(dctx, &p, &plen);
        OSSL_DECODER_CTX_free(dctx);
    }
    EVP_PKEY_free(pkey);
    /* Decoders legitimately raise errors on inputs that carry one of our OIDs
     * but malformed contents; drop them so the error stack does not grow
     * unboundedly across iterations. */
    ERR_clear_error();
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
    if (size > DECODE_MAX_INPUT)
        return 0;

    ensure_init();
    decode_once(data, size);
    return 0;
}

#ifndef HYBRID_FUZZ_LIBFUZZER
#include "fuzz_driver.h"

/* --- seed corpus writer (standalone build only) --- */

/* k as DER `structure` (selection sel), by our encoders; NULL if none. */
static unsigned char *encode_der(EVP_PKEY *k, int sel, const char *structure,
                                 size_t *len)
{
    OSSL_ENCODER_CTX *e = OSSL_ENCODER_CTX_new_for_pkey(k, sel, "DER",
                                                        structure,
                                                        HYBRID_TEST_PROPQ);
    unsigned char *out = NULL;

    if (e == NULL || OSSL_ENCODER_CTX_get_num_encoders(e) == 0
            || OSSL_ENCODER_to_data(e, &out, len) <= 0) {
        OPENSSL_free(out);
        out = NULL;
    }
    OSSL_ENCODER_CTX_free(e);
    return out;
}

/* Does der decode, as decode_once offers it (no type, no structure), by our
 * decoders to a key equal to k? */
static int decodes_to(const unsigned char *der, size_t len, EVP_PKEY *k)
{
    EVP_PKEY *got = NULL;
    OSSL_DECODER_CTX *d = OSSL_DECODER_CTX_new_for_pkey(&got, "DER", NULL,
                                                        NULL, 0, g_libctx,
                                                        HYBRID_TEST_PROPQ);
    int ok = d != NULL && OSSL_DECODER_from_data(d, &der, &len) > 0
        && got != NULL && EVP_PKEY_eq(k, got) == 1;

    OSSL_DECODER_CTX_free(d);
    EVP_PKEY_free(got);
    return ok;
}

/* Seeds for one algorithm: its SubjectPublicKeyInfo and PKCS#8 files. */
static int gen_alg(const char *dir, const char *alg)
{
    static const struct { int sel; const char *structure, *suffix; } f[2] = {
        { EVP_PKEY_PUBLIC_KEY, "SubjectPublicKeyInfo", "spki" },
        { EVP_PKEY_KEYPAIR, "PrivateKeyInfo", "p8" },
    };
    EVP_PKEY *k = EVP_PKEY_Q_keygen(g_libctx, HYBRID_TEST_PROPQ, alg);
    char name[256];
    int i, ok = 1, wrote = 0;

    if (k == NULL) {
        printf("skipped %s (not available here)\n", alg);
        ERR_clear_error();
        return 1;
    }
    for (i = 0; i < 2 && ok; i++) {
        size_t len = 0;
        unsigned char *der = encode_der(k, f[i].sel, f[i].structure, &len);

        if (der == NULL) {                 /* e.g. KEMs without HYBRID_KEM_ENCODERS */
            printf("skipped %s %s (no encoder)\n", alg, f[i].suffix);
        } else if (len > DECODE_MAX_INPUT) {
            printf("skipped %s %s (%zu bytes, over the input cap)\n", alg,
                   f[i].suffix, len);
        } else if (!decodes_to(der, len, k)) {
            printf("FAILED %s %s: does not decode to the same key\n", alg,
                   f[i].suffix);
            ERR_print_errors_fp(stdout);
            ok = 0;
        } else {
            snprintf(name, sizeof(name), "%s_%s.der", alg, f[i].suffix);
            ok = fuzz_write_seed(dir, name, der, len);
            wrote++;
        }
        OPENSSL_free(der);
        ERR_clear_error();
    }
    if (ok && wrote > 0)
        printf("generated %s\n", alg);
    EVP_PKEY_free(k);
    return ok;
}

/* Key-file seeds for every algorithm with an OID, every family. */
static int gen_seeds(const char *dir)
{
    size_t i;
    int ok = 1;

    ensure_init();
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        if (hybrid_sig_table[i].oid != NULL)
            ok &= gen_alg(dir, hybrid_sig_table[i].hybrid_name);
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if (hybrid_kem_table[i].oid != NULL)
            ok &= gen_alg(dir, hybrid_kem_table[i].hybrid_name);
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        if (composite_sig_table[i].oid != NULL)
            ok &= gen_alg(dir, composite_sig_table[i].name);
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        if (composite_kem_table[i].oid != NULL)
            ok &= gen_alg(dir, composite_kem_table[i].name);
#endif
    return ok;
}

int main(int argc, char **argv)
{
    int i;

    if (argc >= 3 && strcmp(argv[1], "-gen") == 0)
        return gen_seeds(argv[2]) ? 0 : 1;
    if (argc < 2) {
        fprintf(stderr,
                "usage: %s <file-or-dir> [more...]\n"
                "       %s -gen <dir>\n"
                "  runs each input through the hybrid decoder once under ASAN,\n"
                "  or writes an SPKI and a PKCS#8 seed per algorithm with an OID.\n"
                "  set OPENSSL_MODULES to the directory holding the hybrid\n"
                "  provider module\n",
                argv[0], argv[0]);
        /* An empty invocation still verifies provider load wiring. */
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
