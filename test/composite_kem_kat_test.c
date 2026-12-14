/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Composite KEM KAT interop test — the cross-implementation check against
 * reference test vectors in the layout of the test-vector appendix of
 * draft-ietf-lamps-pq-composite-kem: its own (lamps-wg/draft-composite-kem,
 * src/testvectors.json, distilled into test/composite_kem_kat.txt) and those
 * of composite FrodoKEM (test/composite_frodokem_kat.txt, see
 * regen_composite_frodokem_kat.py). The file is argv[1]; its "# draft:"
 * header names the revision. EVERY field the vectors ship is exercised, per
 * vector:
 *
 *   K1. `ek` imports as the raw public key.
 *   K2. `dk` imports as the raw private key, and its public key equals `ek`.
 *   K3. `dk_pkcs8` decodes to the same key: public equals `ek`, and the raw
 *       private export equals `dk` byte for byte. So does `dk_pkcs8_v2` (a
 *       version 2 OneAsymmetricKey that also carries `ek`), where the file has
 *       that column. A freshly generated key's PKCS#8 encodes its traditional
 *       component like `dk` does: the draft allows one encoding (an
 *       ECPrivateKey without `publicKey`).
 *   K4. Decapsulating `c` recovers `k`, with the `dk` key and with the
 *       `dk_pkcs8` key.
 *   K5. Encapsulating to `ek` gives a ciphertext that `dk` decapsulates to the
 *       same secret (encapsulation is randomized, so there is no byte-exact
 *       encapsulation KAT; this is the draft's test 1).
 *   K6. `x5c` decodes, carries `ek`, and its signature verifies under the
 *       global `cacert`; encapsulating to the certificate's key works as K5.
 *   K7. `cacert` decodes and its self-signature verifies (once, file-wide).
 *
 * The worked combiner examples in the same file are composite_kem_test's.
 *
 * A pass means the decoder, the raw key formats, the ML-KEM seed expansion, the
 * traditional-component decapsulation and the SHA3-256 combiner are all
 * byte-compatible with the reference across bytes this provider did not
 * produce — which self-consistent encaps/decaps cannot establish.
 *
 * The PQ half of a standardized row comes from a standardized-PQ provider
 * (ML-KEM, 3.5+ default), that of any other row from an experimental-PQ one
 * (FrodoKEM, oqsprovider): the first such row requires those, failing closed.
 * A row self-skips only when its role providers lack its PQ algorithm.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <openssl/err.h>
#include "composite_kem_prov.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */
#include "key_util.h"   /* hybrid_test_import_raw */

static int tests, passed, failed, skipped;

static unsigned char *hexdec(const char *h, size_t *outlen)
{
    size_t L = strlen(h), i;
    unsigned char *b;

    if (L % 2 != 0 || (b = OPENSSL_malloc(L / 2)) == NULL)
        return NULL;
    for (i = 0; i < L / 2; i++) {
        unsigned v;

        if (sscanf(h + 2 * i, "%2x", &v) != 1) {
            OPENSSL_free(b);
            return NULL;
        }
        b[i] = (unsigned char)v;
    }
    *outlen = L / 2;
    return b;
}

static const COMPOSITE_INFO *find_info(const char *name)
{
    size_t i;

    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        if (strcmp(composite_kem_table[i].name, name) == 0)
            return &composite_kem_table[i];
    return NULL;
}

/*
 * Column offsets of a composite_kem_kat.txt vector row: the name, then the
 * FIELDS of regen_composite_kem_kat.py in order. The file's "#! columns:"
 * header names them, and main() refuses a file whose header differs.
 */
enum {
    KAT_NAME, KAT_EK, KAT_DK, KAT_DK_PKCS8, KAT_X5C, KAT_C, KAT_K, KAT_COLS,
    KAT_DK_PKCS8_V2 = KAT_COLS,  /* optional, last: only some vectors have it */
    KAT_MAX_COLS
};
static const char *const kat_col_name[KAT_MAX_COLS] = {
    "name", "ek", "dk", "dk_pkcs8", "x5c", "c", "k", "dk_pkcs8_v2"
};
#define KAT_HEADER "#! columns:"
#define KAT_CACERT "cacert"
#define KAT_COMBINER "combiner"     /* composite_kem_test's rows */

/* One decoded KAT row: v[c]/len[c] hold column c (KAT_NAME is in name). */
#define KAT_FIELD(k, c) (k)->v[c], (k)->len[c]     /* buffer, length */
typedef struct {
    const char *name;
    unsigned char *v[KAT_MAX_COLS];   /* v[KAT_DK_PKCS8_V2] NULL if absent */
    size_t len[KAT_MAX_COLS];
} KAT;

/* The role providers a row's PQ half comes from. */
static unsigned pq_roles(const COMPOSITE_INFO *info)
{
    return info->tier == COMPOSITE_TIER_STANDARD ? HYBRID_TEST_STD
                                                 : HYBRID_TEST_EXP;
}

#define PROPQ HYBRID_TEST_PROPQ
#define EXPECT(cond, what)                                                 \
    do {                                                                   \
        if (!(cond)) {                                                     \
            printf("FAIL (%s)\n", what);                                   \
            ERR_print_errors_fp(stdout);                                   \
            ok = 0;                                                        \
            goto end;                                                      \
        }                                                                  \
    } while (0)

/* 1 iff `key`'s exported raw private key equals want[0..wantlen). */
static int priv_equals(EVP_PKEY *key, const unsigned char *want,
                       size_t wantlen)
{
    OSSL_PARAM *params = NULL;
    const OSSL_PARAM *p;
    const void *got;
    size_t gotlen = 0;
    int r = EVP_PKEY_todata(key, EVP_PKEY_KEYPAIR, &params) > 0
        && (p = OSSL_PARAM_locate_const(params,
                                        OSSL_PKEY_PARAM_PRIV_KEY)) != NULL
        && OSSL_PARAM_get_octet_string_ptr(p, &got, &gotlen) == 1
        && gotlen == wantlen && memcmp(got, want, wantlen) == 0;

    OSSL_PARAM_free(params);
    return r;
}

/* Decode a DER PrivateKeyInfo as `name` with the hybrid provider. */
static EVP_PKEY *decode_p8(OSSL_LIB_CTX *ctx, const char *name,
                           const unsigned char *der, size_t len)
{
    EVP_PKEY *key = NULL;
    OSSL_DECODER_CTX *dc = OSSL_DECODER_CTX_new_for_pkey(
        &key, "DER", "PrivateKeyInfo", name, EVP_PKEY_KEYPAIR, ctx, PROPQ);

    if (dc == NULL || !OSSL_DECODER_from_data(dc, &der, &len)) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    OSSL_DECODER_CTX_free(dc);
    return key;
}

/* Decode one whole DER certificate in `ctx`; NULL on error or trailing bytes. */
static X509 *decode_cert(OSSL_LIB_CTX *ctx, const unsigned char *der,
                         size_t len)
{
    const unsigned char *q = der;
    X509 *x = X509_new_ex(ctx, NULL);

    if (x == NULL || d2i_X509(&x, &q, (long)len) == NULL
            || q != der + len) {
        X509_free(x);
        return NULL;
    }
    return x;
}

/* 1 iff decapsulating ct with `key` gives want[0..wantlen). */
static int decaps_equals(OSSL_LIB_CTX *ctx, EVP_PKEY *key,
                         const unsigned char *ct, size_t ctlen,
                         const unsigned char *want, size_t wantlen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(ctx, key, PROPQ);
    unsigned char *ss = NULL;
    size_t sslen = 0;
    int r = c != NULL && EVP_PKEY_decapsulate_init(c, NULL) > 0
        && EVP_PKEY_decapsulate(c, NULL, &sslen, ct, ctlen) > 0
        && (ss = OPENSSL_malloc(sslen)) != NULL
        && EVP_PKEY_decapsulate(c, ss, &sslen, ct, ctlen) > 0
        && sslen == wantlen && memcmp(ss, want, wantlen) == 0;

    OPENSSL_clear_free(ss, sslen);
    EVP_PKEY_CTX_free(c);
    return r;
}

/* 1 iff a fresh encapsulation to `pub` decapsulates under `prv` to its secret. */
static int encaps_roundtrip(OSSL_LIB_CTX *ctx, EVP_PKEY *pub, EVP_PKEY *prv)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(ctx, pub, PROPQ);
    unsigned char *ct = NULL, *ss = NULL;
    size_t ctlen = 0, sslen = 0;
    int r = c != NULL && EVP_PKEY_encapsulate_init(c, NULL) > 0
        && EVP_PKEY_encapsulate(c, NULL, &ctlen, NULL, &sslen) > 0
        && (ct = OPENSSL_malloc(ctlen)) != NULL
        && (ss = OPENSSL_malloc(sslen)) != NULL
        && EVP_PKEY_encapsulate(c, ct, &ctlen, ss, &sslen) > 0
        && decaps_equals(ctx, prv, ct, ctlen, ss, sslen);

    OPENSSL_free(ct);
    OPENSSL_clear_free(ss, sslen);
    EVP_PKEY_CTX_free(c);
    return r;
}

static void check(OSSL_LIB_CTX *ctx, const KAT *k, X509 *cacert)
{
    const COMPOSITE_INFO *info = find_info(k->name);
    EVP_PKEY *pub = NULL, *prv = NULL, *p8 = NULL, *p8v2 = NULL, *capub;
    X509 *x = NULL;
    int ok = 1;

    tests++;
    printf("  %-22s all draft vector fields ... ", k->name);
    fflush(stdout);

    if (info == NULL) {
        printf("FAIL (KAT name not in composite-KEM table)\n");
        failed++;
        return;
    }
    if (!hybrid_test_roles_offer(ctx, pq_roles(info), info->pq_alg)) {
        printf("SKIP (%s unavailable)\n", info->pq_alg);
        skipped++; tests--;
        return;
    }
    /* K1-K3 */
    EXPECT((pub = hybrid_test_import_raw(ctx, k->name, OSSL_PKEY_PARAM_PUB_KEY,
                             EVP_PKEY_PUBLIC_KEY, KAT_FIELD(k, KAT_EK)))
           != NULL, "K1: ek import");
    EXPECT((prv = hybrid_test_import_raw(ctx, k->name, OSSL_PKEY_PARAM_PRIV_KEY,
                             EVP_PKEY_KEYPAIR, KAT_FIELD(k, KAT_DK))) != NULL,
           "K2: dk import");
    EXPECT(EVP_PKEY_eq(prv, pub) == 1, "K2: dk's public key != ek");
    EXPECT((p8 = decode_p8(ctx, k->name, KAT_FIELD(k, KAT_DK_PKCS8))) != NULL,
           "K3: dk_pkcs8 decode");
    EXPECT(EVP_PKEY_eq(p8, pub) == 1, "K3: dk_pkcs8 public key != ek");
    EXPECT(priv_equals(p8, KAT_FIELD(k, KAT_DK)), "K3: dk_pkcs8 private != dk");
    EXPECT(hybrid_test_fresh_priv_like(ctx, k->name, KAT_FIELD(k, KAT_DK),
                                       info->sizes->pq_priv),
           "K3: a generated key's traditional private key is not encoded "
           "like dk's");
    if (k->v[KAT_DK_PKCS8_V2] != NULL) {
        EXPECT((p8v2 = decode_p8(ctx, k->name,
                                 KAT_FIELD(k, KAT_DK_PKCS8_V2))) != NULL,
               "K3: dk_pkcs8_v2 decode");
        EXPECT(EVP_PKEY_eq(p8v2, pub) == 1, "K3: dk_pkcs8_v2 public key != ek");
        EXPECT(priv_equals(p8v2, KAT_FIELD(k, KAT_DK)),
               "K3: dk_pkcs8_v2 private != dk");
    }
    /* K4 */
    EXPECT(decaps_equals(ctx, prv, KAT_FIELD(k, KAT_C), KAT_FIELD(k, KAT_K)),
           "K4: decapsulating c with dk does not give k");
    EXPECT(decaps_equals(ctx, p8, KAT_FIELD(k, KAT_C), KAT_FIELD(k, KAT_K)),
           "K4: decapsulating c with dk_pkcs8 does not give k");
    /* K5 */
    EXPECT(encaps_roundtrip(ctx, pub, prv), "K5: encapsulate to ek");
    /* K6. Decode in the test's libctx, where the hybrid provider is loaded:
     * the certificate's key is ours, its CA signature the default provider's. */
    EXPECT((x = decode_cert(ctx, KAT_FIELD(k, KAT_X5C))) != NULL,
           "K6: x5c decode");
    EXPECT(EVP_PKEY_eq(X509_get0_pubkey(x), pub) == 1,
           "K6: x5c public key != ek");
    EXPECT((capub = X509_get0_pubkey(cacert)) != NULL
           && X509_verify(x, capub) == 1, "K6: x5c signature under cacert");
    EXPECT(encaps_roundtrip(ctx, X509_get0_pubkey(x), prv),
           "K6: encapsulate to x5c");
end:
    if (ok) {
        printf("PASS\n");
        passed++;
    } else {
        failed++;
    }
    ERR_clear_error();
    X509_free(x);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(prv);
    EVP_PKEY_free(p8);
    EVP_PKEY_free(p8v2);
}

/* K7: the global CA certificate is self-signed. Run before the first row. */
static int check_cacert(X509 *cacert)
{
    EVP_PKEY *capub = X509_get0_pubkey(cacert);
    int ok = 1;

    tests++;
    printf("  %-22s self-signature ... ", KAT_CACERT);
    fflush(stdout);
    EXPECT(capub != NULL && X509_verify(cacert, capub) == 1,
           "K7: cacert self-signature");
end:
    if (ok) {
        printf("PASS\n");
        passed++;
    } else {
        failed++;
    }
    ERR_clear_error();
    return ok;
}

int main(int argc, char **argv)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    const char *katfile = argc > 1 ? argv[1] : "composite_kem_kat.txt";
    const char *bad = NULL;
    X509 *cacert = NULL;
    FILE *f;
    char *line = NULL;
    size_t cap = 0;
    int have_header = 0, rows = 0, cacert_checked = 0, exp_loaded = 0;
    size_t ncols = 0;            /* columns the file's header names */
    ssize_t n;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL
            || hybrid_test_load(ctx, HYBRID_TEST_PROV) == NULL
            || hybrid_test_roles_require(ctx, HYBRID_TEST_STD | HYBRID_TEST_TRAD,
                                         "composite_kem_kat_test", NULL) == 0) {
        fprintf(stderr, "failed to load default/hybrid/role providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    ERR_clear_error();

    if ((f = fopen(katfile, "r")) == NULL) {
        fprintf(stderr, "cannot open KAT file: %s\n", katfile);
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    printf("composite KEM KAT interop vs reference vectors\n");
    printf("(K1-K7: ek, dk, dk_pkcs8, c -> k, encaps, x5c under cacert, "
           "cacert)\n");
    printf("=========================================================\n");
    while ((n = getline(&line, &cap, f)) > 0) {
        char *save, *t, *tok[KAT_MAX_COLS + 1] = { NULL };
        size_t c, nt = 0;
        int hex_ok;
        KAT k = { 0 };

        /* The vectors carry their own provenance: echo the draft revision from
         * the file's "# draft:" header rather than hard-coding it here. */
        if (strncmp(line, "# draft:", 8) == 0)
            printf(" vectors:%s", line + 8);
        if (strncmp(line, KAT_HEADER, strlen(KAT_HEADER)) == 0) {
            /* The column layout must be exactly the one this test indexes,
             * with or without the optional last column. */
            int same = 1;

            for (t = strtok_r(line + strlen(KAT_HEADER), " \t\r\n", &save);
                 t != NULL && nt < KAT_MAX_COLS;
                 t = strtok_r(NULL, " \t\r\n", &save))
                if (strcmp(t, kat_col_name[nt++]) != 0) {
                    same = 0;
                    break;
                }
            if (!same || nt < KAT_COLS || t != NULL) {
                bad = "column header differs from this test's layout";
                break;
            }
            ncols = nt;
            have_header = 1;
            continue;
        }
        if (line[0] == '#' || line[0] == '\n')
            continue;
        /* Collect one token more than a row has, to tell a long row apart. */
        for (t = strtok_r(line, " \t\r\n", &save);
             t != NULL && nt <= KAT_MAX_COLS;
             t = strtok_r(NULL, " \t\r\n", &save))
            tok[nt++] = t;
        if (nt == 0 || strcmp(tok[0], KAT_COMBINER) == 0)
            continue;
        if (strcmp(tok[0], KAT_CACERT) == 0) {
            unsigned char *der;
            size_t derlen = 0;

            if (nt != 2 || cacert != NULL
                    || (der = hexdec(tok[1], &derlen)) == NULL) {
                bad = "malformed or repeated cacert line";
                break;
            }
            cacert = decode_cert(ctx, der, derlen);
            OPENSSL_free(der);
            if (cacert == NULL) {
                bad = "cacert does not decode";
                break;
            }
            continue;
        }
        if (!have_header || nt != ncols || cacert == NULL) {
            bad = "malformed vector row, or header/cacert missing before it";
            break;
        }
        k.name = tok[KAT_NAME];
        for (c = KAT_NAME + 1; c < ncols; c++)
            if ((k.v[c] = hexdec(tok[c], &k.len[c])) == NULL)
                break;
        hex_ok = c == ncols;
        if (hex_ok) {
            const COMPOSITE_INFO *info = find_info(k.name);

            /* A row whose PQ half is experimental (composite FrodoKEM:
             * FrodoKEM from oqsprovider) needs the HYBRID_TEST_EXP_PEERS
             * providers. Load them at the first such row. If one does not
             * load (not built, not in OPENSSL_MODULES, or the variable names
             * none), the whole run fails: fail closed, no per-row skip. */
            if (info != NULL && pq_roles(info) == HYBRID_TEST_EXP
                    && !exp_loaded) {
                if (hybrid_test_roles_require(ctx, HYBRID_TEST_EXP,
                                              "composite_kem_kat_test",
                                              NULL) == 0) {
                    bad = "experimental-PQ role providers unavailable";
                    for (c = KAT_NAME + 1; c < ncols; c++)
                        OPENSSL_free(k.v[c]);
                    break;
                }
                exp_loaded = 1;
            }
            /* cacert's key is ML-DSA (3.5+): check it where the vectors run,
             * i.e. at the first row that is not skipped. */
            if (!cacert_checked && info != NULL
                    && hybrid_test_roles_offer(ctx, pq_roles(info),
                                               info->pq_alg)) {
                cacert_checked = 1;
                check_cacert(cacert);
            }
            check(ctx, &k, cacert);
            rows++;
        }
        for (c = KAT_NAME + 1; c < ncols; c++)
            OPENSSL_free(k.v[c]);
        if (!hex_ok) {
            bad = "bad hex in a vector row";
            break;
        }
    }
    /* A malformed vendored file is a broken test, not a failed vector:
     * stop at once rather than test a partial set. */
    if (bad == NULL && rows == 0)
        bad = "no vector rows";
    if (bad != NULL) {
        printf("  FAIL: %s: %s\n", katfile, bad);
        failed++;
        tests++;
    }
    X509_free(cacert);
    free(line);
    fclose(f);

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);

    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
