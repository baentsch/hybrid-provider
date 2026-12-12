/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * xwing_peer: one X-Wing implementation behind a raw-bytes command line, so
 * test/xwing_interop.sh can cross two implementations that cannot share a
 * process (BoringSSL and OpenSSL define the same symbols). Built twice:
 *
 *   - default: this provider, through the public EVP API (OpenSSL 3.5+);
 *   - -DXWING_PEER_BORINGSSL: BoringSSL's <openssl/xwing.h>
 *     (test/setup_boringssl_interop.sh builds it).
 *
 * Keys and data are the draft's raw encodings (draft-connolly-cfrg-xwing-kem
 * §5.1), in hex. The private key is the 32-byte seed sk in both
 * implementations, so no conversion sits between them:
 *
 *   xwing_peer pk    <sk>          -> pk
 *   xwing_peer encap <pk> [eseed]  -> ct, then ss (one per line); with eseed,
 *                                     the derandomized EncapsulateDerand
 *   xwing_peer decap <sk> <ct>     -> ss
 *
 * Exit status: 0 done; 1 the implementation refused the operation (a
 * result, e.g. for a low-order ct_X); 2 bad usage or setup (never a result).
 * Each backend checks lengths itself: this file knows no X-Wing size.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PEER_OK      0
#define PEER_REFUSED 1
#define PEER_ERROR   2

/* Generous bound on any input (pk is 1216 bytes). */
#define PEER_MAX_IN 4096

#ifdef XWING_PEER_BORINGSSL
/* --- BoringSSL backend --- */
# include <openssl/bytestring.h>
# include <openssl/mem.h>
# include <openssl/xwing.h>

# define PEER_NAME "boringssl"

static int load_sk(struct XWING_private_key *k, const unsigned char *sk,
                   size_t sklen)
{
    CBS cbs;

    CBS_init(&cbs, sk, sklen);
    return XWING_parse_private_key(k, &cbs);
}

static int be_init(void)
{
    return 1;
}

static void be_done(void)
{
}

static int be_pk(const unsigned char *sk, size_t sklen,
                 unsigned char **pk, size_t *pklen)
{
    struct XWING_private_key k;
    int r = PEER_REFUSED;

    *pklen = XWING_PUBLIC_KEY_BYTES;
    if (load_sk(&k, sk, sklen)
            && (*pk = OPENSSL_malloc(*pklen)) != NULL
            && XWING_public_from_private(*pk, &k))
        r = PEER_OK;
    OPENSSL_cleanse(&k, sizeof(k));
    return r;
}

static int be_encap(const unsigned char *pk, size_t pklen,
                    const unsigned char *eseed, size_t eslen,
                    unsigned char **ct, size_t *ctlen,
                    unsigned char **ss, size_t *sslen)
{
    if (pklen != XWING_PUBLIC_KEY_BYTES || (eseed != NULL && eslen != 64))
        return PEER_REFUSED;
    *ctlen = XWING_CIPHERTEXT_BYTES;
    *sslen = XWING_SHARED_SECRET_BYTES;
    if ((*ct = OPENSSL_malloc(*ctlen)) == NULL
            || (*ss = OPENSSL_malloc(*sslen)) == NULL)
        return PEER_ERROR;
    return (eseed != NULL
            ? XWING_encap_external_entropy(*ct, *ss, pk, eseed)
            : XWING_encap(*ct, *ss, pk)) ? PEER_OK : PEER_REFUSED;
}

static int be_decap(const unsigned char *sk, size_t sklen,
                    const unsigned char *ct, size_t ctlen,
                    unsigned char **ss, size_t *sslen)
{
    struct XWING_private_key k;
    int r = PEER_REFUSED;

    *sslen = XWING_SHARED_SECRET_BYTES;
    if (!load_sk(&k, sk, sklen) || ctlen != XWING_CIPHERTEXT_BYTES)
        r = PEER_REFUSED;
    else if ((*ss = OPENSSL_malloc(*sslen)) == NULL)
        r = PEER_ERROR;
    else if (XWING_decap(*ss, ct, &k))
        r = PEER_OK;
    OPENSSL_cleanse(&k, sizeof(k));
    return r;
}

#else
/* --- hybrid provider backend (EVP) --- */
# include <openssl/evp.h>
# include <openssl/core_names.h>
# include <openssl/params.h>
# include <openssl/provider.h>
# include <openssl/err.h>
# include "hybrid_prov.h"   /* HYBRID_XWING_NAME, HYBRID_PKEY_PARAM_SEED */
# include "prov_util.h"     /* hybrid_test_load*, hybrid_test_libctx_free */

# define PEER_NAME "hybrid-provider"

static OSSL_LIB_CTX *ctx;

static int be_init(void)
{
    const char *mods = getenv("OPENSSL_MODULES");

    if ((ctx = OSSL_LIB_CTX_new()) == NULL)
        return 0;
    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    return hybrid_test_load_platform(ctx) != NULL
        && hybrid_test_load(ctx, HYBRID_TEST_PROV) != NULL;
}

static void be_done(void)
{
    hybrid_test_libctx_free(ctx);
}

/* A key from one octet-string param, or NULL. */
static EVP_PKEY *key_from(const char *name, const unsigned char *v,
                          size_t vlen, int selection)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, HYBRID_XWING_NAME,
                                                 HYBRID_TEST_PROPQ);
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(name, (void *)v, vlen);
    p[1] = OSSL_PARAM_construct_end();
    if (c != NULL && EVP_PKEY_fromdata_init(c) > 0)
        EVP_PKEY_fromdata(c, &k, selection, p);
    EVP_PKEY_CTX_free(c);
    return k;
}

static int be_pk(const unsigned char *sk, size_t sklen,
                 unsigned char **pk, size_t *pklen)
{
    EVP_PKEY *k = key_from(HYBRID_PKEY_PARAM_SEED, sk, sklen,
                           EVP_PKEY_KEYPAIR);
    int r = PEER_REFUSED;

    if (k != NULL
            && EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY,
                                               NULL, 0, pklen) > 0
            && (*pk = OPENSSL_malloc(*pklen)) != NULL
            && EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY,
                                               *pk, *pklen, pklen) > 0)
        r = PEER_OK;
    EVP_PKEY_free(k);
    return r;
}

static int be_encap(const unsigned char *pk, size_t pklen,
                    const unsigned char *eseed, size_t eslen,
                    unsigned char **ct, size_t *ctlen,
                    unsigned char **ss, size_t *sslen)
{
    EVP_PKEY *k = key_from(OSSL_PKEY_PARAM_PUB_KEY, pk, pklen,
                           EVP_PKEY_PUBLIC_KEY);
    EVP_PKEY_CTX *c = NULL;
    OSSL_PARAM p[2];
    int r = PEER_REFUSED;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME,
                                             (void *)eseed, eslen);
    p[1] = OSSL_PARAM_construct_end();
    if (k != NULL
            && (c = EVP_PKEY_CTX_new_from_pkey(ctx, k,
                                               HYBRID_TEST_PROPQ)) != NULL
            && EVP_PKEY_encapsulate_init(c, eseed != NULL ? p : NULL) > 0
            && EVP_PKEY_encapsulate(c, NULL, ctlen, NULL, sslen) > 0
            && (*ct = OPENSSL_malloc(*ctlen)) != NULL
            && (*ss = OPENSSL_malloc(*sslen)) != NULL
            && EVP_PKEY_encapsulate(c, *ct, ctlen, *ss, sslen) > 0)
        r = PEER_OK;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);
    return r;
}

static int be_decap(const unsigned char *sk, size_t sklen,
                    const unsigned char *ct, size_t ctlen,
                    unsigned char **ss, size_t *sslen)
{
    EVP_PKEY *k = key_from(HYBRID_PKEY_PARAM_SEED, sk, sklen,
                           EVP_PKEY_KEYPAIR);
    EVP_PKEY_CTX *c = NULL;
    int r = PEER_REFUSED;

    if (k != NULL
            && (c = EVP_PKEY_CTX_new_from_pkey(ctx, k,
                                               HYBRID_TEST_PROPQ)) != NULL
            && EVP_PKEY_decapsulate_init(c, NULL) > 0
            && EVP_PKEY_decapsulate(c, NULL, sslen, ct, ctlen) > 0
            && (*ss = OPENSSL_malloc(*sslen)) != NULL
            && EVP_PKEY_decapsulate(c, *ss, sslen, ct, ctlen) > 0)
        r = PEER_OK;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(k);
    return r;
}
#endif

/* --- shared command line --- */

/* Decode hex `h` into a new buffer; 0 on a bad digit, odd or oversize length. */
static int unhex(const char *h, unsigned char **out, size_t *outlen)
{
    size_t n = strlen(h), i;
    unsigned v;

    if (n % 2 != 0 || n / 2 > PEER_MAX_IN
            || (*out = OPENSSL_malloc(n / 2 + 1)) == NULL)
        return 0;
    for (i = 0; i < n / 2; i++) {
        if (sscanf(h + 2 * i, "%2x", &v) != 1)
            return 0;
        (*out)[i] = (unsigned char)v;
    }
    *outlen = n / 2;
    return 1;
}

static void puthex(const unsigned char *b, size_t n)
{
    while (n-- > 0)
        printf("%02x", *b++);
    printf("\n");
}

int main(int argc, char **argv)
{
    unsigned char *a = NULL, *b = NULL, *o1 = NULL, *o2 = NULL;
    size_t alen = 0, blen = 0, o1len = 0, o2len = 0;
    const char *op = argc > 1 ? argv[1] : "";
    int r = PEER_ERROR;

    if (argc >= 3 && !unhex(argv[2], &a, &alen))
        goto usage;
    if (argc >= 4 && !unhex(argv[3], &b, &blen))
        goto usage;
    if (strcmp(op, "name") == 0 && argc == 2) {
        printf("%s\n", PEER_NAME);
        return PEER_OK;
    }
    if (!be_init()) {
        fprintf(stderr, "%s: backend init failed\n", PEER_NAME);
        goto end;
    }
    if (strcmp(op, "pk") == 0 && argc == 3) {
        if ((r = be_pk(a, alen, &o1, &o1len)) == PEER_OK)
            puthex(o1, o1len);
    } else if (strcmp(op, "encap") == 0 && (argc == 3 || argc == 4)) {
        if ((r = be_encap(a, alen, b, blen, &o1, &o1len, &o2, &o2len))
                == PEER_OK) {
            puthex(o1, o1len);
            puthex(o2, o2len);
        }
    } else if (strcmp(op, "decap") == 0 && argc == 4) {
        if ((r = be_decap(a, alen, b, blen, &o1, &o1len)) == PEER_OK)
            puthex(o1, o1len);
    } else {
        be_done();
        goto usage;
    }
    be_done();
    goto end;
usage:
    fprintf(stderr, "usage: %s name | pk <sk> | encap <pk> [eseed]"
            " | decap <sk> <ct>   (hex)\n", argv[0]);
    r = PEER_ERROR;
end:
    /* An input may be sk, an output ss: wipe all (both libraries name the
     * allocator alike). */
    OPENSSL_clear_free(o1, o1len);
    OPENSSL_clear_free(o2, o2len);
    OPENSSL_clear_free(a, alen);
    OPENSSL_clear_free(b, blen);
    return r;
}
