/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * X-Wing KEM KAT interop test (issue #110) — the real cross-implementation
 * check for the provider's first non-concatenation combiner. It DECAPSULATES
 * the reference ciphertexts from draft-connolly-cfrg-xwing-kem under the draft's
 * own decapsulation keys and asserts the 32-byte shared secret equals the
 * draft's — proving our strongly-binding combiner is byte-compatible with the
 * reference across the whole construction (ML-KEM-768 decapsulation, the X25519
 * shared secret, the slot split of the concatenated ciphertext, and the SHA3-256
 * combiner input order ss_M || ss_X || ct_X || pk_X || XWingLabel), since
 * decapsulation recomputes the secret from ciphertext bytes we did not produce.
 * Self-consistent encap/decap within one provider cannot establish that.
 *
 * Two vendored oracles feed this (both distilled from the draft, see their
 * regen scripts):
 *   - test/xwing_kat.txt       the upstream vectors verbatim (sk pk ct ss), a
 *                              pure mirror guarded buildlessly by
 *                              scripts/check-xwing-kat-drift.sh;
 *   - test/xwing_kat_keys.txt  the EXPANDED decapsulation key per vector
 *                              (ML-KEM-768 dk || X25519 scalar), derived offline
 *                              by test/regen_xwing_kat_keys.py.
 *
 * Because the expanded key is vendored, the test raw-imports it (no seed API)
 * and therefore runs wherever ML-KEM-768 resolves — oqsprovider on 3.0-3.4, the
 * default provider on 3.5+ — i.e. whenever X-Wing itself is available, not only
 * on 3.5+. Where the ML-KEM component imports a seed (3.5+, XWING_HAVE_SEED_API)
 * the test also uses sk as the draft defines it, the 32-byte decapsulation key:
 * imported as the provider's seed parameter it must derive the vector's pk and
 * the vendored expanded key (so xwing_kat_keys.txt cannot silently rot), and
 * check_seed / check_seed_handling test that parameter's import, export,
 * derandomized keygen and refusals.
 *
 * If ML-KEM-768 cannot be resolved at all (neither default-native nor
 * oqsprovider), X-Wing is unavailable and the whole suite SKIPs rather than
 * fails — mirroring the other cross-provider blocks.
 *
 * Scope: this file is ONLY the draft KAT — the published vectors and X-Wing's
 * seed form.
 * That is X-Wing-specific by nature (vectors exist only for the one standardized
 * X25519+ML-KEM-768 instantiation), so its constants hardcode those components;
 * see the note at the #defines. The generic property that every served KEM —
 * incl. the experimental X-Wing-style component pairs — simply round-trips in
 * this provider is already covered, table-driven, by hybrid_leakcheck_test
 * (keygen/encaps/decaps with shared-secret match over the whole inventory); it is
 * not duplicated here.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include "hybrid_prov.h"   /* HYBRID_XWING_SS_LEN + hybrid_kem_sizes[] cross-check */
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */

/*
 * The constants below hardcode X-Wing's exact components (ML-KEM-768 + X25519).
 * That is deliberate and confined to the KAT path: the reference vectors exist
 * ONLY for the draft's one standardized instantiation, and the key/ciphertext
 * byte layout is inherently component-specific. There is nothing to generalize
 * here: no other component pair has published vectors. The *component-agnostic*
 * side of X-Wing is tested separately by hybrid_leakcheck_test, which drives
 * every X-Wing-combiner row (incl. the experimental non-draft pairs) purely
 * through provider-reported sizes and hardcodes none of this.
 *
 * X-Wing component sizes (draft §4): ML-KEM-768 dk + X25519 scalar, slot 0 =
 * ML-KEM first in the hybrid private-key blob (matches HYBRID_KEM_LIST).
 */
#define MLKEM768_PRV   2400
#define X25519_PRV       32
#define XWING_PRV_BLOB (MLKEM768_PRV + X25519_PRV)
#define MLKEM768_CT    1088
/* X-Wing shared-secret length: HYBRID_XWING_SS_LEN from hybrid_prov.h (shared
 * with the combiner implementation), not re-defined here. */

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

#define ALG   "X-Wing"
#define PROPQ "provider=hybrid"

/* An X-Wing key from params (fromdata, KEYPAIR selection), or NULL. */
static EVP_PKEY *from_params(OSSL_LIB_CTX *ctx, const char *alg,
                             OSSL_PARAM *params)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, alg, PROPQ);
    EVP_PKEY *key = NULL;

    if (c == NULL || EVP_PKEY_fromdata_init(c) <= 0
            || EVP_PKEY_fromdata(c, &key, EVP_PKEY_KEYPAIR, params) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(c);
    return key;
}

/* An X-Wing key from one octet-string param `name`, or NULL. */
static EVP_PKEY *from_octets(OSSL_LIB_CTX *ctx, const char *name,
                             const unsigned char *v, size_t vlen)
{
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(name, (void *)v, vlen);
    p[1] = OSSL_PARAM_construct_end();
    return from_params(ctx, ALG, p);
}

/* 1 iff decapsulating ct under key gives exactly ss. */
static int decaps_is(OSSL_LIB_CTX *ctx, EVP_PKEY *key,
                     const unsigned char *ct, size_t ctlen,
                     const unsigned char *ss, size_t sslen)
{
    EVP_PKEY_CTX *dc = EVP_PKEY_CTX_new_from_pkey(ctx, key, PROPQ);
    unsigned char out[HYBRID_XWING_SS_LEN];
    size_t outlen = sizeof(out);
    int ok = dc != NULL
        && EVP_PKEY_decapsulate_init(dc, NULL) > 0
        && EVP_PKEY_decapsulate(dc, out, &outlen, ct, ctlen) > 0
        && outlen == sslen && memcmp(out, ss, sslen) == 0;

    OPENSSL_cleanse(out, sizeof(out));
    EVP_PKEY_CTX_free(dc);
    return ok;
}

#ifdef XWING_HAVE_SEED_API
/* Free an exported param array, wiping every payload first (it holds the seed
 * and the private key; OSSL_PARAM_clear_free is not in 3.5). */
static void params_free_wiped(OSSL_PARAM *params)
{
    OSSL_PARAM *p;

    for (p = params; p != NULL && p->key != NULL; p++)
        if (p->data != NULL)
            OPENSSL_cleanse(p->data, p->data_size);
    OSSL_PARAM_free(params);
}

/* 1 iff the key's export (EVP_PKEY_todata) carries `name` = want exactly. */
static int exports(const EVP_PKEY *key, const char *name,
                   const unsigned char *want, size_t wantlen)
{
    OSSL_PARAM *params = NULL;
    const OSSL_PARAM *p;
    const void *v = NULL;
    size_t vlen = 0;
    int ok = EVP_PKEY_todata(key, EVP_PKEY_KEYPAIR, &params) > 0
        && (p = OSSL_PARAM_locate_const(params, name)) != NULL
        && OSSL_PARAM_get_octet_string_ptr(p, &v, &vlen) > 0
        && vlen == wantlen && memcmp(v, want, wantlen) == 0;

    params_free_wiped(params);
    return ok;
}

/* 1 iff get_params reports the key's seed as exactly want. */
static int reports_seed(const EVP_PKEY *key, const unsigned char *want)
{
    unsigned char got[HYBRID_XWING_SEED_LEN];
    size_t len = 0;
    int ok = EVP_PKEY_get_octet_string_param(key, HYBRID_PKEY_PARAM_SEED, got,
                                             sizeof(got), &len) > 0
        && len == sizeof(got) && memcmp(got, want, sizeof(got)) == 0;

    OPENSSL_cleanse(got, sizeof(got));
    return ok;
}

/* An X-Wing-family key generated with the seed param (derandomized keygen), or
 * NULL when generation or the param is refused. */
static EVP_PKEY *keygen_seeded(OSSL_LIB_CTX *ctx, const char *alg,
                               const unsigned char *seed, size_t seedlen)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, alg, PROPQ);
    EVP_PKEY *key = NULL;
    OSSL_PARAM p[2];

    p[0] = OSSL_PARAM_construct_octet_string(HYBRID_PKEY_PARAM_SEED,
                                             (void *)seed, seedlen);
    p[1] = OSSL_PARAM_construct_end();
    if (c == NULL || EVP_PKEY_keygen_init(c) <= 0
            || EVP_PKEY_CTX_set_params(c, p) <= 0
            || EVP_PKEY_generate(c, &key) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(c);
    return key;
}

/*
 * The draft's own decapsulation key, used as the draft defines it (3.5+, where
 * the ML-KEM component imports a seed):
 *   S1. sk imports as the seed; the derived encapsulation key is the vector's
 *       pk byte for byte, the derived expanded key is the one vendored in
 *       xwing_kat_keys.txt (derived independently, by regen_xwing_kat_keys.py),
 *       export and get_params return sk, and c decapsulates to ss.
 *   S2. keygen from sk (GenerateKeyPairDerand) gives the same pk.
 *   S3. sk with the matching expanded and public keys imports; with either one
 *       altered in its last byte, the import is refused.
 * Returns NULL on success, else what failed.
 */
static const char *check_seed(OSSL_LIB_CTX *ctx,
                              const unsigned char *sk, size_t sklen,
                              const unsigned char *pk, size_t pklen,
                              unsigned char *blob, size_t bloblen,
                              const unsigned char *ct, size_t ctlen,
                              const unsigned char *ss, size_t sslen)
{
    EVP_PKEY *key = NULL, *gen = NULL, *k3 = NULL;
    unsigned char *pkx = NULL;
    OSSL_PARAM p[4];
    const char *bad = NULL;

    key = from_octets(ctx, HYBRID_PKEY_PARAM_SEED, sk, sklen);
    if (key == NULL)
        bad = "S1: import sk as the seed";
    else if (!exports(key, OSSL_PKEY_PARAM_PUB_KEY, pk, pklen))
        bad = "S1: pk derived from sk differs from the vector";
    else if (!exports(key, OSSL_PKEY_PARAM_PRIV_KEY, blob, bloblen))
        bad = "S1: expanded key derived from sk differs from "
              "xwing_kat_keys.txt";
    else if (!exports(key, HYBRID_PKEY_PARAM_SEED, sk, sklen))
        bad = "S1: export does not return sk";
    else if (!reports_seed(key, sk))
        bad = "S1: get_params does not return sk";
    else if (!decaps_is(ctx, key, ct, ctlen, ss, sslen))
        bad = "S1: decapsulating c under sk does not give ss";
    else if ((gen = keygen_seeded(ctx, ALG, sk, sklen)) == NULL
             || !exports(gen, OSSL_PKEY_PARAM_PUB_KEY, pk, pklen))
        bad = "S2: keygen from sk does not give pk";
    if (bad != NULL)
        goto end;

    p[0] = OSSL_PARAM_construct_octet_string(HYBRID_PKEY_PARAM_SEED,
                                             (void *)sk, sklen);
    p[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                             blob, bloblen);
    p[2] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                             (void *)pk, pklen);
    p[3] = OSSL_PARAM_construct_end();
    if ((k3 = from_params(ctx, ALG, p)) == NULL || EVP_PKEY_eq(k3, key) != 1) {
        bad = "S3: sk with its own expanded and public keys";
        goto end;
    }
    EVP_PKEY_free(k3);
    blob[bloblen - 1] ^= 1;
    k3 = from_params(ctx, ALG, p);
    blob[bloblen - 1] ^= 1;
    if (k3 != NULL) {
        bad = "S3: sk with another expanded key was accepted";
        goto end;
    }
    if ((pkx = OPENSSL_memdup(pk, pklen)) == NULL) {
        bad = "S3: setup";
        goto end;
    }
    pkx[pklen - 1] ^= 1;
    p[2] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                             pkx, pklen);
    if ((k3 = from_params(ctx, ALG, p)) != NULL)
        bad = "S3: sk with another public key was accepted";
end:
    ERR_clear_error();          /* the refusals above raise, by design */
    OPENSSL_free(pkx);
    EVP_PKEY_free(k3);
    EVP_PKEY_free(gen);
    EVP_PKEY_free(key);
    return bad;
}
#endif /* XWING_HAVE_SEED_API */

static void check(OSSL_LIB_CTX *ctx, const char *skh, const char *pkh,
                  const char *cth, const char *ssh, const char *blobh)
{
    unsigned char *sk = NULL, *pk = NULL, *ct = NULL, *ss = NULL, *blob = NULL;
    size_t sklen = 0, pklen = 0, ctlen = 0, sslen = 0, bloblen = 0;
    EVP_PKEY *key = NULL;
#ifdef XWING_HAVE_SEED_API
    const char *bad;
#endif

    tests++;
    printf("X-Wing vector ... ");

    sk = hexdec(skh, &sklen);
    pk = hexdec(pkh, &pklen);
    ct = hexdec(cth, &ctlen);
    ss = hexdec(ssh, &sslen);
    blob = blobh != NULL ? hexdec(blobh, &bloblen) : NULL;
    if (sk == NULL || pk == NULL || ct == NULL || ss == NULL || blob == NULL
            || sklen != HYBRID_XWING_SEED_LEN || sslen != HYBRID_XWING_SS_LEN
            || ctlen != MLKEM768_CT + X25519_PRV || bloblen != XWING_PRV_BLOB) {
        printf("FAIL (bad vector or missing expanded key — "
               "regenerate test/xwing_kat_keys.txt)\n");
        failed++;
        goto done;
    }

    /* The draft's decapsulation key in its expanded form: the hybrid X-Wing
     * private key, slot order [ML-KEM dk | X25519 scalar]. Raw import, so no
     * seed API: this runs wherever X-Wing does. */
    if ((key = from_octets(ctx, OSSL_PKEY_PARAM_PRIV_KEY, blob, bloblen)) == NULL) {
        printf("FAIL (import X-Wing key)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto done;
    }
    if (!decaps_is(ctx, key, ct, ctlen, ss, sslen)) {
        printf("FAIL (decapsulate: shared secret differs from the vector)\n");
        ERR_print_errors_fp(stdout);
        failed++;
        goto done;
    }

#ifdef XWING_HAVE_SEED_API
    if ((bad = check_seed(ctx, sk, sklen, pk, pklen, blob, bloblen,
                          ct, ctlen, ss, sslen)) != NULL) {
        printf("FAIL (%s)\n", bad);
        failed++;
        goto done;
    }
#endif

    /*
     * Also import the reference public (encapsulation) key and confirm the
     * combiner-aware size query: X-Wing reports a 32-byte shared secret (not the
     * 64-byte component concatenation) and the 1120-byte ciphertext. This
     * exercises the public-key import path and the reported sizes using bytes
     * from the draft, not ones we produced.
     */
    {
        EVP_PKEY_CTX *pfc = EVP_PKEY_CTX_new_from_name(ctx, ALG, PROPQ);
        EVP_PKEY *pub = NULL;
        EVP_PKEY_CTX *ec = NULL;
        OSSL_PARAM pp[2];
        size_t qct = 0, qss = 0;
        int ok;

        pp[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                  pk, pklen);
        pp[1] = OSSL_PARAM_construct_end();
        ok = pfc != NULL
             && EVP_PKEY_fromdata_init(pfc) > 0
             && EVP_PKEY_fromdata(pfc, &pub, EVP_PKEY_PUBLIC_KEY, pp) > 0
             && (ec = EVP_PKEY_CTX_new_from_pkey(ctx, pub, PROPQ)) != NULL
             && EVP_PKEY_encapsulate_init(ec, NULL) > 0
             && EVP_PKEY_encapsulate(ec, NULL, &qct, NULL, &qss) > 0
             && qct == ctlen && qss == HYBRID_XWING_SS_LEN;
        EVP_PKEY_CTX_free(ec);
        EVP_PKEY_free(pub);
        EVP_PKEY_CTX_free(pfc);
        if (!ok) {
            printf("FAIL (public-key import / size query)\n");
            ERR_print_errors_fp(stdout);
            failed++;
            goto done;
        }
    }

    printf("PASS\n");
    passed++;

done:
    OPENSSL_free(sk);
    OPENSSL_free(pk);
    OPENSSL_free(ct);
    OPENSSL_free(ss);
    OPENSSL_clear_free(blob, bloblen);
    EVP_PKEY_free(key);
}

#ifdef XWING_HAVE_SEED_API
/*
 * Seed handling beyond the vectors (once, 3.5+):
 *   N1. a seed of 31 or 33 bytes is refused, at import and at keygen;
 *   N2. a seed is refused by an X-Wing-style row (same combiner, no seed form),
 *       at import and at keygen;
 *   N3. a random keygen is seed-based (GenerateKeyPair): the key reports its
 *       seed, and that seed re-imports to an equal key;
 *   N4. the exported seed and keys re-import to an equal key.
 */
static void check_seed_handling(OSSL_LIB_CTX *ctx)
{
    static const char *const unseeded = "xwing_x25519_mlkem1024";
    unsigned char seed[HYBRID_XWING_SEED_LEN + 1] = { 0 }, got[sizeof(seed)];
    EVP_PKEY_CTX *c = NULL;
    EVP_PKEY *k = NULL, *k2 = NULL;
    OSSL_PARAM *params = NULL;
    size_t len = 0;
    const char *bad = NULL;

    tests++;
    printf("X-Wing seed handling ... ");
    if ((k = from_octets(ctx, HYBRID_PKEY_PARAM_SEED, seed,
                         HYBRID_XWING_SEED_LEN - 1)) != NULL
            || (k = from_octets(ctx, HYBRID_PKEY_PARAM_SEED, seed,
                                HYBRID_XWING_SEED_LEN + 1)) != NULL
            || (k = keygen_seeded(ctx, ALG, seed,
                                  HYBRID_XWING_SEED_LEN - 1)) != NULL
            || (k = keygen_seeded(ctx, ALG, seed,
                                  HYBRID_XWING_SEED_LEN + 1)) != NULL) {
        bad = "N1: a seed of the wrong length was accepted";
        goto end;
    }
    {
        OSSL_PARAM p[2];

        p[0] = OSSL_PARAM_construct_octet_string(HYBRID_PKEY_PARAM_SEED, seed,
                                                 HYBRID_XWING_SEED_LEN);
        p[1] = OSSL_PARAM_construct_end();
        if ((k = from_params(ctx, unseeded, p)) != NULL
                || (k = keygen_seeded(ctx, unseeded, seed,
                                      HYBRID_XWING_SEED_LEN)) != NULL) {
            bad = "N2: a row without a seed form accepted a seed";
            goto end;
        }
    }

    c = EVP_PKEY_CTX_new_from_name(ctx, ALG, PROPQ);
    if (c == NULL || EVP_PKEY_keygen_init(c) <= 0
            || EVP_PKEY_generate(c, &k) <= 0
            || EVP_PKEY_get_octet_string_param(k, HYBRID_PKEY_PARAM_SEED, got,
                                               sizeof(got), &len) <= 0
            || len != HYBRID_XWING_SEED_LEN
            || (k2 = from_octets(ctx, HYBRID_PKEY_PARAM_SEED, got, len)) == NULL
            || EVP_PKEY_eq(k, k2) != 1) {
        bad = "N3: a generated key is not its seed's key";
        goto end;
    }
    EVP_PKEY_free(k2);
    k2 = NULL;
    if (EVP_PKEY_todata(k, EVP_PKEY_KEYPAIR, &params) <= 0
            || (k2 = from_params(ctx, ALG, params)) == NULL
            || EVP_PKEY_eq(k, k2) != 1)
        bad = "N4: export does not re-import";
end:
    ERR_clear_error();          /* the refusals above raise, by design */
    OPENSSL_cleanse(got, sizeof(got));
    params_free_wiped(params);
    EVP_PKEY_free(k2);
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    if (bad == NULL) {
        printf("PASS\n");
        passed++;
    } else {
        printf("FAIL (%s)\n", bad);
        failed++;
    }
}
#endif /* XWING_HAVE_SEED_API */

/* Can X-Wing resolve its ML-KEM-768 component here? Probe with a keygen through
 * the hybrid provider: success proves both halves resolve (default-native or
 * oqsprovider). If not, X-Wing is unavailable and the KAT SKIPs. */
static int xwing_available(OSSL_LIB_CTX *ctx)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, ALG, PROPQ);
    EVP_PKEY *k = NULL;
    int ok = c != NULL
             && EVP_PKEY_keygen_init(c) > 0
             && EVP_PKEY_generate(c, &k) > 0;

    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return ok;
}

/* Load the expanded-key oracle: fill sks[i]/blobs[i] with the hex columns of
 * test/xwing_kat_keys.txt. Returns the number of rows, or -1 on open error. */
static int load_keys(const char *path, char **sks, char **blobs, int max)
{
    FILE *f = fopen(path, "r");
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    int i = 0;

    if (f == NULL)
        return -1;
    while (i < max && (n = getline(&line, &cap, f)) > 0) {
        char *save, *skh, *blobh;

        if (line[0] == '#' || line[0] == '\n')
            continue;
        skh = strtok_r(line, " \t\r\n", &save);
        blobh = strtok_r(NULL, " \t\r\n", &save);
        if (skh != NULL && blobh != NULL) {
            sks[i] = OPENSSL_strdup(skh);
            blobs[i] = OPENSSL_strdup(blobh);
            i++;
        }
    }
    free(line);
    fclose(f);
    return i;
}

/* Expanded private blob for the vector whose seed is skh, or NULL if absent. */
static const char *blob_for(const char *skh, char **sks, char **blobs, int nkeys)
{
    for (int i = 0; i < nkeys; i++)
        if (strcmp(skh, sks[i]) == 0)
            return blobs[i];
    return NULL;
}

#define MAX_VECTORS 64

int main(int argc, char **argv)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    const char *katfile = argc > 1 ? argv[1] : "xwing_kat.txt";
    const char *keyfile = argc > 2 ? argv[2] : "xwing_kat_keys.txt";
    char *sks[MAX_VECTORS], *blobs[MAX_VECTORS];
    int nkeys, i;
    FILE *f;
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load(ctx, "default") == NULL
            || hybrid_test_load(ctx, "hybrid") == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    /* oqsprovider supplies ML-KEM-768 below 3.5 only. From 3.5 the default
     * provider's ML-KEM serves (and imports seeds); a co-loaded oqsprovider
     * could win the unpinned component fetch and leave keys seedless, so it is
     * not loaded there. */
#ifndef XWING_HAVE_SEED_API
    hybrid_test_load(ctx, "oqsprovider");
    ERR_clear_error();
#endif

    printf("X-Wing KAT interop vs draft-connolly-cfrg-xwing-kem-11 reference vectors\n");
    printf("======================================================================\n");

    /* If X-Wing's ML-KEM-768 half cannot be resolved, the algorithm is simply
     * not available here — skip, do not fail. */
    if (!xwing_available(ctx)) {
        printf("SKIP (X-Wing unavailable: no ML-KEM-768 from default or oqsprovider)\n");
        hybrid_test_libctx_free(ctx);
        return 0;
    }

    /* The reconstruction #defines above must be compile-time constants, so they
     * can't be read from the central size table directly — but they must not
     * silently diverge from it. Tie them together: the authoritative X-Wing
     * component sizes are hybrid_kem_sizes[xwing], which hybrid_sizes_test
     * re-derives from live keygens. If they disagree, one side changed without
     * the other. */
    {
        const HYBRID_SIZES *xw = &hybrid_kem_sizes[HYBRID_KEM_IDX_xwing];

        if (MLKEM768_PRV != xw->comp[1].prv || MLKEM768_CT != xw->comp[1].ct
                || X25519_PRV != xw->comp[0].prv) {
            fprintf(stderr, "KAT size constants disagree with "
                            "hybrid_kem_sizes[xwing] — update them together\n");
            hybrid_test_libctx_free(ctx);
            return 1;
        }
    }

    nkeys = load_keys(keyfile, sks, blobs, MAX_VECTORS);
    if (nkeys < 0) {
        fprintf(stderr, "cannot open expanded-key oracle: %s\n", keyfile);
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    if ((f = fopen(katfile, "r")) == NULL) {
        fprintf(stderr, "cannot open KAT file: %s\n", katfile);
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    while ((n = getline(&line, &cap, f)) > 0) {
        char *save, *skh, *pkh, *cth, *ssh;

        if (line[0] == '#' || line[0] == '\n')
            continue;
        skh = strtok_r(line, " \t\r\n", &save);
        pkh = strtok_r(NULL, " \t\r\n", &save);
        cth = strtok_r(NULL, " \t\r\n", &save);
        ssh = strtok_r(NULL, " \t\r\n", &save);
        if (skh && pkh && cth && ssh)
            check(ctx, skh, pkh, cth, ssh, blob_for(skh, sks, blobs, nkeys));
    }
    free(line);
    fclose(f);
#ifdef XWING_HAVE_SEED_API
    check_seed_handling(ctx);
#endif

    for (i = 0; i < nkeys; i++) {
        OPENSSL_free(sks[i]);
        OPENSSL_free(blobs[i]);
    }

    printf("\nResults: %d/%d passed, %d failed, %d skipped\n",
           passed, tests, failed, skipped);

    hybrid_test_libctx_free(ctx);
    return failed == 0 ? 0 : 1;
}
