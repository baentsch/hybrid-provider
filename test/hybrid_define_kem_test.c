/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * "define-kem" cnf parsing + advertise/round-trip test (issue #112).
 *
 * A failed declaration is dropped (HYBRID_LOG), the provider still loads, and
 * the built-in hybrids stay advertised. Collision against this provider's
 * tables is case-insensitive. Optional algN-group lets an EC component
 * key-generate. When component-providers is set, the name and component checks
 * run in that private context. When and how the component sizes are found is
 * tested in hybrid_define_first_use_test.c.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <openssl/provider.h>
#include <openssl/core_dispatch.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include "hybrid_prov.h"
#include "prov_util.h"   /* HYBRID_TEST_PLATFORM, hybrid_test_load, hybrid_test_modules_dir */
#include "key_util.h"    /* keygen/import/KEM helpers */
#include "log_util.h"    /* hybrid_test_log_start, hybrid_test_log_stop */
#include "tmp_util.h"    /* hybrid_test_tmpfile, HYBRID_TEST_PATH_MAX */

static int tests, passed, failed, skipped;
#define OK(cond, ...) do { tests++; if (cond) { passed++; } \
    else { failed++; printf("  FAIL: "); printf(__VA_ARGS__); printf("\n"); \
           ERR_print_errors_fp(stdout); } ERR_clear_error(); } while (0)

static int kem_fetchable(OSSL_LIB_CTX *libctx, const char *algname)
{
    EVP_KEM *kem;
    int ok;

    ERR_set_mark();
    kem = EVP_KEM_fetch(libctx, algname, "provider=hybrid");
    ok = kem != NULL;
    EVP_KEM_free(kem);
    ERR_pop_to_mark();
    return ok;
}

/* How many hybrid keymgmt rows advertise `name` (case-insensitive). */
static int kem_row_count_ci(OSSL_PROVIDER *prov, const char *name)
{
    const OSSL_ALGORITHM *a;
    int n = 0, nc = 0;
    size_t nlen = strlen(name);

    a = OSSL_PROVIDER_query_operation(prov, OSSL_OP_KEYMGMT, &nc);
    for (; a != NULL && a->algorithm_names != NULL; a++) {
        const char *s = a->algorithm_names;

        for (;;) {
            const char *e = strchr(s, ':');
            size_t len = e != NULL ? (size_t)(e - s) : strlen(s);

            if (len == nlen && OPENSSL_strncasecmp(s, name, len) == 0)
                n++;
            if (e == NULL)
                break;
            s = e + 1;
        }
    }
    return n;
}

static int kem_pubkey_len(OSSL_LIB_CTX *libctx, const char *algname, size_t *out)
{
    EVP_PKEY_CTX *gctx = NULL;
    EVP_PKEY *key = NULL;
    int ok = 0;

    if ((gctx = EVP_PKEY_CTX_new_from_name(libctx, algname,
                                           "provider=hybrid")) != NULL
            && EVP_PKEY_keygen_init(gctx) > 0
            && EVP_PKEY_keygen(gctx, &key) > 0
            && EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                               NULL, 0, out) > 0)
        ok = 1;
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(gctx);
    return ok;
}

/*
 * Register (but do not cnf-activate) the hybrid provider with `extra` lines
 * in its section, then OSSL_PROVIDER_load() it explicitly. A cnf
 * "activate = 1" failure is dropped by OpenSSL without raising an error (see
 * test/hybrid_config_test.c's load_fails_naming), so an explicit load is the
 * only way to observe init failure here. Returns 1 iff the provider loaded.
 */
static int define_loads(const char *extra)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    FILE *f;
    int ok = 0;

    if ((f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_define_kem")) == NULL)
        return 0;
    fprintf(f,
            "openssl_conf = c\n"
            "[c]\nproviders = p\n"
            "[p]\n" HYBRID_TEST_PLATFORM " = d\nhybrid = h\n"
            "[d]\nactivate = 1\n"
            "[h]\nmodule = %s/hybrid.so\n"
            "cede-to-default = no\n%s",
            hybrid_test_modules_dir(), extra != NULL ? extra : "");
    if (fclose(f) != 0) {
        remove(cnf);
        return 0;
    }
    if ((libctx = OSSL_LIB_CTX_new()) != NULL
            && OSSL_LIB_CTX_load_config(libctx, cnf))
        ok = (prov = hybrid_test_load(libctx, "hybrid")) != NULL;
    hybrid_test_libctx_free(libctx);
    ERR_clear_error();
    remove(cnf);
    return ok;
}

/*
 * Same cnf setup as define_loads(), but on success leaves the provider
 * LOADED and hands back its libctx + OSSL_PROVIDER (caller frees the libctx
 * with hybrid_test_libctx_free) — needed to fetch/keygen/encaps/decaps the
 * declared name afterwards.
 * NULL *out_libctx on any failure (config load or provider load).
 */
static int define_load_libctx(const char *extra, OSSL_LIB_CTX **out_libctx,
                              OSSL_PROVIDER **out_prov)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    FILE *f;

    *out_libctx = NULL;
    *out_prov = NULL;
    if ((f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_define_kem")) == NULL)
        return 0;
    fprintf(f,
            "openssl_conf = c\n"
            "[c]\nproviders = p\n"
            "[p]\n" HYBRID_TEST_PLATFORM " = d\nhybrid = h\n"
            "[d]\nactivate = 1\n"
            "[h]\nmodule = %s/hybrid.so\n"
            "cede-to-default = no\n%s",
            hybrid_test_modules_dir(), extra != NULL ? extra : "");
    if (fclose(f) != 0) {
        remove(cnf);
        return 0;
    }
    if ((libctx = OSSL_LIB_CTX_new()) == NULL
            || !OSSL_LIB_CTX_load_config(libctx, cnf)
            || (prov = hybrid_test_load(libctx, "hybrid")) == NULL) {
        hybrid_test_libctx_free(libctx);
        ERR_clear_error();
        remove(cnf);
        return 0;
    }
    remove(cnf);
    *out_libctx = libctx;
    *out_prov = prov;
    return 1;
}

/*
 * Drop-one: the provider loads, a built-in hybrid is still fetchable, and
 * `dropped` is not advertised.
 */
static int define_dropped(const char *extra, const char *dropped)
{
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    int ok = 0;

    if (!define_load_libctx(extra, &libctx, &prov))
        return 0;
    ok = kem_fetchable(libctx, "X25519MLKEM768")
         && !kem_fetchable(libctx, dropped);
    hybrid_test_libctx_free(libctx);
    return ok;
}

/*
 * Fetch the declared name's KEYMGMT/KEM, keygen, then a full
 * encapsulate/decapsulate round-trip (shared secret must match), same
 * style as test/hybrid_test.c's hybrid_kem_roundtrip. 1 on full success.
 */
static int define_kem_roundtrip(OSSL_LIB_CTX *libctx, const char *algname)
{
    EVP_KEYMGMT *km = NULL;
    EVP_KEM *kem = NULL;
    EVP_PKEY_CTX *gctx = NULL, *ectx = NULL, *dctx = NULL;
    EVP_PKEY *key = NULL;
    unsigned char *ctext = NULL, *ss_enc = NULL, *ss_dec = NULL;
    size_t ctlen = 0, ss_enc_len = 0, ss_dec_len = 0;
    int ret = 0;

    if ((km = EVP_KEYMGMT_fetch(libctx, algname, "provider=hybrid")) == NULL) {
        printf("  FAIL: EVP_KEYMGMT_fetch(\"%s\") failed\n", algname);
        goto err;
    }
    if ((kem = EVP_KEM_fetch(libctx, algname, "provider=hybrid")) == NULL) {
        printf("  FAIL: EVP_KEM_fetch(\"%s\") failed\n", algname);
        goto err;
    }

    if ((gctx = EVP_PKEY_CTX_new_from_name(libctx, algname, "provider=hybrid")) == NULL
            || EVP_PKEY_keygen_init(gctx) <= 0
            || EVP_PKEY_keygen(gctx, &key) <= 0) {
        printf("  FAIL: keygen(\"%s\") failed\n", algname);
        goto err;
    }

    if ((ectx = EVP_PKEY_CTX_new_from_pkey(libctx, key, "provider=hybrid")) == NULL
            || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0
            || EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &ss_enc_len) <= 0) {
        printf("  FAIL: encapsulate size-probe(\"%s\") failed\n", algname);
        goto err;
    }
    if ((ctext = OPENSSL_malloc(ctlen)) == NULL
            || (ss_enc = OPENSSL_malloc(ss_enc_len)) == NULL
            || EVP_PKEY_encapsulate(ectx, ctext, &ctlen, ss_enc, &ss_enc_len) <= 0) {
        printf("  FAIL: encapsulate(\"%s\") failed\n", algname);
        goto err;
    }

    if ((dctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, "provider=hybrid")) == NULL
            || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0
            || EVP_PKEY_decapsulate(dctx, NULL, &ss_dec_len, ctext, ctlen) <= 0) {
        printf("  FAIL: decapsulate size-probe(\"%s\") failed\n", algname);
        goto err;
    }
    if ((ss_dec = OPENSSL_malloc(ss_dec_len)) == NULL
            || EVP_PKEY_decapsulate(dctx, ss_dec, &ss_dec_len, ctext, ctlen) <= 0) {
        printf("  FAIL: decapsulate(\"%s\") failed\n", algname);
        goto err;
    }

    if (ss_enc_len != ss_dec_len || memcmp(ss_enc, ss_dec, ss_enc_len) != 0) {
        printf("  FAIL: shared secret mismatch for \"%s\"\n", algname);
        goto err;
    }
    ret = 1;

err:
    OPENSSL_free(ctext);
    OPENSSL_free(ss_enc);
    OPENSSL_free(ss_dec);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(key);
    EVP_KEM_free(kem);
    EVP_KEYMGMT_free(km);
    return ret;
}

/* Load a custom cnf (caller supplies the whole file body) and hybrid. */
static int load_custom_cnf(const char *body, OSSL_LIB_CTX **out_libctx)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = NULL;
    FILE *f;

    *out_libctx = NULL;
    if ((f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_define_kem_custom")) == NULL)
        return 0;
    if (fputs(body, f) < 0 || fclose(f) != 0) {
        remove(cnf);
        return 0;
    }
    if ((libctx = OSSL_LIB_CTX_new()) == NULL
            || !OSSL_PROVIDER_set_default_search_path(libctx, hybrid_test_modules_dir())
            || !OSSL_LIB_CTX_load_config(libctx, cnf)
            || hybrid_test_load(libctx, "hybrid") == NULL) {
        hybrid_test_libctx_free(libctx);
        ERR_clear_error();
        remove(cnf);
        return 0;
    }
    remove(cnf);
    *out_libctx = libctx;
    return 1;
}

/*
 * Load with `extra` in this provider's section and HYBRID_LOG=caps, and put
 * what it writes to stderr in cap[capsz]. 1 iff the capture worked and the
 * provider loaded without leaving an error behind. (Without ceding, whose many
 * failed lookups would push such an error out of the queue.)
 */
static int load_log(const char *extra, char *cap, size_t capsz)
{
    HYBRID_TEST_LOG log;
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    char conf[2048];
    int ok;

    snprintf(conf, sizeof(conf), HYBRID_CONF_CEDE_TO_DEFAULT " = no\n%s", extra);
    ERR_clear_error();
    ok = hybrid_test_log_start(&log)
        && define_load_libctx(conf, &libctx, &prov) && ERR_peek_error() == 0;
    hybrid_test_libctx_free(libctx);
    return hybrid_test_log_stop(&log, cap, capsz) && ok;
}

/* 1 if `cap` has a line that drops the declaration `name` because of `why`. */
static int log_drops(const char *cap, const char *name, const char *why)
{
    char want[256];
    const char *line, *end, *at;

    snprintf(want, sizeof(want), "define-kem: dropping \"%s\": ", name);
    if ((line = strstr(cap, want)) == NULL)
        return 0;
    end = strchr(line, '\n');
    at = strstr(line, why);
    return at != NULL && (end == NULL || at < end);
}

#define DECL(name, a1, k1, a2, k2, comb)                                      \
    name ".alg1 = " a1 "\n" name ".alg1-is-kem = " k1 "\n"                    \
    name ".alg2 = " a2 "\n" name ".alg2-is-kem = " k2 "\n"                    \
    name ".combiner = " comb "\n"
/* A declaration with nothing wrong in it but, where a test says so, its name. */
#define GOOD_DECL(name) DECL(name, "ML-KEM-512", "1", "MLKEM768", "1", "concat")

/* Names this provider has that are not hybrid KEMs. */
#define SIG_NAME            "p256_mldsa44"
#define COMPOSITE_KEM_NAME  "mlkem768_rsa2048"
#define COMPOSITE_SIG_NAME  "mldsa44_rsa2048_pss"

/* HYBRID_LOG=caps names each dropped declaration and says why. */
static void test_drop_reasons(void)
{
    static const struct {
        const char *conf, *name, *why;
    } t[] = {
        { "define-kem = X25519MLKEM768\n" GOOD_DECL("X25519MLKEM768"),
          "X25519MLKEM768", "already an algorithm of this provider" },
        { "define-kem = ML-KEM-768\n" GOOD_DECL("ML-KEM-768"),
          "ML-KEM-768", "already an algorithm of the default provider" },
        { "define-kem = " SIG_NAME "\n" GOOD_DECL(SIG_NAME),
          SIG_NAME, "already an algorithm of this provider" },
#ifdef HYBRID_COMPOSITE
        { "define-kem = " COMPOSITE_KEM_NAME "\n" GOOD_DECL(COMPOSITE_KEM_NAME),
          COMPOSITE_KEM_NAME, "already an algorithm of this provider" },
        { "define-kem = " COMPOSITE_SIG_NAME "\n" GOOD_DECL(COMPOSITE_SIG_NAME),
          COMPOSITE_SIG_NAME, "already an algorithm of this provider" },
#endif
        { "define-kem = exp-a\n"
          DECL("exp-a", "ML-KEM-512", "1", "NoSuchKem", "1", "concat"),
          "exp-a", "exp-a.alg2: no provider has \"NoSuchKem\"" },
        { "define-kem = exp-a\n"
          DECL("exp-a", "ML-KEM-512", "1", "MLKEM768", "1", "nope"),
          "exp-a", "exp-a.combiner: must be \"concat\" (got \"nope\")" },
        { "define-kem = exp-a\n"
          DECL("exp-a", "ML-KEM-512", "maybe", "MLKEM768", "1", "concat"),
          "exp-a", "exp-a.alg1-is-kem: must be a boolean (got \"maybe\")" },
        { "define-kem = exp-a\n"
          DECL("exp-a", "EC", "0", "MLKEM768", "1", "concat"),
          "exp-a", "exp-a.alg1-group: missing" },
        { "define-kem = exp-a\n"
          DECL("exp-a", "X25519", "0", "MLKEM768", "1", "concat")
          "exp-a.alg1-group = P-256\n",
          "exp-a", "exp-a.alg1-group: \"X25519\" does not take \"P-256\"" },
        { "define-kem = exp-a EXP-A\n" GOOD_DECL("exp-a") GOOD_DECL("EXP-A"),
          "EXP-A", "declared twice" },
        { "define-kem = exp-a:MLKEM768\n", "exp-a:MLKEM768",
          "a name cannot contain ':'" },
    };
    char cap[4096];
    size_t i;

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        OK(load_log(t[i].conf, cap, sizeof(cap)),
           "HYBRID_LOG drop of \"%s\": provider must still load", t[i].name);
        OK(log_drops(cap, t[i].name, t[i].why),
           "HYBRID_LOG drop of \"%s\" must say: %s\n    got: %s", t[i].name,
           t[i].why, cap);
    }
}

/* A name of the greatest length keeps its longest key; one character more is
 * refused, so that no key of a declaration is ever too long to be read. */
static void test_long_name(void)
{
    char name[HYBRID_DEFINE_NAME_MAX + 2], conf[2048], cap[4096];
    size_t len;

    for (len = HYBRID_DEFINE_NAME_MAX; len < sizeof(name); len++) {
        int fits = len == HYBRID_DEFINE_NAME_MAX;

        memset(name, 'n', len);
        name[len] = '\0';
        snprintf(conf, sizeof(conf), "define-kem = %s\n%s.combiner = concat\n"
                 "%s.alg1 = X25519\n%s.alg1-is-kem = 0\n"
                 "%s.alg1-propquery = provider=nosuch\n",
                 name, name, name, name, name);
        OK(load_log(conf, cap, sizeof(cap)),
           "name of %zu characters: provider must still load", len);
        OK(strstr(cap, fits ? "(property query: provider=nosuch)"
                            : "a name cannot be longer than") != NULL,
           "name of %zu characters: %s\n    got: %s", len,
           fits ? "its alg1-propquery must be used" : "must be refused", cap);
    }
}

/*
 * With a component context that has no default provider, the name is checked
 * against the application's. The log tells that from the refusal for want of
 * any default provider.
 */
static void test_base_components(void)
{
    static const char conf[] = "component-providers = base\n"
        "define-kem = ML-KEM-768\n" GOOD_DECL("ML-KEM-768");
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    char cap[4096];

    if (hybrid_test_load_platform(libctx) != NULL
            && !hybrid_test_offers(libctx, "ML-KEM-768",
                                   HYBRID_TEST_PLATFORM_PROPQ)) {
        /* Probe: the default provider has no ML-KEM (OpenSSL before 3.5). */
        printf("  SKIP: the default provider has no ML-KEM-768\n");
        skipped++;
    } else {
        OK(load_log(conf, cap, sizeof(cap)),
           "component-providers = base: provider must still load");
        OK(log_drops(cap, "ML-KEM-768",
                     "already an algorithm of the default provider"),
           "component-providers = base: the name must be checked against the "
           "application's default provider\n    got: %s", cap);
    }
    hybrid_test_libctx_free(libctx);
}

/*
 * A component may not have a declared name, but a name in the list that was
 * itself refused is not declared: here MLKEM768 stays usable as a component.
 */
static void test_refused_name_as_component(void)
{
    static const char conf[] = "define-kem = exp-ok, MLKEM768\n"
        GOOD_DECL("exp-ok")
        DECL("MLKEM768", "ML-KEM-512", "1", "X25519", "0", "concat");
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    char cap[4096];

    OK(load_log(conf, cap, sizeof(cap))
       && log_drops(cap, "MLKEM768",
                    "already an algorithm of the default provider")
       && strstr(cap, "\"exp-ok\"") == NULL,
       "\"exp-ok, MLKEM768\": only MLKEM768 may be dropped\n    got: %s", cap);
    OK(define_load_libctx(conf, &libctx, &prov)
       && !kem_fetchable(libctx, "MLKEM768"),
       "\"exp-ok, MLKEM768\": MLKEM768 must not be served");
    OK(libctx != NULL && define_kem_roundtrip(libctx, "exp-ok"),
       "\"exp-ok, MLKEM768\": exp-ok, with component MLKEM768, round-trips");
    hybrid_test_libctx_free(libctx);
}

#define FRODO_DECL(name, comp) DECL(name, "X448", "0", comp, "1", "concat")

/*
 * The component names are compared with the declared ones in a private
 * component context too. The names are oqsprovider's: nothing stops a
 * declaration from having one, but then no component may.
 */
static void test_declared_component_private(void)
{
    static const char conf[] =
        "component-providers = " HYBRID_TEST_PLATFORM " oqsprovider\n"
        "define-kem = frodo640aes exp-frodo976aes\n"
        FRODO_DECL("frodo640aes", "frodo640aes")
        FRODO_DECL("exp-frodo976aes", "frodo976aes");
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    char cap[4096];

    OK(load_log(conf, cap, sizeof(cap))
       && log_drops(cap, "frodo640aes", "frodo640aes.alg2: \"frodo640aes\" is "
                    "the same algorithm as the declared name \"frodo640aes\""),
       "private context: own name as component must be dropped\n    got: %s",
       cap);
    OK(define_load_libctx(conf, &libctx, &prov)
       && !kem_fetchable(libctx, "frodo640aes")
       && define_kem_roundtrip(libctx, "exp-frodo976aes"),
       "private context: the other declaration must be served and round-trip");
    hybrid_test_libctx_free(libctx);
}

/*
 * ':' separates alternative names in an algorithm table, so a declared name
 * with one would be served under each part, here MLKEM768. A cnf key cannot
 * hold a ':', but OSSL_PROVIDER_load_ex() (3.2) passes the subkeys as given.
 */
static void test_colon_name(void)
{
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
# define COLON_NAME "exp-colon:MLKEM768"
    static const char *const kv[][2] = {
        { "define-kem", COLON_NAME },
        { COLON_NAME ".alg1", "X25519" },
        { COLON_NAME ".alg1-is-kem", "0" },
        { COLON_NAME ".alg2", "X448" },
        { COLON_NAME ".alg2-is-kem", "0" },
        { COLON_NAME ".combiner", "concat" },
    };
    OSSL_PARAM params[sizeof(kv) / sizeof(kv[0]) + 1];
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    size_t i;

    for (i = 0; i < sizeof(kv) / sizeof(kv[0]); i++)
        params[i] = OSSL_PARAM_construct_utf8_string(kv[i][0],
                                                     (char *)kv[i][1], 0);
    params[i] = OSSL_PARAM_construct_end();
    OK(libctx != NULL
       && OSSL_PROVIDER_set_default_search_path(libctx, hybrid_test_modules_dir())
       && hybrid_test_load_platform(libctx) != NULL
       && hybrid_test_track(libctx, OSSL_PROVIDER_load_ex(libctx, "hybrid",
                                                          params)) != NULL,
       "name with ':': provider must still load");
    OK(!kem_fetchable(libctx, "exp-colon") && !kem_fetchable(libctx, "MLKEM768"),
       "name with ':': neither part may be served");
    hybrid_test_libctx_free(libctx);
#else
    /* Skipped by version: OSSL_PROVIDER_load_ex() is not in this OpenSSL. */
    printf("  SKIP: a name with ':' needs OSSL_PROVIDER_load_ex (OpenSSL 3.2)\n");
    skipped++;
#endif
}

/* EC groups other than P-256, each with ML-KEM-768. */
static void test_groups(void)
{
    static const char *const groups[] = { "P-384", "brainpoolP384r1" };
    char conf[1024];
    size_t i;

    for (i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;
        EVP_PKEY *k;
        int ok;

        snprintf(conf, sizeof(conf), "define-kem = exp-group\n%s"
                 "exp-group.alg1-group = %s\n",
                 DECL("exp-group", "EC", "0", "MLKEM768", "1", "concat"),
                 groups[i]);
        ok = define_load_libctx(conf, &libctx, &prov);
        OK(ok, "alg1-group = %s: provider must load", groups[i]);
        if (!ok)
            continue;
        k = EVP_PKEY_Q_keygen(libctx, HYBRID_TEST_PLATFORM_PROPQ, "EC",
                              groups[i]);
        ERR_clear_error();
        if (k == NULL) {
            /* Probe: this build of OpenSSL has no such curve. */
            printf("  SKIP: the default provider has no %s\n", groups[i]);
            skipped++;
        } else {
            OK(define_kem_roundtrip(libctx, "exp-group"),
               "alg1-group = %s: round-trip", groups[i]);
        }
        EVP_PKEY_free(k);
        hybrid_test_libctx_free(libctx);
    }
}

/*
 * OpenSSL's EC takes any group name and looks it up when it generates a key,
 * so a curve that does not exist shows at first use, not at load.
 */
static void test_unknown_group(void)
{
    static const char conf[] = "define-kem = exp-nocurve\n"
        DECL("exp-nocurve", "EC", "0", "MLKEM768", "1", "concat")
        "exp-nocurve.alg1-group = nosuchcurve\n";
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    const char *why = NULL;
    EVP_PKEY *k = NULL;

    OK(define_load_libctx(conf, &libctx, &prov),
       "unknown curve: provider must still load");
    if (libctx != NULL)
        k = hybrid_test_keygen(libctx, "exp-nocurve");
    ERR_peek_last_error_all(NULL, NULL, NULL, &why, NULL);
    OK(k == NULL && why != NULL && strstr(why, "exp-nocurve: ") != NULL
       && strstr(why, "nosuchcurve") != NULL,
       "unknown curve: the first key must fail and name it (got: %s)",
       why != NULL ? why : "no error");
    EVP_PKEY_free(k);
    hybrid_test_libctx_free(libctx);
}

/*
 * Importing a public key is the first use in a context that made no key. The
 * provider-wide query for component 1 matches nothing, so each step, keys made
 * and keys imported, must go by the declaration's own.
 */
static void test_import_first(void)
{
    static const char conf[] = "alg1-propquery = provider=nosuch\n"
        "define-kem = exp-import\n"
        "exp-import.alg1-propquery = " HYBRID_TEST_PLATFORM_PROPQ "\n"
        DECL("exp-import", "X25519", "0", "MLKEM768", "1", "concat");
    OSSL_LIB_CTX *a = NULL, *b = NULL;
    OSSL_PROVIDER *prov = NULL;
    EVP_PKEY *k = NULL, *pub = NULL;
    unsigned char *ct = NULL, *s1 = NULL, *s2 = NULL;
    size_t ctlen = 0, l1 = 0, l2;
    int ok = define_load_libctx(conf, &a, &prov)
        && define_load_libctx(conf, &b, &prov)
        && (k = hybrid_test_keygen(a, "exp-import")) != NULL
        && (pub = hybrid_test_reimport(b, "exp-import", k,
                                       EVP_PKEY_PUBLIC_KEY)) != NULL
        && hybrid_test_encaps_from(b, pub, HYBRID_TEST_PROPQ, &ct, &ctlen, &s1,
                                   &l1)
        && (s2 = OPENSSL_malloc(l2 = l1)) != NULL
        && hybrid_test_decaps(a, k, ct, ctlen, s2, &l2)
        && l1 == l2 && CRYPTO_memcmp(s1, s2, l1) == 0;

    OK(ok, "own propquery, import as the first use: encapsulate to it, "
       "decapsulate elsewhere");
    OPENSSL_free(ct);
    OPENSSL_clear_free(s1, l1);
    OPENSSL_clear_free(s2, l1);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(k);
    hybrid_test_libctx_free(b);
    hybrid_test_libctx_free(a);
}

/* argv[1] of this program when test_default_libctx() runs it. */
#define CHILD_ARG "--default-libctx"
#define CHILD_ALG "exp-x448-frodo640aes"

/* The child: OPENSSL_CONF configures the default library context. */
static int default_libctx_child(void)
{
    int ok = OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL)
        && define_kem_roundtrip(NULL, CHILD_ALG);

    if (!ok)
        ERR_print_errors_fp(stdout);
    fflush(stdout);
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}

/*
 * The default library context, with this provider listed before the default
 * one. liboqs takes its randomness from that context and ends the process if
 * there is none yet, so a component key generated while the config loads kills
 * the application. Needs a process of its own: a config is loaded into the
 * default context once.
 */
static void test_default_libctx(const char *self, const char *conf)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    FILE *f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_define_kem_child");
    int status = -1;
    pid_t pid = -1;

    if (f != NULL) {
        int wrote = fputs(conf, f) >= 0;

        if (fclose(f) == 0 && wrote) {
            fflush(stdout);
            if ((pid = fork()) == 0) {
                if (setenv("OPENSSL_CONF", cnf, 1) == 0)
                    execl(self, self, CHILD_ARG, (char *)NULL);
                _exit(EXIT_FAILURE);
            }
        }
    }
    OK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status)
       && WEXITSTATUS(status) == EXIT_SUCCESS,
       "default library context, hybrid listed first: the process must survive "
       "loading and round-trip " CHILD_ALG);
    if (f != NULL)
        remove(cnf);
}

int main(int argc, char **argv)
{
    char buf[2048];

    if (argc == 2 && strcmp(argv[1], CHILD_ARG) == 0)
        return default_libctx_child();

    /* Would win over the config this test writes. */
    unsetenv(HYBRID_ENV_CEDE_TO_DEFAULT);

    printf("define-kem config parsing test\n");

    /* Baseline: no define-kem at all must still load (no-op parse). */
    OK(define_loads(NULL), "no define-kem: provider must still load");

    /* Collision: a standardized hybrid KEM name is dropped; provider stays. */
    snprintf(buf, sizeof(buf),
             "define-kem = X25519MLKEM768\n"
             "X25519MLKEM768.alg1 = X25519\n"
             "X25519MLKEM768.alg2 = MLKEM768\n"
             "X25519MLKEM768.alg1-is-kem = 0\n"
             "X25519MLKEM768.alg2-is-kem = 1\n"
             "X25519MLKEM768.combiner = concat\n");
    {
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;

        OK(define_load_libctx(buf, &libctx, &prov),
           "define name \"X25519MLKEM768\": provider stays up");
        if (libctx != NULL) {
            OK(kem_fetchable(libctx, "X25519MLKEM768"),
               "collision with X25519MLKEM768: built-in still fetchable");
            OK(define_kem_roundtrip(libctx, "X25519MLKEM768"),
               "collision with X25519MLKEM768: built-in still round-trips");
            OK(kem_row_count_ci(prov, "X25519MLKEM768") == 1,
               "collision with X25519MLKEM768: no extra advertised row");
        }
        hybrid_test_libctx_free(libctx);
    }

    /*
     * Collision: declaring the bare component name "MLKEM768" itself as the
     * hybrid name (as a DECLARED NAME, not as a component reference).
     */
    snprintf(buf, sizeof(buf),
             "define-kem = MLKEM768\n"
             "MLKEM768.alg1 = ML-KEM-512\n"
             "MLKEM768.alg2 = X25519\n"
             "MLKEM768.alg1-is-kem = 1\n"
             "MLKEM768.alg2-is-kem = 0\n"
             "MLKEM768.combiner = concat\n");
    OK(define_dropped(buf, "MLKEM768"),
       "define name == default-served component \"MLKEM768\": dropped, provider stays");

    /* Case-insensitive collision against a static table name. */
    snprintf(buf, sizeof(buf),
             "define-kem = P384_MLKEM768\n"
             "P384_MLKEM768.alg1 = X448\n"
             "P384_MLKEM768.alg2 = MLKEM768\n"
             "P384_MLKEM768.alg1-is-kem = 0\n"
             "P384_MLKEM768.alg2-is-kem = 1\n"
             "P384_MLKEM768.combiner = concat\n");
    {
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;
        size_t publen = 0;

        OK(define_load_libctx(buf, &libctx, &prov),
           "define name \"P384_MLKEM768\": provider stays up");
        if (libctx != NULL) {
            OK(kem_fetchable(libctx, "p384_mlkem768"),
               "case collision: built-in p384_mlkem768 still fetchable");
            OK(kem_pubkey_len(libctx, "p384_mlkem768", &publen) && publen == 1281,
               "case collision: fetch is the built-in P-384+MLKEM768 (pub 1281), not X448+MLKEM768");
            OK(kem_row_count_ci(prov, "p384_mlkem768") == 1,
               "case collision: no extra P384_MLKEM768 advertised row");
        }
        hybrid_test_libctx_free(libctx);
    }

    /* Missing / unfetchable component. */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-bad-component\n"
             "exp-bad-component.alg1 = ML-KEM-512\n"
             "exp-bad-component.alg2 = NoSuchKemAlgorithmXYZ\n"
             "exp-bad-component.alg1-is-kem = 1\n"
             "exp-bad-component.alg2-is-kem = 1\n"
             "exp-bad-component.combiner = concat\n");
    OK(define_dropped(buf, "exp-bad-component"),
       "unfetchable component \"NoSuchKemAlgorithmXYZ\": dropped, provider stays");

    /* combiner = nope (unknown value). */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-bad-combiner\n"
             "exp-bad-combiner.alg1 = ML-KEM-512\n"
             "exp-bad-combiner.alg2 = MLKEM768\n"
             "exp-bad-combiner.alg1-is-kem = 1\n"
             "exp-bad-combiner.alg2-is-kem = 1\n"
             "exp-bad-combiner.combiner = nope\n");
    OK(define_dropped(buf, "exp-bad-combiner"),
       "combiner = \"nope\": dropped, provider stays");

    /* combiner missing entirely. */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-no-combiner\n"
             "exp-no-combiner.alg1 = ML-KEM-512\n"
             "exp-no-combiner.alg2 = MLKEM768\n"
             "exp-no-combiner.alg1-is-kem = 1\n"
             "exp-no-combiner.alg2-is-kem = 1\n");
    OK(define_dropped(buf, "exp-no-combiner"),
       "missing combiner: dropped (no silent default), provider stays");

    /*
     * Default provider absent: experimental names are not advertised, but the
     * hybrid provider itself still loads (built-in names stay in the query
     * table even if their components cannot be fetched yet).
     */
    {
        OSSL_LIB_CTX *libctx = NULL;

        snprintf(buf, sizeof(buf),
                 "openssl_conf = c\n"
                 "[c]\nproviders = p\n"
                 "[p]\nhybrid = h\n"
                 "[h]\nmodule = %s/hybrid.so\n"
                 "cede-to-default = no\n"
                 "define-kem = exp-nodefault-test\n"
                 "exp-nodefault-test.alg1 = ML-KEM-512\n"
                 "exp-nodefault-test.alg2 = MLKEM768\n"
                 "exp-nodefault-test.alg1-is-kem = 1\n"
                 "exp-nodefault-test.alg2-is-kem = 1\n"
                 "exp-nodefault-test.combiner = concat\n",
                 hybrid_test_modules_dir());
        OK(load_custom_cnf(buf, &libctx),
           "define-kem with no \"default\" provider: hybrid provider still loads");
        if (libctx != NULL) {
            OK(kem_fetchable(libctx, "X25519MLKEM768"),
               "no default: built-in X25519MLKEM768 stays advertised");
            OK(!kem_fetchable(libctx, "exp-nodefault-test"),
               "no default: experimental name is not advertised");
            hybrid_test_libctx_free(libctx);
        }
    }

    /* Duplicate define-kem name: keep the first, drop the repeat, which is
     * complete, so that only its name can be what is wrong with it. */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-dup, EXP-DUP\n%s%s",
             GOOD_DECL("exp-dup"), GOOD_DECL("EXP-DUP"));
    {
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;

        OK(define_load_libctx(buf, &libctx, &prov),
           "duplicate define-kem name \"exp-dup\" / \"EXP-DUP\": provider must still load");
        if (libctx != NULL) {
            OK(define_kem_roundtrip(libctx, "exp-dup"),
               "duplicate list: first \"exp-dup\" stays advertised");
            OK(kem_row_count_ci(prov, "exp-dup") == 1,
               "duplicate list: later case-different name is not a second row");
        }
        hybrid_test_libctx_free(libctx);
    }

    /* Empty-string alg1 value (key present, blank). */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-empty-alg\n"
             "exp-empty-alg.alg1 =\n"
             "exp-empty-alg.alg2 = MLKEM768\n"
             "exp-empty-alg.alg1-is-kem = 1\n"
             "exp-empty-alg.alg2-is-kem = 1\n"
             "exp-empty-alg.combiner = concat\n");
    OK(define_dropped(buf, "exp-empty-alg"),
       "empty alg1 value: dropped, provider stays");

    /* Unrecognized alg<N>-is-kem value. */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-bad-is-kem\n"
             "exp-bad-is-kem.alg1 = ML-KEM-512\n"
             "exp-bad-is-kem.alg2 = MLKEM768\n"
             "exp-bad-is-kem.alg1-is-kem = maybe\n"
             "exp-bad-is-kem.alg2-is-kem = 1\n"
             "exp-bad-is-kem.combiner = concat\n");
    OK(define_dropped(buf, "exp-bad-is-kem"),
       "alg1-is-kem = \"maybe\": dropped (fail closed, not treated as 0)");

    /*
     * One bad declaration beside one good one: the good name round-trips,
     * the bad name is absent, built-ins stay.
     */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-keep, exp-drop\n"
             "exp-keep.alg1 = ML-KEM-512\n"
             "exp-keep.alg2 = MLKEM768\n"
             "exp-keep.alg1-is-kem = 1\n"
             "exp-keep.alg2-is-kem = 1\n"
             "exp-keep.combiner = concat\n"
             "exp-drop.alg1 = ML-KEM-512\n"
             "exp-drop.alg2 = MLKEM768\n"
             "exp-drop.alg1-is-kem = 1\n"
             "exp-drop.alg2-is-kem = 1\n"
             "exp-drop.combiner = nope\n");
    {
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;

        OK(define_load_libctx(buf, &libctx, &prov),
           "good + bad define-kem: provider must load");
        if (libctx != NULL) {
            OK(define_kem_roundtrip(libctx, "exp-keep"),
               "good + bad: \"exp-keep\" round-trips");
            OK(!kem_fetchable(libctx, "exp-drop"),
               "good + bad: \"exp-drop\" is not advertised");
            OK(kem_fetchable(libctx, "X25519MLKEM768"),
               "good + bad: built-in X25519MLKEM768 stays advertised");
        }
        hybrid_test_libctx_free(libctx);
    }

    /*
     * Valid define: a free experimental name, PQ/PQ KEM||KEM
     * (ML-KEM-512 || MLKEM768), explicit combiner=concat.
     */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-mlkem512-mlkem768\n"
             "exp-mlkem512-mlkem768.alg1 = ML-KEM-512\n"
             "exp-mlkem512-mlkem768.alg2 = MLKEM768\n"
             "exp-mlkem512-mlkem768.alg1-is-kem = 1\n"
             "exp-mlkem512-mlkem768.alg2-is-kem = 1\n"
             "exp-mlkem512-mlkem768.combiner = concat\n");
    OK(define_loads(buf),
       "valid define \"exp-mlkem512-mlkem768\" (ML-KEM-512 || MLKEM768): "
       "provider must load");

    {
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;

        OK(define_load_libctx(buf, &libctx, &prov),
           "valid define \"exp-mlkem512-mlkem768\": provider must load (for round-trip)");
        if (libctx != NULL)
            OK(define_kem_roundtrip(libctx, "exp-mlkem512-mlkem768"),
               "\"exp-mlkem512-mlkem768\": fetch + keygen/encaps/decaps round-trip");
        hybrid_test_libctx_free(libctx);
    }

    /* Optional algN-group: EC P-256 needs the group to key-generate. */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-p256-mlkem768\n"
             "exp-p256-mlkem768.alg1 = EC\n"
             "exp-p256-mlkem768.alg1-group = P-256\n"
             "exp-p256-mlkem768.alg1-is-kem = 0\n"
             "exp-p256-mlkem768.alg2 = MLKEM768\n"
             "exp-p256-mlkem768.alg2-is-kem = 1\n"
             "exp-p256-mlkem768.combiner = concat\n");
    {
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;

        OK(define_load_libctx(buf, &libctx, &prov),
           "valid define with alg1-group = P-256: provider must load");
        if (libctx != NULL)
            OK(define_kem_roundtrip(libctx, "exp-p256-mlkem768"),
               "\"exp-p256-mlkem768\": fetch + round-trip");
        hybrid_test_libctx_free(libctx);
    }

    snprintf(buf, sizeof(buf),
             "define-kem = exp-ec-nogroup\n"
             "exp-ec-nogroup.alg1 = EC\n"
             "exp-ec-nogroup.alg1-is-kem = 0\n"
             "exp-ec-nogroup.alg2 = MLKEM768\n"
             "exp-ec-nogroup.alg2-is-kem = 1\n"
             "exp-ec-nogroup.combiner = concat\n");
    OK(define_dropped(buf, "exp-ec-nogroup"),
       "EC component without algN-group: dropped, provider stays");

    /*
     * component-providers: list hybrid first so default is not yet in the
     * application context at hybrid init. Checks must run in the private
     * component context.
     */
    snprintf(buf, sizeof(buf),
             "openssl_conf = c\n"
             "[c]\nproviders = p\n"
             "[p]\nhybrid = h\n" HYBRID_TEST_PLATFORM " = d\n"
             "[d]\nactivate = 1\n"
             "[h]\nmodule = %s/hybrid.so\n"
             "activate = 1\n"
             "cede-to-default = no\n"
             "component-providers = default,\n"
             "define-kem = exp-x448-mlkem768\n"
             "exp-x448-mlkem768.alg1 = X448\n"
             "exp-x448-mlkem768.alg2 = MLKEM768\n"
             "exp-x448-mlkem768.alg1-is-kem = 0\n"
             "exp-x448-mlkem768.alg2-is-kem = 1\n"
             "exp-x448-mlkem768.combiner = concat\n",
             hybrid_test_modules_dir());
    {
        OSSL_LIB_CTX *libctx = NULL;

        OK(load_custom_cnf(buf, &libctx),
           "hybrid listed first + component-providers = default,: provider loads");
        if (libctx != NULL)
            OK(define_kem_roundtrip(libctx, "exp-x448-mlkem768"),
               "component context: X448+MLKEM768 round-trip");
        hybrid_test_libctx_free(libctx);
    }

    /*
     * Without component-providers, hybrid listed before default cannot see
     * the component algorithms: the experimental name is dropped.
     */
    snprintf(buf, sizeof(buf),
             "openssl_conf = c\n"
             "[c]\nproviders = p\n"
             "[p]\nhybrid = h\n" HYBRID_TEST_PLATFORM " = d\n"
             "[d]\nactivate = 1\n"
             "[h]\nmodule = %s/hybrid.so\n"
             "activate = 1\n"
             "cede-to-default = no\n"
             "define-kem = exp-order-x448-mlkem768\n"
             "exp-order-x448-mlkem768.alg1 = X448\n"
             "exp-order-x448-mlkem768.alg2 = MLKEM768\n"
             "exp-order-x448-mlkem768.alg1-is-kem = 0\n"
             "exp-order-x448-mlkem768.alg2-is-kem = 1\n"
             "exp-order-x448-mlkem768.combiner = concat\n",
             hybrid_test_modules_dir());
    {
        OSSL_LIB_CTX *libctx = NULL;

        OK(load_custom_cnf(buf, &libctx),
           "hybrid listed first without component-providers: provider loads");
        if (libctx != NULL) {
            OK(kem_fetchable(libctx, "X25519MLKEM768"),
               "load order: built-in X25519MLKEM768 stays advertised");
            OK(!kem_fetchable(libctx, "exp-order-x448-mlkem768"),
               "load order: experimental name dropped when default is not yet loaded");
        }
        hybrid_test_libctx_free(libctx);
    }

    /* Frodo needs oqsprovider; skip only when that module cannot load. */
    {
        OSSL_LIB_CTX *probe = OSSL_LIB_CTX_new();
        OSSL_PROVIDER *oqs = NULL;
        int have_oqs = 0;

        if (probe != NULL) {
            OSSL_PROVIDER_set_default_search_path(probe, hybrid_test_modules_dir());
            oqs = hybrid_test_load(probe, "oqsprovider");
            have_oqs = oqs != NULL;
            hybrid_test_libctx_free(probe);
        }
        if (!have_oqs) {
            skipped += 5;
            printf("  SKIP: oqsprovider not loadable (needed for frodo640aes)\n");
        } else {
            snprintf(buf, sizeof(buf),
                     "openssl_conf = c\n"
                     "[c]\nproviders = p\n"
                     "[p]\nhybrid = h\n" HYBRID_TEST_PLATFORM " = d\n"
                     "[d]\nactivate = 1\n"
                     "[h]\nmodule = %s/hybrid.so\n"
                     "activate = 1\n"
                     "cede-to-default = no\n"
                     "component-providers = default oqsprovider\n"
                     "define-kem = exp-x448-frodo640aes\n"
                     "exp-x448-frodo640aes.alg1 = X448\n"
                     "exp-x448-frodo640aes.alg2 = frodo640aes\n"
                     "exp-x448-frodo640aes.alg1-is-kem = 0\n"
                     "exp-x448-frodo640aes.alg2-is-kem = 1\n"
                     "exp-x448-frodo640aes.combiner = concat\n",
                     hybrid_test_modules_dir());
            {
                OSSL_LIB_CTX *libctx = NULL;

                OK(load_custom_cnf(buf, &libctx),
                   "component-providers default oqsprovider: provider loads");
                if (libctx != NULL)
                    OK(define_kem_roundtrip(libctx, "exp-x448-frodo640aes"),
                       "component context: X448+frodo640aes round-trip");
                hybrid_test_libctx_free(libctx);
            }
            test_default_libctx(argv[0], buf);
            test_declared_component_private();
        }
    }

    /*
     * Exceeding HYBRID_MAX_DEFINE_KEM (16): keep the first 16, drop the rest,
     * leave the provider up. Each slot has its own functions, so all 16 names
     * are looked up, and one in the middle has components of its own.
     */
    {
        enum { MIDDLE = 7, X25519_PUB = 32, MLKEM768_PUB = 1184 };
        char over16[16384], name[32];
        size_t publen = 0;
        int n;
        size_t off;
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;

        off = (size_t)snprintf(over16, sizeof(over16), "define-kem = ");
        for (n = 0; n < 17; n++)
            off += (size_t)snprintf(over16 + off, sizeof(over16) - off,
                                    "%sexp-over16-%d", n ? ", " : "", n);
        off += (size_t)snprintf(over16 + off, sizeof(over16) - off, "\n");
        for (n = 0; n < 17; n++)
            off += (size_t)snprintf(over16 + off, sizeof(over16) - off,
                                    "exp-over16-%d.alg1 = %s\n"
                                    "exp-over16-%d.alg2 = MLKEM768\n"
                                    "exp-over16-%d.alg1-is-kem = %d\n"
                                    "exp-over16-%d.alg2-is-kem = 1\n"
                                    "exp-over16-%d.combiner = concat\n",
                                    n, n == MIDDLE ? "X25519" : "ML-KEM-512",
                                    n, n, n != MIDDLE, n, n);
        OK(define_load_libctx(over16, &libctx, &prov),
           "17 define-kem declarations: provider must still load");
        if (libctx != NULL) {
            for (n = 0; n < HYBRID_MAX_DEFINE_KEM; n++) {
                snprintf(name, sizeof(name), "exp-over16-%d", n);
                OK(kem_fetchable(libctx, name),
                   "17 declarations: %s stays advertised", name);
            }
            snprintf(name, sizeof(name), "exp-over16-%d", MIDDLE);
            OK(kem_pubkey_len(libctx, name, &publen)
               && publen == X25519_PUB + MLKEM768_PUB,
               "17 declarations: %s has its own components (public key %zu)",
               name, publen);
            OK(define_kem_roundtrip(libctx, name),
               "17 declarations: %s round-trips", name);
            OK(!kem_fetchable(libctx, "exp-over16-16"),
               "17 declarations: 17th name is dropped");
        }
        hybrid_test_libctx_free(libctx);
    }

    /* Two distinct valid declarations: slots 0 and 1 independently. */
    {
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;

        snprintf(buf, sizeof(buf),
                 "define-kem = exp-multi-a, exp-multi-b\n"
                 "exp-multi-a.alg1 = ML-KEM-512\n"
                 "exp-multi-a.alg2 = MLKEM768\n"
                 "exp-multi-a.alg1-is-kem = 1\n"
                 "exp-multi-a.alg2-is-kem = 1\n"
                 "exp-multi-a.combiner = concat\n"
                 "exp-multi-b.alg1 = MLKEM768\n"
                 "exp-multi-b.alg2 = ML-KEM-512\n"
                 "exp-multi-b.alg1-is-kem = 1\n"
                 "exp-multi-b.alg2-is-kem = 1\n"
                 "exp-multi-b.combiner = concat\n");
        OK(define_load_libctx(buf, &libctx, &prov),
           "two distinct define-kem declarations: provider must load (slots 0+1)");
        if (libctx != NULL) {
            OK(define_kem_roundtrip(libctx, "exp-multi-a"),
               "\"exp-multi-a\" (slot 0): fetch + round-trip");
            OK(define_kem_roundtrip(libctx, "exp-multi-b"),
               "\"exp-multi-b\" (slot 1): fetch + round-trip");
        }
        hybrid_test_libctx_free(libctx);
    }

    /* define-kem name stays advertised under cede-to-default = yes. */
    {
        char cnf[HYBRID_TEST_PATH_MAX];
        OSSL_LIB_CTX *libctx = NULL;
        FILE *f;
        int loaded = 0;

        if ((f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_define_kem_cede")) != NULL) {
            fprintf(f,
                    "openssl_conf = c\n"
                    "[c]\nproviders = p\n"
                    "[p]\n" HYBRID_TEST_PLATFORM " = d\nhybrid = h\n"
                    "[d]\nactivate = 1\n"
                    "[h]\nmodule = %s/hybrid.so\n"
                    "cede-to-default = yes\n"
                    "define-kem = exp-mlkem512-mlkem768\n"
                    "exp-mlkem512-mlkem768.alg1 = ML-KEM-512\n"
                    "exp-mlkem512-mlkem768.alg2 = MLKEM768\n"
                    "exp-mlkem512-mlkem768.alg1-is-kem = 1\n"
                    "exp-mlkem512-mlkem768.alg2-is-kem = 1\n"
                    "exp-mlkem512-mlkem768.combiner = concat\n",
                    hybrid_test_modules_dir());
            loaded = (fclose(f) == 0);
        }
        if (loaded) {
            loaded = (libctx = OSSL_LIB_CTX_new()) != NULL
                     && OSSL_LIB_CTX_load_config(libctx, cnf)
                     && hybrid_test_load(libctx, "hybrid") != NULL;
        }
        remove(cnf);
        OK(loaded, "valid define under cede-to-default=yes: provider must load");
        if (loaded) {
            OK(define_kem_roundtrip(libctx, "exp-mlkem512-mlkem768"),
               "\"exp-mlkem512-mlkem768\" survives cede-to-default=yes "
               "(round-trip still succeeds)");
            OK(!kem_fetchable(libctx, "X25519MLKEM768"),
               "cede-to-default=yes with a declaration: the KEM X25519MLKEM768 "
               "must stay withdrawn");
            OK(!hybrid_test_offers(libctx, "X25519MLKEM768", HYBRID_TEST_PROPQ),
               "cede-to-default=yes with a declaration: the key type "
               "X25519MLKEM768 must stay withdrawn");
        }
        hybrid_test_libctx_free(libctx);
    }

    test_drop_reasons();
    test_long_name();
    test_base_components();
    test_refused_name_as_component();
    test_colon_name();
    test_groups();
    test_unknown_group();
    test_import_first();

    printf("Results: %d/%d passed", passed, tests);
    if (failed)
        printf(" (%d FAILED)", failed);
    if (skipped)
        printf(" (%d skipped)", skipped);
    printf("\n");
    return hybrid_test_exit(passed, failed, skipped);
}
