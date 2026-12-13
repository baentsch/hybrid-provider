/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Cede-to-providers test (see HYBRID_CONF_CEDE_TO_PROVIDERS).
 *
 * The question this answers: a user adds this provider to a setup that already
 * loads another provider carrying the SAME hybrids (here oqsprovider, with its
 * hybrids) -- which implementation runs? Unconfigured, both stay (co-loading
 * alone never moves a name). With "cede-to-providers = oqsprovider", exactly
 * one, the other provider's, whatever the load order: this provider withdraws
 * every name the other provider serves and keeps only what it adds.
 *
 * Table-driven over the whole master inventory, no names hard-coded. The oracle
 * is "does oqsprovider resolve this name (or, for signatures, OID)?", measured
 * in a context without this provider. Cede-to-default is forced off throughout
 * so only the key under test acts. Phases, each in a fresh library context
 * built from a generated config:
 *
 *   A  other provider first, key unset: nothing ceded.
 *   B  this provider FIRST, key names the other: the other is not loaded yet at
 *      our init, so a private probe instance is used; hybrid resolves a name IFF
 *      oqsprovider does not, an unpinned fetch of a shared name lands on
 *      oqsprovider, and no ceded name is advertised as a TLS group.
 *   C  other provider first, key names it: the already-loaded application
 *      instance is probed; same result as B.
 *   D  other provider first, loaded under the section name "oqs" (no module of
 *      that name exists), key = "oqs": only the application instance can be
 *      found, so anything ceded proves it is the one probed. (Only what it
 *      advertises as TLS capabilities is matched under such a name: the direct
 *      fetch pins "provider=<listed name>", and a provider declares its own
 *      "provider=" property.)
 *   E  key names a provider that cannot be loaded: nothing ceded, init succeeds
 *      (fail open).
 *   F  key names this provider's own module, loaded in the app under another
 *      section name: recognised as itself, nothing ceded, no recursion.
 *   G  both providers give way: the key names the other provider, which also
 *      withdraws its hybrids (OQS_CEDE_HYBRIDS, which also reaches the probe
 *      instance), this provider first. This provider must then serve its whole
 *      inventory, nothing left unserved.
 *
 * Fails (not skips) without oqsprovider: it is this test's interop peer.
 * Stock oqsprovider has no OQS_CEDE_HYBRIDS: test/setup_oqs_interop.sh (CI's
 * oqsprovider build) applies test/patches/oqsprovider-cede-hybrids.patch for
 * testing unless oqsprovider already carries the switch. A stock oqsprovider
 * passes A-F and fails G, saying so, as hybrid_replace_test does.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include "hybrid_prov.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_require_oqs, ... */
#include "tmp_util.h"    /* hybrid_test_tmpfile */

#define OTHER "oqsprovider"
#define TEST  "hybrid_cede_providers_test"
/* Full module paths, from CMake: this provider and the other one. */
#define HYBRID_TEST_MODULE_ENV "HYBRID_TEST_MODULE"
#define OTHER_TEST_MODULE_ENV  "HYBRID_TEST_OQS_MODULE"
/* The other provider's own hybrid withdrawal. */
#define OTHER_CEDE_ENV  "OQS_CEDE_HYBRIDS"

static int tests, passed, failed;
#define OK(cond, ...) do { tests++; if (cond) { passed++; } \
    else { failed++; printf("  FAIL: "); printf(__VA_ARGS__); printf("\n"); \
           ERR_print_errors_fp(stdout); } } while (0)

/* The oracles, per master-table row: what the other provider serves, and what
 * this provider serves on its own on this OpenSSL (it withdraws rows it cannot
 * honour, e.g. the seed-keyed KEMs below 3.5). */
static int kem_other[HYBRID_KEM_ALG_COUNT], sig_other[HYBRID_SIG_ALG_COUNT];
static int kem_self[HYBRID_KEM_ALG_COUNT], sig_self[HYBRID_SIG_ALG_COUNT];

/* Name of the provider that serves `name` for a KEM/signature fetch with
 * property query `pq`, or NULL. (Static-lifetime provider name.) */
static const char *kem_owner(OSSL_LIB_CTX *ctx, const char *name, const char *pq)
{
    EVP_KEM *k = EVP_KEM_fetch(ctx, name, pq);
    const char *o = k != NULL ? OSSL_PROVIDER_get0_name(EVP_KEM_get0_provider(k))
                              : NULL;

    EVP_KEM_free(k);
    ERR_clear_error();
    return o;
}

static const char *sig_owner(OSSL_LIB_CTX *ctx, const char *name, const char *pq)
{
    EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(ctx, name, pq);
    const char *o = s != NULL
        ? OSSL_PROVIDER_get0_name(EVP_SIGNATURE_get0_provider(s)) : NULL;

    EVP_SIGNATURE_free(s);
    ERR_clear_error();
    return o;
}

/* Does the other provider serve this signature row by name or OID? */
static int other_serves_sig(OSSL_LIB_CTX *ctx, const HYBRID_SIG_INFO *r)
{
    return sig_owner(ctx, r->hybrid_name, "provider=" OTHER) != NULL
        || (r->oid != NULL && sig_owner(ctx, r->oid, "provider=" OTHER) != NULL);
}

/* One provider section of a generated config: its section name, and the full
 * module path when that name is not the module's own (NULL otherwise). */
typedef struct {
    const char *name;
    const char *module;
} SECT;

static void put_sect(FILE *f, const char *tag, const SECT *s, const char *list)
{
    fprintf(f, "[%s]\n", tag);
    if (s->module != NULL)
        fprintf(f, "module = %s\n", s->module);
    fprintf(f, "activate = 1\n");
    if (list != NULL)
        fprintf(f, HYBRID_CONF_CEDE_TO_PROVIDERS " = %s\n", list);
}

/* A fresh libctx from a generated config: default, then this provider (`hyb`)
 * and the other provider (`oth`) in the order given by `hyb_first`, with
 * "cede-to-providers = `list`" in this provider's section (none if NULL). */
static OSSL_LIB_CTX *load_cnf(const SECT *hyb, const SECT *oth, int hyb_first,
                              const char *list)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    const SECT *first = hyb_first ? hyb : oth, *second = hyb_first ? oth : hyb;
    OSSL_LIB_CTX *ctx;
    FILE *f;

    setenv(HYBRID_ENV_CEDE_TO_DEFAULT, "0", 1);
    if ((f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_cede_providers")) == NULL)
        return NULL;
    fprintf(f, "openssl_conf = c\n[c]\nproviders = p\n"
            "[p]\ndefault = d\n%s = s1\n%s = s2\n[d]\nactivate = 1\n",
            first->name, second->name);
    put_sect(f, "s1", first, first == hyb ? list : NULL);
    put_sect(f, "s2", second, second == hyb ? list : NULL);
    fclose(f);
    if ((ctx = OSSL_LIB_CTX_new()) != NULL
            && !OSSL_LIB_CTX_load_config(ctx, cnf)) {
        ERR_print_errors_fp(stdout);
        OSSL_LIB_CTX_free(ctx);
        ctx = NULL;
    }
    remove(cnf);
    return ctx;
}

/* TLS-GROUP capability callback: flag rows advertised by name (arg: flags). */
static int adv_cb(const OSSL_PARAM params[], void *arg)
{
    int *flags = arg;
    const OSSL_PARAM *p =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    size_t i;

    if (p != NULL && p->data_type == OSSL_PARAM_UTF8_STRING)
        for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
            if (strcmp(p->data, hybrid_kem_table[i].hybrid_name) == 0)
                flags[i] = 1;
    return 1;
}

/* OSSL_PROVIDER_do_all callback: OR this provider's TLS groups into the flags,
 * if it is the one loaded under the name in `a->name`. */
typedef struct { const char *name; int *adv; } ADV_ARG;
static int adv_prov_cb(OSSL_PROVIDER *prov, void *arg)
{
    const ADV_ARG *a = arg;

    if (strcmp(OSSL_PROVIDER_get0_name(prov), a->name) == 0)
        (void)OSSL_PROVIDER_get_capabilities(prov, "TLS-GROUP", adv_cb, a->adv);
    return 1;
}

/* "provider=" matches the property a provider declares on its algorithms, not
 * the name it was loaded under, so this pin holds whatever the section name. */
static const char pin[] = HYBRID_TEST_PROPQ;

/* The full ceded state: with `hyb` this provider's load name in ctx (to find its
 * TLS capabilities), every shared row is withdrawn and lands on OTHER when
 * unpinned, every other row is still served, and no withdrawn group is
 * advertised. Returns the number of rows kept. */
static int check_ceded(OSSL_LIB_CTX *ctx, const char *hyb, const char *ph)
{
    int adv[HYBRID_KEM_ALG_COUNT] = { 0 };
    ADV_ARG a = { hyb, adv };
    int kept = 0;
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const char *nm = hybrid_kem_table[i].hybrid_name;
        const char *own = kem_owner(ctx, nm, NULL);

        OK((kem_owner(ctx, nm, pin) != NULL) == (kem_self[i] && !kem_other[i]),
           "%s: KEM %s: hybrid should %sresolve", ph, nm,
           kem_self[i] && !kem_other[i] ? "" : "NOT ");
        if (kem_other[i])
            OK(own != NULL && strcmp(own, OTHER) == 0,
               "%s: KEM %s: unpinned fetch should land on " OTHER " (got %s)",
               ph, nm, own != NULL ? own : "nothing");
        kept += kem_self[i] && !kem_other[i];
    }
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const char *nm = hybrid_sig_table[i].hybrid_name;
        const char *own = sig_owner(ctx, nm, NULL);

        OK((sig_owner(ctx, nm, pin) != NULL) == (sig_self[i] && !sig_other[i]),
           "%s: SIG %s: hybrid should %sresolve", ph, nm,
           sig_self[i] && !sig_other[i] ? "" : "NOT ");
        if (sig_other[i])
            OK(own != NULL && strcmp(own, OTHER) == 0,
               "%s: SIG %s: unpinned fetch should land on " OTHER " (got %s)",
               ph, nm, own != NULL ? own : "nothing");
        kept += sig_self[i] && !sig_other[i];
    }
    OSSL_PROVIDER_do_all(ctx, adv_prov_cb, &a);
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if (kem_other[i])
            OK(!adv[i], "%s: group %s ceded but still advertised", ph,
               hybrid_kem_table[i].hybrid_name);
    return kept;
}

/* Rows this provider no longer resolves; each must be one the other provider
 * serves (nothing is withdrawn that it does not). Returns the count. */
static int count_ceded_within_oracle(OSSL_LIB_CTX *ctx, const char *ph)
{
    int n = 0;
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if (kem_self[i]
                && kem_owner(ctx, hybrid_kem_table[i].hybrid_name, pin) == NULL) {
            OK(kem_other[i], "%s: KEM %s ceded, but " OTHER " does not serve it",
               ph, hybrid_kem_table[i].hybrid_name);
            n++;
        }
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        if (sig_self[i]
                && sig_owner(ctx, hybrid_sig_table[i].hybrid_name, pin) == NULL) {
            OK(sig_other[i], "%s: SIG %s ceded, but " OTHER " does not serve it",
               ph, hybrid_sig_table[i].hybrid_name);
            n++;
        }
    return n;
}

/* Nothing ceded: this provider resolves exactly what it serves on its own. */
static void check_nothing_ceded(OSSL_LIB_CTX *ctx, const char *ph)
{
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        OK((kem_owner(ctx, hybrid_kem_table[i].hybrid_name, pin) != NULL)
               == kem_self[i],
           "%s: KEM %s: should %sresolve (nothing ceded)", ph,
           hybrid_kem_table[i].hybrid_name, kem_self[i] ? "" : "NOT ");
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        OK((sig_owner(ctx, hybrid_sig_table[i].hybrid_name, pin) != NULL)
               == sig_self[i],
           "%s: SIG %s: should %sresolve (nothing ceded)", ph,
           hybrid_sig_table[i].hybrid_name, sig_self[i] ? "" : "NOT ");
}

/* Rows the other provider still serves in ctx (pinned to it). */
static int other_still_serves(OSSL_LIB_CTX *ctx)
{
    int n = 0;
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        n += kem_other[i] && kem_owner(ctx, hybrid_kem_table[i].hybrid_name,
                                       "provider=" OTHER) != NULL;
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        n += sig_other[i] && other_serves_sig(ctx, &hybrid_sig_table[i]);
    return n;
}

/* load_cnf, or report the phase on stderr. */
static OSSL_LIB_CTX *phase_ctx(const char *ph, const SECT *hyb, const SECT *oth,
                               int hyb_first, const char *list)
{
    OSSL_LIB_CTX *ctx = load_cnf(hyb, oth, hyb_first, list);

    if (ctx == NULL)
        fprintf(stderr, "phase %s: config load failed\n", ph);
    return ctx;
}

int main(void)
{
    const char *mods = getenv("OPENSSL_MODULES");
    const SECT hyb = { HYBRID_TEST_PROV, NULL }, oth = { OTHER, NULL };
    SECT hyb_alias = { "hyb", NULL }, oth_alias = { "oqs", NULL };
    int shared = 0, own = 0, kept_b, kept_c, n_d;
    OSSL_LIB_CTX *ctx;
    size_t i;

    printf("cede-to-providers (table-driven, other provider: " OTHER ")\n");
    printf("=====================================================\n");

    if ((hyb_alias.module = getenv(HYBRID_TEST_MODULE_ENV)) == NULL
            || (oth_alias.module = getenv(OTHER_TEST_MODULE_ENV)) == NULL) {
        fprintf(stderr, HYBRID_TEST_MODULE_ENV " / " OTHER_TEST_MODULE_ENV
                " not set (CMake sets them)\n");
        return 1;
    }

    /* Oracle: what the other provider serves, measured without this provider. */
    if ((ctx = OSSL_LIB_CTX_new()) == NULL)
        return 1;
    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load(ctx, "default") == NULL
            || hybrid_test_require_peer(ctx, OTHER, TEST) == NULL) {
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        shared += kem_other[i] = kem_owner(ctx, hybrid_kem_table[i].hybrid_name,
                                           "provider=" OTHER) != NULL;
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        shared += sig_other[i] = other_serves_sig(ctx, &hybrid_sig_table[i]);
    hybrid_test_libctx_free(ctx);
    printf("  " OTHER " serves %d of our %zu identifiers\n", shared,
           (size_t)(HYBRID_KEM_ALG_COUNT + HYBRID_SIG_ALG_COUNT));

    /* Oracle: what this provider serves on its own (no other provider). */
    setenv(HYBRID_ENV_CEDE_TO_DEFAULT, "0", 1);
    if ((ctx = hybrid_test_cnf_ctx(NULL)) == NULL) {
        fprintf(stderr, "self oracle: config load failed\n");
        return 1;
    }
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        own += kem_self[i] =
            kem_owner(ctx, hybrid_kem_table[i].hybrid_name, pin) != NULL;
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        own += sig_self[i] =
            sig_owner(ctx, hybrid_sig_table[i].hybrid_name, pin) != NULL;
    OSSL_LIB_CTX_free(ctx);
    printf("  this provider serves %d of them on its own\n", own);
    OK(own > 0, "oracle: this provider serves none of its identifiers");
    OK(shared > 0, "oracle: " OTHER " serves none of our identifiers");

    /* Phase A: co-loaded, key unset -- nothing moves. */
    if ((ctx = phase_ctx("A", &hyb, &oth, 0, NULL)) == NULL)
        return 1;
    check_nothing_ceded(ctx, "A");
    OSSL_LIB_CTX_free(ctx);

    /* Phase B: this provider first -- private probe instance. */
    if ((ctx = phase_ctx("B", &hyb, &oth, 1, OTHER)) == NULL)
        return 1;
    kept_b = check_ceded(ctx, hyb.name, "B");
    OSSL_LIB_CTX_free(ctx);

    /* Phase C: other provider first -- its application instance. */
    if ((ctx = phase_ctx("C", &hyb, &oth, 0, OTHER)) == NULL)
        return 1;
    kept_c = check_ceded(ctx, hyb.name, "C");
    OK(kept_c == kept_b, "C: kept %d, phase B kept %d", kept_c, kept_b);
    OSSL_LIB_CTX_free(ctx);

    /* Phase D: other provider first under a name only the app instance has. */
    if ((ctx = phase_ctx("D", &hyb, &oth_alias, 0, oth_alias.name)) == NULL)
        return 1;
    n_d = count_ceded_within_oracle(ctx, "D");
    OK(n_d > 0, "D: nothing ceded to the application instance \"%s\"",
       oth_alias.name);
    OSSL_LIB_CTX_free(ctx);

    /* Phase E: a named provider that cannot be loaded -- fail open. */
    if ((ctx = phase_ctx("E", &hyb, &oth, 1, "no-such-provider")) == NULL)
        return 1;
    check_nothing_ceded(ctx, "E");
    OSSL_LIB_CTX_free(ctx);

    /* Phase F: this provider's own module named, loaded in the app as "hyb". */
    if ((ctx = phase_ctx("F", &hyb_alias, &oth, 1, hyb.name)) == NULL)
        return 1;
    check_nothing_ceded(ctx, "F");
    OSSL_LIB_CTX_free(ctx);

    /* Phase G: both give way, the other's withdrawal by environment, this
     * provider first (private probe instance, which sees the environment too). */
    setenv(OTHER_CEDE_ENV, "1", 1);
    ctx = phase_ctx("G", &hyb, &oth, 1, OTHER);
    unsetenv(OTHER_CEDE_ENV);
    if (ctx == NULL)
        return 1;
    OK(other_still_serves(ctx) == 0, "G: " OTHER " ignores " OTHER_CEDE_ENV
       " (needs the in-repo patch or an " OTHER " that carries it)");
    check_nothing_ceded(ctx, "G");
    OSSL_LIB_CTX_free(ctx);

    printf("  phases B/C: %d ceded to " OTHER ", %d kept; phase D: %d ceded\n",
           own - kept_b, kept_b, n_d);
    printf("Results: %d/%d passed", passed, tests);
    if (failed)
        printf(" (%d FAILED)", failed);
    printf("\n");
    return failed == 0 ? 0 : 1;
}
