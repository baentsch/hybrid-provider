/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests the provider's config-driven component property queries
 * (alg1-propquery / alg2-propquery): they must independently steer which
 * provider supplies the PQ and classic sub-algorithms. Also tests that a
 * component-providers entry that cannot load fails the hybrid provider's init
 * cleanly (no crash, no use-after-free under ASan) and names the culprit.
 *
 * The probe relies on the fact that the hybrid provider itself implements
 * neither ML-KEM nor X25519: forcing a component to "provider=hybrid" via
 * config must make exactly that component's keygen fail, while the other
 * component is unaffected.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <openssl/provider.h>
#include "tmp_util.h"           /* hybrid_test_tmpfile */
#include "prov_util.h"          /* HYBRID_TEST_PLATFORM */
#include "hybrid_prov.h"        /* hybrid_sig_table */
#include "key_util.h"           /* HYBRID_TEST_PROPQ, hybrid_test_keygen/reimport */
#ifdef HYBRID_COMPOSITE
# include <openssl/core_names.h>
# include <openssl/params.h>
# include "composite_prov.h"   /* composite_sig_table */
#endif

static int test_count, pass_count, fail_count;

#define TEST_START(n) do { test_count++; \
    printf("  TEST %d: %s ... ", test_count, n); fflush(stdout); } while (0)
#define TEST_PASS()  do { pass_count++; printf("PASS\n"); } while (0)
#define TEST_FAIL(m) do { fail_count++; printf("FAIL: %s\n", m); } while (0)

static const char *module_dir;

/* No provider module by this name exists anywhere on the search path. */
#define BOGUS_PROVIDER "no-such-component-provider"

/*
 * Create a unique temporary openssl.cnf loading the platform + hybrid, with
 * optional extra hybrid-section lines (e.g. the propquery keys). With
 * activate == 0 the hybrid section is only registered, for a later explicit
 * OSSL_PROVIDER_load().
 * Its path goes to path[pathsz]; the caller removes the file. Returns 1 on
 * success (no file is left behind on failure).
 */
static int make_cnf(char *path, size_t pathsz, const char *hybrid_extra,
                    int activate)
{
    FILE *f = hybrid_test_tmpfile(path, pathsz, "hybrid_cfg_test");

    if (f == NULL)
        return 0;
    fprintf(f,
            "openssl_conf = c\n"
            "[c]\nproviders = p\n"
            "[p]\n" HYBRID_TEST_PLATFORM " = d\nhybrid = h\n"
            "[d]\nactivate = 1\n"
            "[h]\nmodule = %s/hybrid.so\n%s%s",
            module_dir, activate ? "activate = 1\n" : "",
            hybrid_extra ? hybrid_extra : "");
    if (fclose(f) != 0) {
        remove(path);
        return 0;
    }
    return 1;
}

/*
 * Register the hybrid provider from a cnf without activating it, then load it
 * explicitly. (A cnf "activate = 1" failure is dropped by OpenSSL without an
 * error, even with config_diagnostics; an explicit load reports init errors.)
 * Returns 1 if the load failed AND an error's data contains `needle`.
 */
static int load_fails_naming(const char *hybrid_extra, const char *needle)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    const char *data;
    int flags, named = 0;

    if (!make_cnf(cnf, sizeof(cnf), hybrid_extra, 0))
        return 0;
    if ((libctx = OSSL_LIB_CTX_new()) != NULL
            && OSSL_LIB_CTX_load_config(libctx, cnf)) {
        prov = OSSL_PROVIDER_load(libctx, "hybrid");
        while (ERR_get_error_all(NULL, NULL, NULL, &data, &flags) != 0)
            if ((flags & ERR_TXT_STRING) != 0 && strstr(data, needle) != NULL)
                named = 1;
    }
    OSSL_PROVIDER_unload(prov);
    OSSL_LIB_CTX_free(libctx);
    ERR_clear_error();
    remove(cnf);
    return prov == NULL && named;
}

/* Load cnf into a fresh libctx; return 1 if the hybrid provider activated.
 * (A keygen probe cannot tell: "?provider=hybrid" falls back to default.) */
static int hybrid_active(const char *hybrid_extra)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = NULL;
    int ok = 0;

    if (!make_cnf(cnf, sizeof(cnf), hybrid_extra, 1))
        return -1;
    if ((libctx = OSSL_LIB_CTX_new()) != NULL
            && OSSL_LIB_CTX_load_config(libctx, cnf))
        ok = OSSL_PROVIDER_available(libctx, "hybrid");
    OSSL_LIB_CTX_free(libctx);
    ERR_clear_error();
    remove(cnf);
    return ok;
}

/* Load cnf into a fresh libctx and try to keygen the hybrid; return 1 if ok. */
static int keygen_ok(const char *hybrid_extra)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    int ok = 0;

    if (!make_cnf(cnf, sizeof(cnf), hybrid_extra, 1))
        return -1;
    if ((libctx = OSSL_LIB_CTX_new()) == NULL
            || !OSSL_LIB_CTX_load_config(libctx, cnf))
        goto end;
    ctx = EVP_PKEY_CTX_new_from_name(libctx, "X25519MLKEM768",
                                     "?provider=hybrid");
    if (ctx != NULL && EVP_PKEY_keygen_init(ctx) > 0)
        ok = (EVP_PKEY_keygen(ctx, &pkey) > 0);
end:
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    OSSL_LIB_CTX_free(libctx);
    ERR_clear_error();
    remove(cnf);
    return ok;
}

/* A libctx loaded from the cnf with `extra` hybrid-section lines (NULL:
 * none), with every role provider beside it as a component source (best
 * effort; prov_util.h). NULL on failure. */
static OSSL_LIB_CTX *routed_ctx(const char *extra)
{
    OSSL_LIB_CTX *libctx = hybrid_test_cnf_ctx(extra);

    if (libctx != NULL)
        hybrid_test_roles_load(libctx, HYBRID_TEST_ALL);
    return libctx;
}

/* The cnf line routing slot `slot` (alg<slot+1>-propquery) to `propq`, into
 * buf (HYBRID_TEST_LABEL_MAX). 0 if it does not fit. */
static int route_line(char *buf, size_t len, unsigned slot, const char *propq)
{
    static const char *const keys[HYBRID_MAX_COMP] = HYBRID_CONF_ALGN_PROPQUERY;
    int n;

    if (slot >= HYBRID_MAX_COMP)
        return 0;
    n = snprintf(buf, len, "%s = %s\n", keys[slot], propq);
    return n > 0 && (size_t)n < len;
}

/* Whether `k` (a key pair of `alg`) imports into a libctx whose slot `slot`
 * is routed to the hybrid provider, which implements no component: 1 if it
 * does, 0 if refused, -1 on setup failure. */
static int imports_routed_to_hybrid(const char *alg, EVP_PKEY *k,
                                    unsigned slot)
{
    char extra[HYBRID_TEST_LABEL_MAX];
    OSSL_LIB_CTX *libctx;
    EVP_PKEY *imported;

    if (!route_line(extra, sizeof(extra), slot, HYBRID_TEST_PROPQ)
            || (libctx = routed_ctx(extra)) == NULL)
        return -1;
    imported = hybrid_test_reimport(libctx, alg, k, EVP_PKEY_KEYPAIR);
    EVP_PKEY_free(imported);
    hybrid_test_libctx_free(libctx);
    return imported != NULL;
}

/*
 * The routing of a DER-decoded classical component (#238). For each kind of
 * classical component in the hybrid signatures (hybrid_component_is_classical:
 * EC, RSA), the first row with one that keygens here: its key pair, imported
 * again, is accepted unrouted and refused with either slot routed to the hybrid
 * provider. Returns 1 pass, 0 fail, -1 skip (reason printed).
 */
static int check_classical_import_routing(void)
{
    const char *seen[HYBRID_SIG_ALG_COUNT];
    size_t n_seen = 0, i, j;
    OSSL_LIB_CTX *base = routed_ctx(NULL);
    int ok = base != NULL;

    for (i = 0; ok && i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *g = &hybrid_sig_table[i];
        const char *name[HYBRID_SIG_NCOMP] = { g->alg1_name, g->alg2_name };
        const char *group[HYBRID_SIG_NCOMP] = { g->alg1_group, g->alg2_group };
        EVP_PKEY *k, *again;
        unsigned s, t;

        for (s = 0; s < HYBRID_SIG_NCOMP; s++)
            if (hybrid_component_is_classical(name[s], group[s]))
                break;
        if (s == HYBRID_SIG_NCOMP)
            continue;
        for (j = 0; j < n_seen && strcmp(seen[j], name[s]) != 0; j++)
            ;
        if (j < n_seen || (k = hybrid_test_keygen(base, g->hybrid_name)) == NULL)
            continue;                   /* kind covered, or PQ half absent */
        seen[n_seen++] = name[s];
        again = hybrid_test_reimport(base, g->hybrid_name, k, EVP_PKEY_KEYPAIR);
        if (again == NULL) {
            printf("(%s refused unrouted) ", g->hybrid_name);
            ok = 0;
        }
        EVP_PKEY_free(again);
        for (t = 0; ok && t < HYBRID_SIG_NCOMP; t++)
            if (imports_routed_to_hybrid(g->hybrid_name, k, t) != 0) {
                printf("(%s %s, alg%u routed) ", g->hybrid_name, name[s], t + 1);
                ok = 0;
            }
        EVP_PKEY_free(k);
    }
    hybrid_test_libctx_free(base);
    if (ok && n_seen == 0) {
        printf("SKIP (no hybrid signature with a classical half keygens here)\n");
        return -1;
    }
    if (ok)
        printf("[");
    for (j = 0; ok && j < n_seen; j++)
        printf("%s%s", j > 0 ? " " : "", seen[j]);
    if (ok)
        printf("] ");
    return ok;
}

#if defined(HYBRID_COMPOSITE) && defined(OSSL_CAPABILITY_TLS_SIGALG_NAME)
/* TLS-SIGALG callback: count the composite signatures among the names. */
static int count_composite_sigalg(const OSSL_PARAM params[], void *arg)
{
    const OSSL_PARAM *p = OSSL_PARAM_locate_const(params,
                                                  OSSL_CAPABILITY_TLS_SIGALG_NAME);
    const char *name;
    size_t i;

    if (p != NULL && OSSL_PARAM_get_utf8_string_ptr(p, &name))
        for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
            if (OPENSSL_strcasecmp(name, composite_sig_table[i].name) == 0)
                ++*(size_t *)arg;
    return 1;
}

/* How many composite TLS sigalgs the hybrid provider advertises in a libctx
 * loaded from the cnf with `extra` hybrid-section lines; -1 on setup failure. */
static long composite_sigalgs(const char *extra)
{
    OSSL_LIB_CTX *libctx = routed_ctx(extra);
    OSSL_PROVIDER *prov;
    size_t n = 0;

    if (libctx == NULL)
        return -1;
    if ((prov = OSSL_PROVIDER_load(libctx, "hybrid")) != NULL) {
        (void)OSSL_PROVIDER_get_capabilities(prov, "TLS-SIGALG",
                                             count_composite_sigalg, &n);
        OSSL_PROVIDER_unload(prov);
    }
    hybrid_test_libctx_free(libctx);
    ERR_clear_error();
    return prov != NULL ? (long)n : -1;
}
#endif

/*
 * The composite TLS sigalgs follow the routing (#239): with either half routed
 * to a provider that lacks it (the hybrid provider implements no component),
 * none is advertised. Returns 1 pass, 0 fail, -1 skip (reason printed).
 */
static int check_composite_tls_routing(void)
{
#if defined(HYBRID_COMPOSITE) && defined(OSSL_CAPABILITY_TLS_SIGALG_NAME)
    /* A composite's halves by slot: alg1 traditional, alg2 PQ (as in
     * composite_caps.c / composite_keymgmt.c). */
    static const char *const halves[] = { "traditional", "PQ" };
    long base = composite_sigalgs(NULL), n;
    char extra[HYBRID_TEST_LABEL_MAX];
    unsigned slot;

    if (base == 0) {
        printf("SKIP (no composite TLS sigalg is advertised here)\n");
        return -1;
    }
    if (base < 0)
        return 0;
    for (slot = 0; slot < sizeof(halves) / sizeof(halves[0]); slot++) {
        if (!route_line(extra, sizeof(extra), slot, HYBRID_TEST_PROPQ))
            return 0;
        if ((n = composite_sigalgs(extra)) != 0) {
            printf("(%ld advertised, alg%u = %s half routed) ", n, slot + 1,
                   halves[slot]);
            return 0;
        }
    }
    return 1;
#else
    printf("SKIP (built without composite or TLS-SIGALG capabilities)\n");
    return -1;
#endif
}

int main(void)
{
    int r;

    module_dir = getenv("OPENSSL_MODULES");
    if (module_dir == NULL)
        module_dir = ".";

    printf("hybrid-provider config-driven component selection tests\n");
    printf("=======================================================\n");

    /* Baseline: no config keys -> components fall back to default. */
    TEST_START("no propquery keys -> keygen succeeds");
    if (keygen_ok("") == 1) TEST_PASS();
    else TEST_FAIL("baseline keygen should succeed");

    /* Both components explicitly from the platform via config. The routing is
     * under test, not the source: the platform is the one provider this cnf
     * loads beside hybrid (prov_util.h, HYBRID_TEST_PLATFORM). */
    TEST_START("pq+classic = provider=default -> keygen succeeds");
    if (keygen_ok("alg2-propquery = " HYBRID_TEST_PLATFORM_PROPQ "\n"
                  "alg1-propquery = " HYBRID_TEST_PLATFORM_PROPQ "\n") == 1)
        TEST_PASS();
    else TEST_FAIL("explicit default routing should succeed");

    /* Force only the PQ component to the hybrid provider (which has no
     * ML-KEM): keygen must fail -- proves alg2-propquery is applied. */
    TEST_START("pq = provider=hybrid (no ML-KEM there) -> keygen fails");
    if (keygen_ok("alg2-propquery = provider=hybrid\n") == 0) TEST_PASS();
    else TEST_FAIL("alg2-propquery was not applied to the PQ component");

    /* Force only the classic component to hybrid (no X25519 there): keygen
     * must fail independently -- proves alg1-propquery is applied. */
    TEST_START("classic = provider=hybrid (no X25519 there) -> keygen fails");
    if (keygen_ok("alg1-propquery = provider=hybrid\n") == 0) TEST_PASS();
    else TEST_FAIL("alg1-propquery was not applied to the classic component");

    TEST_START("either slot = provider=hybrid -> classical key pair refused");
    if ((r = check_classical_import_routing()) == 1) TEST_PASS();
    else if (r < 0) test_count--;
    else TEST_FAIL("the routing was not applied to an imported classical half");

    TEST_START("either half = provider=hybrid -> no composite TLS sigalg");
    if ((r = check_composite_tls_routing()) == 1) TEST_PASS();
    else if (r < 0) test_count--;
    else TEST_FAIL("composite sigalgs advertised despite the routing");

    /* Private component context loads and activates. (Not a lone "default":
     * OpenSSL's provider-config parser treats a value naming a section as a
     * section reference, and "default" is the cnf's implicit top section.) */
    TEST_START("component-providers = default, -> hybrid active");
    if (hybrid_active("component-providers = " HYBRID_TEST_PLATFORM ",\n") == 1)
        TEST_PASS();
    else TEST_FAIL("private component context with default should activate");

    /* An unloadable component provider AFTER one that loaded: init must fail
     * cleanly. Regression: the error path freed the private context but kept
     * the loaded handle, which teardown then unloaded again after the context
     * was gone (segfault at exit in the field; leak report under ASan, where
     * the explicit-load test below then fails). */
    TEST_START("component-providers = default <bogus> -> hybrid unavailable");
    if (hybrid_active("component-providers = default " BOGUS_PROVIDER "\n") == 0)
        TEST_PASS();
    else TEST_FAIL("hybrid must not activate with an unloadable component");

    TEST_START("component-providers = <bogus> (first) -> hybrid unavailable");
    if (hybrid_active("component-providers = " BOGUS_PROVIDER " default\n") == 0)
        TEST_PASS();
    else TEST_FAIL("hybrid must not activate with an unloadable component");

    /* The failure must be diagnosable: the error names the provider. */
    TEST_START("unloadable component provider is named in the error");
    if (load_fails_naming("component-providers = default " BOGUS_PROVIDER "\n",
                          BOGUS_PROVIDER))
        TEST_PASS();
    else TEST_FAIL("explicit load should fail with an error naming the provider");

    printf("\n=======================================================\n");
    printf("Results: %d/%d passed", pass_count, test_count);
    if (fail_count) printf(" (%d FAILED)", fail_count);
    printf("\n");
    return fail_count == 0 ? 0 : 1;
}
