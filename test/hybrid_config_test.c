/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Tests the provider's config-driven component property queries
 * (alg1-propquery .. alg4-propquery, one per component slot): each must steer
 * which provider supplies exactly that slot's sub-algorithm. Also tests that a
 * component-providers entry that cannot load fails the hybrid provider's init
 * cleanly (no crash, no use-after-free under ASan) and names the culprit.
 *
 * The routing test is table-driven over every row of every family the build
 * serves (hybrid KEMs, hybrid signatures, composite signatures and KEMs), every
 * component slot of each row, and every provider that is loaded (default, the
 * hybrid provider itself, oqsprovider when it is available). For each (slot,
 * provider) the slot is pinned to that provider through the config key and a
 * keygen of every row is expected to succeed exactly when that provider offers
 * the slot's component: a pin to a provider lacking the component (the hybrid
 * provider implements no component) must fail that row's keygen, a pin to one
 * that has it must not. A row that does not keygen unpinned (its components
 * are not served on this OpenSSL / provider set) is not testable and is
 * counted as such. Component names come from the tables, never from here.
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
#include "prov_util.h"          /* hybrid_test_load/offers/libctx_free */
#include "hybrid_prov.h"
#ifdef HYBRID_COMPOSITE
# include "composite_prov.h"
# include "composite_kem_prov.h"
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
 * Create a unique temporary openssl.cnf loading default + hybrid, with optional
 * extra hybrid-section lines (e.g. the propquery keys). With activate == 0 the
 * hybrid section is only registered, for a later explicit OSSL_PROVIDER_load().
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
            "[p]\ndefault = d\nhybrid = h\n"
            "[d]\nactivate = 1\n"
            "[h]\nmodule = %s/hybrid.so\n"
            /* A ceded row is the default provider's, not ours: routing is
             * observable only on rows this provider serves. */
            "cede-to-default = no\n%s%s",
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

/* One row of any family: its registered name and its component names by slot
 * (slot s is routed by alg<s+1>-propquery). */
typedef struct {
    const char *name;
    unsigned n_comp;
    const char *comp[HYBRID_MAX_COMP];
    int baseline;               /* keygens with no routing keys */
} ROW;

static ROW *rows;
static size_t n_rows;

static int add_row(const char *name, unsigned n, const char *c0, const char *c1,
                   const char *c2, const char *c3)
{
    ROW *r = realloc(rows, (n_rows + 1) * sizeof(*rows));

    if (r == NULL)
        return 0;
    rows = r;
    memset(&rows[n_rows], 0, sizeof(rows[n_rows]));
    rows[n_rows].name = name;
    rows[n_rows].n_comp = n;
    rows[n_rows].comp[0] = c0;
    rows[n_rows].comp[1] = c1;
    rows[n_rows].comp[2] = c2;
    rows[n_rows].comp[3] = c3;
    n_rows++;
    return 1;
}

/* Every row of every family built in, with its component names from the tables.
 * Slot order is the logical component order the config keys index: for a hybrid
 * KEM/signature alg1/alg2 as tabled; for a composite the classical half is alg1
 * and the PQ half alg2 (composite_keymgmt.c). */
static int collect_rows(void)
{
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const HYBRID_KEM_INFO *k = &hybrid_kem_table[i];

        if (!add_row(k->hybrid_name, k->n_comp, k->component[0].name,
                     k->component[1].name,
                     k->n_comp > 2 ? k->component[2].name : NULL,
                     k->n_comp > 3 ? k->component[3].name : NULL))
            return 0;
    }
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *g = &hybrid_sig_table[i];

        if (!add_row(g->hybrid_name, HYBRID_SIG_NCOMP, g->alg1_name,
                     g->alg2_name, NULL, NULL))
            return 0;
    }
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        if (!add_row(composite_sig_table[i].name, 2,
                     composite_sig_table[i].trad_alg,
                     composite_sig_table[i].pq_alg, NULL, NULL))
            return 0;
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        /* The table names the RSA combos' padding ("RSA-OAEP"); the key the
         * provider generates for them is a plain RSA key
         * (composite_kem_keymgmt.c), which is the algorithm routed. */
        if (!add_row(composite_kem_table[i].name, 2,
                     strcmp(composite_kem_table[i].trad_alg, "RSA-OAEP") == 0
                         ? "RSA" : composite_kem_table[i].trad_alg,
                     composite_kem_table[i].pq_alg, NULL, NULL))
            return 0;
#endif
    return 1;
}

/* Load cnf (hybrid_extra) into a fresh libctx, with oqsprovider beside it when
 * with_oqs. NULL on failure; release with hybrid_test_libctx_free(). */
static OSSL_LIB_CTX *new_libctx(const char *hybrid_extra, int with_oqs)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = NULL;
    int ok = 0;

    if (!make_cnf(cnf, sizeof(cnf), hybrid_extra, 1))
        return NULL;
    if ((libctx = OSSL_LIB_CTX_new()) != NULL
            && OSSL_LIB_CTX_load_config(libctx, cnf)
            && OSSL_PROVIDER_available(libctx, "hybrid")
            && (!with_oqs || hybrid_test_load(libctx, "oqsprovider") != NULL))
        ok = 1;
    remove(cnf);
    if (!ok) {
        hybrid_test_libctx_free(libctx);
        ERR_clear_error();
        return NULL;
    }
    return libctx;
}

/* Keygen of row `name`, served by the hybrid provider (not a co-loaded peer or
 * the default's native algorithm of the same name). 1 if it succeeds. */
static int keygen_row(OSSL_LIB_CTX *libctx, const char *name)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, name,
                                                   "provider=hybrid");
    EVP_PKEY *pkey = NULL;
    int ok = 0;

    if (ctx != NULL && EVP_PKEY_keygen_init(ctx) > 0)
        ok = (EVP_PKEY_keygen(ctx, &pkey) > 0);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    return ok;
}

/*
 * Pin slot `slot` to provider `prov` via its config key and keygen every
 * testable row that has that slot: success is expected exactly when `prov`
 * offers the slot's component. Mismatches are reported by row. Returns the
 * mismatch count; *checked counts the rows exercised.
 */
static int check_pin(unsigned slot, const char *prov, int with_oqs,
                     size_t *checked)
{
    static const char *const keys[HYBRID_MAX_COMP] = HYBRID_CONF_ALGN_PROPQUERY;
    char extra[128], propq[64];
    OSSL_LIB_CTX *libctx;
    size_t i;
    int bad = 0;

    snprintf(propq, sizeof(propq), "provider=%s", prov);
    snprintf(extra, sizeof(extra), "%s = %s\n", keys[slot], propq);
    *checked = 0;
    if ((libctx = new_libctx(extra, with_oqs)) == NULL)
        return -1;
    for (i = 0; i < n_rows; i++) {
        int want, got;

        if (!rows[i].baseline || slot >= rows[i].n_comp)
            continue;
        want = hybrid_test_offers(libctx, rows[i].comp[slot], propq);
        got = keygen_row(libctx, rows[i].name);
        (*checked)++;
        if (got != want) {
            printf("\n    %s: %s=%s, component %s %s: keygen %s", rows[i].name,
                   keys[slot], propq, rows[i].comp[slot],
                   want ? "offered" : "not offered",
                   got ? "succeeded" : "failed");
            bad++;
        }
    }
    hybrid_test_libctx_free(libctx);
    return bad;
}

int main(void)
{
    module_dir = getenv("OPENSSL_MODULES");
    if (module_dir == NULL)
        module_dir = ".";

    printf("hybrid-provider config-driven component selection tests\n");
    printf("=======================================================\n");

    /* oqsprovider is an optional peer: its rows are tested when it loads. */
    {
        OSSL_LIB_CTX *probe = new_libctx("", 1);
        int with_oqs = probe != NULL;
        size_t base_ok = 0, i, checked;
        unsigned slot, pi;
        const char *provs[] = { "default", "oqsprovider", "hybrid" };

        if (!with_oqs) {
            printf("  (oqsprovider not available: its pins are not tested)\n");
            probe = new_libctx("", 0);
        }
        if (probe == NULL) {
            printf("FAIL: cannot load default+hybrid from the cnf\n");
            return 1;
        }
        if (!collect_rows()) {
            printf("FAIL: out of memory\n");
            return 1;
        }
        /* Baseline: which rows are testable on this OpenSSL / provider set. */
        for (i = 0; i < n_rows; i++) {
            rows[i].baseline = keygen_row(probe, rows[i].name);
            base_ok += rows[i].baseline;
        }
        hybrid_test_libctx_free(probe);
        printf("  %zu of %zu rows keygen unrouted; the rest are not served "
               "here and are not tested\n", base_ok, n_rows);

        TEST_START("rows keygen with no routing keys");
        if (base_ok > 0) TEST_PASS();
        else TEST_FAIL("no row keygens: nothing to route");

        for (slot = 0; slot < HYBRID_MAX_COMP; slot++) {
            for (pi = 0; pi < sizeof(provs) / sizeof(provs[0]); pi++) {
                char name[96];
                int bad;

                if (!with_oqs && strcmp(provs[pi], "oqsprovider") == 0)
                    continue;
                snprintf(name, sizeof(name),
                         "alg%u-propquery = provider=%s over every row",
                         slot + 1, provs[pi]);
                TEST_START(name);
                bad = check_pin(slot, provs[pi], with_oqs, &checked);
                if (bad < 0) {
                    TEST_FAIL("cannot set up the libctx");
                } else if (checked == 0) {
                    /* No row has this slot (e.g. alg4 with no 4-component row)
                     * or none is testable: nothing to assert, say so. */
                    pass_count++;
                    printf("PASS (no row has slot %u)\n", slot + 1);
                } else if (bad == 0) {
                    pass_count++;
                    printf("PASS (%zu rows)\n", checked);
                } else {
                    TEST_FAIL("routing key not applied to its slot");
                }
            }
        }
        free(rows);
    }

    /* Private component context loads and activates. (Not a lone "default":
     * OpenSSL's provider-config parser treats a value naming a section as a
     * section reference, and "default" is the cnf's implicit top section.) */
    TEST_START("component-providers = default, -> hybrid active");
    if (hybrid_active("component-providers = default,\n") == 1)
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
