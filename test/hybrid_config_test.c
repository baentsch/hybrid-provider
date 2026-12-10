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
 * component slot of each row, and every provider the test knows: the platform
 * and every role provider (prov_util.h). For each
 * (slot, provider) the slot is pinned to that provider through the config key,
 * and each use of the key is expected to succeed exactly when that provider
 * offers the slot's component: a pin to a provider lacking the component (a
 * role provider that did not load offers none) must fail, a pin to one that
 * has it must not. The uses checked:
 *   - keygen of every row;
 *   - import of a key generated unpinned (its public key and its key pair,
 *     each exported with EVP_PKEY_todata), and the export of an imported key,
 *     which must give back the same parameters;
 *   - TLS advertising: a row the provider advertises unpinned as a TLS group
 *     or signature algorithm stays advertised exactly when the pin leaves its
 *     components operable.
 * The output starts with the libcrypto and provider versions. Mismatches are
 * printed per row; with HYBRID_TEST_VERBOSE set (not "0"), every check is
 * printed, one line per row, pin and use.
 *
 * Two documented limits (USAGE.md, "Selecting component providers") are
 * reported as NOTEs, not checked:
 *   - a hybrid KEM with a component that supplies no raw private key (the EC
 *     family, curveSM2 included; probed) has no key-pair export, as the
 *     default provider's MLX KEMs, so only its public key is imported;
 *   - where libcrypto picks decoders regardless of the property query (below
 *     OpenSSL 3.5; probed, not assumed), an RSA component's public key, which
 *     the provider decodes from DER, imports whatever its routing.
 * A row
 * is untestable only for a probe-detected reason (avail_util.h): the hybrid
 * provider does not serve it here, or no loaded provider offers one of its
 * version-dependent components. Each such row is reported as a SKIP; every
 * other row must keygen unpinned. Component names come from the tables, never
 * from here.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/decoder.h>
#include "tmp_util.h"           /* hybrid_test_tmpfile */
#include "prov_util.h"          /* HYBRID_TEST_PLATFORM, hybrid_test_load/offers */
#include "hybrid_prov.h"
#ifdef HYBRID_COMPOSITE
# include "composite_sig_prov.h"
# include "composite_kem_prov.h"
#endif
#include "avail_util.h"         /* hybrid_test_unavailable */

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
 * success (no file is left behind on failure). Its own writer, not
 * hybrid_test_cnf_ctx: that one always activates, and cannot tell a setup
 * failure from a refused activation. Load it with load_cnf.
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
            "[h]\n"
            /* A ceded row is the default provider's, not ours: routing is
             * observable only on rows this provider serves. */
            "cede-to-default = no\n%s%s",
            activate ? "activate = 1\n" : "",
            hybrid_extra ? hybrid_extra : "");
    if (fclose(f) != 0) {
        remove(path);
        return 0;
    }
    return 1;
}

/* A fresh libctx loaded from cnf, searching module_dir for the providers (the
 * cnf names them without a "module" line, see make_cnf); NULL on failure. */
static OSSL_LIB_CTX *load_cnf(const char *cnf)
{
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();

    if (libctx != NULL
            && (!OSSL_PROVIDER_set_default_search_path(libctx, module_dir)
                || !OSSL_LIB_CTX_load_config(libctx, cnf))) {
        OSSL_LIB_CTX_free(libctx);
        libctx = NULL;
    }
    return libctx;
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
    if ((libctx = load_cnf(cnf)) != NULL) {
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
    if ((libctx = load_cnf(cnf)) != NULL)
        ok = OSSL_PROVIDER_available(libctx, "hybrid");
    OSSL_LIB_CTX_free(libctx);
    ERR_clear_error();
    remove(cnf);
    return ok;
}

/* An algorithm of any family whose components the config keys route: its
 * registered name, its component names by slot (slot s is routed by
 * alg<s+1>-propquery), and what it does with no routing keys. */
typedef struct {
    const char *name;
    unsigned n_comp;
    const char *comp[HYBRID_MAX_COMP];
    int baseline;               /* keygens with no routing keys */
    EVP_PKEY *key;              /* that key */
    OSSL_PARAM *pub, *pair;     /* its export (EVP_PKEY_todata) */
    const HYBRID_KEM_INFO *kem; /* its hybrid KEM table row, or NULL */
    int tls;                    /* advertised as a TLS group / sigalg */
} ROUTED_ALG;

static ROUTED_ALG *rows;
static size_t n_rows;

static int add_row(const char *name, unsigned n, const char *c0, const char *c1,
                   const char *c2, const char *c3)
{
    ROUTED_ALG *r = realloc(rows, (n_rows + 1) * sizeof(*rows));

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
        rows[n_rows - 1].kem = k;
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
        /* The table names the RSA combos' padding; the key the provider
         * generates for them is a plain RSA key of trad_rsa_bits
         * (composite_keymgmt.c), which is the algorithm routed. */
        if (!add_row(composite_kem_table[i].name, 2,
                     composite_kem_table[i].trad_rsa_bits > 0
                         ? "RSA" : composite_kem_table[i].trad_alg,
                     composite_kem_table[i].pq_alg, NULL, NULL))
            return 0;
#endif
    return 1;
}

/* The config key routing slot `slot` (alg<slot+1>-propquery). */
static const char *route_key(unsigned slot)
{
    static const char *const keys[HYBRID_MAX_COMP] = HYBRID_CONF_ALGN_PROPQUERY;

    return slot < HYBRID_MAX_COMP ? keys[slot] : NULL;
}

/* The cnf line routing slot `slot` to `propq`, into buf
 * (HYBRID_TEST_LABEL_MAX). 0 if it does not fit. */
static int route_line(char *buf, size_t len, unsigned slot, const char *propq)
{
    int n;

    if (route_key(slot) == NULL)
        return 0;
    n = snprintf(buf, len, "%s = %s\n", route_key(slot), propq);
    return n > 0 && (size_t)n < len;
}

/* The platform + hybrid cnf (hybrid_test_cnf_ctx) with cede-to-default off
 * (a ceded row is the default provider's, not ours: routing is observable only
 * on rows this provider serves) and `extra` hybrid-section lines, with every
 * role provider beside it (best effort: one that does not load offers nothing,
 * which its pins then check). NULL on failure; release with
 * hybrid_test_libctx_free(). */
static OSSL_LIB_CTX *new_libctx(const char *extra)
{
    char lines[2 * HYBRID_TEST_LABEL_MAX];
    OSSL_LIB_CTX *libctx;
    int n;

    n = snprintf(lines, sizeof(lines), "%s = no\n%s",
                 HYBRID_CONF_CEDE_TO_DEFAULT, extra != NULL ? extra : "");
    if (n < 0 || (size_t)n >= sizeof(lines)
            || (libctx = hybrid_test_cnf_ctx(lines)) == NULL)
        return NULL;
    if (!OSSL_PROVIDER_available(libctx, "hybrid")) {
        hybrid_test_libctx_free(libctx);
        ERR_clear_error();
        return NULL;
    }
    hybrid_test_roles_load(libctx, HYBRID_TEST_ALL);
    return libctx;
}

/* Whether row `name` keygens in the hybrid provider (hybrid_test_keygen: not a
 * co-loaded peer or the default's native algorithm of the same name). */
static int keygen_row(OSSL_LIB_CTX *libctx, const char *name)
{
    EVP_PKEY *pkey = hybrid_test_keygen(libctx, name);

    EVP_PKEY_free(pkey);
    ERR_clear_error();          /* a refused row is an expected outcome */
    return pkey != NULL;
}

/* Whether every parameter of `a` is in `b` with the same type and bytes. */
static int params_in(const OSSL_PARAM *a, const OSSL_PARAM *b)
{
    const OSSL_PARAM *q;

    for (; a->key != NULL; a++)
        if ((q = OSSL_PARAM_locate_const(b, a->key)) == NULL
                || q->data_type != a->data_type
                || q->data_size != a->data_size
                || (a->data_size > 0
                    && memcmp(q->data, a->data, a->data_size) != 0))
            return 0;
    return 1;
}

/* Row key `k`'s selection `sel` re-imported as row `name` into `libctx`
 * (hybrid_test_reimport), then exported again: -1 if the import is refused, 1
 * if the export gives back `params` (k's own export), 0 if it does not. */
static int import_export(OSSL_LIB_CTX *libctx, const char *name, EVP_PKEY *k,
                         int sel, const OSSL_PARAM *params)
{
    EVP_PKEY *pkey = hybrid_test_reimport(libctx, name, k, sel);
    OSSL_PARAM *out = NULL;
    int same;

    if (pkey == NULL)
        return -1;
    same = EVP_PKEY_todata(pkey, sel, &out) > 0
           && params_in(params, out) && params_in(out, params);
    OSSL_PARAM_free(out);
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    return same;
}

/* The TLS group and signature-algorithm names the hybrid provider advertises
 * in a libctx. */
typedef struct {
    char **name;
    size_t n;
    int oom;
} TLS_NAMES;

static int tls_name_cb(const OSSL_PARAM params[], void *arg)
{
    static const char *const keys[] = {
        OSSL_CAPABILITY_TLS_GROUP_NAME,
#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME
        OSSL_CAPABILITY_TLS_SIGALG_NAME,
#endif
    };
    TLS_NAMES *t = arg;
    const OSSL_PARAM *p;
    const char *v;
    char **grown;
    size_t k;

    for (k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
        if ((p = OSSL_PARAM_locate_const(params, keys[k])) == NULL
                || !OSSL_PARAM_get_utf8_string_ptr(p, &v))
            continue;
        if ((grown = realloc(t->name, (t->n + 1) * sizeof(*grown))) == NULL
                || (grown[t->n] = OPENSSL_strdup(v)) == NULL) {
            if (grown != NULL)
                t->name = grown;
            t->oom = 1;
            return 0;
        }
        t->name = grown;
        t->n++;
    }
    return 1;
}

static void tls_names_free(TLS_NAMES *t)
{
    size_t i;

    for (i = 0; i < t->n; i++)
        OPENSSL_free(t->name[i]);
    free(t->name);
    memset(t, 0, sizeof(*t));
}

/* Collect the hybrid provider's TLS names in `libctx` into *t. 0 on failure. */
static int tls_names(OSSL_LIB_CTX *libctx, TLS_NAMES *t)
{
    struct hybrid_test_find_prov f = { "hybrid", NULL };

    memset(t, 0, sizeof(*t));
    OSSL_PROVIDER_do_all(libctx, hybrid_test_find_prov_cb, &f);
    if (f.prov == NULL)
        return 0;
    (void)OSSL_PROVIDER_get_capabilities(f.prov, "TLS-GROUP", tls_name_cb, t);
#ifdef OSSL_CAPABILITY_TLS_SIGALG_NAME
    (void)OSSL_PROVIDER_get_capabilities(f.prov, "TLS-SIGALG", tls_name_cb, t);
#endif
    ERR_clear_error();
    return !t->oom;
}

static int tls_has(const TLS_NAMES *t, const char *name)
{
    size_t i;

    for (i = 0; i < t->n; i++)
        if (OPENSSL_strcasecmp(t->name[i], name) == 0)
            return 1;
    return 0;
}

/* The component (its group, if it has one) of hybrid KEM row `r` that
 * supplies no raw private key, so the row has no key-pair export
 * (key_util.h, hybrid_test_comp_raw_priv), or NULL. */
static const char *no_raw_priv_comp(OSSL_LIB_CTX *libctx, const ROUTED_ALG *r)
{
    unsigned c;

    if (r->kem == NULL)
        return NULL;
    for (c = 0; c < r->kem->n_comp; c++)
        if (hybrid_test_comp_raw_priv(libctx, r->kem->component[c].name,
                                      r->kem->component[c].group) == 0)
            return r->kem->component[c].group != NULL
                   ? r->kem->component[c].group : r->kem->component[c].name;
    return NULL;
}

/* Row `r` with no routing keys: keygen, and export the key (public key and
 * key pair) for the pins to import. A servable row must do both, unless it is
 * a hybrid KEM whose key pair has no export (no_raw_priv_comp): 0 (reported)
 * if it does not. */
static int baseline_row(OSSL_LIB_CTX *libctx, ROUTED_ALG *r)
{
    EVP_PKEY *pkey = hybrid_test_keygen(libctx, r->name);

    if (pkey == NULL) {
        printf("  %s: servable but does not keygen unpinned\n", r->name);
        ERR_print_errors_fp(stdout);
        return 1;
    }
    r->baseline = 1;
    if (EVP_PKEY_todata(pkey, EVP_PKEY_PUBLIC_KEY, &r->pub) <= 0
            || (EVP_PKEY_todata(pkey, EVP_PKEY_KEYPAIR, &r->pair) <= 0
                && no_raw_priv_comp(libctx, r) == NULL)) {
        printf("  %s: servable but does not export its %s\n", r->name,
               r->pub == NULL ? "public key" : "key pair");
        r->baseline = 0;
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        return 0;
    }
    ERR_clear_error();
    r->key = pkey;
    return 1;
}

/*
 * Whether libcrypto picks decoders regardless of the property query: an RSA
 * public-key decoder is found under a query naming the hybrid provider, which
 * has none. (Below OpenSSL 3.5 the query does not restrict the decoders.) The
 * provider decodes an RSA component's public key from DER
 * (hybrid_component_d2i_rsa_pub), so there its routing cannot refuse it.
 */
static int decoders_ignore_propq(OSSL_LIB_CTX *libctx)
{
    EVP_PKEY *pk = NULL;
    OSSL_DECODER_CTX *dctx =
        OSSL_DECODER_CTX_new_for_pkey(&pk, "DER", "type-specific", "RSA",
                                      EVP_PKEY_PUBLIC_KEY, libctx,
                                      HYBRID_TEST_PROPQ);
    int ignored = dctx != NULL && OSSL_DECODER_CTX_get_num_decoders(dctx) > 0;

    OSSL_DECODER_CTX_free(dctx);
    ERR_clear_error();
    return ignored;
}

static int rsa_pub_unrouted;    /* decoders_ignore_propq() in this libcrypto */
static int verbose;             /* HYBRID_TEST_VERBOSE: print every check */

/* What one pin did: per use, the rows exercised and the mismatches. */
typedef struct {
    size_t keygen, keygen_bad, import, import_bad, tls, tls_bad;
} PIN_RESULT;

/* One check of one row under one pin: printed if it went wrong, and with
 * HYBRID_TEST_VERBOSE set always. Returns `ok`. */
static int check_line(const ROUTED_ALG *r, const char *key, const char *propq,
                      unsigned slot, int want, const char *use,
                      const char *got, int ok)
{
    if (!ok || verbose)
        printf("    %-8s %s: %s=%s, component %s %s: %s %s\n",
               ok ? "ok" : "MISMATCH", r->name, key, propq, r->comp[slot],
               want ? "offered" : "not offered", use, got);
    return ok;
}

/*
 * Pin slot `slot` to provider `prov` via its config key and exercise every
 * testable row that has that slot (keygen, import/export, TLS advertising):
 * each use is expected to succeed exactly when `prov` offers the slot's
 * component. Mismatches are reported by row. 0 if the libctx cannot be set up.
 */
static int check_pin(unsigned slot, const char *prov, PIN_RESULT *res)
{
    static const struct { int sel; const char *what; } forms[] = {
        { EVP_PKEY_PUBLIC_KEY, "public key" },
        { EVP_PKEY_KEYPAIR, "key pair" },
    };
    char extra[HYBRID_TEST_LABEL_MAX], propq[HYBRID_TEST_PROPQ_MAX];
    OSSL_LIB_CTX *libctx;
    TLS_NAMES tls;
    size_t i, f;

    memset(res, 0, sizeof(*res));
    hybrid_test_propq(propq, prov, 0);
    if (!route_line(extra, sizeof(extra), slot, propq)
            || (libctx = new_libctx(extra)) == NULL)
        return 0;
    if (!tls_names(libctx, &tls)) {
        tls_names_free(&tls);
        hybrid_test_libctx_free(libctx);
        return 0;
    }
    for (i = 0; i < n_rows; i++) {
        const ROUTED_ALG *r = &rows[i];
        int want, got;

        if (!r->baseline || slot >= r->n_comp)
            continue;
        want = hybrid_test_offers(libctx, r->comp[slot], propq);

        res->keygen++;
        got = keygen_row(libctx, r->name);
        if (!check_line(r, route_key(slot), propq, slot, want, "keygen",
                        got ? "succeeded" : "failed", got == want))
            res->keygen_bad++;

        for (f = 0; f < sizeof(forms) / sizeof(forms[0]); f++) {
            OSSL_PARAM *params = forms[f].sel == EVP_PKEY_PUBLIC_KEY
                                 ? r->pub : r->pair;
            char use[HYBRID_TEST_LABEL_MAX];

            if (params == NULL)         /* no pair export: NOTE in main */
                continue;
            /* RSA (and RSA-PSS) is the component type whose public key the
             * provider decodes from DER (hybrid_component_d2i_rsa_pub). */
            if (rsa_pub_unrouted && forms[f].sel == EVP_PKEY_PUBLIC_KEY
                    && !want && strncmp(r->comp[slot], "RSA", 3) == 0)
                continue;               /* NOTE in main */

            res->import++;
            snprintf(use, sizeof(use), "%s import", forms[f].what);
            got = import_export(libctx, r->name, r->key, forms[f].sel, params);
            if (!check_line(r, route_key(slot), propq, slot, want, use,
                            got > 0 ? "succeeded" : got == 0
                            ? "succeeded, but its export differs" : "failed",
                            (got >= 0) == want && got != 0))
                res->import_bad++;
        }

        if (r->tls) {
            res->tls++;
            got = tls_has(&tls, r->name);
            if (!check_line(r, route_key(slot), propq, slot, want, "TLS",
                            got ? "advertised" : "not advertised", got == want))
                res->tls_bad++;
        }
    }
    tls_names_free(&tls);
    hybrid_test_libctx_free(libctx);
    return 1;
}

/* One TEST line for one use of one pin. */
static void report(unsigned slot, const char *prov, const char *use,
                   size_t checked, size_t bad, int setup_ok)
{
    char name[HYBRID_TEST_LABEL_MAX], propq[HYBRID_TEST_PROPQ_MAX];

    snprintf(name, sizeof(name), "%s = %s: %s", route_key(slot),
             hybrid_test_propq(propq, prov, 0), use);
    TEST_START(name);
    if (!setup_ok) {
        TEST_FAIL("cannot set up the libctx");
    } else if (checked == 0) {
        TEST_FAIL("no testable row has this slot");
    } else if (bad == 0) {
        pass_count++;
        printf("PASS (%zu)\n", checked);
    } else {
        TEST_FAIL("routing key not applied to its slot");
    }
}

int main(void)
{
    module_dir = getenv("OPENSSL_MODULES");
    if (module_dir == NULL)
        module_dir = ".";

    {
        const char *v = getenv("HYBRID_TEST_VERBOSE");

        verbose = v != NULL && strcmp(v, "0") != 0;
    }
    printf("hybrid-provider config-driven component selection tests\n");
    printf("=======================================================\n");

    {
        OSSL_LIB_CTX *probe = new_libctx("");
        HYBRID_TEST_LIST roles;
        TLS_NAMES tls;
        size_t n_tls = 0, n_export_bad = 0;
        unsigned tls_slots = 0;
        const char *provs[HYBRID_TEST_LIST_MAX + 1];
        size_t n_provs = 0, n_ok = 0, n_skip = 0, i, j;
        unsigned slot, max_slot = 0;
        const char *why;

        if (probe == NULL) {
            printf("FAIL: cannot load " HYBRID_TEST_PLATFORM
                   "+hybrid from the cnf\n");
            return 1;
        }
        hybrid_test_print_versions(probe);
        if (!collect_rows()) {
            printf("FAIL: out of memory\n");
            hybrid_test_libctx_free(probe);
            return 1;
        }
        /* The providers to pin: the platform and every role provider, each
         * once. A role provider that did not load stays in: a pin to it must
         * fail every keygen. (Not the hybrid provider: it serves no component,
         * so every pin to it would only repeat refusals these pins check.) */
        provs[n_provs++] = HYBRID_TEST_PLATFORM;
        hybrid_test_roles_list(HYBRID_TEST_ALL, &roles);
        for (i = 0; i < roles.n; i++) {
            for (j = 0; j < n_provs && strcmp(provs[j], roles.name[i]) != 0; j++)
                ;
            if (j == n_provs)
                provs[n_provs++] = roles.name[i];
            if (!OSSL_PROVIDER_available(probe, roles.name[i]))
                printf("  NOTE: role provider %s did not load: its pins must "
                       "fail every keygen\n", roles.name[i]);
        }

        rsa_pub_unrouted = decoders_ignore_propq(probe);
        if (rsa_pub_unrouted)
            printf("  NOTE: this libcrypto picks decoders regardless of the "
                   "property query: an RSA component's public key imports "
                   "whatever its routing (USAGE.md); not checked\n");

        /* Which rows are testable: untestable only for a probe-detected
         * reason; every other row must keygen unpinned. */
        for (i = 0; i < n_rows; i++) {
            if ((why = hybrid_test_unavailable(probe, probe,
                                               rows[i].name)) != NULL) {
                printf("  SKIP %s (%s)\n", rows[i].name, why);
                n_skip++;
                continue;
            }
            if (!baseline_row(probe, &rows[i])) {
                n_export_bad++;
                continue;
            }
            if (rows[i].baseline && rows[i].pair == NULL)
                printf("  NOTE %s: no key-pair export (no raw private key: "
                       "%s, as in the default provider's MLX KEMs); public "
                       "key only\n", rows[i].name,
                       no_raw_priv_comp(probe, &rows[i]));
            if (rows[i].baseline && rows[i].n_comp > max_slot)
                max_slot = rows[i].n_comp;
            n_ok += rows[i].baseline;
        }
        /* The TLS names advertised with no routing keys: the rows whose
         * advertising a pin can change. */
        if (!tls_names(probe, &tls)) {
            printf("FAIL: cannot read the hybrid provider's TLS capabilities\n");
            tls_names_free(&tls);
            hybrid_test_libctx_free(probe);
            return 1;
        }
        for (i = 0; i < n_rows; i++)
            if (rows[i].baseline && tls_has(&tls, rows[i].name)) {
                rows[i].tls = 1;
                n_tls++;
                tls_slots |= (1u << rows[i].n_comp) - 1;
            }
        tls_names_free(&tls);
        /* probe stays loaded: the rows' keys are its keys (freed below). */

        TEST_START("every servable row keygens with no routing keys");
        if (n_ok > 0 && n_ok + n_skip == n_rows) {
            pass_count++;
            printf("PASS (%zu rows, %zu advertised for TLS; %zu skipped "
                   "above)\n", n_ok, n_tls, n_skip);
        } else {
            TEST_FAIL(n_ok == 0 ? "no row keygens: nothing to route"
                      : n_export_bad > 0 ? "a servable row failed export "
                                           "(listed above)"
                      : "a servable row failed keygen (listed above)");
        }

        /* Slots past the widest testable row have no row to route; TLS is
         * reported only for slots some advertised row has. */
        for (slot = 0; slot < max_slot; slot++) {
            for (i = 0; i < n_provs; i++) {
                PIN_RESULT r;
                int ok = check_pin(slot, provs[i], &r);

                report(slot, provs[i], "keygen", r.keygen, r.keygen_bad, ok);
                report(slot, provs[i], "import/export", r.import,
                       r.import_bad, ok);
                if (tls_slots & (1u << slot))
                    report(slot, provs[i], "TLS advertising", r.tls,
                           r.tls_bad, ok);
            }
        }
        for (i = 0; i < n_rows; i++) {
            EVP_PKEY_free(rows[i].key);
            OSSL_PARAM_free(rows[i].pub);
            OSSL_PARAM_free(rows[i].pair);
        }
        hybrid_test_libctx_free(probe);
        free(rows);
    }

    /* Private component context loads and activates. (Not a lone "default":
     * OpenSSL's provider-config parser treats a value naming a section as a
     * section reference, and "default" is the cnf's implicit top section.) */
    TEST_START(HYBRID_CONF_COMPONENT_PROVIDERS " = " HYBRID_TEST_PLATFORM
               ", -> hybrid active");
    if (hybrid_active(HYBRID_CONF_COMPONENT_PROVIDERS " = " HYBRID_TEST_PLATFORM
                      ",\n") == 1)
        TEST_PASS();
    else TEST_FAIL("private component context with default should activate");

    /* An unloadable component provider AFTER one that loaded: init must fail
     * cleanly. Regression: the error path freed the private context but kept
     * the loaded handle, which teardown then unloaded again after the context
     * was gone (segfault at exit in the field; leak report under ASan, where
     * the explicit-load test below then fails). */
    TEST_START(HYBRID_CONF_COMPONENT_PROVIDERS " = " HYBRID_TEST_PLATFORM
               " <bogus> -> hybrid unavailable");
    if (hybrid_active(HYBRID_CONF_COMPONENT_PROVIDERS " = " HYBRID_TEST_PLATFORM " "
                      BOGUS_PROVIDER "\n") == 0)
        TEST_PASS();
    else TEST_FAIL("hybrid must not activate with an unloadable component");

    TEST_START(HYBRID_CONF_COMPONENT_PROVIDERS
               " = <bogus> (first) -> hybrid unavailable");
    if (hybrid_active(HYBRID_CONF_COMPONENT_PROVIDERS " = " BOGUS_PROVIDER " "
                      HYBRID_TEST_PLATFORM "\n") == 0)
        TEST_PASS();
    else TEST_FAIL("hybrid must not activate with an unloadable component");

    /* The failure must be diagnosable: the error names the provider. */
    TEST_START("unloadable component provider is named in the error");
    if (load_fails_naming(HYBRID_CONF_COMPONENT_PROVIDERS " = "
                          HYBRID_TEST_PLATFORM " "
                          BOGUS_PROVIDER "\n",
                          BOGUS_PROVIDER))
        TEST_PASS();
    else TEST_FAIL("explicit load should fail with an error naming the provider");

    printf("\n=======================================================\n");
    printf("Results: %d/%d passed", pass_count, test_count);
    if (fail_count) printf(" (%d FAILED)", fail_count);
    printf("\n");
    return hybrid_test_exit(pass_count, fail_count, 0);
}
