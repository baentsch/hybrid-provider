/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * hybrid_log() diagnostics test (issue #45).
 *
 * The provider drops a hybrid it cannot operate — a TLS group/sigalg whose
 * components are not both fetchable in the current libctx — and, when
 * HYBRID_LOG is set, logs one line per drop to stderr. This test loads the
 * hybrid provider into a default-only context (no oqsprovider), so every
 * Frodo/BIKE/HQC group is inoperable and must be dropped, then enumerates the
 * TLS-GROUP capabilities while capturing stderr:
 *   - with HYBRID_LOG=1, the drop for an oqsprovider-only group is logged;
 *   - with HYBRID_LOG unset, nothing is logged.
 * Cede-to-default is off here (set by CMake), so inoperability is the only
 * reason a non-zero-code-point group is dropped.
 *
 * It also covers the "ops" category: one line per keygen / encapsulate /
 * decapsulate / sign / verify naming the provider that actually served each
 * component, and no such line when another provider serves the algorithm.
 * With HYBRID_COMPOSITE the composite signature and KEM families must log the
 * same lines, the classical half (alg1) first.
 * HYBRID_LOG is read when the provider is loaded into a library context, so
 * every change of it here comes with a fresh context (set_log), and one change
 * without one must have no effect. The "log" config key does the same from a
 * cnf, and HYBRID_LOG, when set, overrides it.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/provider.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include "../hybrid_prov.h"
#include "prov_util.h"    /* HYBRID_TEST_PLATFORM, hybrid_test_cnf_ctx */
#include "key_util.h"     /* hybrid_test_keygen, hybrid_test_sign_verify */
#ifdef HYBRID_COMPOSITE
# include "../composite_sig_prov.h"
# include "../composite_kem_prov.h"
#endif

#define CAP_FILE "hybrid_log_test.captured"
#define DROP_MARKER "not advertising TLS group"
#define FRODO_GROUP "p256_frodo640aes"

static int noop_cb(const OSSL_PARAM params[], void *arg)
{
    (void)params;
    (void)arg;
    return 1;   /* we only care about the side-channel log, not the params */
}

/*
 * Enumerate the hybrid provider's TLS-GROUP capabilities in a default-only
 * libctx while capturing everything written to stderr into `out` (size cap).
 * Returns the number of captured bytes, or -1 on setup failure.
 */
static long enumerate_capturing_stderr(const char *mods, char *out, size_t outsz)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    OSSL_PROVIDER *dflt = NULL, *hyb = NULL;
    int saved = -1, tmpfd = -1;
    long n = -1;

    if (ctx == NULL)
        goto done;
    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if ((dflt = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PLATFORM)) == NULL
            || (hyb = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PROV)) == NULL)
        goto done;

    /* Redirect the underlying stderr fd to a temp file, leaving the stderr
     * FILE* (which hybrid_log writes through) untouched, then restore it. */
    fflush(stderr);
    saved = dup(fileno(stderr));
    tmpfd = open(CAP_FILE, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (saved < 0 || tmpfd < 0)
        goto done;
    dup2(tmpfd, fileno(stderr));

    OSSL_PROVIDER_get_capabilities(hyb, "TLS-GROUP", noop_cb, NULL);

    fflush(stderr);
    lseek(tmpfd, 0, SEEK_SET);
    n = (long)read(tmpfd, out, outsz - 1);
    if (n < 0)
        n = 0;
    out[n] = '\0';

done:
    if (saved >= 0) {
        dup2(saved, fileno(stderr));
        close(saved);
    }
    if (tmpfd >= 0)
        close(tmpfd);
    ERR_clear_error();
    OSSL_PROVIDER_unload(hyb);
    OSSL_PROVIDER_unload(dflt);
    OSSL_LIB_CTX_free(ctx);
    return n;
}

/* Stop the test: stderr cannot be captured, so no log check here means
 * anything (a row search would read every row as inoperable and skip). */
static void capture_broken(const char *step)
{
    printf("FAIL: cannot capture stderr (%s)\n", step);
    exit(EXIT_FAILURE);
}

/* Run fn(ctx, alg) with stderr captured into out (NUL-terminated). Returns
 * fn's result. A failure to redirect or restore stderr ends the test
 * (capture_broken). */
static int capture(int (*fn)(OSSL_LIB_CTX *, const char *), OSSL_LIB_CTX *ctx,
                   const char *alg, char *out, size_t outsz)
{
    int saved, tmpfd, ok;
    long n;

    fflush(stderr);
    saved = dup(fileno(stderr));
    tmpfd = open(CAP_FILE, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (saved < 0 || tmpfd < 0 || dup2(tmpfd, fileno(stderr)) < 0)
        capture_broken("redirect");
    ok = fn(ctx, alg);
    fflush(stderr);
    lseek(tmpfd, 0, SEEK_SET);
    n = (long)read(tmpfd, out, outsz - 1);
    if (n < 0)
        n = 0;
    out[n] = '\0';
    if (dup2(saved, fileno(stderr)) < 0)
        capture_broken("restore");
    close(saved);
    close(tmpfd);
    ERR_clear_error();
    return ok;
}

/* keygen + encapsulate + decapsulate of KEM `alg`, fetched as `propq`. */
static int kem_roundtrip(OSSL_LIB_CTX *ctx, const char *alg, const char *propq)
{
    EVP_PKEY_CTX *kc = EVP_PKEY_CTX_new_from_name(ctx, alg, propq), *ec = NULL;
    EVP_PKEY *pk = NULL;
    unsigned char ct[16384], ss[256], ss2[256];
    size_t ctl = sizeof(ct), ssl = sizeof(ss), ssl2 = sizeof(ss2);
    int ok = 0;

    if (kc == NULL || EVP_PKEY_keygen_init(kc) <= 0
            || EVP_PKEY_keygen(kc, &pk) <= 0)
        goto end;
    if ((ec = EVP_PKEY_CTX_new_from_pkey(ctx, pk, NULL)) == NULL
            || EVP_PKEY_encapsulate_init(ec, NULL) <= 0
            || EVP_PKEY_encapsulate(ec, ct, &ctl, ss, &ssl) <= 0
            || EVP_PKEY_decapsulate_init(ec, NULL) <= 0
            || EVP_PKEY_decapsulate(ec, ss2, &ssl2, ct, ctl) <= 0)
        goto end;
    ok = (ssl == ssl2 && memcmp(ss, ss2, ssl) == 0);
end:
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(ss2, sizeof(ss2));
    EVP_PKEY_CTX_free(ec);
    EVP_PKEY_CTX_free(kc);
    EVP_PKEY_free(pk);
    return ok;
}

static int kem_hybrid(OSSL_LIB_CTX *c, const char *a)
{
    return kem_roundtrip(c, a, HYBRID_TEST_PROPQ);
}

static int kem_default(OSSL_LIB_CTX *c, const char *a)
{
    return kem_roundtrip(c, a, HYBRID_TEST_PLATFORM_PROPQ);
}

/* keygen + sign + verify of signature `alg` from the hybrid provider. */
static int sig_hybrid(OSSL_LIB_CTX *ctx, const char *alg)
{
    static const unsigned char msg[] = "hybrid_log_test";
    EVP_PKEY *pk = hybrid_test_keygen(ctx, alg);
    int ok = pk != NULL
        && hybrid_test_sign_verify(ctx, pk, NULL, pk, NULL, msg, sizeof(msg));

    EVP_PKEY_free(pk);
    return ok;
}

/* Expected "hybrid: <op> <alg>: <comp>[:<group>]@<prov> ..." for a table row
 * whose components all come from `prov` (format owned by hybrid_log_op). */
static void expect_line(char *out, size_t outsz, const char *op, const char *alg,
                        const char *const names[], const char *const groups[],
                        unsigned n, const char *prov)
{
    size_t off = (size_t)snprintf(out, outsz, "hybrid: %s %s: ", op, alg);
    unsigned i;

    for (i = 0; i < n && off < outsz; i++)
        off += (size_t)snprintf(out + off, outsz - off, "%s%s%s%s@%s",
                                i > 0 ? " " : "", names[i],
                                groups[i] != NULL ? ":" : "",
                                groups[i] != NULL ? groups[i] : "", prov);
}

static int report(int *tests, int *passed, int *failed, const char *what, int ok)
{
    (*tests)++;
    printf("  %s ... %s\n", what, ok ? "PASS" : "FAIL");
    if (ok)
        (*passed)++;
    else
        (*failed)++;
    return ok;
}

/* Check that buf, captured from one run of alg, holds one HYBRID_LOG=ops line
 * per operation in ops[], each naming the platform for all n components. */
static void check_ops(int *tests, int *passed, int *failed, const char *buf,
                      const char *alg, const char *const ops[], size_t nops,
                      const char *const names[], const char *const groups[],
                      unsigned n)
{
    char want[512], what[160];
    size_t i;

    for (i = 0; i < nops; i++) {
        expect_line(want, sizeof(want), ops[i], alg, names, groups, n,
                    HYBRID_TEST_PLATFORM);
        snprintf(what, sizeof(what), "HYBRID_LOG=ops: %s %s line names each "
                 "component's provider", ops[i], alg);
        if (!report(tests, passed, failed, what, strstr(buf, want) != NULL))
            printf("    want \"%s\"\n    got  \"%s\"\n", want, buf);
    }
}

static const char *const kem_ops[] = { "keygen", "encapsulate", "decapsulate" };
static const char *const sig_ops[] = { "keygen", "sign", "verify" };
#define NOPS(a) (sizeof(a) / sizeof((a)[0]))

/* Free ctx and its providers (each may be NULL). */
static void close_ctx(OSSL_LIB_CTX *ctx, OSSL_PROVIDER *dflt,
                      OSSL_PROVIDER *hyb)
{
    OSSL_PROVIDER_unload(hyb);
    OSSL_PROVIDER_unload(dflt);
    OSSL_LIB_CTX_free(ctx);
}

/* Set HYBRID_LOG to `v` (NULL: unset), then replace *ctx by a fresh platform +
 * hybrid context. No role providers: this test checks the log lines, and each
 * names the one provider that served a component, here the platform. The
 * provider reads HYBRID_LOG when it is first loaded into a library context (a
 * reload into the same one does not re-run its init). With
 * `conf` non-NULL the providers come from a temporary cnf
 * (hybrid_test_cnf_ctx) whose hybrid section sets the "log" key to it (*dflt
 * and *hyb then stay NULL: the context owns them). Returns 0 on failure, *ctx then NULL or unusable. */
static int set_log(const char *mods, const char *v, const char *conf,
                   OSSL_LIB_CTX **ctx, OSSL_PROVIDER **dflt,
                   OSSL_PROVIDER **hyb)
{
    char line[128];

    close_ctx(*ctx, *dflt, *hyb);
    *ctx = NULL;
    *dflt = *hyb = NULL;
    if (v != NULL)
        setenv(HYBRID_ENV_LOG, v, 1);
    else
        unsetenv(HYBRID_ENV_LOG);
    if (conf != NULL) {
        snprintf(line, sizeof(line), "%s = %s\n", HYBRID_CONF_LOG, conf);
        return (*ctx = hybrid_test_cnf_ctx(line)) != NULL
               && OSSL_PROVIDER_available(*ctx, HYBRID_TEST_PROV);
    }
    if ((*ctx = OSSL_LIB_CTX_new()) == NULL)
        return 0;
    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(*ctx, mods);
    return (*dflt = OSSL_PROVIDER_load(*ctx, HYBRID_TEST_PLATFORM)) != NULL
           && (*hyb = OSSL_PROVIDER_load(*ctx, HYBRID_TEST_PROV)) != NULL;
}

/* The per-operation ("ops") category, in a default + hybrid context. */
static void ops_tests(const char *mods, int *tests, int *passed, int *failed)
{
    OSSL_LIB_CTX *ctx = NULL;
    OSSL_PROVIDER *dflt = NULL, *hyb = NULL;
    char buf[65536], want[512];
    const char *kem = NULL, *native = NULL, *sig = NULL,
               *names[HYBRID_MAX_COMP], *groups[HYBRID_MAX_COMP];
    const HYBRID_KEM_INFO *ki = NULL;
    const HYBRID_SIG_INFO *si = NULL;
    size_t i;
    unsigned c;

    /* Pick rows from the tables, so this adapts to the OpenSSL version:
     *   kem     operable here from default components, and NOT also served
     *           natively by the default provider. A name both providers serve
     *           may have its key generated by one and its encapsulation run
     *           by the other (OpenSSL exports the key to whichever KEM it
     *           fetches), so only a hybrid-only name has all three lines.
     *   native  served natively by the default provider, for the negative.
     * Each candidate runs once, logged and captured: the run that finds a
     * row is the one whose lines are checked. */
    if (!set_log(mods, "ops", NULL, &ctx, &dflt, &hyb))
        goto end;
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const char *n = hybrid_kem_table[i].hybrid_name;

        if (kem_default(ctx, n)) {
            if (native == NULL)
                native = n;
        } else if (kem == NULL
                   && capture(kem_hybrid, ctx, n, buf, sizeof(buf))) {
            ki = &hybrid_kem_table[i];
            kem = n;
        }
    }
    ERR_clear_error();

    if (kem == NULL) {
        printf("  ops: no hybrid KEM operable from default here ... SKIP\n");
    } else {
        for (c = 0; c < ki->n_comp; c++) {
            names[c] = ki->component[c].name;
            groups[c] = ki->component[c].group;
        }
        check_ops(tests, passed, failed, buf, kem, kem_ops, NOPS(kem_ops),
                  names, groups, ki->n_comp);

        /* Provenance: a KEM run entirely by the default provider leaves no
         * hybrid line, even though the hybrid provider is loaded. */
        if (native != NULL) {
            char what[160];

            capture(kem_default, ctx, native, buf, sizeof(buf));
            snprintf(what, sizeof(what), "HYBRID_LOG=ops: no hybrid line when "
                     "default serves %s", native);
            report(tests, passed, failed, what, strstr(buf, "hybrid: ") == NULL);
        }

        if (!set_log(mods, "caps", NULL, &ctx, &dflt, &hyb))
            goto end;
        capture(kem_hybrid, ctx, kem, buf, sizeof(buf));
        report(tests, passed, failed, "HYBRID_LOG=caps: no operation lines",
               strstr(buf, "hybrid: keygen") == NULL);

        if (!set_log(mods, "0", NULL, &ctx, &dflt, &hyb))
            goto end;
        capture(kem_hybrid, ctx, kem, buf, sizeof(buf));
        report(tests, passed, failed, "HYBRID_LOG=0: silent", buf[0] == '\0');

        /* Read at load, not per operation: no new load, no change. */
        setenv(HYBRID_ENV_LOG, "ops", 1);
        capture(kem_hybrid, ctx, kem, buf, sizeof(buf));
        report(tests, passed, failed,
               "HYBRID_LOG changed without a new load: still silent",
               buf[0] == '\0');

        /* The "log" config key, for an environment the operator does not
         * control; HYBRID_LOG, when set, still wins. */
        expect_line(want, sizeof(want), "keygen", kem, names, groups,
                    ki->n_comp, HYBRID_TEST_PLATFORM);
        if (!set_log(mods, NULL, "ops", &ctx, &dflt, &hyb))
            goto end;
        capture(kem_hybrid, ctx, kem, buf, sizeof(buf));
        report(tests, passed, failed, "log = ops (config key): ops lines",
               strstr(buf, want) != NULL);
        if (!set_log(mods, "0", "ops", &ctx, &dflt, &hyb))
            goto end;
        capture(kem_hybrid, ctx, kem, buf, sizeof(buf));
        report(tests, passed, failed,
               "HYBRID_LOG=0 overrides log = ops: silent", buf[0] == '\0');
    }

    if (!set_log(mods, "ops", NULL, &ctx, &dflt, &hyb))
        goto end;
    for (i = 0; i < HYBRID_SIG_ALG_COUNT && sig == NULL; i++)
        if (capture(sig_hybrid, ctx, hybrid_sig_table[i].hybrid_name, buf,
                    sizeof(buf))) {
            si = &hybrid_sig_table[i];
            sig = si->hybrid_name;
        }
    ERR_clear_error();
    if (sig == NULL) {
        printf("  ops: no hybrid signature operable from default here ... SKIP\n");
    } else {
        names[0] = si->alg1_name;  groups[0] = si->alg1_group;
        names[1] = si->alg2_name;  groups[1] = si->alg2_group;
        check_ops(tests, passed, failed, buf, sig, sig_ops, NOPS(sig_ops),
                  names, groups, 2);
    }
#ifdef HYBRID_COMPOSITE
    /* Composite rows likewise: per family the first operable here from
     * default components without an RSA half (RSA keygen would dominate this
     * test's runtime), a KEM not also served by the default provider. The
     * lines put the classical half (alg1-propquery) first, then the PQ half
     * (alg2-propquery), as composite_log_op orders them. */
    {
        static const struct {
            const COMPOSITE_INFO *table;
            size_t count;
            int (*fn)(OSSL_LIB_CTX *, const char *);
            const char *const *ops;
            size_t nops;
            int is_kem;
            const char *what;
        } fam[] = {
            { composite_sig_table, COMPOSITE_SIG_ALG_COUNT, sig_hybrid,
              sig_ops, NOPS(sig_ops), 0, "signature" },
            { composite_kem_table, COMPOSITE_KEM_ALG_COUNT, kem_hybrid,
              kem_ops, NOPS(kem_ops), 1, "KEM" },
        };
        size_t f;

        for (f = 0; f < NOPS(fam); f++) {
            const COMPOSITE_INFO *row = NULL;

            for (i = 0; i < fam[f].count && row == NULL; i++) {
                const COMPOSITE_INFO *r = &fam[f].table[i];

                if (r->trad_rsa_bits == 0
                        && !(fam[f].is_kem && kem_default(ctx, r->name))
                        && capture(fam[f].fn, ctx, r->name, buf, sizeof(buf)))
                    row = r;
            }
            ERR_clear_error();
            if (row == NULL) {
                printf("  ops: no composite %s without RSA operable from "
                       "default here ... SKIP\n", fam[f].what);
                continue;
            }
            names[HYBRID_COMP_ALG1] = row->trad_alg;
            groups[HYBRID_COMP_ALG1] = row->trad_group;
            names[HYBRID_COMP_ALG2] = row->pq_alg;
            groups[HYBRID_COMP_ALG2] = NULL;
            check_ops(tests, passed, failed, buf, row->name, fam[f].ops,
                      fam[f].nops, names, groups, 2);
        }
    }
#endif
end:
    unsetenv(HYBRID_ENV_LOG);
    ERR_clear_error();
    close_ctx(ctx, dflt, hyb);
}

int main(void)
{
    const char *mods = getenv("OPENSSL_MODULES");
    char buf[65536];
    int tests = 0, passed = 0, failed = 0;
    long n;

    printf("hybrid_log() diagnostics (issue #45)\n");
    printf("====================================\n");

    /* 1. With HYBRID_LOG=1: the Frodo group drop must be logged. */
    setenv("HYBRID_LOG", "1", 1);
    n = enumerate_capturing_stderr(mods, buf, sizeof(buf));
    if (n < 0) {
        fprintf(stderr, "setup failed (cannot load providers / capture stderr)\n");
        return 1;
    }
    tests++;
    if (strstr(buf, DROP_MARKER) != NULL && strstr(buf, FRODO_GROUP) != NULL) {
        printf("  HYBRID_LOG=1 logs the inoperable-group drop ... PASS\n");
        passed++;
    } else {
        printf("  HYBRID_LOG=1 logs the inoperable-group drop ... FAIL\n");
        printf("    (captured %ld bytes, marker/group not found)\n", n);
        failed++;
    }

    /* 2. With HYBRID_LOG unset: nothing is logged. */
    unsetenv("HYBRID_LOG");
    n = enumerate_capturing_stderr(mods, buf, sizeof(buf));
    tests++;
    if (n >= 0 && strstr(buf, DROP_MARKER) == NULL) {
        printf("  HYBRID_LOG unset is silent ... PASS\n");
        passed++;
    } else {
        printf("  HYBRID_LOG unset is silent ... FAIL\n");
        failed++;
    }

    ops_tests(mods, &tests, &passed, &failed);

    remove(CAP_FILE);
    printf("\nResults: %d/%d passed", passed, tests);
    if (failed > 0)
        printf(" (%d FAILED)", failed);
    printf("\n");
    return failed == 0 ? 0 : 1;
}
