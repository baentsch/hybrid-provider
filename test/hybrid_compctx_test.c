/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Private component-context test (design.md: Private component context).
 *
 * The hybrid provider is configured with
 *     component-providers = <classical, standardized-PQ and experimental
 *                            providers>
 * (the peer providers of HYBRID_TEST_EXP_PEERS, prov_util.h), so it sources PQ bases
 * the default provider lacks (e.g. FrodoKEM/BIKE/HQC) from its OWN library
 * context. The application context therefore loads only default + hybrid: a
 * peer's competing hybrid TLS groups never appear there, so those hybrid groups
 * resolve unambiguously to the hybrid provider and can be used over TLS with a
 * plain (non-mandatory) query.
 *
 * For each peer we verify, for every group it advertises that only the private
 * context makes operable, (a) the group resolves to the hybrid provider even
 * with no property query, and (b) a full TLS 1.3 handshake against the pure
 * peer succeeds with matching keying material.
 *
 * Peers that advertise none of our groups (PQ-only, e.g. oqsprovider with
 * OQS_CEDE_HYBRIDS, which leaves the hybrids to this provider) have no
 * same-name side to handshake with. The private context must still make the
 * peer-sourced groups work, so the set is then derived from the hybrid
 * provider's own advertisement (same filters) and each group is handshaken
 * hybrid <-> hybrid.
 *
 * Fails if a configured peer cannot load, or if neither yields such a group.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include "hybrid_prov.h"      /* HYBRID_ALG_NAME_MAX (advertised-name buffer) */
#include "cert_util.h"        /* hybrid_test_cert_set_cn */
#include "tmp_util.h"         /* hybrid_test_tmpfile */
#include "prov_util.h"        /* hybrid_test_load, hybrid_test_libctx_free */

static int tests, passed, failed;
#define TEST_START(n) do { tests++; printf("  %s ... ", n); fflush(stdout); } while (0)
#define TEST_PASS()   do { passed++; printf("PASS\n"); } while (0)
#define TEST_FAIL(m)  do { failed++; printf("FAIL: %s\n", m); ERR_print_errors_fp(stdout); } while (0)

static int make_self_signed(OSSL_LIB_CTX *libctx, EVP_PKEY **pk, X509 **crt)
{
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(libctx, NULL, "EC", "P-256");
    X509 *cert = NULL;

    if (pkey == NULL || (cert = X509_new_ex(libctx, NULL)) == NULL)
        goto err;
    if (!X509_set_version(cert, X509_VERSION_3)
            || !ASN1_INTEGER_set(X509_get_serialNumber(cert), 1)
            || X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL
            || X509_gmtime_adj(X509_getm_notAfter(cert), 31536000L) == NULL
            || !X509_set_pubkey(cert, pkey))
        goto err;
    if (!hybrid_test_cert_set_cn(cert, "compctx")
            || !X509_sign(cert, pkey, EVP_sha256()))
        goto err;
    *pk = pkey; *crt = cert;
    return 1;
err:
    EVP_PKEY_free(pkey); X509_free(cert);
    return 0;
}

/* TLS 1.3 handshake for one group; server in sctxlib, client in cctxlib. */
static int handshake(OSSL_LIB_CTX *slib, const char *sprop,
                     OSSL_LIB_CTX *clib, const char *cprop, const char *group)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *srv = NULL, *cli = NULL;
    BIO *c2s = NULL, *s2c = NULL;
    EVP_PKEY *pkey = NULL; X509 *cert = NULL;
    unsigned char skm[32], ckm[32];
    static const char label[] = "compctx";
    int i, ret = 0;

    if (!make_self_signed(slib, &pkey, &cert))
        goto end;
    sctx = SSL_CTX_new_ex(slib, sprop, TLS_server_method());
    cctx = SSL_CTX_new_ex(clib, cprop, TLS_client_method());
    if (sctx == NULL || cctx == NULL
            || SSL_CTX_use_certificate(sctx, cert) <= 0
            || SSL_CTX_use_PrivateKey(sctx, pkey) <= 0
            || !SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION)
            || !SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION)
            || !SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION)
            || !SSL_CTX_set_max_proto_version(cctx, TLS1_3_VERSION)
            || !SSL_CTX_set1_groups_list(sctx, group)
            || !SSL_CTX_set1_groups_list(cctx, group))
        goto end;
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);

    srv = SSL_new(sctx); cli = SSL_new(cctx);
    if (srv == NULL || cli == NULL)
        goto end;
    SSL_set_accept_state(srv); SSL_set_connect_state(cli);
    c2s = BIO_new(BIO_s_mem()); s2c = BIO_new(BIO_s_mem());
    if (c2s == NULL || s2c == NULL || !BIO_up_ref(c2s) || !BIO_up_ref(s2c))
        goto end;
    SSL_set_bio(cli, s2c, c2s);
    SSL_set_bio(srv, c2s, s2c);

    for (i = 0; i < 50; i++) {
        int cf = SSL_is_init_finished(cli), sf = SSL_is_init_finished(srv);
        if (cf && sf) break;
        if (!cf) { int r = SSL_do_handshake(cli), e = SSL_get_error(cli, r);
            if (r <= 0 && e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) goto end; }
        if (!sf) { int r = SSL_do_handshake(srv), e = SSL_get_error(srv, r);
            if (r <= 0 && e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) goto end; }
    }
    if (!SSL_is_init_finished(cli) || !SSL_is_init_finished(srv))
        goto end;
    if (SSL_export_keying_material(srv, skm, sizeof(skm), label, sizeof(label)-1, NULL, 0, 0) != 1
            || SSL_export_keying_material(cli, ckm, sizeof(ckm), label, sizeof(label)-1, NULL, 0, 0) != 1
            || memcmp(skm, ckm, sizeof(skm)) != 0)
        goto end;
    ret = 1;
end:
    SSL_free(srv); SSL_free(cli);
    SSL_CTX_free(sctx); SSL_CTX_free(cctx);
    EVP_PKEY_free(pkey); X509_free(cert);
    return ret;
}

/*
 * Runtime derivation of the group set (issue #78 follow-up). Rather than
 * hand-maintain the list, enumerate each peer's live TLS-GROUP advertisement
 * and keep exactly the groups that exercise the private component context.
 */
#define HYBRID_MAX_GROUPS 128
static struct { char name[HYBRID_ALG_NAME_MAX]; int min_tls; } adv[HYBRID_MAX_GROUPS];
static int nadv;

/* Capability callback: record each advertised (group name -> min TLS version).
 * A provider marks a group it will not take over TLS with min_tls == -1. */
static int collect_groups(const OSSL_PARAM params[], void *arg)
{
    const OSSL_PARAM *pn =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    const OSSL_PARAM *pm =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_MIN_TLS);
    const char *name = NULL;
    int mn = 0;

    (void)arg;
    if (pn != NULL && OSSL_PARAM_get_utf8_string_ptr(pn, &name)
            && nadv < HYBRID_MAX_GROUPS) {
        if (pm != NULL)
            OSSL_PARAM_get_int(pm, &mn);
        snprintf(adv[nadv].name, sizeof(adv[nadv].name), "%s", name);
        adv[nadv].min_tls = mn;
        nadv++;
    }
    return 1;
}

/* True iff the group name fetches as a KEM served by the hybrid provider. */
static int resolves_to_hybrid(OSSL_LIB_CTX *ctx, const char *name)
{
    EVP_KEM *k = EVP_KEM_fetch(ctx, name, NULL);
    int yes = k != NULL
        && strcmp(OSSL_PROVIDER_get0_name(EVP_KEM_get0_provider(k)), "hybrid") == 0;

    EVP_KEM_free(k);
    ERR_clear_error();
    return yes;
}

/* True iff a keypair for the group can actually be generated in ctx. In a
 * default-only component context this succeeds for ML-KEM hybrids (default
 * serves ML-KEM) but fails for Frodo/BIKE/HQC (PQ base only in a peer). */
static int can_keygen(OSSL_LIB_CTX *ctx, const char *name)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, name, NULL);
    EVP_PKEY *k = NULL;
    int ok = c != NULL && EVP_PKEY_keygen_init(c) > 0
        && EVP_PKEY_generate(c, &k) > 0;

    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return ok;
}

/*
 * The private-context groups `p` advertises, into groups[] (pointing into
 * adv[], valid until the next call); returns their number. *owned counts the
 * TLS-enabled advertised groups that are ours (resolve to hybrid) before the
 * default-only filter, i.e. whether `p` shares any group name with us at all.
 */
static size_t derive_groups(OSSL_PROVIDER *p, OSSL_LIB_CTX *app,
                            OSSL_LIB_CTX *defonly, const char **groups,
                            size_t *owned)
{
    size_t i, n = 0;

    nadv = 0;
    OSSL_PROVIDER_get_capabilities(p, "TLS-GROUP", collect_groups, NULL);
    for (i = 0; i < (size_t)nadv; i++) {
        if (adv[i].min_tls == -1)                   /* not TLS-enabled */
            continue;
        if (!resolves_to_hybrid(app, adv[i].name))  /* not hybrid-owned */
            continue;
        (*owned)++;
        if (can_keygen(defonly, adv[i].name))       /* default serves it */
            continue;
        groups[n++] = adv[i].name;                  /* adv[] outlives use */
    }
    return n;
}

int main(void)
{
    OSSL_LIB_CTX *app = NULL, *defonly = NULL;
    HYBRID_TEST_LIST peers;
    /*
     * The group set is derived at runtime from each peer's own TLS-GROUP
     * advertisement (issue #78), NOT hand-maintained. A group qualifies when
     * all three hold:
     *   1. the peer advertises it with min_tls != -1, i.e. it is actually
     *      TLS-negotiable (e.g. oqsprovider's BIKE-L1 is -1 and drops out
     *      automatically; its KEM interop is covered by hybrid_oqs_test);
     *   2. it resolves to the hybrid provider in the app ctx (a group we own);
     *   3. its keypair cannot be generated from the default provider alone
     *      (checked in `defonly` below): this keeps the ML-KEM hybrids out
     *      (default serves ML-KEM, so they would NOT exercise the private
     *      component context) while keeping e.g. Frodo/BIKE/HQC in.
     * The result follows an upstream rename/addition/re-point by itself. It is
     * NOT a probe that drops groups which fail to handshake: membership is
     * decided by the advertisement, so an advertised-usable group that fails to
     * negotiate stays in the set and fails the test.
     */
    const char *groups[HYBRID_MAX_GROUPS];
    size_t i, k, n, total = 0, owned = 0;
    int rc = 1;

    printf("hybrid private-component-context test (peer-only PQ over TLS)\n");
    printf("=============================================================\n");

    if (hybrid_test_roles_list(HYBRID_TEST_EXP, &peers) == 0) {
        fprintf(stderr, "no usable HYBRID_TEST_EXP_PEERS list\n");
        goto end;
    }
    if ((app = hybrid_test_app_ctx(NULL)) == NULL) {
        fprintf(stderr, "context setup failed\n");
        goto end;
    }

    /*
     * Default-only component context, built programmatically (NO config file):
     * with no "component-providers" set, the hybrid provider uses its parent
     * libctx -- default only -- for components. Built programmatically rather
     * than from a second cnf because loading a second hybrid-provider config in
     * this process trips OpenSSL's "recursive section reference" (the hybrid
     * init re-enters provider-config parsing to build its component ctx); `app`
     * is the one config-driven hybrid load. A group whose keypair generates here
     * is served by the default provider and therefore does not exercise the
     * private component context, so it is excluded.
     */
    defonly = OSSL_LIB_CTX_new();
    if (defonly == NULL
            || hybrid_test_load(defonly, "default") == NULL
            || hybrid_test_load(defonly, "hybrid") == NULL) {
        fprintf(stderr, "default-only probe context setup failed\n");
        ERR_print_errors_fp(stderr);
        goto end;
    }

    for (k = 0; k < peers.n; k++) {
        const char *pn = peers.name[k];
        OSSL_LIB_CTX *pctx = OSSL_LIB_CTX_new();
        OSSL_PROVIDER *pp = NULL;

        if (pctx == NULL || hybrid_test_load(pctx, "default") == NULL
                || (pp = hybrid_test_require_peer(pctx, pn,
                                                  "hybrid_compctx_test")) == NULL) {
            hybrid_test_libctx_free(pctx);
            failed++;
            continue;
        }
        /* The peer's advertised TLS groups (name + min TLS version). */
        n = derive_groups(pp, app, defonly, groups, &owned);
        total += n;
        printf("\n[%s: %zu private-ctx groups]\n", pn, n);

        /* The hybrid provider must have loaded the peer into its private ctx;
         * if not (module not found), keygen fails and the tests report it. */
        for (i = 0; i < n; i++) {
            char t[HYBRID_TEST_LABEL_MAX];

            /* (a) group resolves to hybrid in the app ctx with NO propq */
            snprintf(t, sizeof(t), "%s: resolves to hybrid (no propq, no "
                     "collision)", groups[i]);
            TEST_START(t);
            if (resolves_to_hybrid(app, groups[i]))
                TEST_PASS();
            else
                TEST_FAIL("did not resolve to hybrid");

            /* (b) TLS handshake: hybrid app ctx <-> the pure peer */
            snprintf(t, sizeof(t), "%s: hybrid server <-> %s client (TLS)",
                     groups[i], pn);
            TEST_START(t);
            if (handshake(app, NULL, pctx, NULL, groups[i]))
                TEST_PASS();
            else
                TEST_FAIL("handshake / keying-material mismatch");

            snprintf(t, sizeof(t), "%s: %s server <-> hybrid client (TLS)",
                     groups[i], pn);
            TEST_START(t);
            if (handshake(pctx, NULL, app, NULL, groups[i]))
                TEST_PASS();
            else
                TEST_FAIL("handshake / keying-material mismatch");
        }
        hybrid_test_libctx_free(pctx);
    }

    /*
     * No peer advertises any group of ours: PQ-only peers, no same-name side.
     * Derive the set from our own advertisement instead and handshake hybrid
     * <-> hybrid, so the private context is still exercised. Only when every
     * peer loaded: a missing peer has already failed above.
     */
    if (owned == 0 && failed == 0) {
        struct hybrid_test_find_prov f = { "hybrid", NULL };

        OSSL_PROVIDER_do_all(app, hybrid_test_find_prov_cb, &f);
        n = f.prov != NULL ? derive_groups(f.prov, app, defonly, groups, &owned)
                           : 0;
        total += n;
        printf("\n[no peer advertises any of our groups (PQ-only peers): "
               "%zu private-ctx groups, hybrid <-> hybrid]\n", n);
        for (i = 0; i < n; i++) {
            char t[HYBRID_TEST_LABEL_MAX];

            snprintf(t, sizeof(t), "%s: hybrid server <-> hybrid client (TLS)",
                     groups[i]);
            TEST_START(t);
            if (handshake(app, NULL, app, NULL, groups[i]))
                TEST_PASS();
            else
                TEST_FAIL("handshake / keying-material mismatch");
        }
    }

    /* A non-empty derived set is part of the contract: an empty set would make
     * every assertion above vacuous and hide a broken advertisement or probe. */
    TEST_START("derived a non-empty private-ctx group set from the peers");
    if (total > 0)
        TEST_PASS();
    else
        TEST_FAIL("no private-ctx hybrid groups derived from any peer or "
                  "from our own advertisement");

    printf("\nResults: %d/%d passed", passed, tests);
    if (failed) printf(" (%d FAILED)", failed);
    printf("\n");
    rc = failed == 0 ? 0 : 1;

end:    /* every exit, the SKIP included, frees what it set up */
    hybrid_test_libctx_free(defonly);
    hybrid_test_libctx_free(app);
    return rc;
}
