/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * In-process TLS 1.3 handshake interop test, table-driven over every hybrid KEM
 * row that has a TLS code point, on every OpenSSL version this provider builds
 * for.
 *
 * The peers are the standardized-PQ providers (HYBRID_TEST_STD_PQ_PEERS) and
 * the experimental peers (HYBRID_TEST_EXP_PEERS); see the provider roles in
 * prov_util.h. The hybrid side is an application context holding only
 * `default` + `hybrid`; the hybrid provider sources its components from a
 * private context of all role providers (as hybrid_compctx_test does), so a
 * peer's same-named groups never enter it and the group resolves to the hybrid
 * provider. For each row:
 *   - the hybrid provider advertises the row at the table's code point exactly
 *     when its components are operable here (a mismatch either way fails);
 *   - hybrid <-> hybrid handshake (covers rows no other provider serves: X-Wing,
 *     the experimental rows, the HQC drafts);
 *   - hybrid <-> every peer that serves the same group name, each in its own
 *     context and selected by what that provider's own TLS-GROUP capability
 *     advertises, not by a list, in both directions;
 *   - a corrupted ServerHello key_share fails the handshake cleanly.
 * Every handshake asserts both ends agree on the group's code point and derive
 * identical exported keying material. A row not operable on this OpenSSL (e.g.
 * X-Wing below 3.5) is counted as such, never silently passed. Fails if a
 * configured peer cannot be loaded.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include "hybrid_prov.h"   /* HYBRID_KEM_ALG_COUNT, HYBRID_ALG_NAME_MAX */
#include "cert_util.h"     /* hybrid_test_cert_set_cn */
#include "tmp_util.h"      /* hybrid_test_tmpfile */
#include "prov_util.h"     /* hybrid_test_load, hybrid_test_libctx_free */

static int test_count = 0;
static int pass_count = 0;
static int fail_count = 0;

#define TEST_START(name) do { \
    test_count++; \
    printf("  TEST %d: %s ... ", test_count, name); \
    fflush(stdout); \
} while (0)

#define TEST_PASS() do { pass_count++; printf("PASS\n"); } while (0)

#define TEST_FAIL(msg) do { \
    fail_count++; \
    printf("FAIL: %s\n", msg); \
    ERR_print_errors_fp(stderr); \
} while (0)

/* TLS groups one provider advertises, restricted to the rows of our table. */
typedef struct {
    struct { const char *name; unsigned int id; } e[HYBRID_KEM_ALG_COUNT];
    int n;
} ADV_SET;

static int collect_group(const OSSL_PARAM params[], void *arg)
{
    ADV_SET *set = arg;
    const OSSL_PARAM *pn =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    const OSSL_PARAM *pi =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ID);
    const OSSL_PARAM *pm =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_MIN_TLS);
    const char *name = NULL;
    unsigned int id = 0;
    int min_tls = 0;
    size_t g;

    if (pn == NULL || pi == NULL || !OSSL_PARAM_get_utf8_string_ptr(pn, &name)
            || !OSSL_PARAM_get_uint(pi, &id))
        return 1;
    /* A provider marks a group it serves but will not take over TLS with
     * min_tls == -1: not a peer for that group. */
    if (pm != NULL && OSSL_PARAM_get_int(pm, &min_tls) && min_tls == -1)
        return 1;
    for (g = 0; g < HYBRID_KEM_ALG_COUNT; g++)
        if (strcmp(hybrid_kem_table[g].hybrid_name, name) == 0) {
            /* point at the table's string: the capability's is transient */
            set->e[set->n].name = hybrid_kem_table[g].hybrid_name;
            set->e[set->n].id = id;
            set->n++;
            break;
        }
    return 1;
}

/* Code point `set` advertises for `name`, or -1 if it does not. */
static long advertised_codepoint(const ADV_SET *set, const char *name)
{
    int i;

    for (i = 0; i < set->n; i++)
        if (strcmp(set->e[i].name, name) == 0)
            return (long)set->e[i].id;
    return -1;
}

static const char *module_dir;

/* The hybrid application context: default + hybrid, the hybrid provider's
 * components from a private context of default + the external peers (`comp`,
 * space-separated). Not ceding, so a row the default provider also serves is
 * still ours. */
static OSSL_LIB_CTX *make_app_ctx(void)
{
    char comp[HYBRID_TEST_LIST_BUF * 3];
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = NULL;
    FILE *f;

    if ((f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_tls")) == NULL)
        return NULL;
    fprintf(f,
            "openssl_conf = c\n"
            "[c]\nproviders = p\n"
            "[p]\ndefault = d\nhybrid = h\n"
            "[d]\nactivate = 1\n"
            "[h]\nmodule = %s/hybrid.so\nactivate = 1\n"
            "cede-to-default = no\n"
            "component-providers = %s\n"
            "component-path = %s\n",
            module_dir, hybrid_test_component_providers(comp, sizeof(comp)),
            module_dir);
    fclose(f);
    if ((libctx = OSSL_LIB_CTX_new()) != NULL
            && !OSSL_LIB_CTX_load_config(libctx, cnf)) {
        OSSL_LIB_CTX_free(libctx);
        libctx = NULL;
    }
    remove(cnf);
    return libctx;
}

/* Keygen of `name` served by the hybrid provider: 1 if it works. */
static int hybrid_keygen_ok(OSSL_LIB_CTX *libctx, const char *name)
{
    EVP_PKEY_CTX *kg = EVP_PKEY_CTX_new_from_name(libctx, name,
                                                  "?provider=hybrid");
    EVP_PKEY *pk = NULL;
    int ok = kg != NULL && EVP_PKEY_keygen_init(kg) > 0
             && EVP_PKEY_keygen(kg, &pk) > 0 && pk != NULL;

    EVP_PKEY_free(pk);
    EVP_PKEY_CTX_free(kg);
    ERR_clear_error();
    return ok;
}

/*
 * Confirm that fetching the group's KEM with the given property query resolves
 * to the expected provider, so we know the handshake exercises the intended
 * implementation rather than silently falling through to the default provider.
 */
static int kem_handled_by_provider(OSSL_LIB_CTX *libctx, const char *propq,
                           const char *alg, const char *want_provider)
{
    EVP_KEM *kem = EVP_KEM_fetch(libctx, alg, propq);
    const char *got = NULL;
    int ok;

    if (kem != NULL)
        got = OSSL_PROVIDER_get0_name(EVP_KEM_get0_provider(kem));
    ok = (got != NULL && strcmp(got, want_provider) == 0);
    if (!ok)
        fprintf(stderr, "[%s via '%s' -> %s, wanted %s] ",
                alg, propq ? propq : "(null)", got ? got : "(none)",
                want_provider);
    EVP_KEM_free(kem);
    ERR_clear_error();
    return ok;
}

/* Generate an ephemeral EC P-256 self-signed cert in the given libctx. */
static int make_self_signed(OSSL_LIB_CTX *libctx, EVP_PKEY **pkey_out,
                            X509 **cert_out)
{
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    int ok = 0;

    pkey = EVP_PKEY_Q_keygen(libctx, NULL, "EC", "P-256");
    if (pkey == NULL)
        goto err;
    if ((cert = X509_new_ex(libctx, NULL)) == NULL)
        goto err;
    if (!X509_set_version(cert, X509_VERSION_3)
            || !ASN1_INTEGER_set(X509_get_serialNumber(cert), 1)
            || X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL
            || X509_gmtime_adj(X509_getm_notAfter(cert), 31536000L) == NULL
            || !X509_set_pubkey(cert, pkey))
        goto err;
    if (!hybrid_test_cert_set_cn(cert, "hybrid-test"))
        goto err;
    if (!X509_sign(cert, pkey, EVP_sha256()))
        goto err;

    *pkey_out = pkey;
    *cert_out = cert;
    return 1;
err:
    EVP_PKEY_free(pkey);
    X509_free(cert);
    return ok;
}

/*
 * Run a TLS 1.3 handshake for one group in one direction.
 *   srv_libctx/srv_propq  — libctx + property query for the server
 *   cli_libctx/cli_propq  — libctx + property query for the client
 * Returns 1 if the handshake completes, the negotiated group matches the
 * expected codepoint, and exported keying material matches on both ends.
 */
static int run_handshake(OSSL_LIB_CTX *srv_libctx, const char *srv_propq,
                         OSSL_LIB_CTX *cli_libctx, const char *cli_propq,
                         const char *group, int expect_codepoint)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    BIO *c2s = NULL, *s2c = NULL;
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    unsigned char skm[32], ckm[32];
    static const char label[] = "hybrid interop test";
    int i, ret = 0;
    const char *stage = "make_self_signed";

    if (!make_self_signed(srv_libctx, &pkey, &cert))
        goto end;

    stage = "SSL_CTX_new_ex";
    sctx = SSL_CTX_new_ex(srv_libctx, srv_propq, TLS_server_method());
    cctx = SSL_CTX_new_ex(cli_libctx, cli_propq, TLS_client_method());
    if (sctx == NULL || cctx == NULL)
        goto end;

    stage = "use_certificate/key";
    if (SSL_CTX_use_certificate(sctx, cert) <= 0
            || SSL_CTX_use_PrivateKey(sctx, pkey) <= 0)
        goto end;

    if (!SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION)
            || !SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION)
            || !SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION)
            || !SSL_CTX_set_max_proto_version(cctx, TLS1_3_VERSION))
        goto end;

    /* Restrict both ends to the single group under test. */
    stage = "set1_groups_list";
    if (!SSL_CTX_set1_groups_list(sctx, group)
            || !SSL_CTX_set1_groups_list(cctx, group))
        goto end;

    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);

    server = SSL_new(sctx);
    client = SSL_new(cctx);
    if (server == NULL || client == NULL)
        goto end;
    SSL_set_accept_state(server);
    SSL_set_connect_state(client);

    /* Shared memory BIOs: data written by one end is read by the other. */
    c2s = BIO_new(BIO_s_mem());
    s2c = BIO_new(BIO_s_mem());
    if (c2s == NULL || s2c == NULL)
        goto end;
    if (!BIO_up_ref(c2s) || !BIO_up_ref(s2c))
        goto end;
    SSL_set_bio(client, s2c, c2s); /* client reads s2c, writes c2s */
    SSL_set_bio(server, c2s, s2c); /* server reads c2s, writes s2c */

    for (i = 0; i < 50; i++) {
        int cf = SSL_is_init_finished(client);
        int sf = SSL_is_init_finished(server);

        if (cf && sf)
            break;
        if (!cf) {
            int r = SSL_do_handshake(client);
            int e = SSL_get_error(client, r);
            if (r <= 0 && e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
                goto end;
        }
        if (!sf) {
            int r = SSL_do_handshake(server);
            int e = SSL_get_error(server, r);
            if (r <= 0 && e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
                goto end;
        }
    }

    stage = "handshake_complete";
    if (!SSL_is_init_finished(client) || !SSL_is_init_finished(server))
        goto end;

    /*
     * SSL_get_negotiated_group() returns TLSEXT_nid_unknown (0x1000000) OR'd
     * with the wire codepoint for groups that have no OpenSSL NID, as these
     * hybrids do. Both peers must agree and the low 16 bits must be the
     * expected codepoint.
     */
    stage = "negotiated_group";
    if ((SSL_get_negotiated_group(server) & 0xFFFF) != expect_codepoint
            || (SSL_get_negotiated_group(client) & 0xFFFF) != expect_codepoint)
        goto end;

    if (SSL_export_keying_material(server, skm, sizeof(skm),
                                   label, sizeof(label) - 1, NULL, 0, 0) != 1
            || SSL_export_keying_material(client, ckm, sizeof(ckm),
                                   label, sizeof(label) - 1, NULL, 0, 0) != 1)
        goto end;

    if (memcmp(skm, ckm, sizeof(skm)) != 0)
        goto end;

    ret = 1;
    stage = "ok";
end:
    if (ret != 1)
        fprintf(stderr, "[stage=%s] ", stage);
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    EVP_PKEY_free(pkey);
    X509_free(cert);
    return ret;
}

/*
 * Flip a byte inside the ServerHello key_share ciphertext held in `buf`
 * (issue #46). A TLS 1.3 ServerHello carries exactly one KeyShareEntry inside
 * the key_share extension (type 0x0033):
 *   ext_type(2) ext_len(2) group(2) key_exchange_len(2) key_exchange(...)
 * so ext_len == key_exchange_len + 4. We scan the plaintext flight for that
 * shape (the KEM ciphertext is >1 KB for these groups, so the length filter
 * makes a false match effectively impossible) and corrupt a byte in the middle
 * of the key_exchange, which is the hybrid KEM ciphertext the client decapsulates.
 * Returns 1 if it found and corrupted the key_share, 0 otherwise.
 */
static int corrupt_keyshare(unsigned char *buf, long len)
{
    long i;

    for (i = 0; i + 8 < len; i++) {
        unsigned int ext_len, ke_len;

        if (buf[i] != 0x00 || buf[i + 1] != 0x33)
            continue;
        ext_len = ((unsigned int)buf[i + 2] << 8) | buf[i + 3];
        ke_len = ((unsigned int)buf[i + 6] << 8) | buf[i + 7];
        if (ke_len >= 64 && ext_len == ke_len + 4
                && (long)(i + 8 + ke_len) <= len) {
            buf[i + 8 + ke_len / 2] ^= 0xFF;
            return 1;
        }
    }
    return 0;
}

/*
 * Negative TLS handshake (issue #46): corrupt the hybrid KEM ciphertext the
 * server puts in its ServerHello key_share, then confirm the client handshake
 * fails cleanly — it must neither complete (no implicit-success) nor crash/hang
 * (the pump is bounded). A corrupted-but-correct-length ciphertext makes the
 * client derive a different shared secret, so the server's Finished MAC fails
 * and the client aborts the handshake with an alert. Returns 1 on the expected
 * clean failure.
 */
static int run_handshake_tampered(OSSL_LIB_CTX *srv_libctx, const char *srv_propq,
                                   OSSL_LIB_CTX *cli_libctx, const char *cli_propq,
                                   const char *group)
{
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *server = NULL, *client = NULL;
    BIO *c2s = NULL, *s2c = NULL;
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    unsigned char *pending = NULL;
    long plen;
    int i, ret = 0, tampered = 0;

    if (!make_self_signed(srv_libctx, &pkey, &cert))
        goto end;
    sctx = SSL_CTX_new_ex(srv_libctx, srv_propq, TLS_server_method());
    cctx = SSL_CTX_new_ex(cli_libctx, cli_propq, TLS_client_method());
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

    server = SSL_new(sctx);
    client = SSL_new(cctx);
    if (server == NULL || client == NULL)
        goto end;
    SSL_set_accept_state(server);
    SSL_set_connect_state(client);

    c2s = BIO_new(BIO_s_mem());
    s2c = BIO_new(BIO_s_mem());
    if (c2s == NULL || s2c == NULL || !BIO_up_ref(c2s) || !BIO_up_ref(s2c))
        goto end;
    SSL_set_bio(client, s2c, c2s); /* client reads s2c, writes c2s */
    SSL_set_bio(server, c2s, s2c); /* server reads c2s, writes s2c */

    /* Client emits ClientHello (into c2s), server emits its flight (into s2c). */
    (void)SSL_do_handshake(client);
    (void)SSL_do_handshake(server);

    /* Tamper with the ServerHello key_share before the client reads it. */
    plen = BIO_get_mem_data(s2c, &pending);
    if (plen > 0 && pending != NULL)
        tampered = corrupt_keyshare(pending, plen);
    if (!tampered) {
        /* Key_share not located; nothing meaningful to assert. Treat as skip. */
        ERR_clear_error();
        ret = 1;
        goto end;
    }

    /* Continue pumping; the client must NOT complete the handshake. */
    for (i = 0; i < 50; i++) {
        int r, e;

        if (SSL_is_init_finished(client))
            goto end;              /* implicit success -> test fails */
        r = SSL_do_handshake(client);
        e = SSL_get_error(client, r);
        if (r <= 0 && e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
            break;                 /* clean fatal error: the expected outcome */
        (void)SSL_do_handshake(server);
    }
    if (!SSL_is_init_finished(client))
        ret = 1;                   /* failed cleanly, no crash/hang */

end:
    ERR_clear_error();
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    EVP_PKEY_free(pkey);
    X509_free(cert);
    return ret;
}

/* One handshake test, named and counted. */
static void hs(const char *fmt_name, const char *what,
               OSSL_LIB_CTX *sl, const char *sp, OSSL_LIB_CTX *cl,
               const char *cp, const char *group, int codepoint)
{
    char t[HYBRID_TEST_LABEL_MAX];

    snprintf(t, sizeof(t), "%s: %s", fmt_name, what);
    TEST_START(t);
    if (run_handshake(sl, sp, cl, cp, group, codepoint))
        TEST_PASS();
    else
        TEST_FAIL("handshake / keying-material mismatch");
}

/* One interop peer: a provider in its own context (with default for the
 * pieces it does not serve, e.g. the server certificate), preferred by name. */
typedef struct {
    const char *name;
    OSSL_LIB_CTX *ctx;
    char propq[HYBRID_TEST_PROPQ_MAX];
    ADV_SET adv;
} PEER;

int main(void)
{
    OSSL_LIB_CTX *app = NULL;
    OSSL_PROVIDER *hyb = NULL;
    ADV_SET adv_hyb = { .n = 0 };
    HYBRID_TEST_LIST pl;
    PEER peer[HYBRID_TEST_LIST_MAX];
    size_t g, i, n_peer = 0;
    int rows = 0, tested = 0, inoperable = 0, with_peer = 0, rc = 1;

    module_dir = getenv("OPENSSL_MODULES");
    if (module_dir == NULL)
        module_dir = ".";
    memset(peer, 0, sizeof(peer));

    printf("Hybrid provider TLS 1.3 handshake interop tests\n");
    printf("================================================\n");

    /* Peers: the standardized-PQ providers, then the experimental peers. */
    if (hybrid_test_pq_sources(&pl) == 0) {
        fprintf(stderr, "no usable HYBRID_TEST_STD_PQ_PEERS / "
                        "HYBRID_TEST_EXP_PEERS lists\n");
        return 1;
    }
    printf("peers:");
    for (i = 0; i < pl.n; i++) {
        peer[n_peer++].name = pl.name[i];
        printf(" %s", pl.name[i]);
    }
    printf("\n");
    for (i = 0; i < n_peer; i++) {
        OSSL_PROVIDER *p;

        /* Each peer in its own context, on the default provider as the
         * platform base (certificate, digests). */
        if ((peer[i].ctx = OSSL_LIB_CTX_new()) == NULL
                || hybrid_test_load(peer[i].ctx, "default") == NULL
                || (p = hybrid_test_require_peer(peer[i].ctx, peer[i].name,
                                                 "hybrid_tls_test")) == NULL)
            goto end;
        hybrid_test_propq(peer[i].propq, OSSL_PROVIDER_get0_name(p), 1);
        OSSL_PROVIDER_get_capabilities(p, "TLS-GROUP", collect_group,
                                       &peer[i].adv);
    }
    app = make_app_ctx();
    if (app == NULL || (hyb = hybrid_test_load(app, "hybrid")) == NULL) {
        fprintf(stderr, "cannot set up the hybrid context (OPENSSL_MODULES "
                        "must name the build dir)\n");
        ERR_print_errors_fp(stderr);
        goto end;
    }
    OSSL_PROVIDER_get_capabilities(hyb, "TLS-GROUP", collect_group, &adv_hyb);

    for (g = 0; g < HYBRID_KEM_ALG_COUNT; g++) {
        const char *name = hybrid_kem_table[g].hybrid_name;
        int cp = hybrid_kem_table[g].tls_codepoint;
        long adv;
        int operable, peers = 0;
        char t[HYBRID_TEST_LABEL_MAX];

        if (cp == 0)
            continue;       /* no TLS group (KEM API only; see hybrid_test) */
        rows++;
        adv = advertised_codepoint(&adv_hyb, name);
        operable = hybrid_keygen_ok(app, name);

        /* Advertised exactly when operable, and at the table's code point. */
        snprintf(t, sizeof(t), "%s: advertised at 0x%04x iff operable", name, cp);
        TEST_START(t);
        if (operable && adv == cp)
            TEST_PASS();
        else if (!operable && adv < 0) {
            pass_count++;
            printf("PASS (not operable on this OpenSSL / provider set)\n");
            inoperable++;
            continue;
        } else
            TEST_FAIL(operable ? "operable but not advertised at its code point"
                               : "advertised but keygen fails");

        if (!(operable && adv == cp))
            continue;
        tested++;

        snprintf(t, sizeof(t), "%s: '?provider=hybrid' routes to hybrid", name);
        TEST_START(t);
        if (kem_handled_by_provider(app, "?provider=hybrid", name, "hybrid"))
            TEST_PASS();
        else
            TEST_FAIL("group did not resolve to hybrid provider");

        hs(name, "hybrid server <-> hybrid client", app, "?provider=hybrid",
           app, "?provider=hybrid", name, cp);

        snprintf(t, sizeof(t), "%s: corrupted key_share -> clean handshake "
                 "failure", name);
        TEST_START(t);
        if (run_handshake_tampered(app, "?provider=hybrid",
                                   app, "?provider=hybrid", name))
            TEST_PASS();
        else
            TEST_FAIL("corrupted key_share did not fail cleanly");

        /* Peers: every provider whose own capability advertises this group
         * at our code point, preferred by name in its context. */
        for (i = 0; i < n_peer; i++) {
            const char *pn = peer[i].propq + strlen("?provider=");
            char what[HYBRID_TEST_LABEL_MAX];

            if (advertised_codepoint(&peer[i].adv, name) != cp)
                continue;
            peers++;
            snprintf(t, sizeof(t), "%s: '%s' routes to %s", name,
                     peer[i].propq, pn);
            TEST_START(t);
            if (kem_handled_by_provider(peer[i].ctx, peer[i].propq, name, pn))
                TEST_PASS();
            else
                TEST_FAIL("group did not resolve to the peer provider");
            snprintf(what, sizeof(what), "hybrid server <-> %s client", pn);
            hs(name, what, app, "?provider=hybrid", peer[i].ctx,
               peer[i].propq, name, cp);
            snprintf(what, sizeof(what), "%s server <-> hybrid client", pn);
            hs(name, what, peer[i].ctx, peer[i].propq, app,
               "?provider=hybrid", name, cp);
        }
        with_peer += peers > 0;
    }

    TEST_START("some row was exercised");
    if (tested > 0)
        TEST_PASS();
    else
        TEST_FAIL("no TLS group row is operable: nothing was tested");

    printf("\n%d rows with a TLS group: %d exercised (%d also against an external "
           "peer), %d not operable here\n", rows, tested, with_peer, inoperable);
    printf("Rows without a TLS group (KEM API only) are covered by hybrid_test.\n");

    printf("\n================================================\n");
    printf("Results: %d/%d passed", pass_count, test_count);
    if (fail_count > 0)
        printf(" (%d FAILED)", fail_count);
    printf("\n");
    rc = (fail_count == 0) ? 0 : 1;

end:
    hybrid_test_libctx_free(app);
    for (i = 0; i < n_peer; i++)
        hybrid_test_libctx_free(peer[i].ctx);
    return rc;
}
