/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Provider robustness under adverse load, coexistence, and query/init ordering
 * (issue #47). Prior art shows a rich family of load-time failures; this test
 * asserts the hybrid provider is graceful in each of them. Every phase runs in
 * its own fresh OSSL_LIB_CTX so nothing leaks between them, and the cede lever is
 * driven explicitly per phase via HYBRID_CEDE_TO_DEFAULT (read at each provider
 * init) — so this test is excluded from the suite-wide "ceding off" override in
 * CMakeLists.txt and sets the lever itself.
 *
 * Teardown discipline: every phase UNLOADS the providers it loaded before
 * freeing its libctx (via drop() below). OSSL_LIB_CTX_free alone does NOT run a
 * provider's teardown while the caller still holds the OSSL_PROVIDER_load
 * reference, so unloading is what lets hybrid_teardown free the provctx and its
 * per-instance cede tables, and keeps the test leak-clean under LSan with the
 * suite's narrow test/lsan.supp.
 *
 * Phases (mapping the issue's acceptance bullets):
 *   A. Merely activating the provider must not break SSL_CTX_new / TLS init,
 *      with no provider key material in use — both lever states, both roles.
 *   B. Init tolerates being loaded BEFORE the default provider (no NULL deref,
 *      no hang): the cede probe finds no default, cedes nothing, and the
 *      provider still serves its inventory once default is loaded afterwards.
 *   C. Double activation (loaded twice) leaves the provider functional; one
 *      unload does not disable the other handle.
 *   D. query_operation never returns an empty/partial result that OpenSSL would
 *      cache: the very first fetch after load resolves (the provider is not
 *      silently disabled for the process).
 *   E. OID/NID registration skips an already-registered identifier and
 *      continues: pre-register a colliding OID, then load — the provider still
 *      comes up and serves its algorithms.
 *   F. No code-point / OID / name overlap with the default provider for anything
 *      NOT deliberately ceded (ceding on).
 *   G. Cede only when the default provider actually serves it — never withdraw
 *      an identifier the default does not provide (both directions). "Serves"
 *      means under any identifier the provider cedes by: name, TLS code point,
 *      or (signatures) OID, as in F.
 *   H. Coexistence: a foreign provider's generic key I/O still works with hybrid
 *      loaded (we do not shadow foreign encoders/decoders).
 *   I. Repeated load failure never hangs or loops unboundedly — it returns.
 *   J. The provider fetches only in the libctx it was loaded into: with
 *      OpenSSL's global default libctx holding just the null provider (nothing
 *      fetchable there), every hybrid signature whose components the default
 *      provider ships signs and verifies in a fresh libctx. Catches a static
 *      EVP_sha256()-style digest, which OpenSSL fetches in the global libctx.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/provider.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/encoder.h>
#include "hybrid_prov.h"
#include "prov_util.h"     /* hybrid_test_peers */
#include "key_util.h"      /* hybrid_test_keygen, _sign, _verify */

static int tests, passed, failed;
#define OK(cond, ...) do { tests++; if (cond) { passed++; } \
    else { failed++; printf("  FAIL: "); printf(__VA_ARGS__); printf("\n"); \
           ERR_print_errors_fp(stdout); } } while (0)

static const char *g_mods;

/* Fresh libctx with the module search path and the cede lever set to `cede`.
 * The lever is read from the environment at each provider init, so setting it
 * here governs every hybrid load into the returned context. */
static OSSL_LIB_CTX *fresh_ctx(int cede)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();

    setenv("HYBRID_CEDE_TO_DEFAULT", cede ? "1" : "0", 1);
    if (ctx != NULL && g_mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, g_mods);
    return ctx;
}

/* Unload the providers this phase explicitly loaded (so their teardown runs),
 * then free the libctx. NULL handles are skipped. See the teardown-discipline
 * note in the file header. */
static void drop(OSSL_LIB_CTX *ctx, OSSL_PROVIDER **provs, int n)
{
    int i;

    for (i = 0; i < n; i++)
        OSSL_PROVIDER_unload(provs[i]);     /* NULL-safe */
    OSSL_LIB_CTX_free(ctx);
}

static int kem_resolves(OSSL_LIB_CTX *ctx, const char *name, const char *prov)
{
    EVP_KEM *k = EVP_KEM_fetch(ctx, name, prov);
    int r = (k != NULL);

    EVP_KEM_free(k);
    ERR_clear_error();
    return r;
}

static int sig_resolves(OSSL_LIB_CTX *ctx, const char *name, const char *prov)
{
    EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(ctx, name, prov);
    int r = (s != NULL);

    EVP_SIGNATURE_free(s);
    ERR_clear_error();
    return r;
}

/* ------------------------------------------------------------------ */
/* A. Merely activating the provider must not break SSL_CTX_new.       */
/* ------------------------------------------------------------------ */
static void phase_ssl_ctx_new(int cede)
{
    OSSL_LIB_CTX *ctx = fresh_ctx(cede);
    OSSL_PROVIDER *provs[2] = { NULL, NULL };
    SSL_CTX *sctx = NULL, *cctx = NULL;
    const char *tag = cede ? "cede on" : "cede off";

    if (ctx == NULL
            || (provs[0] = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PLATFORM))
                   == NULL
            || (provs[1] = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PROV)) == NULL) {
        OK(0, "phase A (%s): load default+hybrid", tag);
        drop(ctx, provs, 2);
        return;
    }

    /* No key material, no explicit config: just build TLS contexts against a
     * libctx that has the hybrid provider active. This must not fail. */
    sctx = SSL_CTX_new_ex(ctx, NULL, TLS_server_method());
    OK(sctx != NULL, "phase A (%s): SSL_CTX_new_ex server", tag);
    cctx = SSL_CTX_new_ex(ctx, NULL, TLS_client_method());
    OK(cctx != NULL, "phase A (%s): SSL_CTX_new_ex client", tag);

    /* Group configuration on such a context must also still work: whatever the
     * provider advertises (or cedes), a plain default group name resolves. */
    if (cctx != NULL)
        OK(SSL_CTX_set1_groups_list(cctx, "X25519") == 1,
           "phase A (%s): SSL_CTX_set1_groups_list", tag);

    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    drop(ctx, provs, 2);
}

/* ------------------------------------------------------------------ */
/* B. Loaded before the default provider: no crash, cedes nothing.    */
/* ------------------------------------------------------------------ */
static void phase_load_before_default(void)
{
    OSSL_LIB_CTX *ctx = fresh_ctx(1);   /* ceding ON — the real-world default */
    OSSL_PROVIDER *provs[2] = { NULL, NULL };
    size_t i, retained = 0, servable = 0;

    if (ctx == NULL) {
        OK(0, "phase B: libctx");
        return;
    }
    /* Load hybrid FIRST. Its init probes for a "default" provider to cede to;
     * none is present yet, so the probe must find nothing (no NULL deref) and
     * withdraw nothing. */
    provs[0] = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PROV);
    OK(provs[0] != NULL, "phase B: hybrid loads before default (no crash/hang)");

    /* With no default present at init, nothing standardized was ceded, so the
     * whole inventory is served — check every group resolves. */
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        servable += HYBRID_KEM_ROW_SERVABLE(i);
        if (kem_resolves(ctx, hybrid_kem_table[i].hybrid_name,
                         HYBRID_TEST_PROPQ))
            retained++;
    }
    OK(retained == servable,
       "phase B: hybrid serves its whole servable KEM inventory when loaded "
       "first (%zu/%zu)", retained, servable);

    /* Now load default afterwards; the two coexist without disturbing hybrid. */
    provs[1] = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PLATFORM);
    OK(provs[1] != NULL, "phase B: default loads after hybrid");
    OK(kem_resolves(ctx, hybrid_kem_table[0].hybrid_name, HYBRID_TEST_PROPQ),
       "phase B: hybrid still resolves after default is loaded");

    drop(ctx, provs, 2);
}

/* ------------------------------------------------------------------ */
/* C. Double activation.                                              */
/* ------------------------------------------------------------------ */
static void phase_double_activation(void)
{
    OSSL_LIB_CTX *ctx = fresh_ctx(0);
    OSSL_PROVIDER *provs[2] = { NULL, NULL };
    OSSL_PROVIDER *h1, *h2;

    if (ctx == NULL
            || (provs[0] = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PLATFORM))
                   == NULL) {
        OK(0, "phase C: libctx/default");
        drop(ctx, provs, 1);
        return;
    }
    /* Activate the provider twice (mimics an explicit load layered on top of a
     * config activation). Both handles must be valid and the provider usable. */
    h1 = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PROV);
    h2 = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PROV);
    OK(h1 != NULL && h2 != NULL, "phase C: hybrid activates twice");
    OK(kem_resolves(ctx, hybrid_kem_table[0].hybrid_name, HYBRID_TEST_PROPQ),
       "phase C: provider functional after double activation");

    /* Dropping one reference must not disable the other. */
    OSSL_PROVIDER_unload(h2);
    OK(kem_resolves(ctx, hybrid_kem_table[0].hybrid_name, HYBRID_TEST_PROPQ),
       "phase C: still functional after one unload");

    provs[1] = h1;                          /* remaining hybrid ref */
    drop(ctx, provs, 2);
}

/* ------------------------------------------------------------------ */
/* D. First fetch after load resolves (query not cached-empty).       */
/* ------------------------------------------------------------------ */
static void phase_query_not_empty(void)
{
    OSSL_LIB_CTX *ctx = fresh_ctx(0);
    OSSL_PROVIDER *provs[1] = { NULL };

    if (ctx == NULL
            || (provs[0] = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PROV)) == NULL) {
        OK(0, "phase D: load hybrid");
        drop(ctx, provs, 1);
        return;
    }
    /* The very first thing we do is fetch. If query_operation had returned an
     * empty table (e.g. because init had not finished registering) OpenSSL would
     * cache that and the provider would be disabled for the process — the fetch
     * would fail. It must succeed. */
    OK(kem_resolves(ctx, hybrid_kem_table[0].hybrid_name, HYBRID_TEST_PROPQ),
       "phase D: first fetch after load resolves (query not cached-empty)");
    drop(ctx, provs, 1);
}

/* ------------------------------------------------------------------ */
/* E. Colliding OID pre-registration does not abort the provider.     */
/* ------------------------------------------------------------------ */
static void phase_colliding_oid(void)
{
    OSSL_LIB_CTX *ctx;
    OSSL_PROVIDER *provs[1] = { NULL };
    const HYBRID_SIG_INFO *first = &hybrid_sig_table[0];
    size_t i, served = 0;

    /* Pre-register one of our own signature OIDs in the global OBJ table BEFORE
     * loading the provider, forcing a registration collision at init. (OBJ_create
     * is process-global; a second registration of the same OID returns 0 rather
     * than replacing it, which is exactly the collision the provider must
     * tolerate via its core up-call.) */
    if (first->oid != NULL)
        (void)OBJ_create(first->oid, first->hybrid_name, first->hybrid_name);
    ERR_clear_error();

    ctx = fresh_ctx(0);
    if (ctx == NULL
            || (provs[0] = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PROV)) == NULL) {
        OK(0, "phase E: hybrid loads despite a pre-registered colliding OID");
        drop(ctx, provs, 1);
        return;
    }
    OK(1, "phase E: hybrid loads despite a pre-registered colliding OID");

    /* The whole provider must still be up: every signature it would serve
     * resolves — one colliding OID did not abort registration. */
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        if (sig_resolves(ctx, hybrid_sig_table[i].hybrid_name,
                         HYBRID_TEST_PROPQ))
            served++;
    OK(served == HYBRID_SIG_ALG_COUNT,
       "phase E: provider serves its whole signature inventory after collision "
       "(%zu/%zu)", served, (size_t)HYBRID_SIG_ALG_COUNT);

    drop(ctx, provs, 1);
}

/* ------------------------------------------------------------------ */
/* F + G. No overlap with default for retained algs; cede only when   */
/*        the default actually serves the identifier.                 */
/* ------------------------------------------------------------------ */

/* Collect the default provider's advertised TLS code points (groups + sigalgs)
 * into a flat set: no retained hybrid alg may collide with one (F), and a
 * ceded one may be served under one (G). */
#define MAX_CP 256
static unsigned int g_def_cp[MAX_CP];
static int g_def_cp_n;

static int collect_cp(const OSSL_PARAM params[], void *arg)
{
    const OSSL_PARAM *p;
    unsigned int id = 0;

    (void)arg;
    if ((p = OSSL_PARAM_locate_const(params,
             OSSL_CAPABILITY_TLS_GROUP_ID)) != NULL)
        (void)OSSL_PARAM_get_uint(p, &id);
#ifdef OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT
    if (id == 0
            && (p = OSSL_PARAM_locate_const(params,
                     OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT)) != NULL)
        (void)OSSL_PARAM_get_uint(p, &id);
#endif
    if (id != 0 && g_def_cp_n < MAX_CP)
        g_def_cp[g_def_cp_n++] = id;
    return 1;
}

static int default_has_cp(unsigned int cp)
{
    int i;

    for (i = 0; i < g_def_cp_n; i++)
        if (g_def_cp[i] == cp)
            return 1;
    return 0;
}

static void phase_no_overlap_and_cede_soundness(void)
{
    OSSL_LIB_CTX *on = fresh_ctx(1);    /* ceding ON  (real-world default) */
    OSSL_PROVIDER *on_provs[2] = { NULL, NULL };
    OSSL_LIB_CTX *off = NULL;
    OSSL_PROVIDER *off_provs[2] = { NULL, NULL };
    size_t i;
    int overlap = 0, cede_unsound = 0;

    if (on == NULL
            || (on_provs[0] = OSSL_PROVIDER_load(on, HYBRID_TEST_PLATFORM))
                   == NULL
            || (on_provs[1] = OSSL_PROVIDER_load(on, HYBRID_TEST_PROV))
                   == NULL) {
        OK(0, "phase F/G: load default+hybrid (cede on)");
        drop(on, on_provs, 2);
        return;
    }

    /* Snapshot the default provider's advertised code points. */
    g_def_cp_n = 0;
    OSSL_PROVIDER_get_capabilities(on_provs[0], "TLS-GROUP", collect_cp, NULL);
#ifdef OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT
    OSSL_PROVIDER_get_capabilities(on_provs[0], "TLS-SIGALG", collect_cp, NULL);
#endif

    /* A second context with ceding OFF gives the oracle "does the default even
     * serve this name?" independently of ceding: with ceding off, hybrid always
     * serves the name, and provider=default tells us whether default does.
     * The default provider is the subject, not a role: it is what the lever
     * cedes to (prov_util.h, HYBRID_TEST_PLATFORM). */
    off = fresh_ctx(0);
    if (off == NULL
            || (off_provs[0] = OSSL_PROVIDER_load(off, HYBRID_TEST_PLATFORM))
                   == NULL
            || (off_provs[1] = OSSL_PROVIDER_load(off, HYBRID_TEST_PROV))
                   == NULL) {
        OK(0, "phase F/G: load default+hybrid (cede off)");
        drop(on, on_provs, 2);
        drop(off, off_provs, 2);
        return;
    }

    /* --- KEMs --- */
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const HYBRID_KEM_INFO *r = &hybrid_kem_table[i];
        int hyb = kem_resolves(on, r->hybrid_name, HYBRID_TEST_PROPQ);
        int def = kem_resolves(off, r->hybrid_name, HYBRID_TEST_PLATFORM_PROPQ);
        unsigned int cp = (unsigned int)r->tls_codepoint;

        /* Withdrawn because this build cannot serve it, not ceded. */
        if (!HYBRID_KEM_ROW_SERVABLE(i))
            continue;
        if (hyb) {
            /* Retained: default must NOT serve the same name, nor advertise the
             * same TLS code point. */
            if (kem_resolves(on, r->hybrid_name, HYBRID_TEST_PLATFORM_PROPQ)
                    || (cp != 0 && default_has_cp(cp))) {
                overlap++;
                printf("    OVERLAP KEM %s (cp 0x%04x) retained yet default "
                       "serves it\n", r->hybrid_name, cp);
            }
        } else {
            /* Ceded: the default provider must actually serve it, under any
             * identifier the provider cedes by: the name, or a TLS group at
             * the same code point (OpenSSL master spells x25519_mlkem512's
             * 0x11EA group "MLKEM512X25519"). */
            if (!def && !(cp != 0 && default_has_cp(cp))) {
                cede_unsound++;
                printf("    UNSOUND cede: KEM %s withdrawn but default does not "
                       "serve it\n", r->hybrid_name);
            }
        }
    }

    /* --- signatures --- */
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *r = &hybrid_sig_table[i];
        int hyb = sig_resolves(on, r->hybrid_name, HYBRID_TEST_PROPQ);
        int def = sig_resolves(off, r->hybrid_name, HYBRID_TEST_PLATFORM_PROPQ);
        unsigned int cp = (unsigned int)r->tls_codepoint;

        if (hyb) {
            int def_name = sig_resolves(on, r->hybrid_name,
                                        HYBRID_TEST_PLATFORM_PROPQ);
            int def_oid = r->oid != NULL
                && sig_resolves(on, r->oid, HYBRID_TEST_PLATFORM_PROPQ);

            if (def_name || def_oid || (cp != 0 && default_has_cp(cp))) {
                overlap++;
                printf("    OVERLAP SIG %s (cp 0x%04x oid %s) retained yet "
                       "default serves it\n", r->hybrid_name, cp,
                       r->oid ? r->oid : "-");
            }
        } else {
            /* Ceded: served by default under the name, the OID or the TLS
             * code point, as for KEMs above. */
            int def_oid = r->oid != NULL
                && sig_resolves(off, r->oid, HYBRID_TEST_PLATFORM_PROPQ);

            if (!def && !def_oid && !(cp != 0 && default_has_cp(cp))) {
                cede_unsound++;
                printf("    UNSOUND cede: SIG %s withdrawn but default does not "
                       "serve it\n", r->hybrid_name);
            }
        }
    }

    OK(overlap == 0,
       "phase F: retained algorithms never overlap the default (name/OID/code "
       "point)");
    OK(cede_unsound == 0,
       "phase G: an algorithm is ceded only when the default actually serves it");

    drop(on, on_provs, 2);
    drop(off, off_provs, 2);
}

/* ------------------------------------------------------------------ */
/* H. Foreign key I/O is not shadowed by the hybrid provider.         */
/* ------------------------------------------------------------------ */

/* PEM round-trip a key through SPKI (public) with hybrid loaded, proving the
 * hybrid provider does not shadow the foreign provider's encoders/decoders for
 * a key type it does not own. Returns 1 on a faithful round-trip. */
static int spki_roundtrip(OSSL_LIB_CTX *ctx, EVP_PKEY *key)
{
    BIO *mem = BIO_new(BIO_s_mem());
    EVP_PKEY *back = NULL;
    int ok = 0;

    if (mem == NULL)
        goto done;
    if (!PEM_write_bio_PUBKEY_ex(mem, key, ctx, NULL))
        goto done;
    back = PEM_read_bio_PUBKEY_ex(mem, NULL, NULL, NULL, ctx, NULL);
    ok = (back != NULL && EVP_PKEY_eq(back, key) == 1);
done:
    EVP_PKEY_free(back);
    BIO_free(mem);
    ERR_clear_error();
    return ok;
}

/* Signature algorithms one peer provider itself implements (by name), up to a
 * cap: phase H needs just one usable peer-only key type, and keygen of the
 * candidates in order stops at the first. */
#define PEER_SIGS_MAX 64
typedef struct {
    const char *peer;
    char name[PEER_SIGS_MAX][HYBRID_ALG_NAME_MAX];
    int n;
} PEER_SIGS;

static void collect_peer_sig(EVP_SIGNATURE *sig, void *arg)
{
    PEER_SIGS *ps = arg;
    const char *nm = EVP_SIGNATURE_get0_name(sig);

    if (ps->n < (int)(sizeof(ps->name) / sizeof(ps->name[0])) && nm != NULL
            && strcmp(OSSL_PROVIDER_get0_name(EVP_SIGNATURE_get0_provider(sig)),
                      ps->peer) == 0)
        OPENSSL_strlcpy(ps->name[ps->n++], nm, sizeof(ps->name[0]));
}

/* 1 if `prop` selects a key manager for `alg` in ctx. */
static int keymgmt_in(OSSL_LIB_CTX *ctx, const char *alg, const char *prop)
{
    EVP_KEYMGMT *km = EVP_KEYMGMT_fetch(ctx, alg, prop);
    int r = km != NULL;

    EVP_KEYMGMT_free(km);
    ERR_clear_error();
    return r;
}

/* A key of a signature type only `peer` serves (not the platform, not hybrid)
 * and can write as SubjectPublicKeyInfo; NULL if the peer has none. */
static EVP_PKEY *peer_only_key(OSSL_LIB_CTX *ctx, const char *peer,
                               const char **used)
{
    static PEER_SIGS ps;
    char prop[HYBRID_TEST_PROPQ_MAX], encprop[HYBRID_TEST_LABEL_MAX];
    EVP_PKEY *k = NULL;
    int i;

    memset(&ps, 0, sizeof(ps));
    ps.peer = peer;
    EVP_SIGNATURE_do_all_provided(ctx, collect_peer_sig, &ps);
    hybrid_test_propq(prop, peer, 0);
    snprintf(encprop, sizeof(encprop),
             "provider=%s,output=pem,structure=SubjectPublicKeyInfo", peer);
    for (i = 0; i < ps.n && k == NULL; i++) {
        OSSL_ENCODER *enc;

        if (keymgmt_in(ctx, ps.name[i], HYBRID_TEST_PLATFORM_PROPQ)
                || keymgmt_in(ctx, ps.name[i], HYBRID_TEST_PROPQ)
                || (enc = OSSL_ENCODER_fetch(ctx, ps.name[i], encprop)) == NULL) {
            ERR_clear_error();
            continue;
        }
        OSSL_ENCODER_free(enc);
        k = EVP_PKEY_Q_keygen(ctx, prop, ps.name[i]);
        ERR_clear_error();
        if (k != NULL)
            *used = ps.name[i];
    }
    return k;
}

static void phase_foreign_key_io(void)
{
    OSSL_LIB_CTX *ctx = fresh_ctx(1);   /* ceding on: hybrid withdraws MLX etc. */
    OSSL_PROVIDER *provs[2 + HYBRID_TEST_LIST_MAX] = { NULL };
    HYBRID_TEST_LIST peers;
    EVP_PKEY *ec = NULL;
    size_t i;
    int np = 2;

    if (ctx == NULL
            || (provs[0] = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PLATFORM))
                   == NULL
            || (provs[1] = OSSL_PROVIDER_load(ctx, HYBRID_TEST_PROV)) == NULL) {
        OK(0, "phase H: load default+hybrid");
        drop(ctx, provs, np);
        return;
    }
    /* The peer providers are the genuine "third providers" when present. */
    hybrid_test_roles_list(HYBRID_TEST_EXP, &peers);
    for (i = 0; i < peers.n; i++)
        provs[np++] = OSSL_PROVIDER_load(ctx, peers.name[i]);
    ERR_clear_error();

    /* Foreign (default-owned) key type: X25519. The hybrid provider registers
     * encoders only for its own hybrid names, so a plain X25519 SPKI must
     * round-trip through the default provider's codecs, unshadowed. */
    ec = EVP_PKEY_Q_keygen(ctx, NULL, "X25519");
    OK(ec != NULL, "phase H: keygen foreign X25519 with hybrid loaded");
    if (ec != NULL)
        OK(spki_roundtrip(ctx, ec),
           "phase H: foreign X25519 key I/O not shadowed by hybrid");
    EVP_PKEY_free(ec);

    /* For each peer present, exercise one key type only IT serves (picked from
     * its own signature inventory, with an SPKI encoder), proving we shadow no
     * foreign encoder. Skip cleanly if a peer has none here. */
    for (i = 0; i < peers.n; i++) {
        const char *used = NULL;
        EVP_PKEY *pk;

        if (provs[2 + i] == NULL)
            continue;
        if ((pk = peer_only_key(ctx, peers.name[i], &used)) != NULL) {
            OK(spki_roundtrip(ctx, pk),
               "phase H: foreign %s %s key I/O not shadowed by hybrid",
               peers.name[i], used);
            EVP_PKEY_free(pk);
        } else {
            printf("  (phase H: %s present but serves no peer-only signature "
                   "key with an SPKI encoder; skipping its leg)\n",
                   peers.name[i]);
        }
    }

    drop(ctx, provs, np);
}

/* ------------------------------------------------------------------ */
/* I. Repeated load failure returns; it never hangs or loops forever. */
/* ------------------------------------------------------------------ */
static void phase_repeated_load_failure(void)
{
    OSSL_LIB_CTX *ctx = fresh_ctx(0);
    int i, all_null = 1;

    if (ctx == NULL) {
        OK(0, "phase I: libctx");
        return;
    }
    /* A provider that does not exist must fail promptly, every time. The bound
     * here is the assertion: if any iteration hung, the CTest TIMEOUT fires and
     * the test fails rather than the process wedging. */
    for (i = 0; i < 256; i++) {
        OSSL_PROVIDER *p = OSSL_PROVIDER_try_load(ctx, "hybrid-nonexistent-xyz",
                                                  0);

        if (p != NULL) {
            all_null = 0;
            OSSL_PROVIDER_unload(p);
        }
        ERR_clear_error();
    }
    OK(all_null, "phase I: repeated load of a missing provider always fails, "
       "returns (no hang/loop)");
    OSSL_LIB_CTX_free(ctx);
}

/* The default provider phase J loads into the global libctx on leaving it,
 * unloaded at exit. */
static OSSL_PROVIDER *g_global_default;

static void phase_global_libctx_unused(void)
{
    static const unsigned char msg[] = "phase J";
    OSSL_PROVIDER *null_prov = OSSL_PROVIDER_load(NULL, "null");
    OSSL_LIB_CTX *ctx = fresh_ctx(0);
    size_t i, rows = 0;

    EVP_MD *global_md = EVP_MD_fetch(NULL, "SHA2-256", NULL);

    /* Precondition: the null provider is all the global libctx has. It must
     * run before anything fetches there, or OpenSSL has already loaded the
     * default provider into it as the fallback. */
    OK(global_md == NULL, "phase J: SHA2-256 is not fetchable in the global "
       "libctx");
    EVP_MD_free(global_md);
    ERR_clear_error();
    if (null_prov == NULL || ctx == NULL
            || hybrid_test_load_platform(ctx) == NULL
            || hybrid_test_load(ctx, HYBRID_TEST_PROV) == NULL) {
        OK(0, "phase J: setup");
        goto end;
    }
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *in = &hybrid_sig_table[i];
        EVP_PKEY *k;
        unsigned char *sig;
        size_t siglen = 0;

        if (!hybrid_test_offers(ctx, in->alg1_name, HYBRID_TEST_PLATFORM_PROPQ)
                || !hybrid_test_offers(ctx, in->alg2_name,
                                       HYBRID_TEST_PLATFORM_PROPQ))
            continue;           /* a component the default provider lacks */
        rows++;
        k = hybrid_test_keygen(ctx, in->hybrid_name);
        sig = k != NULL ? hybrid_test_sign(ctx, k, msg, sizeof(msg), &siglen)
                        : NULL;
        OK(sig != NULL
               && hybrid_test_verify(ctx, k, sig, siglen, msg, sizeof(msg),
                                     NULL),
           "phase J: %s signs and verifies with nothing fetchable in the "
           "global libctx", in->hybrid_name);
        OPENSSL_free(sig);
        EVP_PKEY_free(k);
    }
    if (rows == 0)
        printf("  phase J: skipped: the default provider here serves no PQ "
               "half of a hybrid signature (it does from 3.5)\n");
end:
    hybrid_test_libctx_free(ctx);
    /* Leave the global libctx as OpenSSL's fallback would have: with the
     * default provider. The later phases' component providers draw on it
     * (liboqs takes its randomness there). */
    g_global_default = OSSL_PROVIDER_load(NULL, HYBRID_TEST_PLATFORM);
    OSSL_PROVIDER_unload(null_prov);
}

int main(void)
{
    g_mods = getenv("OPENSSL_MODULES");

    printf("Provider robustness under adverse load & coexistence (issue #47)\n");
    printf("================================================================\n");

    phase_global_libctx_unused();   /* first: see its precondition */
    phase_ssl_ctx_new(1);
    phase_ssl_ctx_new(0);
    phase_load_before_default();
    phase_double_activation();
    phase_query_not_empty();
    phase_colliding_oid();
    phase_no_overlap_and_cede_soundness();
    phase_foreign_key_io();
    phase_repeated_load_failure();

    OSSL_PROVIDER_unload(g_global_default);

    printf("\nResults: %d/%d passed", passed, tests);
    if (failed)
        printf(" (%d FAILED)", failed);
    printf("\n");
    return failed == 0 ? 0 : 1;
}
