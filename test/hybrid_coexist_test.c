/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Provider-coexistence test (M8 drop-in contract; inverse of oqsprovider's
 * oqs_test_alg_overlap).
 *
 * oqsprovider's overlap test asserts it exposes NOTHING the default provider
 * already implements (it disables clashing algorithms). The hybrid provider CAN
 * take the opposite stance for a true drop-in: it *re-advertises* the same
 * hybrid algorithm names as the default provider (the standardized MLX KEM
 * groups) and as peer providers such as oqsprovider (every OQS-legacy hybrid
 * KEM/SIG), and relies on
 * property-query selection to pick the intended implementation. That is the
 * coexistence mode — reached by switching the cede-to-default lever off
 * (HYBRID_CEDE_TO_DEFAULT=0, set for this test in CMakeLists.txt); with ceding
 * on (the default) whatever the default provider serves is withdrawn, see
 * hybrid_cede_test. This is the
 * property M8 hinges on: once a peer delegates its hybrid logic here, code
 * that fetches with a mandatory "provider=default", "provider=<peer>" or
 * "provider=hybrid" must all keep resolving to a live, correct implementation.
 * (The queries are mandatory, i.e. no "?" prefix: an optional "?provider=..."
 * clause is only a scoring preference and would fall back to another provider.)
 *
 * For every hybrid KEM and signature in the master tables this test asserts:
 *   - "?provider=hybrid" resolves to the hybrid provider;
 *   - where the default provider also implements the name (MLX KEMs on 3.5+),
 *     "?provider=default" independently resolves to default (coexistence, no
 *     clobber); where it does not (all hybrid sigs, OQS-legacy KEMs), default
 *     does not resolve it (no accidental default registration);
 *   - for every peer provider in HYBRID_TEST_EXP_PEERS (prov_util.h; each required),
 *     "provider=<peer>" independently resolves to that peer for every name it
 *     registers (asked of its own algorithm table, hybrid_test_registers).
 *     If no peer registers any of our names (PQ-only peers, e.g. oqsprovider
 *     with OQS_CEDE_HYBRIDS, which leave the hybrids to this provider), there
 *     is nothing to coexist with by name and the peer side is skipped, saying
 *     so; a peer that registers names but resolves none still fails.
 *
 * Fetch-only: no keygen, so it needs no PQ base and covers the whole inventory
 * (Frodo/BIKE/HQC included) without a peer; the peers are loaded to
 * additionally prove the hybrid<->peer coexistence.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include "hybrid_prov.h"
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */

static int tests, passed, failed;
#define OK(cond, ...) do { tests++; if (cond) { passed++; } \
    else { failed++; printf("  FAIL: "); printf(__VA_ARGS__); printf("\n"); \
           ERR_print_errors_fp(stdout); } } while (0)

/* Provider name backing a KEM fetch, or NULL. */
static const char *kem_prov(OSSL_LIB_CTX *ctx, const char *name, const char *q)
{
    EVP_KEM *k = EVP_KEM_fetch(ctx, name, q);
    const char *p = k ? OSSL_PROVIDER_get0_name(EVP_KEM_get0_provider(k)) : NULL;
    EVP_KEM_free(k);
    ERR_clear_error();
    return p;   /* provider name string is owned by the provider, stays valid */
}

static const char *sig_prov(OSSL_LIB_CTX *ctx, const char *name, const char *q)
{
    EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(ctx, name, q);
    const char *p = s ? OSSL_PROVIDER_get0_name(EVP_SIGNATURE_get0_provider(s))
                      : NULL;
    EVP_SIGNATURE_free(s);
    ERR_clear_error();
    return p;
}

static int name_is(const char *got, const char *want)
{
    return got != NULL && strcmp(got, want) == 0;
}

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    int default_has_pq, shared = 0, hybrid_only = 0, peer_resolved = 0;
    int peer_registered = 0;
    HYBRID_TEST_LIST peers;
    size_t i, k;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    if (hybrid_test_load_platform(ctx) == NULL
            || hybrid_test_load(ctx, HYBRID_TEST_PROV) == NULL) {
        fprintf(stderr, "failed to load default/hybrid providers\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    if (hybrid_test_roles_require(ctx, HYBRID_TEST_EXP, "hybrid_coexist_test", &peers) == 0) {
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    /* The subject here is the platform provider itself, not a role: with the
     * cede-to-default lever off, its own hybrids must coexist with ours by
     * name (prov_util.h, HYBRID_TEST_PLATFORM). The peers' side is the role
     * loop below.
     * Does it ship PQ (ML-KEM) at all? (No on 3.4.) If so, the standardized
     * MLX groups must be the shared-with-platform names below. */
    {
        EVP_KEM *k = EVP_KEM_fetch(ctx, "ML-KEM-768",
                                   "?" HYBRID_TEST_PLATFORM_PROPQ);
        default_has_pq = (k != NULL);
        EVP_KEM_free(k);
        ERR_clear_error();
    }

    printf("hybrid <-> default/peer coexistence (M8 drop-in contract)\n");
    printf("========================================================\n");
    printf("  default PQ: %s   peers loaded: %zu\n\n",
           default_has_pq ? "yes" : "no (pre-3.5)", peers.n);

    /* --- KEMs --- */
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const char *nm = hybrid_kem_table[i].hybrid_name;
        const char *h = kem_prov(ctx, nm, HYBRID_TEST_PROPQ);
        const char *d = kem_prov(ctx, nm, HYBRID_TEST_PLATFORM_PROPQ);

        if (!HYBRID_KEM_ROW_SERVABLE(i)) {
            OK(h == NULL, "KEM %s: seed-only, must not be served below 3.5", nm);
            continue;
        }
        OK(name_is(h, HYBRID_TEST_PROV),
           "KEM %s: ?provider=hybrid -> %s (want hybrid)",
           nm, h ? h : "(none)");
        if (d != NULL) {
            OK(name_is(d, HYBRID_TEST_PLATFORM),
               "KEM %s: ?provider=default -> %s (want default)", nm, d);
            shared++;
        } else {
            hybrid_only++;
        }
        /* A peer serves only some of our names; assert where it resolves. */
        for (k = 0; k < peers.n; k++) {
            char prop[HYBRID_TEST_PROPQ_MAX];
            const char *o;

            hybrid_test_propq(prop, peers.name[k], 0);
            if (hybrid_test_registers(ctx, peers.name[k], OSSL_OP_KEM, nm))
                peer_registered++;
            else
                continue;
            o = kem_prov(ctx, nm, prop);
            OK(name_is(o, peers.name[k]), "KEM %s: %s registers it, %s -> %s",
               nm, peers.name[k], prop, o ? o : "(none)");
            peer_resolved += o != NULL;
        }
    }

    /* --- signatures --- */
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const char *nm = hybrid_sig_table[i].hybrid_name;
        const char *h = sig_prov(ctx, nm, HYBRID_TEST_PROPQ);
        const char *d = sig_prov(ctx, nm, HYBRID_TEST_PLATFORM_PROPQ);

        OK(name_is(h, HYBRID_TEST_PROV),
           "SIG %s: ?provider=hybrid -> %s (want hybrid)",
           nm, h ? h : "(none)");
        OK(d == NULL, "SIG %s: ?provider=default -> %s (want none; default has "
           "no hybrid sigs)", nm, d ? d : "(none)");
        /* The provider-private rows (§3.4 PQ/PQ, EC-in-slot-2) are hybrid-only
         * names with no peer counterpart — even now that they carry a
         * private-use OID. Expect a peer to resolve only names it actually
         * serves, probed directly (not inferred from having an OID). */
        for (k = 0; k < peers.n; k++) {
            char prop[HYBRID_TEST_PROPQ_MAX];
            const char *o;

            hybrid_test_propq(prop, peers.name[k], 0);
            if (hybrid_test_registers(ctx, peers.name[k], OSSL_OP_SIGNATURE, nm))
                peer_registered++;
            else
                continue;
            o = sig_prov(ctx, nm, prop);
            OK(name_is(o, peers.name[k]), "SIG %s: %s registers it, %s -> %s",
               nm, peers.name[k], prop, o ? o : "(none)");
            peer_resolved += o != NULL;
        }
    }

    /* Peers are loaded, so the peer side of coexistence must be exercised
     * wherever a peer registers our names. A peer that registers none (PQ-only,
     * e.g. OQS_CEDE_HYBRIDS) has nothing to coexist with by name: say so
     * rather than pass silently or fail. */
    if (peer_registered == 0)
        printf("  SKIP: no peer registers any of our names (PQ-only peers): "
               "the peer side of coexistence has nothing to cross\n");
    else
        OK(peer_resolved > 0, "peers register %d of our names but none "
           "resolves to them", peer_registered);
    /* Sanity: if default ships PQ, the coexistence path must actually be
     * exercised (the MLX groups are shared) — not vacuously hybrid-only. */
    if (default_has_pq)
        OK(shared >= 3, "expected >=3 KEM names shared with default (MLX groups),"
           " got %d", shared);

    printf("\n  KEMs: %zu (%d shared with default, %d hybrid-only)  SIGs: %zu\n",
           (size_t)HYBRID_KEM_ALG_COUNT, shared, hybrid_only,
           (size_t)HYBRID_SIG_ALG_COUNT);
    printf("Results: %d/%d passed", passed, tests);
    if (failed)
        printf(" (%d FAILED)", failed);
    printf("\n");

    hybrid_test_libctx_free(ctx);
    return failed == 0 ? 0 : 1;
}
