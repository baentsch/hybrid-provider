/*
 * Copyright 2026 hybrid-provider contributors
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef HYBRID_TEST_AVAIL_UTIL_H
#define HYBRID_TEST_AVAIL_UTIL_H

/*
 * Probe-before-keygen (CONTRIBUTING.md "Skips and notes in tests"). Exactly two
 * reasons make a row legitimately untestable here, plus one configured
 * deferral (HYBRID_TEST_DEFER, hybrid_test_deferred in prov_util.h: the CI
 * push legs leave a few slow rows to the slow legs):
 *
 *   - the hybrid provider does not serve it in this build: it withdraws rows
 *     this OpenSSL or build cannot serve (seed-keyed rows below 3.5, signatures
 *     on 3.0/3.1, ...), so the probe is whether it registers the name;
 *   - no loaded provider offers one of its version-dependent components (the
 *     PQ ones, and curveSM2): a peer's algorithm set varies with its build and
 *     version, the default provider's with the OpenSSL version.
 *
 * A missing classical component is not a reason (the classical provider must
 * serve it), and a keygen failure after both probes is a FAIL for the caller.
 */

#include <strings.h>          /* strcasecmp */
/* Composite rows are looked up in whichever composite tables the test has
 * included (include this header after them). */
#include "hybrid_prov.h"
#include "prov_util.h"        /* hybrid_test_offers */
#include "key_util.h"         /* HYBRID_TEST_PROPQ */

/* Classical key types every supported OpenSSL's classical provider serves:
 * frozen names, kept by hand. Any other component is probed like a PQ one.
 * "curveSM2" is deliberately absent: the default provider has it only from
 * OpenSSL 4.0 (and not under FIPS), so its row is runtime-gated like the
 * research KEMs (see curveSM2MLKEM768 in hybrid_prov.h). */
static inline int hybrid_test_is_classical(const char *keytype)
{
    static const char *const classical[] = {
        "EC", "RSA", "RSA-PSS", "RSA-OAEP", "X25519", "X448", "ED25519",
        "ED448",
    };
    size_t i;

    for (i = 0; i < sizeof(classical) / sizeof(classical[0]); i++)
        if (strcasecmp(keytype, classical[i]) == 0)
            return 1;
    return 0;
}

/*
 * The component names of row `alg` (any family) into all[]; returns their
 * count, 0 for a name not in the tables. Row names are unique across the
 * tables, so the first match is the row. A composite row lists only its PQ
 * half: its traditional half is always classical.
 */
static inline size_t hybrid_test_row_components(const char *alg,
                                                const char *all[HYBRID_MAX_COMP])
{
    size_t i, k;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if (strcasecmp(alg, hybrid_kem_table[i].hybrid_name) == 0) {
            for (k = 0; k < hybrid_kem_table[i].n_comp; k++)
                all[k] = hybrid_kem_table[i].component[k].name;
            return k;
        }
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        if (strcasecmp(alg, hybrid_sig_table[i].hybrid_name) == 0) {
            all[0] = hybrid_sig_table[i].alg1_name;
            all[1] = hybrid_sig_table[i].alg2_name;
            return 2;
        }
#ifdef HYBRID_COMPOSITE_SIG_PROV_H
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        if (strcasecmp(alg, composite_sig_table[i].name) == 0) {
            all[0] = composite_sig_table[i].pq_alg;
            return 1;
        }
#endif
#ifdef HYBRID_COMPOSITE_KEM_PROV_H
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        if (strcasecmp(alg, composite_kem_table[i].name) == 0) {
            all[0] = composite_kem_table[i].pq_alg;
            return 1;
        }
#endif
    return 0;
}

/*
 * The version-dependent component names of row `alg` (every component that is
 * not always-present classical), into gated[]; returns their count.
 */
static inline size_t hybrid_test_gated_components(const char *alg,
                                               const char *gated[HYBRID_MAX_COMP])
{
    const char *all[HYBRID_MAX_COMP];
    size_t i, m = 0, n = hybrid_test_row_components(alg, all);

    for (i = 0; i < n; i++)
        if (!hybrid_test_is_classical(all[i]))
            gated[m++] = all[i];
    return m;
}

/*
 * Why the hybrid provider cannot generate an `alg` key here (one of the two
 * reasons above), or NULL if it must. `ctx` is where the test fetches `alg`;
 * `comp_ctx` is where the provider fetches components: `ctx` itself, or a
 * mirror of its private component context (hybrid_test_component_mirror). The
 * reason lives in a static buffer (tests call this from one thread).
 */
static inline const char *hybrid_test_unavailable(OSSL_LIB_CTX *ctx,
                                                  OSSL_LIB_CTX *comp_ctx,
                                                  const char *alg)
{
    static char why[128];   /* the longest reason, with a 63-byte token */
    const char *gated[HYBRID_MAX_COMP], *defer;
    size_t i, n;

    if ((defer = hybrid_test_deferred(alg)) != NULL) {
        snprintf(why, sizeof(why),
                 "deferred to the slow legs: HYBRID_TEST_DEFER has %s", defer);
        return why;
    }
    if (!hybrid_test_offers(ctx, alg, HYBRID_TEST_PROPQ))
        return "not served by the hybrid provider here";
    n = hybrid_test_gated_components(alg, gated);
    for (i = 0; i < n; i++)
        if (!hybrid_test_offers(comp_ctx, gated[i], NULL)) {
            snprintf(why, sizeof(why), "no loaded provider offers %s", gated[i]);
            return why;
        }
    return NULL;
}

/* hybrid_test_unavailable(), printing the SKIP line when there is a reason:
 * returns 1 (skip) or 0 (a keygen failure is then the caller's FAIL). */
static inline int hybrid_test_skip_unavailable(OSSL_LIB_CTX *ctx,
                                               OSSL_LIB_CTX *comp_ctx,
                                               const char *alg)
{
    const char *why = hybrid_test_unavailable(ctx, comp_ctx, alg);

    if (why == NULL)
        return 0;
    printf("SKIP (%s)\n", why);
    return 1;
}

#endif /* HYBRID_TEST_AVAIL_UTIL_H */
