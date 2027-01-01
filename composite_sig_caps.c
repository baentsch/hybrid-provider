/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * TLS 1.3 signature-algorithm capabilities for the composite (LAMPS) signatures,
 * so a composite key can authenticate a TLS 1.3 handshake (CertificateVerify).
 *
 * The code point and security level come from the `tls_codepoint` /
 * `security_bits` columns of the master list (COMPOSITE_SIG_LIST). Rows whose
 * code point is 0 (the experimental tier, and any combo the TLS draft does not
 * enumerate) are skipped at advertisement time.
 *
 * draft-reddy-tls-composite-mldsa (an early *individual* draft, not WG-adopted)
 * enumerates which combos get a TLS sigalg, but we deliberately do NOT reuse its
 * code points: they sit in IANA-managed SignatureScheme space and a real
 * allocation can overrun a provisional value. OpenSSL 4.1 added native SLH-DSA at
 * 0x0911-0x091C, colliding with draft-reddy's 0x0912 for mldsa87_ed448 and
 * silently shadowing our advertisement in libssl's dedup (issue #38). Instead we
 * assign private-use code points (RFC 8446 SignatureScheme 0xFE00-0xFFFF) like the
 * hybrid families, which can never collide with an IANA allocation. They are still
 * provisional and only interoperate between peers that agree out of band (e.g. two
 * instances of this provider). See design.md (Composite signatures).
 *
 * As a guard against regressing into managed space, advertisement below refuses
 * any code point outside the private-use range.
 */
#include "composite_sig_prov.h"

int composite_sig_get_capabilities(void *provctx, const char *capability,
                                   OSSL_CALLBACK *cb, void *arg)
{
    size_t i;

    if (!HYBRID_ARG(capability) || !HYBRID_ARG(cb)
            || OPENSSL_strcasecmp(capability, "TLS-SIGALG") != 0)
        return 0;

    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++) {
        const COMPOSITE_INFO *info = &composite_sig_table[i];

        if (info->tls_codepoint == 0)
            continue;   /* no (provisional) TLS code point -> not advertised */
        /* Advertise only private-use code points (RFC 8446 SignatureScheme
         * 0xFE00-0xFFFF). A provisional value in IANA-managed space can be
         * silently shadowed by a later native sigalg (SLH-DSA took 0x0911-0x091C
         * in OpenSSL 4.1, overrunning draft-reddy's 0x0912; issue #38), so any
         * code point outside the private-use range is refused here. */
        if ((unsigned int)info->tls_codepoint < HYBRID_TLS_PRIVATE_USE_MIN)
            continue;
        /* Withdrawn because the default provider serves it (cede-to-default,
         * e.g. once OpenSSL ships native composite signatures). */
        if (hybrid_is_ceded(provctx, info->name))
            continue;
        /* Advertise only what keygen can build (#239): probe each half under
         * the query that routes it (composite_comp_propq). Composite slot
         * order: alg1 is the traditional half, alg2 the PQ half. */
        {
            const char *names[] = { info->trad_alg, info->pq_alg };
            const char *propqs[] = {
                composite_comp_propq(provctx, HYBRID_COMP_ALG1),
                composite_comp_propq(provctx, HYBRID_COMP_ALG2) };

            if (!hybrid_components_operable(provctx, names, propqs,
                                            sizeof(names) / sizeof(names[0])))
                continue;
        }
        if (!hybrid_advertise_sigalg(info->name, info->oid,
                                     (unsigned int)info->tls_codepoint,
                                     (unsigned int)info->security_bits,
                                     cb, arg))
            return 0;
    }
    return 1;
}
