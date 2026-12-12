/*
 * Copyright 2026 The hybrid-provider Authors
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef HYBRID_TEST_KEM_CORRUPT_H
#define HYBRID_TEST_KEM_CORRUPT_H

/*
 * The bad peer inputs a hybrid KEM must refuse, one catalogue for the
 * EVP-level checks (hybrid_op_neg_test K7) and the TLS ones (hybrid_tls_test).
 * Each case corrupts a copy of a genuine key share, found by walking the row's
 * wire order:
 *   - either share one byte short or long (the HQC-KEM and ML-KEM/X448 drafts:
 *     "the received key share has the length given in Table 1");
 *   - ML-KEM: an encapsulation key with a coefficient >= q fails the FIPS 203
 *     §7.2 modulus check (RFC 10024 §4.2, X-Wing §4, HQC-KEM draft §3.9);
 *   - ECDH: an off-curve point, in either share (RFC 10024 §4.2: RFC 9846
 *     §4.3.8.2's validity checks);
 *   - X25519/X448: a low-order point (u = 0 and u = 1), in either share, gives
 *     the all-zero secret, which aborts (RFC 10024 §4.3, HQC-KEM draft §3.9:
 *     RFC 9846 §7.4.2). Concatenation rows only: X-Wing and the other C2PRI
 *     rows define no such check (STANDARDS.md §2.5).
 * The client's share is the hybrid public key, the server's the ciphertext.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/ec.h>             /* POINT_CONVERSION_UNCOMPRESSED */
#include "hybrid_prov.h"

/* Which key share a case corrupts. */
enum { HYBRID_TEST_CLIENT_SHARE, HYBRID_TEST_SERVER_SHARE };

/* hybrid_test_kem_corrupt results besides "case made" (1). */
#define HYBRID_TEST_CORRUPT_OTHER_SHARE 0   /* case idx is the other share's */
#define HYBRID_TEST_CORRUPT_END       (-1)  /* no case idx: all done */
#define HYBRID_TEST_CORRUPT_NO_CHECK  (-2)  /* a component has no check: fail */

#define HYBRID_TEST_CORRUPT_WHAT_MAX 96

/*
 * Case `idx` of row `row`'s catalogue, applied to the genuine `share` (a
 * HYBRID_TEST_*_SHARE) genuine[0..glen). On a case of that share, writes the
 * corrupted share to out (which holds glen + 1 bytes), its length to *outlen
 * and a description to what, and returns 1. Returns
 * HYBRID_TEST_CORRUPT_OTHER_SHARE for a case of the other share,
 * HYBRID_TEST_CORRUPT_END past the last case, and HYBRID_TEST_CORRUPT_NO_CHECK
 * (naming it in what) for a component this catalogue has no check for, or an
 * EC share not in uncompressed form. what holds HYBRID_TEST_CORRUPT_WHAT_MAX.
 */
/* Counts the catalogue's cases: true iff case number *n (then advanced) is
 * case idx and corrupts `share`; sets *other if it is case idx but corrupts
 * the other share. */
static inline int hybrid_test_corrupt_pick(unsigned *n, unsigned idx,
                                           int case_share, int share,
                                           int *other)
{
    if ((*n)++ != idx)
        return 0;
    if (case_share != share) {
        *other = 1;
        return 0;
    }
    return 1;
}

static inline int hybrid_test_kem_corrupt(size_t row, unsigned idx, int share,
                                          const unsigned char *genuine,
                                          size_t glen, unsigned char *out,
                                          size_t *outlen, char *what)
{
    const HYBRID_KEM_INFO *info = &hybrid_kem_table[row];
    const HYBRID_SIZES *sz = &hybrid_kem_sizes[row];
    const char *side = share == HYBRID_TEST_CLIENT_SHARE ? "client" : "server";
    unsigned n = 0, w, lo;
    int s, other = 0;
    size_t off[2] = { 0, 0 };   /* this component's offset in each share */

#define PICK(case_share) \
    hybrid_test_corrupt_pick(&n, idx, (case_share), share, &other)

    for (s = HYBRID_TEST_CLIENT_SHARE; s <= HYBRID_TEST_SERVER_SHARE; s++) {
        if (PICK(s)) {
            memcpy(out, genuine, glen - 1);
            *outlen = glen - 1;
            snprintf(what, HYBRID_TEST_CORRUPT_WHAT_MAX,
                     "%s key share one byte short", side);
            return 1;
        }
        if (PICK(s)) {
            memcpy(out, genuine, glen);
            out[glen] = 0;
            *outlen = glen + 1;
            snprintf(what, HYBRID_TEST_CORRUPT_WHAT_MAX,
                     "%s key share one byte long", side);
            return 1;
        }
    }
    for (w = 0; w < info->n_comp; w++) {
        const HYBRID_KEM_COMPONENT *cp = &info->component[info->wire[w]];
        const size_t len[2] = { sz->comp[info->wire[w]].pub,
                                sz->comp[info->wire[w]].ct };
        const size_t o = off[share];

        if (strncmp(cp->name, "MLKEM", 5) == 0) {
            /* ByteEncode12(t_hat) || rho: coefficient 0 := 0xFFF >= q. */
            if (PICK(HYBRID_TEST_CLIENT_SHARE)) {
                memcpy(out, genuine, glen);
                out[o] = 0xFF;
                out[o + 1] |= 0x0F;
                *outlen = glen;
                snprintf(what, HYBRID_TEST_CORRUPT_WHAT_MAX,
                         "%s encapsulation key, coefficient >= q", cp->name);
                return 1;
            }
        } else if (cp->group != NULL) {
            /* Uncompressed 0x04 || X || Y; flipping Y's low bit leaves the
             * curve (only Y and p - Y lie on it at this X). */
            for (s = HYBRID_TEST_CLIENT_SHARE; s <= HYBRID_TEST_SERVER_SHARE;
                 s++) {
                if (!PICK(s))
                    continue;
                if (genuine[o] != POINT_CONVERSION_UNCOMPRESSED) {
                    snprintf(what, HYBRID_TEST_CORRUPT_WHAT_MAX,
                             "%s %s key share not uncompressed", cp->group,
                             side);
                    return HYBRID_TEST_CORRUPT_NO_CHECK;
                }
                memcpy(out, genuine, glen);
                out[o + len[share] - 1] ^= 1;
                *outlen = glen;
                snprintf(what, HYBRID_TEST_CORRUPT_WHAT_MAX,
                         "%s off-curve %s key share", cp->group, side);
                return 1;
            }
        } else if (strcmp(cp->name, "X25519") == 0
                   || strcmp(cp->name, "X448") == 0) {
            /* Little-endian u-coordinates 0 and 1, both of low order. */
            for (s = HYBRID_TEST_CLIENT_SHARE;
                 !HYBRID_KEM_ROW_C2PRI(row) && s <= HYBRID_TEST_SERVER_SHARE;
                 s++) {
                for (lo = 0; lo <= 1; lo++) {
                    if (!PICK(s))
                        continue;
                    memcpy(out, genuine, glen);
                    memset(out + o, 0, len[share]);
                    out[o] = (unsigned char)lo;
                    *outlen = glen;
                    snprintf(what, HYBRID_TEST_CORRUPT_WHAT_MAX,
                             "%s %s key share u = %u", cp->name, side, lo);
                    return 1;
                }
            }
        } else if (!cp->is_kem) {
            /* A key-exchange component of a kind not handled above would go
             * unchecked: fail until it gets its check. */
            snprintf(what, HYBRID_TEST_CORRUPT_WHAT_MAX,
                     "no validation check for %s", cp->name);
            return HYBRID_TEST_CORRUPT_NO_CHECK;
        }
        off[HYBRID_TEST_CLIENT_SHARE] += len[HYBRID_TEST_CLIENT_SHARE];
        off[HYBRID_TEST_SERVER_SHARE] += len[HYBRID_TEST_SERVER_SHARE];
    }
#undef PICK
    return other ? HYBRID_TEST_CORRUPT_OTHER_SHARE : HYBRID_TEST_CORRUPT_END;
}

#endif
