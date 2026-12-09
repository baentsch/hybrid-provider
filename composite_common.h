/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Helpers shared by the two composite families (signatures,
 * composite_sig_prov.h; KEMs, composite_kem_prov.h). Built only with -DHYBRID_COMPOSITE: the hybrid
 * families do not use them.
 */
#ifndef HYBRID_COMPOSITE_COMMON_H
#define HYBRID_COMPOSITE_COMMON_H

#include <stddef.h>
#include <openssl/types.h>

/*
 * An EC public key on |group| from its raw point, which must be uncompressed
 * (0x04 || X || Y): the encoding RFC 10073 (composite ML-DSA) and
 * draft-ietf-lamps-pq-composite-kem both require (sec. 4, Serialization).
 * Return NULL (error raised) for any other form or an invalid point.
 * Defined in composite_sig_keymgmt.c.
 */
EVP_PKEY *composite_component_ec_pub(OSSL_LIB_CTX *libctx, const char *propq,
                                     const char *group,
                                     const unsigned char *pub, size_t len);

#endif /* HYBRID_COMPOSITE_COMMON_H */
