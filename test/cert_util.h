/*
 * Copyright 2026 hybrid-provider contributors
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef HYBRID_TEST_CERT_UTIL_H
#define HYBRID_TEST_CERT_UTIL_H

#include <openssl/x509.h>
#include <openssl/objects.h>

/* Test certificates are valid from signing time for one year (365 days). */
#define HYBRID_TEST_CERT_VALIDITY_SECS (365L * 24 * 60 * 60)

/*
 * Set a (self-signed) certificate's subject AND issuer distinguished name to a
 * single CN=<cn>, portably and const-correctly.
 *
 * We build the X509_NAME ourselves rather than mutating the object returned by
 * X509_get_subject_name(): that getter's return type gained a `const` qualifier
 * in OpenSSL 4.x, so writing through the returned pointer is not const-correct
 * across the 3.0..4.x range this project spans (casting the const away would only
 * hide the warning, not resolve it). Every function used here keeps a stable,
 * non-const signature across all supported versions.
 *
 * X509_set_subject_name()/X509_set_issuer_name() dup the name, so ownership stays
 * local and is released before returning. Returns 1 on success, 0 on failure.
 */
static inline int hybrid_test_cert_set_cn(X509 *cert, const char *cn)
{
    X509_NAME *name = X509_NAME_new();
    int ok = name != NULL
             && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                           (const unsigned char *)cn, -1, -1, 0)
             && X509_set_subject_name(cert, name)
             && X509_set_issuer_name(cert, name);

    X509_NAME_free(name);
    return ok;
}

/*
 * A self-signed v3 certificate for pkey, subject and issuer CN=<cn>, made in
 * libctx and signed with md (NULL: the key's own digest, or none for a
 * one-shot signature). NULL on failure.
 */
static inline X509 *hybrid_test_self_signed(OSSL_LIB_CTX *libctx,
                                            EVP_PKEY *pkey, const char *cn,
                                            const EVP_MD *md)
{
    X509 *cert = X509_new_ex(libctx, NULL);

    if (cert == NULL
            || !X509_set_version(cert, X509_VERSION_3)
            || !ASN1_INTEGER_set(X509_get_serialNumber(cert), 1)
            || X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL
            || X509_gmtime_adj(X509_getm_notAfter(cert),
                               HYBRID_TEST_CERT_VALIDITY_SECS) == NULL
            || !X509_set_pubkey(cert, pkey)
            || !hybrid_test_cert_set_cn(cert, cn)
            || X509_sign(cert, pkey, md) == 0) {
        X509_free(cert);
        return NULL;
    }
    return cert;
}

/*
 * Whether a (digest, key) -> signature OID triple is found for `pkey` under
 * digest `md_nid`. OpenSSL's CMS before 3.5 names a SignerInfo's
 * signatureAlgorithm only from such a triple, so without one the key cannot
 * be a CMS signer there.
 */
static inline int hybrid_test_sigid_registered(const EVP_PKEY *pkey, int md_nid)
{
    int snid;

    return OBJ_find_sigid_by_algs(&snid, md_nid,
                                  OBJ_txt2nid(EVP_PKEY_get0_type_name(pkey)));
}

/*
 * PRE35_SIGID_MISS: only for OpenSSL < 3.5. Delete this function and its
 * callers' tagged lines once no CMS test runs below 3.5.
 *
 * Whether the triple hybrid_test_sigid_registered() did not find is in fact
 * registered. That lookup (OBJ_find_sigid_by_algs) bisects a list sorted by
 * sigx_cmp (crypto/objects/obj_xref.c), which treats a digest-less
 * registration as matching any digest. Once digest-less triples (hybrid and
 * oqsprovider signatures) and digest-bound ones (the composite rows' prehash)
 * are both registered, that order is inconsistent, and the lookup can miss a
 * registered digest-less triple, depending on what else is registered.
 * Providers register a signature under its key's own name (sign NID == key
 * NID), and the lookup by sign NID uses a consistent order. From 3.5, CMS
 * does not use the lookup for signatures without a digest.
 */
static inline int hybrid_test_sigid_missed(const EVP_PKEY *pkey, int md_nid)
{
    int knid = OBJ_txt2nid(EVP_PKEY_get0_type_name(pkey));
    int dnid, pnid;

    return knid != NID_undef && OBJ_find_sigid_algs(knid, &dnid, &pnid)
           && pnid == knid && (dnid == NID_undef || dnid == md_nid);
}

#endif /* HYBRID_TEST_CERT_UTIL_H */
