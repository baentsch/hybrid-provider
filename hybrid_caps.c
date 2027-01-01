/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include "hybrid_prov.h"
#include <openssl/core_names.h>
#include <openssl/prov_ssl.h>   /* TLS1_3_VERSION */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/provider.h>
#if defined(__linux__)
# include <sys/auxv.h>       /* getauxval(AT_SECURE) */
#elif defined(__unix__) || defined(__APPLE__)
# include <unistd.h>         /* issetugid */
#endif
#ifdef HYBRID_COMPOSITE
# include "composite_sig_prov.h"
#endif

/*
 * TLS-SIGALG advertising is 3.2+ (HYBRID_HAVE_TLS_SIGALG, hybrid_prov.h); below
 * it the provider serves the hybrid KEMs only, whose TLS-GROUP capability has
 * existed since 3.0.
 */

/* HYBRID_LOG category names (documented in hybrid_prov.h). */
static const struct {
    const char *name;
    unsigned int bit;
} hybrid_log_categories[] = {
    { "caps", HYBRID_LOG_CAPS },
    { "ops",  HYBRID_LOG_OPS  },
};

/* See hybrid_prov.h. AT_SECURE is set by the kernel for setuid/setgid and
 * file-capability execs (what glibc's secure_getenv keys on). */
const char *hybrid_getenv(const char *name)
{
#if defined(__linux__)
    if (getauxval(AT_SECURE) != 0)
        return NULL;
#elif defined(__unix__) || defined(__APPLE__)
    if (issetugid())
        return NULL;
#endif
    return getenv(name);
}

static unsigned int hybrid_log_parse(const char *v)
{
    const char *p, *e;
    unsigned int mask = 0;
    size_t c;

    if (v == NULL || *v == '\0' || strcmp(v, "0") == 0)
        return 0;
    for (p = v; *p != '\0'; p = (*e == ',') ? e + 1 : e) {
        size_t n;
        int known = 0;

        if ((e = strchr(p, ',')) == NULL)
            e = p + strlen(p);
        n = (size_t)(e - p);
        for (c = 0; c < sizeof(hybrid_log_categories)
                            / sizeof(hybrid_log_categories[0]); c++)
            if (strlen(hybrid_log_categories[c].name) == n
                    && strncmp(p, hybrid_log_categories[c].name, n) == 0) {
                mask |= hybrid_log_categories[c].bit;
                known = 1;
            }
        if (!known && n > 0)
            mask = ~0u;          /* any other value ("1", "yes"): everything */
    }
    return mask;
}

/* See hybrid_prov.h. */
unsigned int hybrid_log_mask(const char *conf)
{
    const char *env = hybrid_getenv(HYBRID_ENV_LOG);

    return hybrid_log_parse(env != NULL ? env : conf);
}

void hybrid_log(const HYBRID_PROV_CTX *pc, const char *fmt, ...)
{
    va_list ap;

    if (pc == NULL || (pc->log_mask & HYBRID_LOG_CAPS) == 0)
        return;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

/* See hybrid_prov.h. Names and provider names only: nothing secret is logged. */
void hybrid_log_op(unsigned int log_mask, const HYBRID_KEY *key,
                   const char *op, const OSSL_PROVIDER *const prov[])
{
    const char *name[HYBRID_MAX_COMP], *group[HYBRID_MAX_COMP];
    unsigned i;

    if ((log_mask & HYBRID_LOG_OPS) == 0)
        return;
    for (i = 0; i < HYBRID_KEY_NCOMP(key); i++) {
        name[i] = hybrid_key_comp_name(key, i);
        group[i] = hybrid_key_comp_group(key, i);
    }
    hybrid_log_op_comps(log_mask, op, hybrid_key_name(key),
                        HYBRID_KEY_NCOMP(key), name, group, prov);
}

/*
 * Operability probe (issue #45): only advertise a hybrid whose BOTH component
 * sub-algorithms can actually be instantiated in the component libctx.
 * Otherwise libssl would offer a group/sigalg that then fails mid-handshake
 * ("no suitable key share" / "no suitable signature algorithm") — e.g. a
 * Frodo/BIKE/HQC group when oqsprovider is not loaded to supply its PQ base.
 *
 * Each component is resolved exactly as key generation resolves it
 * (EVP_PKEY_CTX_new_from_name + keygen_init — the provider-agnostic path, with
 * no EVP_PKEY_Q_keygen name allowlist), using the per-component property
 * queries from the provider context. keygen_init stops short of generating a
 * key, so this is cheap; the EC group / RSA size are only needed at keygen
 * time, so a bare "EC"/"RSA" resolve is a sufficient availability check. The
 * probe pushes "unable to fetch" errors for absent components (the expected
 * negative case), so the callers bracket it with ERR_set_mark/ERR_pop_to_mark.
 */
static int component_operable(OSSL_LIB_CTX *libctx, const char *name,
                              const char *propq)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, name, propq);
    int ok = (ctx != NULL && EVP_PKEY_keygen_init(ctx) > 0);

    EVP_PKEY_CTX_free(ctx);
    return ok;
}

int hybrid_components_operable(void *provctx, const char *const names[],
                               const char *const propqs[], unsigned n)
{
    HYBRID_PROV_CTX *ctx = provctx;
    OSSL_LIB_CTX *libctx;
    unsigned i;
    int ok = n <= HYBRID_MAX_COMP;

    if (ctx == NULL)
        return 0;
    libctx = HYBRID_COMPONENT_LIBCTX(ctx);
    ERR_set_mark();
    for (i = 0; i < n && ok; i++)
        ok = component_operable(libctx, names[i],
                                propqs != NULL ? propqs[i] : ctx->comp_propq[i]);
    ERR_pop_to_mark();
    return ok;
}

static int hybrid_group_operable(HYBRID_PROV_CTX *ctx,
                                 const HYBRID_KEM_INFO *info)
{
    const char *names[HYBRID_MAX_COMP];
    unsigned i;

    for (i = 0; i < info->n_comp; i++)
        names[i] = info->component[i].name;
    return hybrid_components_operable(ctx, names, NULL, info->n_comp);
}

#ifdef HYBRID_HAVE_TLS_SIGALG
static int hybrid_sigalg_operable(HYBRID_PROV_CTX *ctx,
                                  const HYBRID_SIG_INFO *info)
{
    const char *names[HYBRID_SIG_NCOMP] = { info->alg1_name, info->alg2_name };

    return hybrid_components_operable(ctx, names, NULL, HYBRID_SIG_NCOMP);
}
#endif

/*
 * TLS group capability of one hybrid KEM, built from its row in hybrid_prov.h:
 * a KEM listed there becomes a TLS group with its code point and security level.
 * The parameters live only for the call: a callback copies what it keeps (only
 * the *_PTR types of OSSL_PARAM(3) promise constant data).
 *
 * The group name and the fetched ALG name are the algorithm name registered in
 * hybrid_prov.c: the MLX name for the standardized hybrids (so hybrid vs.
 * default provider is a config-only choice) and the OQS name for the rest
 * (matching oqsprovider, so the two interoperate on the wire). For the origin
 * of the code points see the provenance note in hybrid_prov.h.
 *
 * min_tls = TLS1_3_VERSION enables every group for TLS 1.3, including the
 * BIKE-L1 groups, which oqsprovider did not advertise for TLS at first
 * (enable_tls:false; re-enabled in its PR #711).
 */
static int hybrid_advertise_group(const HYBRID_KEM_INFO *info,
                                  OSSL_CALLBACK *cb, void *arg)
{
    char *name = (char *)info->hybrid_name;
    size_t namesz = strlen(name) + 1;
    unsigned int id = (unsigned int)info->tls_codepoint;
    unsigned int secbits = (unsigned int)info->security_bits;
    int mintls = TLS1_3_VERSION, maxtls = 0, no_dtls = -1, is_kem = 1;
    const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_NAME, name, namesz),
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_NAME_INTERNAL,
                               "", sizeof("")),
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_ALG, name, namesz),
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_ID, &id),
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_SECURITY_BITS, &secbits),
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MIN_TLS, &mintls),
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MAX_TLS, &maxtls),
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MIN_DTLS, &no_dtls),
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MAX_DTLS, &no_dtls),
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_IS_KEM, &is_kem),
        OSSL_PARAM_END
    };

    return cb(params, arg);
}

#ifdef HYBRID_HAVE_TLS_SIGALG
/* See hybrid_prov.h. NAME is the algorithm the TLS layer fetches to build the
 * signature context; OID matches the SPKI/PKCS8 encoders. */
int hybrid_advertise_sigalg(const char *name, const char *oid,
                            unsigned int code_point, unsigned int secbits,
                            OSSL_CALLBACK *cb, void *arg)
{
    size_t namesz = strlen(name) + 1;
    int mintls = TLS1_3_VERSION, maxtls = 0;
    const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_IANA_NAME,
                               (char *)name, namesz),
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_NAME,
                               (char *)name, namesz),
        OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_SIGALG_OID,
                               (char *)oid, strlen(oid) + 1),
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT, &code_point),
        OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_SIGALG_SECURITY_BITS, &secbits),
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MIN_TLS, &mintls),
        OSSL_PARAM_int(OSSL_CAPABILITY_TLS_SIGALG_MAX_TLS, &maxtls),
        OSSL_PARAM_END
    };

    return cb(params, arg);
}

/* Security bits of a hybrid signature from its NIST level: for a classical×PQ
 * row the PQ component's level, for a PQ/PQ row the lower of the two (the
 * weaker survivor, design.md §3.4, issue #126). */
static unsigned int hybrid_sigalg_secbits(int nist_level)
{
    return nist_level <= 2 ? 128 : nist_level <= 4 ? 192 : 256;
}
#endif /* HYBRID_HAVE_TLS_SIGALG */

int hybrid_get_capabilities(void *provctx, const char *capability,
                            OSSL_CALLBACK *cb, void *arg)
{
    HYBRID_PROV_CTX *ctx = provctx;
    size_t i;
    size_t advertised = 0;

    if (!HYBRID_ARG(capability) || !HYBRID_ARG(cb))
        return 0;

    if (OPENSSL_strcasecmp(capability, "TLS-GROUP") == 0) {
        for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
            const HYBRID_KEM_INFO *info = &hybrid_kem_table[i];
            const char *name = info->hybrid_name;

            if (info->tls_codepoint == 0)
                continue;   /* no registered TLS code point */
            /* Withdrawn because the default provider serves it (cede-to-default). */
            if (hybrid_is_ceded(provctx, name))
                continue;
            /* Never advertise a group whose components are not both fetchable
             * here — libssl would otherwise negotiate it and fail mid-handshake. */
            if (ctx != NULL && !hybrid_group_operable(ctx, info)) {
                hybrid_log(ctx,
                           "hybrid: not advertising TLS group %s (0x%04x): "
                           "a component is not fetchable in this libctx\n",
                           name, info->tls_codepoint);
                continue;
            }
            if (advertised >= HYBRID_MAX_TLS_GROUPS) {
                hybrid_log(ctx,
                           "hybrid: TLS-GROUP advertisement cap (%d) reached; "
                           "dropping %s (0x%04x)\n", (int)HYBRID_MAX_TLS_GROUPS,
                           name, info->tls_codepoint);
                continue;
            }
            if (!hybrid_advertise_group(info, cb, arg))
                return 0;
            advertised++;
        }
        return 1;
    }

#ifdef HYBRID_HAVE_TLS_SIGALG
    if (OPENSSL_strcasecmp(capability, "TLS-SIGALG") == 0) {
        for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
            const HYBRID_SIG_INFO *info = &hybrid_sig_table[i];
            const char *name = info->hybrid_name;

            if (info->tls_codepoint == 0)
                continue;
            /* Withdrawn because the default provider serves it (cede-to-default). */
            if (hybrid_is_ceded(provctx, name))
                continue;
            if (ctx != NULL && !hybrid_sigalg_operable(ctx, info)) {
                hybrid_log(ctx,
                           "hybrid: not advertising TLS sigalg %s (0x%04x): "
                           "a component is not fetchable in this libctx\n",
                           name, info->tls_codepoint);
                continue;
            }
            if (advertised >= HYBRID_MAX_TLS_SIGALGS) {
                hybrid_log(ctx,
                           "hybrid: TLS-SIGALG advertisement cap (%d) reached; "
                           "dropping %s (0x%04x)\n", (int)HYBRID_MAX_TLS_SIGALGS,
                           name, info->tls_codepoint);
                continue;
            }
            if (!hybrid_advertise_sigalg(name, info->oid,
                                         (unsigned int)info->tls_codepoint,
                                         hybrid_sigalg_secbits(info->nist_level),
                                         cb, arg))
                return 0;
            advertised++;
        }
# ifdef HYBRID_COMPOSITE
        if (!composite_sig_get_capabilities(provctx, capability, cb, arg))
            return 0;   /* also advertise the composite TLS SignatureSchemes */
# endif
        return 1;
    }
#endif

    return 0;
}
