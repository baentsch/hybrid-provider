/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * TLS-GROUP code-point parity test. Our hybrid KEM code points (the
 * tls_codepoint column of HYBRID_KEM_LIST) are hand-copied from their origins:
 * the IETF RFC 10024 (ex draft-ietf-tls-ecdhe-mlkem) code points (implemented by
 * the default provider) for the MLX groups, and oqsprovider's for the OQS-legacy groups.
 *
 * This test keeps them from drifting: it enumerates the TLS-GROUP capabilities
 * actually advertised by the default provider and the peer providers
 * (HYBRID_TEST_EXP_PEERS, prov_util.h; their live, authoritative code points) and asserts our table matches, for every group an
 * origin provider advertises. Groups nobody else advertises are skipped (nothing
 * to compare against). The hybrid provider is deliberately NOT consulted -- that
 * would just echo our own table. Those self-assigned points are checked instead
 * to be free: no origin advertises them under another name.
 *
 * OIDs need no equivalent check: a wrong OID already breaks the cross-provider
 * key-file round-trips in hybrid_encode_test / hybrid_kem_encode_test.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include "hybrid_prov.h"  /* HYBRID_HAVE_TLS_SIGALG: 3.2+; on 3.0/3.1 only
                             TLS-GROUP (hybrid KEM) parity is checked */
#include "prov_util.h"   /* hybrid_test_load, hybrid_test_libctx_free */
#ifdef HYBRID_COMPOSITE
# include "composite_sig_prov.h"
# include "key_util.h"    /* hybrid_test_keygen */
#endif

/*
 * Capacity of a capture set. The hybrid provider advertises at most one entry
 * per master-list row; the origin providers (default + the peers) advertise
 * their full group/sigalg inventories. This is generously above the combined
 * total any of them emits, and every collector below is overflow-guarded.
 */
#define MAX_ADV 512

/* Set to 1 by a collector if a name did not fit HYBRID_ALG_NAME_MAX; main
 * asserts this stays 0, so the buffer size is proven sufficient, not assumed. */
static int g_name_overflow;

/* Copy an advertised name into `dst`, flagging (not silently truncating) any
 * name that would not fit. OPENSSL_strlcpy returns the source length. */
static void copy_name(char *dst, const char *src)
{
    if (OPENSSL_strlcpy(dst, src, HYBRID_ALG_NAME_MAX) >= HYBRID_ALG_NAME_MAX)
        g_name_overflow = 1;
}

/* Whether an algorithm resolves in `ctx` — the same provider-agnostic path the
 * provider's own operability probe uses (EVP_PKEY_CTX_new_from_name +
 * keygen_init). Lets the test independently recompute operability. */
static int comp_fetchable(OSSL_LIB_CTX *ctx, const char *name)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(ctx, name, NULL);
    int ok = (c != NULL && EVP_PKEY_keygen_init(c) > 0);

    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return ok;
}

static struct {
    char name[HYBRID_ALG_NAME_MAX];
    unsigned int id;
    int sigalg;       /* 1: TLS-SIGALG; 0: TLS-GROUP (separate registries) */
} adv[MAX_ADV];
static int nadv;

/* Capability callback: record each advertised (name -> code point), for both
 * TLS-GROUP and TLS-SIGALG entries (different param keys, disjoint names). */
static int collect(const OSSL_PARAM params[], void *arg)
{
    const OSSL_PARAM *pn =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    const OSSL_PARAM *pi =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ID);
    const char *name = NULL;
    unsigned int id = 0;
    int sigalg = 0;

    (void)arg;
#ifdef HYBRID_HAVE_TLS_SIGALG
    if (pn == NULL || pi == NULL) {          /* not a group -> try a sigalg */
        pn = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_SIGALG_IANA_NAME);
        pi = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT);
        sigalg = 1;
    }
#endif
    if (pn != NULL && pi != NULL && nadv < MAX_ADV
        && OSSL_PARAM_get_utf8_string_ptr(pn, &name)
        && OSSL_PARAM_get_uint(pi, &id)) {
        copy_name(adv[nadv].name, name);
        adv[nadv].id = id;
        adv[nadv].sigalg = sigalg;
        nadv++;
    }
    return 1;
}

static int origin_id(const char *name, unsigned int *id)
{
    int i;

    for (i = 0; i < nadv; i++)
        if (strcmp(adv[i].name, name) == 0) {
            *id = adv[i].id;
            return 1;
        }
    return 0;
}

/*
 * Clash check for a code point we assign ourselves (no origin advertises the
 * name): no origin may advertise the same point, in the same registry, under
 * another name. Two providers on one point split a handshake: libssl keeps
 * both and negotiates whichever registered first. PASS/FAIL line, 1 = clash.
 */
static int self_assigned_clash(const char *name, unsigned int cp, int sigalg)
{
    int i;

    for (i = 0; i < nadv; i++)
        if (adv[i].id == cp && adv[i].sigalg == sigalg
            && strcmp(adv[i].name, name) != 0) {
            printf("  %-24s 0x%04x  also %s's  FAIL\n", name, cp, adv[i].name);
            return 1;
        }
    printf("  %-24s 0x%04x  free  PASS\n", name, cp);
    return 0;
}

/*
 * A second collector that records (name -> code point, security bits) into a
 * caller-supplied set, so the hybrid provider's OWN advertisement can be
 * enumerated independently of the origin `adv[]` above. Handles both TLS-GROUP and
 * TLS-SIGALG entries (disjoint param keys / names).
 */
typedef struct {
    char name[HYBRID_ALG_NAME_MAX];
    unsigned int id, secbits;
} ADV;
typedef struct { ADV a[MAX_ADV]; int n; } ADVSET;

static int collect_set(const OSSL_PARAM params[], void *arg)
{
    ADVSET *s = arg;
    const OSSL_PARAM *pn =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    const OSSL_PARAM *pi =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ID);
    const OSSL_PARAM *ps =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_SECURITY_BITS);
    const char *name = NULL;
    unsigned int id = 0;

#ifdef HYBRID_HAVE_TLS_SIGALG
    if (pn == NULL || pi == NULL) {          /* not a group -> try a sigalg */
        pn = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_SIGALG_IANA_NAME);
        pi = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT);
        ps = OSSL_PARAM_locate_const(params,
                                     OSSL_CAPABILITY_TLS_SIGALG_SECURITY_BITS);
    }
#endif
    if (pn != NULL && pi != NULL && s->n < MAX_ADV
        && OSSL_PARAM_get_utf8_string_ptr(pn, &name)
        && OSSL_PARAM_get_uint(pi, &id)) {
        copy_name(s->a[s->n].name, name);
        s->a[s->n].id = id;
        /* Missing: 0, which matches no table row. */
        if (ps == NULL || !OSSL_PARAM_get_uint(ps, &s->a[s->n].secbits))
            s->a[s->n].secbits = 0;
        s->n++;
    }
    return 1;
}

static int set_find(const ADVSET *s, const char *name, unsigned int *id)
{
    int i;

    for (i = 0; i < s->n; i++)
        if (strcmp(s->a[i].name, name) == 0) {
            if (id != NULL)
                *id = s->a[i].id;
            return 1;
        }
    return 0;
}

/* Code point and security bits of a group / sigalg by name, from the tables. */
static int table_group(const char *name, unsigned int *cp, unsigned int *secbits)
{
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if (strcmp(name, hybrid_kem_table[i].hybrid_name) == 0) {
            *cp = (unsigned int)hybrid_kem_table[i].tls_codepoint;
            *secbits = (unsigned int)hybrid_kem_table[i].security_bits;
            return 1;
        }
    return 0;
}

/* Guarded because it is only called from the TLS-SIGALG checks (also guarded);
 * without the guard it would be an unused-function error on OpenSSL < 3.2,
 * where TLS-SIGALG capabilities do not exist. */
#ifdef HYBRID_HAVE_TLS_SIGALG
static int table_sig(const char *name, unsigned int *cp, unsigned int *secbits)
{
    /* Security bits by NIST level, 1 to 5. */
    static const unsigned int bits[] = { 0, 128, 128, 192, 192, 256 };
    size_t i;

    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        if (strcmp(name, hybrid_sig_table[i].hybrid_name) == 0) {
            *cp = (unsigned int)hybrid_sig_table[i].tls_codepoint;
            *secbits = bits[hybrid_sig_table[i].nist_level];
            return 1;
        }
    return 0;
}

# ifdef HYBRID_COMPOSITE
static int table_composite_sig(const char *name, unsigned int *cp,
                               unsigned int *secbits)
{
    size_t i;

    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        if (strcmp(name, composite_sig_table[i].name) == 0) {
            *cp = (unsigned int)composite_sig_table[i].tls_codepoint;
            *secbits = (unsigned int)composite_sig_table[i].security_bits;
            return 1;
        }
    return 0;
}
# endif
#endif

/* 1, printing the row, iff `name`'s advertisement in `set` is not `want`. */
static int mismatch(const ADVSET *set, const char *name, int want)
{
    int ad = set_find(set, name, NULL);

    if (ad == want)
        return 0;
    printf("    MISMATCH %-24s expected=%d advertised=%d\n", name, want, ad);
    return 1;
}

/* One PASS/FAIL line for a family's comparison with `mism` mismatches. */
static void tally(const char *label, const char *what, int mism, int *tests,
                  int *passed, int *failed)
{
    (*tests)++;
    printf("  %s %s ... %s\n", label, what, mism == 0 ? "PASS" : "FAIL");
    if (mism == 0)
        (*passed)++;
    else
        (*failed)++;
}

/*
 * Cross-check advertisement against operability, algorithm-agnostically: for
 * every hybrid with a TLS code point, the provider must advertise it iff both
 * components resolve in `ctx` (cede-to-default is off here, so operability is
 * the only filter). The test recomputes operability independently via
 * comp_fetchable and compares to the provider's advertised set — it iterates the
 * master tables and names no specific algorithm. One PASS/FAIL per family;
 * mismatches are printed with the offending row for diagnosis.
 */
static void check_group_operability(OSSL_LIB_CTX *ctx, const ADVSET *set,
                                     const char *label, int *tests,
                                     int *passed, int *failed)
{
    size_t i;
    int mism = 0;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const HYBRID_KEM_INFO *info = &hybrid_kem_table[i];
        int op;
        unsigned j;

        if (info->tls_codepoint == 0)
            continue;               /* no TLS group -> never advertised */
        /* Operable iff EVERY component resolves here -- all n_comp of them, not
         * just the first two: the 3-component HQC groups (issue #131) add an HQC
         * component[2] that must be checked, else a row would read operable in a
         * libctx that cannot source its PQ half (the provider, which checks all
         * components, would correctly not advertise it). */
        for (op = 1, j = 0; op && j < info->n_comp; j++)
            op = comp_fetchable(ctx, info->component[j].name);
        mism += mismatch(set, info->hybrid_name, op);
    }
    tally(label, "groups: advertised == operable", mism, tests, passed, failed);
}

#ifdef HYBRID_HAVE_TLS_SIGALG
static int comp_group_fetchable_for_sig(OSSL_LIB_CTX *ctx,
                                        const HYBRID_SIG_INFO *info)
{
    return comp_fetchable(ctx, info->alg1_name)
        && comp_fetchable(ctx, info->alg2_name);
}

static void check_sig_operability(OSSL_LIB_CTX *ctx, const ADVSET *set,
                                   const char *label, int *tests,
                                   int *passed, int *failed)
{
    size_t i;
    int mism = 0;

    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *info = &hybrid_sig_table[i];
        if (info->tls_codepoint == 0)
            continue;
        mism += mismatch(set, info->hybrid_name,
                         comp_group_fetchable_for_sig(ctx, info));
    }
    tally(label, "sigalgs: advertised == operable", mism, tests, passed, failed);
}
#endif

#ifdef HYBRID_COMPOSITE
/* Composite sigalgs: advertised iff the provider can generate the key (#239).
 * Keygen is the ground truth: it routes each half as the provider does, which
 * a component probe here would have to copy. Only private-use code points are
 * ever advertised (composite_sig_caps.c). */
static int composite_sig_mismatches(OSSL_LIB_CTX *ctx, const ADVSET *set)
{
    size_t i;
    int mism = 0;

    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++) {
        const COMPOSITE_INFO *info = &composite_sig_table[i];
        EVP_PKEY *k;

        if (info->tls_codepoint == 0)
            continue;
        k = (unsigned)info->tls_codepoint >= HYBRID_TLS_PRIVATE_USE_MIN
            ? hybrid_test_keygen(ctx, info->name) : NULL;
        ERR_clear_error();
        mism += mismatch(set, info->name, k != NULL);
        EVP_PKEY_free(k);
    }
    return mism;
}
#endif

/* Enumerate the hybrid provider's own advertised groups/sigalgs in `ctx`. */
static void enum_hybrid(OSSL_LIB_CTX *ctx, ADVSET *groups, ADVSET *sigs)
{
    OSSL_PROVIDER *h;

    groups->n = 0;
    sigs->n = 0;
    if ((h = hybrid_test_load(ctx, HYBRID_TEST_PROV)) == NULL)
        return;
    OSSL_PROVIDER_get_capabilities(h, "TLS-GROUP", collect_set, groups);
#ifdef HYBRID_HAVE_TLS_SIGALG
    OSSL_PROVIDER_get_capabilities(h, "TLS-SIGALG", collect_set, sigs);
#endif
}

int main(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    const char *mods = getenv("OPENSSL_MODULES");
    OSSL_PROVIDER *dflt;
    HYBRID_TEST_LIST peers;
    size_t i;
    int tests = 0, passed = 0, failed = 0, skipped = 0;

    if (mods != NULL)
        OSSL_PROVIDER_set_default_search_path(ctx, mods);
    dflt = hybrid_test_load_platform(ctx);
    if (dflt == NULL) {
        fprintf(stderr, "cannot load default provider\n");
        hybrid_test_libctx_free(ctx);
        return 1;
    }
    /* The role peers (standardized-PQ and experimental) are the origin of the
     * code points checked here (e.g. the OQS-legacy groups); each must load. */
    if (hybrid_test_roles_require(ctx, HYBRID_TEST_STD | HYBRID_TEST_EXP,
                                  "hybrid_capability_test", &peers) == 0) {
        hybrid_test_libctx_free(ctx);
        return 1;
    }

    /* Collect the authoritative code points from the origin providers:
     * TLS groups from the platform + every peer, TLS sigalgs from every peer.
     * The platform's groups are OpenSSL's own IANA assignments, authoritative
     * whether or not it is also listed as a role. */
    OSSL_PROVIDER_get_capabilities(dflt, "TLS-GROUP", collect, NULL);
    for (i = 0; i < peers.n; i++) {
        OSSL_PROVIDER *p = hybrid_test_load(ctx, peers.name[i]);  /* loaded */

        if (p == dflt)
            continue;                       /* its groups: collected above */

        OSSL_PROVIDER_get_capabilities(p, "TLS-GROUP", collect, NULL);
        OSSL_PROVIDER_get_capabilities(p, "TLS-SIGALG", collect, NULL);
    }

    printf("TLS-GROUP code-point parity vs default + peers\n");
    printf("=============================================\n");
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const HYBRID_KEM_INFO *info = &hybrid_kem_table[i];
        unsigned int oid_cp;

        if (info->tls_codepoint == 0)
            continue;                       /* KEM-only, no TLS group */
        if (!origin_id(info->hybrid_name, &oid_cp)) {
            printf("  %-24s 0x%04x  SKIP (no origin advertises it)\n",
                   info->hybrid_name, info->tls_codepoint);
            skipped++;
            continue;
        }
        tests++;
        if ((unsigned int)info->tls_codepoint == oid_cp) {
            printf("  %-24s 0x%04x  == origin  PASS\n",
                   info->hybrid_name, oid_cp);
            passed++;
        } else {
            printf("  %-24s 0x%04x  != origin 0x%04x  FAIL\n",
                   info->hybrid_name, info->tls_codepoint, oid_cp);
            failed++;
        }
    }

#ifdef HYBRID_HAVE_TLS_SIGALG
    printf("\nTLS-SIGALG code-point parity vs peers\n");
    printf("=====================================\n");
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *info = &hybrid_sig_table[i];
        unsigned int oid_cp;

        if (info->tls_codepoint == 0)
            continue;
        if (!origin_id(info->hybrid_name, &oid_cp)) {
            printf("  %-24s 0x%04x  SKIP (no origin advertises it)\n",
                   info->hybrid_name, info->tls_codepoint);
            skipped++;
            continue;
        }
        tests++;
        if ((unsigned int)info->tls_codepoint == oid_cp) {
            printf("  %-24s 0x%04x  == origin  PASS\n",
                   info->hybrid_name, oid_cp);
            passed++;
        } else {
            printf("  %-24s 0x%04x  != origin 0x%04x  FAIL\n",
                   info->hybrid_name, info->tls_codepoint, oid_cp);
            failed++;
        }
    }
#endif /* HYBRID_HAVE_TLS_SIGALG */

    /*
     * Self-assigned code points: a point no origin advertises under our name
     * (the SKIP rows above, the composite sigalgs) is IANA's or one we chose, in
     * a private-use range the peers draw from too. It must still be free there,
     * so a peer's newly assigned point fails here instead of in a handshake.
     */
    printf("\nSelf-assigned code points are free in default + peers\n");
    printf("=====================================================\n");
    {
        int clash;
        unsigned int unused;

        for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
            const HYBRID_KEM_INFO *info = &hybrid_kem_table[i];

            if (info->tls_codepoint == 0 || origin_id(info->hybrid_name, &unused))
                continue;
            clash = self_assigned_clash(info->hybrid_name,
                                        (unsigned int)info->tls_codepoint, 0);
            tests++;
            passed += !clash;
            failed += clash;
        }
#ifdef HYBRID_HAVE_TLS_SIGALG
        for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
            const HYBRID_SIG_INFO *info = &hybrid_sig_table[i];

            if (info->tls_codepoint == 0 || origin_id(info->hybrid_name, &unused))
                continue;
            clash = self_assigned_clash(info->hybrid_name,
                                        (unsigned int)info->tls_codepoint, 1);
            tests++;
            passed += !clash;
            failed += clash;
        }
# ifdef HYBRID_COMPOSITE
        for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++) {
            const COMPOSITE_INFO *info = &composite_sig_table[i];

            if (info->tls_codepoint == 0 || origin_id(info->name, &unused))
                continue;
            clash = self_assigned_clash(info->name,
                                        (unsigned int)info->tls_codepoint, 1);
            tests++;
            passed += !clash;
            failed += clash;
        }
# endif
#endif
    }

    /*
     * Code-point provenance (issue #45): every non-zero code point must be
     * classifiable by VALUE — either the IANA-assigned ML-KEM-hybrid span
     * (RFC 10024, ex draft-ietf-tls-ecdhe-mlkem) or a provisional range (oqsprovider's
     * experimental block / TLS private-use). Anything else means a value was
     * invented in IANA-managed space, where a real assignment could overrun it
     * (cf. issue #38). No algorithm names appear — the classifier is on the
     * integer value alone (see hybrid_codepoint_is_* in hybrid_prov.h).
     */
    printf("\nCode-point provenance (IANA-assigned span or provisional range)\n");
    printf("===============================================================\n");
    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        unsigned int cp = (unsigned int)hybrid_kem_table[i].tls_codepoint;
        int ok;

        if (cp == 0)
            continue;
        ok = hybrid_codepoint_is_iana_assigned(cp)
            || hybrid_codepoint_is_provisional(cp);
        tests++;
        printf("  %-24s 0x%04x  %-13s %s\n", hybrid_kem_table[i].hybrid_name, cp,
               hybrid_codepoint_is_iana_assigned(cp) ? "IANA-assigned"
                                                     : "provisional",
               ok ? "PASS" : "FAIL");
        if (ok)
            passed++;
        else
            failed++;
    }
#ifdef HYBRID_HAVE_TLS_SIGALG
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        unsigned int cp = (unsigned int)hybrid_sig_table[i].tls_codepoint;
        int ok;

        if (cp == 0)
            continue;
        ok = hybrid_codepoint_is_iana_assigned(cp)
            || hybrid_codepoint_is_provisional(cp);
        tests++;
        printf("  %-24s 0x%04x  %-13s %s\n", hybrid_sig_table[i].hybrid_name, cp,
               hybrid_codepoint_is_iana_assigned(cp) ? "IANA-assigned"
                                                     : "provisional",
               ok ? "PASS" : "FAIL");
        if (ok)
            passed++;
        else
            failed++;
    }
#endif

    /*
     * Advertisement hygiene (issue #45): the hybrid provider must advertise
     *   (a) only operable algorithms — both components fetchable in the libctx —
     *       cross-checked against an independent probe in TWO contexts (with and
     *       without the peers) so the with/without-component split is exercised
     *       generically, not against a hand-picked algorithm;
     *   (b) each under its own info-table code point (so marking one
     *       not-advertisable never shifts another's point) and with its
     *       security bits, which libssl's security level checks; and
     *   (c) no more than the per-enumeration cap (the master-list size).
     * Cede-to-default is off here (set by CMake), so operability is the only
     * reason a non-zero-code-point hybrid is dropped.
     */
    printf("\nAdvertisement hygiene: identity, operability, bound\n");
    printf("===================================================\n");
    {
        OSSL_LIB_CTX *actx = OSSL_LIB_CTX_new();      /* default (+peers) + hybrid */
        OSSL_LIB_CTX *dctx = OSSL_LIB_CTX_new();      /* default + hybrid only   */
        ADVSET ag, as, dg, ds;
        int i2;

        if (mods != NULL) {
            OSSL_PROVIDER_set_default_search_path(actx, mods);
            OSSL_PROVIDER_set_default_search_path(dctx, mods);
        }
        hybrid_test_load_platform(actx);
        /* Best effort: the role providers as component sources. */
        hybrid_test_roles_load(actx, HYBRID_TEST_ALL);
        hybrid_test_load_platform(dctx);
        enum_hybrid(actx, &ag, &as);
        enum_hybrid(dctx, &dg, &ds);

        /* (b) identity: every advertised name maps to its table row. */
        for (i2 = 0; i2 < ag.n; i2++) {
            unsigned int tcp = 0, tbits = 0;
            int ok = table_group(ag.a[i2].name, &tcp, &tbits)
                && tcp == ag.a[i2].id && tbits == ag.a[i2].secbits;

            tests++;
            printf("  group %-22s 0x%04x, %u bits == table  %s\n", ag.a[i2].name,
                   ag.a[i2].id, ag.a[i2].secbits, ok ? "PASS" : "FAIL");
            if (ok)
                passed++;
            else
                failed++;
        }
#ifdef HYBRID_HAVE_TLS_SIGALG
        for (i2 = 0; i2 < as.n; i2++) {
            unsigned int tcp = 0, tbits = 0;
            int ok = table_sig(as.a[i2].name, &tcp, &tbits);

# ifdef HYBRID_COMPOSITE
            ok = ok || table_composite_sig(as.a[i2].name, &tcp, &tbits);
# endif
            ok = ok && tcp == as.a[i2].id && tbits == as.a[i2].secbits;
            tests++;
            printf("  sigalg %-21s 0x%04x, %u bits == table  %s\n", as.a[i2].name,
                   as.a[i2].id, as.a[i2].secbits, ok ? "PASS" : "FAIL");
            if (ok)
                passed++;
            else
                failed++;
        }
#endif

        /* (c) bound: the count never exceeds the master-list size. */
        tests++;
        printf("  advertised groups %d <= cap %d ... %s\n", ag.n,
               (int)HYBRID_MAX_TLS_GROUPS,
               ag.n <= (int)HYBRID_MAX_TLS_GROUPS ? "PASS" : "FAIL");
        if (ag.n <= (int)HYBRID_MAX_TLS_GROUPS)
            passed++;
        else
            failed++;
#ifdef HYBRID_HAVE_TLS_SIGALG
        {
            /* HYBRID_MAX_TLS_SIGALGS bounds the hybrid family only; the composite
             * family (built with HYBRID_COMPOSITE) is advertised into the same
             * TLS-SIGALG enumeration but is bounded by its own master list. So
             * count just the advertised sigalgs that belong to the hybrid table. */
            int n_hybrid = 0;
            unsigned int tcp, tbits;

            for (i2 = 0; i2 < as.n; i2++)
                if (table_sig(as.a[i2].name, &tcp, &tbits))
                    n_hybrid++;
            tests++;
            printf("  advertised hybrid sigalgs %d <= cap %d ... %s\n", n_hybrid,
                   (int)HYBRID_MAX_TLS_SIGALGS,
                   n_hybrid <= (int)HYBRID_MAX_TLS_SIGALGS ? "PASS" : "FAIL");
            if (n_hybrid <= (int)HYBRID_MAX_TLS_SIGALGS)
                passed++;
            else
                failed++;
        }
#endif

        /* (a) operability: advertisement == independently-probed operability, in
         * both contexts. Whether the peers are present or not, the two must
         * agree for every row — no specific algorithm is assumed present. */
        check_group_operability(actx, &ag, "default+peers", &tests, &passed, &failed);
        check_group_operability(dctx, &dg, "default-only", &tests, &passed, &failed);
#ifdef HYBRID_HAVE_TLS_SIGALG
        check_sig_operability(actx, &as, "default+peers", &tests, &passed, &failed);
        check_sig_operability(dctx, &ds, "default-only", &tests, &passed, &failed);
# ifdef HYBRID_COMPOSITE
        tally("default+peers", "composite sigalgs: advertised == buildable",
              composite_sig_mismatches(actx, &as), &tests, &passed, &failed);
        tally("default-only", "composite sigalgs: advertised == buildable",
              composite_sig_mismatches(dctx, &ds), &tests, &passed, &failed);
# endif
#endif
        hybrid_test_libctx_free(dctx);
        hybrid_test_libctx_free(actx);
    }

    /* Buffer-safety: no advertised name was truncated into the capture buffers,
     * proving HYBRID_ALG_NAME_MAX is sufficient rather than assuming it. */
    tests++;
    printf("\nName buffers fit every advertised name (HYBRID_ALG_NAME_MAX=%d) ... %s\n",
           HYBRID_ALG_NAME_MAX, g_name_overflow == 0 ? "PASS" : "FAIL");
    if (g_name_overflow == 0)
        passed++;
    else
        failed++;

    printf("\nResults: %d/%d matched, %d failed, %d skipped\n",
           passed, tests, failed, skipped);

    hybrid_test_libctx_free(ctx);
    return hybrid_test_exit(passed, failed, skipped);
}
