/*
 * Copyright 2026 hybrid-provider contributors
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef HYBRID_TEST_PROV_UTIL_H
#define HYBRID_TEST_PROV_UTIL_H

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/encoder.h>
#include "tmp_util.h"     /* hybrid_test_tmpfile, HYBRID_TEST_PATH_MAX */

/* The name the tests load this provider under: its module's file name
 * (OUTPUT_NAME in CMakeLists.txt). */
#define HYBRID_TEST_PROV "hybrid"
/* The property query that pins a fetch to this provider. */
#define HYBRID_TEST_PROPQ "provider=" HYBRID_TEST_PROV

/*
 * Explicitly loaded providers, recorded per libctx so they are unloaded before
 * that libctx is freed. OSSL_LIB_CTX_free does not drop the reference that
 * OSSL_PROVIDER_load returned: a provider still held that way is torn down only
 * at OPENSSL_cleanup, after LeakSanitizer's end-of-run check, so it and all it
 * holds (provctx, the libctx's cached methods) would be reported as leaked.
 *
 * Load with hybrid_test_load() (or wrap any other load in hybrid_test_track())
 * and release with hybrid_test_libctx_free() on every exit, SKIP included.
 * A NULL libctx is the default one: its loads are unloaded the same way and
 * the libctx itself is left alone. Not thread-safe: load and free from one
 * thread (other threads may use the loaded providers in between).
 */
#define HYBRID_TEST_MAX_LOADS 32

static struct {
    OSSL_LIB_CTX *ctx;
    OSSL_PROVIDER *prov;
} hybrid_test_loads[HYBRID_TEST_MAX_LOADS];
static size_t hybrid_test_nloads;

/*
 * Record `prov` (the result of a load into `ctx`) for hybrid_test_libctx_free.
 * Returns prov; NULL passes through unrecorded. If the table is full the
 * provider is unloaded at once and NULL returned, so the test fails loudly
 * rather than leaking.
 */
static inline OSSL_PROVIDER *hybrid_test_track(OSSL_LIB_CTX *ctx,
                                               OSSL_PROVIDER *prov)
{
    if (prov == NULL)
        return NULL;
    if (hybrid_test_nloads == HYBRID_TEST_MAX_LOADS) {
        fprintf(stderr, "hybrid_test_track: more than %d provider loads\n",
                HYBRID_TEST_MAX_LOADS);
        OSSL_PROVIDER_unload(prov);
        return NULL;
    }
    hybrid_test_loads[hybrid_test_nloads].ctx = ctx;
    hybrid_test_loads[hybrid_test_nloads].prov = prov;
    hybrid_test_nloads++;
    return prov;
}

static inline OSSL_PROVIDER *hybrid_test_load(OSSL_LIB_CTX *ctx,
                                              const char *name)
{
    return hybrid_test_track(ctx, OSSL_PROVIDER_load(ctx, name));
}

/*
 * The platform provider: what OpenSSL itself needs in every test context,
 * whatever the algorithm sources are. That is the DRBG, digests,
 * encoders/decoders, and the X.509, CMS and libssl machinery (certificate
 * signing, transcript hashes). It is OpenSSL's default provider, the one
 * provider every build ships. The role lists below cannot stand in for it.
 * A role names an algorithm source, which may be any provider (a PQ-only
 * oqsprovider, wolfProvider) that supplies none of the platform. A role
 * provider is preferred over the platform by property query, never loaded
 * instead of it.
 *
 * Tests about the default provider itself name it through the same
 * constant. Three properties belong to that provider and to no role:
 *   - the hybrid provider's cede-to-default lever (hybrid_prov.c cedes to the
 *     provider loaded as "default");
 *   - the CLAUDE.md baseline of its built-in hybrids;
 *   - TLS code-point parity with it.
 * This is the only place the name is spelled.
 */
#define HYBRID_TEST_PLATFORM "default"
#define HYBRID_TEST_PLATFORM_PROPQ "provider=" HYBRID_TEST_PLATFORM

static inline OSSL_PROVIDER *hybrid_test_load_platform(OSSL_LIB_CTX *ctx)
{
    return hybrid_test_load(ctx, HYBRID_TEST_PLATFORM);
}

/* Unload ctx's recorded providers, newest first (a composing provider before
 * the providers it composes from). The libctx stays usable. */
static inline void hybrid_test_unload_all(OSSL_LIB_CTX *ctx)
{
    size_t i = hybrid_test_nloads, kept = 0;

    while (i-- > 0)
        if (hybrid_test_loads[i].ctx == ctx)
            OSSL_PROVIDER_unload(hybrid_test_loads[i].prov);
    for (i = 0; i < hybrid_test_nloads; i++)
        if (hybrid_test_loads[i].ctx != ctx)
            hybrid_test_loads[kept++] = hybrid_test_loads[i];
    hybrid_test_nloads = kept;
}

/* Unload ctx's recorded providers, then free ctx. NULL-safe. */
static inline void hybrid_test_libctx_free(OSSL_LIB_CTX *ctx)
{
    hybrid_test_unload_all(ctx);
    OSSL_LIB_CTX_free(ctx);
}

/*
 * Exit status of a skipped test. CMakeLists.txt reads the value from this line
 * and sets it as every test's SKIP_RETURN_CODE, so ctest reports the test as
 * skipped rather than passed (77 is the automake/ctest convention).
 */
#define HYBRID_TEST_SKIP 77

/*
 * Rows the CI push legs defer to the slow legs to stay inside the push-time
 * budget: HYBRID_TEST_DEFER lists tokens (space- or comma-separated), and a
 * row whose name contains one, ignoring case, is deferred. Unset (the
 * default, and the coverage, sanitizer and weekly legs) defers nothing. The
 * matched token, or NULL; it lives in a static buffer (tests call this from
 * one thread).
 */
static inline const char *hybrid_test_deferred(const char *alg)
{
    static char tok[64];
    const char *env = getenv("HYBRID_TEST_DEFER"), *p;
    size_t n, i, j;

    if (env == NULL || alg == NULL)
        return NULL;
    for (p = env; *p != '\0'; p += n) {
        p += strspn(p, " ,");
        if ((n = strcspn(p, " ,")) == 0 || n >= sizeof(tok))
            continue;
        for (i = 0; alg[i] != '\0'; i++) {
            for (j = 0; j < n && alg[i + j] != '\0'
                     && tolower((unsigned char)alg[i + j])
                        == tolower((unsigned char)p[j]); j++)
                ;
            if (j == n) {
                memcpy(tok, p, n);
                tok[n] = '\0';
                return tok;
            }
        }
    }
    return NULL;
}

/*
 * A test main's exit status (CONTRIBUTING.md "Skips and notes in tests"): any
 * failure fails; a run with at least one pass passes (its summary line has
 * already counted the skips); a run that only skipped exits HYBRID_TEST_SKIP;
 * a run that exercised nothing and skipped nothing fails.
 */
static inline int hybrid_test_exit(int passed, int failed, int skipped)
{
    if (failed > 0)
        return 1;
    if (passed > 0)
        return 0;
    if (skipped > 0) {
        printf("SKIP: nothing exercised here (%d skipped)\n", skipped);
        return HYBRID_TEST_SKIP;
    }
    printf("FAIL: nothing exercised (0 passed, 0 skipped)\n");
    return 1;
}

/*
 * A required peer provider. A test whose purpose is interop with external
 * providers fails, not skips, without one: a run that cannot reach its peer has
 * tested nothing. Loads (tracked) or reports why on stderr; NULL means fail.
 */
static inline OSSL_PROVIDER *hybrid_test_require_peer(OSSL_LIB_CTX *ctx,
                                                      const char *name,
                                                      const char *test)
{
    OSSL_PROVIDER *p = hybrid_test_load(ctx, name);

    if (p == NULL) {
        fprintf(stderr, "FAIL: %s: peer provider %s unavailable (not on "
                "OPENSSL_MODULES?)\n", test, name);
        ERR_print_errors_fp(stderr);
    }
    return p;
}

/*
 * Provider roles (issue #221). A test names no provider for these roles; it
 * asks for the configured list of the role:
 *
 *   experimental peers   HYBRID_TEST_EXP_PEERS       research PQ (Frodo, BIKE,
 *                                                     HQC, Falcon, MAYO, ...):
 *                                                     component source and
 *                                                     same-name interop peer
 *   standardized PQ      HYBRID_TEST_STD_PQ_PEERS    ML-KEM / ML-DSA / SLH-DSA:
 *                                                     component source and peer
 *                                                     for the standardized
 *                                                     hybrids (MLX groups)
 *   classical            HYBRID_TEST_CLASSIC_PROVIDERS  EC, X25519/X448, RSA,
 *                                                     Ed25519/Ed448 components
 *
 * A role is a bit (HYBRID_TEST_STD, _EXP, _TRAD; combine with |), and every
 * helper below takes a mask of them. Each role's list is the space-separated
 * provider names (as OSSL_PROVIDER_load takes them) in its environment variable,
 * else the build's default HYBRID_TEST_DEFAULT_<variable> from the CMake cache
 * variable of the same name (the single place the defaults live; see
 * hybrid_test_role()). Every context also loads the platform provider
 * (HYBRID_TEST_PLATFORM, above): a role provider is preferred over it by name,
 * not loaded instead of it.
 */
#define HYBRID_TEST_LIST_MAX 8
/* Room for a whole list; also bounds any one provider name. */
#define HYBRID_TEST_LIST_BUF 256
/* A property query naming one provider: "?provider=" + a name + NUL. */
#define HYBRID_TEST_PROPQ_MAX (sizeof("?provider=") + HYBRID_TEST_LIST_BUF)
/* A test message naming an algorithm and a provider plus fixed text
 * (snprintf truncates anything longer). */
#define HYBRID_TEST_LABEL_MAX (HYBRID_TEST_PROPQ_MAX + 128)
typedef struct {
    char buf[HYBRID_TEST_LIST_BUF];
    const char *name[HYBRID_TEST_LIST_MAX];
    size_t n;
} HYBRID_TEST_LIST;

/* Parse the list from env var `env`, else `dflt` (NULL: none). Returns the
 * count; 0 if empty, or on overflow (the caller treats it as a setup failure). */
static inline size_t hybrid_test_list(HYBRID_TEST_LIST *l, const char *env,
                                      const char *dflt)
{
    const char *v = getenv(env);
    char *p;

    l->n = 0;
    if (v == NULL || *v == '\0')
        v = dflt;
    if (v == NULL || strlen(v) >= sizeof(l->buf))
        return 0;
    memcpy(l->buf, v, strlen(v) + 1);
    for (p = l->buf; *p != '\0';) {
        while (*p == ' ' || *p == ',')
            *p++ = '\0';
        if (*p == '\0')
            break;
        if (l->n == HYBRID_TEST_LIST_MAX)
            return l->n = 0;
        l->name[l->n++] = p;
        while (*p != '\0' && *p != ' ' && *p != ',')
            p++;
    }
    return l->n;
}

/* Role bits; a mask of them selects the union of their lists. */
#define HYBRID_TEST_STD  1u     /* standardized PQ  */
#define HYBRID_TEST_EXP  2u     /* experimental PQ  */
#define HYBRID_TEST_TRAD 4u     /* classical        */
#define HYBRID_TEST_ALL  (HYBRID_TEST_STD | HYBRID_TEST_EXP | HYBRID_TEST_TRAD)

/* The role table: each role's bit, environment variable and build default, in
 * the order a union lists them. i-th entry, NULL past the end. */
typedef struct {
    unsigned bit;
    const char *env;
    const char *dflt;
} HYBRID_TEST_ROLE;

static inline const HYBRID_TEST_ROLE *hybrid_test_role(size_t i)
{
    static const HYBRID_TEST_ROLE roles[] = {
        { HYBRID_TEST_STD,  "HYBRID_TEST_STD_PQ_PEERS",
          HYBRID_TEST_DEFAULT_STD_PQ_PEERS },
        { HYBRID_TEST_EXP,  "HYBRID_TEST_EXP_PEERS",
          HYBRID_TEST_DEFAULT_EXP_PEERS },
        { HYBRID_TEST_TRAD, "HYBRID_TEST_CLASSIC_PROVIDERS",
          HYBRID_TEST_DEFAULT_CLASSIC_PROVIDERS },
    };

    return i < sizeof(roles) / sizeof(roles[0]) ? &roles[i] : NULL;
}

/* Append the names of `src` to `dst` that it does not hold yet. 0 on
 * overflow. */
static inline int hybrid_test_list_merge(HYBRID_TEST_LIST *dst,
                                         const HYBRID_TEST_LIST *src)
{
    size_t i, j, off = 0;

    for (j = 0; j < dst->n; j++)
        off = (size_t)(dst->name[j] - dst->buf) + strlen(dst->name[j]) + 1;
    for (i = 0; i < src->n; i++) {
        size_t len = strlen(src->name[i]) + 1;
        int dup = 0;

        for (j = 0; j < dst->n && !dup; j++)
            dup = strcmp(dst->name[j], src->name[i]) == 0;
        if (dup)
            continue;
        if (dst->n == HYBRID_TEST_LIST_MAX || off + len > sizeof(dst->buf))
            return 0;
        memcpy(dst->buf + off, src->name[i], len);
        dst->name[dst->n++] = dst->buf + off;
        off += len;
    }
    return 1;
}

/* "provider=<name>" (optional: "?provider=<name>") into buf of
 * HYBRID_TEST_PROPQ_MAX bytes. Returns buf. */
static inline char *hybrid_test_propq(char *buf, const char *name, int optional)
{
    snprintf(buf, HYBRID_TEST_PROPQ_MAX, "%sprovider=%s", optional ? "?" : "",
             name);
    return buf;
}

/* The providers of every role in `roles` (role-table order, no duplicates).
 * Returns the count; 0 if none, or on overflow (a setup failure). */
static inline size_t hybrid_test_roles_list(unsigned roles, HYBRID_TEST_LIST *l)
{
    const HYBRID_TEST_ROLE *r;
    HYBRID_TEST_LIST one;
    size_t i;

    l->n = 0;
    for (i = 0; (r = hybrid_test_role(i)) != NULL; i++) {
        if ((roles & r->bit) == 0)
            continue;
        hybrid_test_list(&one, r->env, r->dflt);
        if (!hybrid_test_list_merge(l, &one))
            return l->n = 0;
    }
    return l->n;
}

/* The environment variables of the roles in `roles`, for messages. */
static inline const char *hybrid_test_roles_env(unsigned roles, char *buf,
                                                size_t bufsz)
{
    const HYBRID_TEST_ROLE *r;
    size_t i;

    buf[0] = '\0';
    for (i = 0; (r = hybrid_test_role(i)) != NULL; i++)
        if ((roles & r->bit) != 0) {
            if (buf[0] != '\0')
                OPENSSL_strlcat(buf, "/", bufsz);
            OPENSSL_strlcat(buf, r->env, bufsz);
        }
    return buf;
}

/* Room for every role provider, comma-separated: the union is one list (at
 * most HYBRID_TEST_LIST_BUF of names) plus a comma per name. */
#define HYBRID_TEST_COMPONENT_LIST_MAX (2 * HYBRID_TEST_LIST_BUF)

/* Every role provider into buf (HYBRID_TEST_COMPONENT_LIST_MAX), comma-
 * separated, for a cnf "component-providers = ..." line: the hybrid provider's
 * private component context. Comma-terminated, so a lone "default" is not read
 * as a reference to the cnf's implicit "default" section. Returns buf. */
static inline const char *hybrid_test_component_providers(char *buf,
                                                          size_t bufsz)
{
    HYBRID_TEST_LIST all;
    size_t i;

    buf[0] = '\0';
    hybrid_test_roles_list(HYBRID_TEST_ALL, &all);
    for (i = 0; i < all.n; i++) {
        OPENSSL_strlcat(buf, all.name[i], bufsz);
        OPENSSL_strlcat(buf, ",", bufsz);
    }
    return buf;
}

/*
 * Where the tests' provider modules are: OPENSSL_MODULES (ctest sets it to the
 * build directory for each test), else ".". The tests write their own cnf, so
 * this one input sets both the search path the modules load from and the
 * hybrid provider's component-path.
 */
static inline const char *hybrid_test_modules_dir(void)
{
    const char *mods = getenv("OPENSSL_MODULES");

    return mods != NULL ? mods : ".";
}

/*
 * A libctx loaded from a temporary cnf: the platform + the hybrid provider,
 * both activated, with `extra` lines added to the hybrid section (e.g.
 * "alg1-propquery = provider=default\n"), or NULL. `providers` (or NULL) adds
 * "name = section" lines to the provider list, ahead of the hybrid provider so
 * those providers are active when it starts, and `sections` (or NULL) the
 * sections they name (e.g. a provider that needs its own config keys). NULL
 * on failure, including an activation the cnf cannot complete. The hybrid
 * section has no "module" line: OpenSSL finds the provider under its name on
 * the context's search path (hybrid_test_modules_dir()), adding the
 * platform's module suffix itself, so no test spells the suffix.
 */
static inline OSSL_LIB_CTX *hybrid_test_cnf_ctx_ex(const char *providers,
                                                   const char *sections,
                                                   const char *extra)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = NULL;
    FILE *f;

    if ((f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_cnf")) == NULL)
        return NULL;
    fprintf(f,
            "openssl_conf = c\n"
            "[c]\nproviders = p\n"
            "[p]\n" HYBRID_TEST_PLATFORM " = d\n%shybrid = h\n"
            "[d]\nactivate = 1\n"
            "%s"
            "[h]\nactivate = 1\n%s",
            providers != NULL ? providers : "",
            sections != NULL ? sections : "",
            extra != NULL ? extra : "");
    if (fclose(f) != 0
            || (libctx = OSSL_LIB_CTX_new()) == NULL
            || !OSSL_PROVIDER_set_default_search_path(libctx,
                                                      hybrid_test_modules_dir())
            || !OSSL_LIB_CTX_load_config(libctx, cnf)) {
        OSSL_LIB_CTX_free(libctx);
        libctx = NULL;
    }
    remove(cnf);
    ERR_clear_error();
    return libctx;
}

/* hybrid_test_cnf_ctx_ex() with no further providers. */
static inline OSSL_LIB_CTX *hybrid_test_cnf_ctx(const char *extra)
{
    return hybrid_test_cnf_ctx_ex(NULL, NULL, extra);
}

/*
 * The application context of a test that keeps the role providers out of the
 * app libctx: hybrid_test_cnf_ctx() with a private component context of every
 * role provider for the hybrid provider. `extra` adds lines to the hybrid
 * section (e.g. "cede-to-default = no\n"), or NULL. NULL on failure.
 */
static inline OSSL_LIB_CTX *hybrid_test_app_ctx(const char *extra)
{
    const char *mods = hybrid_test_modules_dir();
    char comp[HYBRID_TEST_COMPONENT_LIST_MAX];
    char *lines;
    size_t len;
    OSSL_LIB_CTX *libctx;

    hybrid_test_component_providers(comp, sizeof(comp));
    len = strlen(extra != NULL ? extra : "") + strlen(comp) + strlen(mods)
          + sizeof("component-providers = \ncomponent-path = \n");
    if ((lines = OPENSSL_malloc(len)) == NULL)
        return NULL;
    snprintf(lines, len, "%scomponent-providers = %s\ncomponent-path = %s\n",
             extra != NULL ? extra : "", comp, mods);
    libctx = hybrid_test_cnf_ctx(lines);
    OPENSSL_free(lines);
    return libctx;
}

/*
 * Whether the provider `prop` selects offers key type `alg`. A peer that does
 * not offer a row is a legitimate per-row skip (its algorithm set varies by
 * version and build); one that offers it must then operate it, so a failing
 * keygen or operation is a FAIL, never a skip.
 */
static inline int hybrid_test_offers(OSSL_LIB_CTX *ctx, const char *alg,
                                     const char *prop)
{
    EVP_KEYMGMT *km = EVP_KEYMGMT_fetch(ctx, alg, prop);
    int r = km != NULL;

    EVP_KEYMGMT_free(km);
    ERR_clear_error();
    return r;
}

/*
 * Our hybrid KEMs that a peer may serve under an older name. OpenSSL 4.2
 * renamed X448MLKEM1024 to MLKEM1024X448, its IANA name, and keeps the old
 * name as an alias; 3.5 to 4.1 have only the old one. Remove an entry once
 * the oldest OpenSSL release this project supports serves the new name (for
 * this one: 4.2), and the table with its last entry.
 */
static const struct {
    const char *name, *old_name;
} hybrid_test_renamed[] = {
    { "MLKEM1024X448", "X448MLKEM1024" },
};
#define HYBRID_TEST_NRENAMED \
    (sizeof(hybrid_test_renamed) / sizeof(hybrid_test_renamed[0]))

/* The older name of our `name`, or NULL if it was never renamed. */
static inline const char *hybrid_test_old_name(const char *name)
{
    size_t i;

    for (i = 0; i < HYBRID_TEST_NRENAMED; i++)
        if (strcmp(name, hybrid_test_renamed[i].name) == 0)
            return hybrid_test_renamed[i].old_name;
    return NULL;
}

/* Our name for a peer's older `old_name`, or `old_name` itself. */
static inline const char *hybrid_test_current_name(const char *old_name)
{
    size_t i;

    for (i = 0; i < HYBRID_TEST_NRENAMED; i++)
        if (strcmp(old_name, hybrid_test_renamed[i].old_name) == 0)
            return hybrid_test_renamed[i].name;
    return old_name;
}

/*
 * Whether provider `prov` itself encodes `alg` keys to SubjectPublicKeyInfo
 * (DER). For KEMs that is a build option: HYBRID_KEM_ENCODERS here,
 * OQS_KEM_ENCODERS in oqsprovider. A provider-strict OSSL_ENCODER_fetch, not an
 * OSSL_ENCODER_CTX_new_for_pkey + get_num_encoders count: the count is fooled
 * when oqsprovider is co-loaded, because oqs registers same-named KEM encoders
 * and OpenSSL 4.x includes them even under a "provider=hybrid" query (#84).
 */
static inline int hybrid_test_spki_encoder(OSSL_LIB_CTX *ctx, const char *alg,
                                           const char *prov)
{
    char q[HYBRID_TEST_PROPQ_MAX + 48];
    OSSL_ENCODER *e;
    int present;

    snprintf(q, sizeof(q),
             "provider=%s,output=der,structure=SubjectPublicKeyInfo", prov);
    e = OSSL_ENCODER_fetch(ctx, alg, q);
    present = e != NULL;

    ERR_clear_error();
    OSSL_ENCODER_free(e);
    return present;
}

struct hybrid_test_find_prov {
    const char *name;
    OSSL_PROVIDER *prov;
};

static inline int hybrid_test_print_version_cb(OSSL_PROVIDER *p, void *arg)
{
    const char *ver = NULL;
    OSSL_PARAM req[2];

    (void)arg;
    req[0] = OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_VERSION,
                                           (char **)&ver, 0);
    req[1] = OSSL_PARAM_construct_end();
    if (!OSSL_PROVIDER_get_params(p, req) || ver == NULL)
        ver = "version unknown";
    printf("  provider %s: %s\n", OSSL_PROVIDER_get0_name(p), ver);
    return 1;
}

/* Print the libcrypto version and every provider loaded in `ctx` with its
 * version, so a test's output says which environment it ran in. */
static inline void hybrid_test_print_versions(OSSL_LIB_CTX *ctx)
{
    printf("  %s\n", OpenSSL_version(OPENSSL_VERSION));
    OSSL_PROVIDER_do_all(ctx, hybrid_test_print_version_cb, NULL);
    ERR_clear_error();
}

static inline int hybrid_test_find_prov_cb(OSSL_PROVIDER *p, void *arg)
{
    struct hybrid_test_find_prov *f = arg;

    if (strcmp(OSSL_PROVIDER_get0_name(p), f->name) != 0)
        return 1;
    f->prov = p;
    return 0;
}

/*
 * Whether the provider named `prov`, loaded in `ctx`, itself registers `alg`
 * (case-insensitively, any of its names) for operation `op` (OSSL_OP_KEM,
 * OSSL_OP_SIGNATURE, ...). Asked of the provider's own algorithm table, not by
 * a fetch, so the answer does not depend on property queries or on what a
 * test's probe makes of the name.
 *
 * A same-name check uses it to tell the two reasons a peer may cross nothing
 * apart. A peer that registers none of our hybrid names (a PQ-only build, e.g.
 * oqsprovider with OQS_CEDE_HYBRIDS, which leaves the hybrids to this
 * provider) has no counterpart to cross: SKIP. A peer that registers them but
 * did not cross means the cross is broken: FAIL.
 */
static inline int hybrid_test_registers(OSSL_LIB_CTX *ctx, const char *prov,
                                        int op, const char *alg)
{
    struct hybrid_test_find_prov f = { prov, NULL };
    const OSSL_ALGORITHM *algs, *a;
    const char *s, *e;
    size_t n, len = strlen(alg);
    int no_cache = 0, found = 0;

    OSSL_PROVIDER_do_all(ctx, hybrid_test_find_prov_cb, &f);
    if (f.prov == NULL
            || (algs = OSSL_PROVIDER_query_operation(f.prov, op,
                                                     &no_cache)) == NULL)
        return 0;
    for (a = algs; a->algorithm_names != NULL && !found; a++) {
        for (s = a->algorithm_names; !found; s = e + 1) {
            e = strchr(s, ':');
            n = e != NULL ? (size_t)(e - s) : strlen(s);
            found = n == len && OPENSSL_strncasecmp(s, alg, n) == 0;
            if (e == NULL)
                break;
        }
    }
    OSSL_PROVIDER_unquery_operation(f.prov, op, algs);
    return found;
}

/* "provider=<the first provider of `roles` that offers key type `alg` in
 * `ctx`>" into buf (HYBRID_TEST_PROPQ_MAX); NULL if none does. For a test that
 * needs one key of a role rather than a pass per provider. */
static inline char *hybrid_test_roles_find(OSSL_LIB_CTX *ctx, unsigned roles,
                                           const char *alg, char *buf)
{
    HYBRID_TEST_LIST l;
    size_t i;

    hybrid_test_roles_list(roles, &l);
    for (i = 0; i < l.n; i++)
        if (hybrid_test_offers(ctx, alg, hybrid_test_propq(buf, l.name[i], 0)))
            return buf;
    return NULL;
}

/* Whether any provider of `roles` offers key type `alg` in `ctx`. */
static inline int hybrid_test_roles_offer(OSSL_LIB_CTX *ctx, unsigned roles,
                                          const char *alg)
{
    char prop[HYBRID_TEST_PROPQ_MAX];

    return hybrid_test_roles_find(ctx, roles, alg, prop) != NULL;
}

/* A key of type `alg` (one taking no further keygen parameters, e.g.
 * "ML-KEM-768", "X25519") from the first provider of `roles` that offers it;
 * NULL if none does or keygen fails. */
static inline EVP_PKEY *hybrid_test_roles_keygen(OSSL_LIB_CTX *ctx,
                                                 unsigned roles,
                                                 const char *alg)
{
    char prop[HYBRID_TEST_PROPQ_MAX];

    return hybrid_test_roles_find(ctx, roles, alg, prop) != NULL
           ? EVP_PKEY_Q_keygen(ctx, prop, alg) : NULL;
}

/* A raw-concat (TLS key-share form) hybrid public key, imported into the
 * provider `prop` selects. NULL if it refuses every form. */
static inline EVP_PKEY *hybrid_test_import_encoded_pub(OSSL_LIB_CTX *ctx,
                                                       const char *alg,
                                                       const char *prop,
                                                       const unsigned char *enc,
                                                       size_t enclen)
{
    /* The raw-concat public key imports under different param names depending on
     * the provider: e.g. oqsprovider's hybrids take "encoded-pub-key", the
     * default provider's MLX KEM takes "pub" (and rejects mutating a generated
     * key). Try both fromdata forms, then fall back to the TLS key-share path:
     * set1_encoded_public_key on a fresh key (encaps uses only the public
     * part). */
    static const char *pnames[] = {
        OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY,
    };
    EVP_PKEY *pk = NULL;
    EVP_PKEY_CTX *c;
    size_t i;

    for (i = 0; i < sizeof(pnames) / sizeof(pnames[0]); i++) {
        OSSL_PARAM p[2];

        c = EVP_PKEY_CTX_new_from_name(ctx, alg, prop);
        p[0] = OSSL_PARAM_construct_octet_string(pnames[i],
                                                 (void *)enc, enclen);
        p[1] = OSSL_PARAM_construct_end();
        if (c != NULL && EVP_PKEY_fromdata_init(c) > 0
                && EVP_PKEY_fromdata(c, &pk, EVP_PKEY_PUBLIC_KEY
                                     | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS,
                                     p) > 0) {
            EVP_PKEY_CTX_free(c);
            return pk;
        }
        EVP_PKEY_CTX_free(c);
        ERR_clear_error();
        pk = NULL;
    }
    c = EVP_PKEY_CTX_new_from_name(ctx, alg, prop);
    if (c == NULL || EVP_PKEY_keygen_init(c) <= 0
            || EVP_PKEY_keygen(c, &pk) <= 0) {
        EVP_PKEY_CTX_free(c);
        return NULL;
    }
    EVP_PKEY_CTX_free(c);
    if (EVP_PKEY_set1_encoded_public_key(pk, enc, enclen) <= 0) {
        EVP_PKEY_free(pk);
        return NULL;
    }
    return pk;
}

/*
 * Load every provider of `roles` into `ctx`, required (interop tests: see
 * hybrid_test_require_peer). Fills `l` (may be NULL) for the caller to iterate;
 * returns the count, 0 (reported) if the roles list none or one fails to load.
 * Every CI job that runs such a test builds the default peers as a required
 * step (test/setup_oqs_interop.sh builds oqsprovider).
 */
static inline size_t hybrid_test_roles_require(OSSL_LIB_CTX *ctx,
                                               unsigned roles,
                                               const char *test,
                                               HYBRID_TEST_LIST *l)
{
    HYBRID_TEST_LIST own;
    char env[HYBRID_TEST_LIST_BUF];
    size_t i;

    if (l == NULL)
        l = &own;
    if (hybrid_test_roles_list(roles, l) == 0) {
        fprintf(stderr, "FAIL: %s: no usable %s list\n", test,
                hybrid_test_roles_env(roles, env, sizeof(env)));
        return 0;
    }
    for (i = 0; i < l->n; i++)
        if (hybrid_test_require_peer(ctx, l->name[i], test) == NULL)
            return 0;
    return l->n;
}

/*
 * Load every provider of `roles` into `ctx`, best effort: for tests that use
 * them only as component sources and self-skip rows whose components are
 * absent. Returns how many loaded.
 */
static inline size_t hybrid_test_roles_load(OSSL_LIB_CTX *ctx, unsigned roles)
{
    HYBRID_TEST_LIST l;
    size_t i, n = 0;

    hybrid_test_roles_list(roles, &l);
    for (i = 0; i < l.n; i++)
        n += hybrid_test_load(ctx, l.name[i]) != NULL;
    ERR_clear_error();
    return n;
}

/*
 * A libctx loading the same role providers as the hybrid provider's private
 * component context in hybrid_test_app_ctx(), for probing which components it
 * can fetch (avail_util.h): built from the same inputs as that cnf's
 * component-providers (the role list) and component-path
 * (hybrid_test_modules_dir()). Best effort per provider, like the private
 * context itself. Free with hybrid_test_libctx_free(). NULL on failure.
 */
static inline OSSL_LIB_CTX *hybrid_test_component_mirror(void)
{
    OSSL_LIB_CTX *mirror = OSSL_LIB_CTX_new();

    if (mirror == NULL)
        return NULL;
    OSSL_PROVIDER_set_default_search_path(mirror, hybrid_test_modules_dir());
    hybrid_test_roles_load(mirror, HYBRID_TEST_ALL);
    ERR_clear_error();
    return mirror;
}

#endif /* HYBRID_TEST_PROV_UTIL_H */
