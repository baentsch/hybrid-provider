/*
 * Copyright 2026 The hybrid-provider Authors
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.apache.org/licenses/LICENSE-2.0
 */

/*
 * Hybrid components from a PKCS#11 token (TESTING.md "Components from a
 * PKCS#11 token"). The token provider (HYBRID_TEST_PKCS11_PROVIDER, OpenSSL's
 * pkcs11-provider) fronts the PKCS#11 module HYBRID_TEST_PKCS11_TOKEN_MODULE
 * (a Kryoptic soft token in CI). The test makes a fresh token in a temporary
 * directory, steers each component slot with alg<N>-propquery, and runs every
 * hybrid KEM and signature row whose components the slot's provider offers:
 *
 *   slots          alg1      alg2      what runs
 *   token          classic   std-PQ    keygen, ops, cross vs default, limits
 *   mixed          classic   default   the same
 *   mixed, swapped default   std-PQ    the same
 *   control        default   default   the limits only, as their positive twin
 *
 * "classic" and "std-PQ" are the first providers of the classical and
 * standardized-PQ role lists (prov_util.h); ctest sets both to the token
 * provider. HYBRID_LOG=ops proves which provider served every component.
 * Rows the default provider also serves are crossed against it both ways
 * (the CLAUDE.md baseline) and handshaken over TLS 1.3 with a default-only
 * server. The limits: with a component in the token provider the hybrid key
 * exports no private key, raw or as PKCS#8 (pkcs11-provider never exports a
 * private key); the control slots prove that is the token provider's doing.
 * A seed-keyed row runs only where the token-side provider can take the
 * component keys this provider expands from the seed (a probe), and then
 * exports its seed like any other.
 *
 * PINs are random per run, live only in the token directory (the user PIN in
 * the file the token provider's config names) and are never printed.
 */

#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include "../hybrid_prov.h"
#include "prov_util.h"
#include "key_util.h"
#include "avail_util.h"   /* hybrid_test_row_components */
#include "tls_util.h"     /* hybrid_test_tls_handshake */

#ifndef HYBRID_TEST_DEFAULT_PKCS11_PROVIDER
# define HYBRID_TEST_DEFAULT_PKCS11_PROVIDER ""
#endif
#ifndef HYBRID_TEST_DEFAULT_PKCS11_TOKEN_MODULE
# define HYBRID_TEST_DEFAULT_PKCS11_TOKEN_MODULE ""
#endif

static int passed, failed, skipped;

/* ------------------------------------------------------------------------ */
/* Token setup through the PKCS#11 API (no tool, no other libcrypto)         */
/* ------------------------------------------------------------------------ */

/*
 * The PKCS#11 types and the head of CK_FUNCTION_LIST this test calls, as the
 * OASIS PKCS#11 v3.2 specification (§5, "Function list") fixes them; the
 * order of the entries has not changed since v2.01. Only C_GetFunctionList is
 * looked up by name: a module need not export the others.
 */
typedef unsigned long CK_ULONG;
typedef CK_ULONG CK_RV;
typedef CK_ULONG CK_SLOT_ID;
typedef CK_ULONG CK_FLAGS;
typedef CK_ULONG CK_SESSION_HANDLE;
typedef CK_ULONG CK_USER_TYPE;
typedef unsigned char CK_BYTE;
typedef CK_BYTE CK_BBOOL;
typedef CK_BYTE CK_UTF8CHAR;
typedef void (*CK_ANY_FN)(void);

typedef struct {
    struct { CK_BYTE major, minor; } version;
    CK_RV (*C_Initialize)(void *init_args);
    CK_RV (*C_Finalize)(void *reserved);
    CK_ANY_FN C_GetInfo, C_GetFunctionList;
    CK_RV (*C_GetSlotList)(CK_BBOOL token_present, CK_SLOT_ID *slots,
                           CK_ULONG *count);
    CK_ANY_FN C_GetSlotInfo, C_GetTokenInfo, C_GetMechanismList,
              C_GetMechanismInfo;
    CK_RV (*C_InitToken)(CK_SLOT_ID slot, CK_UTF8CHAR *so_pin, CK_ULONG len,
                         CK_UTF8CHAR *label);
    CK_RV (*C_InitPIN)(CK_SESSION_HANDLE s, CK_UTF8CHAR *pin, CK_ULONG len);
    CK_ANY_FN C_SetPIN;
    CK_RV (*C_OpenSession)(CK_SLOT_ID slot, CK_FLAGS flags, void *app,
                           void *notify, CK_SESSION_HANDLE *s);
    CK_RV (*C_CloseSession)(CK_SESSION_HANDLE s);
    CK_ANY_FN C_CloseAllSessions, C_GetSessionInfo, C_GetOperationState,
              C_SetOperationState;
    CK_RV (*C_Login)(CK_SESSION_HANDLE s, CK_USER_TYPE user, CK_UTF8CHAR *pin,
                     CK_ULONG len);
    CK_RV (*C_Logout)(CK_SESSION_HANDLE s);
} CK_FUNCTION_LIST_HEAD;

#define CKR_OK              0x0UL
#define CKF_RW_SESSION      0x2UL
#define CKF_SERIAL_SESSION  0x4UL
#define CKU_SO              0UL
#define CKU_USER            1UL
#define CK_TOKEN_LABEL_LEN  32      /* CK_TOKEN_INFO.label, blank padded */

#define TOKEN_LABEL   "hybrid-provider test"
/* Random PIN bytes, written as hex. */
#define PIN_BYTES     8
#define PIN_HEX_LEN   (2 * PIN_BYTES)
/* The Kryoptic configuration: its file, located by KRYOPTIC_CONF (Kryoptic's
 * kryoptic.conf(5)), and the one slot it defines, a SQLite token store. */
#define KRYOPTIC_CONF_ENV "KRYOPTIC_CONF"
#define TOKEN_CONF    "kryoptic.conf"
#define TOKEN_DB      "token.sql"
#define TOKEN_SLOT    1
#define USER_PIN_FILE "user.pin"

typedef struct {
    char dir[HYBRID_TEST_PATH_MAX];
    char pin_file[HYBRID_TEST_PATH_MAX];
} TOKEN;

static void hex_pin(char out[PIN_HEX_LEN + 1], const unsigned char *b)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < PIN_BYTES; i++) {
        out[2 * i] = hex[b[i] >> 4];
        out[2 * i + 1] = hex[b[i] & 0xf];
    }
    out[PIN_HEX_LEN] = '\0';
}

/* Write `text` to dir/name with mode 0600; 1 on success. */
static int write_private_file(const char *dir, const char *name,
                              const char *text, char *path, size_t pathsz)
{
    int fd, n = snprintf(path, pathsz, "%s/%s", dir, name);
    size_t len = strlen(text);
    int ok;

    if (n < 0 || (size_t)n >= pathsz
            || (fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600)) < 0)
        return 0;
    ok = write(fd, text, len) == (ssize_t)len;
    return close(fd) == 0 && ok;
}

/* Remove the token directory and everything the token store put in it. */
static void token_remove(TOKEN *t)
{
    char path[HYBRID_TEST_PATH_MAX];
    struct dirent *e;
    DIR *d;

    if (t->dir[0] == '\0' || (d = opendir(t->dir)) == NULL)
        return;
    while ((e = readdir(d)) != NULL)
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0
                && snprintf(path, sizeof(path), "%s/%s", t->dir, e->d_name)
                   < (int)sizeof(path))
            remove(path);
    closedir(d);
    rmdir(t->dir);
    t->dir[0] = '\0';
}

/*
 * A fresh, initialized token: its directory with the token configuration,
 * KRYOPTIC_CONF pointing at it, and the user PIN file. Initialized through the
 * module's own PKCS#11 interface (C_InitToken with an SO PIN, then C_InitPIN),
 * so nothing but the module and this process's libcrypto (for the random
 * PINs) is involved. 1 on success; on failure the reason is printed and the
 * directory removed.
 */
static int token_create(TOKEN *t, const char *module)
{
    CK_RV (*get_list)(CK_FUNCTION_LIST_HEAD **) = NULL;
    CK_FUNCTION_LIST_HEAD *f = NULL;
    CK_SLOT_ID slots[2];
    CK_ULONG nslots = 2;
    CK_SESSION_HANDLE s;
    unsigned char rnd[2 * PIN_BYTES];
    char so_pin[PIN_HEX_LEN + 1], user_pin[PIN_HEX_LEN + 1], pin_line[PIN_HEX_LEN + 2];
    char conf[2 * HYBRID_TEST_PATH_MAX], path[HYBRID_TEST_PATH_MAX];
    CK_UTF8CHAR label[CK_TOKEN_LABEL_LEN];
    const char *step = "token directory", *dl_error = NULL;
    void *h = NULL;
    int ok = 0, inited = 0, n;

    memset(t, 0, sizeof(*t));
    so_pin[0] = user_pin[0] = pin_line[0] = '\0';
    if (hybrid_test_tmpdir(t->dir, sizeof(t->dir), "hybrid_pkcs11") == NULL) {
        t->dir[0] = '\0';
        goto end;
    }
    step = "token configuration";
    n = snprintf(conf, sizeof(conf),
                 "[[slots]]\nslot = %d\ndbtype = \"sqlite\"\n"
                 "dbargs = \"%s/" TOKEN_DB "\"\n", TOKEN_SLOT, t->dir);
    if (n < 0 || (size_t)n >= sizeof(conf)
            || !write_private_file(t->dir, TOKEN_CONF, conf, path, sizeof(path))
            || setenv(KRYOPTIC_CONF_ENV, path, 1) != 0)
        goto end;
    step = "random PINs";
    if (RAND_bytes(rnd, sizeof(rnd)) <= 0)
        goto end;
    hex_pin(so_pin, rnd);
    hex_pin(user_pin, rnd + PIN_BYTES);
    snprintf(pin_line, sizeof(pin_line), "%s\n", user_pin);
    step = "user PIN file";
    if (!write_private_file(t->dir, USER_PIN_FILE, pin_line, t->pin_file,
                            sizeof(t->pin_file)))
        goto end;

    step = "loading the PKCS#11 module";
    if ((h = dlopen(module, RTLD_NOW | RTLD_LOCAL)) == NULL
            || (*(void **)&get_list = dlsym(h, "C_GetFunctionList")) == NULL) {
        dl_error = dlerror();
        goto end;
    }
    step = "C_GetFunctionList";
    if (get_list(&f) != CKR_OK || f == NULL)
        goto end;
    step = "C_Initialize";
    if (f->C_Initialize(NULL) != CKR_OK)
        goto end;
    inited = 1;
    step = "C_GetSlotList (one slot configured)";
    if (f->C_GetSlotList(0, slots, &nslots) != CKR_OK || nslots != 1)
        goto end;
    memset(label, ' ', sizeof(label));
    memcpy(label, TOKEN_LABEL, strlen(TOKEN_LABEL));
    step = "C_InitToken";
    if (f->C_InitToken(slots[0], (CK_UTF8CHAR *)so_pin, PIN_HEX_LEN, label)
            != CKR_OK)
        goto end;
    step = "C_OpenSession";
    if (f->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL,
                         NULL, &s) != CKR_OK)
        goto end;
    step = "C_Login (SO) + C_InitPIN";
    ok = f->C_Login(s, CKU_SO, (CK_UTF8CHAR *)so_pin, PIN_HEX_LEN) == CKR_OK
         && f->C_InitPIN(s, (CK_UTF8CHAR *)user_pin, PIN_HEX_LEN) == CKR_OK;
    f->C_Logout(s);
    f->C_CloseSession(s);
end:
    if (inited)
        f->C_Finalize(NULL);
    if (h != NULL)
        dlclose(h);
    OPENSSL_cleanse(rnd, sizeof(rnd));
    OPENSSL_cleanse(so_pin, sizeof(so_pin));
    OPENSSL_cleanse(user_pin, sizeof(user_pin));
    OPENSSL_cleanse(pin_line, sizeof(pin_line));
    if (!ok) {
        printf("FAIL: token setup: %s (module %s)\n", step, module);
        if (dl_error != NULL)
            printf("  %s\n", dl_error);
        token_remove(t);
    }
    return ok;
}

/* ------------------------------------------------------------------------ */
/* Contexts                                                                  */
/* ------------------------------------------------------------------------ */

/* The slot assignments the rows run under (see the file comment). */
typedef struct {
    const char *name;
    unsigned role[2];     /* the role steering each slot, 0: the platform */
    int limits_only;      /* control: only the limits, which must succeed */
} SLOTS;

static const SLOTS slot_configs[] = {
    { "token",          { HYBRID_TEST_TRAD, HYBRID_TEST_STD }, 0 },
    { "mixed",          { HYBRID_TEST_TRAD, 0 },               0 },
    { "mixed-swapped",  { 0, HYBRID_TEST_STD },                0 },
    { "control",        { 0, 0 },                              1 },
};
#define NSLOTCONF (sizeof(slot_configs) / sizeof(slot_configs[0]))

typedef struct {
    const SLOTS *cfg;
    OSSL_LIB_CTX *ctx;
    const char *prov[2];  /* the provider each slot is steered to */
    int on_token;         /* some slot is the token provider */
} RUN;

/* The first provider of role `role` (0: the platform), from the role lists. */
static const char *slot_provider(unsigned role, HYBRID_TEST_LIST *buf)
{
    if (role == 0)
        return HYBRID_TEST_PLATFORM;
    return hybrid_test_roles_list(role, buf) > 0 ? buf->name[0] : NULL;
}

/* The app context of `cfg`: platform, the token provider (its own section,
 * active before the hybrid provider starts) and the hybrid provider with each
 * slot's alg<N>-propquery. */
static int run_open(RUN *r, const SLOTS *cfg, const char *tokprov,
                    const char *module, const TOKEN *t,
                    HYBRID_TEST_LIST lists[2])
{
    char providers[HYBRID_TEST_LIST_BUF + 16];
    char sections[3 * HYBRID_TEST_PATH_MAX];
    char extra[2 * HYBRID_TEST_PROPQ_MAX + 128];
    size_t i;

    memset(r, 0, sizeof(*r));
    r->cfg = cfg;
    for (i = 0; i < 2; i++) {
        if ((r->prov[i] = slot_provider(cfg->role[i], &lists[i])) == NULL) {
            printf("FAIL: %s: no provider in the alg%zu role list\n",
                   cfg->name, i + 1);
            return 0;
        }
        r->on_token |= strcmp(r->prov[i], tokprov) == 0;
    }
    snprintf(providers, sizeof(providers), "%s = tok\n", tokprov);
    snprintf(sections, sizeof(sections),
             "[tok]\n"
             "pkcs11-module-path = %s\n"
             "pkcs11-module-token-pin = file:%s\n"
             /* initialize the token at load, so its mechanisms (which decide
              * the provider's operations) are known when the hybrid provider
              * probes what it can serve */
             "pkcs11-module-load-behavior = early\n"
             "activate = 1\n", module, t->pin_file);
    snprintf(extra, sizeof(extra),
             "alg1-propquery = provider=%s\nalg2-propquery = provider=%s\n"
             "cede-to-default = no\n", r->prov[0], r->prov[1]);
    r->ctx = hybrid_test_cnf_ctx_ex(providers, sections, extra);
    if (r->ctx == NULL || !OSSL_PROVIDER_available(r->ctx, tokprov)) {
        printf("FAIL: %s: the token provider %s is not loaded (not on "
               "OPENSSL_MODULES?)\n", cfg->name, tokprov);
        OSSL_LIB_CTX_free(r->ctx);
        r->ctx = NULL;
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------------ */
/* HYBRID_LOG=ops capture                                                    */
/* ------------------------------------------------------------------------ */

#define LOG_MAX 65536

/*
 * Each check runs with stderr redirected to a temporary file, because that is
 * where the hybrid provider writes its HYBRID_LOG=ops lines: log_check() reads
 * them back to prove which provider served each component. Anything else
 * written there (a component provider's own diagnostics) is shown when the
 * check fails (capture_dump), so nothing a failure leaves behind is lost.
 */
typedef struct {
    int saved, fd;
    char path[HYBRID_TEST_PATH_MAX];
    char text[LOG_MAX];
} CAPTURE;

static int capture_begin(CAPTURE *c)
{
    FILE *f = hybrid_test_tmpfile(c->path, sizeof(c->path), "hybrid_pkcs11_log");

    c->saved = c->fd = -1;
    c->text[0] = '\0';
    if (f == NULL)
        return 0;
    fclose(f);
    fflush(stderr);
    if ((c->fd = open(c->path, O_RDWR | O_TRUNC)) < 0
            || (c->saved = dup(fileno(stderr))) < 0
            || dup2(c->fd, fileno(stderr)) < 0) {
        if (c->fd >= 0)
            close(c->fd);
        if (c->saved >= 0)
            close(c->saved);
        remove(c->path);
        return 0;
    }
    return 1;
}

static void capture_end(CAPTURE *c)
{
    ssize_t n;

    fflush(stderr);
    dup2(c->saved, fileno(stderr));
    close(c->saved);
    lseek(c->fd, 0, SEEK_SET);
    n = read(c->fd, c->text, sizeof(c->text) - 1);
    c->text[n > 0 ? n : 0] = '\0';
    close(c->fd);
    remove(c->path);
}

/* Show what a failed check wrote to stderr, indented. */
static void capture_dump(const CAPTURE *c)
{
    const char *p = c->text, *e;

    if (*p == '\0')
        return;
    printf("  stderr during the check:\n");
    for (; *p != '\0'; p = *e != '\0' ? e + 1 : e) {
        e = p + strcspn(p, "\n");
        printf("    %.*s\n", (int)(e - p), p);
    }
}

/*
 * Every "hybrid: <op> <alg>: c1@p1 c2@p2" line of `alg` in the capture names
 * each component in slot order (comp[i], optionally ":<group>") with the
 * provider of its slot, and `op` occurs at least `min` times. 1 if so; else
 * prints why.
 */
static int log_check(const RUN *r, const char *text, const char *alg,
                     const char *op, int min)
{
    const char *comp[HYBRID_MAX_COMP];
    size_t ncomp = hybrid_test_row_components(alg, comp);
    char head[128];
    const char *p = text;
    int seen = 0;

    snprintf(head, sizeof(head), "hybrid: %s %s: ", op, alg);
    while ((p = strstr(p, head)) != NULL) {
        const char *tok = p + strlen(head);
        size_t i;

        for (i = 0; i < ncomp; i++) {
            size_t len = strcspn(tok, " \n"), cl = strlen(comp[i]);
            const char *at = memchr(tok, '@', len);
            size_t pl = strlen(r->prov[i]);

            if (at == NULL || strncmp(tok, comp[i], cl) != 0
                    || (tok[cl] != '@' && tok[cl] != ':')
                    || (size_t)(tok + len - at - 1) != pl
                    || strncmp(at + 1, r->prov[i], pl) != 0) {
                printf("FAIL: %s %s: component %zu not served by %s: %.*s\n",
                       op, alg, i + 1, r->prov[i], (int)strcspn(p, "\n"), p);
                return 0;
            }
            tok += len + (tok[len] == ' ');
        }
        seen++;
        p = tok;
    }
    if (seen < min) {
        printf("FAIL: %s %s: %d HYBRID_LOG line(s), expected %d\n", op, alg,
               seen, min);
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------------ */
/* Rows                                                                      */
/* ------------------------------------------------------------------------ */

static void result(int ok)
{
    if (ok) {
        printf("ok\n");
        passed++;
    } else {
        failed++;
    }
}

/* Why `alg` cannot run under r's slots, or NULL: a slot's provider does not
 * offer one of its components (`groups[i]`: its EC curve, or NULL), a
 * capability probe (CONTRIBUTING.md "Skips and notes in tests"). A curve is
 * probed by generating a key on it: a token supports a set of curves, while
 * the key type it registers ("EC") is the same for all. */
static const char *row_unavailable(const RUN *r, const char *alg,
                                   const char *const groups[2])
{
    static char why[HYBRID_TEST_LABEL_MAX];
    const char *comp[HYBRID_MAX_COMP];
    char prop[HYBRID_TEST_PROPQ_MAX];
    size_t i, n = hybrid_test_row_components(alg, comp);
    EVP_PKEY *probe;

    if (!hybrid_test_offers(r->ctx, alg, HYBRID_TEST_PROPQ))
        return "not served by the hybrid provider here";
    if (n != 2)
        return "not a two-component row";
    for (i = 0; i < n; i++) {
        hybrid_test_propq(prop, r->prov[i], 0);
        if (!hybrid_test_offers(r->ctx, comp[i], prop)) {
            snprintf(why, sizeof(why), "%s does not offer %s", r->prov[i],
                     comp[i]);
            return why;
        }
        if (groups[i] == NULL)
            continue;
        probe = EVP_PKEY_Q_keygen(r->ctx, prop, comp[i], groups[i]);
        ERR_clear_error();
        if (probe == NULL) {
            snprintf(why, sizeof(why), "%s cannot generate %s:%s", r->prov[i],
                     comp[i], groups[i]);
            return why;
        }
        EVP_PKEY_free(probe);
    }
    return NULL;
}

/* The platform's name for our `alg`, if it serves the hybrid KEM. */
static const char *platform_kem_name(const RUN *r, const char *alg)
{
    const char *old = hybrid_test_old_name(alg);

    if (hybrid_test_registers(r->ctx, HYBRID_TEST_PLATFORM, OSSL_OP_KEM, alg))
        return alg;
    if (old != NULL
            && hybrid_test_registers(r->ctx, HYBRID_TEST_PLATFORM, OSSL_OP_KEM,
                                     old))
        return old;
    return NULL;
}

/* `k`'s raw public key imported into the provider `prop` selects as `alg`;
 * its own export of it equals `enc` (the key-material round trip). */
static EVP_PKEY *pub_into(OSSL_LIB_CTX *ctx, const char *alg, const char *prop,
                          const unsigned char *enc, size_t enclen)
{
    EVP_PKEY *pk = hybrid_test_import_encoded_pub(ctx, alg, prop, enc, enclen);
    unsigned char *back = NULL;
    size_t backlen;

    if (pk == NULL)
        return NULL;
    backlen = EVP_PKEY_get1_encoded_public_key(pk, &back);
    if (backlen != enclen || memcmp(back, enc, enclen) != 0) {
        EVP_PKEY_free(pk);
        pk = NULL;
    }
    OPENSSL_free(back);
    return pk;
}

/*
 * A hybrid KEM row: keygen; encapsulation to a public-only copy and
 * decapsulation (the TLS shape); and, where the platform serves the hybrid,
 * the cross both ways with the public keys round-tripping byte for byte.
 */
static int kem_row(const RUN *r, const char *alg, CAPTURE *cap)
{
    const char *dname = platform_kem_name(r, alg);
    EVP_PKEY *hk = NULL, *hpub = NULL, *dk = NULL, *dpub = NULL, *hpub_d = NULL;
    unsigned char *enc = NULL, *denc = NULL;
    size_t enclen = 0, denclen = 0;
    int ok = 1, ops;

    printf("  %-14s %-24s kem%s ... ", r->cfg->name, alg,
           dname != NULL ? " + cross" : "");
    fflush(stdout);
    if (!capture_begin(cap)) {
        printf("FAIL: cannot capture stderr\n");
        return 0;
    }
    hk = hybrid_test_keygen(r->ctx, alg);
    enclen = hk != NULL ? EVP_PKEY_get1_encoded_public_key(hk, &enc) : 0;
    hpub = enclen > 0 ? pub_into(r->ctx, alg, HYBRID_TEST_PROPQ, enc, enclen)
                      : NULL;
    ok = hpub != NULL && hybrid_test_kem_agree(r->ctx, hpub, HYBRID_TEST_PROPQ,
                                               hk, HYBRID_TEST_PROPQ);
    if (ok && dname != NULL) {
        /* default encapsulates to the hybrid key, hybrid decapsulates */
        hpub_d = pub_into(r->ctx, dname, HYBRID_TEST_PLATFORM_PROPQ, enc, enclen);
        ok = hpub_d != NULL
             && hybrid_test_kem_agree(r->ctx, hpub_d, HYBRID_TEST_PLATFORM_PROPQ,
                                      hk, HYBRID_TEST_PROPQ);
        /* hybrid encapsulates to a default key, default decapsulates */
        dk = ok ? hybrid_test_keygen_from(r->ctx, dname,
                                          HYBRID_TEST_PLATFORM_PROPQ) : NULL;
        denclen = dk != NULL ? EVP_PKEY_get1_encoded_public_key(dk, &denc) : 0;
        dpub = denclen > 0 ? pub_into(r->ctx, alg, HYBRID_TEST_PROPQ, denc,
                                      denclen) : NULL;
        ok = ok && dpub != NULL
             && hybrid_test_kem_agree(r->ctx, dpub, HYBRID_TEST_PROPQ, dk,
                                      HYBRID_TEST_PLATFORM_PROPQ);
    }
    capture_end(cap);
    if (!ok) {
        printf("FAIL: %s\n", hk == NULL ? "keygen" : hpub == NULL
               ? "public key import / round trip" : "shared secrets differ or "
               "an operation failed");
        ERR_print_errors_fp(stdout);
        capture_dump(cap);
    }
    ops = dname != NULL ? 2 : 1;   /* self + (hybrid-side of) each cross */
    ok = ok && log_check(r, cap->text, alg, "keygen", 1)
         && log_check(r, cap->text, alg, "encapsulate", ops)
         && log_check(r, cap->text, alg, "decapsulate", ops);
    ERR_clear_error();
    EVP_PKEY_free(hk);
    EVP_PKEY_free(hpub);
    EVP_PKEY_free(hpub_d);
    EVP_PKEY_free(dk);
    EVP_PKEY_free(dpub);
    OPENSSL_free(enc);
    OPENSSL_free(denc);
    return ok;
}

/* A hybrid signature row: keygen, then the signature self-check (sign,
 * verify, refuse a changed message; key_util.h). */
static int sig_row(const RUN *r, const char *alg, CAPTURE *cap)
{
    EVP_PKEY *k = NULL;
    int ok;

    printf("  %-14s %-24s sig ... ", r->cfg->name, alg);
    fflush(stdout);
    if (!capture_begin(cap)) {
        printf("FAIL: cannot capture stderr\n");
        return 0;
    }
    k = hybrid_test_keygen(r->ctx, alg);
    ok = k != NULL && hybrid_test_sig_selfcheck(r->ctx, k, HYBRID_TEST_PROPQ);
    capture_end(cap);
    if (!ok) {
        printf("FAIL: %s\n", k == NULL ? "keygen" : "sign / verify");
        ERR_print_errors_fp(stdout);
        capture_dump(cap);
    }
    ok = ok && log_check(r, cap->text, alg, "keygen", 1)
         && log_check(r, cap->text, alg, "sign", 1)
         && log_check(r, cap->text, alg, "verify", 1);
    ERR_clear_error();
    EVP_PKEY_free(k);
    return ok;
}

/*
 * Whether the hybrid private key exports: as the raw parameter (`priv_param`:
 * OSSL_PKEY_PARAM_PRIV_KEY, a seed-keyed row's HYBRID_PKEY_PARAM_SEED) and as
 * a PKCS#8 file, while the public key always does. `expect` says which:
 *   - 0 with a component in the token provider: pkcs11-provider creates its
 *     private keys sensitive (CKA_SENSITIVE) and its key export never hands
 *     out a private key, whatever the token, so the hybrid key cannot export
 *     its private half either;
 *   - 1 under the control slots (no component there), which proves that the
 *     refusal comes from the token provider, and for a seed-keyed row, whose
 *     private key is the seed this provider holds.
 * KEM rows have no key-file encoder unless built with HYBRID_KEM_ENCODERS, so
 * the file check runs where the provider encodes the row.
 */
static int limits_row(const RUN *r, const char *alg, const char *priv_param,
                      int expect, CAPTURE *cap)
{
    EVP_PKEY *k = NULL;
    OSSL_PARAM *pub = NULL, *kp = NULL;
    int has_priv = 0, file_ok = -1, ok = 0;
    BIO *mem = NULL;

    printf("  %-14s %-24s private key %s ... ", r->cfg->name, alg,
           expect ? "exports" : "does not export");
    fflush(stdout);
    if (!capture_begin(cap)) {
        printf("FAIL: cannot capture stderr\n");
        return 0;
    }
    if ((k = hybrid_test_keygen(r->ctx, alg)) != NULL) {
        ok = EVP_PKEY_todata(k, EVP_PKEY_PUBLIC_KEY, &pub) > 0
             && OSSL_PARAM_locate(pub, OSSL_PKEY_PARAM_PUB_KEY) != NULL;
        has_priv = EVP_PKEY_todata(k, EVP_PKEY_KEYPAIR, &kp) > 0
                   && OSSL_PARAM_locate(kp, priv_param) != NULL;
        if (hybrid_test_spki_encoder(r->ctx, alg, HYBRID_TEST_PROV)
                && (mem = BIO_new(BIO_s_mem())) != NULL)
            file_ok = PEM_write_bio_PrivateKey_ex(mem, k, NULL, NULL, 0, NULL,
                                                  NULL, r->ctx, NULL) > 0;
    }
    capture_end(cap);
    if (k == NULL)
        printf("FAIL: keygen\n");
    else if (!ok)
        printf("FAIL: the public key does not export\n");
    else if (has_priv != expect)
        printf("FAIL: the raw private key %s\n",
               has_priv ? "exports" : "does not export");
    else if (file_ok == !expect)
        printf("FAIL: the PKCS#8 key file %s\n",
               file_ok ? "is written" : "is not written");
    ok = ok && has_priv == expect && file_ok != !expect;
    if (!ok) {
        ERR_print_errors_fp(stdout);
        capture_dump(cap);
    }
    ERR_clear_error();
    ok = ok && log_check(r, cap->text, alg, "keygen", 1);
    OSSL_PARAM_clear_free(kp);
    OSSL_PARAM_free(pub);
    BIO_free(mem);
    EVP_PKEY_free(k);
    return ok;
}

/*
 * Whether the provider `prop` selects builds a usable key pair of component
 * `comp` (on curve `group`, or NULL) from a private value alone, as a
 * seed-keyed row needs (hybrid_kem_cfrg[].t_nseed): there this provider holds
 * the seed and imports each component key it expands, an ML-KEM seed (FIPS
 * 203 d || z), an X25519 / X448 private key, an EC private scalar, and then
 * uses the component's public key. A random value stands in for the expanded
 * one. Cached like component_generates.
 */
#define SEEDED_PROBE_LEN 64          /* the ML-KEM seed; enough for the rest */
#define PROBE_CACHE_MAX  64          /* distinct (provider, component) pairs */

static int component_imports_private(OSSL_LIB_CTX *ctx, const char *prop,
                                     const char *comp, const char *group)
{
    static struct {
        char key[HYBRID_TEST_LABEL_MAX];
        int ok;
    } cache[PROBE_CACHE_MAX];
    static size_t ncache;
    unsigned char v[SEEDED_PROBE_LEN], *pub = NULL;
    char key[HYBRID_TEST_LABEL_MAX];
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *c = NULL;
    EVP_PKEY *k = NULL;
    BIGNUM *scalar = NULL;
    size_t i;
    int ok;

    snprintf(key, sizeof(key), "%s|%s|%s", prop, comp,
             group != NULL ? group : "");
    for (i = 0; i < ncache; i++)
        if (strcmp(cache[i].key, key) == 0)
            return cache[i].ok;
    if (RAND_bytes(v, sizeof(v)) <= 0)
        return 0;
    if (strcmp(comp, "X25519") == 0 || strcmp(comp, "X448") == 0) {
        k = EVP_PKEY_new_raw_private_key_ex(ctx, comp, prop, v,
                                            strcmp(comp, "X25519") == 0
                                            ? 32 : 56);
    } else if ((c = EVP_PKEY_CTX_new_from_name(ctx, comp, prop)) != NULL
               && EVP_PKEY_fromdata_init(c) > 0
               && (bld = OSSL_PARAM_BLD_new()) != NULL) {
        int built;

        if (group != NULL) {
            /* a small scalar is valid on every curve */
            built = (scalar = BN_bin2bn(v, 16, NULL)) != NULL
                    && OSSL_PARAM_BLD_push_utf8_string(bld,
                           OSSL_PKEY_PARAM_GROUP_NAME, group, 0)
                    && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY,
                                              scalar);
        } else {
            built = OSSL_PARAM_BLD_push_octet_string(bld,
                        OSSL_PKEY_PARAM_ML_KEM_SEED, v, sizeof(v));
        }
        if (built && (params = OSSL_PARAM_BLD_to_param(bld)) != NULL)
            EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, params);
    }
    ok = k != NULL && EVP_PKEY_get1_encoded_public_key(k, &pub) > 0;
    OPENSSL_free(pub);
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(scalar);
    OPENSSL_cleanse(v, sizeof(v));
    ERR_clear_error();
    if (ncache < PROBE_CACHE_MAX) {
        memcpy(cache[ncache].key, key, sizeof(key));
        cache[ncache++].ok = ok;
    }
    return ok;
}

/* Why the seed-keyed row `row` cannot run under r's slots (a token-side
 * component provider cannot take an expanded private key), or NULL. */
static const char *seeded_unavailable(const RUN *r, const HYBRID_KEM_INFO *row)
{
    static char why[HYBRID_TEST_LABEL_MAX];
    char prop[HYBRID_TEST_PROPQ_MAX];
    size_t i;

    for (i = 0; i < row->n_comp && i < 2; i++) {
        if (strcmp(r->prov[i], HYBRID_TEST_PLATFORM) == 0)
            continue;
        hybrid_test_propq(prop, r->prov[i], 0);
        if (!component_imports_private(r->ctx, prop, row->component[i].name,
                                       row->component[i].group)) {
            snprintf(why, sizeof(why), "seed-keyed: %s builds no usable %s key "
                     "from an imported private value", r->prov[i],
                     row->component[i].name);
            return why;
        }
    }
    return NULL;
}

/* TLS 1.3 over hybrid group `alg`: the client generates its share and
 * decapsulates under r's slots; the server is a default-only context serving
 * the same group natively. */
static int tls_row(const RUN *r, const char *alg, int codepoint,
                   OSSL_LIB_CTX *srv, CAPTURE *cap)
{
    char why[HYBRID_TEST_TLS_WHY_MAX];
    int ok;

    printf("  %-14s %-24s TLS 1.3 vs default server ... ", r->cfg->name, alg);
    fflush(stdout);
    if (!capture_begin(cap)) {
        printf("FAIL: cannot capture stderr\n");
        return 0;
    }
    ok = hybrid_test_tls_handshake(srv, NULL, r->ctx, "?" HYBRID_TEST_PROPQ,
                                   alg, codepoint, why, sizeof(why));
    capture_end(cap);
    if (!ok) {
        printf("FAIL: %s\n", why);
        ERR_print_errors_fp(stdout);
        capture_dump(cap);
    }
    ok = ok && log_check(r, cap->text, alg, "keygen", 1)
         && log_check(r, cap->text, alg, "decapsulate", 1);
    ERR_clear_error();
    return ok;
}

static void run_rows(const RUN *r, OSSL_LIB_CTX *srv, CAPTURE *cap)
{
    const char *why;
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        const HYBRID_KEM_INFO *row = &hybrid_kem_table[i];
        const char *groups[2] = { row->component[0].group,
                                  row->component[1].group };
        int seeded = hybrid_kem_cfrg[i].t_nseed != 0;

        if ((why = row_unavailable(r, row->hybrid_name, groups)) != NULL) {
            /* the slot's provider does not offer a component (a capability
             * the token or this OpenSSL lacks): nothing to steer */
            printf("  %-14s %-24s SKIP (%s)\n", r->cfg->name, row->hybrid_name,
                   why);
            skipped++;
            continue;
        }
        if (seeded && (why = seeded_unavailable(r, row)) != NULL) {
            /* the slot's provider cannot take the component key this
             * provider expands from the seed (a capability probe) */
            printf("  %-14s %-24s SKIP (%s)\n", r->cfg->name, row->hybrid_name,
                   why);
            skipped++;
            continue;
        }
        if (!r->cfg->limits_only) {
            result(kem_row(r, row->hybrid_name, cap));
            /* TLS needs the default-only server to serve the group under the
             * same name (one group name configures both ends) */
            if (row->tls_codepoint != 0) {
                const char *dname = platform_kem_name(r, row->hybrid_name);

                if (dname != NULL && strcmp(dname, row->hybrid_name) == 0) {
                    result(tls_row(r, row->hybrid_name, row->tls_codepoint,
                                   srv, cap));
                } else if (dname != NULL) {
                    printf("  %-14s %-24s TLS SKIP (the default provider "
                           "names the group %s)\n", r->cfg->name,
                           row->hybrid_name, dname);
                    skipped++;
                }
            }
        }
        result(limits_row(r, row->hybrid_name,
                          seeded ? HYBRID_PKEY_PARAM_SEED
                                 : OSSL_PKEY_PARAM_PRIV_KEY,
                          seeded || !r->on_token, cap));
    }
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *row = &hybrid_sig_table[i];
        const char *groups[2] = { row->alg1_group, row->alg2_group };

        if ((why = row_unavailable(r, row->hybrid_name, groups)) != NULL) {
            /* as above */
            printf("  %-14s %-24s SKIP (%s)\n", r->cfg->name, row->hybrid_name,
                   why);
            skipped++;
            continue;
        }
        if (!r->cfg->limits_only)
            result(sig_row(r, row->hybrid_name, cap));
        result(limits_row(r, row->hybrid_name, OSSL_PKEY_PARAM_PRIV_KEY,
                          !r->on_token, cap));
    }
}

/* ------------------------------------------------------------------------ */

int main(void)
{
    const char *tokprov = getenv("HYBRID_TEST_PKCS11_PROVIDER");
    const char *module = getenv("HYBRID_TEST_PKCS11_TOKEN_MODULE");
    HYBRID_TEST_LIST lists[2];
    OSSL_LIB_CTX *srv = NULL;
    static CAPTURE cap;
    int token_passed = 0;
    TOKEN tok;
    size_t i;

    if (tokprov == NULL || *tokprov == '\0')
        tokprov = HYBRID_TEST_DEFAULT_PKCS11_PROVIDER;
    if (module == NULL || *module == '\0')
        module = HYBRID_TEST_DEFAULT_PKCS11_TOKEN_MODULE;
    printf("hybrid components from a PKCS#11 token\n");
    if (*tokprov == '\0' || *module == '\0') {
        printf("FAIL: HYBRID_TEST_PKCS11_PROVIDER / "
               "HYBRID_TEST_PKCS11_TOKEN_MODULE unset (test/setup_pkcs11_interop.sh "
               "prints the CMake options)\n");
        return 1;
    }
    if (setenv("HYBRID_LOG", "ops", 1) != 0 || !token_create(&tok, module))
        return 1;

    /* The server side of the TLS rows: the platform alone. */
    srv = OSSL_LIB_CTX_new();
    if (srv == NULL || hybrid_test_load_platform(srv) == NULL) {
        printf("FAIL: platform context\n");
        failed++;
        goto end;
    }
    for (i = 0; i < NSLOTCONF; i++) {
        RUN r;
        int before = passed;

        if (!run_open(&r, &slot_configs[i], tokprov, module, &tok, lists)) {
            failed++;
            continue;
        }
        if (i == 0) {
            hybrid_test_print_versions(r.ctx);
            printf("  slots: alg1 %s, alg2 %s\n", r.prov[0], r.prov[1]);
            if (!r.on_token) {
                /* the roles must steer to the token, else nothing here is
                 * about the token (ctest sets them) */
                printf("FAIL: the role lists do not name the token provider "
                       "%s\n", tokprov);
                failed++;
            }
        }
        run_rows(&r, srv, &cap);
        if (r.on_token)
            token_passed += passed - before;
        OSSL_LIB_CTX_free(r.ctx);
    }
    if (token_passed == 0) {
        printf("FAIL: no check with a component on the token passed\n");
        failed++;
    }
end:
    hybrid_test_libctx_free(srv);
    token_remove(&tok);
    printf("Results: %d passed, %d failed, %d skipped\n", passed, failed,
           skipped);
    return hybrid_test_exit(passed, failed, skipped);
}
