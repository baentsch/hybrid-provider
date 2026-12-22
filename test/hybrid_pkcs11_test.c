/*
 * Copyright 2026 hybrid-provider contributors
 *
 * Licensed under the Apache License 2.0 (the "License"). You may not use
 * this file except in compliance with the License. You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.apache.org/licenses/LICENSE-2.0
 */

/*
 * Hybrid components from a PKCS#11 token (TESTING.md "Components from a
 * PKCS#11 token"). The token provider (HYBRID_TEST_PKCS11_PROVIDER, OpenSSL's
 * pkcs11-provider) fronts the PKCS#11 module HYBRID_TEST_PKCS11_TOKEN_MODULE,
 * a token of kind HYBRID_TEST_PKCS11_TOKEN (the token table below: Kryoptic,
 * NSS softokn); ctest runs the test once per configured token. The test makes
 * a fresh token in a temporary directory and runs every row of every family
 * (hybrid KEMs and signatures, with HYBRID_COMPOSITE the composite ones; any
 * number of components) under four slot setups, which say where each kind of
 * component comes from:
 *
 *   setup          classical  std-PQ    exp-PQ   what runs
 *   token          classic    std-PQ    exp      keygen, ops, cross, limits
 *   mixed          classic    default   exp      the same
 *   mixed-swapped  default    std-PQ    exp      the same
 *   control        default    default   exp      the limits only, as their
 *                                                positive twin
 *
 * "classic" and "std-PQ" are the one provider of the classical and of the
 * standardized-PQ role list (prov_util.h), which ctest sets to the token
 * provider; a list naming more fails. "exp" is, per component, the first
 * provider of the experimental-PQ role list that offers it (exp_provider): it
 * serves the components no token has (FrodoKEM, BIKE, HQC, Falcon, MAYO,
 * ...), today oqsprovider made PQ-only (OQS_CEDE_HYBRIDS), and any provider
 * added to that list serves what it has. A component's kind is probed
 * (component_kind). Each row's slots (alg1-, alg2-, alg3-propquery ...)
 * follow its components' kinds, so a row with no component on the token runs
 * only under control.
 * A row whose PQ components are all experimental adds to the token only its
 * classical components; under a setup with the token it runs only where it
 * puts a classical component there that no other row of its family has run
 * there, or as the first of its family from its experimental provider
 * (cover_*). Rows mixing token and experimental PQ
 * components always run. HYBRID_LOG=ops proves which provider served every
 * component.
 * Rows the default provider also serves are crossed against it both ways (the
 * CLAUDE.md baseline) and handshaken over TLS 1.3 with a default-only server.
 * Every row must bind each component: a KEM ciphertext with one component's
 * part from another encapsulation must not decapsulate to the same secret
 * (kem_self), and a signature with a byte changed in either component
 * signature must not verify with a public-only copy. Signature rows are also
 * crossed both ways with their platform twin (the token components from the
 * platform instead; sig_row).
 * The limits: with a component in the token provider the hybrid key exports
 * no private key, raw or as PKCS#8 (pkcs11-provider never exports a private
 * key); encapsulating to the key pair itself fails with a key-exchange or
 * RSA-OAEP component there (pkcs11-provider takes only a public-key object as
 * a key-exchange peer, and encrypts with the object it is given); the control
 * slots prove both are the token provider's doing. After the rows, the token
 * must still hold the generated private keys (token objects). A seed-keyed
 * row runs only where the token-side provider can take the component keys
 * this provider expands from the seed (a probe), and then exports its seed
 * like any other. A component the token cannot generate skips its rows only
 * if it is one of the token's listed gaps (the token table), and every slot
 * setup with the token must pass checks.
 *
 * PINs are random per run, live only in the token directory (the user PIN in
 * the file the token provider's config names) and are never printed.
 */

#include <dirent.h>
#include <stdarg.h>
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
#ifdef HYBRID_COMPOSITE
# include "../composite_sig_prov.h"
# include "../composite_kem_prov.h"
#endif
#include "avail_util.h"   /* hybrid_test_is_classical */
#include "tls_util.h"     /* hybrid_test_tls_handshake */

#ifndef HYBRID_TEST_DEFAULT_PKCS11_PROVIDER
# define HYBRID_TEST_DEFAULT_PKCS11_PROVIDER ""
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
typedef CK_ULONG CK_OBJECT_HANDLE;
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
    CK_ANY_FN C_GetSlotInfo;
    CK_RV (*C_GetTokenInfo)(CK_SLOT_ID slot, void *info);
    CK_ANY_FN C_GetMechanismList, C_GetMechanismInfo;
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
    CK_ANY_FN C_CreateObject, C_CopyObject, C_DestroyObject, C_GetObjectSize,
              C_GetAttributeValue, C_SetAttributeValue;
    CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE s, void *tmpl, CK_ULONG n);
    CK_RV (*C_FindObjects)(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE *objs,
                           CK_ULONG max, CK_ULONG *count);
    CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE s);
} CK_FUNCTION_LIST_HEAD;

/* CK_ATTRIBUTE (PKCS#11 v3.2 §3.4), a search template entry. */
typedef struct {
    CK_ULONG type;
    void *pValue;
    CK_ULONG ulValueLen;
} CK_ATTRIBUTE;

/* CK_C_INITIALIZE_ARGS (PKCS#11 v3.2 §5.4): mutex callbacks, flags and
 * pReserved, which NSS softokn reads as its library parameters. */
typedef struct {
    CK_ANY_FN CreateMutex, DestroyMutex, LockMutex, UnlockMutex;
    CK_FLAGS flags;
    void *pReserved;
} CK_C_INITIALIZE_ARGS_HEAD;

/* CK_TOKEN_INFO (PKCS#11 v3.2 §3.2), unchanged since v2.01: C_GetTokenInfo
 * writes all of it; the test reads its flags. */
typedef struct {
    CK_UTF8CHAR label[32], manufacturerID[32], model[16], serialNumber[16];
    CK_FLAGS flags;
    CK_ULONG ulMaxSessionCount, ulSessionCount, ulMaxRwSessionCount,
             ulRwSessionCount, ulMaxPinLen, ulMinPinLen, ulTotalPublicMemory,
             ulFreePublicMemory, ulTotalPrivateMemory, ulFreePrivateMemory;
    struct { CK_BYTE major, minor; } hardwareVersion, firmwareVersion;
    CK_UTF8CHAR utcTime[16];
} CK_TOKEN_INFO;

#define CKR_OK              0x0UL
#define CKR_USER_ALREADY_LOGGED_IN         0x100UL
#define CKR_CRYPTOKI_ALREADY_INITIALIZED   0x191UL
#define CKA_CLASS           0x0UL
#define CKA_TOKEN           0x1UL
#define CKO_PRIVATE_KEY     0x3UL
#define CKF_OS_LOCKING_OK   0x2UL
#define CKF_RW_SESSION      0x2UL
#define CKF_SERIAL_SESSION  0x4UL
#define CKU_SO              0UL
#define CKU_USER            1UL
#define CKF_WRITE_PROTECTED 0x2UL   /* CK_TOKEN_INFO.flags */
#define CK_TOKEN_LABEL_LEN  32      /* CK_TOKEN_INFO.label, blank padded */

#define TOKEN_LABEL   "hybrid-provider test"
/* Random PIN bytes, written as hex: a PIN string holds the hex digits and
 * the NUL, a line of the PIN file the hex digits, '\n' and the NUL. */
#define PIN_BYTES     8
#define PIN_HEX_LEN   (2 * PIN_BYTES)
#define PIN_STR_SIZE  (PIN_HEX_LEN + 1)
#define PIN_LINE_SIZE (PIN_HEX_LEN + 2)
#define USER_PIN_FILE "user.pin"
/* Room for a token's library parameters and its token-provider cnf lines. */
#define TOKEN_TEXT_MAX (2 * HYBRID_TEST_PATH_MAX)

typedef struct token_kind_st TOKEN_KIND;

typedef struct {
    const TOKEN_KIND *kind;
    char dir[HYBRID_TEST_PATH_MAX];
    char pin_file[HYBRID_TEST_PATH_MAX];
    char init_args[TOKEN_TEXT_MAX];   /* library parameters; "" for none */
    char cnf[TOKEN_TEXT_MAX];         /* extra token-provider cnf lines */
    CK_SLOT_ID slot;                  /* the slot holding the test's keys */
} TOKEN;

/*
 * A kind of token: how it is configured in its directory, how its user PIN is
 * set the first time, and the components it is known not to generate (its
 * gaps, "<key type>" or "<key type>:<curve>", NULL-terminated). A token-side
 * component that does not generate skips its rows only if it is a listed gap,
 * and fails otherwise, as does a listed gap that does generate: a broken
 * component never passes for a missing one. A listed gap that no row probes
 * fails the run (gaps_unprobed).
 */
struct token_kind_st {
    const char *name;
    int (*configure)(TOKEN *t);
    int so_pin;                 /* 1: C_InitToken sets an SO PIN first;
                                 * 0: a new store's SO PIN is empty */
    const char *const *gaps;
};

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

/* 1 iff snprintf's result `n` fit a buffer of `size`. */
static int fits(int n, size_t size)
{
    return n >= 0 && (size_t)n < size;
}

/*
 * Kryoptic: one slot with a SQLite store, in its configuration file, which
 * KRYOPTIC_CONF locates (kryoptic.conf(5)).
 */
#define KRYOPTIC_CONF_ENV  "KRYOPTIC_CONF"
#define KRYOPTIC_CONF      "kryoptic.conf"
#define KRYOPTIC_DB        "token.sql"
#define KRYOPTIC_SLOT      1

static int kryoptic_configure(TOKEN *t)
{
    char conf[TOKEN_TEXT_MAX], path[HYBRID_TEST_PATH_MAX];

    return fits(snprintf(conf, sizeof(conf),
                         "[[slots]]\nslot = %d\ndbtype = \"sqlite\"\n"
                         "dbargs = \"%s/" KRYOPTIC_DB "\"\n", KRYOPTIC_SLOT,
                         t->dir), sizeof(conf))
           && write_private_file(t->dir, KRYOPTIC_CONF, conf, path,
                                 sizeof(path))
           && setenv(KRYOPTIC_CONF_ENV, path, 1) == 0;
}

/*
 * NSS softokn: its key database in the token directory, named by the library
 * parameters (NSS's softoken/pkcs11.c, sftk_getParameters), which this test
 * passes in C_Initialize and the token provider in pkcs11-module-init-args.
 */
static int softokn_configure(TOKEN *t)
{
    return fits(snprintf(t->init_args, sizeof(t->init_args),
                         "configDir=sql:%s", t->dir), sizeof(t->init_args))
           && fits(snprintf(t->cnf, sizeof(t->cnf),
                            "pkcs11-module-init-args = %s\n", t->init_args),
                   sizeof(t->cnf));
}

/* Kryoptic refuses brainpool curves (CKR_CURVE_NOT_SUPPORTED, as its own tests
 * assert). */
static const char *const kryoptic_gaps[] = {
    "EC:brainpoolP256r1", "EC:brainpoolP384r1", "EC:brainpoolP512r1", NULL
};
/* NSS's freebl implements the curves P-256, P-384, P-521 and curve25519
 * (lib/freebl/ecl): no brainpool, no X448, no Ed448. An "imported:" entry is
 * a component whose public key, made elsewhere and imported into the token
 * provider, does not verify there (component_verifies_imported): on softokn
 * an Ed25519 public key. */
static const char *const softokn_gaps[] = {
    "X448", "ED448", "EC:brainpoolP256r1", "EC:brainpoolP384r1",
    "EC:brainpoolP512r1", "imported:ED25519", NULL
};

static const TOKEN_KIND token_kinds[] = {
    { "kryoptic", kryoptic_configure, 1, kryoptic_gaps },
    { "softokn", softokn_configure, 0, softokn_gaps },
};
#define NTOKEN_KINDS (sizeof(token_kinds) / sizeof(token_kinds[0]))

static const TOKEN_KIND *token_kind(const char *name)
{
    size_t i;

    for (i = 0; i < NTOKEN_KINDS; i++)
        if (strcmp(name, token_kinds[i].name) == 0)
            return &token_kinds[i];
    return NULL;
}

static void hex_pin(char out[PIN_STR_SIZE], const unsigned char *b)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < PIN_BYTES; i++) {
        out[2 * i] = hex[b[i] >> 4];
        out[2 * i + 1] = hex[b[i] & 0xf];
    }
    out[PIN_HEX_LEN] = '\0';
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
                && fits(snprintf(path, sizeof(path), "%s/%s", t->dir,
                                 e->d_name), sizeof(path)))
            remove(path);
    closedir(d);
    rmdir(t->dir);
    t->dir[0] = '\0';
}

/*
 * The slot among slots[0..n) whose token can hold keys: the one token not
 * write-protected (CK_TOKEN_INFO.flags). A module may add slots that cannot
 * (softokn's crypto-only slot, which has no key database). 1 if there is
 * exactly one such slot, written to *slot.
 */
static int pick_slot(const CK_FUNCTION_LIST_HEAD *f, const CK_SLOT_ID *slots,
                     CK_ULONG n, CK_SLOT_ID *slot)
{
    CK_TOKEN_INFO info;
    CK_ULONG i, found = 0;

    for (i = 0; i < n; i++)
        if (f->C_GetTokenInfo(slots[i], &info) == CKR_OK
                && (info.flags & CKF_WRITE_PROTECTED) == 0) {
            *slot = slots[i];
            found++;
        }
    return found == 1;
}

/*
 * The token's PKCS#11 module, loaded and initialized with its library
 * parameters (TOKEN.init_args).
 */
typedef struct {
    void *h;
    CK_FUNCTION_LIST_HEAD *f;
    int inited;                 /* this process initialized it */
} MODULE;

/* NULL on success, else the step that failed (*dl_error: dlerror's text). A
 * module some other part of this process (the token provider) still has
 * initialized is used as it is. */
static const char *module_open(MODULE *m, const TOKEN *t, const char *module,
                               const char **dl_error)
{
    CK_RV (*get_list)(CK_FUNCTION_LIST_HEAD **) = NULL;
    CK_C_INITIALIZE_ARGS_HEAD args;
    CK_RV rv;

    memset(m, 0, sizeof(*m));
    if ((m->h = dlopen(module, RTLD_NOW | RTLD_LOCAL)) == NULL
            || (*(void **)&get_list = dlsym(m->h, "C_GetFunctionList")) == NULL) {
        *dl_error = dlerror();
        return "loading the PKCS#11 module";
    }
    if (get_list(&m->f) != CKR_OK || m->f == NULL)
        return "C_GetFunctionList";
    memset(&args, 0, sizeof(args));
    args.flags = CKF_OS_LOCKING_OK;
    args.pReserved = t->init_args[0] != '\0' ? (void *)t->init_args : NULL;
    rv = m->f->C_Initialize(&args);
    if (rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED)
        return "C_Initialize";
    m->inited = rv == CKR_OK;
    return NULL;
}

static void module_close(MODULE *m)
{
    if (m->inited)
        m->f->C_Finalize(NULL);
    if (m->h != NULL)
        dlclose(m->h);
    memset(m, 0, sizeof(*m));
}

/*
 * A fresh, initialized token of kind `k`: its directory with the token's
 * configuration and the user PIN file. The user PIN is set through the
 * module's own PKCS#11 interface (C_InitToken with an SO PIN where the token
 * has one, then C_Login as SO and C_InitPIN), so nothing but the module and
 * this process's libcrypto (for the random PINs) is involved. 1 on success; on
 * failure the reason is printed and the directory removed.
 */
#define MAX_SLOTS 8

static int token_create(TOKEN *t, const TOKEN_KIND *k, const char *module)
{
    MODULE m = { NULL, NULL, 0 };
    CK_FUNCTION_LIST_HEAD *f;
    CK_SLOT_ID slots[MAX_SLOTS];
    CK_ULONG nslots = MAX_SLOTS;
    CK_SESSION_HANDLE s;
    unsigned char rnd[2 * PIN_BYTES];
    char so_pin[PIN_STR_SIZE], user_pin[PIN_STR_SIZE];
    char pin_line[PIN_LINE_SIZE];
    CK_UTF8CHAR label[CK_TOKEN_LABEL_LEN];
    const char *step = "token directory", *dl_error = NULL;
    size_t cnflen;
    int ok = 0;

    memset(t, 0, sizeof(*t));
    t->kind = k;
    so_pin[0] = user_pin[0] = pin_line[0] = '\0';
    if (hybrid_test_tmpdir(t->dir, sizeof(t->dir), "hybrid_pkcs11") == NULL) {
        t->dir[0] = '\0';
        goto end;
    }
    step = "token configuration";
    if (!k->configure(t))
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

    if ((step = module_open(&m, t, module, &dl_error)) != NULL)
        goto end;
    f = m.f;
    step = "C_GetSlotList (one slot whose token can hold keys)";
    if (f->C_GetSlotList(1, slots, &nslots) != CKR_OK
            || !pick_slot(f, slots, nslots, &t->slot))
        goto end;
    /* the token provider would otherwise use the first slot with a token */
    step = "token provider configuration";
    cnflen = strlen(t->cnf);
    if (!fits(snprintf(t->cnf + cnflen, sizeof(t->cnf) - cnflen,
                       "pkcs11-module-default-slot-id = %lu\n", t->slot),
              sizeof(t->cnf) - cnflen))
        goto end;
    if (k->so_pin) {
        memset(label, ' ', sizeof(label));
        memcpy(label, TOKEN_LABEL, strlen(TOKEN_LABEL));
        step = "C_InitToken";
        if (f->C_InitToken(t->slot, (CK_UTF8CHAR *)so_pin,
                           PIN_HEX_LEN, label) != CKR_OK)
            goto end;
    }
    step = "C_OpenSession";
    if (f->C_OpenSession(t->slot, CKF_SERIAL_SESSION | CKF_RW_SESSION,
                         NULL, NULL, &s) != CKR_OK)
        goto end;
    step = "C_Login (SO) + C_InitPIN";
    ok = f->C_Login(s, CKU_SO, (CK_UTF8CHAR *)so_pin,
                    k->so_pin ? PIN_HEX_LEN : 0) == CKR_OK
         && f->C_InitPIN(s, (CK_UTF8CHAR *)user_pin, PIN_HEX_LEN) == CKR_OK;
    f->C_Logout(s);
    f->C_CloseSession(s);
end:
    module_close(&m);
    OPENSSL_cleanse(rnd, sizeof(rnd));
    OPENSSL_cleanse(so_pin, sizeof(so_pin));
    OPENSSL_cleanse(user_pin, sizeof(user_pin));
    OPENSSL_cleanse(pin_line, sizeof(pin_line));
    if (!ok) {
        printf("FAIL: %s token setup: %s (module %s)\n", k->name, step, module);
        if (dl_error != NULL)
            printf("  %s\n", dl_error);
        token_remove(t);
    }
    return ok;
}

/*
 * How many private-key objects the token holds (CKA_TOKEN set), looked up
 * through the module as the user; -1 on failure, with the reason printed.
 * After the run, with every key freed and every context gone, a count > 0
 * shows that a generated component key is created on the token and stays
 * there (pkcs11-provider generates asymmetric keys with CKA_TOKEN set and has
 * no session-only option for them).
 */
#define FIND_BATCH 64

static long token_private_keys(const TOKEN *t, const char *module)
{
    static const CK_ULONG cls = CKO_PRIVATE_KEY;
    static const CK_BBOOL yes = 1;
    CK_ATTRIBUTE tmpl[2] = {
        { CKA_CLASS, (void *)&cls, sizeof(cls) },
        { CKA_TOKEN, (void *)&yes, sizeof(yes) },
    };
    CK_OBJECT_HANDLE objs[FIND_BATCH];
    CK_ULONG got;
    CK_SESSION_HANDLE s;
    CK_RV rv;
    MODULE m;
    char pin[PIN_LINE_SIZE];
    const char *step, *dl_error = NULL;
    long count = -1;
    FILE *pf;
    size_t len = 0;

    pin[0] = '\0';
    if ((step = module_open(&m, t, module, &dl_error)) != NULL)
        goto end;
    step = "reading the user PIN file";
    if ((pf = fopen(t->pin_file, "r")) == NULL)
        goto end;
    if (fgets(pin, sizeof(pin), pf) != NULL)
        len = strcspn(pin, "\n");
    fclose(pf);
    if (len == 0)
        goto end;
    step = "C_OpenSession + C_Login (user)";
    if (m.f->C_OpenSession(t->slot, CKF_SERIAL_SESSION, NULL, NULL, &s)
            != CKR_OK)
        goto end;
    rv = m.f->C_Login(s, CKU_USER, (CK_UTF8CHAR *)pin, len);
    if (rv == CKR_OK || rv == CKR_USER_ALREADY_LOGGED_IN) {
        step = "C_FindObjects";
        if (m.f->C_FindObjectsInit(s, tmpl, 2) == CKR_OK) {
            count = 0;
            do {
                if (m.f->C_FindObjects(s, objs, FIND_BATCH, &got) != CKR_OK) {
                    count = -1;
                    break;
                }
                count += (long)got;
            } while (got > 0);
            m.f->C_FindObjectsFinal(s);
        }
        if (rv == CKR_OK)
            m.f->C_Logout(s);
    }
    m.f->C_CloseSession(s);
end:
    module_close(&m);
    OPENSSL_cleanse(pin, sizeof(pin));
    if (count < 0) {
        printf("FAIL: counting the token's keys: %s\n", step);
        if (dl_error != NULL)
            printf("  %s\n", dl_error);
    }
    return count;
}

/* ------------------------------------------------------------------------ */
/* Contexts                                                                  */
/* ------------------------------------------------------------------------ */

/*
 * One row of any family as the slots see it: its components in slot order
 * (alg1 first; a composite's classical half is alg1), each as HYBRID_LOG=ops
 * names it (comp) and as the provider generates it (keytype, with its curve or
 * RSA modulus), and whether it is a native KEM (pair_encaps_row).
 */
enum { FAM_KEM, FAM_SIG, FAM_CKEM, FAM_CSIG };

typedef struct {
    const char *name;
    int family;
    size_t n;
    const char *comp[HYBRID_MAX_COMP], *keytype[HYBRID_MAX_COMP],
               *group[HYBRID_MAX_COMP];
    int bits[HYBRID_MAX_COMP], is_kem[HYBRID_MAX_COMP];
    size_t ct[HYBRID_MAX_COMP];  /* KEM: each component's ciphertext part, in
                                  * wire order (the size tables) */
    int seeded;              /* the private key is a seed (hybrid_kem_cfrg) */
    int tls_codepoint;       /* a hybrid KEM's TLS group, else 0 */
    const char *priv_param;  /* the private key's raw parameter */
} ROW;

static void row_kem(ROW *w, size_t i)
{
    const HYBRID_KEM_INFO *t = &hybrid_kem_table[i];
    size_t k;

    memset(w, 0, sizeof(*w));
    w->name = t->hybrid_name;
    w->family = FAM_KEM;
    w->n = t->n_comp;
    for (k = 0; k < w->n; k++) {
        w->comp[k] = w->keytype[k] = t->component[k].name;
        w->group[k] = t->component[k].group;
        w->bits[k] = hybrid_sizes_modulus_bits(w->comp[k], &hybrid_kem_sizes[i],
                                               (unsigned)k);
        w->is_kem[k] = t->component[k].is_kem;
        w->ct[k] = hybrid_kem_sizes[i].comp[t->wire[k]].ct;
    }
    w->seeded = hybrid_kem_cfrg[i].t_nseed != 0;
    w->tls_codepoint = t->tls_codepoint;
    w->priv_param = w->seeded ? HYBRID_PKEY_PARAM_SEED
                              : OSSL_PKEY_PARAM_PRIV_KEY;
}

static void row_sig(ROW *w, size_t i)
{
    const HYBRID_SIG_INFO *t = &hybrid_sig_table[i];
    size_t k;

    memset(w, 0, sizeof(*w));
    w->name = t->hybrid_name;
    w->family = FAM_SIG;
    w->n = 2;
    w->comp[0] = w->keytype[0] = t->alg1_name;
    w->group[0] = t->alg1_group;
    w->comp[1] = w->keytype[1] = t->alg2_name;
    w->group[1] = t->alg2_group;
    for (k = 0; k < w->n; k++)
        w->bits[k] = hybrid_sizes_modulus_bits(w->comp[k], &hybrid_sig_sizes[i],
                                               (unsigned)k);
    w->priv_param = OSSL_PKEY_PARAM_PRIV_KEY;
}

#ifdef HYBRID_COMPOSITE
static void row_composite(ROW *w, const COMPOSITE_INFO *t)
{
    memset(w, 0, sizeof(*w));
    w->name = t->name;
    w->family = t->family == COMPOSITE_FAMILY_KEM ? FAM_CKEM : FAM_CSIG;
    w->n = 2;
    w->comp[HYBRID_COMP_ALG1] = t->trad_alg;
    w->keytype[HYBRID_COMP_ALG1] = composite_trad_keytype(t);
    w->group[HYBRID_COMP_ALG1] = t->trad_group;
    w->bits[HYBRID_COMP_ALG1] = t->trad_rsa_bits;
    /* ECDH / X25519 / X448 take a peer key, RSA-OAEP encrypts with the key
     * it is given: neither is a native KEM (pair_encaps_row) */
    w->is_kem[HYBRID_COMP_ALG1] = 0;
    w->comp[HYBRID_COMP_ALG2] = w->keytype[HYBRID_COMP_ALG2] = t->pq_alg;
    w->is_kem[HYBRID_COMP_ALG2] = 1;
    /* the ciphertext is the PQ part, then the classical one */
    w->ct[0] = t->sizes->pq_ct;
    w->ct[1] = t->sizes->trad_ct;
    w->priv_param = OSSL_PKEY_PARAM_PRIV_KEY;
}
#endif

/* The number of rows of all families, and the i-th of them into *w. */
static size_t rows_count(void)
{
    size_t n = HYBRID_KEM_ALG_COUNT + HYBRID_SIG_ALG_COUNT;

#ifdef HYBRID_COMPOSITE
    n += COMPOSITE_KEM_ALG_COUNT + COMPOSITE_SIG_ALG_COUNT;
#endif
    return n;
}

static void row_get(ROW *w, size_t i)
{
    if (i < HYBRID_KEM_ALG_COUNT) {
        row_kem(w, i);
        return;
    }
    i -= HYBRID_KEM_ALG_COUNT;
    if (i < HYBRID_SIG_ALG_COUNT) {
        row_sig(w, i);
        return;
    }
#ifdef HYBRID_COMPOSITE
    i -= HYBRID_SIG_ALG_COUNT;
    if (i < COMPOSITE_KEM_ALG_COUNT)
        row_composite(w, &composite_kem_table[i]);
    else
        row_composite(w, &composite_sig_table[i - COMPOSITE_KEM_ALG_COUNT]);
#endif
}

/*
 * What a component is, which decides where a slot setup takes it from:
 * classical (avail_util.h's frozen list), standardized PQ (one the platform
 * serves: ML-KEM, ML-DSA, SLH-DSA from OpenSSL 3.5), or experimental PQ (any
 * other, an EXP-role provider's). curveSM2, which the platform serves from
 * 4.0 and is not on the frozen list, counts as standardized; no token
 * serves it.
 */
enum { KIND_TRAD, KIND_STD, KIND_EXP, NKIND };

static int component_kind(OSSL_LIB_CTX *platform, const char *keytype)
{
    if (hybrid_test_is_classical(keytype))
        return KIND_TRAD;
    return hybrid_test_offers(platform, keytype, HYBRID_TEST_PLATFORM_PROPQ)
           ? KIND_STD : KIND_EXP;
}

/* The slot setups the rows run under (see the file comment): the role each
 * kind of component comes from, 0 for the platform. */
typedef struct {
    const char *name;
    unsigned role[NKIND];
    int limits_only;      /* control: only the limits, which must succeed */
} SLOTS;

#define TRAD HYBRID_TEST_TRAD
#define STD  HYBRID_TEST_STD
#define EXP  HYBRID_TEST_EXP
static const SLOTS slot_configs[] = {
    /*                   classical std-PQ exp-PQ */
    { "token",         { TRAD,     STD,   EXP }, 0 },
    { "mixed",         { TRAD,     0,     EXP }, 0 },
    { "mixed-swapped", { 0,        STD,   EXP }, 0 },
    { "control",       { 0,        0,     EXP }, 1 },
};
#undef TRAD
#undef STD
#undef EXP
#define NSLOTCONF (sizeof(slot_configs) / sizeof(slot_configs[0]))

/* One row under one slot setup. */
typedef struct {
    const SLOTS *cfg;
    const ROW *row;
    OSSL_LIB_CTX *ctx;
    const char *prov[HYBRID_MAX_COMP];  /* each slot's provider */
    const char *token;    /* the token provider */
    int on_token;         /* some slot is the token provider */
    const TOKEN_KIND *kind;   /* the token's kind (its name, its gaps) */
    /* The platform twin: the same slots with every component the token
     * serves taken from the platform instead (NULL under control). */
    OSSL_LIB_CTX *twin_ctx;
    const char *twin_prov[HYBRID_MAX_COMP];
} RUN;

/* The first provider of role `role` (0: the platform), from the role lists. */
static const char *slot_provider(unsigned role, HYBRID_TEST_LIST *buf)
{
    if (role == 0)
        return HYBRID_TEST_PLATFORM;
    return hybrid_test_roles_list(role, buf) > 0 ? buf->name[0] : NULL;
}

/*
 * The provider an experimental-PQ component comes from: the first provider of
 * the role list `l` that offers `keytype` in `probe` (every provider of the
 * list loaded), so each provider of the list serves what it has. If none
 * does, the list's first: the row then skips, naming it (row_unavailable).
 * The classical and standardized-PQ slots stay with their list's first
 * provider, the token, which only its configured context can probe.
 */
static const char *exp_provider(OSSL_LIB_CTX *probe, const HYBRID_TEST_LIST *l,
                                const char *keytype)
{
    char prop[HYBRID_TEST_PROPQ_MAX];
    size_t i;

    for (i = 0; i < l->n; i++)
        if (hybrid_test_offers(probe, keytype,
                               hybrid_test_propq(prop, l->name[i], 0)))
            return l->name[i];
    return l->name[0];
}

/*
 * What the rows of one setup have run on the token, for the rows whose PQ
 * components are all experimental: those add to the token only classical
 * components, which other rows of their family may already run there. Each
 * classical component counts with its curve or modulus. A family also counts
 * once per experimental provider, so its first row from each runs.
 */
#define COVER_MAX 128

typedef struct {
    size_t n, nfirst;
    struct {
        int family;
        const char *keytype, *group;
        int bits;
    } e[COVER_MAX];
    struct {
        int family;
        const char *prov;
    } first[COVER_MAX];
} COVER;

static int same_str(const char *a, const char *b)
{
    return a == b || (a != NULL && b != NULL && strcmp(a, b) == 0);
}

static int cover_has(const COVER *c, const ROW *w, size_t k)
{
    size_t i;

    for (i = 0; i < c->n; i++)
        if (c->e[i].family == w->family && c->e[i].bits == w->bits[k]
                && same_str(c->e[i].keytype, w->keytype[k])
                && same_str(c->e[i].group, w->group[k]))
            return 1;
    return 0;
}

static int cover_first_has(const COVER *c, int family, const char *prov)
{
    size_t i;

    for (i = 0; i < c->nfirst; i++)
        if (c->first[i].family == family && strcmp(c->first[i].prov, prov) == 0)
            return 1;
    return 0;
}

/* Appends to buf (size sz, *off used) like snprintf; 0 if it does not fit. */
static int append(char *buf, size_t sz, size_t *off, const char *fmt, ...)
{
    va_list ap;
    int r;

    va_start(ap, fmt);
    r = vsnprintf(buf + *off, sz - *off, fmt, ap);
    va_end(ap);
    if (r < 0 || (size_t)r >= sz - *off)
        return 0;
    *off += (size_t)r;
    return 1;
}

/*
 * The app context for slots steered to prov[0..n-1]: platform, the token
 * provider (its own section, active before the hybrid provider starts), any
 * other provider a slot names (an EXP-role peer), and the hybrid provider
 * with alg<N>-propquery per slot. NULL, said why, on failure.
 */
static OSSL_LIB_CTX *ctx_open(const char *const prov[], size_t n,
                              const char *tokprov, const char *module,
                              const TOKEN *t)
{
    char providers[(HYBRID_MAX_COMP + 1) * (HYBRID_TEST_LIST_BUF + 16)];
    char sections[3 * HYBRID_TEST_PATH_MAX + TOKEN_TEXT_MAX
                  + HYBRID_MAX_COMP * 32];
    char extra[HYBRID_MAX_COMP * (HYBRID_TEST_PROPQ_MAX + 32) + 64];
    size_t po = 0, so = 0, eo = 0, i, j;
    OSSL_LIB_CTX *ctx;
    int ok;

    ok = append(providers, sizeof(providers), &po, "%s = tok\n", tokprov)
         && append(sections, sizeof(sections), &so,
                   "[tok]\n"
                   "pkcs11-module-path = %s\n"
                   "pkcs11-module-token-pin = file:%s\n"
                   /* initialize the token at load, so its mechanisms (which
                    * decide the provider's operations) are known when the
                    * hybrid provider probes what it can serve */
                   "pkcs11-module-load-behavior = early\n"
                   "%s"
                   "activate = 1\n", module, t->pin_file, t->cnf);
    for (i = 0; ok && i < n; i++) {
        int seen = strcmp(prov[i], HYBRID_TEST_PLATFORM) == 0
                   || strcmp(prov[i], tokprov) == 0;

        for (j = 0; j < i && !seen; j++)
            seen = strcmp(prov[i], prov[j]) == 0;
        if (!seen)
            ok = append(providers, sizeof(providers), &po, "%s = peer%zu\n",
                        prov[i], i)
                 && append(sections, sizeof(sections), &so,
                           "[peer%zu]\nactivate = 1\n", i);
        ok = ok && append(extra, sizeof(extra), &eo,
                          "alg%zu-propquery = provider=%s\n", i + 1, prov[i]);
    }
    ok = ok && append(extra, sizeof(extra), &eo, "cede-to-default = no\n");
    if (!ok) {
        printf("FAIL: the provider configuration does not fit\n");
        return NULL;
    }
    ctx = hybrid_test_cnf_ctx_ex(providers, sections, extra);
    for (i = 0; ctx != NULL && i <= n; i++) {
        const char *name = i < n ? prov[i] : tokprov;

        if (!OSSL_PROVIDER_available(ctx, name)) {
            printf("FAIL: provider %s is not loaded (not on "
                   "OPENSSL_MODULES?)\n", name);
            OSSL_LIB_CTX_free(ctx);
            ctx = NULL;
        }
    }
    if (ctx == NULL && i == 0)
        printf("FAIL: cannot load the providers' configuration\n");
    return ctx;
}

/*
 * The contexts of one slot setup, one per distinct slot assignment of its
 * rows (rows differ in the number and the kinds of their components), opened
 * on first use and freed with the setup.
 */
#define CTX_CACHE_MAX 32

typedef struct {
    size_t n;
    struct {
        size_t n;
        const char *prov[HYBRID_MAX_COMP];
        OSSL_LIB_CTX *ctx;
    } e[CTX_CACHE_MAX];
} CTX_CACHE;

static OSSL_LIB_CTX *ctx_for(CTX_CACHE *c, const RUN *r, const char *module,
                             const TOKEN *t)
{
    size_t i, k;

    for (i = 0; i < c->n; i++) {
        for (k = 0; k < r->row->n && c->e[i].n == r->row->n; k++)
            if (strcmp(c->e[i].prov[k], r->prov[k]) != 0)
                break;
        if (c->e[i].n == r->row->n && k == r->row->n)
            return c->e[i].ctx;
    }
    if (c->n == CTX_CACHE_MAX) {
        printf("FAIL: more than %d slot assignments (raise CTX_CACHE_MAX)\n",
               CTX_CACHE_MAX);
        return NULL;
    }
    c->e[c->n].n = r->row->n;
    memcpy(c->e[c->n].prov, r->prov, sizeof(r->prov));
    if ((c->e[c->n].ctx = ctx_open(r->prov, r->row->n, r->token, module,
                                   t)) == NULL)
        return NULL;
    return c->e[c->n++].ctx;
}

static void ctx_cache_free(CTX_CACHE *c)
{
    size_t i;

    for (i = 0; i < c->n; i++)
        OSSL_LIB_CTX_free(c->e[i].ctx);
    c->n = 0;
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
 * Every "hybrid: <op> <alg>: c1@p1 c2@p2 ..." line of `alg` in the capture
 * names each component in slot order (as the row names it, optionally
 * ":<group>") with the provider of its slot, and `op` occurs at least `min`
 * times. 1 if so; else prints why.
 */
static int log_check(const RUN *r, const char *text, const char *alg,
                     const char *op, int min)
{
    char head[128];
    const char *p = text;
    int seen = 0;

    snprintf(head, sizeof(head), "hybrid: %s %s: ", op, alg);
    while ((p = strstr(p, head)) != NULL) {
        const char *tok = p + strlen(head);
        size_t i;

        for (i = 0; i < r->row->n; i++) {
            const char *comp = r->row->comp[i];
            size_t len = strcspn(tok, " \n"), cl = strlen(comp);
            const char *at = memchr(tok, '@', len);
            size_t pl = strlen(r->prov[i]);

            if (at == NULL || strncmp(tok, comp, cl) != 0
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

/*
 * Whether the provider `prop` selects generates a key of component `comp`
 * (on curve `group`, or NULL; of an RSA modulus of `bits`, or 0) as the
 * hybrid provider generates it: row_unavailable's probe of the token itself.
 * Generation is the probe because
 *   - every check of a row starts with key generation in the slot's provider,
 *     so it is the precondition itself;
 *   - PKCS#11 has no query for curves: one key-generation mechanism covers
 *     every curve of a key type (CKM_EC_KEY_PAIR_GEN, CKM_EC_MONTGOMERY_KEY_
 *     PAIR_GEN for X25519 and X448), and CK_MECHANISM_INFO gives only a key
 *     size range and flags; pkcs11-provider's key managers are a fixed list.
 * Cached per provider and component: each probe makes a key on the token.
 */
#define PROBE_CACHE_MAX 64          /* distinct (provider, component) pairs */

static int component_generates(OSSL_LIB_CTX *ctx, const char *prop,
                               const char *comp, const char *group, int bits)
{
    static struct {
        char key[HYBRID_TEST_LABEL_MAX];
        int ok;
    } cache[PROBE_CACHE_MAX];
    static size_t ncache;
    char key[HYBRID_TEST_LABEL_MAX];
    EVP_PKEY *k;
    size_t i;
    int ok;

    snprintf(key, sizeof(key), "%s|%s|%s|%d", prop, comp,
             group != NULL ? group : "", bits);
    for (i = 0; i < ncache; i++)
        if (strcmp(cache[i].key, key) == 0)
            return cache[i].ok;
    k = hybrid_test_component_keygen(ctx, comp, prop, group, bits);
    ok = k != NULL;
    EVP_PKEY_free(k);
    ERR_clear_error();
    if (ncache < PROBE_CACHE_MAX) {
        memcpy(cache[ncache].key, key, sizeof(key));
        cache[ncache++].ok = ok;
    }
    return ok;
}

/*
 * Whether `label` ("<key type>[:<curve>]") is a listed gap of r's token,
 * recording that the gap was probed: a listed gap no row probes during the
 * run fails it too (gaps_unprobed), so the list holds nothing stale.
 */
#define GAPS_MAX 16                 /* entries of a token's gap list */

static unsigned char gap_probed[GAPS_MAX];

static int token_gap(const RUN *r, const char *label)
{
    const char *const *gaps = r->kind->gaps;
    size_t i;

    for (i = 0; i < GAPS_MAX && gaps != NULL && gaps[i] != NULL; i++)
        if (strcmp(gaps[i], label) == 0) {
            gap_probed[i] = 1;
            return 1;
        }
    return 0;
}

/* The listed gaps of `k` no row probed (each printed as a FAIL); a list
 * longer than GAPS_MAX counts as one. */
static int gaps_unprobed(const TOKEN_KIND *k)
{
    size_t i;
    int n = 0;

    for (i = 0; k->gaps != NULL && k->gaps[i] != NULL; i++) {
        if (i == GAPS_MAX) {
            printf("FAIL: %s lists more than %d gaps (raise GAPS_MAX)\n",
                   k->name, GAPS_MAX);
            return n + 1;
        }
        if (!gap_probed[i]) {
            printf("FAIL: %s's listed gap %s was never probed: no check on "
                   "the token needed it, drop it from the token table\n",
                   k->name, k->gaps[i]);
            n++;
        }
    }
    return n;
}

/* Why r's row cannot run under its slots, or NULL (capability probes,
 * CONTRIBUTING.md "Skips and notes in tests"): a slot's provider has no key
 * manager for one of its components (pkcs11-provider's are a fixed list,
 * whatever the token), or the token cannot generate the component as the
 * hybrid provider does (component_generates) and it is a listed gap of the
 * token. *fail is set, and the reason returned, when the generation probe
 * contradicts the gap list (the caller fails the row). */
static const char *row_unavailable(const RUN *r, int *fail)
{
    static char why[HYBRID_TEST_LABEL_MAX];
    const ROW *w = r->row;
    char prop[HYBRID_TEST_PROPQ_MAX], label[HYBRID_TEST_LABEL_MAX];
    size_t i;
    int gap, gen;

    *fail = 0;
    if (!hybrid_test_offers(r->ctx, w->name, HYBRID_TEST_PROPQ))
        return "not served by the hybrid provider here";
    for (i = 0; i < w->n; i++) {
        hybrid_test_propq(prop, r->prov[i], 0);
        if (!hybrid_test_offers(r->ctx, w->keytype[i], prop)) {
            snprintf(why, sizeof(why), "%s does not offer %s", r->prov[i],
                     w->keytype[i]);
            return why;
        }
        if (strcmp(r->prov[i], r->token) != 0)
            continue;
        snprintf(label, sizeof(label), "%s%s%s", w->keytype[i],
                 w->group[i] != NULL ? ":" : "",
                 w->group[i] != NULL ? w->group[i] : "");
        gap = token_gap(r, label);
        gen = component_generates(r->ctx, prop, w->keytype[i], w->group[i],
                                  w->bits[i]);
        if (gen && !gap)
            continue;
        *fail = gen || !gap;
        snprintf(why, sizeof(why), gen ? "%s generates %s, listed as a gap of "
                                         "this token: update its gaps"
                                   : gap ? "%s cannot generate %s (a gap of "
                                           "this token)"
                                         : "%s cannot generate %s, not a gap "
                                           "of this token",
                 r->kind->name, label);
        return why;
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

/* `k`'s public key bytes into *out (OPENSSL_free): the TLS key-share form a
 * hybrid key encodes, else the raw parameter it exports (a composite key has
 * only that). Their length, 0 on failure. */
static size_t pub_bytes(const EVP_PKEY *k, unsigned char **out)
{
    size_t len = EVP_PKEY_get1_encoded_public_key((EVP_PKEY *)k, out);
    OSSL_PARAM *params = NULL;
    const OSSL_PARAM *p;
    const void *data;

    ERR_clear_error();
    if (len > 0)
        return len;
    *out = NULL;
    if (EVP_PKEY_todata(k, EVP_PKEY_PUBLIC_KEY, &params) > 0
            && (p = OSSL_PARAM_locate_const(params,
                                            OSSL_PKEY_PARAM_PUB_KEY)) != NULL
            && OSSL_PARAM_get_octet_string_ptr(p, &data, &len) > 0
            && (*out = OPENSSL_memdup(data, len)) == NULL)
        len = 0;
    if (*out == NULL)
        len = 0;
    OSSL_PARAM_free(params);
    return len;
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
    backlen = pub_bytes(pk, &back);
    if (backlen != enclen || memcmp(back, enc, enclen) != 0) {
        EVP_PKEY_free(pk);
        pk = NULL;
    }
    OPENSSL_free(back);
    return pk;
}

/* r's slots, the platform twin's instead (for log_check). */
static RUN twin_of(const RUN *r)
{
    RUN tw = *r;

    memcpy(tw.prov, r->twin_prov, sizeof(tw.prov));
    tw.ctx = r->twin_ctx;
    return tw;
}

/*
 * Encapsulation to `pub` and decapsulation with `k` (both in r's slots) agree,
 * and with any one component's part of the ciphertext (w->ct, wire order)
 * taken from a second encapsulation, decapsulation fails or yields another
 * secret: a round trip alone also passes a combiner that drops a component's
 * secret. A spliced part is a valid ciphertext of its own (an EC point stays
 * on the curve), so the check holds for every kind of component. Where the
 * combiner also hashes part of the ciphertext (X-Wing, CFRG, composite), the
 * splice changes the secret through the hash too; the KATs pin those
 * combiners. The parts must add up to the ciphertext. *why says which step
 * failed.
 */
static int kem_self(const RUN *r, EVP_PKEY *pub, EVP_PKEY *k, const char **why)
{
    const ROW *w = r->row;
    unsigned char *ct = NULL, *ct2 = NULL, *mix = NULL, *ss = NULL,
                  *ss2 = NULL, *out = NULL;
    size_t ctlen = 0, ct2len = 0, sslen = 0, ss2len = 0, l, off = 0, i;
    int ok;

    *why = "shared secrets differ or an operation failed";
    ok = hybrid_test_encaps_from(r->ctx, pub, HYBRID_TEST_PROPQ, &ct, &ctlen,
                                 &ss, &sslen)
         && hybrid_test_encaps_from(r->ctx, pub, HYBRID_TEST_PROPQ, &ct2,
                                    &ct2len, &ss2, &ss2len)
         && ct2len == ctlen
         && (mix = OPENSSL_malloc(ctlen)) != NULL
         && (out = OPENSSL_malloc(sslen)) != NULL;
    l = sslen;
    ok = ok && hybrid_test_decaps_from(r->ctx, k, HYBRID_TEST_PROPQ, ct, ctlen,
                                       out, &l)
         && l == sslen && CRYPTO_memcmp(ss, out, sslen) == 0;
    for (i = 0; ok && i < w->n; i++) {
        if (w->ct[i] == 0 || off + w->ct[i] > ctlen) {
            *why = "the ciphertext does not split as the size table says";
            ok = 0;
            break;
        }
        memcpy(mix, ct, ctlen);
        memcpy(mix + off, ct2 + off, w->ct[i]);
        l = sslen;
        if (hybrid_test_decaps_from(r->ctx, k, HYBRID_TEST_PROPQ, mix, ctlen,
                                    out, &l)
                && l == sslen && CRYPTO_memcmp(ss, out, sslen) == 0) {
            *why = "a ciphertext with one component's part from another "
                   "encapsulation decapsulates to the same secret";
            ok = 0;
        }
        ERR_clear_error();
        off += w->ct[i];
    }
    if (ok && off != ctlen) {
        *why = "the ciphertext does not split as the size table says";
        ok = 0;
    }
    OPENSSL_free(ct);
    OPENSSL_free(ct2);
    OPENSSL_free(mix);
    OPENSSL_clear_free(ss, sslen);
    OPENSSL_clear_free(ss2, ss2len);
    OPENSSL_clear_free(out, sslen);
    return ok;
}

/*
 * A hybrid KEM row: keygen; encapsulation to a public-only copy and
 * decapsulation (the TLS shape), with each component's ciphertext part bound
 * into the secret (kem_self); and, where the platform serves the hybrid, the
 * cross both ways with the public keys round-tripping byte for byte.
 */
static int kem_row(const RUN *r, const char *alg, CAPTURE *cap)
{
    const char *dname = platform_kem_name(r, alg), *why = NULL;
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
    enclen = hk != NULL ? pub_bytes(hk, &enc) : 0;
    hpub = enclen > 0 ? pub_into(r->ctx, alg, HYBRID_TEST_PROPQ, enc, enclen)
                      : NULL;
    ok = hpub != NULL && kem_self(r, hpub, hk, &why);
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
               ? "public key import / round trip" : why != NULL ? why
               : "shared secrets differ or an operation failed");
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

/*
 * Whether the provider `prop` selects verifies, with a public key imported
 * into it, a signature the platform made with a fresh key of component
 * `comp` (curve `group`, RSA modulus `bits`, as the row has them).
 */
static int component_verifies_imported(OSSL_LIB_CTX *ctx, const char *prop,
                                       const char *comp, const char *group,
                                       int bits)
{
    static const unsigned char m[] = "imported public key probe";
    EVP_PKEY *k = hybrid_test_component_keygen(ctx, comp,
                                               HYBRID_TEST_PLATFORM_PROPQ,
                                               group, bits);
    EVP_PKEY *pub = NULL;
    EVP_PKEY_CTX *c = NULL;
    OSSL_PARAM *params = NULL;
    unsigned char *sig = NULL;
    size_t siglen = 0;
    int ok;

    ok = k != NULL
         && (sig = hybrid_test_sign_from(ctx, k, HYBRID_TEST_PLATFORM_PROPQ,
                                         NULL, NULL, m, sizeof(m),
                                         &siglen)) != NULL
         && EVP_PKEY_todata(k, EVP_PKEY_PUBLIC_KEY, &params) > 0
         && (c = EVP_PKEY_CTX_new_from_name(ctx, comp, prop)) != NULL
         && EVP_PKEY_fromdata_init(c) > 0
         && EVP_PKEY_fromdata(c, &pub, EVP_PKEY_PUBLIC_KEY, params) > 0
         && hybrid_test_verify_from(ctx, pub, prop, NULL, NULL, sig, siglen, m,
                                    sizeof(m));
    ERR_clear_error();
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(k);
    OPENSSL_free(sig);
    return ok;
}

/*
 * After the platform twin's signature did not verify in r's slots: whether
 * that is a listed gap of the token (an "imported:" entry,
 * component_verifies_imported). Probes each token component; *fail is set
 * when a probe contradicts the list. Returns the gap's description, or NULL
 * if none explains the failure.
 */
static const char *imported_gap(const RUN *r, int *fail)
{
    static char why[2 * HYBRID_TEST_LABEL_MAX];
    const ROW *w = r->row;
    char prop[HYBRID_TEST_PROPQ_MAX], label[HYBRID_TEST_LABEL_MAX];
    const char *found = NULL;
    size_t i;
    int gap, verifies;

    *fail = 0;
    for (i = 0; i < w->n; i++) {
        if (strcmp(r->prov[i], r->token) != 0)
            continue;
        snprintf(label, sizeof(label), "imported:%s%s%s", w->keytype[i],
                 w->group[i] != NULL ? ":" : "",
                 w->group[i] != NULL ? w->group[i] : "");
        gap = token_gap(r, label);
        verifies = component_verifies_imported(r->ctx,
                                               hybrid_test_propq(prop,
                                                                 r->token, 0),
                                               w->keytype[i], w->group[i],
                                               w->bits[i]);
        if (verifies == gap) {
            *fail = 1;
            snprintf(why, sizeof(why), verifies
                     ? "%s verifies with %s, listed as a gap of this token: "
                       "update its gaps"
                     : "%s does not verify with %s, not a gap of this token",
                     r->kind->name, label);
            return why;
        }
        if (gap && found == NULL) {
            snprintf(why, sizeof(why), "%s does not verify with an imported "
                     "%s public key, a gap of this token", r->kind->name,
                     label + strlen("imported:"));
            found = why;
        }
    }
    return found;
}

/*
 * Whether verifying `sig` with `pub` in ctx fails once one byte is changed at
 * `at`. The caller's buffer is restored.
 */
static int sig_refused_at(OSSL_LIB_CTX *ctx, EVP_PKEY *pub, unsigned char *sig,
                          size_t siglen, size_t at, const unsigned char *msg,
                          size_t msglen)
{
    int refused;

    sig[at] ^= 0x01;
    refused = hybrid_test_verify_rejects(ctx, pub, HYBRID_TEST_PROPQ, NULL, sig,
                                         siglen, msg, msglen);
    sig[at] ^= 0x01;
    return refused;
}

/*
 * A hybrid signature row, in three steps, each with its HYBRID_LOG=ops lines
 * checked:
 *   - the platform twin (r->twin_ctx: every token component from the
 *     platform) generates a key and signs;
 *   - r's slots generate a key and sign; that key and a public-only copy (in
 *     the token provider a public-key object) verify it. The copy refuses it
 *     over a changed message and with one byte changed in either component
 *     signature: the first byte of the first (past a hybrid's UINT32 length
 *     prefix) and the last byte, which lies in the second, so a verify that
 *     ignores one component fails. A public-only copy of the twin's key
 *     verifies the twin's signature here;
 *   - a public-only copy of r's key in the twin verifies r's signature.
 * The last two cross each token component with the platform's own (ML-DSA,
 * ECDSA, EdDSA, RSA), both ways.
 */
static int sig_row(const RUN *r, const char *alg, CAPTURE *cap)
{
    static const unsigned char msg[] = "hybrid_pkcs11_test signature";
    unsigned char bad[sizeof(msg)];
    RUN tw = twin_of(r);
    EVP_PKEY *k = NULL, *pub = NULL, *tk = NULL, *tpub = NULL, *xpub = NULL;
    unsigned char *sig = NULL, *tsig = NULL;
    size_t siglen = 0, tsiglen = 0;
    size_t first = r->row->family == FAM_SIG ? HYBRID_TEST_SIG_PREFIX_LEN : 0;
    const char *why = NULL, *gapped = NULL;
    int ok, gap_fail = 0;

    printf("  %-14s %-24s sig + halves + platform cross ... ", r->cfg->name,
           alg);
    fflush(stdout);
    memcpy(bad, msg, sizeof(msg));
    bad[0] ^= 0x01;

    /* 1. the twin signs */
    if (!capture_begin(cap)) {
        printf("FAIL: cannot capture stderr\n");
        return 0;
    }
    tk = hybrid_test_keygen(r->twin_ctx, alg);
    tsig = tk != NULL ? hybrid_test_sign_from(r->twin_ctx, tk,
                                              HYBRID_TEST_PROPQ, NULL, NULL,
                                              msg, sizeof(msg), &tsiglen)
                      : NULL;
    capture_end(cap);
    ok = tsig != NULL;
    if (!ok)
        why = "platform twin keygen / sign";
    ok = ok && log_check(&tw, cap->text, alg, "keygen", 1)
         && log_check(&tw, cap->text, alg, "sign", 1);

    /* 2. r's slots: sign, verify, refuse each changed half, verify the twin */
    if (ok && !capture_begin(cap)) {
        printf("FAIL: cannot capture stderr\n");
        ok = 0;
    }
    if (ok) {
        k = hybrid_test_keygen(r->ctx, alg);
        sig = k != NULL ? hybrid_test_sign_from(r->ctx, k, HYBRID_TEST_PROPQ,
                                                NULL, NULL, msg, sizeof(msg),
                                                &siglen)
                        : NULL;
        pub = sig != NULL ? hybrid_test_reimport(r->ctx, alg, k,
                                                 EVP_PKEY_PUBLIC_KEY) : NULL;
        tpub = pub != NULL ? hybrid_test_reimport(r->ctx, alg, tk,
                                                  EVP_PKEY_PUBLIC_KEY) : NULL;
        if (k == NULL || sig == NULL)
            why = k == NULL ? "keygen" : "sign";
        else if (pub == NULL || tpub == NULL)
            why = "public-only copy";
        else if (siglen <= first + 1)
            why = "signature too short to have two components";
        else if (!hybrid_test_verify_from(r->ctx, k, HYBRID_TEST_PROPQ, NULL,
                                          NULL, sig, siglen, msg, sizeof(msg))
                 || !hybrid_test_verify_from(r->ctx, pub, HYBRID_TEST_PROPQ,
                                             NULL, NULL, sig, siglen, msg,
                                             sizeof(msg)))
            why = "verify (key / public-only copy)";
        else if (!hybrid_test_verify_rejects(r->ctx, pub, HYBRID_TEST_PROPQ,
                                             NULL, sig, siglen, bad,
                                             sizeof(bad)))
            why = "a changed message verifies";
        else if (!sig_refused_at(r->ctx, pub, sig, siglen, first, msg,
                                 sizeof(msg)))
            why = "a changed first component signature verifies";
        else if (!sig_refused_at(r->ctx, pub, sig, siglen, siglen - 1, msg,
                                 sizeof(msg)))
            why = "a changed last component signature verifies";
        else if (!hybrid_test_verify_from(r->ctx, tpub, HYBRID_TEST_PROPQ, NULL,
                                          NULL, tsig, tsiglen, msg,
                                          sizeof(msg))
                 && ((gapped = imported_gap(r, &gap_fail)) == NULL
                     || gap_fail))
            why = gapped != NULL ? gapped
                  : "the platform twin's signature does not verify here";
        capture_end(cap);
        ok = why == NULL;
        /* key, public-only copy, and the twin's key unless a gap */
        ok = ok && log_check(r, cap->text, alg, "keygen", 1)
             && log_check(r, cap->text, alg, "sign", 1)
             && log_check(r, cap->text, alg, "verify", gapped != NULL ? 2 : 3);
    }

    /* 3. the twin verifies r's signature */
    if (ok && !capture_begin(cap)) {
        printf("FAIL: cannot capture stderr\n");
        ok = 0;
    }
    if (ok) {
        xpub = hybrid_test_reimport(r->twin_ctx, alg, k, EVP_PKEY_PUBLIC_KEY);
        if (xpub == NULL)
            why = "public-only copy in the platform twin";
        else if (!hybrid_test_verify_from(r->twin_ctx, xpub, HYBRID_TEST_PROPQ,
                                          NULL, NULL, sig, siglen, msg,
                                          sizeof(msg)))
            why = "the platform twin does not verify the signature";
        capture_end(cap);
        ok = why == NULL && log_check(&tw, cap->text, alg, "verify", 1);
    }
    if (why != NULL) {
        printf("FAIL: %s\n", why);
        ERR_print_errors_fp(stdout);
        capture_dump(cap);
    } else if (ok && gapped != NULL) {
        /* the twin-to-token direction did not run */
        printf("(platform signature not verified here: %s) ", gapped);
        skipped++;
    }
    ERR_clear_error();
    EVP_PKEY_free(k);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(tk);
    EVP_PKEY_free(tpub);
    EVP_PKEY_free(xpub);
    OPENSSL_free(sig);
    OPENSSL_free(tsig);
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
 * Encapsulating to the hybrid key pair itself rather than to a public-only
 * copy of it. pkcs11-provider takes only a public-key object as the peer of a
 * key exchange, and encrypts RSA-OAEP with the object it is given, which for a
 * key pair is the private key the token will not encrypt with; so this fails
 * when such a component (not a native KEM) is in the token provider, and works
 * otherwise: an ML-KEM component on the token encapsulates to the pair's
 * public half, and under the control slots everything is the platform's.
 */
static int pair_encaps_row(const RUN *r, CAPTURE *cap)
{
    const char *alg = r->row->name;
    EVP_PKEY *k = NULL;
    int expect = 1, works = 0, ok;
    size_t i;

    for (i = 0; i < r->row->n; i++)
        if (!r->row->is_kem[i] && strcmp(r->prov[i], r->token) == 0)
            expect = 0;
    printf("  %-14s %-24s encapsulation to the key pair %s ... ", r->cfg->name,
           alg, expect ? "works" : "fails");
    fflush(stdout);
    if (!capture_begin(cap)) {
        printf("FAIL: cannot capture stderr\n");
        return 0;
    }
    if ((k = hybrid_test_keygen(r->ctx, alg)) != NULL)
        works = hybrid_test_kem_agree(r->ctx, k, HYBRID_TEST_PROPQ, k,
                                      HYBRID_TEST_PROPQ);
    capture_end(cap);
    ok = k != NULL && works == expect;
    if (k == NULL)
        printf("FAIL: keygen\n");
    else if (!ok)
        printf("FAIL: it %s\n", works ? "works" : "fails");
    if (!ok) {
        ERR_print_errors_fp(stdout);
        capture_dump(cap);
    }
    ERR_clear_error();
    ok = ok && log_check(r, cap->text, alg, "keygen", 1)
         && (!expect
             || (log_check(r, cap->text, alg, "encapsulate", 1)
                 && log_check(r, cap->text, alg, "decapsulate", 1)));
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

/* Why r's seed-keyed row cannot run under its slots (a token-side
 * component provider cannot take an expanded private key), or NULL. */
static const char *seeded_unavailable(const RUN *r)
{
    static char why[HYBRID_TEST_LABEL_MAX];
    char prop[HYBRID_TEST_PROPQ_MAX];
    size_t i;

    for (i = 0; i < r->row->n; i++) {
        if (strcmp(r->prov[i], HYBRID_TEST_PLATFORM) == 0)
            continue;
        hybrid_test_propq(prop, r->prov[i], 0);
        if (!component_imports_private(r->ctx, prop, r->row->keytype[i],
                                       r->row->group[i])) {
            snprintf(why, sizeof(why), "seed-keyed: %s builds no usable %s key "
                     "from an imported private value", r->prov[i],
                     r->row->keytype[i]);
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

/* A row that does not run: a SKIP, or a FAIL if `fail` (row_unavailable). */
static void row_not_run(const RUN *r, const char *alg, const char *why,
                        int fail)
{
    printf("  %-14s %-24s %s (%s)\n", r->cfg->name, alg,
           fail ? "FAIL" : "SKIP", why);
    if (fail)
        failed++;
    else
        skipped++;
}

/* Every check of r's row under its slots that the probes let run. Returns
 * whether its checks ran (0: the row was not run, said why). */
static int run_row(const RUN *r, OSSL_LIB_CTX *srv, CAPTURE *cap)
{
    const ROW *w = r->row;
    int kem = w->family == FAM_KEM || w->family == FAM_CKEM;
    const char *why;
    int fail;

    if ((why = row_unavailable(r, &fail)) != NULL) {
        /* the slot's provider does not offer a component (a capability the
         * token or this OpenSSL lacks): nothing to steer */
        row_not_run(r, w->name, why, fail);
        return 0;
    }
    if (w->seeded && (why = seeded_unavailable(r)) != NULL) {
        /* the slot's provider cannot take the component key this provider
         * expands from the seed (a capability probe) */
        printf("  %-14s %-24s SKIP (%s)\n", r->cfg->name, w->name, why);
        skipped++;
        return 0;
    }
    if (!r->cfg->limits_only) {
        result(kem ? kem_row(r, w->name, cap) : sig_row(r, w->name, cap));
        /* TLS needs the default-only server to serve the group under the
         * same name (one group name configures both ends) */
        if (w->tls_codepoint != 0) {
            const char *dname = platform_kem_name(r, w->name);

            if (dname != NULL && strcmp(dname, w->name) == 0) {
                result(tls_row(r, w->name, w->tls_codepoint, srv, cap));
            } else if (dname != NULL) {
                printf("  %-14s %-24s TLS SKIP (the default provider names "
                       "the group %s)\n", r->cfg->name, w->name, dname);
                skipped++;
            }
        }
    }
    result(limits_row(r, w->name, w->priv_param, w->seeded || !r->on_token,
                      cap));
    if (kem)
        result(pair_encaps_row(r, cap));
    return 1;
}

/* Record what the run row r put on the token (and its first experimental
 * provider, exp, if any). 0 if the table is full (raise COVER_MAX). */
static int cover_add(COVER *c, const RUN *r, const char *exp)
{
    const ROW *w = r->row;
    size_t k;

    for (k = 0; k < w->n; k++) {
        if (strcmp(r->prov[k], r->token) != 0 || cover_has(c, w, k))
            continue;
        if (c->n == COVER_MAX)
            return 0;
        c->e[c->n].family = w->family;
        c->e[c->n].keytype = w->keytype[k];
        c->e[c->n].group = w->group[k];
        c->e[c->n++].bits = w->bits[k];
    }
    if (exp != NULL && !cover_first_has(c, w->family, exp)) {
        if (c->nfirst == COVER_MAX)
            return 0;
        c->first[c->nfirst].family = w->family;
        c->first[c->nfirst++].prov = exp;
    }
    return 1;
}

/*
 * Every row under slot setup `cfg`, each component from the provider of its
 * kind (component_kind; kprov, exp_provider for the experimental ones). A row
 * with no component on the token runs only under the control slots, as the
 * positive twin of the limits: the other setups are about the token. Of the
 * rows whose PQ components are all experimental, a setup with the token runs
 * only those that add to it (COVER): they come in a second pass, after every
 * other row has run. Returns how many rows had no component on the token;
 * *covered how many such rows added nothing.
 */
static size_t run_setup(const SLOTS *cfg, const char *const kprov[NKIND],
                        OSSL_LIB_CTX *probe, const HYBRID_TEST_LIST *exps,
                        CTX_CACHE *cache, const char *tokprov,
                        const char *module, const TOKEN *t,
                        OSSL_LIB_CTX *srv, CAPTURE *cap, size_t *covered)
{
    static COVER cover;
    size_t i, k, off_token = 0, nrows = rows_count();
    int pass;

    memset(&cover, 0, sizeof(cover));
    *covered = 0;
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < nrows; i++) {
            const char *exp = NULL;
            int has_std = 0, all_exp, kind, adds = 0;
            ROW w;
            RUN r;

            row_get(&w, i);
            memset(&r, 0, sizeof(r));
            r.cfg = cfg;
            r.row = &w;
            r.token = tokprov;
            r.kind = t->kind;
            for (k = 0; k < w.n; k++) {
                kind = component_kind(srv, w.keytype[k]);
                if (kind == KIND_EXP && cfg->role[KIND_EXP] != 0) {
                    r.prov[k] = exp_provider(probe, exps, w.keytype[k]);
                    if (exp == NULL)
                        exp = r.prov[k];
                } else {
                    r.prov[k] = kprov[kind];
                }
                has_std |= kind == KIND_STD;
                r.on_token |= strcmp(r.prov[k], tokprov) == 0;
            }
            /* the rule applies to a token setup's full runs only */
            all_exp = exp != NULL && !has_std && !cfg->limits_only;
            if (pass != all_exp)
                continue;
            if (!cfg->limits_only && !r.on_token) {
                off_token++;
                continue;
            }
            if (all_exp) {
                for (k = 0; k < w.n && !adds; k++)
                    adds = strcmp(r.prov[k], tokprov) == 0
                           && !cover_has(&cover, &w, k);
                if (!adds && cover_first_has(&cover, w.family, exp)) {
                    (*covered)++;
                    continue;
                }
            }
            if ((r.ctx = ctx_for(cache, &r, module, t)) == NULL) {
                printf("  %-14s %-24s FAIL (no context for its slots)\n",
                       cfg->name, w.name);
                failed++;
                continue;
            }
            if (!cfg->limits_only) {
                RUN tw = r;

                for (k = 0; k < w.n; k++)
                    if (strcmp(r.prov[k], tokprov) == 0)
                        tw.prov[k] = HYBRID_TEST_PLATFORM;
                if ((r.twin_ctx = ctx_for(cache, &tw, module, t)) == NULL) {
                    printf("  %-14s %-24s FAIL (no context for its platform "
                           "twin)\n", cfg->name, w.name);
                    failed++;
                    continue;
                }
                memcpy(r.twin_prov, tw.prov, sizeof(r.twin_prov));
            }
            if (run_row(&r, srv, cap) && !cfg->limits_only
                    && !cover_add(&cover, &r, exp)) {
                printf("FAIL: more than %d covered components "
                       "(raise COVER_MAX)\n", COVER_MAX);
                failed++;
            }
        }
    }
    return off_token;
}

/* ------------------------------------------------------------------------ */

int main(void)
{
    const char *tokprov = getenv("HYBRID_TEST_PKCS11_PROVIDER");
    const char *kind_name = getenv("HYBRID_TEST_PKCS11_TOKEN");
    const char *module = getenv("HYBRID_TEST_PKCS11_TOKEN_MODULE");
    const TOKEN_KIND *kind;
    HYBRID_TEST_LIST lists[NKIND];
    OSSL_LIB_CTX *srv = NULL, *probe = NULL;
    static CAPTURE cap;
    int token_passed = 0;
    TOKEN tok;
    size_t i;

    if (tokprov == NULL || *tokprov == '\0')
        tokprov = HYBRID_TEST_DEFAULT_PKCS11_PROVIDER;
    printf("hybrid components from a PKCS#11 token\n");
    if (*tokprov == '\0' || kind_name == NULL || module == NULL
            || *module == '\0') {
        printf("FAIL: HYBRID_TEST_PKCS11_PROVIDER / HYBRID_TEST_PKCS11_TOKEN / "
               "HYBRID_TEST_PKCS11_TOKEN_MODULE unset (ctest sets them from "
               "the CMake options test/setup_pkcs11_interop.sh prints)\n");
        return 1;
    }
    if ((kind = token_kind(kind_name)) == NULL) {
        printf("FAIL: unknown token kind '%s' (known:", kind_name);
        for (i = 0; i < NTOKEN_KINDS; i++)
            printf(" %s", token_kinds[i].name);
        printf(")\n");
        return 1;
    }
    printf("  token: %s, module %s\n", kind->name, module);
    if (setenv("HYBRID_LOG", "ops", 1) != 0
            || !token_create(&tok, kind, module))
        return 1;

    /* The server side of the TLS rows: the platform alone. */
    srv = OSSL_LIB_CTX_new();
    if (srv == NULL || hybrid_test_load_platform(srv) == NULL) {
        printf("FAIL: platform context\n");
        failed++;
        goto end;
    }
    /* Every experimental-PQ provider, for exp_provider's probe. */
    probe = OSSL_LIB_CTX_new();
    if (probe == NULL) {
        printf("FAIL: probe context\n");
        failed++;
        goto end;
    }
    OSSL_PROVIDER_set_default_search_path(probe, hybrid_test_modules_dir());
    hybrid_test_roles_load(probe, HYBRID_TEST_EXP);
    for (i = 0; i < NSLOTCONF; i++) {
        const SLOTS *cfg = &slot_configs[i];
        const char *kprov[NKIND];
        static CTX_CACHE cache;
        int before = passed, token_setup = 0;
        size_t k, off_token, covered;

        for (k = 0; k < NKIND; k++) {
            if ((kprov[k] = slot_provider(cfg->role[k], &lists[k])) == NULL)
                break;
            token_setup |= strcmp(kprov[k], tokprov) == 0;
        }
        if (k < NKIND) {
            printf("FAIL: %s: an empty role list\n", cfg->name);
            failed++;
            continue;
        }
        /* The classical and standardized-PQ slots take their list's one
         * provider, the token's (only the experimental-PQ list picks a
         * provider per component, exp_provider): refuse a list that names
         * more, rather than run only its first. */
        for (k = 0; k < NKIND; k++) {
            if (k == KIND_EXP || cfg->role[k] == 0 || lists[k].n == 1)
                continue;
            printf("FAIL: %s: the %s role list names %zu providers; this "
                   "test takes one (the token's)\n", cfg->name,
                   k == KIND_TRAD ? "classical" : "standardized-PQ",
                   lists[k].n);
            failed++;
            break;
        }
        if (k < NKIND)
            continue;
        if (i == 0) {
            printf("  slots: classical %s, standardized PQ %s, experimental "
                   "PQ the first of", kprov[KIND_TRAD], kprov[KIND_STD]);
            for (k = 0; k < lists[KIND_EXP].n; k++)
                printf(" %s", lists[KIND_EXP].name[k]);
            printf(" that offers it\n");
            if (!token_setup) {
                /* the roles must steer to the token, else nothing here is
                 * about the token (ctest sets them) */
                printf("FAIL: the role lists do not name the token provider "
                       "%s\n", tokprov);
                failed++;
            }
        }
        off_token = run_setup(cfg, kprov, probe, &lists[KIND_EXP], &cache,
                              tokprov, module, &tok, srv, &cap, &covered);
        if (i == 0 && cache.n > 0)
            hybrid_test_print_versions(cache.e[0].ctx);
        if (off_token > 0)
            printf("  %-14s %zu rows have no component on the token under "
                   "these slots: not run here\n", cfg->name, off_token);
        if (covered > 0)
            printf("  %-14s %zu rows with only experimental PQ put no "
                   "classical component on the token that another row of "
                   "their family has not run there: not run here\n",
                   cfg->name, covered);
        if (token_setup && passed == before) {
            /* every slot setup with the token must run something there */
            printf("FAIL: no check passed under the slots %s\n", cfg->name);
            failed++;
        }
        if (token_setup)
            token_passed += passed - before;
        ctx_cache_free(&cache);
    }
    if (token_passed == 0) {
        printf("FAIL: no check with a component on the token passed\n");
        failed++;
    } else {
        /* every key and context is gone: what the token still holds */
        long keys = token_private_keys(&tok, module);

        printf("  token holds generated private keys after the run ... ");
        if (keys > 0)
            printf("(%ld) ", keys);
        else if (keys == 0)
            printf("FAIL: none\n");
        result(keys > 0);
        printf("  every listed gap of the token was probed ... ");
        fflush(stdout);
        result(gaps_unprobed(kind) == 0);
    }
end:
    hybrid_test_libctx_free(probe);
    hybrid_test_libctx_free(srv);
    token_remove(&tok);
    printf("Results: %d passed, %d failed, %d skipped\n", passed, failed,
           skipped);
    return hybrid_test_exit(passed, failed, skipped);
}
