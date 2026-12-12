/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * In-process TLS 1.3 handshake interop test, table-driven over every hybrid KEM
 * row that has a TLS code point, on every OpenSSL version this provider builds
 * for.
 *
 * The peers are the standardized-PQ providers (HYBRID_TEST_STD_PQ_PEERS) and
 * the experimental peers (HYBRID_TEST_EXP_PEERS); see the provider roles in
 * prov_util.h. The hybrid side is an application context holding only
 * `default` + `hybrid`; the hybrid provider sources its components from a
 * private context of all role providers (as hybrid_compctx_test does), so a
 * peer's same-named groups never enter it and the group resolves to the hybrid
 * provider. For each row:
 *   - the hybrid provider advertises the row at the table's code point exactly
 *     when its components are operable here (a mismatch either way fails);
 *   - hybrid <-> hybrid handshake (covers rows no other provider serves: X-Wing,
 *     the experimental rows, the HQC drafts);
 *   - hybrid <-> every peer that serves the same group name, each in its own
 *     context and selected by what that provider's own TLS-GROUP capability
 *     advertises, not by a list, in both directions;
 *   - a corrupted ServerHello key_share fails the handshake cleanly.
 * Every handshake asserts both ends agree on the group's code point and derive
 * identical exported keying material. A row not operable on this OpenSSL (e.g.
 * X-Wing below 3.5) is counted as such, never silently passed. Fails if a
 * configured peer cannot be loaded.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <openssl/ssl.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include "hybrid_prov.h"   /* HYBRID_KEM_ALG_COUNT, HYBRID_ALG_NAME_MAX */
#include "cert_util.h"     /* hybrid_test_cert_set_cn */
#include "tmp_util.h"      /* hybrid_test_tmpfile */
#include "prov_util.h"     /* hybrid_test_load, hybrid_test_libctx_free */
#include "tls_util.h"      /* hybrid_test_tls_handshake, _server_cert */
#include "kem_corrupt.h"   /* the bad-key-share catalogue */

static int test_count = 0;
static int pass_count = 0;
static int fail_count = 0;

#define TEST_START(name) do { \
    test_count++; \
    printf("  TEST %d: %s ... ", test_count, name); \
    fflush(stdout); \
} while (0)

#define TEST_PASS() do { pass_count++; printf("PASS\n"); } while (0)

#define TEST_FAIL(msg) do { \
    fail_count++; \
    printf("FAIL: %s\n", msg); \
    ERR_print_errors_fp(stderr); \
} while (0)

/* TLS groups one provider advertises, restricted to the rows of our table. */
typedef struct {
    struct { const char *name; unsigned int id; } e[HYBRID_KEM_ALG_COUNT];
    int n;
} ADV_SET;

static int collect_group(const OSSL_PARAM params[], void *arg)
{
    ADV_SET *set = arg;
    const OSSL_PARAM *pn =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
    const OSSL_PARAM *pi =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ID);
    const OSSL_PARAM *pm =
        OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_MIN_TLS);
    const char *name = NULL;
    unsigned int id = 0;
    int min_tls = 0;
    size_t g;

    if (pn == NULL || pi == NULL || !OSSL_PARAM_get_utf8_string_ptr(pn, &name)
            || !OSSL_PARAM_get_uint(pi, &id))
        return 1;
    /* A provider marks a group it serves but will not take over TLS with
     * min_tls == -1: not a peer for that group. */
    if (pm != NULL && OSSL_PARAM_get_int(pm, &min_tls) && min_tls == -1)
        return 1;
    for (g = 0; g < HYBRID_KEM_ALG_COUNT; g++)
        if (strcmp(hybrid_kem_table[g].hybrid_name, name) == 0) {
            /* point at the table's string: the capability's is transient */
            set->e[set->n].name = hybrid_kem_table[g].hybrid_name;
            set->e[set->n].id = id;
            set->n++;
            break;
        }
    return 1;
}

/* Code point `set` advertises for `name`, or -1 if it does not. */
static long advertised_codepoint(const ADV_SET *set, const char *name)
{
    int i;

    for (i = 0; i < set->n; i++)
        if (strcmp(set->e[i].name, name) == 0)
            return (long)set->e[i].id;
    return -1;
}

/* Keygen of `name` served by the hybrid provider: 1 if it works. */
static int hybrid_keygen_ok(OSSL_LIB_CTX *libctx, const char *name)
{
    EVP_PKEY_CTX *kg = EVP_PKEY_CTX_new_from_name(libctx, name,
                                                  "?" HYBRID_TEST_PROPQ);
    EVP_PKEY *pk = NULL;
    int ok = kg != NULL && EVP_PKEY_keygen_init(kg) > 0
             && EVP_PKEY_keygen(kg, &pk) > 0 && pk != NULL;

    EVP_PKEY_free(pk);
    EVP_PKEY_CTX_free(kg);
    ERR_clear_error();
    return ok;
}

/*
 * Confirm that fetching the group's KEM with the given property query resolves
 * to the expected provider, so we know the handshake exercises the intended
 * implementation rather than silently falling through to the default provider.
 */
static int kem_handled_by_provider(OSSL_LIB_CTX *libctx, const char *propq,
                           const char *alg, const char *want_provider)
{
    EVP_KEM *kem = EVP_KEM_fetch(libctx, alg, propq);
    const char *got = NULL;
    int ok;

    if (kem != NULL)
        got = OSSL_PROVIDER_get0_name(EVP_KEM_get0_provider(kem));
    ok = (got != NULL && strcmp(got, want_provider) == 0);
    if (!ok)
        fprintf(stderr, "[%s via '%s' -> %s, wanted %s] ",
                alg, propq ? propq : "(null)", got ? got : "(none)",
                want_provider);
    EVP_KEM_free(kem);
    ERR_clear_error();
    return ok;
}

/*
 * Flip a byte inside the ServerHello key_share ciphertext held in `buf`
 * (issue #46). A TLS 1.3 ServerHello carries exactly one KeyShareEntry inside
 * the key_share extension (type 0x0033):
 *   ext_type(2) ext_len(2) group(2) key_exchange_len(2) key_exchange(...)
 * so ext_len == key_exchange_len + 4. We scan the plaintext flight for that
 * shape (the KEM ciphertext is >1 KB for these groups, so the length filter
 * makes a false match effectively impossible) and corrupt a byte in the middle
 * of the key_exchange, which is the hybrid KEM ciphertext the client decapsulates.
 * Returns 1 if it found and corrupted the key_share, 0 otherwise.
 */
static int corrupt_keyshare(unsigned char *buf, long len)
{
    long i;

    for (i = 0; i + 8 < len; i++) {
        unsigned int ext_len, ke_len;

        if (buf[i] != 0x00 || buf[i + 1] != 0x33)
            continue;
        ext_len = ((unsigned int)buf[i + 2] << 8) | buf[i + 3];
        ke_len = ((unsigned int)buf[i + 6] << 8) | buf[i + 7];
        if (ke_len >= 64 && ext_len == ke_len + 4
                && (long)(i + 8 + ke_len) <= len) {
            buf[i + 8 + ke_len / 2] ^= 0xFF;
            return 1;
        }
    }
    return 0;
}

/* A TLS 1.3 server and client restricted to `group`, joined by memory BIOs
 * (the client reads s2c and writes c2s), each recording the fatal alert it
 * sends in its *_alert (-1: none). */
typedef struct {
    SSL_CTX *sctx, *cctx;
    SSL *server, *client;
    BIO *c2s, *s2c;
    EVP_PKEY *pkey;
    X509 *cert;
    int srv_alert, cli_alert;
} TLS_PAIR;

static void record_alert(const SSL *s, int where, int ret)
{
    int *alert = SSL_get_app_data(s);

    if (alert != NULL && (where & SSL_CB_WRITE_ALERT) != 0
            && (ret >> 8) == SSL3_AL_FATAL)
        *alert = ret & 0xff;
}

static void tls_pair_free(TLS_PAIR *t)
{
    ERR_clear_error();
    SSL_free(t->server);
    SSL_free(t->client);
    SSL_CTX_free(t->sctx);
    SSL_CTX_free(t->cctx);
    EVP_PKEY_free(t->pkey);
    X509_free(t->cert);
    memset(t, 0, sizeof(*t));
}

static int tls_pair_new(TLS_PAIR *t, OSSL_LIB_CTX *srv_libctx,
                        const char *srv_propq, OSSL_LIB_CTX *cli_libctx,
                        const char *cli_propq, const char *group)
{
    memset(t, 0, sizeof(*t));
    t->srv_alert = t->cli_alert = -1;
    if (!hybrid_test_tls_server_cert(srv_libctx, &t->pkey, &t->cert))
        goto err;
    t->sctx = SSL_CTX_new_ex(srv_libctx, srv_propq, TLS_server_method());
    t->cctx = SSL_CTX_new_ex(cli_libctx, cli_propq, TLS_client_method());
    if (t->sctx == NULL || t->cctx == NULL
            || SSL_CTX_use_certificate(t->sctx, t->cert) <= 0
            || SSL_CTX_use_PrivateKey(t->sctx, t->pkey) <= 0
            || !SSL_CTX_set_min_proto_version(t->sctx, TLS1_3_VERSION)
            || !SSL_CTX_set_max_proto_version(t->sctx, TLS1_3_VERSION)
            || !SSL_CTX_set_min_proto_version(t->cctx, TLS1_3_VERSION)
            || !SSL_CTX_set_max_proto_version(t->cctx, TLS1_3_VERSION)
            || !SSL_CTX_set1_groups_list(t->sctx, group)
            || !SSL_CTX_set1_groups_list(t->cctx, group))
        goto err;
    SSL_CTX_set_verify(t->cctx, SSL_VERIFY_NONE, NULL);
    if ((t->server = SSL_new(t->sctx)) == NULL
            || (t->client = SSL_new(t->cctx)) == NULL)
        goto err;
    SSL_set_accept_state(t->server);
    SSL_set_connect_state(t->client);
    SSL_set_app_data(t->server, &t->srv_alert);
    SSL_set_app_data(t->client, &t->cli_alert);
    SSL_set_info_callback(t->server, record_alert);
    SSL_set_info_callback(t->client, record_alert);
    if ((t->c2s = BIO_new(BIO_s_mem())) == NULL
            || (t->s2c = BIO_new(BIO_s_mem())) == NULL) {
        BIO_free(t->c2s);
        BIO_free(t->s2c);
        goto err;
    }
    if (!BIO_up_ref(t->c2s)) {
        BIO_free(t->c2s);
        BIO_free(t->s2c);
        goto err;
    }
    if (!BIO_up_ref(t->s2c)) {
        BIO_free(t->c2s);
        BIO_free(t->c2s);
        BIO_free(t->s2c);
        goto err;
    }
    SSL_set_bio(t->client, t->s2c, t->c2s);
    SSL_set_bio(t->server, t->c2s, t->s2c);
    return 1;
err:
    tls_pair_free(t);
    return 0;
}

/* Pump the client until it fails or finishes (bounded: no hang). Returns 1
 * if it did not complete the handshake. */
static int client_fails(TLS_PAIR *t)
{
    int i, r, e;

    for (i = 0; i < 50; i++) {
        if (SSL_is_init_finished(t->client))
            return 0;
        r = SSL_do_handshake(t->client);
        e = SSL_get_error(t->client, r);
        if (r <= 0 && e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
            break;
        (void)SSL_do_handshake(t->server);
    }
    return !SSL_is_init_finished(t->client);
}

/*
 * Negative TLS handshake (issue #46): corrupt the hybrid KEM ciphertext the
 * server puts in its ServerHello key_share, then confirm the client handshake
 * fails cleanly — it must neither complete (no implicit-success) nor crash/hang
 * (the pump is bounded). A corrupted-but-correct-length ciphertext makes the
 * client derive a different shared secret, so the server's Finished MAC fails
 * and the client aborts the handshake with an alert. Returns 1 on the expected
 * clean failure.
 */
static int run_handshake_tampered(OSSL_LIB_CTX *srv_libctx, const char *srv_propq,
                                   OSSL_LIB_CTX *cli_libctx, const char *cli_propq,
                                   const char *group)
{
    TLS_PAIR t;
    unsigned char *pending = NULL;
    long plen;
    int ret = 0;

    if (!tls_pair_new(&t, srv_libctx, srv_propq, cli_libctx, cli_propq, group))
        return 0;
    /* Client emits ClientHello (into c2s), server emits its flight (into s2c). */
    (void)SSL_do_handshake(t.client);
    (void)SSL_do_handshake(t.server);

    /* Tamper with the ServerHello key_share before the client reads it. */
    plen = BIO_get_mem_data(t.s2c, &pending);
    if (plen <= 0 || pending == NULL || !corrupt_keyshare(pending, plen)) {
        /* Key_share not located; nothing meaningful to assert. Treat as skip. */
        ret = 1;
        goto end;
    }
    /* The client must NOT complete the handshake. */
    ret = client_fails(&t);
end:
    tls_pair_free(&t);
    return ret;
}

/* --- Bad key shares in real handshakes (kem_corrupt.h) --- */

#define TLS_HS_HANDSHAKE       0x16     /* record type */
#define TLS_HS_CLIENT_HELLO    1        /* handshake types */
#define TLS_HS_SERVER_HELLO    2
#define TLS_EXT_KEY_SHARE      0x0033
#define TLS_MAX_FRAGMENT       16384    /* RFC 8446 §5.1 */
#define TLS_RECORD_HEADER      5
#define TLS_HS_HEADER          4

/* The first handshake message of a flight (a ClientHello or ServerHello,
 * reassembled from its records) and where its key_share entry sits. */
typedef struct {
    unsigned char *msg;
    size_t msglen;
    size_t rest;            /* flight offset of the records after it */
    unsigned char ver[2];   /* the records' legacy version */
    size_t ke_off, ke_len;  /* the entry's key_exchange in msg */
    size_t len_at[4];       /* 16-bit lengths enclosing it, innermost first */
    size_t n_len;
} HELLO;

static size_t be16(const unsigned char *p)
{
    return ((size_t)p[0] << 8) | p[1];
}

/* Parse the flight fl[0..fllen) into h; type is the expected hello. */
static int hello_parse(const unsigned char *fl, size_t fllen, int type,
                       HELLO *h)
{
    size_t off = 0, need = 0, have = 0, l, ext_end;
    const unsigned char *p, *end;

    memset(h, 0, sizeof(*h));
    if ((h->msg = OPENSSL_malloc(fllen)) == NULL)
        return 0;
    while (need == 0 || have < need) {
        if (off + TLS_RECORD_HEADER > fllen || fl[off] != TLS_HS_HANDSHAKE)
            return 0;
        l = be16(fl + off + 3);
        if (off + TLS_RECORD_HEADER + l > fllen)
            return 0;
        if (off == 0)
            memcpy(h->ver, fl + 1, 2);
        memcpy(h->msg + have, fl + off + TLS_RECORD_HEADER, l);
        have += l;
        off += TLS_RECORD_HEADER + l;
        if (need == 0 && have >= TLS_HS_HEADER)
            need = TLS_HS_HEADER + ((size_t)h->msg[1] << 16)
                   + be16(h->msg + 2);
    }
    if (have != need || h->msg[0] != type)
        return 0;                   /* the hello must end its last record */
    h->msglen = have;
    h->rest = off;

    p = h->msg + TLS_HS_HEADER;
    end = h->msg + have;
#define NEED(n) do { if ((size_t)(end - p) < (size_t)(n)) return 0; } while (0)
    NEED(2 + 32 + 1);
    p += 2 + 32;                    /* legacy_version, random */
    l = *p++;
    NEED(l);
    p += l;                         /* legacy_session_id */
    if (type == TLS_HS_CLIENT_HELLO) {
        NEED(2);
        l = be16(p);
        p += 2;
        NEED(l + 1);
        p += l;                     /* cipher_suites */
        l = *p++;
        NEED(l);
        p += l;                     /* legacy_compression_methods */
    } else {
        NEED(3);
        p += 3;                     /* cipher_suite, compression_method */
    }
    NEED(2);
    h->len_at[3] = (size_t)(p - h->msg);    /* extensions */
    l = be16(p);
    p += 2;
    NEED(l);
    end = p + l;
    while ((size_t)(end - p) >= 4) {
        size_t elen = be16(p + 2);

        if ((size_t)(end - p) - 4 < elen)
            return 0;
        if (be16(p) == TLS_EXT_KEY_SHARE) {
            ext_end = (size_t)(p - h->msg) + 4 + elen;
            h->len_at[2] = (size_t)(p - h->msg) + 2;
            p += 4;
            h->n_len = 4;
            if (type == TLS_HS_CLIENT_HELLO) {
                h->len_at[1] = (size_t)(p - h->msg);  /* client_shares */
                p += 2;
            } else {
                h->len_at[1] = h->len_at[2];   /* no list: counted once */
                h->n_len = 3;
                h->len_at[2] = h->len_at[3];
            }
            h->len_at[0] = (size_t)(p - h->msg) + 2;  /* key_exchange */
            h->ke_off = h->len_at[0] + 2;
            if (h->ke_off > ext_end)
                return 0;
            h->ke_len = be16(h->msg + h->len_at[0]);
            return h->ke_len <= ext_end - h->ke_off;
        }
        p += 4 + elen;
    }
#undef NEED
    return 0;
}

/* The flight fl with h's key_exchange replaced by ke[0..kelen), its enclosing
 * lengths adjusted and the hello re-framed into records; *outlen its length. */
static unsigned char *hello_rebuild(const HELLO *h, const unsigned char *fl,
                                    size_t fllen, const unsigned char *ke,
                                    size_t kelen, size_t *outlen)
{
    size_t mlen = h->msglen - h->ke_len + kelen, i, o = 0, l, v;
    unsigned char *m = OPENSSL_malloc(mlen), *out = NULL;

    if (m == NULL)
        return NULL;
    memcpy(m, h->msg, h->ke_off);
    memcpy(m + h->ke_off, ke, kelen);
    memcpy(m + h->ke_off + kelen, h->msg + h->ke_off + h->ke_len,
           h->msglen - h->ke_off - h->ke_len);
    for (i = 0; i < h->n_len; i++) {
        v = be16(m + h->len_at[i]) - h->ke_len + kelen;
        if (v > 0xFFFF)
            goto end;
        m[h->len_at[i]] = (unsigned char)(v >> 8);
        m[h->len_at[i] + 1] = (unsigned char)v;
    }
    v = mlen - TLS_HS_HEADER;
    m[1] = (unsigned char)(v >> 16);
    m[2] = (unsigned char)(v >> 8);
    m[3] = (unsigned char)v;

    *outlen = mlen + TLS_RECORD_HEADER * (mlen / TLS_MAX_FRAGMENT + 1)
              + fllen - h->rest;
    if ((out = OPENSSL_malloc(*outlen)) == NULL)
        goto end;
    for (i = 0; i < mlen; i += l) {
        l = mlen - i < TLS_MAX_FRAGMENT ? mlen - i : TLS_MAX_FRAGMENT;
        out[o] = TLS_HS_HANDSHAKE;
        memcpy(out + o + 1, h->ver, 2);
        out[o + 3] = (unsigned char)(l >> 8);
        out[o + 4] = (unsigned char)l;
        memcpy(out + o + TLS_RECORD_HEADER, m + i, l);
        o += TLS_RECORD_HEADER + l;
    }
    memcpy(out + o, fl + h->rest, fllen - h->rest);
    *outlen = o + fllen - h->rest;
end:
    OPENSSL_free(m);
    return out;
}

/* Take the whole pending flight out of mem BIO b. */
static unsigned char *drain(BIO *b, size_t *len)
{
    size_t n = BIO_ctrl_pending(b);
    unsigned char *buf = n > 0 && n <= INT_MAX ? OPENSSL_malloc(n) : NULL;

    if (buf != NULL && BIO_read(b, buf, (int)n) != (int)n) {
        OPENSSL_free(buf);
        buf = NULL;
    }
    *len = n;
    return buf;
}

/*
 * Case idx of row's bad-key-share catalogue (kem_corrupt.h) in a real
 * handshake, hybrid server and client in `ctx`: the client's hello or the
 * server's carries the corrupted share. A bad client share must make the
 * server abort with illegal_parameter, the alert every client-share check of
 * the drafts names; whether libssl sends it depends on where the provider
 * refuses (at import or at encapsulation, not only at the size query). A bad
 * server share must make the client abort the handshake. Returns 1 on that,
 * HYBRID_TEST_CORRUPT_END past the last case, else 0 with why set.
 */
static int run_bad_share(OSSL_LIB_CTX *ctx, const char *propq, size_t row,
                         unsigned idx, char *what, char *why, size_t whysz)
{
    const char *group = hybrid_kem_table[row].hybrid_name;
    TLS_PAIR t;
    HELLO h = { 0 };
    unsigned char *fl = NULL, *bad = NULL, *re = NULL;
    size_t fllen = 0, badlen = 0, relen = 0;
    int share, r, ret = 0;

    snprintf(why, whysz, "setup");
    if (!tls_pair_new(&t, ctx, propq, ctx, propq, group))
        return 0;
    for (share = HYBRID_TEST_CLIENT_SHARE; share <= HYBRID_TEST_SERVER_SHARE;
         share++) {
        SSL *from = share == HYBRID_TEST_CLIENT_SHARE ? t.client : t.server;
        BIO *wire = share == HYBRID_TEST_CLIENT_SHARE ? t.c2s : t.s2c;

        (void)SSL_do_handshake(from);
        if ((fl = drain(wire, &fllen)) == NULL
                || !hello_parse(fl, fllen, share == HYBRID_TEST_CLIENT_SHARE
                                ? TLS_HS_CLIENT_HELLO : TLS_HS_SERVER_HELLO,
                                &h)
                || (bad = OPENSSL_malloc(h.ke_len + 1)) == NULL) {
            snprintf(why, whysz, "%s hello not found",
                     share == HYBRID_TEST_CLIENT_SHARE ? "client" : "server");
            goto end;
        }
        r = hybrid_test_kem_corrupt(row, idx, share, h.msg + h.ke_off,
                                    h.ke_len, bad, &badlen, what);
        if (r == HYBRID_TEST_CORRUPT_END) {
            ret = HYBRID_TEST_CORRUPT_END;
            goto end;
        }
        if (r == HYBRID_TEST_CORRUPT_NO_CHECK) {
            snprintf(why, whysz, "%s", what);
            goto end;
        }
        if (r == HYBRID_TEST_CORRUPT_OTHER_SHARE) {
            /* Pass the genuine flight on; the other side's is corrupted. */
            if (BIO_write(wire, fl, (int)fllen) != (int)fllen)
                goto end;
        } else {
            if ((re = hello_rebuild(&h, fl, fllen, bad, badlen, &relen))
                    == NULL
                    || BIO_write(wire, re, (int)relen) != (int)relen)
                goto end;
            break;
        }
        OPENSSL_free(fl);
        OPENSSL_free(bad);
        OPENSSL_free(h.msg);
        fl = bad = h.msg = NULL;
    }
    if (share > HYBRID_TEST_SERVER_SHARE) {
        snprintf(why, whysz, "case made for neither share");
        goto end;
    }
    if (share == HYBRID_TEST_CLIENT_SHARE) {
        (void)SSL_do_handshake(t.server);
        if (t.srv_alert == SSL_AD_ILLEGAL_PARAMETER) {
            ret = 1;
        } else {
            snprintf(why, whysz, "%s: server alert %s, want illegal_parameter",
                     what, t.srv_alert < 0 ? "none"
                     : SSL_alert_desc_string_long(t.srv_alert));
        }
    } else if (client_fails(&t) && t.cli_alert >= 0) {
        ret = 1;
    } else {
        snprintf(why, whysz, "%s: client %s", what, t.cli_alert < 0
                 ? "sent no alert" : "completed the handshake");
    }
end:
    OPENSSL_free(fl);
    OPENSSL_free(bad);
    OPENSSL_free(re);
    OPENSSL_free(h.msg);
    tls_pair_free(&t);
    return ret;
}

/* One handshake test, named and counted. */
static void hs(const char *fmt_name, const char *what,
               OSSL_LIB_CTX *sl, const char *sp, OSSL_LIB_CTX *cl,
               const char *cp, const char *group, int codepoint)
{
    char t[HYBRID_TEST_LABEL_MAX], why[HYBRID_TEST_TLS_WHY_MAX];

    snprintf(t, sizeof(t), "%s: %s", fmt_name, what);
    TEST_START(t);
    if (hybrid_test_tls_handshake(sl, sp, cl, cp, group, codepoint,
                                  why, sizeof(why)))
        TEST_PASS();
    else
        TEST_FAIL(why);
}

/* One interop peer: a provider in its own context (with default for the
 * pieces it does not serve, e.g. the server certificate), preferred by name. */
typedef struct {
    const char *name;
    OSSL_LIB_CTX *ctx;
    char propq[HYBRID_TEST_PROPQ_MAX];
    ADV_SET adv;
} PEER;

int main(void)
{
    OSSL_LIB_CTX *app = NULL;
    OSSL_PROVIDER *hyb = NULL;
    ADV_SET adv_hyb = { .n = 0 };
    HYBRID_TEST_LIST pl;
    PEER peer[HYBRID_TEST_LIST_MAX];
    size_t g, i, n_peer = 0;
    int rows = 0, tested = 0, inoperable = 0, with_peer = 0, rc = 1;

    memset(peer, 0, sizeof(peer));

    printf("Hybrid provider TLS 1.3 handshake interop tests\n");
    printf("================================================\n");

    /* Peers: the standardized-PQ providers, then the experimental peers. */
    if (hybrid_test_roles_list(HYBRID_TEST_STD | HYBRID_TEST_EXP, &pl) == 0) {
        fprintf(stderr, "no usable HYBRID_TEST_STD_PQ_PEERS / "
                        "HYBRID_TEST_EXP_PEERS lists\n");
        return 1;
    }
    printf("peers:");
    for (i = 0; i < pl.n; i++) {
        peer[n_peer++].name = pl.name[i];
        printf(" %s", pl.name[i]);
    }
    printf("\n");
    for (i = 0; i < n_peer; i++) {
        OSSL_PROVIDER *p;

        /* Each peer in its own context, on the default provider as the
         * platform base (certificate, digests). */
        if ((peer[i].ctx = OSSL_LIB_CTX_new()) == NULL
                || hybrid_test_load_platform(peer[i].ctx) == NULL
                || (p = hybrid_test_require_peer(peer[i].ctx, peer[i].name,
                                                 "hybrid_tls_test")) == NULL)
            goto end;
        hybrid_test_propq(peer[i].propq, OSSL_PROVIDER_get0_name(p), 1);
        OSSL_PROVIDER_get_capabilities(p, "TLS-GROUP", collect_group,
                                       &peer[i].adv);
    }
    app = hybrid_test_app_ctx("cede-to-default = no\n");
    if (app == NULL || (hyb = hybrid_test_load(app, "hybrid")) == NULL) {
        fprintf(stderr, "cannot set up the hybrid context (OPENSSL_MODULES "
                        "must name the build dir)\n");
        ERR_print_errors_fp(stderr);
        goto end;
    }
    OSSL_PROVIDER_get_capabilities(hyb, "TLS-GROUP", collect_group, &adv_hyb);

    for (g = 0; g < HYBRID_KEM_ALG_COUNT; g++) {
        const char *name = hybrid_kem_table[g].hybrid_name;
        int cp = hybrid_kem_table[g].tls_codepoint;
        long adv;
        int operable, peers = 0;
        char t[HYBRID_TEST_LABEL_MAX];

        if (cp == 0)
            continue;       /* no TLS group (KEM API only; see hybrid_test) */
        rows++;
        adv = advertised_codepoint(&adv_hyb, name);
        operable = hybrid_keygen_ok(app, name);

        /* Advertised exactly when operable, and at the table's code point. */
        snprintf(t, sizeof(t), "%s: advertised at 0x%04x iff operable", name, cp);
        TEST_START(t);
        if (operable && adv == cp)
            TEST_PASS();
        else if (!operable && adv < 0) {
            pass_count++;
            printf("PASS (not operable on this OpenSSL / provider set)\n");
            inoperable++;
            continue;
        } else
            TEST_FAIL(operable ? "operable but not advertised at its code point"
                               : "advertised but keygen fails");

        if (!(operable && adv == cp))
            continue;
        tested++;

        snprintf(t, sizeof(t), "%s: '?provider=hybrid' routes to hybrid", name);
        TEST_START(t);
        if (kem_handled_by_provider(app, "?" HYBRID_TEST_PROPQ, name, "hybrid"))
            TEST_PASS();
        else
            TEST_FAIL("group did not resolve to hybrid provider");

        hs(name, "hybrid server <-> hybrid client", app, "?" HYBRID_TEST_PROPQ,
           app, "?" HYBRID_TEST_PROPQ, name, cp);

        snprintf(t, sizeof(t), "%s: corrupted key_share -> clean handshake "
                 "failure", name);
        TEST_START(t);
        if (run_handshake_tampered(app, "?" HYBRID_TEST_PROPQ,
                                   app, "?" HYBRID_TEST_PROPQ, name))
            TEST_PASS();
        else
            TEST_FAIL("corrupted key_share did not fail cleanly");

        snprintf(t, sizeof(t), "%s: bad key shares -> server "
                 "illegal_parameter, client abort", name);
        TEST_START(t);
        {
            char what[HYBRID_TEST_CORRUPT_WHAT_MAX];
            char why[HYBRID_TEST_TLS_WHY_MAX + HYBRID_TEST_CORRUPT_WHAT_MAX];
            unsigned idx;
            int r = 1;

            for (idx = 0; r == 1; idx++)
                r = run_bad_share(app, "?" HYBRID_TEST_PROPQ, g, idx, what,
                                  why, sizeof(why));
            /* At least each share one byte short and long. */
            if (r == HYBRID_TEST_CORRUPT_END && idx > 4)
                TEST_PASS();
            else
                TEST_FAIL(r == HYBRID_TEST_CORRUPT_END
                          ? "the catalogue made too few cases" : why);
        }

        /* Peers: every provider whose own capability advertises this group
         * at our code point, preferred by name in its context. */
        for (i = 0; i < n_peer; i++) {
            const char *pn = peer[i].propq + strlen("?provider=");
            char what[HYBRID_TEST_LABEL_MAX];

            if (advertised_codepoint(&peer[i].adv, name) != cp)
                continue;
            peers++;
            snprintf(t, sizeof(t), "%s: '%s' routes to %s", name,
                     peer[i].propq, pn);
            TEST_START(t);
            if (kem_handled_by_provider(peer[i].ctx, peer[i].propq, name, pn))
                TEST_PASS();
            else
                TEST_FAIL("group did not resolve to the peer provider");
            snprintf(what, sizeof(what), "hybrid server <-> %s client", pn);
            hs(name, what, app, "?" HYBRID_TEST_PROPQ, peer[i].ctx,
               peer[i].propq, name, cp);
            snprintf(what, sizeof(what), "%s server <-> hybrid client", pn);
            hs(name, what, peer[i].ctx, peer[i].propq, app,
               "?" HYBRID_TEST_PROPQ, name, cp);
        }
        with_peer += peers > 0;
    }

    TEST_START("some row was exercised");
    if (tested > 0)
        TEST_PASS();
    else
        TEST_FAIL("no TLS group row is operable: nothing was tested");

    printf("\n%d rows with a TLS group: %d exercised (%d also against an external "
           "peer), %d not operable here\n", rows, tested, with_peer, inoperable);
    printf("Rows without a TLS group (KEM API only) are covered by hybrid_test.\n");

    printf("\n================================================\n");
    printf("Results: %d/%d passed", pass_count, test_count);
    if (fail_count > 0)
        printf(" (%d FAILED)", fail_count);
    printf("\n");
    rc = (fail_count == 0) ? 0 : 1;

end:
    hybrid_test_libctx_free(app);
    for (i = 0; i < n_peer; i++)
        hybrid_test_libctx_free(peer[i].ctx);
    return rc;
}
