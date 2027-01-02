/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef HYBRID_TEST_LOG_UTIL_H
#define HYBRID_TEST_LOG_UTIL_H

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include "tmp_util.h"     /* hybrid_test_tmpfile, HYBRID_TEST_PATH_MAX */

/*
 * What the provider logs while it loads: between _start() and _stop(),
 * HYBRID_LOG is "caps" and stderr goes to a temporary file. Call _stop() also
 * when _start() failed; it puts both back.
 */
typedef struct {
    FILE *f;
    char path[HYBRID_TEST_PATH_MAX];
    char *old_env;              /* HYBRID_LOG before, NULL if it was unset */
    int saved;                  /* the real stderr, -1 if not redirected */
} HYBRID_TEST_LOG;

/* 1 if the log is being captured. */
static inline int hybrid_test_log_start(HYBRID_TEST_LOG *l)
{
    const char *env = getenv("HYBRID_LOG");

    l->old_env = env != NULL ? OPENSSL_strdup(env) : NULL;
    l->saved = -1;
    l->f = hybrid_test_tmpfile(l->path, sizeof(l->path), "hybrid_log");
    if (l->f == NULL || (env != NULL && l->old_env == NULL)
            || setenv("HYBRID_LOG", "caps", 1) != 0)
        return 0;
    fflush(stderr);
    l->saved = dup(fileno(stderr));
    return l->saved >= 0 && dup2(fileno(l->f), fileno(stderr)) >= 0;
}

/* Put what was captured in cap[capsz], as a string. 0 if it cannot be read. */
static inline int hybrid_test_log_stop(HYBRID_TEST_LOG *l, char *cap,
                                       size_t capsz)
{
    ssize_t n = -1;

    if (l->saved >= 0) {
        fflush(stderr);
        dup2(l->saved, fileno(stderr));
        close(l->saved);
    }
    if (l->f != NULL) {
        if (lseek(fileno(l->f), 0, SEEK_SET) == 0)
            n = read(fileno(l->f), cap, capsz - 1);
        fclose(l->f);
        remove(l->path);
    }
    cap[n > 0 ? n : 0] = '\0';
    if (l->old_env != NULL)
        setenv("HYBRID_LOG", l->old_env, 1);
    else
        unsetenv("HYBRID_LOG");
    OPENSSL_free(l->old_env);
    return n >= 0;
}

#endif /* HYBRID_TEST_LOG_UTIL_H */
