/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Standalone driver shared by the fuzz harnesses (hybrid_decode_fuzz.c,
 * hybrid_op_fuzz.c) when built without libFuzzer: run the harness entry point
 * once per input file, and write the seeds the harnesses generate (-gen). A directory argument expands to its regular entries, so
 * `harness corpus/` replays a whole seed corpus. Surviving every input is the
 * pass signal; an ASan abort is the failure, which is what CI checks for.
 */
#ifndef HYBRID_FUZZ_DRIVER_H
#define HYBRID_FUZZ_DRIVER_H

#include <dirent.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <openssl/crypto.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static int fuzz_run_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    long n;
    unsigned char *buf;

    if (f == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        return 0; /* skip unreadable entries rather than fail the run */
    }
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0) {
        fclose(f);
        return 0;
    }
    rewind(f);
    /* Exactly n bytes, as libFuzzer passes them: a spare byte would hide a
     * one-byte over-read past the input from ASan. */
    buf = OPENSSL_malloc(n > 0 ? (size_t)n : 1);
    if (buf == NULL) {
        fclose(f);
        return 0;
    }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) {
        OPENSSL_free(buf);
        fclose(f);
        return 0;
    }
    fclose(f);
    LLVMFuzzerTestOneInput(buf, (size_t)n);
    OPENSSL_free(buf);
    return 1;
}

static void fuzz_run_path(const char *path)
{
    DIR *d = opendir(path);
    struct dirent *ent;
    char child[4096];

    if (d == NULL) {          /* not a directory: treat as a single file */
        fuzz_run_file(path);
        return;
    }
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.')
            continue;
        snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
        fuzz_run_file(child);
    }
    closedir(d);
}

/* Write a seed file: len bytes of buf to dir/name. 1 on success. */
static int fuzz_write_seed(const char *dir, const char *name,
                           const void *buf, size_t len)
{
    char path[4096];
    FILE *f;
    int ok;

    snprintf(path, sizeof(path), "%s/%s", dir, name);
    if ((f = fopen(path, "wb")) == NULL) {
        fprintf(stderr, "cannot write %s\n", path);
        return 0;
    }
    ok = fwrite(buf, 1, len, f) == len;
    return fclose(f) == 0 && ok;
}

#endif /* HYBRID_FUZZ_DRIVER_H */
