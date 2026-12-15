/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Sanitizer builds only (HYBRID_SANITIZE, CMakeLists.txt): keep every role
 * provider's module mapped for the life of the test process.
 *
 * A component provider may keep module-lifetime state (a lock, a table) that
 * only its globals point to. The tests are unload-clean (prov_util.h), and the
 * last unload of a provider also unmaps its module, so LeakSanitizer would
 * report that state as leaked although the provider keeps it on purpose. One
 * more reference with RTLD_NODELETE keeps the module and its globals mapped, so
 * LeakSanitizer finds the state reachable; no suppression is needed. Provider
 * teardown still runs at every unload.
 *
 * Only role providers (hybrid_test_roles_list) are pinned. This provider is not
 * one of them, so a leak in its code is reported as before. A role provider
 * built into libcrypto (default) has no module file, and dlopen finds none.
 *
 * The module file is the one OpenSSL loads by name: <dir>/<name><extension>,
 * with <dir> from OPENSSL_MODULES or, when that is unset, OpenSSL's built-in
 * modules directory, and the extension OpenSSL appends (OPENSSL_info). A test
 * that loads a role provider from anywhere else is not covered, and
 * LeakSanitizer reports that provider's module-lifetime state.
 */
#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <openssl/crypto.h>
#include "prov_util.h"

__attribute__((constructor))
static void hybrid_test_pin_role_modules(void)
{
    const char *dir = getenv("OPENSSL_MODULES");
    const char *ext = OPENSSL_info(OPENSSL_INFO_DSO_EXTENSION);
    HYBRID_TEST_LIST roles;
    char path[PATH_MAX];
    size_t i;

    if (dir == NULL)
        dir = OPENSSL_info(OPENSSL_INFO_MODULES_DIR);
    if (dir == NULL || ext == NULL)
        return;
    hybrid_test_roles_list(HYBRID_TEST_ALL, &roles);
    for (i = 0; i < roles.n; i++) {
        int n = snprintf(path, sizeof(path), "%s/%s%s", dir, roles.name[i],
                         ext);

        if (n > 0 && (size_t)n < sizeof(path))
            (void)dlopen(path, RTLD_NOW | RTLD_NODELETE);
    }
}
