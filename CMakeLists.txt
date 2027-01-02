cmake_minimum_required(VERSION 3.16)
# The provider reports this name and version (OSSL_PROV_PARAM_NAME /
# OSSL_PROV_PARAM_VERSION, `openssl list -providers -verbose`): bump the version
# here and nowhere else (docs/release-checklist.md).
project(hybrid-provider VERSION 0.2.0 LANGUAGES C)
# project() takes numbers only. "-dev" between releases, empty in a release.
set(HYBRID_PROV_VERSION_SUFFIX "-dev")
set(HYBRID_PROV_DEFS HYBRID_PROV_NAME="${PROJECT_NAME}"
                     HYBRID_PROV_VERSION="${PROJECT_VERSION}${HYBRID_PROV_VERSION_SUFFIX}")

set(CMAKE_C_STANDARD 11)

# Treat use of deprecated OpenSSL APIs as a hard error, for the provider and
# every test target in this directory. Rationale: OpenSSL 4.1 deprecates the
# int-typed ASN.1 string accessors (ASN1_STRING_set/_length) in favour of the
# size_t _ex variants; we want that (and any future deprecation) to fail the
# build here rather than slip by as a warning the way it does upstream. GCC/Clang
# only — MSVC spells this differently and Linux is the target platform.
if(NOT MSVC)
    add_compile_options(-Werror=deprecated-declarations)
endif()

# Memory-safety audit automation (issue #42). When ON, instrument the provider
# module AND every test target with AddressSanitizer + UndefinedBehaviorSanitizer
# (LeakSanitizer rides along with ASan on Linux), so a plain `ctest` run exercises
# the whole in-process suite under the sanitizers. Set before any target is
# defined so the flags apply globally. OpenSSL/liboqs/oqsprovider are NOT
# instrumented; every test gets LSAN_OPTIONS pointing at test/lsan.supp (end of
# this file), which suppresses only the PQ dependencies' init state, so a leak in
# provider code fails whichever test reaches it. See the header of test/lsan.supp
# for why that needs every test to be unload-clean. The CLI scenario tests
# shell out to the (uninstrumented) openssl binary, which cannot dlopen an
# instrumented provider, so CI excludes them from this leg.
option(HYBRID_SANITIZE "Build provider + tests with ASan/UBSan/LSan (issue #42)" OFF)
if(HYBRID_SANITIZE)
    if(MSVC)
        message(FATAL_ERROR "HYBRID_SANITIZE is GCC/Clang only")
    endif()
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all
                        -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address,undefined)
endif()

# Thread-safety audit automation (issue #43): build the provider + tests with
# ThreadSanitizer to catch data races on the provider's shared/cached state.
# Mutually exclusive with HYBRID_SANITIZE (ASan and TSan cannot be combined).
# The tsan CI leg runs only hybrid_threads_test and hybrid_define_first_use_test
# under this build, since races internal to (uninstrumented) libcrypto/liboqs
# would otherwise dominate the report; test/tsan.supp suppresses any that still
# surface from library frames.
option(HYBRID_TSAN "Build provider + tests with ThreadSanitizer (issue #43)" OFF)
if(HYBRID_TSAN)
    if(MSVC)
        message(FATAL_ERROR "HYBRID_TSAN is GCC/Clang only")
    endif()
    if(HYBRID_SANITIZE)
        message(FATAL_ERROR "HYBRID_TSAN and HYBRID_SANITIZE are mutually exclusive")
    endif()
    add_compile_options(-fsanitize=thread -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=thread)
endif()

# Line/branch coverage of the provider sources. GCC gcov instrumentation
# (--coverage) of the provider module AND the tests; the report (target
# `coverage`, end of this file) is filtered to the provider sources only. The
# .so links libgcov statically, so the uninstrumented openssl binary used by the
# CLI scenario tests still records coverage when it loads the module; .gcda files
# are flushed at dlclose/process exit. -O0 keeps line attribution exact. GCC only:
# clang's --coverage emits gcov data from a different gcov version, which gcovr
# then needs pointed at `llvm-cov gcov` (HYBRID_GCOV_EXECUTABLE). See TESTING.md
# "Code coverage". -fprofile-update=atomic: the threads/parallel tests update
# the same counters concurrently, and non-atomic increments then corrupt them
# (gcov reports negative branch counts and gcovr refuses the data).
option(HYBRID_COVERAGE "Build provider + tests with gcov coverage instrumentation" OFF)
if(HYBRID_COVERAGE)
    if(MSVC)
        message(FATAL_ERROR "HYBRID_COVERAGE is GCC/Clang only")
    endif()
    if(HYBRID_SANITIZE OR HYBRID_TSAN OR HYBRID_HARDEN)
        message(FATAL_ERROR "HYBRID_COVERAGE is mutually exclusive with "
                "HYBRID_SANITIZE/HYBRID_TSAN/HYBRID_HARDEN (it needs -O0)")
    endif()
    add_compile_options(--coverage -fprofile-update=atomic -O0 -g)
    add_link_options(--coverage)
endif()

# Compiler/linker hardening. Enables the "compiler defenses" the OpenSSF
# Security-Focused Guide for AI Code Assistant Instructions calls for in its
# C/C++ guidance (stack canaries, FORTIFY_SOURCE, DEP/NX) — see CONTRIBUTING.md
# "Security conventions". OFF by default so local dev builds stay fast and unhardened;
# CI's push/PR leg turns it ON (-DHYBRID_HARDEN=ON) so the shipped provider AND
# the test binaries are proven to build clean and pass with hardening on. The
# dynamic analysis legs (ASan/UBSan/TSan/libFuzzer) remain the primary defence;
# this is a cheap belt-and-suspenders check, not a replacement. Each flag is
# feature-tested rather than assumed, so an older or non-x86 toolchain skips the
# ones it lacks instead of failing to configure.
option(HYBRID_HARDEN "Build with compiler/linker hardening flags (CI leg)" OFF)
if(HYBRID_HARDEN)
    if(MSVC)
        message(FATAL_ERROR "HYBRID_HARDEN is GCC/Clang only")
    endif()
    include(CheckCCompilerFlag)
    # FORTIFY_SOURCE is a no-op without optimization, so force -O2 for this build.
    add_compile_options(-O2)
    # -U first: Ubuntu's gcc predefines _FORTIFY_SOURCE under -O; redefining it
    # warns, and -Werror=format-security (below) would turn that warning fatal.
    add_compile_options(-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2)
    foreach(_hp_flag
            -fstack-protector-strong    # stack canaries
            -fstack-clash-protection    # large-stack-probe guard
            -fcf-protection=full        # Intel CET (DEP/NX-class CFI)
            -Wformat -Wformat-security -Werror=format-security)
        string(MAKE_C_IDENTIFIER "HAVE_HP${_hp_flag}" _hp_var)
        check_c_compiler_flag("${_hp_flag}" ${_hp_var})
        if(${_hp_var})
            add_compile_options("${_hp_flag}")
        endif()
    endforeach()
    # Link-time hardening: full RELRO (GOT read-only) + non-executable stack.
    add_link_options(-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
endif()

# Without a build type CMake passes no optimisation flag, and the module is over
# half as large again. Default to Release, which also defines NDEBUG. Not for
# the instrumented builds: they choose their own flags and keep assert() active.
if(NOT CMAKE_BUILD_TYPE AND NOT HYBRID_SANITIZE AND NOT HYBRID_TSAN
   AND NOT HYBRID_COVERAGE AND NOT HYBRID_FUZZ)
    set(CMAKE_BUILD_TYPE Release)
    message(STATUS "No CMAKE_BUILD_TYPE given, using ${CMAKE_BUILD_TYPE}")
endif()

# Compile-time warning policy (issue #133). The broad -Wall -Wextra set is ON for
# *every* build — there is no reason to hide warnings from a local developer. Two
# categories are suppressed deliberately, matching OpenSSL's own build:
# -Wunused-parameter is unavoidable in the fixed-signature provider dispatch
# callbacks, and -Wmissing-field-initializers flags the intentionally
# zero-terminated OSSL_ALGORITHM tables. GCC/Clang only (MSVC spells warnings
# differently and Linux is the target); applied globally before any target.
if(NOT MSVC)
    add_compile_options(-Wall -Wextra
                        -Wno-unused-parameter
                        -Wno-missing-field-initializers)
endif()

# Promoting those warnings to hard errors (-Werror) is a separate, opt-in step,
# OFF by default. A blanket -Werror over the full -Wall/-Wextra surface is brittle
# in a project that deliberately spans OpenSSL 3.0..master and GCC/Clang of varying
# ages (and floats some legs to liboqs/oqsprovider main): a new warning from a
# newer toolchain or a drifting upstream header would otherwise red-line an
# unrelated local build. So only the push/PR gate turns it ON (-DHYBRID_WERROR=ON),
# proving the provider AND every test target compile warning-clean before merge,
# while local builds keep the warnings informational. This mirrors OpenSSL's own
# --strict-warnings. The narrow, stable -Werror= flags above (deprecated-decls,
# format-security, implicit-function-declaration) stay unconditional by contrast.
# See CONTRIBUTING.md "Compile-warning policy".
option(HYBRID_WERROR "Promote -Wall/-Wextra warnings to errors (CI gate; issue #133)" OFF)
if(HYBRID_WERROR AND NOT MSVC)
    add_compile_options(-Werror)
endif()

# Allow pointing to a local OpenSSL build:
#   cmake .. -DOPENSSL_ROOT_DIR=../.local
# OpenSSL's own install puts its libraries in <prefix>/lib64 on x86_64, a
# directory CMake does not search on Debian-family hosts
# (FIND_LIBRARY_USE_LIB64_PATHS is off there), so it is named explicitly;
# otherwise the system libcrypto is linked against this prefix's headers.
if(DEFINED OPENSSL_ROOT_DIR)
    set(OPENSSL_USE_STATIC_LIBS FALSE)
    list(INSERT CMAKE_PREFIX_PATH 0 "${OPENSSL_ROOT_DIR}")
    list(INSERT CMAKE_LIBRARY_PATH 0 "${OPENSSL_ROOT_DIR}/lib64"
                                     "${OPENSSL_ROOT_DIR}/lib")
endif()

# 3.0 is the real floor: the provider uses only 3.0-era EVP (EVP_PKEY_encapsulate,
# EVP_PKEY_Q_keygen, fromdata, OSSL_PARAM_BLD). Hybrid sigs need a 3.2+ oqsprovider
# and composite needs 3.5+ (gated below), but neither raises the compile floor.
find_package(OpenSSL 3.0 REQUIRED)
message(STATUS "Using OpenSSL ${OPENSSL_VERSION} from ${OPENSSL_INCLUDE_DIR}")

# With OPENSSL_ROOT_DIR given, headers and both libraries must come from it: a
# library found elsewhere (a system OpenSSL) links against these headers and
# fails at link or run time, far from the cause.
if(DEFINED OPENSSL_ROOT_DIR)
    get_filename_component(_hp_ossl_root "${OPENSSL_ROOT_DIR}" REALPATH)
    foreach(_hp_var OPENSSL_INCLUDE_DIR OPENSSL_CRYPTO_LIBRARY OPENSSL_SSL_LIBRARY)
        get_filename_component(_hp_path "${${_hp_var}}" REALPATH)
        string(FIND "${_hp_path}/" "${_hp_ossl_root}/" _hp_at)
        if(NOT _hp_at EQUAL 0)
            message(FATAL_ERROR
                "${_hp_var} is ${${_hp_var}}, outside OPENSSL_ROOT_DIR "
                "(${OPENSSL_ROOT_DIR}). Set it to the file under that prefix "
                "(-D${_hp_var}=...), and start from an empty build directory.")
        endif()
    endforeach()
endif()

# OpenSSL 4.1 deprecated the int-typed ASN1_STRING_set()/ASN1_STRING_length() in
# favour of the size_t ASN1_STRING_set1_data()/ASN1_STRING_get_length(). Detect the
# new API by feature test, NOT by version: 4.1.0-dev reports the same version both
# before and after the symbols landed, so OPENSSL_VERSION_NUMBER cannot tell them
# apart. hybrid_asn1_compat.h selects on the resulting define.
#
# The probe is compile-only (STATIC_LIBRARY try-compile, so no link step) and
# treats an implicit declaration as an error: that way it keys purely off whether
# the OpenSSL *headers* declare the new symbol, independent of which libcrypto the
# link resolves to (find_package can pick a mismatched system library).
include(CheckCSourceCompiles)
set(_hp_saved_ttype "${CMAKE_TRY_COMPILE_TARGET_TYPE}")
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
set(CMAKE_REQUIRED_INCLUDES "${OPENSSL_INCLUDE_DIR}")
if(NOT MSVC)
    set(CMAKE_REQUIRED_FLAGS "-Werror=implicit-function-declaration")
endif()
check_c_source_compiles("
#include <openssl/asn1.h>
size_t hp_probe(const ASN1_STRING *s) { return ASN1_STRING_get_length(s); }
" HAVE_ASN1_STRING_GET_LENGTH)
unset(CMAKE_REQUIRED_INCLUDES)
unset(CMAKE_REQUIRED_FLAGS)
set(CMAKE_TRY_COMPILE_TARGET_TYPE "${_hp_saved_ttype}")
if(HAVE_ASN1_STRING_GET_LENGTH)
    add_compile_definitions(HAVE_ASN1_STRING_GET_LENGTH)
endif()

# Locate the matching `openssl` CLI (next to the OpenSSL we build against), used
# by the separate-process shell scenario tests. Derived from the crypto lib's
# location so it tracks OPENSSL_ROOT_DIR rather than any system install.
get_filename_component(_ossl_libdir "${OPENSSL_CRYPTO_LIBRARY}" DIRECTORY)
get_filename_component(_ossl_prefix "${_ossl_libdir}" DIRECTORY)
find_program(OPENSSL_CLI openssl
    HINTS "${_ossl_prefix}/bin" "${_ossl_prefix}/apps"
    NO_DEFAULT_PATH)
if(NOT OPENSSL_CLI)
    find_program(OPENSSL_CLI openssl)   # fall back to PATH
endif()

# KEM key-file encoders/decoders. Off by default, mirroring oqsprovider's
# OQS_KEM_ENCODERS option: KEM keys are usually ephemeral, only a few hybrid
# KEMs have an assigned OID, and the format uses OQS's private OID arc.
option(HYBRID_KEM_ENCODERS "Build encoders/decoders for hybrid KEM key files" OFF)

# Composite (LAMPS) signature family. A build-flag-gated *capability of the hybrid
# provider* (not a separate module). Default ON: this provider exists to carry
# pre-standardization algorithms, so the composite family ships by default and is
# expected to be turned off (or removed) once OpenSSL's default provider offers
# native composite signatures.
option(HYBRID_COMPOSITE "Build the composite (LAMPS) signature family" ON)
# Composite tiers have different OpenSSL floors:
#   - standardized (ML-DSA / ML-KEM): 3.5+. RFC 10073 mandates the composite private
#     key BE the ML-DSA/ML-KEM seed, and serializing that seed uses OpenSSL's seed
#     API (OSSL_PKEY_PARAM_ML_DSA_SEED / _ML_KEM_SEED), added in 3.5. The header
#     names those macros, but composite_sig_prov.h provides a compile fallback and the
#     provider does not *register* the standardized tiers below 3.5 (see
#     hybrid_prov.c / OPENSSL_SEED_API_AVAILABLE).
#   - experimental (Falcon/MAYO/CROSS/UOV/SNOVA/MQOM3): serialize the RAW private
#     key (OSSL_PKEY_PARAM_PRIV_KEY, present since 3.0) and take their PQ half from
#     oqsprovider, so they run on the oqsprovider floor (3.2+) — no seed API needed.
# So the composite family builds on 3.2+; the standardized tiers self-activate at
# runtime on 3.5+. Below 3.2 (no TLS-SIGALG advertising) force off.
if(HYBRID_COMPOSITE AND OPENSSL_VERSION VERSION_LESS 3.2)
    message(STATUS "HYBRID_COMPOSITE needs OpenSSL 3.2+ (oqsprovider floor); disabling on ${OPENSSL_VERSION}")
    set(HYBRID_COMPOSITE OFF)
endif()
# Whether the default provider's ML-KEM/ML-DSA seed-import API is available here
# (OSSL_PKEY_PARAM_ML_{KEM,DSA}_SEED, added in 3.5). Single source for the 3.5+
# floor shared by every seed-based test: the standardized composite tiers and the
# X-Wing KAT (which rebuilds keys from the draft's seeds). Below it, those tests
# are not registered; the experimental tier runs regardless.
if(OPENSSL_VERSION VERSION_GREATER_EQUAL 3.5)
    set(SEED_API ON)
else()
    set(SEED_API OFF)
endif()

# Provider shared library
add_library(hybrid-provider MODULE
    hybrid_prov.c
    hybrid_keymgmt.c
    hybrid_kem.c
    hybrid_sig.c
    hybrid_caps.c
    hybrid_encoder.c
    hybrid_decoder.c
)
target_include_directories(hybrid-provider PRIVATE ${OPENSSL_INCLUDE_DIR})
target_link_libraries(hybrid-provider PRIVATE OpenSSL::Crypto)
target_compile_definitions(hybrid-provider PRIVATE ${HYBRID_PROV_DEFS})
if(HYBRID_KEM_ENCODERS)
    target_compile_definitions(hybrid-provider PRIVATE HYBRID_KEM_ENCODERS)
endif()
if(HYBRID_COMPOSITE)
    target_sources(hybrid-provider PRIVATE
        composite_keymgmt.c
        composite_sig.c
        composite_encoder.c
        composite_decoder.c
        composite_sig_caps.c
        composite_kem.c
    )
    target_compile_definitions(hybrid-provider PRIVATE HYBRID_COMPOSITE)
endif()
# No SUFFIX override: an OpenSSL provider is a CMake MODULE library, whose
# default suffix is already the right one per platform (.so on Linux/macOS,
# .dll on Windows) — matching what OpenSSL's loader looks for. PREFIX "" just
# drops the "lib" so the module is hybrid.so, not libhybrid.so.
set_target_properties(hybrid-provider PROPERTIES
    PREFIX ""
    OUTPUT_NAME "hybrid"
)

# Test executable
enable_testing()

# Provider roles for the tests (issue #221; test/prov_util.h): space-separated
# provider names as OSSL_PROVIDER_load takes them, on OPENSSL_MODULES. These are
# the single defaults (compiled into the test executables, passed to the
# CLI harness); override per run with the environment variable of the
# same name, e.g. HYBRID_TEST_STD_PQ_PEERS="default libwolfprov".
set(HYBRID_TEST_EXP_PEERS "oqsprovider" CACHE STRING
    "Experimental PQ peer providers for the tests")
set(HYBRID_TEST_STD_PQ_PEERS "default" CACHE STRING
    "Standardized PQ (ML-KEM/ML-DSA/SLH-DSA) providers for the tests")
set(HYBRID_TEST_CLASSIC_PROVIDERS "default" CACHE STRING
    "Classical-component providers for the tests")

add_executable(hybrid_test test/hybrid_test.c)
target_include_directories(hybrid_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_test PRIVATE OpenSSL::Crypto)
# With the composite family built, this suite also drives the composite ML-KEMs
# through the generic KEM tests (self-consistency, negative paths, encode
# round-trip), replacing the former standalone composite_kem_prov_test.
if(HYBRID_COMPOSITE)
    target_compile_definitions(hybrid_test PRIVATE HYBRID_COMPOSITE)
endif()
add_test(NAME hybrid_interop_test COMMAND hybrid_test)

# Ensure test can find the provider and the right libcrypto
set_tests_properties(hybrid_interop_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# TLS handshake interop test (in-process, dual libctx via memory BIOs)
add_executable(hybrid_tls_test test/hybrid_tls_test.c)
target_include_directories(hybrid_tls_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_tls_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
add_test(NAME hybrid_tls_test COMMAND hybrid_tls_test)
set_tests_properties(hybrid_tls_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Config-driven component selection test (pq-propquery / classic-propquery)
add_executable(hybrid_config_test test/hybrid_config_test.c)
target_include_directories(hybrid_config_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_config_test PRIVATE OpenSSL::Crypto)
if(HYBRID_COMPOSITE)
    target_compile_definitions(hybrid_config_test PRIVATE HYBRID_COMPOSITE)
endif()
add_test(NAME hybrid_config_test COMMAND hybrid_config_test)
# LABELS "slow": one keygen of every row per (slot, provider) pin, ~10-20 s on
# a CI runner. The >= 3.5 push/PR and sanitize legs exclude it (`-LE slow`);
# the pre-3.5 legs run it by name (PRE35_TESTS), the coverage and weekly legs
# run everything.
set_tests_properties(hybrid_config_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
    LABELS "slow")

# cnf-declared hybrid KEMs ("define-kem"; issue #112)
add_executable(hybrid_define_kem_test test/hybrid_define_kem_test.c)
target_include_directories(hybrid_define_kem_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_define_kem_test PRIVATE OpenSSL::Crypto)
if(HYBRID_COMPOSITE)
    target_compile_definitions(hybrid_define_kem_test PRIVATE HYBRID_COMPOSITE)
endif()
add_test(NAME hybrid_define_kem_test COMMAND hybrid_define_kem_test)
set_tests_properties(hybrid_define_kem_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Cross-provider test-methodology: unpinned (store)
# property-query resolution runs alongside the pinned runs, and the provider's
# config keys are settable programmatically via OSSL_PROVIDER_load_ex() with no
# .cnf. OSSL_PROVIDER_load_ex() is a 3.5+ API (and the test uses only
# default-provider components, also >= 3.5), so gate the target on 3.5 — on
# 3.0/3.1 it would otherwise fail to link (undefined reference).
if(OPENSSL_VERSION VERSION_GREATER_EQUAL 3.5)
    add_executable(hybrid_methodology_test test/hybrid_methodology_test.c)
    target_include_directories(hybrid_methodology_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(hybrid_methodology_test PRIVATE OpenSSL::Crypto)
    add_test(NAME hybrid_methodology_test COMMAND hybrid_methodology_test)
    set_tests_properties(hybrid_methodology_test PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
    )
endif()

# Cross-provider interop test against oqsprovider (built from GitHub main via
# test/setup_oqs_interop.sh, which symlinks oqsprovider.so into the build dir).
# Self-skips when oqsprovider is not on the module path.
add_executable(hybrid_oqs_test test/hybrid_oqs_test.c)
target_include_directories(hybrid_oqs_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_oqs_test PRIVATE OpenSSL::Crypto)
add_test(NAME hybrid_oqs_test COMMAND hybrid_oqs_test)
set_tests_properties(hybrid_oqs_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Drop-in replacement test: with oqsprovider in PQ-only mode (its
# OQS_CEDE_HYBRIDS switch), hybrid-provider must serve every hybrid — KEMs on
# OpenSSL 3.0+, sigs on 3.2+, composite on 3.5+. Self-skips only when
# oqsprovider is absent; FAILS if oqsprovider is present but does not honour
# the switch, so the run goes red instead of silently passing. The test also
# setenv()s OQS_CEDE_HYBRIDS itself before loading providers; it is set here
# too for visibility.
add_executable(hybrid_replace_test test/hybrid_replace_test.c)
target_include_directories(hybrid_replace_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_replace_test PRIVATE OpenSSL::Crypto)
add_test(NAME hybrid_replace_test COMMAND hybrid_replace_test)
set_tests_properties(hybrid_replace_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR};OQS_CEDE_HYBRIDS=1"
)

# Private component-context test: hybrid sources Frodo/BIKE/HQC base from its
# own libctx (default + oqsprovider), so the app context has no group collision
# and these hybrids work over TLS. Self-skips when oqsprovider is unavailable.
add_executable(hybrid_compctx_test test/hybrid_compctx_test.c)
target_include_directories(hybrid_compctx_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_compctx_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
add_test(NAME hybrid_compctx_test COMMAND hybrid_compctx_test)
set_tests_properties(hybrid_compctx_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Encoder interop test: hybrid-written SPKI decoded + verified by oqsprovider.
add_executable(hybrid_encode_test test/hybrid_encode_test.c)
target_include_directories(hybrid_encode_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_encode_test PRIVATE OpenSSL::Crypto)
add_test(NAME hybrid_encode_test COMMAND hybrid_encode_test)
set_tests_properties(hybrid_encode_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Component extraction / composition test: for every row of
# the master tables, pull each component (public AND private) out of a
# hybrid/composite key as a standalone EVP_PKEY, assert the inner encoding matches
# the standalone component, and recompose. Standardized rows use default-provider
# components (>= 3.5); the experimental/oqs rows self-skip without oqsprovider.
add_executable(hybrid_extract_test test/hybrid_extract_test.c)
target_include_directories(hybrid_extract_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_extract_test PRIVATE OpenSSL::Crypto)
if(HYBRID_COMPOSITE)
    target_compile_definitions(hybrid_extract_test PRIVATE HYBRID_COMPOSITE)
endif()
add_test(NAME hybrid_extract_test COMMAND hybrid_extract_test)
set_tests_properties(hybrid_extract_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# TLS-GROUP code-point parity: our tls_codepoint values vs the live capabilities
# advertised by the default provider / oqsprovider (guards against drift).
add_executable(hybrid_capability_test test/hybrid_capability_test.c)
target_include_directories(hybrid_capability_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_capability_test PRIVATE OpenSSL::Crypto)
if(HYBRID_COMPOSITE)
    target_compile_definitions(hybrid_capability_test PRIVATE HYBRID_COMPOSITE)
endif()
add_test(NAME hybrid_capability_test COMMAND hybrid_capability_test)
set_tests_properties(hybrid_capability_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# hybrid_log() diagnostics: HYBRID_LOG=1 reports the drop of an inoperable
# hybrid (a group/sigalg whose components are not both fetchable); silent when
# unset. Runs in a default-only context so the Frodo groups are dropped.
add_executable(hybrid_log_test test/hybrid_log_test.c)
target_include_directories(hybrid_log_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_log_test PRIVATE OpenSSL::Crypto)
add_test(NAME hybrid_log_test COMMAND hybrid_log_test)
if(HYBRID_COMPOSITE)
    target_compile_definitions(hybrid_log_test PRIVATE HYBRID_COMPOSITE)
endif()
set_tests_properties(hybrid_log_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# What happens when a component's keys do not have the sizes in our tables, and
# when no component provider can import a seed. Uses a stub component provider
# built into the test.
add_executable(hybrid_component_check_test test/hybrid_component_check_test.c)
target_include_directories(hybrid_component_check_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_component_check_test PRIVATE OpenSSL::Crypto)
if(HYBRID_COMPOSITE)
    target_compile_definitions(hybrid_component_check_test PRIVATE HYBRID_COMPOSITE)
endif()
add_test(NAME hybrid_component_check_test
         COMMAND hybrid_component_check_test)
set_tests_properties(hybrid_component_check_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Hybrid components from a PKCS#11 token (TESTING.md). Off by default: it needs
# pkcs11-provider and the token modules, which test/setup_pkcs11_interop.sh
# builds (it prints these options). One ctest per token in
# HYBRID_TEST_PKCS11_TOKENS, a list of <kind>=<PKCS#11 module> entries; the kind
# names the token's setup in the test (kryoptic, softokn). Once on, a missing
# module or token fails the test. Both slot roles point at the token provider.
option(HYBRID_PKCS11_TEST "Build and run hybrid_pkcs11_test (components from PKCS#11 tokens)" OFF)
# The provider name is pkcs11-provider's module name, which the setup script
# links into the build directory (P11PROV_NAME there).
set(HYBRID_TEST_PKCS11_PROVIDER "pkcs11" CACHE STRING
    "Provider name of pkcs11-provider, for hybrid_pkcs11_test")
set(HYBRID_TEST_PKCS11_TOKENS "" CACHE STRING
    "Tokens for hybrid_pkcs11_test: <kind>=<PKCS#11 module>;...")
if(HYBRID_PKCS11_TEST)
    if(NOT HYBRID_TEST_PKCS11_TOKENS)
        message(FATAL_ERROR "HYBRID_PKCS11_TEST needs HYBRID_TEST_PKCS11_TOKENS "
                            "(test/setup_pkcs11_interop.sh prints it)")
    endif()
    add_executable(hybrid_pkcs11_test test/hybrid_pkcs11_test.c)
    target_include_directories(hybrid_pkcs11_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(hybrid_pkcs11_test PRIVATE OpenSSL::SSL OpenSSL::Crypto ${CMAKE_DL_LIBS})
    target_compile_definitions(hybrid_pkcs11_test PRIVATE
        HYBRID_TEST_DEFAULT_PKCS11_PROVIDER="${HYBRID_TEST_PKCS11_PROVIDER}")
    if(HYBRID_COMPOSITE)
        target_compile_definitions(hybrid_pkcs11_test PRIVATE HYBRID_COMPOSITE)
    endif()
    # The token kinds the test sets up: its token_kinds table, which rejects
    # any other kind too.
    set(_pkcs11_kinds kryoptic softokn)
    foreach(_tok ${HYBRID_TEST_PKCS11_TOKENS})
        if(NOT _tok MATCHES "^([^=]+)=(.+)$")
            message(FATAL_ERROR "HYBRID_TEST_PKCS11_TOKENS: '${_tok}' is not <kind>=<module>")
        endif()
        set(_kind ${CMAKE_MATCH_1})
        set(_module ${CMAKE_MATCH_2})
        if(NOT _kind IN_LIST _pkcs11_kinds)
            message(FATAL_ERROR "HYBRID_TEST_PKCS11_TOKENS: unknown token kind "
                                "'${_kind}' (known: ${_pkcs11_kinds})")
        endif()
        add_test(NAME hybrid_pkcs11_test_${_kind} COMMAND hybrid_pkcs11_test)
        set_tests_properties(hybrid_pkcs11_test_${_kind} PROPERTIES
            ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR};HYBRID_TEST_PKCS11_TOKEN=${_kind};HYBRID_TEST_PKCS11_TOKEN_MODULE=${_module};HYBRID_TEST_STD_PQ_PEERS=${HYBRID_TEST_PKCS11_PROVIDER};HYBRID_TEST_CLASSIC_PROVIDERS=${HYBRID_TEST_PKCS11_PROVIDER};OQS_CEDE_HYBRIDS=1"
            LABELS "pkcs11")
    endforeach()
endif()

# End-to-end hybrid-signature certificate over TLS 1.3 (in-process). Self-skips
# per-algorithm when the components are unavailable (e.g. no ML-DSA on 3.4).
add_executable(hybrid_cert_tls_test test/hybrid_cert_tls_test.c)
target_include_directories(hybrid_cert_tls_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_cert_tls_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
add_test(NAME hybrid_cert_tls_test COMMAND hybrid_cert_tls_test)
set_tests_properties(hybrid_cert_tls_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# KEM key-file interop test (SPKI + PKCS8 round-trip vs oqsprovider). Self-skips
# unless both providers were built with KEM encoders on (HYBRID_KEM_ENCODERS /
# OQS_KEM_ENCODERS).
add_executable(hybrid_kem_encode_test test/hybrid_kem_encode_test.c)
target_include_directories(hybrid_kem_encode_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_kem_encode_test PRIVATE OpenSSL::Crypto)
# With composite built, this suite also round-trips composite KEM key files
# (hybrid->hybrid self), the serialization half of the former composite_kem_prov_test.
if(HYBRID_COMPOSITE)
    target_compile_definitions(hybrid_kem_encode_test PRIVATE HYBRID_COMPOSITE)
endif()
add_test(NAME hybrid_kem_encode_test COMMAND hybrid_kem_encode_test)
set_tests_properties(hybrid_kem_encode_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Provider-coexistence test (M8 drop-in contract; inverse of oqsprovider's
# alg-overlap test). Fetch-only, so it covers the whole inventory without a PQ
# base; loads oqsprovider when present to also prove hybrid<->oqs coexistence.
add_executable(hybrid_coexist_test test/hybrid_coexist_test.c)
target_include_directories(hybrid_coexist_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_coexist_test PRIVATE OpenSSL::Crypto)
add_test(NAME hybrid_coexist_test COMMAND hybrid_coexist_test)
set_tests_properties(hybrid_coexist_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# EVP_PKEY parameter round-trip / gettable-param parity (raw OSSL_PARAM export +
# import, distinct from the DER encoder tests). Drives the full tables; each
# algorithm self-skips when its components are unavailable.
add_executable(hybrid_param_test test/hybrid_param_test.c)
target_include_directories(hybrid_param_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_param_test PRIVATE OpenSSL::Crypto)
add_test(NAME hybrid_param_test COMMAND hybrid_param_test)
set_tests_properties(hybrid_param_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# "pkey -text" (TEXT) encoder coverage: every key type prints a named,
# two-component, non-truncated text form. Always built (covers the hybrid sig
# family); iterates the composite families too when built with -DHYBRID_COMPOSITE.
add_executable(hybrid_text_test test/hybrid_text_test.c)
target_include_directories(hybrid_text_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_text_test PRIVATE OpenSSL::Crypto)
if(HYBRID_COMPOSITE)
    target_compile_definitions(hybrid_text_test PRIVATE HYBRID_COMPOSITE)
endif()
add_test(NAME hybrid_text_test COMMAND hybrid_text_test)
set_tests_properties(hybrid_text_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Decoder robustness vs external/malformed inputs: multi-object PEM with
# the target key not first (generic PEM routing), and malformed/truncated/garbage
# SPKI failing cleanly without a crash (meaningful under the ASan leg). Composite
# families additionally iterated with -DHYBRID_COMPOSITE.
add_executable(hybrid_decode_neg_test test/hybrid_decode_neg_test.c)
target_include_directories(hybrid_decode_neg_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_decode_neg_test PRIVATE OpenSSL::Crypto)
if(HYBRID_COMPOSITE)
    target_compile_definitions(hybrid_decode_neg_test PRIVATE HYBRID_COMPOSITE)
endif()
add_test(NAME hybrid_decode_neg_test COMMAND hybrid_decode_neg_test)
set_tests_properties(hybrid_decode_neg_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Operation-level negatives (sign/verify, encaps/decaps misuse: missing key
# material, short buffers, malformed signatures/ciphertexts) and the dispatch
# entry points no round-trip reaches (key/ctx dup, param introspection,
# set_params guards). Every family iterated from its table; composite with
# -DHYBRID_COMPOSITE.
foreach(_t hybrid_op_neg_test hybrid_dispatch_test hybrid_entry_guard_test)
    add_executable(${_t} test/${_t}.c)
    target_include_directories(${_t} PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(${_t} PRIVATE OpenSSL::Crypto)
    if(HYBRID_COMPOSITE)
        target_compile_definitions(${_t} PRIVATE HYBRID_COMPOSITE)
    endif()
    add_test(NAME ${_t} COMMAND ${_t})
    set_tests_properties(${_t} PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}")
endforeach()
# D3 checks the name and version the provider reports against HYBRID_PROV_DEFS.
target_compile_definitions(hybrid_dispatch_test PRIVATE ${HYBRID_PROV_DEFS})

# Allocation-failure injection: fails each provider-site OPENSSL_*alloc in turn
# and requires a clean, leak-free, fail-closed outcome. A call site counts as the
# provider's by its __FILE__ basename, matched against the provider target's own
# sources (read from the target here, so the list is never kept twice).
get_target_property(_hp_srcs hybrid-provider SOURCES)
set(_hp_src_names "")
foreach(_s ${_hp_srcs})
    get_filename_component(_n ${_s} NAME)
    list(APPEND _hp_src_names ${_n})
endforeach()
string(REPLACE ";" ":" _hp_src_names "${_hp_src_names}")
add_executable(hybrid_alloc_fail_test test/hybrid_alloc_fail_test.c)
target_include_directories(hybrid_alloc_fail_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_alloc_fail_test PRIVATE OpenSSL::Crypto)
target_compile_definitions(hybrid_alloc_fail_test PRIVATE
    HYBRID_PROVIDER_SOURCES="${_hp_src_names}")
if(HYBRID_COMPOSITE)
    target_compile_definitions(hybrid_alloc_fail_test PRIVATE HYBRID_COMPOSITE)
endif()
add_test(NAME hybrid_alloc_fail_test COMMAND hybrid_alloc_fail_test)
# LABELS "slow": one injected run per sampled allocation site of every row makes
# this the suite's longest test (~45 s, ~100 s under ASan) and the critical path
# of a parallel ctest, so the push/PR and sanitize legs exclude it
# (`-LE 'bench|slow'`); the coverage and weekly legs run it. `ctest -LE slow` skips it
# locally.
set_tests_properties(hybrid_alloc_fail_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
    LABELS "slow")

# CMS SignedData with hybrid signatures (in-process analog of oqsprovider's CMS
# scripts). ML-DSA hybrids need only the default provider; Falcon/MAYO/… self-
# skip without oqsprovider, and each algorithm self-skips if unavailable.
add_executable(hybrid_cms_test test/hybrid_cms_test.c)
target_include_directories(hybrid_cms_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_cms_test PRIVATE OpenSSL::Crypto)
add_test(NAME hybrid_cms_test COMMAND hybrid_cms_test)
# CMS resolves the signer's algorithm by name from the libctx (no property query),
# so a co-loaded oqsprovider advertising the same hybrid names would shadow ours on
# the -noattr path and fail at CMS_final. OQS_CEDE_HYBRIDS=1 makes oqsprovider cede
# those names to us (it still provides the standalone PQ pieces we compose over), so
# our provider unambiguously serves them and -noattr runs strictly. Harmless when
# oqsprovider is absent.
set_tests_properties(hybrid_cms_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR};OQS_CEDE_HYBRIDS=1"
)

# Concurrency / fork / teardown stress test (issue #43): many threads doing
# keygen/encaps/decaps/sign/verify on shared algorithms and a shared key,
# concurrent provider load/unload, and a fork-then-operate leg — the regression
# guard that the provider keeps no shared mutable runtime state (per-instance
# immutable cede tables + constant sizes). Runs under ASan on the sanitize leg
# and under TSan on the tsan leg. Uses X25519MLKEM768 + p256_mldsa44; each libctx
# loads oqsprovider best-effort, so the PQ halves resolve on OpenSSL < 3.5 too
# (native default provider on >= 3.5), letting it run on the whole version matrix.
#
# POSIX-only: it uses pthreads and fork(). The provider targets Linux (see
# CLAUDE.md), and a portable-threads rewrite would add noise for no coverage
# gain, so the test is simply gated to UNIX rather than ported to Windows.
if(UNIX)
find_package(Threads REQUIRED)
# hybrid_define_first_use_test: a define-kem declaration finds its component
# sizes on first use, under a lock.
set(_hp_thread_tests hybrid_threads_test hybrid_define_first_use_test)
foreach(_t IN LISTS _hp_thread_tests)
    add_executable(${_t} test/${_t}.c)
    target_include_directories(${_t} PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(${_t} PRIVATE OpenSSL::Crypto Threads::Threads)
endforeach()
# Under ThreadSanitizer, disable ASLR (setarch -R) and point TSan at the
# library-frame suppressions: modern kernels randomize mmap enough that TSan's
# fixed shadow mapping aborts with "unexpected memory mapping" otherwise. The
# wrapper is a no-op for non-TSan builds.
set(_hp_thread_wrapper)
set(_hp_thread_env "OPENSSL_MODULES=${CMAKE_BINARY_DIR}")
if(HYBRID_TSAN)
    find_program(SETARCH_EXE setarch)
    if(SETARCH_EXE)
        set(_hp_thread_wrapper ${SETARCH_EXE} -R)
    endif()
    list(APPEND _hp_thread_env
         "TSAN_OPTIONS=suppressions=${CMAKE_SOURCE_DIR}/test/tsan.supp:halt_on_error=1")
endif()
foreach(_t IN LISTS _hp_thread_tests)
    add_test(NAME ${_t} COMMAND ${_hp_thread_wrapper} $<TARGET_FILE:${_t}>)
    # PROCESSORS 2: these tests spawn their own worker threads, so tell ctest's
    # -j load balancer they are not single-core jobs (avoids oversubscription).
    set_tests_properties(${_t} PROPERTIES
        ENVIRONMENT "${_hp_thread_env}"
        PROCESSORS 2
    )
endforeach()
endif()

# Component-size constant-table verifier (issue #43 follow-up): the provider
# carries per-component sizes as compile-time constants (no runtime discovery,
# no cache, no lock); this re-derives them from live component keygens and fails
# on drift. Skips rows whose components are unavailable, so it runs on every
# OpenSSL version (oqsprovider supplies the non-native families when loaded).
add_executable(hybrid_sizes_test test/hybrid_sizes_test.c)
target_include_directories(hybrid_sizes_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_sizes_test PRIVATE OpenSSL::Crypto)
if(HYBRID_COMPOSITE)
    # Also verifies the composite families' constant split lengths.
    target_compile_definitions(hybrid_sizes_test PRIVATE HYBRID_COMPOSITE)
endif()
add_test(NAME hybrid_sizes_test COMMAND hybrid_sizes_test)
set_tests_properties(hybrid_sizes_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Full-matrix cross-version interop sweep vs oqsprovider, driven by the master
# tables so every hybrid KEM + SIG is checked (nothing silently omitted).
# Skipped wholesale when oqsprovider is unavailable.
add_executable(hybrid_matrix_test test/hybrid_matrix_test.c)
target_include_directories(hybrid_matrix_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_matrix_test PRIVATE OpenSSL::Crypto)
add_test(NAME hybrid_matrix_test COMMAND hybrid_matrix_test)
set_tests_properties(hybrid_matrix_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Hybrid digest-sign under a caller digest (signs H(message)) vs oqsprovider:
# one-shot over several digests and streamed (update/final, as CMS before 3.5
# signs), and CMS SignedData, both directions, under the shortest and longest
# provided digest a hybrid takes. Each provider in its own libctx. Fails without
# oqsprovider.
add_executable(hybrid_oqs_digest_test test/hybrid_oqs_digest_test.c)
target_include_directories(hybrid_oqs_digest_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_oqs_digest_test PRIVATE OpenSSL::Crypto)
add_test(NAME hybrid_oqs_digest_test COMMAND hybrid_oqs_digest_test)
set_tests_properties(hybrid_oqs_digest_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Coverage guard: every hybrid oqsprovider advertises must be in our tables
# (inverse of the matrix test; catches whole families omitted from the list).
add_executable(hybrid_coverage_test test/hybrid_coverage_test.c)
target_include_directories(hybrid_coverage_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_coverage_test PRIVATE OpenSSL::Crypto)
add_test(NAME hybrid_coverage_test COMMAND hybrid_coverage_test)
set_tests_properties(hybrid_coverage_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# X-Wing KAT interop: decapsulate the draft's reference ciphertexts under the
# draft's own decapsulation keys and check the shared secret (real cross-impl
# check of the strongly-binding combiner against draft-connolly-cfrg-xwing-kem).
# X-Wing's key is its seed, so it is served from 3.5 only; below that the test
# SKIPs. Each vector's 32-byte sk imports as the seed and must derive pk and
# decapsulate ct to ss; the key is its seed only (no expanded private key in or
# out), and the seed parameter is tested too. It also encapsulates with each
# vector's eseed (ikme) to its exact ct and ss, and decodes and re-encodes the
# draft's X.509 example keys (xwing_x509.pem) byte for byte.
add_executable(xwing_kat_test test/xwing_kat_test.c)
target_include_directories(xwing_kat_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(xwing_kat_test PRIVATE OpenSSL::Crypto)
add_dependencies(xwing_kat_test hybrid-provider)
add_test(NAME xwing_kat_test
    COMMAND xwing_kat_test ${CMAKE_SOURCE_DIR}/test/xwing_kat.txt
                           ${CMAKE_SOURCE_DIR}/test/xwing_x509.pem)
set_tests_properties(xwing_kat_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# CFRG concrete hybrid KEM KAT (#211): MLKEM768-P256, MLKEM768-X25519 (X-Wing)
# and MLKEM1024-P384 against draft-irtf-cfrg-concrete-hybrid-kems Appendix B
# (cfrg_kat.txt, test/regen_cfrg_kat.py): key from seed, seed expansion,
# derandomized encapsulation and decapsulation, and P-256/P-384 RandomScalar
# rejection sampling. 3.5+ (seed-keyed), SKIP below.
add_executable(cfrg_kat_test test/cfrg_kat_test.c)
target_include_directories(cfrg_kat_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(cfrg_kat_test PRIVATE OpenSSL::Crypto)
add_dependencies(cfrg_kat_test hybrid-provider)
add_test(NAME cfrg_kat_test
    COMMAND cfrg_kat_test ${CMAKE_SOURCE_DIR}/test/cfrg_kat.txt)
set_tests_properties(cfrg_kat_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# X-Wing behind a raw-bytes command line, our side of test/xwing_interop.sh
# (cross-implementation interop; the peer's build is
# test/setup_boringssl_interop.sh). A tool, not a ctest: the peer is not built
# here.
add_executable(xwing_peer test/xwing_peer.c)
target_include_directories(xwing_peer PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(xwing_peer PRIVATE OpenSSL::Crypto)
add_dependencies(xwing_peer hybrid-provider)

# CFRG hybrid KEM framework instances (hybrid_kem_cfrg[] seeded rows) against a
# reference written from draft-irtf-cfrg-hybrid-kems-12 over the default
# provider's components: DeriveKeyPair, derandomized Encaps with the row's label,
# Decaps; labels distinct. 3.5+ (seed API), SKIPs below.
add_executable(hybrid_cfrg_test test/hybrid_cfrg_test.c)
target_include_directories(hybrid_cfrg_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_cfrg_test PRIVATE OpenSSL::Crypto)
add_dependencies(hybrid_cfrg_test hybrid-provider)
add_test(NAME hybrid_cfrg_test COMMAND hybrid_cfrg_test)
set_tests_properties(hybrid_cfrg_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Composite (LAMPS) tests — the composite family itself is compiled into the
# hybrid provider above (HYBRID_COMPOSITE). These just exercise it; they load
# "provider=hybrid" and need the hybrid module built with -DHYBRID_COMPOSITE.
if(HYBRID_COMPOSITE)
    # Combiner self-consistency test (drives composite_sig.c directly).
    add_executable(composite_sig_test test/composite_sig_test.c composite_sig.c)
    target_include_directories(composite_sig_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(composite_sig_test PRIVATE OpenSSL::Crypto)
    add_test(NAME composite_sig_test COMMAND composite_sig_test)
    set_tests_properties(composite_sig_test PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
    )

    # Provider-level test: drive composite through EVP by name (provider=hybrid).
    add_executable(composite_sig_evp_test test/composite_sig_evp_test.c)
    target_include_directories(composite_sig_evp_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(composite_sig_evp_test PRIVATE OpenSSL::Crypto)
    add_dependencies(composite_sig_evp_test hybrid-provider)
    add_test(NAME composite_sig_evp_test COMMAND composite_sig_evp_test)
    set_tests_properties(composite_sig_evp_test PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
    )

    # CMS SignedData with composite signatures (issue #109): self-signed cert ->
    # SignedData sign -> verify, both SignerInfo modes (signed attrs + -noattr),
    # for every composite combo, plus the direct message-signature API round-trip.
    # Signing is bound to our provider via the composite pkey (provider=hybrid at
    # keygen), so a co-loaded oqsprovider cannot shadow it; the -noattr path self-
    # skips below the base library's md-less CMS content-signing floor (3.6).
    add_executable(composite_sig_cms_test test/composite_sig_cms_test.c)
    target_include_directories(composite_sig_cms_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(composite_sig_cms_test PRIVATE OpenSSL::Crypto)
    add_dependencies(composite_sig_cms_test hybrid-provider)
    add_test(NAME composite_sig_cms_test COMMAND composite_sig_cms_test)
    set_tests_properties(composite_sig_cms_test PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
    )

    # Composite ML-KEM provider round-trips (keygen/encaps/decaps + SPKI + PKCS8
    # for every combo, driven through EVP by name) now live in the generic KEM
    # suite hybrid_test, which iterates composite_kem_table under HYBRID_COMPOSITE
    # and self-skips combos whose components are unavailable (standardized rows
    # below 3.5; experimental Frodo/BIKE/HQC without oqsprovider).

    # Standardized-tier tests: the composite draft KATs and the ML-KEM combiner /
    # KAT tests are seed-based, so they only apply on OpenSSL 3.5+. On <3.5 the
    # standardized tiers are not registered; the experimental composite signatures
    # are covered by composite_sig_test / composite_sig_evp_test and the experimental
    # composite KEMs by the composite rows in hybrid_test, which self-skip the
    # standardized rows.
    if(SEED_API)
    # Tests that need the openssl program to load our provider: not possible in
    # sanitizer builds, where only programs built with the sanitizer can load it.
    if(OPENSSL_CLI AND NOT WIN32 AND NOT HYBRID_SANITIZE AND NOT HYBRID_TSAN)
        find_package(Python3 COMPONENTS Interpreter)
        if(Python3_FOUND)
            # The corpus tool must reject a trust anchor with a bad signature.
            add_test(NAME pqc_corpus_neg_test
                COMMAND ${Python3_EXECUTABLE} -B
                        ${CMAKE_SOURCE_DIR}/test/pqc_corpus_neg_test.py
                        --openssl ${OPENSSL_CLI}
                        --libpath ${_ossl_libdir}
                        --module-dir ${CMAKE_BINARY_DIR}
                        --providers "default hybrid")
        else()
            message(STATUS "pqc_corpus_neg_test not registered: no Python 3")
        endif()
    endif()

    # KAT interop: verify the RFC 10073 test vectors (real cross-impl
    # check against RFC 10073 Appendix E, distilled into composite_sig_kat.txt).
    add_executable(composite_sig_kat_test test/composite_sig_kat_test.c)
    target_include_directories(composite_sig_kat_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(composite_sig_kat_test PRIVATE OpenSSL::Crypto)
    add_dependencies(composite_sig_kat_test hybrid-provider)
    add_test(NAME composite_sig_kat_test
        COMMAND composite_sig_kat_test ${CMAKE_SOURCE_DIR}/test/composite_sig_kat.txt
                ${CMAKE_SOURCE_DIR}/test/cms_composite_sigs_appb.pem)
    set_tests_properties(composite_sig_kat_test PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
    )

    # Composite KEM combiner test (drives composite_kem.c directly): every
    # worked combiner example of the composite ML-KEM draft and the combiner
    # inputs of every composite FrodoKEM vector (the "combiner" rows of both KAT
    # files) + encaps/decaps self-consistency across the combos.
    add_executable(composite_kem_test test/composite_kem_test.c composite_kem.c)
    target_include_directories(composite_kem_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(composite_kem_test PRIVATE OpenSSL::Crypto)
    add_test(NAME composite_kem_test
        COMMAND composite_kem_test ${CMAKE_SOURCE_DIR}/test/composite_kem_kat.txt
                ${CMAKE_SOURCE_DIR}/test/composite_frodokem_kat.txt)
    set_tests_properties(composite_kem_test PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
    )

    # Composite ML-KEM KAT interop: every field of the draft's reference vectors
    # (lamps-wg/draft-composite-kem, distilled into composite_kem_kat.txt): raw and
    # PKCS#8 keys, decapsulation to the reference secret, encapsulation, and each
    # x5c certificate under the vectors' CA certificate.
    add_executable(composite_kem_kat_test test/composite_kem_kat_test.c)
    target_include_directories(composite_kem_kat_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(composite_kem_kat_test PRIVATE OpenSSL::Crypto)
    add_dependencies(composite_kem_kat_test hybrid-provider)
    add_test(NAME composite_kem_kat_test
        COMMAND composite_kem_kat_test ${CMAKE_SOURCE_DIR}/test/composite_kem_kat.txt)
    set_tests_properties(composite_kem_kat_test PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
    )

    # The same checks against the composite FrodoKEM vectors
    # (draft-song-lamps-pq-composite-frodokem-02, prototype tier, distilled into
    # composite_frodokem_kat.txt). FrodoKEM comes from oqsprovider, required
    # (fails closed); the vectors' CA is ML-DSA-65, hence 3.5+ like the rest.
    add_test(NAME composite_frodokem_kat_test
        COMMAND composite_kem_kat_test ${CMAKE_SOURCE_DIR}/test/composite_frodokem_kat.txt)
    set_tests_properties(composite_frodokem_kat_test PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
    )
    # ... and fails closed when those providers do not load: the same run with
    # an HYBRID_TEST_EXP_PEERS that names no loadable provider must report it
    # (not skip the rows).
    add_test(NAME composite_frodokem_kat_failclosed_test
        COMMAND composite_kem_kat_test ${CMAKE_SOURCE_DIR}/test/composite_frodokem_kat.txt)
    set_tests_properties(composite_frodokem_kat_failclosed_test PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR};HYBRID_TEST_EXP_PEERS=no-such-provider"
        PASS_REGULAR_EXPRESSION "FAIL: .*experimental-PQ role providers unavailable"
    )

    # An encodable (SPKI) provider KEM as a CMS EnvelopedData KEMRI recipient
    # (RFC 9629, issue #108): in-process encrypt->DER->decrypt round-trip +
    # wrong-key negative, per composite combo across BOTH tiers (standardized
    # ML-KEM + experimental Frodo/BIKE/HQC; the latter's PQ half needs oqsprovider,
    # loaded optionally, so those combos self-skip when it is absent). cede-to-
    # default is a no-op here (default serves no composite OID) but forced off per
    # the default+hybrid test convention.
    add_executable(hybrid_cms_kem_test test/hybrid_cms_kem_test.c)
    target_include_directories(hybrid_cms_kem_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(hybrid_cms_kem_test PRIVATE OpenSSL::Crypto)
    add_dependencies(hybrid_cms_kem_test hybrid-provider)
    add_test(NAME hybrid_cms_kem_test COMMAND hybrid_cms_kem_test)
    set_tests_properties(hybrid_cms_kem_test PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR};HYBRID_CEDE_TO_DEFAULT=0"
    )
    endif()   # SEED_API (standardized-tier tests, 3.5+)

    # Certificate benchmark: self-signed X.509 cert size + cert-gen/verify time
    # for every composite (standardized ML-DSA + experimental OQS families). Runs
    # a short per-op budget under ctest (smoke); pass a larger budget in ms for
    # real numbers, e.g. `composite_sig_bench 2000`. The 100 ms smoke budget (vs a
    # tighter value) gives the guard's per-op minimum enough clean samples on shared
    # CI runners: the fastest standardized composites are sub-0.4 ms, and the ratio
    # of two such small minimums flakes if a whole short window is descheduled.
    add_executable(composite_sig_bench test/composite_sig_bench.c test/bench_util.c)
    target_include_directories(composite_sig_bench PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(composite_sig_bench PRIVATE OpenSSL::Crypto)
    add_dependencies(composite_sig_bench hybrid-provider)
    add_test(NAME composite_sig_bench COMMAND composite_sig_bench 100)
    # Guard-only smoke + RUN_SERIAL so its min-latency guard is not skewed by
    # concurrent load (see hybrid_bench).
    set_tests_properties(composite_sig_bench PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR};HYBRID_BENCH_GUARD_ONLY=1"
        RUN_SERIAL TRUE
        LABELS "bench"
    )

    # KEM benchmark: keygen/encaps/decaps time + pk/ct/sk sizes for every composite
    # ML-KEM (standardized + experimental Frodo/BIKE/HQC). The KEM analogue of
    # composite_sig_bench; same 100 ms smoke budget under ctest (see above), larger
    # via argv[1].
    add_executable(composite_kem_bench test/composite_kem_bench.c test/bench_util.c)
    target_include_directories(composite_kem_bench PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_link_libraries(composite_kem_bench PRIVATE OpenSSL::Crypto)
    add_dependencies(composite_kem_bench hybrid-provider)
    add_test(NAME composite_kem_bench COMMAND composite_kem_bench 100)
    # Guard-only smoke + RUN_SERIAL so its min-latency guard is not skewed by
    # concurrent load (see hybrid_bench).
    set_tests_properties(composite_kem_bench PROPERTIES
        ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR};HYBRID_BENCH_GUARD_ONLY=1"
        RUN_SERIAL TRUE
        LABELS "bench"
    )

    # Guard the README "Algorithms served:" headline against silent drift:
    # recomputes the KEM/SIG/composite counts from the source-of-truth tables
    # and asserts the README number still matches. Built here (HYBRID_COMPOSITE)
    # so all four tables — incl. composite sig/KEM — are in scope. Loads no
    # provider; just includes the headers and reads ${CMAKE_SOURCE_DIR}/README.md.
    add_executable(hybrid_count_test test/hybrid_count_test.c)
    target_include_directories(hybrid_count_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
    target_compile_definitions(hybrid_count_test PRIVATE HYBRID_COMPOSITE)
    target_link_libraries(hybrid_count_test PRIVATE OpenSSL::Crypto)
    add_test(NAME hybrid_count_test COMMAND hybrid_count_test ${CMAKE_SOURCE_DIR}/README.md)
endif()

# Separate-process CLI harnesses driven by test/hybrid_scenarios.sh. These are
# gated on NOT WIN32: the harness is a bash script (uses /dev/tcp, POSIX quoting,
# etc.), so it runs on Linux/macOS but not native Windows. Under MSYS2/Cygwin the
# script itself copes (SOEXT handling), but ctest would still need a POSIX shell,
# so we simply do not register these on Windows.
if(OPENSSL_CLI AND NOT WIN32)
    # TLS interop for Frodo/BIKE/HQC hybrids via the hybrid provider's private
    # component context, sourced from and crossed with the experimental peers
    # (HYBRID_TEST_EXP_PEERS; both directions where a peer serves the group,
    # hybrid <-> hybrid where none does). The multi-process complement to
    # in-process hybrid_compctx_test. Fails when a peer module is missing.
    # Each harness invocation gets its OWN base TCP port (the script bumps from
    # there per handshake, a handful at most), 1000 apart so the blocks never
    # overlap -- that lets all three run concurrently under `ctest -j` with no
    # RESOURCE_LOCK. Keep the bases distinct if a fourth scenario is added.
    add_test(NAME hybrid_scenarios_tls_compctx
        COMMAND ${CMAKE_SOURCE_DIR}/test/hybrid_scenarios.sh
                --openssl ${OPENSSL_CLI}
                --libpath ${_ossl_libdir}
                --module-dir ${CMAKE_BINARY_DIR}
                --port 14433
                --exp-peers-default "${HYBRID_TEST_EXP_PEERS}"
                tls-compctx)

    # CLI end-to-end coverage for the hybrid + composite SIGNATURE algorithms:
    # genpkey -> CA cert -> cert issued by it -> verify -> x509 -text -> CMS
    # sign/verify. Needs python3, to corrupt a certificate that must be refused.
    # Complements the in-process hybrid_cert_tls_test (same signatures over TLS).
    # ML-DSA hybrids and the LAMPS composite combos run from the default provider;
    # the oqs-sourced research hybrids run when oqsprovider.so is present and
    # otherwise self-skip.
    add_test(NAME hybrid_scenarios_sig_certs
        COMMAND ${CMAKE_SOURCE_DIR}/test/hybrid_scenarios.sh
                --openssl ${OPENSSL_CLI}
                --libpath ${_ossl_libdir}
                --module-dir ${CMAKE_BINARY_DIR}
                --port 15433
                sig-certs)

    # Cross-provider private-key file interop for the hybrid signatures: a key
    # written by the hybrid provider is read back by oqsprovider and vice versa
    # (shared names/OIDs/PKCS8 layout). Self-skips when oqsprovider.so is not on
    # the module path. Composite is excluded (oqsprovider has no LAMPS).
    add_test(NAME hybrid_scenarios_sig_interop
        COMMAND ${CMAKE_SOURCE_DIR}/test/hybrid_scenarios.sh
                --openssl ${OPENSSL_CLI}
                --libpath ${_ossl_libdir}
                --module-dir ${CMAKE_BINARY_DIR}
                --port 16433
                sig-interop)
endif()

# Cede-to-default test: by default the provider withdraws whatever the default
# provider already serves. Table-driven over the whole inventory — for every
# hybrid KEM/signature it uses "does the default provider resolve this?" as the
# oracle and asserts, flipping the HYBRID_CEDE_TO_DEFAULT lever around each
# provider load, that provider=hybrid resolves it with ceding off (coexistence)
# and only when the default provider does NOT serve it with ceding on. Manages
# the lever itself via setenv().
add_executable(hybrid_cede_test test/hybrid_cede_test.c)
target_include_directories(hybrid_cede_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_cede_test PRIVATE OpenSSL::Crypto)
add_test(NAME hybrid_cede_test COMMAND hybrid_cede_test)
set_tests_properties(hybrid_cede_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
)

# Cede-to-providers test: a user adds this provider next to another provider
# that carries the same hybrids (oqsprovider with its hybrids). Unconfigured both
# stay; with "cede-to-providers = oqsprovider" exactly one implementation serves
# each name, the other provider's, whatever the load order; this provider keeps
# only what it adds. Needs both module paths to load them under other section
# names. Fails without oqsprovider (symlinked into the build dir by
# test/setup_oqs_interop.sh).
add_executable(hybrid_cede_providers_test test/hybrid_cede_providers_test.c)
target_include_directories(hybrid_cede_providers_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_cede_providers_test PRIVATE OpenSSL::Crypto)
add_dependencies(hybrid_cede_providers_test hybrid-provider)
add_test(NAME hybrid_cede_providers_test COMMAND hybrid_cede_providers_test)
set_tests_properties(hybrid_cede_providers_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR};HYBRID_TEST_MODULE=$<TARGET_FILE:hybrid-provider>;HYBRID_TEST_OQS_MODULE=${CMAKE_BINARY_DIR}/oqsprovider${CMAKE_SHARED_MODULE_SUFFIX}"
)

# Provider robustness under adverse load, coexistence, and query/init ordering
# (issue #47): merely activating the provider must not break SSL_CTX_new; init
# tolerates being loaded before default, activated twice, and a pre-registered
# colliding OID; the first fetch after load resolves (query never cached-empty);
# retained algorithms never overlap the default provider (name/OID/code point)
# and ceding withdraws only what the default actually serves; foreign key I/O is
# not shadowed; and repeated load failure returns rather than hanging. Drives the
# HYBRID_CEDE_TO_DEFAULT lever itself per phase (like hybrid_cede_test), so it is
# excluded from the suite-wide "ceding off" override below. A TIMEOUT turns any
# hang (the load-loop / init-deadlock failure modes) into a test failure.
add_executable(hybrid_adverse_test test/hybrid_adverse_test.c)
target_include_directories(hybrid_adverse_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_adverse_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
add_test(NAME hybrid_adverse_test COMMAND hybrid_adverse_test)
set_tests_properties(hybrid_adverse_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
    TIMEOUT 120
)

# Leak-detection test with teeth (issue #47 follow-up to the #42 sanitizer leg).
# Exercises and frees every provider allocation path (keygen/free, import/export,
# match, sign/verify, encaps/decaps, encode/decode) across the whole inventory,
# then unloads every provider before freeing the libctx (unload-clean) so teardown
# runs before LSan's check. Every test is unload-clean and runs under the same
# narrow test/lsan.supp; this one is the guard that systematically reaches every
# allocation path, so a leak newly introduced in provider code fails it.
add_executable(hybrid_leakcheck_test test/hybrid_leakcheck_test.c)
target_include_directories(hybrid_leakcheck_test PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_leakcheck_test PRIVATE OpenSSL::Crypto)
if(HYBRID_COMPOSITE)
    target_compile_definitions(hybrid_leakcheck_test PRIVATE HYBRID_COMPOSITE)
endif()
add_test(NAME hybrid_leakcheck_test COMMAND hybrid_leakcheck_test)
set_tests_properties(hybrid_leakcheck_test PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}"
    TIMEOUT 300
)

# Benchmark: hybrid provider vs native (default / oqsprovider). Run manually
# with an iteration count for real numbers (e.g. `hybrid_bench 1000`); wired
# into ctest as a low-iteration smoke test that it runs and completes.
add_executable(hybrid_bench test/hybrid_bench.c test/bench_util.c)
add_test(NAME hybrid_bench COMMAND hybrid_bench 10)
# HYBRID_BENCH_GUARD_ONLY: under ctest only the asserted composition-overhead
# guard matters, so skip the (unread) informational report -- see test/bench_util.h.
# RUN_SERIAL: the guard asserts a MINIMUM-latency ratio (composed op vs sum of its
# components); it must run with no other test competing for cores, or CPU
# contention inflates one side of the ratio and the guard flakes (observed:
# x448_frodo976shake decaps read 1.81x on a 2-core runner when three benches timed
# concurrently). Serial keeps the timing clean; the functional tests still
# parallelize around it.
# LABELS "bench": the three benchmarks (hybrid_bench, composite_sig_bench,
# composite_kem_bench) carry the ctest label "bench" so they can be selected
# (`ctest -L bench`) or excluded (`ctest -LE bench`) as a group. They are the
# RUN_SERIAL min-latency guards; CI runs the fast functional suite with -LE bench
# (off the PR gate) and runs -L bench in a dedicated post-merge job where a
# composition-overhead regression shows up as a red build on the merge commit.
set_tests_properties(hybrid_bench PROPERTIES
    ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR};HYBRID_BENCH_GUARD_ONLY=1"
    RUN_SERIAL TRUE
    LABELS "bench"
)
target_include_directories(hybrid_bench PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(hybrid_bench PRIVATE OpenSSL::Crypto)

# Cross-provider interop + performance matrix (test/provider_matrix.c): loads the
# default provider alongside every sibling provider on the module path
# (wolfProvider, mldsa-native-provider, oqsprovider) plus the hybrid provider,
# proves cross-provider interop (ML-DSA/ML-KEM and hybrid-KEM wire compat), and
# tabulates naked-PQ and hybrid/composite performance per provider. A manual
# tool, not a ctest: it needs the sibling modules symlinked onto the module
# path. Run e.g. `OPENSSL_MODULES=. ./provider_matrix 500` (per-op budget ms).
add_executable(provider_matrix test/provider_matrix.c test/bench_util.c)
target_include_directories(provider_matrix PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
target_link_libraries(provider_matrix PRIVATE OpenSSL::Crypto)
if(HYBRID_COMPOSITE)
    target_compile_definitions(provider_matrix PRIVATE HYBRID_COMPOSITE)
endif()
add_dependencies(provider_matrix hybrid-provider)

# ---------------------------------------------------------------------------
# Fuzz harnesses (test/hybrid_decode_fuzz.c, test/hybrid_op_fuzz.c)
#
# hybrid_decode_fuzz fuzzes the untrusted-key-material decode surface —
# hybrid_decode() (SPKI) and hybrid_decode_p8() (PKCS#8) plus the component
# sub-key loading they drive — for out-of-bounds accesses in DER key parsing
# (e.g. a serialization write that precedes its size check, or an unbounded
# length taken from the input). hybrid_op_fuzz fuzzes what follows key load:
# signature verify and decapsulate (the length-prefix and ciphertext splits),
# raw keymgmt import and set_params(ENCODED_PUBLIC_KEY), for every family.
# Enable with -DHYBRID_FUZZ=ON. Two shapes depending on compiler support for
# -fsanitize=fuzzer:
#   - libFuzzer present -> coverage-guided binary (run manually / under OSS-Fuzz)
#   - otherwise         -> standalone runners, wired into ctest so the seeds
#                          are run on every `ctest` run.
# ASAN is forced on for BOTH the harnesses and the provider module they load —
# without instrumenting the provider itself, an out-of-bounds access inside the
# provider would go unreported.
# ---------------------------------------------------------------------------
option(HYBRID_FUZZ "Build the fuzz harnesses (ASAN)" OFF)
if(HYBRID_FUZZ)
    set(CMAKE_REQUIRED_FLAGS "-fsanitize=fuzzer")
    check_c_source_compiles(
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { (void)d; (void)n; return 0; }"
        HYBRID_HAVE_LIBFUZZER)
    unset(CMAKE_REQUIRED_FLAGS)

    # Instrument the provider module too, so bugs in its code are caught. With
    # libFuzzer, also give it coverage instrumentation: the fuzzing is guided by
    # coverage of the provider, which libFuzzer only sees in instrumented code.
    target_compile_options(hybrid-provider PRIVATE -fsanitize=address -g)
    target_link_options(hybrid-provider PRIVATE -fsanitize=address)
    if(HYBRID_HAVE_LIBFUZZER)
        target_compile_options(hybrid-provider PRIVATE -fsanitize=fuzzer-no-link)
        target_link_options(hybrid-provider PRIVATE -fsanitize=fuzzer-no-link)
    endif()

    # One fuzz executable from test/<src>.c; libfuzzer selects the
    # coverage-guided shape (else the standalone driver, test/fuzz_driver.h).
    function(hybrid_fuzz_target name src libfuzzer)
        add_executable(${name} test/${src}.c)
        target_include_directories(${name}
            PRIVATE ${OPENSSL_INCLUDE_DIR} ${CMAKE_SOURCE_DIR})
        target_link_libraries(${name} PRIVATE OpenSSL::Crypto)
        target_compile_options(${name} PRIVATE -fsanitize=address -g)
        target_link_options(${name} PRIVATE -fsanitize=address)
        if(HYBRID_COMPOSITE)
            target_compile_definitions(${name} PRIVATE HYBRID_COMPOSITE)
        endif()
        if(libfuzzer)
            target_compile_definitions(${name} PRIVATE HYBRID_FUZZ_LIBFUZZER)
            target_compile_options(${name} PRIVATE -fsanitize=fuzzer)
            target_link_options(${name} PRIVATE -fsanitize=fuzzer)
        endif()
    endfunction()

    # One harness per attack surface: decode (SPKI/PKCS#8 key files) and op
    # (verify, decapsulate, keymgmt import, set_params(ENCODED_PUBLIC_KEY)).
    # Their valid seeds are generated, not committed (-gen in the standalone
    # shape): they embed keys whose sizes follow the component providers'
    # releases, for every algorithm. test/corpus/decode holds malformed inputs.
    foreach(_f decode op)
        hybrid_fuzz_target(hybrid_${_f}_fuzz hybrid_${_f}_fuzz "${HYBRID_HAVE_LIBFUZZER}")
        if(HYBRID_HAVE_LIBFUZZER)
            # the standalone shape next to the libFuzzer one, to write seeds
            hybrid_fuzz_target(hybrid_${_f}_fuzz_seed hybrid_${_f}_fuzz FALSE)
        else()
            # No libFuzzer: under ASAN on each run, write every seed (each is
            # checked first: it decodes to the same key, or runs as a
            # successful operation).
            file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/corpus-${_f})
            add_test(NAME hybrid_${_f}_fuzz
                     COMMAND hybrid_${_f}_fuzz -gen ${CMAKE_BINARY_DIR}/corpus-${_f})
            set_tests_properties(hybrid_${_f}_fuzz PROPERTIES
                ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}")
        endif()
    endforeach()
    if(HYBRID_HAVE_LIBFUZZER)
        message(STATUS "HYBRID_FUZZ: libFuzzer build (coverage-guided)")
    else()
        # and replay the committed malformed decoder inputs
        add_test(NAME hybrid_decode_fuzz_corpus
                 COMMAND hybrid_decode_fuzz ${CMAKE_SOURCE_DIR}/test/corpus/decode)
        set_tests_properties(hybrid_decode_fuzz_corpus PROPERTIES
            ENVIRONMENT "OPENSSL_MODULES=${CMAKE_BINARY_DIR}")
        message(STATUS "HYBRID_FUZZ: no libFuzzer; standalone runners wired into ctest")
    endif()
endif()

# The role defaults (HYBRID_TEST_*_PEERS / _PROVIDERS, defined with the tests
# above) reach every test executable as compile definitions.
get_property(_hp_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(_t ${_hp_targets})
    get_target_property(_type ${_t} TYPE)
    if(_type STREQUAL "EXECUTABLE")
        target_compile_definitions(${_t} PRIVATE
            HYBRID_TEST_DEFAULT_EXP_PEERS="${HYBRID_TEST_EXP_PEERS}"
            HYBRID_TEST_DEFAULT_STD_PQ_PEERS="${HYBRID_TEST_STD_PQ_PEERS}"
            HYBRID_TEST_DEFAULT_CLASSIC_PROVIDERS="${HYBRID_TEST_CLASSIC_PROVIDERS}")
        # Sanitizer build: keep the role providers' modules mapped, so their
        # module-lifetime state is not reported as leaked (see the file).
        if(HYBRID_SANITIZE)
            target_sources(${_t} PRIVATE test/lsan_pin_components.c)
            target_link_libraries(${_t} PRIVATE ${CMAKE_DL_LIBS})
        endif()
    endif()
endforeach()

# The provider cedes whatever the default provider already serves by DEFAULT
# (see HYBRID_CONF_CEDE_TO_DEFAULT). The interop suite deliberately loads both
# providers and compares the two implementations of the same identifier, so it
# needs ceding OFF; switch it off for every test here. hybrid_cede_test is the
# one exception — it drives the lever itself via setenv() to exercise both states.
get_property(_hp_tests DIRECTORY PROPERTY TESTS)
foreach(_t ${_hp_tests})
    if(NOT _t STREQUAL "hybrid_cede_test" AND NOT _t STREQUAL "hybrid_adverse_test")
        set_property(TEST ${_t} APPEND PROPERTY ENVIRONMENT "HYBRID_CEDE_TO_DEFAULT=0")
    endif()
endforeach()

# Sanitizer build: every test runs LeakSanitizer with test/lsan.supp (only the
# un-instrumented PQ dependencies' init state is suppressed). Set here rather than
# by the caller so a local `ctest` reports exactly what CI does.
if(HYBRID_SANITIZE)
    foreach(_t ${_hp_tests})
        set_property(TEST ${_t} APPEND PROPERTY ENVIRONMENT
                     "LSAN_OPTIONS=suppressions=${CMAKE_SOURCE_DIR}/test/lsan.supp")
    endforeach()
endif()

# Coverage report (HYBRID_COVERAGE=ON). Run the suite first, then build target
# `coverage`; .gcda counters accumulate across ctest runs until `coverage-reset`.
# Only the provider sources (top-level *.c) are reported: the tests, the
# reference openssl/ checkout and the build tree are excluded. Output:
# coverage/index.html (per-file drill-down), coverage.xml (Cobertura, for CI
# tooling) and a text summary on stdout.
if(HYBRID_COVERAGE)
    find_program(HYBRID_GCOVR gcovr)
    set(HYBRID_GCOV_EXECUTABLE "gcov" CACHE STRING
        "gcov tool gcovr invokes (e.g. \"llvm-cov gcov\" for a clang build)")
    if(HYBRID_GCOVR)
        set(_hp_cov_dir "${CMAKE_BINARY_DIR}/coverage")
        add_custom_target(coverage
            COMMAND ${CMAKE_COMMAND} -E make_directory "${_hp_cov_dir}"
            COMMAND ${HYBRID_GCOVR}
                    --root "${CMAKE_SOURCE_DIR}"
                    --object-directory "${CMAKE_BINARY_DIR}"
                    --gcov-executable "${HYBRID_GCOV_EXECUTABLE}"
                    --filter "${CMAKE_SOURCE_DIR}/[^/]+\\.c$"
                    --exclude-unreachable-branches
                    --print-summary
                    --txt "${_hp_cov_dir}/summary.txt"
                    --html-details "${_hp_cov_dir}/index.html"
                    --cobertura "${CMAKE_BINARY_DIR}/coverage.xml"
            COMMAND ${CMAKE_COMMAND} -E cat "${_hp_cov_dir}/summary.txt"
            WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
            COMMENT "Coverage report -> ${_hp_cov_dir}/index.html"
            VERBATIM)
    else()
        add_custom_target(coverage
            COMMAND ${CMAKE_COMMAND} -E echo
                    "coverage: gcovr not found (pip install gcovr), re-run cmake"
            COMMAND ${CMAKE_COMMAND} -E false
            VERBATIM)
    endif()
    # Zero the counters (delete every .gcda) before a fresh measurement.
    add_custom_target(coverage-reset
        COMMAND ${CMAKE_COMMAND} -DDIR=${CMAKE_BINARY_DIR}
                -P "${CMAKE_SOURCE_DIR}/cmake/coverage_reset.cmake"
        COMMENT "Deleting .gcda coverage counters"
        VERBATIM)
endif()

# ---------------------------------------------------------------------------
# KEM key-file encoders are opt-in (HYBRID_KEM_ENCODERS, off by default, like
# oqsprovider's OQS_KEM_ENCODERS). The tests with parts that need them carry the
# ctest label "kem-encoders". The default build runs them with those parts
# skipped, saying so. A HYBRID_KEM_ENCODERS build, beside an oqsprovider built
# with OQS_KEM_ENCODERS=ON (test/setup_oqs_interop.sh), runs
# `ctest -L kem-encoders`; there the define below makes those parts required,
# so a missing encoder is a FAIL rather than a skip. hybrid_leakcheck_test and
# hybrid_entry_guard_test assert nothing about encoders; they are labelled
# because they also exercise whatever encoders are registered (under LSan, and
# through every dispatch entry point).
# ---------------------------------------------------------------------------
set(_hp_kem_encoder_tests)
foreach(_t hybrid_kem_encode_test hybrid_decode_neg_test hybrid_cms_kem_test
           hybrid_leakcheck_test hybrid_entry_guard_test
           hybrid_component_check_test)
    if(TEST ${_t})
        list(APPEND _hp_kem_encoder_tests ${_t})
        if(HYBRID_KEM_ENCODERS)
            target_compile_definitions(${_t} PRIVATE HYBRID_KEM_ENCODERS)
        endif()
    endif()
endforeach()
set_property(TEST ${_hp_kem_encoder_tests} APPEND PROPERTY LABELS kem-encoders)

# ---------------------------------------------------------------------------
# Skipped tests report as skipped, not passed (CONTRIBUTING.md "Skips and notes
# in tests"). The exit code lives in test/prov_util.h (HYBRID_TEST_SKIP); read
# it from there, give it to every registered test as SKIP_RETURN_CODE, and pass
# it to the script harnesses in the environment.
# ---------------------------------------------------------------------------
file(STRINGS "${CMAKE_SOURCE_DIR}/test/prov_util.h" _hp_skip_line
     REGEX "^#define HYBRID_TEST_SKIP [0-9]+$")
string(REGEX REPLACE "^#define HYBRID_TEST_SKIP ([0-9]+)$" "\\1"
       HYBRID_TEST_SKIP_CODE "${_hp_skip_line}")
if(NOT HYBRID_TEST_SKIP_CODE MATCHES "^[0-9]+$")
    message(FATAL_ERROR "test/prov_util.h: no '#define HYBRID_TEST_SKIP <n>' line")
endif()
get_property(_hp_all_tests DIRECTORY PROPERTY TESTS)
if(_hp_all_tests)
    set_tests_properties(${_hp_all_tests} PROPERTIES
        SKIP_RETURN_CODE ${HYBRID_TEST_SKIP_CODE})
    set_property(TEST ${_hp_all_tests} APPEND PROPERTY
        ENVIRONMENT "HYBRID_TEST_SKIP=${HYBRID_TEST_SKIP_CODE}")
endif()
# A fail-closed test checks that a missing prerequisite FAILs the run: a skip
# there is the bug it catches, so it must not count as one.
if(TEST composite_frodokem_kat_failclosed_test)
    set_property(TEST composite_frodokem_kat_failclosed_test
                 PROPERTY SKIP_RETURN_CODE)
endif()
