#!/usr/bin/env bash
#
# setup_liboqs.sh — (re)build liboqs, the PQ library under the oqsprovider
# interop peer, from source:
#
#     ./test/setup_liboqs.sh
#
# Run on its own (CI fills its liboqs cache this way), or sourced by
# setup_oqs_interop.sh, which builds oqs-provider on top. CI keys its liboqs
# cache on this file and the LIBOQS_REF pin: everything that decides how
# liboqs is built belongs in them, and nothing about oqs-provider does here.
#
#   OPENSSL_PREFIX  OpenSSL to build against (default: the repo's .local/, which
#                   you build yourself first). No system OpenSSL is assumed.
#   LIBOQS_PREFIX   Where liboqs is installed/detected (default: OPENSSL_PREFIX,
#                   i.e. everything in one prefix — the local-dev default). CI
#                   sets this to a separate dir so the pinned liboqs is cached
#                   on its own (still built against OPENSSL_PREFIX).
#   LIBOQS_REF      Branch, tag or commit to build (default: the pin in
#                   test/oqs_pins.env).
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OPENSSL_PREFIX="${OPENSSL_PREFIX:-$REPO/.local}"
LIBOQS_PREFIX="${LIBOQS_PREFIX:-$OPENSSL_PREFIX}"
# A pin from a pins file (KEY=value lines): `pin_value FILE KEY`. Fails
# unless KEY has exactly one line with a non-empty, blank-free value.
pin_value() {
    local v
    v="$(sed -n "s/^$2=//p" "$1")"
    case "$v" in
        ''|*[[:space:]]*)
            echo "!! $1: needs exactly one $2=<ref> line, no blanks" >&2
            return 1 ;;
    esac
    printf '%s\n' "$v"
}
# The pinned pair, test/oqs_pins.env: `oqs_pin KEY`.
OQS_PINS="$REPO/test/oqs_pins.env"
oqs_pin() { pin_value "$OQS_PINS" "$1"; }
LIBOQS_REF="${LIBOQS_REF:-$(oqs_pin LIBOQS_REF)}"
INTEROP="$REPO/.interop"
LIBOQS_SRC="$INTEROP/liboqs"

# Check out <ref> (branch, tag or commit) in the clone <dir>.
fetch_checkout() {  # <dir> <ref>
    git -C "$1" fetch --tags --force origin
    git -C "$1" checkout --quiet "$2"
    git -C "$1" pull --ff-only --quiet 2>/dev/null || true   # no-op on tag/commit
}

# Require the OpenSSL at OPENSSL_PREFIX and make the builds use it. FindOpenSSL
# takes OPENSSL_ROOT_DIR's headers but searches its libraries only under lib/,
# after the libdir pkg-config reports: with a lib64 install and a host
# openssl.pc, it pairs these headers with the host's libcrypto. Pointing
# pkg-config at this OpenSSL makes every build link the one under test.
use_openssl_prefix() {
    if [ ! -d "$OPENSSL_PREFIX/include/openssl" ]; then
        echo "!! No OpenSSL found at $OPENSSL_PREFIX. Set OPENSSL_PREFIX." >&2
        exit 1
    fi
    export PKG_CONFIG_PATH="$OPENSSL_PREFIX/lib64/pkgconfig:$OPENSSL_PREFIX/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
}

# Guard a stale liboqs cache. build_liboqs reuses whatever liboqs is already
# installed in LIBOQS_PREFIX, regardless of LIBOQS_REF. Pairing an older
# (usually tagged-release) liboqs with a newer oqs-provider is the common cause
# of "OQS_SIG_alg_{snova,mqom}_... undeclared" build errors: liboqs renames the
# NIST-onramp sigs between releases, and oqs-provider tracks the new names. Catch
# the mismatch here rather than let the oqs-provider build fail cryptically.
#   - LIBOQS_REF is a release tag (X.Y.Z): the installed version must match it
#     exactly, else hard-fail (override with ALLOW_LIBOQS_MISMATCH=1).
#   - LIBOQS_REF is a branch/commit (e.g. main) but a tagged *release* is cached:
#     warn only — we can't know the right version without building, but a release
#     paired with main is the exact foot-gun above.
check_liboqs_cache_matches_ref() {
    local cfg="$LIBOQS_PREFIX/include/oqs/oqsconfig.h"
    [ -f "$cfg" ] || return 0    # no version header; let the build speak
    local installed prerelease ref
    installed="$(sed -n 's/.*OQS_VERSION_TEXT "\([^"]*\)".*/\1/p' "$cfg")"
    prerelease="$(grep -c '^#define OQS_VERSION_PRE_RELEASE' "$cfg" || true)"
    ref="${LIBOQS_REF#v}"
    if printf '%s' "$ref" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$'; then
        [ "$installed" = "$ref" ] && return 0
        echo "!! liboqs cache mismatch: installed $installed != LIBOQS_REF $LIBOQS_REF" >&2
        if [ "${ALLOW_LIBOQS_MISMATCH:-0}" = "1" ]; then
            echo "!! proceeding anyway (ALLOW_LIBOQS_MISMATCH=1)" >&2
            return 0
        fi
        echo "!! The cached liboqs in $LIBOQS_PREFIX was NOT rebuilt (oqs.h present)." >&2
        echo "!! Force a rebuild to LIBOQS_REF, or override with ALLOW_LIBOQS_MISMATCH=1:" >&2
        echo "!!     rm -rf $LIBOQS_PREFIX/include/oqs && ./test/setup_liboqs.sh" >&2
        exit 1
    elif [ "$prerelease" = "0" ]; then
        echo "!! cached liboqs is tagged release $installed, but LIBOQS_REF=$LIBOQS_REF" >&2
        echo "!! is a branch/commit. If the oqs-provider build fails with undeclared" >&2
        echo "!! OQS_SIG_alg_{snova,mqom}_... symbols, this stale cache is why. Pin a" >&2
        echo "!! matching pair (OQSPROV_REF for liboqs $installed; see" >&2
        echo "!! test/oqs_pins.env) or force a liboqs rebuild:" >&2
        echo "!!     rm -rf $LIBOQS_PREFIX/include/oqs && ./test/setup_liboqs.sh" >&2
    fi
}

# Build liboqs into LIBOQS_PREFIX unless already installed there (a cache hit;
# the CI cache key includes LIBOQS_REF and the OpenSSL commit, so "installed"
# implies the right pair). Built as normally deployed (OQS_USE_OPENSSL left at
# its default, ON), against OPENSSL_PREFIX: otherwise liboqs compiles against
# whatever OpenSSL the host has and can need symbols the OpenSSL under test
# lacks. Call use_openssl_prefix first.
build_liboqs() {
    echo ">> liboqs ref:      $LIBOQS_REF"
    echo ">> liboqs prefix:   $LIBOQS_PREFIX"
    if [ -f "$LIBOQS_PREFIX/include/oqs/oqs.h" ]; then
        echo ">> liboqs already installed in $LIBOQS_PREFIX (skipping rebuild)"
        check_liboqs_cache_matches_ref
        return 0
    fi
    mkdir -p "$INTEROP"
    if [ ! -d "$LIBOQS_SRC/.git" ]; then
        git clone https://github.com/open-quantum-safe/liboqs.git "$LIBOQS_SRC"
    fi
    fetch_checkout "$LIBOQS_SRC" "$LIBOQS_REF"
    cmake -S "$LIBOQS_SRC" -B "$LIBOQS_SRC/_build" -GNinja \
        -DCMAKE_INSTALL_PREFIX="$LIBOQS_PREFIX" \
        -DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX" \
        -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_BUILD_TYPE=Release
    cmake --build "$LIBOQS_SRC/_build"
    cmake --install "$LIBOQS_SRC/_build"
}

# Run directly (not sourced): build liboqs and stop.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    echo ">> openssl prefix:  $OPENSSL_PREFIX"
    use_openssl_prefix
    build_liboqs
fi
