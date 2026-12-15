#!/usr/bin/env bash
#
# setup_oqs_interop.sh — (re)build the oqsprovider interop peer from source.
#
# The hybrid-provider's goal is format-identical interop with
# oqsprovider (see design.md). Interop MUST be tested against a from-source
# oqsprovider, never a distro/local install. This script reproduces that peer,
# so a machine wipe / reboot only costs one command:
#
#     ./test/setup_oqs_interop.sh
#
# It clones liboqs + oqs-provider into .interop/ (gitignored) at LIBOQS_REF /
# OQSPROV_REF (default: the pair in test/oqs_pins.env), builds them against the
# OpenSSL install at OPENSSL_PREFIX, and symlinks the resulting oqsprovider.so
# into $BUILD_DIR so the test harness finds it via OPENSSL_MODULES. liboqs is built by
# setup_liboqs.sh (sourced here; see it for OPENSSL_PREFIX, LIBOQS_PREFIX and
# LIBOQS_REF), so CI can cache it apart from oqs-provider.
#
#   OPENSSL_PREFIX  3.5+ recommended, so the default provider also offers the
#                   MLX hybrids (otherwise those tests self-skip).
#   OQS_KEM_ENCODERS  oqs-provider's KEM key-file encoders: OFF (its default)
#                   or ON, for a hybrid-provider build with HYBRID_KEM_ENCODERS=ON
#                   (the KEM key-file interop tests). Each value has its own
#                   oqs-provider build dir, so both can live side by side.
#   BUILD_DIR       hybrid-provider build dir to drop oqsprovider.so into.
#
# Everything lives under the repo (.interop/, .local/, build/) — nothing in /tmp.
set -euo pipefail

# liboqs: REPO, OPENSSL_PREFIX, LIBOQS_PREFIX, LIBOQS_REF, INTEROP and the
# helpers fetch_checkout, use_openssl_prefix and build_liboqs.
# shellcheck source=setup_liboqs.sh
source "$(dirname "${BASH_SOURCE[0]}")/setup_liboqs.sh"

BUILD_DIR="${BUILD_DIR:-$REPO/build}"
OQS_KEM_ENCODERS="${OQS_KEM_ENCODERS:-OFF}"

OQSPROV_SRC="$INTEROP/oqs-provider"
case "$OQS_KEM_ENCODERS" in
    OFF) OQSPROV_BUILD="$OQSPROV_SRC/_build" ;;
    ON)  OQSPROV_BUILD="$OQSPROV_SRC/_build-kem-encoders" ;;
    *)   echo "!! OQS_KEM_ENCODERS must be ON or OFF" >&2; exit 1 ;;
esac

# Which oqs-provider to build (branch, tag or commit). Default: the pin in
# test/oqs_pins.env, like LIBOQS_REF. The weekly CI job sets both to main.
OQSPROV_REF="${OQSPROV_REF:-$(oqs_pin OQSPROV_REF)}"

echo ">> repo:           $REPO"
echo ">> openssl prefix: $OPENSSL_PREFIX"
echo ">> interop dir:    $INTEROP"

use_openssl_prefix
build_liboqs
mkdir -p "$INTEROP"
echo ">> oqs-provider ref: $OQSPROV_REF"

# --- oqs-provider ------------------------------------------------------------
if [ ! -d "$OQSPROV_SRC/.git" ]; then
    git clone https://github.com/open-quantum-safe/oqs-provider.git "$OQSPROV_SRC"
fi
fetch_checkout "$OQSPROV_SRC" "$OQSPROV_REF"
# CMAKE_PREFIX_PATH carries both prefixes so oqs-provider finds liboqs even when
# it lives in a prefix separate from OpenSSL (identical when the two coincide).
cmake -S "$OQSPROV_SRC" -B "$OQSPROV_BUILD" -GNinja \
    -DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX" \
    -DCMAKE_PREFIX_PATH="$OPENSSL_PREFIX;$LIBOQS_PREFIX" \
    -DOQS_KEM_ENCODERS="$OQS_KEM_ENCODERS" \
    -DCMAKE_BUILD_TYPE=Release
# Only the provider module (its CMake target, oqsprov/CMakeLists.txt): the tests
# here load the module and use none of oqs-provider's own test programs.
OQSPROV_TARGET=oqsprovider
cmake --build "$OQSPROV_BUILD" --target "$OQSPROV_TARGET"

OQSPROV_SO="$OQSPROV_BUILD/lib/oqsprovider.so"
[ -f "$OQSPROV_SO" ] || { echo "!! build produced no oqsprovider.so" >&2; exit 1; }

# --- expose to the test harness ---------------------------------------------
if [ -d "$BUILD_DIR" ]; then
    ln -sf "$OQSPROV_SO" "$BUILD_DIR/oqsprovider.so"
    echo ">> symlinked oqsprovider.so into $BUILD_DIR"
fi

echo ">> done. oqsprovider ($OQSPROV_REF, KEM encoders $OQS_KEM_ENCODERS) built at: $OQSPROV_SO"
echo ">> commit: $(git -C "$OQSPROV_SRC" rev-parse --short HEAD)"
