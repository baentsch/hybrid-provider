#!/usr/bin/env bash
#
# setup_boringssl_interop.sh — build the BoringSSL X-Wing interop peer from
# source:
#
#     ./test/setup_boringssl_interop.sh
#
# Clones BoringSSL into .interop/boringssl (gitignored) at BORINGSSL_REF,
# builds its crypto library, and links test/xwing_peer.c against it as
# $BUILD_DIR/xwing_peer_boringssl, the peer test/xwing_interop.sh crosses with
# our xwing_peer. BoringSSL is C++ inside, so the link needs libstdc++. Only
# the library is built, not BoringSSL's tests, so Go is not needed.
#
#   BORINGSSL_REF  branch, tag or commit (default: main; BoringSSL has no
#                  releases, and the weekly job tracks its head)
#   BUILD_DIR      hybrid-provider build dir to put the peer into
#   CC             C compiler for the peer (default: cc)
set -euo pipefail

# REPO, INTEROP and fetch_checkout (nothing liboqs-specific runs when sourced).
# shellcheck source=setup_liboqs.sh
source "$(dirname "${BASH_SOURCE[0]}")/setup_liboqs.sh"

BUILD_DIR="${BUILD_DIR:-$REPO/build}"
BORINGSSL_REF="${BORINGSSL_REF:-main}"
BSSL_SRC="$INTEROP/boringssl"
BSSL_BUILD="$BSSL_SRC/_build"

mkdir -p "$INTEROP" "$BUILD_DIR"
if [ ! -d "$BSSL_SRC/.git" ]; then
    # Blobless: full history for any BORINGSSL_REF, file contents on demand.
    git clone --filter=blob:none https://github.com/google/boringssl.git "$BSSL_SRC"
fi
fetch_checkout "$BSSL_SRC" "$BORINGSSL_REF"
echo ">> boringssl: $BORINGSSL_REF = $(git -C "$BSSL_SRC" rev-parse HEAD)"

cmake -S "$BSSL_SRC" -B "$BSSL_BUILD" -GNinja -DCMAKE_BUILD_TYPE=Release
ninja -C "$BSSL_BUILD" crypto

"${CC:-cc}" -std=c11 -Wall -Wextra -O2 -DXWING_PEER_BORINGSSL \
    -I"$BSSL_SRC/include" -o "$BUILD_DIR/xwing_peer_boringssl" \
    "$REPO/test/xwing_peer.c" "$BSSL_BUILD/libcrypto.a" -lstdc++ -lpthread
echo ">> peer: $BUILD_DIR/xwing_peer_boringssl"
