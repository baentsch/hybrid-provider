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
# OQSPROV_REF (default: main for both), builds them against the OpenSSL install
# at OPENSSL_PREFIX, and symlinks the resulting oqsprovider.so into $BUILD_DIR so
# the test harness finds it via OPENSSL_MODULES. liboqs is built by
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

# Which oqs-provider to build (branch, tag or commit). Default is main, like
# LIBOQS_REF (always mutually compatible). CI pins release/known-good refs for
# the regular jobs and uses main for the weekly bleeding-edge job.
OQSPROV_REF="${OQSPROV_REF:-main}"

# In-repo OQS_CEDE_HYBRIDS lever, applied to oqs-provider until it lands upstream.
CEDE_PATCH="$REPO/test/patches/oqsprovider-cede-hybrids.patch"

# Check out the requested ref (works for branch/tag/commit); clone if absent.
checkout_ref() {  # <dir> <ref>
    # A prior run may have applied our cede patch; undo ONLY that so the checkout
    # below is clean. Never discard other local work: revert solely when the tree's
    # single change is exactly our patch — otherwise leave everything intact and warn.
    if [ -n "$(git -C "$1" status --porcelain --untracked-files=no)" ]; then
        if git -C "$1" apply --reverse --check "$CEDE_PATCH" 2>/dev/null \
           && [ -z "$(git -C "$1" status --porcelain --untracked-files=no \
                      -- ':!oqsprov/oqsprov.c')" ]; then
            git -C "$1" apply --reverse "$CEDE_PATCH"   # our patch only
        else
            echo "!! $1 has uncommitted changes; leaving them intact" >&2
            echo "!! (commit or stash them for a clean re-checkout)" >&2
        fi
    fi
    fetch_checkout "$1" "$2"
}

# Apply the in-repo OQS_CEDE_HYBRIDS patch unless oqsprovider already carries it.
# The lever puts oqsprovider in PQ-only mode so hybrid-provider serves every hybrid
# name (used by hybrid_replace_test). checkout_ref has already reverted any prior
# application of this same patch, so re-runs pick up patch edits cleanly. A no-op
# once it lands upstream; remove the patch file and this call at that point.
apply_cede_patch() {  # <oqs-provider src dir>
    [ -f "$CEDE_PATCH" ] || return 0
    if grep -q OQS_CEDE_HYBRIDS "$1/oqsprov/oqsprov.c" 2>/dev/null; then
        echo ">> OQS_CEDE_HYBRIDS already present in oqsprovider (skipping patch)"
    elif git -C "$1" apply --check "$CEDE_PATCH" 2>/dev/null; then
        git -C "$1" apply "$CEDE_PATCH"
        echo ">> applied cede-hybrids patch (OQS_CEDE_HYBRIDS lever)"
    else
        echo "!! cede-hybrids patch does not apply to $OQSPROV_REF (oqsprov.c may have" >&2
        echo "!! drifted); hybrid_replace_test will FAIL until the patch or pin is fixed." >&2
    fi
}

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
checkout_ref "$OQSPROV_SRC" "$OQSPROV_REF"
apply_cede_patch "$OQSPROV_SRC"
# CMAKE_PREFIX_PATH carries both prefixes so oqs-provider finds liboqs even when
# it lives in a prefix separate from OpenSSL (identical when the two coincide).
cmake -S "$OQSPROV_SRC" -B "$OQSPROV_BUILD" -GNinja \
    -DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX" \
    -DCMAKE_PREFIX_PATH="$OPENSSL_PREFIX;$LIBOQS_PREFIX" \
    -DOQS_KEM_ENCODERS="$OQS_KEM_ENCODERS" \
    -DCMAKE_BUILD_TYPE=Release
cmake --build "$OQSPROV_BUILD"

OQSPROV_SO="$OQSPROV_BUILD/lib/oqsprovider.so"
[ -f "$OQSPROV_SO" ] || { echo "!! build produced no oqsprovider.so" >&2; exit 1; }

# --- expose to the test harness ---------------------------------------------
if [ -d "$BUILD_DIR" ]; then
    ln -sf "$OQSPROV_SO" "$BUILD_DIR/oqsprovider.so"
    echo ">> symlinked oqsprovider.so into $BUILD_DIR"
fi

echo ">> done. oqsprovider ($OQSPROV_REF, KEM encoders $OQS_KEM_ENCODERS) built at: $OQSPROV_SO"
echo ">> commit: $(git -C "$OQSPROV_SRC" rev-parse --short HEAD)"
