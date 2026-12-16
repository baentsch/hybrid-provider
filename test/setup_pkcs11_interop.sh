#!/usr/bin/env bash
#
# setup_pkcs11_interop.sh — (re)build the PKCS#11 component stack for
# hybrid_pkcs11_test from source:
#
#     ./test/setup_pkcs11_interop.sh
#
# Clones pkcs11-provider (the OpenSSL provider) and Kryoptic (a PKCS#11 soft
# token) into .interop/ (gitignored) at PKCS11_PROVIDER_REF / KRYOPTIC_REF
# (default: the pins in test/pkcs11_pins.env), builds both against the OpenSSL
# at OPENSSL_PREFIX, and links the provider module into $BUILD_DIR under its
# provider name, so the tests find it via OPENSSL_MODULES. Every module must
# resolve libcrypto from OPENSSL_PREFIX; the script fails otherwise. It prints
# the CMake options that enable the test and writes them to
# $PKCS11_PREFIX/cmake-options.
#
#   OPENSSL_PREFIX   3.5+ (Kryoptic's ML-KEM/ML-DSA call OpenSSL's native
#                    ones). Default: the repo's .local/. No system OpenSSL.
#   PKCS11_PREFIX    Where both are installed (default: .interop/pkcs11).
#   BUILD_DIR        hybrid-provider build dir to link the module into.
#
# Needs cargo (Kryoptic's MSRV), meson + ninja, libclang (bindgen) and the
# SQLite development library (Kryoptic's token store).

# REPO, OPENSSL_PREFIX, INTEROP, pin_value, fetch_checkout, use_openssl_prefix.
# shellcheck source=setup_liboqs.sh
source "$(dirname "${BASH_SOURCE[0]}")/setup_liboqs.sh"

BUILD_DIR="${BUILD_DIR:-$REPO/build}"
PKCS11_PREFIX="${PKCS11_PREFIX:-$INTEROP/pkcs11}"
PKCS11_PINS="$REPO/test/pkcs11_pins.env"
KRYOPTIC_REF="${KRYOPTIC_REF:-$(pin_value "$PKCS11_PINS" KRYOPTIC_REF)}"
PKCS11_PROVIDER_REF="${PKCS11_PROVIDER_REF:-$(pin_value "$PKCS11_PINS" PKCS11_PROVIDER_REF)}"
KRYOPTIC_SRC="$INTEROP/kryoptic"
P11PROV_SRC="$INTEROP/pkcs11-provider"
# Kryoptic's cdylib package and the feature adding ML-KEM / ML-DSA / SLH-DSA
# (its Cargo.toml) on top of the default "standard" + "dynamic" (link the
# OpenSSL that pkg-config reports).
KRYOPTIC_PACKAGE=kryoptic
KRYOPTIC_FEATURES=pqc
case "$(uname -s)" in
    Darwin) SOEXT="${SOEXT:-dylib}";;
    *)      SOEXT="${SOEXT:-so}";;
esac
# The provider name the tests load (CMake HYBRID_TEST_PKCS11_PROVIDER) is the
# module's file name: pkcs11-provider builds "pkcs11".
P11PROV_NAME=pkcs11

echo ">> openssl prefix:         $OPENSSL_PREFIX"
echo ">> pkcs11 prefix:          $PKCS11_PREFIX"
echo ">> kryoptic ref:           $KRYOPTIC_REF"
echo ">> pkcs11-provider ref:    $PKCS11_PROVIDER_REF"
use_openssl_prefix
OSSL_LIBDIR="$(pkg-config --variable=libdir libcrypto)"
case "$OSSL_LIBDIR" in
    "$OPENSSL_PREFIX"/*) ;;
    *) echo "!! pkg-config reports libcrypto in $OSSL_LIBDIR, not $OPENSSL_PREFIX" >&2
       exit 1 ;;
esac
mkdir -p "$INTEROP" "$PKCS11_PREFIX/lib"

KRYOPTIC_SO="$PKCS11_PREFIX/lib/libkryoptic_pkcs11.$SOEXT"
P11PROV_SO="$PKCS11_PREFIX/lib/$P11PROV_NAME.$SOEXT"
# What the installed pair was built from: a rebuild is skipped while it matches
# (a CI cache hit, or a second local run).
STAMP="$PKCS11_PREFIX/build.stamp"
WANT="kryoptic=$KRYOPTIC_REF pkcs11-provider=$PKCS11_PROVIDER_REF openssl=$OSSL_LIBDIR"

clone() {  # <url> <dir> <ref>
    [ -d "$2/.git" ] || git clone "$1" "$2"
    fetch_checkout "$2" "$3"
}

if [ -f "$KRYOPTIC_SO" ] && [ -f "$P11PROV_SO" ] && [ -f "$STAMP" ] \
        && [ "$(cat "$STAMP")" = "$WANT" ]; then
    echo ">> already built ($WANT), skipping the rebuild"
else
    rm -f "$STAMP"

    # --- Kryoptic --------------------------------------------------------------
    clone https://github.com/latchset/kryoptic.git "$KRYOPTIC_SRC" "$KRYOPTIC_REF"
    # No Cargo.lock upstream: crate versions resolve at build time. The rpath
    # pins the module to OPENSSL_PREFIX's libcrypto when loaded by a process
    # that has not loaded one yet (a process that has, keeps its own).
    ( cd "$KRYOPTIC_SRC" &&
      RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C link-arg=-Wl,-rpath,$OSSL_LIBDIR" \
      CARGO_TARGET_DIR="$KRYOPTIC_SRC/_build" \
      cargo build --release -p "$KRYOPTIC_PACKAGE" --features "$KRYOPTIC_FEATURES" )
    cp "$KRYOPTIC_SRC/_build/release/libkryoptic_pkcs11.$SOEXT" "$KRYOPTIC_SO"

    # --- pkcs11-provider -------------------------------------------------------
    clone https://github.com/latchset/pkcs11-provider.git "$P11PROV_SRC" "$PKCS11_PROVIDER_REF"
    rm -rf "$P11PROV_SRC/_build"
    meson setup "$P11PROV_SRC/_build" "$P11PROV_SRC" --buildtype=release \
        --prefix="$PKCS11_PREFIX" -Dlibdir=lib
    meson compile -C "$P11PROV_SRC/_build" "$P11PROV_NAME"   # the module only
    cp "$P11PROV_SRC/_build/src/$P11PROV_NAME.$SOEXT" "$P11PROV_SO"
    echo "$WANT" > "$STAMP"
fi

# --- every module links the OpenSSL under test --------------------------------
for so in "$KRYOPTIC_SO" "$P11PROV_SO"; do
    crypto="$(ldd "$so" | awk '/libcrypto/ {print $3}')"
    case "$crypto" in
        "$OPENSSL_PREFIX"/*) echo ">> $(basename "$so") -> $crypto" ;;
        *) echo "!! $so resolves libcrypto to '${crypto:-nothing}', not $OPENSSL_PREFIX" >&2
           exit 1 ;;
    esac
done

# --- expose to the test harness ----------------------------------------------
# The CMake options that enable the test, also as a file for scripts (CI).
CMAKE_OPTIONS="-DHYBRID_PKCS11_TEST=ON -DHYBRID_TEST_PKCS11_TOKEN_MODULE=$KRYOPTIC_SO"
echo "$CMAKE_OPTIONS" > "$PKCS11_PREFIX/cmake-options"
mkdir -p "$BUILD_DIR"
ln -sf "$P11PROV_SO" "$BUILD_DIR/$P11PROV_NAME.$SOEXT"
echo ">> linked $P11PROV_NAME.$SOEXT into $BUILD_DIR"
echo ">> built: $(cat "$STAMP")"
echo ">> enable the test with (also in $PKCS11_PREFIX/cmake-options):"
echo "     cmake $CMAKE_OPTIONS ..."
