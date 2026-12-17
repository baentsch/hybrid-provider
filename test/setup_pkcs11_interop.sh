#!/usr/bin/env bash
#
# setup_pkcs11_interop.sh — (re)build the PKCS#11 component stack for
# hybrid_pkcs11_test from source:
#
#     ./test/setup_pkcs11_interop.sh
#
# Builds pkcs11-provider (the OpenSSL provider) and two PKCS#11 soft tokens
# behind it, at the pins in test/pkcs11_pins.env:
#   - Kryoptic, against the OpenSSL at OPENSSL_PREFIX (its only crypto backend);
#   - NSS softokn, whose crypto is NSS's own (freebl, libcrux for ML-KEM and
#     ML-DSA), from the Mozilla release tarball bundled with NSPR, checked
#     against its SHA-256.
# Sources go to .interop/ (gitignored). It links the provider module into
# $BUILD_DIR under its provider name, so the tests find it via OPENSSL_MODULES,
# and checks the linkage: every OpenSSL-linked module resolves libcrypto from
# OPENSSL_PREFIX, softokn resolves its NSS libraries from its own directory and
# links no libcrypto. It prints the CMake options that enable the test and
# writes them to $PKCS11_PREFIX/cmake-options.
#
#   OPENSSL_PREFIX   3.5+ (Kryoptic's ML-KEM/ML-DSA call OpenSSL's native
#                    ones). Default: the repo's .local/. No system OpenSSL.
#   PKCS11_PREFIX    Where all of it is installed (default: .interop/pkcs11).
#   BUILD_DIR        hybrid-provider build dir to link the module into.
#
# Needs cargo (Kryoptic's MSRV), meson + ninja, libclang (bindgen), the SQLite
# development library (Kryoptic's token store), gyp (NSS's build.sh) and curl.

# REPO, OPENSSL_PREFIX, INTEROP, pin_value, fetch_checkout, use_openssl_prefix.
# shellcheck source=setup_liboqs.sh
source "$(dirname "${BASH_SOURCE[0]}")/setup_liboqs.sh"

BUILD_DIR="${BUILD_DIR:-$REPO/build}"
PKCS11_PREFIX="${PKCS11_PREFIX:-$INTEROP/pkcs11}"
PKCS11_PINS="$REPO/test/pkcs11_pins.env"
pkcs11_pin() { pin_value "$PKCS11_PINS" "$1"; }
KRYOPTIC_REF="${KRYOPTIC_REF:-$(pkcs11_pin KRYOPTIC_REF)}"
PKCS11_PROVIDER_REF="${PKCS11_PROVIDER_REF:-$(pkcs11_pin PKCS11_PROVIDER_REF)}"
NSS_VERSION="${NSS_VERSION:-$(pkcs11_pin NSS_VERSION)}"
NSPR_VERSION="${NSPR_VERSION:-$(pkcs11_pin NSPR_VERSION)}"
NSS_SHA256="${NSS_SHA256:-$(pkcs11_pin NSS_SHA256)}"
KRYOPTIC_SRC="$INTEROP/kryoptic"
P11PROV_SRC="$INTEROP/pkcs11-provider"
NSS_TARBALL="nss-$NSS_VERSION-with-nspr-$NSPR_VERSION.tar.gz"
NSS_URL="https://archive.mozilla.org/pub/security/nss/releases/NSS_${NSS_VERSION//./_}_RTM/src/$NSS_TARBALL"
NSS_BUILD="$INTEROP/nss-build"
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
# The token kinds hybrid_pkcs11_test knows (its token table).
KRYOPTIC_KIND=kryoptic
SOFTOKN_KIND=softokn

echo ">> openssl prefix:         $OPENSSL_PREFIX"
echo ">> pkcs11 prefix:          $PKCS11_PREFIX"
echo ">> kryoptic ref:           $KRYOPTIC_REF"
echo ">> pkcs11-provider ref:    $PKCS11_PROVIDER_REF"
echo ">> nss / nspr:             $NSS_VERSION / $NSPR_VERSION"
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
# NSS's libraries stay together in their own directory, which softokn's RUNPATH
# names (softokn loads freebl from its own directory at run time).
NSS_LIB="$PKCS11_PREFIX/nss/lib"
SOFTOKN_SO="$NSS_LIB/libsoftokn3.$SOEXT"
# What the installed set was built from: a rebuild is skipped while it matches
# (a CI cache hit, or a second local run).
STAMP="$PKCS11_PREFIX/build.stamp"
WANT="kryoptic=$KRYOPTIC_REF pkcs11-provider=$PKCS11_PROVIDER_REF nss=$NSS_VERSION nspr=$NSPR_VERSION openssl=$OSSL_LIBDIR"

clone() {  # <url> <dir> <ref>
    [ -d "$2/.git" ] || git clone "$1" "$2"
    fetch_checkout "$2" "$3"
}

if [ -f "$KRYOPTIC_SO" ] && [ -f "$P11PROV_SO" ] && [ -f "$SOFTOKN_SO" ] \
        && [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$WANT" ]; then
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

    # --- NSS softokn -----------------------------------------------------------
    # The release tarball (NSS with NSPR), verified, extracted fresh, built with
    # NSS's build.sh (gyp + ninja) without its tests. The absolute rpath (where
    # the libraries are installed below) keeps softokn on these NSS libraries,
    # never a system NSS; build.sh expands a literal $ORIGIN away.
    curl -fsSL -o "$INTEROP/$NSS_TARBALL" "$NSS_URL"
    echo "$NSS_SHA256  $INTEROP/$NSS_TARBALL" | sha256sum -c -
    rm -rf "$NSS_BUILD" && mkdir -p "$NSS_BUILD"
    tar -xzf "$INTEROP/$NSS_TARBALL" -C "$NSS_BUILD"
    ( cd "$NSS_BUILD/nss-$NSS_VERSION/nss" &&
      LDFLAGS="-Wl,-rpath,$NSS_LIB" ./build.sh --opt --disable-tests )
    rm -rf "$NSS_LIB" && mkdir -p "$NSS_LIB"
    cp "$NSS_BUILD/nss-$NSS_VERSION/dist/Release/lib/"*".$SOEXT" "$NSS_LIB/"

    # --- pkcs11-provider -------------------------------------------------------
    clone https://github.com/latchset/pkcs11-provider.git "$P11PROV_SRC" "$PKCS11_PROVIDER_REF"
    rm -rf "$P11PROV_SRC/_build"
    meson setup "$P11PROV_SRC/_build" "$P11PROV_SRC" --buildtype=release \
        --prefix="$PKCS11_PREFIX" -Dlibdir=lib
    meson compile -C "$P11PROV_SRC/_build" "$P11PROV_NAME"   # the module only
    cp "$P11PROV_SRC/_build/src/$P11PROV_NAME.$SOEXT" "$P11PROV_SO"
    echo "$WANT" > "$STAMP"
fi

# --- linkage: the OpenSSL under test, NSS's own libraries --------------------
for so in "$KRYOPTIC_SO" "$P11PROV_SO"; do
    crypto="$(ldd "$so" | awk '/libcrypto/ {print $3}')"
    case "$crypto" in
        "$OPENSSL_PREFIX"/*) echo ">> $(basename "$so") -> $crypto" ;;
        *) echo "!! $so resolves libcrypto to '${crypto:-nothing}', not $OPENSSL_PREFIX" >&2
           exit 1 ;;
    esac
done
deps="$(env -u LD_LIBRARY_PATH ldd "$SOFTOKN_SO")"
if echo "$deps" | grep -q -E 'not found|libcrypto'; then
    echo "!! $SOFTOKN_SO: a dependency is missing or it links libcrypto:" >&2
    echo "$deps" >&2
    exit 1
fi
echo "$deps" | awk '/=>/ && $1 ~ /^lib(nss|nspr|plc|plds|sqlite|freebl|softokn)/ {print $1, $3}' \
    | while read -r name path; do
    case "$path" in
        "$NSS_LIB"/*) echo ">> libsoftokn3.$SOEXT: $name -> $path" ;;
        *) echo "!! $SOFTOKN_SO resolves $name to $path, not $NSS_LIB" >&2
           exit 1 ;;
    esac
done

# --- expose to the test harness ----------------------------------------------
# The CMake options that enable the test (one ctest per token), also as a file
# for scripts (CI).
CMAKE_OPTIONS="-DHYBRID_PKCS11_TEST=ON -DHYBRID_TEST_PKCS11_TOKENS=$KRYOPTIC_KIND=$KRYOPTIC_SO;$SOFTOKN_KIND=$SOFTOKN_SO"
echo "$CMAKE_OPTIONS" > "$PKCS11_PREFIX/cmake-options"
mkdir -p "$BUILD_DIR"
ln -sf "$P11PROV_SO" "$BUILD_DIR/$P11PROV_NAME.$SOEXT"
echo ">> linked $P11PROV_NAME.$SOEXT into $BUILD_DIR"
echo ">> built: $(cat "$STAMP")"
echo ">> enable the test with (also in $PKCS11_PREFIX/cmake-options):"
echo "     cmake '$CMAKE_OPTIONS' ..."
