# =============================================================================
# hybrid-provider downstream proof: curl <-> nginx TLS 1.3 handshake over the
# draft-preussmattsson 3-component group HQCKEM192MLKEM768X25519 (0xfefe),
# with each component sourced from a DIFFERENT provider:
#
#     X25519      <- OpenSSL default provider
#     ML-KEM-768  <- wolfProvider
#     HQC-192     <- oqsprovider
#
# composed by hybrid-provider through nothing but openssl.cnf (HYP_STEERING=strict,
# the selftest default). By default the image shows the plain drop-in for
# oqsprovider's own hybrids instead: see README.md and interop.sh.
#
# This file is intentionally kept as close as possible to the upstream
# open-quantum-safe/oqs-demos "nginx" and "curl" Dockerfiles. Blocks taken
# verbatim (modulo the version pins below) are marked
#     ### === oqs-demos ===
# and the hybrid-provider delta is marked
#     ### +++ ADDED: hybrid-provider demo +++
# so a reviewer can confirm the functional change is confined to config.
#
# Build (context = repo root):   docker build -f integrations/curl-nginx-3alg/Dockerfile -t hyp-3alg .
#   against liboqs/oqsprovider main instead of the pinned pair:
#                                docker build --build-arg UPSTREAM=main -f ... -t hyp-3alg-main .
# Run the proof:                 docker run --rm hyp-3alg
# =============================================================================

ARG ALPINE_VERSION=3.21

### === oqs-demos: version ARGs ===
# Pins changed from the oqs-demos defaults, with reasons:
#  * OPENSSL        : the latest release, one build for ALL providers.
#                     wolfProvider needs >= 3.6.0 for its ML-KEM (PQC) support;
#                     the default provider serves X25519 + ML-KEM natively.
#  * liboqs/oqsprovider: UPSTREAM picks the pair (see below). Both choices
#                     register the *standalone* HQC KEM under the level name
#                     `hqc3` (enable_kem) that the 3-alg group composes.
ARG OPENSSL_TAG=openssl-4.1.1
### +++ ADDED: which liboqs/oqsprovider to build +++
#   UPSTREAM=pinned (default)   the pair in test/oqs_pins.env, which
#                               hybrid-provider is built and tested with and
#                               whose algorithm catalogue (names, OIDs, TLS
#                               code points) its tables match: interop.sh
#                               should pass.
#   UPSTREAM=main               both main branches: shows what the next
#                               releases will change, e.g. moved code points
#                               (interop.sh then flags the affected groups).
ARG UPSTREAM=pinned
ARG NGINX_VERSION=1.30.9
ARG CURL_VERSION=8.24.0
### +++ ADDED: wolfProvider (supplies the ML-KEM-768 component; also ML-DSA) and
### mldsa-native-provider (a further ML-DSA source), each pinned to a commit so
### that the published image (.github/workflows/demo-images.yml) is
### reproducible (a tag or branch also works with --build-arg). Bump by hand,
### then build and check the image (CONTRIBUTING.md, "Docker code"). +++
ARG WOLFPROVIDER_REF=9d4e0b86ee0d3bf3b2143ea76585e75f5901b6e7
ARG MLDSA_NATIVE_PROVIDER_REF=e06123fb235534f4b9f89154d783ba29be1a4e60
#   MLDSA_NATIVE_BACKEND=AUTO (its default) uses mldsa-native's assembly on
#   x86_64 (AVX2, needed on the host that runs the image) and AArch64;
#   PORTABLE builds plain C that runs anywhere.
ARG MLDSA_NATIVE_BACKEND=AUTO

### +++ ADDED (opt-in, OFF by default): build OpenSSL with OSSL_TRACE support so
### a handshake can be traced down to each per-component EVP fetch/provider.
### Enable with:  docker build --build-arg ENABLE_TRACE=1 ...  +++
ARG ENABLE_TRACE=0

ARG INSTALLDIR=/opt/pq
ARG NGINX_PREFIX=/opt/nginx

# -----------------------------------------------------------------------------
FROM alpine:${ALPINE_VERSION} AS builder
ARG OPENSSL_TAG
ARG UPSTREAM
ARG NGINX_VERSION
ARG CURL_VERSION
ARG WOLFPROVIDER_REF
ARG ENABLE_TRACE
ARG INSTALLDIR
ARG NGINX_PREFIX

### === oqs-demos: build toolchain (+ bash/perl/linux-headers for wolfSSL) ===
RUN apk update && apk --no-cache add \
    build-base linux-headers libtool automake autoconf make cmake ninja \
    git wget pcre2-dev perl bash

ENV MODULES=${INSTALLDIR}/lib64/ossl-modules
ENV PATH=${INSTALLDIR}/bin:${PATH}

### === oqs-demos: fetch sources (ADDED: liboqs/oqsprovider refs from UPSTREAM,
### recorded in ${INSTALLDIR}/demo/upstream.txt for interop.sh to report) ===
WORKDIR /opt
COPY test/oqs_pins.env /opt/oqs_pins.env
RUN case "${UPSTREAM}" in \
        pinned)  . /opt/oqs_pins.env; L="${LIBOQS_REF}"; O="${OQSPROV_REF}" ;; \
        main)    L=main;                O=main ;; \
        *)       echo "UPSTREAM must be 'pinned' or 'main' (got '${UPSTREAM}')" >&2; exit 1 ;; \
    esac && \
    fetch() { git init -q "$2" && git -C "$2" fetch -q --depth 1 "$1" "$3" \
              && git -C "$2" checkout -q FETCH_HEAD; } && \
    git clone --depth 1 --branch ${OPENSSL_TAG}      https://github.com/openssl/openssl.git && \
    fetch https://github.com/open-quantum-safe/liboqs liboqs "$L" && \
    fetch https://github.com/open-quantum-safe/oqs-provider.git oqs-provider "$O" && \
    mkdir -p ${INSTALLDIR}/demo && \
    printf 'UPSTREAM=%s\nliboqs=%s (%s)\noqsprovider=%s (%s)\nopenssl=%s\n' \
        "${UPSTREAM}" "$L" "$(git -C liboqs rev-parse --short HEAD)" \
        "$O" "$(git -C oqs-provider rev-parse --short HEAD)" "${OPENSSL_TAG}" \
        >${INSTALLDIR}/demo/upstream.txt && \
    wget -q nginx.org/download/nginx-${NGINX_VERSION}.tar.gz && tar -zxf nginx-${NGINX_VERSION}.tar.gz && rm nginx-${NGINX_VERSION}.tar.gz && \
    wget -q https://curl.se/download/curl-${CURL_VERSION}.tar.gz && tar -zxf curl-${CURL_VERSION}.tar.gz && rm curl-${CURL_VERSION}.tar.gz

### +++ ADDED: build ONE shared OpenSSL install that every provider links +++
# (the oqs-demos nginx Dockerfile builds OpenSSL *inside* nginx via
# --with-openssl; we install it once, shared, so nginx, curl and all three
# provider modules share a single libcrypto — the prerequisite for loading
# providers into downstream apps.)
WORKDIR /opt/openssl
RUN LDFLAGS="-Wl,-rpath,${INSTALLDIR}/lib64" \
    ./config shared $( [ "${ENABLE_TRACE}" = "1" ] && echo enable-trace ) --prefix=${INSTALLDIR} && \
    make -j"$(nproc)" && make install_sw install_ssldirs && \
    { [ -d ${INSTALLDIR}/lib64 ] || ln -s lib ${INSTALLDIR}/lib64 ; } && \
    { [ -d ${INSTALLDIR}/lib ]   || ln -s lib64 ${INSTALLDIR}/lib ; }

### === oqs-demos: liboqs (ADDED: -DOQS_ENABLE_KEM_HQC=ON for HQC) ===
WORKDIR /opt/liboqs/build
RUN cmake -G"Ninja" \
    -DOQS_DIST_BUILD=ON \
    -DBUILD_SHARED_LIBS=OFF \
    -DOQS_ENABLE_KEM_HQC=ON \
    -DCMAKE_INSTALL_PREFIX="${INSTALLDIR}" .. && \
    ninja -j"$(nproc)" && ninja install

### === oqs-demos: oqs-provider ===
WORKDIR /opt/oqs-provider
RUN cmake -DCMAKE_BUILD_TYPE=Release \
          -DOPENSSL_ROOT_DIR="${INSTALLDIR}" \
          -DCMAKE_PREFIX_PATH="${INSTALLDIR}" \
          -S . -B build && \
    cmake --build build && \
    cp build/lib/oqsprovider.so "${MODULES}/"

### +++ ADDED: wolfProvider (ML-KEM-768 source), LEAN build against the one
### shared OpenSSL — no second OpenSSL compile. The helper pins wolfSSL's
### configure flags/tag and asserts them against wolfProvider's own build script
### (fails the build on upstream drift). The provider registers under the name
### "wolfprov"; OSSL_PROVIDER_load looks for "wolfprov.so", so we symlink it. +++
COPY integrations/curl-nginx-3alg/build-wolfprovider-lean.sh /tmp/build-wolfprovider-lean.sh
RUN WOLFPROVIDER_REF="${WOLFPROVIDER_REF}" INSTALLDIR="${INSTALLDIR}" MODULES="${MODULES}" \
        bash /tmp/build-wolfprovider-lean.sh

### +++ ADDED: a PKCS#11 token as a component source (HYP_STEERING=softokn,
### SOFTOKN.md): NSS softokn, whose crypto is NSS's own (freebl; libcrux for
### ML-KEM), not OpenSSL, put behind the provider API by OpenSSL's
### pkcs11-provider. Same pins as hybrid_pkcs11_test (test/pkcs11_pins.env):
### the NSS release tarball (bundled with NSPR), checked against its SHA-256,
### built with NSS's build.sh as test/setup_pkcs11_interop.sh does; certutil
### creates the token's database at container start. pkcs11-provider links
### the one shared OpenSSL; softokn links none. +++
COPY test/pkcs11_pins.env /opt/pkcs11_pins.env
WORKDIR /opt
RUN apk --no-cache add gyp meson pkgconf python3 zlib-dev && \
    . /opt/pkcs11_pins.env && \
    NSS_DIR="${INSTALLDIR}/nss" && \
    T="nss-${NSS_VERSION}-with-nspr-${NSPR_VERSION}.tar.gz" && \
    wget -q "https://archive.mozilla.org/pub/security/nss/releases/NSS_$(echo "${NSS_VERSION}" | tr . _)_RTM/src/$T" && \
    echo "${NSS_SHA256}  $T" | sha256sum -c - && \
    tar -xzf "$T" && rm "$T" && \
    ( cd "nss-${NSS_VERSION}/nss" && \
      LDFLAGS="-Wl,-rpath,${NSS_DIR}/lib" ./build.sh --opt --disable-tests ) && \
    mkdir -p "${NSS_DIR}/lib" "${NSS_DIR}/bin" && \
    cp "nss-${NSS_VERSION}/dist/Release/lib/"*.so "${NSS_DIR}/lib/" && \
    cp "nss-${NSS_VERSION}/dist/Release/bin/certutil" "${NSS_DIR}/bin/" && \
    rm -rf "nss-${NSS_VERSION}" && \
    git init -q pkcs11-provider && \
    git -C pkcs11-provider fetch -q --depth 1 https://github.com/latchset/pkcs11-provider.git "${PKCS11_PROVIDER_REF}" && \
    git -C pkcs11-provider checkout -q FETCH_HEAD && \
    PKG_CONFIG_PATH="${INSTALLDIR}/lib64/pkgconfig" \
        meson setup pkcs11-provider/_build pkcs11-provider --buildtype=release \
        -Dc_link_args="-Wl,-rpath,${INSTALLDIR}/lib64" && \
    meson compile -C pkcs11-provider/_build pkcs11 && \
    cp pkcs11-provider/_build/src/pkcs11.so "${MODULES}/" && \
    printf 'pkcs11-provider=%s (%s)\nnss=%s nspr=%s\n' "${PKCS11_PROVIDER_REF}" \
        "$(git -C pkcs11-provider rev-parse --short HEAD)" "${NSS_VERSION}" "${NSPR_VERSION}" \
        >>"${INSTALLDIR}/demo/upstream.txt" && \
    crypto="$(ldd "${MODULES}/pkcs11.so" | awk '/libcrypto/ {print $3}')" && \
    case "$crypto" in "${INSTALLDIR}"/*) ;; \
        *) echo "pkcs11.so resolves libcrypto to '$crypto', not ${INSTALLDIR}" >&2; exit 1 ;; esac && \
    if ldd "${NSS_DIR}/lib/libsoftokn3.so" | grep -q libcrypto; then \
        echo "libsoftokn3.so links libcrypto" >&2; exit 1; fi

### +++ ADDED: mldsa-native-provider, a further ML-DSA source: ML-DSA-44/65/87
### from the pq-code-package mldsa-native implementation (a git submodule of
### the provider), no KEM. Built against the one shared OpenSSL; the module
### mldsanative.so is also its load and query name (provider=mldsanative).
### Its ARGs come in here, not at the stage top: an ARG in scope is part of
### every later RUN's cache key. upstream.txt records the version the built
### module reports: <provider>[-dev]-<mldsa-native release>, or the
### mldsa-native commit when that is not at a release. +++
ARG MLDSA_NATIVE_PROVIDER_REF
ARG MLDSA_NATIVE_BACKEND
WORKDIR /opt
RUN git init -q mldsa-native-provider && \
    git -C mldsa-native-provider fetch -q --depth 1 \
        https://github.com/baentsch/mldsa-native-provider.git "${MLDSA_NATIVE_PROVIDER_REF}" && \
    git -C mldsa-native-provider checkout -q FETCH_HEAD && \
    git -C mldsa-native-provider submodule update -q --init --recursive --depth 1 && \
    cmake -S mldsa-native-provider -B mldsa-native-provider/build \
          -DCMAKE_BUILD_TYPE=Release \
          -DOPENSSL_ROOT_DIR="${INSTALLDIR}" \
          -DMLDSA_NATIVE_BACKEND="${MLDSA_NATIVE_BACKEND}" \
          -DCMAKE_MODULE_LINKER_FLAGS="-Wl,-rpath,${INSTALLDIR}/lib64" && \
    cmake --build mldsa-native-provider/build --target mldsanative -j"$(nproc)" && \
    cp mldsa-native-provider/build/mldsanative.so "${MODULES}/" && \
    ver="$(openssl list -providers -provider-path "${MODULES}" -provider mldsanative \
           | awk '$1 == "version:" { print $2; exit }')" && \
    case "$ver" in ""|unknown) echo "mldsanative.so reports no version ('$ver')" >&2; exit 1 ;; esac && \
    printf 'mldsa-native-provider=%s (%s, version %s, backend %s)\n' "${MLDSA_NATIVE_PROVIDER_REF}" \
        "$(git -C mldsa-native-provider rev-parse --short HEAD)" "$ver" \
        "${MLDSA_NATIVE_BACKEND}" >>"${INSTALLDIR}/demo/upstream.txt" && \
    crypto="$(ldd "${MODULES}/mldsanative.so" | awk '/libcrypto/ {print $3}')" && \
    case "$crypto" in "${INSTALLDIR}"/*) ;; \
        *) echo "mldsanative.so resolves libcrypto to '$crypto', not ${INSTALLDIR}" >&2; exit 1 ;; esac && \
    rm -rf mldsa-native-provider

### === oqs-demos (curl Dockerfile): build curl against the shared OpenSSL ===
# (ADDED: curl and nginx come before the hybrid-provider build, which copies
# the whole tree: neither depends on it, so a change to the tree does not
# rebuild them.)
WORKDIR /opt/curl-${CURL_VERSION}
RUN env LDFLAGS="-Wl,-rpath,${INSTALLDIR}/lib64" \
        ./configure --prefix="${INSTALLDIR}" \
                    --with-ssl="${INSTALLDIR}" \
                    --without-libpsl && \
    make -j"$(nproc)" && make install

### === oqs-demos (nginx Dockerfile): build nginx with SSL ===
# ADDED vs oqs-demos: link the *shared* OpenSSL (--with-cc-opt/--with-ld-opt)
# instead of --with-openssl, so nginx uses the same libcrypto the providers do.
WORKDIR /opt/nginx-${NGINX_VERSION}
RUN ./configure --prefix="${NGINX_PREFIX}" \
        --with-http_ssl_module --with-debug --without-http_gzip_module \
        --with-cc-opt="-I${INSTALLDIR}/include" \
        --with-ld-opt="-L${INSTALLDIR}/lib64 -Wl,-rpath,${INSTALLDIR}/lib64" && \
    make -j"$(nproc)" && make install

### +++ ADDED: hybrid-provider (the composer) built from this repo's sources +++
COPY . /opt/hybrid-provider
WORKDIR /opt/hybrid-provider
RUN cmake -S . -B build-docker -DOPENSSL_ROOT_DIR="${INSTALLDIR}" && \
    cmake --build build-docker --target hybrid-provider -j"$(nproc)" && \
    cp build-docker/hybrid.so "${MODULES}/"

### +++ ADDED: classical ECDSA P-256 CA + server cert (KEM group is independent
### of the cert signature algorithm, so no PQ-sig wiring is needed) +++
WORKDIR ${INSTALLDIR}/demo
RUN OPENSSL_CONF=/dev/null openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
        -keyout CA.key -out CA.crt -nodes -days 3650 -subj "/CN=hp-demo-ca" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" && \
    OPENSSL_CONF=/dev/null openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
        -keyout server.key -out server.csr -nodes -subj "/CN=localhost" && \
    printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > ext.cnf && \
    OPENSSL_CONF=/dev/null openssl x509 -req -in server.csr -CA CA.crt -CAkey CA.key \
        -CAcreateserial -out server.crt -days 3650 -extfile ext.cnf && \
    rm -f server.csr ext.cnf

### +++ ADDED: install the demo configs (the ONLY functional difference between
### a stock oqs-demos stack and this one lives in openssl.cnf) +++
COPY integrations/curl-nginx-3alg/openssl.cnf        ${INSTALLDIR}/ssl/openssl.cnf
COPY integrations/curl-nginx-3alg/openssl-stock.cnf  ${INSTALLDIR}/ssl/openssl-stock.cnf
COPY integrations/curl-nginx-3alg/openssl-cede.cnf   ${INSTALLDIR}/ssl/openssl-cede.cnf
COPY integrations/curl-nginx-3alg/openssl-softokn.cnf ${INSTALLDIR}/ssl/openssl-softokn.cnf
COPY integrations/curl-nginx-3alg/nginx.conf         ${NGINX_PREFIX}/conf/nginx-demo.conf
### +++ ADDED: long-running server (entrypoint.sh) + client validator
### (connect.sh), sharing paths/config via hyp-env.sh +++
COPY integrations/curl-nginx-3alg/hyp-env.sh          ${INSTALLDIR}/bin/hyp-env.sh
COPY integrations/curl-nginx-3alg/entrypoint.sh      ${INSTALLDIR}/bin/entrypoint.sh
COPY integrations/curl-nginx-3alg/connect.sh         ${INSTALLDIR}/bin/connect.sh
### +++ ADDED: interop with oqsprovider's own hybrids (second nginx, interop.sh) +++
COPY integrations/curl-nginx-3alg/interop.sh         ${INSTALLDIR}/bin/interop.sh
### +++ ADDED (opt-in): what works WITHOUT openssl.cnf (`docker run … noconf.sh`) +++
COPY integrations/curl-nginx-3alg/noconf.sh          ${INSTALLDIR}/bin/noconf.sh
### +++ ADDED: openssl speed for one algorithm per provider +++
COPY integrations/curl-nginx-3alg/provider-speed.sh  ${INSTALLDIR}/bin/provider-speed.sh
### +++ ADDED: welcome/help for interactive shells +++
COPY integrations/curl-nginx-3alg/demo-help          ${INSTALLDIR}/bin/demo-help
RUN chmod +x ${INSTALLDIR}/bin/entrypoint.sh ${INSTALLDIR}/bin/connect.sh ${INSTALLDIR}/bin/interop.sh ${INSTALLDIR}/bin/noconf.sh ${INSTALLDIR}/bin/provider-speed.sh ${INSTALLDIR}/bin/demo-help

### +++ ADDED: drop static libraries before the runtime stage copies the
### install tree; nothing links against them after this point:
###   liboqs.a              oqsprovider links it statically, so nothing loads
###                         it at run time (40-70 MB depending on UPSTREAM)
###   libcrypto.a, libssl.a everything here links the shared OpenSSL (~14 MB)
###   libcurl.a             the curl binary is already built +++
RUN for l in liboqs.a libcrypto.a libssl.a libcurl.a; do \
        rm -f "${INSTALLDIR}/lib/$l" "${INSTALLDIR}/lib64/$l"; \
    done

### === oqs-demos: slim runtime stage ===
FROM alpine:${ALPINE_VERSION} AS demo
ARG INSTALLDIR
ARG NGINX_PREFIX
RUN apk update && apk --no-cache add pcre2 bash

COPY --from=builder ${INSTALLDIR}   ${INSTALLDIR}
COPY --from=builder ${NGINX_PREFIX} ${NGINX_PREFIX}
### +++ ADDED: the token's modules and mldsanative.so load in the runtime stage +++
RUN missing="$(ldd ${INSTALLDIR}/nss/bin/certutil ${INSTALLDIR}/nss/lib/libsoftokn3.so \
                   ${INSTALLDIR}/lib64/ossl-modules/pkcs11.so \
                   ${INSTALLDIR}/lib64/ossl-modules/mldsanative.so 2>&1 | grep 'not found')"; \
    [ -z "$missing" ] || { echo "$missing" >&2; exit 1; }

ENV INSTALLDIR=${INSTALLDIR}
ENV NGINX_PREFIX=${NGINX_PREFIX}
ENV PATH=${INSTALLDIR}/bin:${NGINX_PREFIX}/sbin:${PATH}
ENV LD_LIBRARY_PATH=${INSTALLDIR}/lib64
# nginx (built --with-openssl replacement) needs OPENSSL_CONF set explicitly.
ENV OPENSSL_CONF=${INSTALLDIR}/ssl/openssl.cnf

### +++ ADDED: run as an unprivileged user (both servers listen above 1024).
### It owns what the demo writes: nginx's pid/log/temp files, the demo key and
### cert (server.key is 0600), and /opt/pq/ssl, from which noconf.sh briefly
### moves openssl.cnf away. Root stays available: docker exec -u root ... +++
RUN adduser -D -u 1000 -h /home/demo -s /bin/bash demo && \
    chown -R demo:demo ${NGINX_PREFIX} ${INSTALLDIR}/ssl ${INSTALLDIR}/demo
### +++ ADDED: interactive shells open with a line pointing to demo-help; login shells keep
### the demo's PATH (/etc/profile resets it) +++
COPY integrations/curl-nginx-3alg/shell-welcome.sh   /etc/bash/hyp-welcome.sh
COPY integrations/curl-nginx-3alg/profile-path.sh    /etc/profile.d/hyp-path.sh
USER demo
WORKDIR /home/demo

EXPOSE 4433 4434
# server (default): nginx in the foreground (+ the oqsprovider interop server
# on 4434); selftest: one-shot CI run; interop: one-shot interop.sh run;
# any other command (noconf.sh, bash, ...) is run as given.
ENTRYPOINT ["entrypoint.sh"]
CMD ["server"]

### +++ ADDED: the perf image (`docker build --target perf -t hyp-3alg-perf`):
### the demo image plus what performance evaluation needs, on its layers.
### `docker run --rm hyp-3alg-perf speed ALG... [-s SETUP]...` +++
FROM demo AS perf
USER root
# Alpine's own libcrypto must not load the demo's config (hybrid.so is built
# for the demo's OpenSSL): apk runs without it.
RUN env -u OPENSSL_CONF -u LD_LIBRARY_PATH apk --no-cache add python3 perf gdb strace
# The primitives' own benchmarks, built in the builder stage against the
# demo's libraries: liboqs (speed_kem, speed_sig) and wolfCrypt, under
# wolfProvider (wolfcrypt-benchmark).
COPY --from=builder /opt/liboqs/build/tests/speed_kem  ${INSTALLDIR}/bin/speed_kem
COPY --from=builder /opt/liboqs/build/tests/speed_sig  ${INSTALLDIR}/bin/speed_sig
COPY --from=builder /opt/wolfssl/wolfcrypt/benchmark/.libs/benchmark ${INSTALLDIR}/bin/wolfcrypt-benchmark
COPY test/hybrid_speed.py                            ${INSTALLDIR}/bin/hybrid_speed.py
COPY integrations/curl-nginx-3alg/speed.sh           ${INSTALLDIR}/bin/speed.sh
RUN chmod +x ${INSTALLDIR}/bin/hybrid_speed.py ${INSTALLDIR}/bin/speed.sh && \
    missing="$(ldd ${INSTALLDIR}/bin/speed_kem ${INSTALLDIR}/bin/speed_sig \
                   ${INSTALLDIR}/bin/wolfcrypt-benchmark 2>&1 | grep 'not found')"; \
    [ -z "$missing" ] || { echo "$missing" >&2; exit 1; }
USER demo

### +++ ADDED: a build without --target is the demo image +++
FROM demo
