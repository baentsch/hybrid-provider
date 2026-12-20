# =============================================================================
# Shared environment for entrypoint.sh (server) and connect.sh (client).
# Sourced, not executed: one place for paths, the active openssl.cnf and the
# list of hybrid groups, so server and client always agree.
# =============================================================================

INSTALLDIR=${INSTALLDIR:-/opt/pq}
NGINX_PREFIX=${NGINX_PREFIX:-/opt/nginx}

# A script's -help:  hyp_help "$@" <<EOF ... EOF && exit 0
# prints the text on stdin when the first argument is -h, -help or --help.
hyp_help() {
    case "${1:-}" in -h|-help|--help) cat; return 0 ;; esac
    return 1
}

OPENSSL=${INSTALLDIR}/bin/openssl
CURL=${INSTALLDIR}/bin/curl
NGINX=${NGINX_PREFIX}/sbin/nginx
MODULES=${INSTALLDIR}/lib64/ossl-modules
HYBRID_CNF=${INSTALLDIR}/ssl/openssl.cnf          # as shipped
STOCK_CNF=${INSTALLDIR}/ssl/openssl-stock.cnf     # baseline without the plugin
CEDE_CNF=${INSTALLDIR}/ssl/openssl-cede.cnf       # oqsprovider kept, hybrids ceded
SOFTOKN_CNF=${INSTALLDIR}/ssl/openssl-softokn.cnf # components from a PKCS#11 token
NSS_DIR=${INSTALLDIR}/nss                         # NSS softokn + certutil
CA=${INSTALLDIR}/demo/CA.crt
NGINX_TEMPLATE=${NGINX_PREFIX}/conf/nginx-demo.conf
KEM_LOG=${NGINX_PREFIX}/logs/kem-access.log       # written by nginx.conf's access_log

HYP_STATE=${HYP_STATE:-/tmp/hyp}                     # per-container runtime state
ACTIVE_CNF=${HYP_STATE}/openssl-active.cnf
GROUPS_FILE=${HYP_STATE}/server-groups
NGINX_CONF=${HYP_STATE}/nginx.conf
SERVER_LOG=${HYP_STATE}/server.log                # nginx stderr: HYBRID_LOG lines
TOKEN_DIR=${HYP_STATE}/nssdb                      # softokn's database + user PIN file

HYP_HOST=${HYP_HOST:-127.0.0.1}
HYP_PORT=${HYP_PORT:-4433}

# Second server for the interop check (interop.sh): nginx under the STOCK cnf,
# so oqsprovider serves its OWN hybrids there, not the hybrid provider.
# HYP_OQS_PORT=0 disables it.
HYP_OQS_PORT=${HYP_OQS_PORT:-4434}
OQS_GROUPS_FILE=${HYP_STATE}/oqs-server-groups
OQS_NGINX_CONF=${HYP_STATE}/nginx-oqs.conf
OQS_SERVER_LOG=${HYP_STATE}/server-oqs.log
OQS_KEM_LOG=${NGINX_PREFIX}/logs/kem-access-oqs.log

# Build the active config once per container (idempotent). HYP_STEERING:
#   max (default)  an exact copy of the shipped openssl.cnf: the pure drop-in
#                  for oqsprovider's hybrids. No component pins, so every group
#                  whose components exist is offered (incl. the Frodo/BIKE/HQC
#                  hybrids), each component from whichever component provider
#                  has it; connect.sh reports which one did.
#   wolfprov       second source for ML-KEM: adds wolfProvider to
#                  component-providers and prefers it for the 2nd component
#                  slot (alg2-propquery = ?provider=wolfprov), so every ML-KEM
#                  half comes from wolfProvider instead of OpenSSL's default
#                  provider; groups whose 2nd component is not ML-KEM fall back
#                  to the other component providers. Same groups as max.
#   cede           keep oqsprovider loaded for its non-hybrid algorithms and
#                  add hybrid-provider for the hybrids: the active config is
#                  openssl-cede.cnf, which loads both and makes every fetch
#                  prefer hybrid-provider (default_properties =
#                  ?provider=hybrid); both serve the hybrids' names.
#   strict         the three-provider proof (THREE-PROVIDERS.md; default for
#                  `entrypoint.sh selftest`): adds the ML-KEM provider
#                  (HYP_MLKEM_PROVIDER, default wolfProvider) to
#                  component-providers and pins every component slot to one
#                  provider. alg<N>-propquery is positional (alg2 = the 2nd
#                  component of EVERY group), so only groups whose components
#                  the pinned providers serve are offered (with wolfprov: the
#                  ML-KEM ones), and every component's provider is provable.
#                  If the wolfProvider module is missing, ML-KEM comes from the
#                  default provider instead (a listed provider that cannot load
#                  keeps the hybrid provider from activating at all).
#   softokn        components from a PKCS#11 token (SOFTOKN.md): the active
#                  config is openssl-softokn.cnf, which loads pkcs11-provider
#                  over NSS softokn and pins the first two component slots to
#                  it (X25519 and ML-KEM-768 for the three-component group)
#                  and the third to oqsprovider (HQC-192). The token is
#                  created per container, with a random user PIN in a private
#                  file that nothing prints.
export HYP_STEERING="${HYP_STEERING:-max}"

# The softokn token for HYP_STEERING=softokn: its database in TOKEN_DIR, with a
# random user PIN (the database password) in TOKEN_DIR/user.pin, mode 0600.
# Created once per container.
hyp_softokn_token() {
    local f
    [ -s "${TOKEN_DIR}/user.pin" ] && return 0
    for f in "${MODULES}/pkcs11.so" "${NSS_DIR}/lib/libsoftokn3.so" "${NSS_DIR}/bin/certutil"; do
        [ -e "$f" ] || { echo "FAIL: HYP_STEERING=softokn, but $f is absent" >&2; return 1; }
    done
    rm -rf "$TOKEN_DIR" && mkdir -p -m 700 "$TOKEN_DIR" || return 1
    ( umask 077 && { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; echo; } >"${TOKEN_DIR}/user.pin" ) \
        && "${NSS_DIR}/bin/certutil" -N -d "sql:${TOKEN_DIR}" -f "${TOKEN_DIR}/user.pin" >/dev/null \
        || { echo "FAIL: cannot create the softokn token in ${TOKEN_DIR}" >&2
             rm -rf "$TOKEN_DIR"; return 1; }
}

hyp_prepare_cnf() {
    local prov
    [ -s "$ACTIVE_CNF" ] && return 0
    mkdir -p "$HYP_STATE"
    cp "$HYBRID_CNF" "$ACTIVE_CNF.tmp"
    case "${HYP_STEERING}" in
    max) ;;
    cede)
        cp "$CEDE_CNF" "$ACTIVE_CNF.tmp"
        ;;
    softokn)
        hyp_softokn_token || { rm -f "$ACTIVE_CNF.tmp"; return 1; }
        sed "s|/tmp/hyp/|${HYP_STATE}/|g" "$SOFTOKN_CNF" >"$ACTIVE_CNF.tmp"
        ;;
    wolfprov)
        if [ ! -e "${MODULES}/wolfprov.so" ]; then
            echo "FAIL: HYP_STEERING=wolfprov, but ${MODULES}/wolfprov.so is absent" >&2
            rm -f "$ACTIVE_CNF.tmp"; return 1
        fi
        sed -i -E "s/^(component-providers *=.*)\$/\1 wolfprov/" "$ACTIVE_CNF.tmp"
        cat >>"$ACTIVE_CNF.tmp" <<EOF
alg2-propquery = ?provider=wolfprov
EOF
        ;;
    strict)
        prov="${HYP_MLKEM_PROVIDER:-wolfprov}"
        if [ "$prov" = "wolfprov" ] && [ ! -e "${MODULES}/wolfprov.so" ]; then
            echo "NOTE: ${MODULES}/wolfprov.so absent -> sourcing ML-KEM from the default provider instead" >&2
            prov=default
        fi
        grep -qE "^component-providers *=.*[[:space:]]${prov}([[:space:]]|\$)" "$ACTIVE_CNF.tmp" \
            || sed -i -E "s/^(component-providers *=.*)\$/\1 ${prov}/" "$ACTIVE_CNF.tmp"
        # [pq_sect] is the last section, so appended lines belong to it.
        cat >>"$ACTIVE_CNF.tmp" <<EOF
# --- added for HYP_STEERING=strict (three-provider proof, THREE-PROVIDERS.md):
# one provider per component slot; for HQCKEM192MLKEM768X25519 these are
# alg1 = X25519, alg2 = ML-KEM-768, alg3 = HQC-192.
alg1-propquery = provider=default
alg2-propquery = provider=${prov}
alg3-propquery = provider=oqsprovider
EOF
        ;;
    *)  echo "FAIL: HYP_STEERING must be 'max', 'wolfprov', 'strict', 'cede' or 'softokn' (got '${HYP_STEERING}')" >&2
        rm -f "$ACTIVE_CNF.tmp"
        return 1 ;;
    esac
    mv "$ACTIVE_CNF.tmp" "$ACTIVE_CNF"
}

# The provider each alg<N>-propquery pins in the active cnf, e.g. "alg2 wolfprov".
hyp_component_steering() {
    grep -E '^alg[0-9]+-propquery' "$ACTIVE_CNF" \
        | sed -E 's/^(alg[0-9]+)-propquery *= *(\??)provider=([A-Za-z0-9_]+).*/\1 \2\3/'
}

# The groups on stdin whose key the hybrid provider generates under the active
# cnf: its HYBRID_LOG=ops keygen line, written only when every component's key
# generated. A provider can offer a key type on a curve its backend lacks
# (pkcs11-provider over softokn offers X448 and the brainpool curves); such a
# group is left out, with a note on stderr, instead of failing every handshake.
hyp_keygen_ok() {
    local g
    while read -r g; do
        [ -n "$g" ] || continue
        if OPENSSL_CONF="$ACTIVE_CNF" HYBRID_LOG=ops "$OPENSSL" genpkey -algorithm "$g" \
                -out /dev/null 2>&1 | grep -q "^hybrid: keygen $g:"; then
            echo "$g"
        else
            echo "NOTE: $g not offered: the hybrid provider does not generate its key under the active config" >&2
        fi
    done
}

# Groups served by the hybrid provider: those offered under the active cnf
# whose name is one of the hybrid provider's KEMs, and of those the ones whose
# key it generates (hyp_keygen_ok). Another provider may serve the same names
# (oqsprovider in cede mode); the keygen check shows whose implementation the
# active config fetches. Derived, never hardcoded.
hyp_hybrid_groups() {
    comm -12 \
        <(OPENSSL_CONF="$ACTIVE_CNF" "$OPENSSL" list -tls-groups 2>/dev/null | tr ':' '\n' | sort -u) \
        <(OPENSSL_CONF="$ACTIVE_CNF" "$OPENSSL" list -kem-algorithms 2>/dev/null \
              | sed -n 's/ @ hybrid$//p' | tr -d '{} ' | tr ',' '\n' | sort -u) \
        | grep -v '^$' | hyp_keygen_ok
}

# Groups for the interop check: hybrid groups the hybrid provider serves
# under the active cnf AND oqsprovider serves under the stock cnf, i.e. the
# same group name implemented twice, independently. Derived, never hardcoded:
# the hybrid server's list (GROUPS_FILE) once it has one, so the derivation and
# its notes run once per container.
hyp_shared_groups() {
    comm -12 \
        <({ if [ -s "$GROUPS_FILE" ]; then cat "$GROUPS_FILE"; else hyp_hybrid_groups; fi; } | sort -u) \
        <(OPENSSL_CONF="$STOCK_CNF" "$OPENSSL" list -tls-groups 2>/dev/null | tr ':' '\n' | sort -u) \
        | grep -v '^$'
}

# What demo-help, connect.sh and interop.sh say when the servers are down.
hyp_start_hint() {
    echo "The servers are currently not running. Start them with:"
    echo "  entrypoint.sh server >/tmp/hyp-server.log 2>&1 &"
}

# hyp_listening PORT: a local socket listens on PORT. Read from /proc, so,
# unlike a test connection, it leaves no line in the server's log.
hyp_listening() {
    grep -qE "^ *[0-9]+: [0-9A-F]+:$(printf '%04X' "$1") [0-9A-F]+:0000 0A" \
        /proc/net/tcp /proc/net/tcp6 2>/dev/null
}

hyp_wait_port() {   # hyp_wait_port <host> <port> [tries]: wait until it listens
    local i
    for i in $(seq 1 "${3:-50}"); do
        if [ "$1" = 127.0.0.1 ]; then   # local: no trace in the server's log
            hyp_listening "$2" && return 0
        else
            (exec 3<>"/dev/tcp/$1/$2") 2>/dev/null && return 0
        fi
        sleep 0.2
    done
    return 1
}
