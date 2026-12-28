#!/usr/bin/env bash
#
# Copyright 2026 hybrid-provider contributors
# SPDX-License-Identifier: Apache-2.0
#
# Configurable harness for exercising the hybrid provider through the OpenSSL
# command-line tool, with selectable PQ and classic crypto providers.
#
# Settings may be given as command-line flags or in a --config file (a simple
# KEY=value file, sourced as shell). Precedence: CLI flag > config file >
# built-in default.
#
# ---------------------------------------------------------------------------
# WHAT THIS SCRIPT CAN AND CANNOT DO (and why)
#
# The hybrid provider implements encoders/decoders for its SIGNATURE keys, so
# signature keys and certificates CAN be written to and read from files: the
# `sig-certs` command drives genpkey -> certificates -> verify -> CMS end to
# end on the CLI for the ML-DSA hybrids and the LAMPS composite combos (and the
# oqs-sourced research hybrids when oqsprovider is present).
#
# KEM keys are different: their encoders are gated off by default
# (HYBRID_KEM_ENCODERS, mirroring oqsprovider's OQS_KEM_ENCODERS), because KEM
# key files are rarely used and few hybrid KEMs have an assigned OID. So a hybrid
# KEM key still cannot be serialized on the CLI by default, and the file-based
# KEM round-trips stay in-process (raw OSSL_PARAM export/import) in the C test
# `hybrid_test`. What IS always reproducible for KEMs is the TLS 1.3 handshake,
# where the KEM keys live only in memory and are never serialized.
#
# CONFIGURATION IS CNF-ONLY, NEVER COMMAND LINE
#
# The hybrid provider is configurable ONLY through an openssl.cnf, never through
# `openssl -provider hybrid` on the command line. Two things force this:
#   * Its component-steering keys — alg1-propquery, alg2-propquery,
#     component-providers, component-path — live in the provider's config
#     section and have no command-line equivalent. component-providers /
#     component-path in particular build the provider's PRIVATE component
#     libctx (used to source Frodo/BIKE/HQC from oqsprovider without its group
#     names colliding in the application context); without them those groups
#     never register and `-groups p256_frodo640aes` fails.
#   * `-provider hybrid` loads the module into the application libctx with none
#     of the above keys set, so it cannot compose anything.
# Every hybrid-side invocation below therefore sets OPENSSL_CONF to a generated
# cnf and passes NO -provider flags. Only the pure-default / pure-oqsprovider
# peers use -provider flags.
#
# NOTE: the component-providers/component-path half of this is only cnf-only
# because oqsprovider currently registers TLS groups under the SAME names as
# this provider (hence the private context to dodge the collision). Once
# oqsprovider drops its hybrid combinations (design.md Future work) and supplies only
# the base FrodoKEM/BIKE/HQC KEMs, that collision goes away and these groups
# become ordinary command-line-usable groups. The alg1-propquery/alg2-propquery
# steering keys stay cnf-only, but that is an OpenSSL limitation (single
# -propquery on the TLS path), not oqsprovider's, and only matters when the PQ
# and classic components must come from different providers.
#
# What IS reproducible on the CLI is the TLS 1.3 handshake: there the KEM keys
# live only in memory inside the handshake and are never serialized. This
# script therefore focuses on:
#   * info  — enumerate providers / KEMs / signatures / TLS groups in effect,
#             so you can see which provider supplies each algorithm;
#   * tls   — run real s_server/s_client handshakes (hybrid <-> default, both
#             directions, plus hybrid <-> hybrid) for each selected group;
#   * config— emit the openssl.cnf for the chosen settings.
#
# Provider selection:
#   --hybrid-provider {hybrid|default}
#       Which provider implements the hybrid KEM itself. Selected with the
#       optional property query "?provider=NAME".
#   --pq-provider NAME / --classic-provider NAME
#       PROPERTY name of the provider supplying the ML-KEM/ML-DSA and the
#       X25519/EC components (e.g. "bcrust", "default"). A provider's property
#       name may differ from its module name (bcrust_provider.so advertises
#       "provider=bcrust"); load the module separately with --extra-provider.
#       These are emitted into the generated openssl.cnf as the hybrid
#       provider's alg1-propquery / alg2-propquery keys, which steer each
#       component independently and also take effect on the TLS path. Use
#       --use-config so the generated cnf (and thus these keys) is in effect.
#   --extra-provider NAME
#       MODULE name of an extra provider to load (== .so basename, the value
#       you'd pass to `openssl -provider`), e.g. "bcrust_provider".
# ---------------------------------------------------------------------------

set -euo pipefail

# --- locate ourselves / sensible defaults --------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

OPENSSL_BIN="${OPENSSL_BIN:-$PROJECT_DIR/.local/bin/openssl}"
OPENSSL_LIBPATH="${OPENSSL_LIBPATH:-$PROJECT_DIR/.local/lib64}"
MODULE_DIR="${MODULE_DIR:-$PROJECT_DIR/build}"
# Shared-module file suffix. OpenSSL providers are built as CMake MODULE
# libraries, which use .so on BOTH Linux and macOS (CMake gives MODULE targets
# .so, not .dylib) — so the only platform that differs is Windows (.dll), where
# this script would run under MSYS/Cygwin. Overridable via SOEXT for exotic setups.
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) SOEXT="${SOEXT:-dll}";;
    *)                    SOEXT="${SOEXT:-so}";;
esac
HYBRID_PROVIDER="hybrid"
PQ_PROVIDER="default"
CLASSIC_PROVIDER="default"
EXTRA_PROVIDERS=""          # space-separated, e.g. "bcrust oqsprovider"
GROUP_LIST="X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024"
# Groups whose PQ base comes only from oqsprovider (not in the default provider).
# The hybrid provider must use its private component context so these don't
# collide with oqsprovider's own group names in the application libctx.
COMPCTX_GROUPS="p256_frodo640aes x25519_frodo640aes p384_frodo976aes \
    x448_bikel3 p521_bikel5 \
    p256_hqc1 p384_hqc3 p521_hqc5"
PORT=14433
KEEP=0
USE_CONFIG=0                # drive openssl via generated cnf instead of flags
CONFIG_FILE=""
COMMAND=""
COMPONENT_PROVIDERS=""      # e.g. "default oqsprovider" for component-providers key
# Experimental peers (the C tests' role list, prov_util.h): HYBRID_TEST_EXP_PEERS
# from the environment, else --exp-peers-default (the build's default), else
# oqsprovider. tls-compctx sources the PQ bases from them and crosses with them.
EXP_PEERS_DEFAULT="oqsprovider"

pass=0; fail=0; skip=0

# --- pretty output -------------------------------------------------------
if [ -t 1 ]; then C_OK=$'\033[32m'; C_NO=$'\033[31m'; C_SK=$'\033[33m'; C_Z=$'\033[0m'
else C_OK=""; C_NO=""; C_SK=""; C_Z=""; fi
ok()   { echo "  ${C_OK}PASS${C_Z}  $*"; pass=$((pass+1)); }
no()   { echo "  ${C_NO}FAIL${C_Z}  $*"; fail=$((fail+1)); }
note() { echo "  ${C_SK}SKIP${C_Z}  $*"; skip=$((skip+1)); }
# The HYBRID_TEST_DEFER token that $1 contains (ignoring case), if any: rows the
# CI push legs leave to the slow legs (test/prov_util.h hybrid_test_deferred).
deferred() {
    local t
    for t in ${HYBRID_TEST_DEFER//,/ }; do
        case "${1,,}" in *"${t,,}"*) echo "$t"; return 0 ;; esac
    done
    return 1
}
hdr()  { echo; echo "== $* =="; }

usage() {
    sed -n '3,75p' "$0" | sed 's/^# \{0,1\}//'
    cat <<EOF

Usage: $(basename "$0") [options] <command>

Commands:
  info        List providers, KEM/signature algorithms and TLS groups in effect.
  tls         Run TLS 1.3 handshake interop for each selected group.
  tls-compctx Run TLS 1.3 interop for Frodo/BIKE/HQC groups using the hybrid
              provider's private component context (component-providers key in
              openssl.cnf) so it sources the PQ base from the experimental peers
              (HYBRID_TEST_EXP_PEERS, else --exp-peers-default) without their
              groups colliding in the application libctx. A group a peer also
              serves is tested hybrid-vs-peer both directions; one no peer
              serves (PQ-only peers) hybrid-vs-hybrid. Fails when a peer is
              not on the module path.
  sig-certs   Drive PQ-hybrid / composite signature algorithms through the
              openssl CLI end to end: genpkey -> CA cert -> cert issued by it ->
              verify that cert, and check that a corrupted copy of it is refused
              -> x509 -text -> CMS sign/verify. Needs python3, to corrupt the
              copy. Algorithms are enumerated from the
              provider; ML-DSA hybrids and LAMPS composite run from the default
              provider, the oqs-sourced research hybrids run when oqsprovider is
              on the module path and otherwise self-skip.
  sig-interop Cross-provider private-key file interop for the hybrid signatures:
              a key written by the hybrid provider is read by oqsprovider and
              vice versa (shared names/OIDs/PKCS8 layout). Composite is excluded
              (oqsprovider has no LAMPS). Fails without oqsprovider.
  config      Print the openssl.cnf for the current settings.
  all         Run info then tls.

Options (override config-file values):
  --openssl PATH            openssl binary           (default: $OPENSSL_BIN)
  --libpath PATH            LD_LIBRARY_PATH for libs  (default: $OPENSSL_LIBPATH)
  --module-dir DIR          OPENSSL_MODULES dir       (default: $MODULE_DIR)
  --hybrid-provider N       hybrid|default            (default: $HYBRID_PROVIDER)
  --pq-provider NAME        ML-KEM/ML-DSA component   (default: $PQ_PROVIDER)
  --classic-provider NAME   X25519/EC component       (default: $CLASSIC_PROVIDER)
  --extra-provider NAME     load an extra provider (repeatable), e.g. bcrust
  --groups "G1 G2 ..."      groups to test            (default: all 3)
  --component-providers "P1 P2"
                            providers loaded into the hybrid provider's own
                            libctx (component-providers config key), e.g.
                            "default oqsprovider".
  --exp-peers-default "P1 P2"
                            experimental peers for tls-compctx when
                            HYBRID_TEST_EXP_PEERS is unset (default: oqsprovider)
  --port N                  base TCP port             (default: $PORT)
  --config FILE             read KEY=value settings from FILE
  --use-config              drive openssl via a generated cnf, not flags
  --keep                    keep the temp working directory
  -h, --help                this help
EOF
}

# --- argument parsing ----------------------------------------------------
# First pass: pick up --config so the file is the base, flags override it.
args=("$@")
for ((i=0; i<${#args[@]}; i++)); do
    if [ "${args[$i]}" = "--config" ]; then
        CONFIG_FILE="${args[$((i+1))]}"
    fi
done
if [ -n "$CONFIG_FILE" ]; then
    [ -r "$CONFIG_FILE" ] || { echo "config file not readable: $CONFIG_FILE" >&2; exit 2; }
    # shellcheck disable=SC1090
    . "$CONFIG_FILE"
fi

while [ $# -gt 0 ]; do
    case "$1" in
        --openssl)            OPENSSL_BIN="$2"; shift 2;;
        --libpath)            OPENSSL_LIBPATH="$2"; shift 2;;
        --module-dir)         MODULE_DIR="$2"; shift 2;;
        --hybrid-provider) HYBRID_PROVIDER="$2"; shift 2;;
        --pq-provider)        PQ_PROVIDER="$2"; shift 2;;
        --classic-provider)   CLASSIC_PROVIDER="$2"; shift 2;;
        --extra-provider)     EXTRA_PROVIDERS="$EXTRA_PROVIDERS $2"; shift 2;;
        --component-providers) COMPONENT_PROVIDERS="$2"; shift 2;;
        --exp-peers-default)  EXP_PEERS_DEFAULT="$2"; shift 2;;
        --groups)             GROUP_LIST="$2"; shift 2;;
        --port)               PORT="$2"; shift 2;;
        --config)             shift 2;;          # already handled
        --use-config)         USE_CONFIG=1; shift;;
        --keep)               KEEP=1; shift;;
        -h|--help)            usage; exit 0;;
        info|tls|tls-compctx|sig-certs|sig-interop|config|all)  COMMAND="$1"; shift;;
        *) echo "unknown argument: $1" >&2; usage; exit 2;;
    esac
done
[ -n "$COMMAND" ] || { usage; exit 2; }

[ -x "$OPENSSL_BIN" ] || { echo "openssl not executable: $OPENSSL_BIN" >&2; exit 2; }
# Absolutize MODULE_DIR: a relative `module =` in a provider cnf is resolved
# relative to OPENSSL_MODULES, so a relative --module-dir makes OpenSSL look for
# <dir>/<dir>/hybrid.so and silently skip the provider. Canonicalize up front.
[ -d "$MODULE_DIR" ] && MODULE_DIR="$(cd "$MODULE_DIR" && pwd)"
export LD_LIBRARY_PATH="$OPENSSL_LIBPATH${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export OPENSSL_MODULES="$MODULE_DIR"

# Providers to LOAD, identified by their module/-provider name (== the .so
# basename, e.g. "hybrid", "bcrust_provider", "oqsprovider"). This is distinct
# from a provider's PROPERTY name used in queries (e.g. bcrust_provider.so
# advertises "provider=bcrust"); --pq-provider/--classic-provider take the
# property name, --extra-provider takes the module name. To source a component
# from bcrust you therefore pass both:
#     --extra-provider bcrust_provider --pq-provider bcrust
ALL_PROVIDERS="default"
for p in $HYBRID_PROVIDER $EXTRA_PROVIDERS; do
    case " $ALL_PROVIDERS " in *" $p "*) :;; *) ALL_PROVIDERS="$ALL_PROVIDERS $p";; esac
done

# Build "-provider X" flags for a given provider list.
prov_flags() { local f=""; for p in $1; do f="$f -provider $p"; done; echo "$f"; }

# Component property query from the chosen PQ/classic providers.
component_propq() {
    if [ "$PQ_PROVIDER" = "$CLASSIC_PROVIDER" ] && [ "$PQ_PROVIDER" = "default" ]; then
        echo ""                       # plain default, no query needed
    elif [ "$PQ_PROVIDER" = "$CLASSIC_PROVIDER" ]; then
        echo "?provider=$PQ_PROVIDER"
    else
        echo "?provider=$PQ_PROVIDER"  # single query; classic falls back
    fi
}

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/hybrid-scenarios.XXXXXX")"
cleanup() { [ "$KEEP" = 1 ] || rm -rf "$WORKDIR"; }
trap cleanup EXIT
[ "$KEEP" = 1 ] && echo "working dir: $WORKDIR (kept)"

# --- generated openssl.cnf ----------------------------------------------
gen_config() {
    local cnf="$WORKDIR/openssl.cnf" p sect
    {
        echo "# generated by hybrid_scenarios.sh"
        echo "openssl_conf = osslcfg"
        echo "[osslcfg]"
        echo "providers = prov_sect"
        echo "alg_section = evp_props"
        echo "[evp_props]"
        echo "default_properties = ?provider=$HYBRID_PROVIDER"
        echo "[prov_sect]"
        for p in $ALL_PROVIDERS; do echo "$p = ${p}_sect"; done
        for p in $ALL_PROVIDERS; do
            sect="${p}_sect"
            echo "[$sect]"
            # default lives in libcrypto; others are loadable modules.
            [ "$p" = "default" ] || echo "module = $MODULE_DIR/${p}.$SOEXT"
            echo "activate = 1"
            # Steer the hybrid provider's components to the chosen providers.
            if [ "$p" = "hybrid" ]; then
                [ "$PQ_PROVIDER" = "default" ] \
                    || echo "alg2-propquery = ?provider=$PQ_PROVIDER"
                [ "$CLASSIC_PROVIDER" = "default" ] \
                    || echo "alg1-propquery = ?provider=$CLASSIC_PROVIDER"
                # Private component context: the hybrid provider loads these
                # providers into its OWN libctx so their group registrations
                # don't collide with oqsprovider's in the application context.
                # component-path tells the hybrid provider where to find those
                # component modules (oqsprovider.so) in its private libctx.
                if [ -n "$COMPONENT_PROVIDERS" ]; then
                    echo "component-providers = $COMPONENT_PROVIDERS"
                    echo "component-path = $MODULE_DIR"
                fi
            fi
        done
    } > "$cnf"
    echo "$cnf"
}

# Run openssl either with explicit -provider flags or via generated cnf.
run_ossl() {  # args: openssl subcommand and its args
    if [ "$USE_CONFIG" = 1 ]; then
        OPENSSL_CONF="$(gen_config)" "$OPENSSL_BIN" "$@"
    else
        OPENSSL_CONF=/dev/null "$OPENSSL_BIN" "$@"
    fi
}

# Guard: when the hybrid provider is expected, confirm it actually activates.
# OpenSSL drops a provider that fails to load silently (lazy, non-fatal: exit 0,
# nothing on stderr), whether named via -provider flags or a cnf module= path, so
# a bad --module-dir / ABI mismatch would otherwise surface only as empty algo
# lists and mystery handshake failures. Probe through run_ossl so the check uses
# the same load path the commands do; `config` only prints the cnf, so it is exempt.
case " $ALL_PROVIDERS " in
    *" hybrid "*)
        # shellcheck disable=SC2046,SC2086
        if [ "$COMMAND" != "config" ] \
           && ! run_ossl list -providers $(prov_flags "$ALL_PROVIDERS") 2>/dev/null \
                | grep -q 'name: hybrid-provider'; then
            echo "ERROR: hybrid provider requested but did not activate from" >&2
            echo "       $MODULE_DIR under $OPENSSL_BIN ($("$OPENSSL_BIN" version 2>/dev/null))." >&2
            echo "       Check hybrid.$SOEXT exists there and matches the OpenSSL ABI." >&2
            exit 1
        fi;;
esac

# ========================================================================
# info
# ========================================================================
cmd_info() {
    local pf; pf="$(prov_flags "$ALL_PROVIDERS")"
    hdr "Configuration"
    echo "  openssl           : $OPENSSL_BIN ($("$OPENSSL_BIN" version | cut -d' ' -f1-2))"
    echo "  module dir        : $MODULE_DIR"
    echo "  providers loaded  : $ALL_PROVIDERS"
    echo "  hybrid provider: $HYBRID_PROVIDER"
    echo "  pq / classic      : $PQ_PROVIDER / $CLASSIC_PROVIDER"
    echo "  component propq   : '$(component_propq)'"
    echo "  groups            : $GROUP_LIST"
    echo "  driven via        : $([ "$USE_CONFIG" = 1 ] && echo 'openssl.cnf' || echo '-provider flags')"

    hdr "KEM algorithms (alg @ provider)"
    # shellcheck disable=SC2086
    run_ossl list -kem-algorithms $pf 2>/dev/null \
        | grep -iE "MLKEM" | sed 's/^ */  /' || echo "  (none)"

    hdr "Signature algorithms (hybrid)"
    # shellcheck disable=SC2086
    run_ossl list -signature-algorithms $pf 2>/dev/null \
        | grep -iE "mldsa" | sed 's/^ */  /' || echo "  (none)"

    hdr "TLS groups"
    # shellcheck disable=SC2086
    run_ossl list -tls-groups $pf 2>/dev/null \
        | tr ':' '\n' | grep -iE "MLKEM" | sed 's/^/  /' || echo "  (none)"
}

# ========================================================================
# tls — real handshakes over the loopback
# ========================================================================
make_cert() {   # server cert/key via default provider
    run_ossl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$WORKDIR/server.key" -out "$WORKDIR/server.crt" \
        -days 1 -subj "/CN=hybrid-scenarios" -provider default >/dev/null 2>&1
}

wait_listen() {  # $1 = port — TCP-level probe only (a TLS probe would need to
                 # match the server's restricted group, which we don't know here)
    local i
    for i in $(seq 1 50); do
        if (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; then
            exec 3>&- 3<&-
            return 0
        fi
        sleep 0.1
    done
    return 1
}

# one handshake: $1=group  $2=server-side  $3=client-side  ("hybrid"|"default")
PORT_SEQ=0
handshake() {
    local group="$1" sside="$2" cside="$3"
    # Fresh port each time: a reused port lands in TIME-WAIT and the next
    # s_server fails to bind.
    local port=$((PORT + PORT_SEQ)); PORT_SEQ=$((PORT_SEQ + 1))
    local sprov spropq cprov cpropq srvlog clilog rc=0
    srvlog="$WORKDIR/srv.log"; clilog="$WORKDIR/cli.log"

    if [ "$sside" = "hybrid" ]; then
        sprov="$(prov_flags "$ALL_PROVIDERS")"; spropq="?provider=$HYBRID_PROVIDER"
    else
        sprov="-provider default"; spropq="?provider=default"
    fi
    if [ "$cside" = "hybrid" ]; then
        cprov="$(prov_flags "$ALL_PROVIDERS")"; cpropq="?provider=$HYBRID_PROVIDER"
    else
        cprov="-provider default"; cpropq="?provider=default"
    fi

    # shellcheck disable=SC2086
    OPENSSL_CONF=/dev/null "$OPENSSL_BIN" s_server -accept "$port" \
        -cert "$WORKDIR/server.crt" -key "$WORKDIR/server.key" -tls1_3 \
        $sprov -propquery "$spropq" -groups "$group" -www -quiet \
        >"$srvlog" 2>&1 &
    local srvpid=$!

    if ! wait_listen "$port"; then
        kill "$srvpid" 2>/dev/null || true; wait "$srvpid" 2>/dev/null || true
        no "$group  server=$sside client=$cside  (server did not start)"
        sed 's/^/        /' "$srvlog" | head -3
        return
    fi

    # shellcheck disable=SC2086
    echo Q | OPENSSL_CONF=/dev/null "$OPENSSL_BIN" s_client \
        -connect "localhost:$port" -tls1_3 $cprov -groups "$group" \
        >"$clilog" 2>&1 || rc=$?
    kill "$srvpid" 2>/dev/null || true; wait "$srvpid" 2>/dev/null || true

    local ng
    # `|| true`: under pipefail a failed handshake has no such line, and the
    # script would end here silently instead of reporting the FAIL below.
    ng="$(grep -iE "Negotiated .*group" "$clilog" | head -1 | sed 's/.*: *//')" || true
    if grep -qiE "Cipher is TLS_" "$clilog" \
       && ! grep -qiE "handshake failure|alert|:error:" "$clilog"; then
        ok "$group  server=$sside client=$cside${ng:+  (group: $ng)}"
    else
        no "$group  server=$sside client=$cside"
        grep -iE "error|alert|fail" "$clilog" | head -2 | sed 's/^/        /' || true
    fi
}

cmd_tls() {
    if ! make_cert; then
        echo "could not generate server certificate" >&2; exit 1
    fi
    hdr "TLS 1.3 handshake interop (hybrid provider: $HYBRID_PROVIDER)"
    for g in $GROUP_LIST; do
        handshake "$g" hybrid  default
        handshake "$g" default hybrid
        handshake "$g" hybrid  hybrid
    done
}

# ========================================================================
# tls-compctx — Frodo/BIKE/HQC via the hybrid provider's private component
# context (component-providers key). The hybrid provider sources the PQ base
# from the experimental peers in its OWN libctx, so the application context
# holds only default + hybrid; a peer's group registrations don't collide, and
# these groups resolve unambiguously to the hybrid implementation.
# A group a peer also serves under the same name is crossed with that peer in
# both directions. A group no peer serves (PQ-only peers, e.g. oqsprovider with
# OQS_CEDE_HYBRIDS, which leave the hybrids to this provider) has no same-name
# side: it is handshaken hybrid <-> hybrid, which still exercises the private
# context. A peer module missing from the module path is a FAIL.
# ========================================================================
cmd_tls_compctx() {
    local peers="${HYBRID_TEST_EXP_PEERS:-$EXP_PEERS_DEFAULT}" p
    for p in $peers; do
        if [ ! -f "$MODULE_DIR/$p.$SOEXT" ]; then
            no "$p.$SOEXT not found in $MODULE_DIR: tls-compctx needs every experimental peer"
            return
        fi
    done

    hdr "TLS 1.3 Frodo/BIKE/HQC — hybrid (compctx) vs experimental peers ($peers)"

    # Override settings for this command: the hybrid side uses the private
    # component context; a peer side uses that peer directly.
    local saved_extra saved_comp saved_pq saved_use
    saved_extra="$EXTRA_PROVIDERS"
    saved_comp="$COMPONENT_PROVIDERS"
    saved_pq="$PQ_PROVIDER"
    saved_use="$USE_CONFIG"

    COMPONENT_PROVIDERS="default $peers"
    EXTRA_PROVIDERS=""        # hybrid's component ctx loads the peers privately;
                              # don't expose them in the application context
    PQ_PROVIDER="default"     # application-context component query (irrelevant —
                              # overridden by the private ctx, but must be set)
    USE_CONFIG=1              # component-providers only works via openssl.cnf

    if ! make_cert; then
        echo "could not generate server certificate" >&2; exit 1
    fi

    local g crossed
    for g in $COMPCTX_GROUPS; do
        crossed=0
        for p in $peers; do
            peer_serves_kem "$p" "$g" || continue
            crossed=1
            handshake_compctx "$g" hybrid "$p"
            handshake_compctx "$g" "$p" hybrid
        done
        [ "$crossed" = 1 ] || handshake_compctx "$g" hybrid hybrid
    done

    EXTRA_PROVIDERS="$saved_extra"
    COMPONENT_PROVIDERS="$saved_comp"
    PQ_PROVIDER="$saved_pq"
    USE_CONFIG="$saved_use"
}

# Whether provider $1 alone (no cnf) serves KEM $2 under that very name.
peer_serves_kem() {
    OPENSSL_CONF=/dev/null "$OPENSSL_BIN" list -kem-algorithms -provider "$1" \
        2>/dev/null | grep -qiwF -- "$2"
}

# One handshake for tls-compctx. $1=group  $2=server  $3=client, each "hybrid"
#   or a peer provider name.
# hybrid side: loaded via the generated cnf (has component-providers key).
# peer side: only default + that peer, no hybrid.
handshake_compctx() {
    local group="$1" sside="$2" cside="$3"
    local port=$((PORT + PORT_SEQ)); PORT_SEQ=$((PORT_SEQ + 1))
    local sprov scnf cprov ccnf srvlog clilog rc=0
    srvlog="$WORKDIR/srv_cc.log"; clilog="$WORKDIR/cli_cc.log"

    local speer_flags="-provider default -provider $sside"
    local cpeer_flags="-provider default -provider $cside"

    # Hybrid side: the provider MUST be configured entirely through a cnf, never
    # via -provider CLI flags. The component-providers / component-path keys that
    # build the hybrid provider's private component libctx only exist in the cnf;
    # there is no command-line equivalent (see the CONFIGURATION note at the top
    # of this file). Point OPENSSL_CONF at a minimal cnf carrying those keys.
    local compctx_cnf="$WORKDIR/compctx.cnf"
    if [ ! -f "$compctx_cnf" ]; then
        cat > "$compctx_cnf" <<CNFEOF
openssl_conf = osslcfg
[osslcfg]
providers = prov_sect
[prov_sect]
default = default_sect
hybrid = hybrid_sect
[default_sect]
activate = 1
[hybrid_sect]
module = $MODULE_DIR/hybrid.$SOEXT
activate = 1
component-providers = $COMPONENT_PROVIDERS
component-path = $MODULE_DIR
CNFEOF
    fi
    # Hybrid side: providers activated ENTIRELY via the cnf (no -provider CLI
    # flags). The cnf's [hybrid_sect] carries the component-providers key, which
    # the hybrid provider reads at init to build its private component libctx
    # (default + the peers). The outer/app libctx therefore contains ONLY
    # default + hybrid — no peer group-name collision — and the Frodo/
    # BIKE/HQC groups resolve unambiguously to the hybrid provider.
    # peer side: no cnf (OPENSSL_CONF=/dev/null), providers via CLI flags only.
    if [ "$sside" = "hybrid" ]; then
        OPENSSL_CONF="$compctx_cnf" "$OPENSSL_BIN" s_server -accept "$port" \
            -cert "$WORKDIR/server.crt" -key "$WORKDIR/server.key" -tls1_3 \
            -groups "$group" -www -quiet \
            >"$srvlog" 2>&1 &
    else
        OPENSSL_CONF=/dev/null "$OPENSSL_BIN" s_server -accept "$port" \
            $speer_flags -groups "$group" \
            -cert "$WORKDIR/server.crt" -key "$WORKDIR/server.key" -tls1_3 \
            -www -quiet \
            >"$srvlog" 2>&1 &
    fi
    local srvpid=$!

    if ! wait_listen "$port"; then
        kill "$srvpid" 2>/dev/null || true; wait "$srvpid" 2>/dev/null || true
        no "$group  server=$sside client=$cside  (server did not start)"
        sed 's/^/        /' "$srvlog" | head -3
        return
    fi

    if [ "$cside" = "hybrid" ]; then
        echo Q | OPENSSL_CONF="$compctx_cnf" "$OPENSSL_BIN" s_client \
            -connect "localhost:$port" -tls1_3 -groups "$group" \
            >"$clilog" 2>&1 || rc=$?
    else
        echo Q | OPENSSL_CONF=/dev/null "$OPENSSL_BIN" s_client \
            $cpeer_flags -groups "$group" \
            -connect "localhost:$port" -tls1_3 \
            >"$clilog" 2>&1 || rc=$?
    fi
    kill "$srvpid" 2>/dev/null || true; wait "$srvpid" 2>/dev/null || true

    local ng
    # `|| true`: under pipefail a failed handshake has no such line, and the
    # script would end here silently instead of reporting the FAIL below.
    ng="$(grep -iE "Negotiated .*group" "$clilog" | head -1 | sed 's/.*: *//')" || true
    if grep -qiE "Cipher is TLS_" "$clilog" \
       && ! grep -qiE "handshake failure|alert|:error:" "$clilog"; then
        ok "$group  server=$sside client=$cside${ng:+  (group: $ng)}"
    else
        no "$group  server=$sside client=$cside"
        grep -iE "error|alert|fail" "$clilog" | head -2 | sed 's/^/        /' || true
    fi
}

# ========================================================================
# sig-certs — drive PQ-hybrid / composite SIGNATURE algorithms through the
# openssl CLI end to end: genpkey -> CA cert -> cert issued by it -> verify that
# cert, and check that a corrupted copy of it is refused (needs python3) ->
# x509 -text (assert the certificate's signature algorithm) -> CMS sign/verify.
# This is the file-based, multi-command complement to the in-memory C test
# hybrid_cert_tls_test (which covers the same signatures over a TLS handshake).
#
# The hybrid provider is driven via a cnf (never -provider flags). When
# oqsprovider is present it is given as a PRIVATE component provider, so the
# oqs-sourced research hybrids (Falcon/MAYO/UOV/SNOVA/MQOM3) can be built too;
# otherwise only the default-sourced ML-DSA hybrids and LAMPS composite combos
# are exercised and the rest self-skip at keygen.
#
# Algorithms are enumerated live from `openssl list -signature-algorithms`
# (every name served by the hybrid provider), so coverage tracks the provider
# with no hand-kept list. Each row self-classifies so the suite stays green:
#   * keygen fails, oqsprovider absent  -> SKIP (component base unavailable)
#   * keygen fails, oqsprovider present -> FAIL (the base IS available, so this is
#     a real regression — e.g. issue #148: the experimental composites keygen only
#     once the composite family sources components from the private component
#     context. With oqsprovider on the module path every advertised signature,
#     including the exp_* composites, MUST build.)
#   * keygen ok    -> full cert + CMS path; any failure is a real FAIL
# ========================================================================
sig_certs_cnf() {   # echo path to a cnf: default + hybrid (+ private oqs if present)
    local cnf="$WORKDIR/sig_certs.cnf"
    if [ ! -f "$cnf" ]; then
        {
            echo "openssl_conf = osslcfg"
            echo "[osslcfg]"
            echo "providers = prov_sect"
            echo "[prov_sect]"
            echo "default = default_sect"
            echo "hybrid = hybrid_sect"
            echo "[default_sect]"
            echo "activate = 1"
            echo "[hybrid_sect]"
            echo "module = $MODULE_DIR/hybrid.$SOEXT"
            echo "activate = 1"
            # Private component context: only needed to source the oqs research
            # bases. ML-DSA hybrids and composite resolve from default without it.
            if [ -f "$MODULE_DIR/oqsprovider.$SOEXT" ]; then
                echo "component-providers = default oqsprovider"
                echo "component-path = $MODULE_DIR"
            fi
        } > "$cnf"
    fi
    echo "$cnf"
}

# openssl verify's text for X509_V_ERR_CERT_SIGNATURE_FAILURE (x509_txt.c).
VERIFY_BAD_SIG="certificate signature failure"

# One signature algorithm through the full CLI cert + CMS path.
# $1 = cnf path, $2 = algorithm name.
sig_cert_one() {
    local cnf="$1" alg="$2" t
    local d="$WORKDIR/sig_$alg"; mkdir -p "$d"
    if t=$(deferred "$alg"); then
        note "$alg  (deferred to the slow legs: HYBRID_TEST_DEFER has $t)"; return
    fi
    local key="$d/k.pem" crt="$d/c.pem" leaf="$d/leaf.pem" bad="$d/bad.pem"
    local msg="$d/m.txt" cms="$d/m.cms" log="$d/err"

    # keygen: with oqsprovider present every advertised signature must build, so a
    # failure is a real FAIL (issue #148); only an absent oqsprovider makes the
    # research-sourced rows a legitimate skip.
    if ! OPENSSL_CONF="$cnf" "$OPENSSL_BIN" genpkey -algorithm "$alg" \
            -out "$key" >"$log" 2>&1; then
        if [ -f "$MODULE_DIR/oqsprovider.$SOEXT" ]; then
            no "$alg  (keygen FAILED — component base present)"
            sed 's/^/        /' "$log" | head -2
        else
            note "$alg  (keygen unavailable — component base absent?)"
        fi
        return
    fi
    # Public-key SPKI encode (was issue #19, now fixed): a real FAIL if it breaks.
    if ! OPENSSL_CONF="$cnf" "$OPENSSL_BIN" pkey -in "$key" -pubout \
            -out "$d/pub.pem" >"$log" 2>&1; then
        no "$alg  (pkey -pubout / SPKI encode)"; sed 's/^/        /' "$log" | head -2; return
    fi
    # From here, any failure is a real FAIL.
    if ! OPENSSL_CONF="$cnf" "$OPENSSL_BIN" req -x509 -key "$key" -out "$crt" \
            -days 1 -subj "/CN=$alg" -addext basicConstraints=critical,CA:TRUE \
            >"$log" 2>&1; then
        no "$alg  (req -x509)"; sed 's/^/        /' "$log" | head -2; return
    fi
    # Verify a certificate issued by that CA, not the CA certificate itself:
    # OpenSSL trusts a CA file without checking its own signature. Both have the
    # same key, to save a key generation.
    if ! OPENSSL_CONF="$cnf" "$OPENSSL_BIN" req -x509 -CA "$crt" -CAkey "$key" \
            -key "$key" -out "$leaf" -days 1 -subj "/CN=$alg leaf" \
            >"$log" 2>&1; then
        no "$alg  (issue a certificate)"; sed 's/^/        /' "$log" | head -2; return
    fi
    if ! OPENSSL_CONF="$cnf" "$OPENSSL_BIN" verify -CAfile "$crt" "$leaf" \
            >"$log" 2>&1; then
        no "$alg  (verify)"; sed 's/^/        /' "$log" | head -2; return
    fi
    # With a bad signature it must be refused, for that reason.
    if ! python3 "$SCRIPT_DIR/corrupt_cert.py" "$leaf" "$bad" 2>"$log"; then
        no "$alg  (cannot corrupt the certificate)"; sed 's/^/        /' "$log" | head -2; return
    fi
    if OPENSSL_CONF="$cnf" "$OPENSSL_BIN" verify -CAfile "$crt" "$bad" \
            >"$log" 2>&1 \
       || ! grep -q "$VERIFY_BAD_SIG" "$log"; then
        no "$alg  (corrupted certificate not refused for its signature)"
        sed 's/^/        /' "$log" | head -2; return
    fi
    # The certificate's signature algorithm must be this hybrid/composite alg.
    if ! OPENSSL_CONF="$cnf" "$OPENSSL_BIN" x509 -in "$crt" -noout -text \
            2>/dev/null | grep -qi "Signature Algorithm: *$alg"; then
        no "$alg  (cert signature algorithm mismatch)"; return
    fi
    # CMS sign + verify. An algorithm whose signature takes a digest param (the
    # composites: it must be their prehash, RFC 10082 sec. 3.4)
    # names it as the key's mandatory digest, so CMS picks it unprompted; any
    # failure there is real. Hashless hybrids have none: name one for the
    # SignedAttributes messageDigest.
    local md_opt="-md sha256"
    case " $SIG_DIGEST_ALGS " in *" $alg "*) md_opt="" ;; esac
    echo "hybrid-provider CMS payload" > "$msg"
    # shellcheck disable=SC2086  # md_opt is deliberately empty or two words
    if ! OPENSSL_CONF="$cnf" "$OPENSSL_BIN" cms -sign -signer "$crt" -inkey "$key" \
            -in "$msg" -out "$cms" $md_opt -binary -nodetach >"$log" 2>&1; then
        no "$alg  (cms -sign)"; sed 's/^/        /' "$log" | head -2; return
    fi
    if ! OPENSSL_CONF="$cnf" "$OPENSSL_BIN" cms -verify -in "$cms" \
            -CAfile "$crt" -out "$d/out.txt" -binary >"$log" 2>&1; then
        no "$alg  (cms -verify)"; sed 's/^/        /' "$log" | head -2; return
    fi
    ok "$alg  genpkey + cert + verify + CMS"
}

cmd_sig_certs() {
    local cnf; cnf="$(sig_certs_cnf)"
    hdr "PQ-hybrid / composite signature certificates via the openssl CLI"
    [ -f "$MODULE_DIR/oqsprovider.$SOEXT" ] \
        || note "oqsprovider.$SOEXT not found — research-signature hybrids self-skip"

    # Every signature name the hybrid provider advertises (strip "@ hybrid").
    local algs a
    algs="$(OPENSSL_CONF="$cnf" "$OPENSSL_BIN" list -signature-algorithms 2>/dev/null \
        | awk '/@ *hybrid/ { gsub(/^ +/, ""); print $1 }')"
    if [ -z "$algs" ]; then
        note "no hybrid signature algorithms advertised (composite built out / < 3.5?)"
        return
    fi
    # Signatures that advertise a settable digest choose their own (see the
    # CMS step in sig_cert_one).
    SIG_DIGEST_ALGS="$(OPENSSL_CONF="$cnf" "$OPENSSL_BIN" list \
        -signature-algorithms -verbose 2>/dev/null | awk '
        /@ / { alg = ($0 ~ /@ *hybrid/) ? $1 : "" }
        /^ *digest:/ && alg != "" { printf "%s ", alg; alg = "" }')"
    for a in $algs; do
        sig_cert_one "$cnf" "$a"
    done
}

# ========================================================================
# sig-interop — cross-provider PRIVATE-key file interop for the hybrid signature
# algorithms: a private key written by the hybrid provider must load in
# oqsprovider and vice versa (shared algorithm names, OIDs, and on-disk PKCS8
# byte layout). Composite (LAMPS) is intentionally excluded — oqsprovider does
# not implement it, so its interop target is external (Bouncy Castle), verified
# elsewhere. Fails when oqsprovider is not on the module path.
# ========================================================================
sig_interop_oqs_cnf() {   # echo path to a default + oqsprovider cnf
    local cnf="$WORKDIR/interop_oqs.cnf"
    if [ ! -f "$cnf" ]; then
        cat > "$cnf" <<CNFEOF
openssl_conf = osslcfg
[osslcfg]
providers = prov_sect
[prov_sect]
default = default_sect
oqsprovider = oqs_sect
[default_sect]
activate = 1
[oqs_sect]
module = $MODULE_DIR/oqsprovider.$SOEXT
activate = 1
CNFEOF
    fi
    echo "$cnf"
}

# One algorithm: generate with each provider, then load each key with the OTHER
# provider (pkey -pubout forces a full decode incl. the public key).
# $1 = hybrid cnf, $2 = oqs cnf, $3 = algorithm name.
sig_interop_one() {
    local hcnf="$1" ocnf="$2" alg="$3" d="$WORKDIR/int_$3" t
    mkdir -p "$d"
    if t=$(deferred "$alg"); then
        note "$alg  (deferred to the slow legs: HYBRID_TEST_DEFER has $t)"; return
    fi
    if ! OPENSSL_CONF="$hcnf" "$OPENSSL_BIN" genpkey -algorithm "$alg" \
            -out "$d/h.key" 2>/dev/null; then
        note "$alg  (hybrid keygen unavailable — component base absent?)"; return
    fi
    if ! OPENSSL_CONF="$ocnf" "$OPENSSL_BIN" genpkey -algorithm "$alg" \
            -out "$d/o.key" 2>/dev/null; then
        note "$alg  (oqsprovider keygen unavailable)"; return
    fi
    if ! OPENSSL_CONF="$ocnf" "$OPENSSL_BIN" pkey -in "$d/h.key" -pubout \
            -out /dev/null 2>"$d/e"; then
        no "$alg  (hybrid-written key not readable by oqsprovider)"
        grep -iE "error|unsup|not" "$d/e" | head -1 | sed 's/^/        /'; return
    fi
    if ! OPENSSL_CONF="$hcnf" "$OPENSSL_BIN" pkey -in "$d/o.key" -pubout \
            -out /dev/null 2>"$d/e"; then
        no "$alg  (oqsprovider-written key not readable by hybrid provider)"
        grep -iE "error|unsup|not" "$d/e" | head -1 | sed 's/^/        /'; return
    fi
    ok "$alg  private-key file interop both ways ($(wc -c <"$d/h.key")/$(wc -c <"$d/o.key") bytes)"
}

cmd_sig_interop() {
    if [ ! -f "$MODULE_DIR/oqsprovider.$SOEXT" ]; then
        no "oqsprovider.$SOEXT not found in $MODULE_DIR: sig-interop needs it as the interop peer"
        return
    fi
    hdr "Hybrid-signature private-key file interop: hybrid <-> oqsprovider"
    local hcnf ocnf halgs oalgs alg
    hcnf="$(sig_certs_cnf)"          # default + hybrid (+ private oqs component ctx)
    ocnf="$(sig_interop_oqs_cnf)"    # default + oqsprovider
    halgs="$(OPENSSL_CONF="$hcnf" "$OPENSSL_BIN" list -signature-algorithms 2>/dev/null \
        | awk '/@ *hybrid/ { gsub(/^ +/, ""); print $1 }')"
    # Space-padded set of names oqsprovider offers, for an intersection test
    # (composite names are absent here, so they are skipped automatically).
    oalgs=" $(OPENSSL_CONF="$ocnf" "$OPENSSL_BIN" list -signature-algorithms 2>/dev/null \
        | awk '/@ *oqsprovider/ { gsub(/^ +/, ""); print $1 }' | tr '\n' ' ') "
    for alg in $halgs; do
        case "$oalgs" in
            *" $alg "*) sig_interop_one "$hcnf" "$ocnf" "$alg";;
        esac
    done
}

# ========================================================================
case "$COMMAND" in
    info)        cmd_info;;
    tls)         cmd_tls;;
    tls-compctx) cmd_tls_compctx;;
    sig-certs)   cmd_sig_certs;;
    sig-interop) cmd_sig_interop;;
    config)      gen_config >/dev/null; cat "$WORKDIR/openssl.cnf";;
    all)         cmd_info; cmd_tls;;
esac

case "$COMMAND" in tls|tls-compctx|sig-certs|sig-interop|all)
    hdr "Summary"
    echo "  passed: $pass   failed: $fail   skipped: $skip"
    echo
    echo "  Note: independent PQ/classic component selection is driven by the"
    echo "  generated cnf's alg1-propquery/alg2-propquery keys (use --use-config)."
    echo "  Signature keys are file-serializable (see 'sig-certs'); KEM key files"
    echo "  stay off by default (HYBRID_KEM_ENCODERS), so KEM round-trips remain"
    echo "  in-process only ('hybrid_test')."
    [ "$fail" -eq 0 ] || exit 1
    # CONTRIBUTING.md "Skips and notes in tests": a run that exercised nothing
    # is not a pass. Under ctest HYBRID_TEST_SKIP (test/prov_util.h) is set, so
    # an all-skipped run reports as skipped; standalone it just lists the skips.
    if [ "$pass" -eq 0 ]; then
        [ "$skip" -gt 0 ] || { echo "  FAIL: nothing exercised"; exit 1; }
        [ -z "${HYBRID_TEST_SKIP:-}" ] || exit "$HYBRID_TEST_SKIP"
    fi
esac
