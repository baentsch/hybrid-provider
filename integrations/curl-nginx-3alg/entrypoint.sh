#!/bin/bash
# =============================================================================
# Container entrypoint for the hybrid-provider downstream demo.
#
#   server    (default) start nginx offering EVERY hybrid group the hybrid
#             provider serves in this image, in the foreground, until the
#             container stops. Validate it with connect.sh.
#             Also starts a second nginx on HYP_OQS_PORT (default 4434) under
#             the stock cnf, where oqsprovider serves its OWN hybrids, for
#             interop.sh. HYP_OQS_PORT=0 disables it.
#   selftest  start the server in the background, run connect.sh against it,
#             exit with connect.sh's result (one-shot, for CI).
#   interop   start both servers in the background, run interop.sh (every
#             shared group, every client/server stack pairing), exit with its
#             result (one-shot).
#   speed     run speed.sh: openssl speed per provider setup (no servers; the
#             perf image only).
#   <cmd>     run any other command unchanged (noconf.sh, bash, ...).
# =============================================================================
set -u
# Component steering defaults to max (every group; see hyp-env.sh). selftest is
# the three-provider provenance proof, so it defaults to strict instead.
[ "${1:-server}" = selftest ] && export HYP_STEERING="${HYP_STEERING:-strict}"
. "$(dirname "$0")/hyp-env.sh"
hyp_help "$@" <<EOF && exit 0
entrypoint.sh [server|selftest|interop|speed|COMMAND...]
  The image's entrypoint; what docker run IMAGE [ARG...] runs.
  server    (default) both servers: hybrid-provider on port ${HYP_PORT},
            oqsprovider on port ${HYP_OQS_PORT}
  selftest  the hybrid-provider server plus connect.sh; exits with its result
  interop   both servers plus interop.sh; exits with its result
  speed     speed.sh (perf image)
  COMMAND   run as given: bash, noconf.sh, ...
  HYP_STEERING sets where the components come from: max (default), wolfprov,
  cede, strict, softokn (USAGE.md, "Environment variables"). HYP_VERBOSE=1
  lists the groups and the config change at start.
Try (from the host):
  docker run --rm hyp-3alg selftest
  docker run --rm -e HYP_STEERING=wolfprov hyp-3alg interop
In a shell in a container without servers, start them in the background:
  entrypoint.sh server >/tmp/hyp-server.log 2>&1 &
EOF

hr() { printf '\n========== %s ==========\n' "$1"; }
# The start lists the groups and the config change only with HYP_VERBOSE=1.
verbose() { [ "${HYP_VERBOSE:-0}" != 0 ]; }

prepare_server() {
    local groups

    hyp_prepare_cnf || return 1
    export OPENSSL_CONF="$ACTIVE_CNF"

    if verbose; then
        hr "component steering: HYP_STEERING=${HYP_STEERING} (active openssl.cnf)"
        grep -E '^(component-providers|alg[0-9]+-propquery)' "$ACTIVE_CNF" | sed 's/^/    /'
        hr "config-only change: diff stock vs active hybrid openssl.cnf"
        diff -u "$STOCK_CNF" "$ACTIVE_CNF" | sed 's/^/    /'
    fi

    if [ -n "${HYP_SERVER_GROUPS:-}" ]; then
        groups=$(echo "$HYP_SERVER_GROUPS" | tr ': ' '\n\n' | grep -v '^$')
    else
        groups=$(hyp_hybrid_groups)
    fi
    if [ -z "$groups" ]; then
        echo "FAIL: the hybrid provider serves no TLS groups under $ACTIVE_CNF" >&2
        echo "      (check: openssl list -providers must list hybrid)" >&2
        return 1
    fi
    echo "$groups" >"$GROUPS_FILE"

    # Mark the names the stock cnf (no plugin) also offers, e.g. oqsprovider's
    # own hybrids: here they are served by the hybrid provider instead.
    OPENSSL_CONF="$STOCK_CNF" "$OPENSSL" list -tls-groups 2>/dev/null | tr ':' '\n' \
        >"${HYP_STATE}/stock-groups"
    if verbose; then
        hr "hybrid groups offered ($(wc -l <"$GROUPS_FILE")); * = name also offered by the stock cnf"
        while read -r g; do
            grep -qxF "$g" "${HYP_STATE}/stock-groups" && echo "    * $g" || echo "      $g"
        done <"$GROUPS_FILE"
    fi

    # The template is a valid single-group config; offer the full list here.
    sed -e "s|^\( *ssl_ecdh_curve \).*;|\1$(paste -sd: "$GROUPS_FILE");|" \
        -e "s|^\( *listen \+\)[0-9]\+|\1${HYP_PORT}|" \
        "$NGINX_TEMPLATE" >"$NGINX_CONF"
    "$NGINX" -p "$NGINX_PREFIX" -c "$NGINX_CONF" -t -q || return 1
}

# Second server: same nginx, same certificate, but the STOCK cnf (default +
# oqsprovider, no hybrid provider), offering the groups both stacks serve.
prepare_oqs_server() {
    [ "${HYP_OQS_PORT}" != 0 ] || return 0
    hyp_shared_groups >"$OQS_GROUPS_FILE"
    if [ ! -s "$OQS_GROUPS_FILE" ]; then
        echo "NOTE: no group is served by both stacks; not starting the oqsprovider server" >&2
        HYP_OQS_PORT=0
        return 0
    fi
    if verbose; then
        hr "interop server: oqsprovider's own hybrids on port ${HYP_OQS_PORT} ($(wc -l <"$OQS_GROUPS_FILE") groups also served by the hybrid provider)"
        sed 's/^/      /' "$OQS_GROUPS_FILE"
    fi
    sed -e "s|^\( *ssl_ecdh_curve \).*;|\1$(paste -sd: "$OQS_GROUPS_FILE");|" \
        -e "s|^\( *listen \+\)[0-9]\+|\1${HYP_OQS_PORT}|" \
        -e "s|logs/nginx\.pid|logs/nginx-oqs.pid|" \
        -e "s|${KEM_LOG}|${OQS_KEM_LOG}|" \
        "$NGINX_TEMPLATE" >"$OQS_NGINX_CONF"
    OPENSSL_CONF="$STOCK_CNF" "$NGINX" -p "$NGINX_PREFIX" -c "$OQS_NGINX_CONF" -t -q || return 1
}

# Printed once the hybrid server listens: what runs, how to use it, how to stop.
ready() {
    local id
    id=$(hostname)
    hr "READY"
    echo "port ${HYP_PORT}: hybrid-provider, $(wc -l <"$GROUPS_FILE") hybrid groups (HYP_STEERING=${HYP_STEERING})"
    [ "${HYP_OQS_PORT}" = 0 ] ||
        echo "port ${HYP_OQS_PORT}: oqsprovider, its own $(wc -l <"$OQS_GROUPS_FILE") of them, for the interop check"
    echo "Next, in another terminal:"
    echo "  docker exec -it ${id} bash        (then: demo-help)"
    echo "or make a first handshake right away:"
    echo "  docker exec ${id} connect.sh $(head -n 1 "$GROUPS_FILE")"
    echo "Stop: Ctrl-C, or: docker stop ${id}"
    echo "Waiting for connections; each TLS handshake on port ${HYP_PORT} is logged below."
}

start_oqs_server() {   # background; quiet on stdout, stderr to OQS_SERVER_LOG
    [ "${HYP_OQS_PORT}" != 0 ] || return 0
    : >"$OQS_SERVER_LOG"
    OPENSSL_CONF="$STOCK_CNF" "$NGINX" -p "$NGINX_PREFIX" -c "$OQS_NGINX_CONF" \
        >/dev/null 2>>"$OQS_SERVER_LOG" &
}

# The hybrid provider logs, per operation, the provider that actually served
# each component (HYBRID_LOG=ops); connect.sh reads the server's lines from
# SERVER_LOG, a copy of nginx's stderr.
export HYBRID_LOG="${HYBRID_LOG:-ops}"

case "${1:-server}" in
server)
    prepare_server || exit 1
    prepare_oqs_server || exit 1
    start_oqs_server
    : >"$SERVER_LOG"
    "$NGINX" -p "$NGINX_PREFIX" -c "$NGINX_CONF" 2> >(tee -a "$SERVER_LOG" >&2) &
    nginx_pid=$!
    # This shell stays PID 1: it passes Ctrl-C and docker stop on to nginx.
    trap 'kill -TERM "$nginx_pid" 2>/dev/null' INT TERM
    for i in $(seq 1 150); do hyp_listening "$HYP_PORT" && break; sleep 0.2; done
    ready
    while kill -0 "$nginx_pid" 2>/dev/null; do wait "$nginx_pid"; done
    ;;
selftest)
    prepare_server || exit 1
    "$NGINX" -p "$NGINX_PREFIX" -c "$NGINX_CONF" >/dev/null 2>"$SERVER_LOG" &
    NGINX_PID=$!
    hyp_wait_port 127.0.0.1 "$HYP_PORT" || { echo "FAIL: nginx did not come up" >&2; exit 1; }
    shift
    "$(dirname "$0")/connect.sh" "$@"
    RC=$?
    kill "$NGINX_PID" 2>/dev/null
    exit "$RC"
    ;;
interop)
    prepare_server || exit 1
    prepare_oqs_server || exit 1
    [ "${HYP_OQS_PORT}" != 0 ] || { echo "FAIL: interop needs the oqsprovider server (HYP_OQS_PORT)" >&2; exit 1; }
    : >"$SERVER_LOG"
    "$NGINX" -p "$NGINX_PREFIX" -c "$NGINX_CONF" >/dev/null 2>"$SERVER_LOG" &
    NGINX_PID=$!
    start_oqs_server
    OQS_PID=$!
    hyp_wait_port 127.0.0.1 "$HYP_PORT"     || { echo "FAIL: hybrid-provider nginx did not come up" >&2; exit 1; }
    hyp_wait_port 127.0.0.1 "$HYP_OQS_PORT" || { echo "FAIL: oqsprovider nginx did not come up" >&2; exit 1; }
    shift
    "$(dirname "$0")/interop.sh" "$@"
    RC=$?
    kill "$NGINX_PID" "$OQS_PID" 2>/dev/null
    exit "$RC"
    ;;
speed)
    shift
    [ -x "$(dirname "$0")/speed.sh" ] || {
        echo "speed runs in the perf image: docker build --target perf -t hyp-3alg-perf ... (USAGE.md, Measuring speed)" >&2
        exit 1
    }
    exec "$(dirname "$0")/speed.sh" "$@"
    ;;
*)
    # A shell given no input (docker run without -i: stdin is /dev/null)
    # would exit at once, silently.
    if [ $# -eq 1 ] && [ ! -t 0 ] && [ -c /dev/stdin ]; then
        case "$1" in bash|sh|ash)
            echo "$1 needs a terminal; add -it: docker run --rm -it <image> $1" >&2
            exit 1 ;;
        esac
    fi
    exec "$@"
    ;;
esac
