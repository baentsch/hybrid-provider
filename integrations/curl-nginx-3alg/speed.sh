#!/bin/bash
# =============================================================================
# speed.sh: the perf image's front end to hybrid_speed.py (test/hybrid_speed.py
# in the repository): `openssl speed` per provider setup, with the demo's
# OpenSSL, its provider modules and the shipped config's component providers.
# It adds one kind of setup:
#
#   -s @MODE   a HYP_STEERING config as is: max, wolfprov, cede, strict
#              (not softokn: openssl speed generates keys in a loop, and
#              pkcs11-provider keeps each generated key pair on the token)
#
# Everything else: speed.sh -help.
# =============================================================================
set -u
. "$(dirname "$0")/hyp-env.sh"
if hyp_help "$@" <<EOF
speed.sh ALG... [-s SETUP]...   (perf image)
  openssl speed per provider setup, with ratios between the setups and a
  check that the intended providers ran each part. SETUP: a provider, or
  hybrid:C1,C2[,C3] (hybrid-provider, component i from Ci), or @MODE (a
  HYP_STEERING config). hybrid_speed.py's full option list follows.
Try:
  speed.sh X25519MLKEM768 -s default -s hybrid -s hybrid:wolfprov,wolfprov

EOF
then
    set -- --help
fi

# The @MODE configs, prepared as the servers' would be, for hybrid_speed.py's
# @NAME (NAME.cnf in SPEED_CNF_DIR).
MODES="${HYP_STATE}/speed-modes"
prev=
for a in "$@"; do
    case "$prev:$a" in
    -s:@softokn|--setup:@softokn)
        echo "speed.sh: @softokn is not available here (generated keys stay on the token)" >&2; exit 1 ;;
    -s:@*|--setup:@*)
        mkdir -p "$MODES" || exit 1
        ( export HYP_STATE="${MODES}/${a#@}" HYP_STEERING="${a#@}"
          . "$(dirname "$0")/hyp-env.sh" && hyp_prepare_cnf >&2 && cp "$ACTIVE_CNF" "${MODES}/${a#@}.cnf" ) || exit 1 ;;
    esac
    prev="$a"
done

# Python runs on Alpine's own libraries, without the demo's OPENSSL_CONF and
# library path (Alpine's libcrypto cannot load the demo's modules);
# hybrid_speed.py sets both for each openssl run.
HYB_MODULE=$(sed -n 's/^module *= *//p' "$HYBRID_CNF" | head -1)
OPENSSL_BIN="$OPENSSL" OPENSSL_LIBPATH="$(dirname "$MODULES")" \
MODULE_DIR="$MODULES" SOEXT="${HYB_MODULE##*.}" \
COMPONENT_PROVIDERS="$(sed -n 's/^component-providers *= *//p' "$HYBRID_CNF")" \
SPEED_CNF_DIR="$MODES" SPEED_LABEL="$(paste -sd' ' "${INSTALLDIR}/demo/upstream.txt" 2>/dev/null)" \
    exec env -u OPENSSL_CONF -u LD_LIBRARY_PATH "$(dirname "$0")/hybrid_speed.py" "$@"
