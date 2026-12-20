#!/bin/bash
# =============================================================================
# provider-speed.sh: openssl speed for one algorithm per provider; what it does
# and how to call it is in its -help, below.
# =============================================================================
set -u
. "$(dirname "$0")/hyp-env.sh"
hyp_help "$@" <<EOF && exit 0
provider-speed.sh ALG SETUP...
  openssl speed for ALG once per SETUP, one result line each:
    NAME         ALG from the provider NAME (default, wolfprov, mldsanative,
                 oqsprovider, hybrid, ...)
    hybrid:NAME  hybrid-provider's ALG, each component from NAME where NAME
                 has it; a line names the provider of each component
  ALG names: openssl list -kem-algorithms -signature-algorithms
  Composite signatures cannot be timed: openssl speed signs a fixed 32-byte
  input where they take their 64-byte prehash. SPEED_SECONDS (default 1):
  the time per operation.
Try:
  provider-speed.sh ML-DSA-65 default wolfprov mldsanative
  provider-speed.sh p256_mldsa44 hybrid hybrid:mldsanative
EOF

[ $# -ge 2 ] || { echo "usage: provider-speed.sh ALG SETUP...   (provider-speed.sh -help)" >&2; exit 1; }
ALG=$1; shift
mkdir -p "$HYP_STATE" || exit 1
export HYBRID_CEDE_TO_DEFAULT=0   # hybrid-provider serves X25519MLKEM768 etc. too

rc=0 header=
for setup in "$@"; do
    case "$setup" in
    hybrid:*)   # the shipped config, NAME added and preferred for every component
        name=${setup#hybrid:}
        cnf="${HYP_STATE}/speed-hybrid-${name}.cnf"
        sed -E "s/^(component-providers *=.*)\$/\1 ${name}/" "$HYBRID_CNF" >"$cnf"
        for n in 1 2 3 4; do echo "alg${n}-propquery = ?provider=${name}"; done >>"$cnf"
        args=(-propquery provider=hybrid) ;;
    *)          # the default provider plus NAME, no config
        cnf=/dev/null
        args=(-provider-path "$MODULES" -provider default -provider "$setup" -propquery "provider=$setup") ;;
    esac

    # A short run that logs which provider served each component.
    probe=$(OPENSSL_CONF="$cnf" HYBRID_LOG=ops "$OPENSSL" speed -testmode "${args[@]}" "$ALG" 2>&1)
    if grep -q 'prehash must be' <<<"$probe"; then
        echo "$ALG is a composite signature: openssl speed cannot time it" >&2
        exit 1
    fi
    out=$(OPENSSL_CONF="$cnf" "$OPENSSL" speed -seconds "${SPEED_SECONDS:-1}" "${args[@]}" "$ALG" 2>&1)
    line=$(grep -E "^ *${ALG} " <<<"$out")
    if [ -z "$line" ]; then
        printf '%-22s FAIL: %s\n' "$setup" "$(grep -i -m1 -E 'error|unknown' <<<"$out")"
        rc=1; continue
    fi
    [ -n "$header" ] || { printf '%-22s%s\n' setup "$(grep -m1 'keygens/s' <<<"$out")"; header=1; }
    printf '%-22s%s\n' "$setup" "$line"
    comps=$(sed -n "s/^hybrid: [a-z]* ${ALG}: //p" <<<"$probe" | head -1)
    [ -z "$comps" ] || printf '%-22s  components: %s\n' "" "$comps"
done
exit $rc
