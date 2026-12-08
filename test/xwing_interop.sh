#!/usr/bin/env bash
#
# xwing_interop.sh — X-Wing interop between this provider and another
# implementation, each behind test/xwing_peer.c's raw-bytes command line:
#
#     ./test/xwing_interop.sh <peer> [rounds]
#
# <peer> is the other implementation's xwing_peer build, e.g.
# build/xwing_peer_boringssl from test/setup_boringssl_interop.sh. Ours is
# $OURS (default build/xwing_peer, with OPENSSL_MODULES at the build dir).
#
# Every check runs both ways, on fresh random keys each round
# (draft-connolly-cfrg-xwing-kem-11):
#   I1. one seed sk gives the same pk in both (§5.2, §5.3)
#   I2. one pk and eseed give the same ct and ss in both (EncapsulateDerand)
#   I3. each side's random encapsulation decapsulates to the same ss on the
#       other side
# Then once, the peer-input cases:
#   V1. an encapsulation key failing the FIPS 203 §7.2 check (a coefficient
#       >= q): both MUST refuse to encapsulate (§4)
#   V2. a low-order X25519 ct_X (u = 0, u = 1) at decapsulation, and
#   V3. a low-order X25519 pk_X at derandomized encapsulation: the draft
#       allows a refusal (RFC 7748 §6.1's optional check) or a secret
#       (xwing-kem#28). Both refusing, or both giving the same secret, passes;
#       one of each is a NOTE (allowed, reported); two different secrets fail.
#
# The X25519 part is the last 32 bytes of pk and of ct (§5.1: pk = pk_M ||
# pk_X, ct = ct_M || ct_X), and pk_M starts with ByteEncode12 of its first
# coefficient: frozen by the draft, so spelled out here.
#
# A FAIL prints what reproduces it: the inputs (sk, eseed, the ciphertext of a
# random encapsulation; pk and the corrupted inputs follow from them) and each
# side's output. Replay a step with `xwing_peer pk|encap|decap` on those values.
#
# Exit: 0 all pass, 1 any interop failure, 2 setup error (a missing or broken
# peer), 77 our side serves no X-Wing (OpenSSL < 3.5).
set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PEER="${1:-}"
ROUNDS="${2:-10}"
OURS="${OURS:-$REPO/build/xwing_peer}"
export OPENSSL_MODULES="${OPENSSL_MODULES:-$(dirname "$OURS")}"

X_HEX=64                                   # X25519 part: 32 bytes, in hex
LOW_ORDER_U=(                              # little-endian u-coordinates
    "$(printf '%064d' 0)"                  # u = 0
    "01$(printf '%062d' 0)"                # u = 1
)

pass=0 fail=0 note=0

if [ -z "$PEER" ] || [ ! -x "$PEER" ] || [ ! -x "$OURS" ]; then
    echo "usage: $0 <peer xwing_peer binary> [rounds]   (OURS=$OURS)" >&2
    echo "ERROR: peer '${PEER}' or ours '$OURS' is not an executable" >&2
    exit 2
fi
A="$("$OURS" name)" B="$("$PEER" name)"

randhex() { od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'; }

# run <var> <peer> <args...>: stdout into <var>, the peer's exit status out.
# Status 2 is a broken tool or setup, never a result: the run stops with 2.
run() {
    local __v=$1 out rc
    shift
    out="$("$@")"
    rc=$?
    printf -v "$__v" '%s' "$out"
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
        echo "ERROR: $(basename "$1") $2: tool or setup error (status $rc)" >&2
        exit 2
    fi
    return "$rc"
}

ok() { pass=$((pass + 1)); }

# bad <what> [label=value ...]: a FAIL, then each value that reproduces it (a
# two-line output, ct then ss, is printed as "ct | ss").
bad() {
    local kv v
    echo "  FAIL: $1"
    shift
    for kv in "$@"; do
        v="${kv#*=}"
        echo "      ${kv%%=*}: ${v//$'\n'/ | }"
    done
    fail=$((fail + 1))
}

# Our side must serve X-Wing at all (the seed API needs OpenSSL 3.5+). Only a
# refusal means that; a setup error (provider not loadable) stops in run.
if ! run probe "$OURS" pk "$(randhex 32)"; then
    echo "SKIP: $A serves no X-Wing here (needs OpenSSL 3.5+)"
    exit 77
fi

echo "X-Wing interop: $A <-> $B, $ROUNDS rounds"
for ((r = 1; r <= ROUNDS; r++)); do
    sk="$(randhex 32)"
    run pa "$OURS" pk "$sk" && run pb "$PEER" pk "$sk" \
        && [ "$pa" = "$pb" ] && ok || bad "I1 round $r: pk differs for one sk" \
        sk="$sk" "$A pk=$pa" "$B pk=$pb"
    pk="$pa"

    es="$(randhex 64)"
    run ea "$OURS" encap "$pk" "$es" && run eb "$PEER" encap "$pk" "$es" \
        && [ "$ea" = "$eb" ] && ok || bad "I2 round $r: EncapsulateDerand differs" \
        sk="$sk" eseed="$es" "$A ct, ss=$ea" "$B ct, ss=$eb"

    for dir in "$A>$B" "$B>$A"; do
        if [ "$dir" = "$A>$B" ]; then enc=$OURS dec=$PEER; else enc=$PEER dec=$OURS; fi
        if run e "$enc" encap "$pk"; then
            ct="${e%%$'\n'*}" ss="${e#*$'\n'}"
            run d "$dec" decap "$sk" "$ct" && [ "$d" = "$ss" ] && ok \
                || bad "I3 round $r ($dir): decapsulation gives another secret" \
                       sk="$sk" ct="$ct" "encapsulated ss=$ss" "decapsulated ss=$d"
        else
            bad "I3 round $r ($dir): encapsulation refused" sk="$sk"
        fi
    done
done

# Peer-input cases, on one key pair and one genuine ciphertext.
sk="$(randhex 32)"
run pk "$OURS" pk "$sk" || bad "setup: pk" sk="$sk"
run e "$OURS" encap "$pk" || bad "setup: encap" sk="$sk"
ct="${e%%$'\n'*}"
es="$(randhex 64)"

# V1: coefficient 0 := 0xFFF (bytes 0..1 of pk_M), >= q = 3329.
b1=$(printf '%02x' $((0x${pk:2:2} | 0x0f)))
badpk="ff${b1}${pk:4}"
for p in "$OURS" "$PEER"; do
    run x "$p" encap "$badpk" "$es"
    [ $? -eq 1 ] && ok || bad "V1 $("$p" name): encapsulated to a key failing FIPS 203 §7.2" \
        sk="$sk" eseed="$es" "ct, ss=$x"
done

# compare <what> <out A> <rc A> <out B> <rc B> [label=value ...]  (V2/V3,
# allowed either way; run has already stopped on any status but 0 and 1). The
# labelled values reproduce the case if it fails.
compare() {
    local what=$1 oa=$2 ra=$3 ob=$4 rb=$5
    shift 5
    if [ "$ra" -eq 1 ] && [ "$rb" -eq 1 ]; then
        echo "  $what: both refuse"; ok
    elif [ "$ra" -eq 0 ] && [ "$rb" -eq 0 ]; then
        [ "$oa" = "$ob" ] && { echo "  $what: both give the same secret"; ok; } \
            || bad "$what: both give a secret, and they differ" "$@" \
                   "$A out=$oa" "$B out=$ob"
    else
        echo "  NOTE $what: $([ "$ra" -eq 0 ] && echo "$A" || echo "$B") gives a" \
             "secret, the other refuses (both allowed: xwing-kem#28)"
        note=$((note + 1))
    fi
}

for u in "${LOW_ORDER_U[@]}"; do
    name="u = $((16#${u:0:2}))"
    lowct="${ct:0:${#ct}-X_HEX}$u"
    run da "$OURS" decap "$sk" "$lowct"; ra=$?
    run db "$PEER" decap "$sk" "$lowct"; rb=$?
    compare "V2 ct_X $name" "$da" "$ra" "$db" "$rb" sk="$sk" ct="$ct"

    lowpk="${pk:0:${#pk}-X_HEX}$u"
    run ea "$OURS" encap "$lowpk" "$es"; ra=$?
    run eb "$PEER" encap "$lowpk" "$es"; rb=$?
    compare "V3 pk_X $name" "$ea" "$ra" "$eb" "$rb" sk="$sk" eseed="$es"
done

echo "Results: $pass passed, $fail failed, $note notes ($A <-> $B)"
[ "$fail" -eq 0 ]
