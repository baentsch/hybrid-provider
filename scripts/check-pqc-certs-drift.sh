#!/usr/bin/env bash
#
# Copyright 2026 hybrid-provider contributors
# SPDX-License-Identifier: Apache-2.0
#
# Detect drift between this provider's composite OIDs (LAMPS, and the composite
# FrodoKEM prototype OIDs) and the IETF
# Hackathon PQC certificate corpus (github.com/IETF-Hackathon/pqc-certificates),
# the multi-vendor X.509/CMS interop set. Run weekly by
# .github/workflows/pqc-certs-interop.yml; also runnable locally.
#
# Five checks, each against the corpus's live `master`, plus a coverage report:
#   1. OUR OIDs      -- the composite-arc OIDs our encoder actually emits, taken
#                       from the generate mode of the unified corpus tool (a real
#                       SPKI/cert/KEMRI per algorithm, so no OID list is
#                       duplicated here and the provider's tables stay the single
#                       source).
#   2. OID TABLE     -- that set vs the corpus's canonical docs/oid_mapping.md, both
#                       ways: an arc OID the table lists that we do not emit, or one
#                       we emit that the table no longer lists (renumbering).
#   3. CORPUS READ   -- the unified corpus tool in --strict verify: every default
#                       peer's sig certs, KEM decaps vectors and CMS KEMRI blobs
#                       must be read by us; an unreachable peer FAILs, and so does
#                       a composite artifact whose embedded OID is not the one in
#                       its filename (test/pqc_corpus_common.py).
#   4. ROUND         -- a newer artifact round (certs rN / cms vN) than the one the
#                       scripts read is a prompt to evaluate a bump.
#   5. PEER LISTS    -- the tool's peers mode over every corpus producer: one that
#                       ships our OIDs in an artifact kind whose curated peer list
#                       leaves it out (and that PEERS_EXCLUDED does not name).
#   COVERAGE (informational, never drift) -- per peer and family, how many of our
#                       OIDs it ships and which it does not. A peer that ships an
#                       OID we do not serve already FAILs check 3. The reverse is
#                       the peer's own coverage gap, not drift.
#
# Exit status: 0 = in sync, 1 = drift (report on stdout), 2 = tooling error.
#
# Env (passed through to test/pqc_corpus_interop.py):
#   OPENSSL_BIN, OPENSSL_LIBPATH, MODULE_DIR   as for that tool
#   PQC_PROVIDERS  as for that tool, e.g. "default hybrid"
#   PQC_COMPONENT_PROVIDERS  as for that tool; must name oqsprovider (composite
#                  FrodoKEM's PQ half), e.g. "default oqsprovider" with
#                  oqsprovider in MODULE_DIR: loaded inside the hybrid provider
#                  only, so the application cannot fetch from it
#   ROUND (certs, default r5), VER (cms, default v3)
#   GH_TOKEN   optional; authenticates the one GitHub API call (round listing)
#   OID_MAPPING_SRC  local oid_mapping.md to use instead of fetching (testing)

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOL="pqc_corpus_interop.py"
CORPUS="IETF-Hackathon/pqc-certificates"
RAW="https://raw.githubusercontent.com/$CORPUS/master"
TREE_API="https://api.github.com/repos/$CORPUS/git/trees/master?recursive=1"
ROUND="${ROUND:-r5}"
VER="${VER:-v3}"
export ROUND VER
# The arcs we emit OIDs on (LAMPS composite, composite FrodoKEM prototype),
# single-sourced from the Python corpus module so the regexes live in exactly
# one place.
ARC="$(python3 -c "import sys; sys.path.insert(0, '$REPO_ROOT/test'); import pqc_corpus_common as c; print(c.OUR_ARCS)")" \
    || { echo "error: cannot read OUR_ARCS from test/pqc_corpus_common.py" >&2; exit 2; }
FRODO_ARC="$(python3 -c "import sys; sys.path.insert(0, '$REPO_ROOT/test'); import pqc_corpus_common as c; print(c.FRODO_ARC)")" \
    || { echo "error: cannot read FRODO_ARC from test/pqc_corpus_common.py" >&2; exit 2; }
# Check OUR implementations: if the default provider ever serves a composite, the
# cede-to-default lever would otherwise withdraw ours and we would test theirs.
export HYBRID_CEDE_TO_DEFAULT=0
[ -n "${OPENSSL_LIBPATH:-}" ] \
    && export LD_LIBRARY_PATH="$OPENSSL_LIBPATH${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
die() { echo "error: $*" >&2; exit 2; }
drift=0

# ---- 1. OIDs our encoder emits ------------------------------------------------
# One generate pass writes a real SPKI/cert/KEMRI per algorithm, so no OID list
# is duplicated here and the provider's tables stay the single source.  Our own
# artifacts failing self-verify is a regression, not drift -- but it makes every
# later check meaningless, so stop here.
if ! python3 "$REPO_ROOT/test/$TOOL" generate --outdir "$tmp/gen" \
        > "$tmp/gen.log" 2>&1; then
    cat "$tmp/gen.log" >&2
    die "$TOOL generate failed (provider not built/loadable, or self-verify broke)"
fi
# Split the emitted OIDs by kind from the artifact filenames: *_ta.der = sig,
# *_ss.bin = KEM; KEMRI blobs carry the composite-KEM OIDs, so cms = kem.
find "$tmp/gen" -name '*_ta.der' 2>/dev/null | grep -oE "$ARC" | sort -u > "$tmp/ours-sig"
find "$tmp/gen" -name '*_ss.bin' 2>/dev/null | grep -oE "$ARC" | sort -u > "$tmp/ours-kem"
cp "$tmp/ours-kem" "$tmp/ours-cms"
sort -u "$tmp/ours-sig" "$tmp/ours-kem" > "$tmp/ours"
[ -s "$tmp/ours" ] || die "provider emitted no composite-arc OIDs (built without HYBRID_COMPOSITE, or OpenSSL < 3.5?)"
grep -qE "^${FRODO_ARC}\$" "$tmp/ours" \
    || die "provider emitted no composite FrodoKEM OIDs: PQC_COMPONENT_PROVIDERS must name oqsprovider"

# ---- 2. vs the corpus OID table ----------------------------------------------
if [ -n "${OID_MAPPING_SRC:-}" ]; then
    cp "$OID_MAPPING_SRC" "$tmp/oid_mapping.md" || die "cannot read $OID_MAPPING_SRC"
else
    curl -fsSL "$RAW/docs/oid_mapping.md" -o "$tmp/oid_mapping.md" \
        || die "cannot fetch $RAW/docs/oid_mapping.md"
fi
# Table rows are "| name | oid | spec |"; take the OID column on our arc.
awk -F'|' -v arc="^${ARC}\$" '{ o=$3; gsub(/ /, "", o); if (o ~ arc) print o }' \
    "$tmp/oid_mapping.md" | sort -u > "$tmp/table"
[ -s "$tmp/table" ] || die "no composite-arc OIDs parsed from oid_mapping.md (format changed?)"
comm -23 "$tmp/table" "$tmp/ours" > "$tmp/missing"
comm -13 "$tmp/table" "$tmp/ours" > "$tmp/unlisted"

# ---- 3. read the corpus, strictly --------------------------------------------
# One --strict pass reads every default peer's sig certs, KEM decaps vectors and
# (on OpenSSL 3.6+) CMS KEMRI blobs.  Below 3.6 the CMS kind self-skips per-kind
# (sig + KEM still checked) rather than aborting the run.
export PQC_OID_REPORT="$tmp/peer-oids"   # "<family> <peer> <oid>" per shipped OID
: > "$PQC_OID_REPORT"
python3 "$REPO_ROOT/test/$TOOL" --strict verify > "$tmp/verify.log" 2>&1
verify_rc=$?
cat "$tmp/verify.log" >&2               # full log to the run, not the report

# ---- 4. newer artifact round -------------------------------------------------
auth=()
[ -n "${GH_TOKEN:-}" ] && auth=(-H "Authorization: Bearer $GH_TOKEN")
curl -fsSL "${auth[@]}" "$TREE_API" -o "$tmp/tree.json" \
    || die "cannot list $CORPUS (GitHub API)"
latest() { # $1 = artifact kind (certs|cms), $2 = round prefix (r|v)
    grep -oE "artifacts_$1_$2[0-9]+\.zip" "$tmp/tree.json" \
        | sed -E "s/.*_($2[0-9]+)\.zip/\1/" | sort -uV | tail -1
}
latest_certs="$(latest certs r)"; latest_cms="$(latest cms v)"
newer=""
[ -n "$latest_certs" ] && [ "$(printf '%s\n' "$ROUND" "$latest_certs" | sort -V | tail -1)" != "$ROUND" ] \
    && newer="${newer}  - certs: $latest_certs published (we read $ROUND)"$'\n'
[ -n "$latest_cms" ] && [ "$(printf '%s\n' "$VER" "$latest_cms" | sort -V | tail -1)" != "$VER" ] \
    && newer="${newer}  - cms: $latest_cms published (we read $VER)"$'\n'

# ---- 5. peer lists vs the corpus producers ------------------------------------
# Every providers/<name>/ with a zip of the rounds we read.
producers="$(grep -oE "providers/[^/\"]+/artifacts_(certs_$ROUND|cms_$VER)\.zip" "$tmp/tree.json" \
    | cut -d/ -f2 | sort -u | tr '\n' ' ')"
[ -n "$producers" ] || die "no producer zips found in the $CORPUS listing (layout changed?)"
python3 "$REPO_ROOT/test/$TOOL" --producers "$producers" peers > "$tmp/peers.log" 2>&1
peers_rc=$?
cat "$tmp/peers.log" >&2

# ---- report ------------------------------------------------------------------
echo "pqc-certificates drift check — $CORPUS@master (certs $ROUND, cms $VER)"
echo "openssl: $("${OPENSSL_BIN:-openssl}" version 2>/dev/null)"
echo "we emit $(wc -l < "$tmp/ours") composite-arc OIDs; oid_mapping.md lists $(wc -l < "$tmp/table")"
# Informational: the spec each table row cites (e.g. a draft becoming an RFC).
awk -F'|' -v arc="^${ARC}\$" '{ o=$3; gsub(/ /, "", o); s=$4; gsub(/^ +| +$/, "", s);
        if (o ~ arc) n[s]++ } END { for (s in n) printf "  cited: %s (%d OIDs)\n", s, n[s] }' \
    "$tmp/oid_mapping.md" | sort
echo

if [ -s "$tmp/missing" ]; then
    drift=1
    echo "## OIDs in oid_mapping.md that we do NOT emit (new combo, or renumbered):"
    sed 's/^/  - /' "$tmp/missing"; echo
fi
if [ -s "$tmp/unlisted" ]; then
    drift=1
    echo "## OIDs we emit that oid_mapping.md no longer lists (withdrawn or renumbered):"
    sed 's/^/  - /' "$tmp/unlisted"; echo
fi
if [ "$verify_rc" != 0 ]; then
    drift=1
    echo "## test/$TOOL --strict verify FAILED:"
    grep -E '^ *FAIL' "$tmp/verify.log" | sed -E 's/^ *FAIL +/  - /'
    echo
fi
if [ -n "$newer" ]; then
    drift=1
    echo "## Newer artifact round in the corpus:"
    printf '%s' "$newer"; echo
fi
if [ "$peers_rc" != 0 ]; then
    drift=1
    echo "## Peer lists out of date (add to the kind's list in test/$TOOL, or to PEERS_EXCLUDED with the reason):"
    grep -E '^ *FAIL' "$tmp/peers.log" | sed -E 's/^ *FAIL +/  - /'
    echo
fi

# Informational: peer artifacts the tool explains as peer non-conformance (a
# spec rule they break that we enforce). They do not set drift; a new one is
# added to docs/pqc-corpus-interop.md "Peer non-conformance".
if grep -qE '^ *NONCONF' "$tmp/verify.log"; then
    echo "## Peer non-conformance (informational, explained):"
    grep -E '^ *NONCONF' "$tmp/verify.log" | sed -E 's/^ *NONCONF +/  - /'
    echo
fi

# Informational: artifacts outside our OIDs that a loaded provider implements
# but fails (the tool's "N" lines). No fault is assigned; they do not set
# drift, and are listed so such a failure is never hidden among the not-served
# artifacts. A new one is triaged and its cause added to
# docs/pqc-corpus-interop.md "Failures outside our OIDs".
if grep -qE '^ *N  ' "$tmp/verify.log"; then
    echo "## Failed outside our OIDs, untriaged (informational; known causes: docs/pqc-corpus-interop.md):"
    grep -E '^ *N  ' "$tmp/verify.log" | sed -E 's/^ *N +/  - /'
    echo
fi

# Informational: each peer's coverage of our OIDs. It does not set drift. A
# shipped OID we do not serve is already a check-3 FAIL above.
echo "## Per-peer coverage of our OIDs (informational):"
for fam in sig kem cms; do
    for peer in $(awk -v f="$fam" '$1 == f { print $2 }' "$tmp/peer-oids" | sort -u); do
        awk -v f="$fam" -v p="$peer" '$1 == f && $2 == p { print $3 }' \
            "$tmp/peer-oids" | sort -u > "$tmp/theirs"
        have=$(comm -12 "$tmp/ours-$fam" "$tmp/theirs" | wc -l)
        gaps="$(comm -23 "$tmp/ours-$fam" "$tmp/theirs" | sed -E 's/.*\./\./' | tr '\n' ' ')"
        printf '  %-3s %-36s %2d/%d%s\n' "$fam" "$peer" "$have" \
            "$(wc -l < "$tmp/ours-$fam")" "${gaps:+   not shipped: ${gaps% }}"
    done
done
echo

if [ "$drift" -eq 0 ]; then
    echo "IN SYNC — OID table matches, every default peer read, no newer round, peer lists complete."
    exit 0
fi
echo "DRIFT DETECTED — see design.md \"Triaging a weekly failure (runbook)\"."
exit 1
