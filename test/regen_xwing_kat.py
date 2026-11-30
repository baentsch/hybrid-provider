#!/usr/bin/env python3
"""Regenerate test/xwing_kat.txt from the X-Wing draft's own reference vectors.

The KAT file is vendored so xwing_kat_test stays hermetic (no network at test
time), but it must not silently go stale: run this to refresh it from the pinned
draft revision, and bump TAG when moving to a newer draft. The vectors are
version-sensitive — the combiner label and the ML-KEM-768 finalisation shifted
across early revisions — so they only compare at a matched draft version.

    python3 test/regen_xwing_kat.py > test/xwing_kat.txt
    python3 test/regen_xwing_kat.py x509 > test/xwing_x509.pem

Source of truth: dconnolly/draft-connolly-cfrg-xwing-kem spec/test-vectors.json
(hex already). EVERY field is vendored, so none can silently go unchecked: a
field this script does not know stops it, as does one missing.

    sk     the 32-byte X-Wing decapsulation (private) key
    pk     the 1216-byte encapsulation (public) key
    ct     the 1120-byte ciphertext
    ss     the expected 32-byte shared secret
    seed   the 32-byte GenerateKeyPairDerand input that gave (sk, pk)
    eseed  the 64-byte EncapsulateDerand input that gave (ct, ss) under pk

The scheduled coherence check (.github/workflows/xwing-kat-drift.yml via
scripts/check-xwing-kat-drift.sh) re-runs this against the pinned tag and flags
any drift between upstream and the vendored copy.

"""
import json
import sys
import urllib.request

# Upstream source of truth. These three lines are the ONLY place the upstream
# identity lives; scripts/check-xwing-kat-drift.sh reads REPO and TAG back out of
# this file (never hardcoding them), and everything else (URL, the vendored file
# header, the git ref for tag listing) is derived from them. Bump TAG (and, if the
# repo ever moves, REPO) to track a new draft revision.
REPO = "dconnolly/draft-connolly-cfrg-xwing-kem"   # GitHub owner/name
TAG = "draft-connolly-cfrg-xwing-kem-11"           # pinned draft tag
VECTORS_PATH = "spec/test-vectors.json"            # path within the repo
URL = "https://raw.githubusercontent.com/%s/%s/%s" % (REPO, TAG, VECTORS_PATH)
# The draft's X.509 example (appendix "Example of use in X.509": the key pair of
# the decapsulation key 00 01 .. 1f), vendored verbatim by the x509 mode.
X509_PATHS = ("x509/xwing.priv", "x509/xwing.pub")

# Column order: the first four are what decapsulation needs (and what
# regen_xwing_kat_keys.py reads sk from); the derandomization inputs follow.
FIELDS = ("sk", "pk", "ct", "ss", "seed", "eseed")


def x509():
    out = ["# X-Wing X.509 example keys, verbatim from %s %s:" % (REPO, TAG),
           "#   %s (PKCS#8 of the decapsulation key 00 01 .. 1f), then %s (its"
           % X509_PATHS,
           "#   SPKI). regenerate: python3 test/regen_xwing_kat.py x509 > "
           "test/xwing_x509.pem"]
    for path in X509_PATHS:
        url = "https://raw.githubusercontent.com/%s/%s/%s" % (REPO, TAG, path)
        with urllib.request.urlopen(url) as f:  # nosec: pinned, read-only
            out.append(f.read().decode("ascii").strip())
    sys.stdout.write("\n".join(out) + "\n")


def main():
    if sys.argv[1:] == ["x509"]:
        return x509()
    with urllib.request.urlopen(URL) as f:      # nosec: pinned, read-only
        data = json.load(f)
    lines = [
        "# X-Wing KEM KAT vectors (reconstruct-from-seed decapsulation oracle)",
        "# source: %s  %s  %s" % (REPO, TAG, VECTORS_PATH),
        "# regenerate: python3 test/regen_xwing_kat.py > test/xwing_kat.txt",
        "# format: <sk_hex> <pk_hex> <ct_hex> <ss_hex> <seed_hex> <eseed_hex>",
        "#   decapsulate(ct) under the key expanded from sk must yield ss;",
        "#   keygen from seed gives (sk, pk); encapsulating to pk with eseed",
        "#   gives (ct, ss).",
    ]
    for t in data:
        missing = [k for k in FIELDS if k not in t]
        if missing:
            sys.exit("vector missing fields: %s" % ", ".join(missing))
        unknown = sorted(set(t) - set(FIELDS))
        if unknown:
            sys.exit("unvendored fields (add them to FIELDS and the test): %s"
                     % ", ".join(unknown))
        lines.append(" ".join(t[k] for k in FIELDS))
    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
