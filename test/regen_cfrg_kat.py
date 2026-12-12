#!/usr/bin/env python3
"""Regenerate test/cfrg_kat.txt from draft-irtf-cfrg-concrete-hybrid-kems.

The KAT file is vendored so cfrg_kat_test stays hermetic (no network at test
time), but it must not silently go stale: run this to refresh it from the
pinned draft revision (test/spec_pins.txt), after bumping the pin.

    python3 test/regen_cfrg_kat.py > test/cfrg_kat.txt

Source of truth: cfrg/draft-irtf-cfrg-concrete-hybrid-kems test-vectors.json
(hex already), the vectors of the draft's Appendix B. All three instances are
vendored, MLKEM768-X25519 (X-Wing) included, and EVERY field of each vector, so
none can silently go unchecked: a field or instance this script does not know
stops it, as does one missing.

    seed                  the 32-byte decapsulation key the key pair derives from
    randomness            the encapsulation randomness (eseed): ML-KEM's 32
                          bytes, then the group's Nseed bytes
    encapsulation_key     ek_PQ || ek_T
    decapsulation_key     the decapsulation key (the seed itself)
    decapsulation_key_pq  the ML-KEM seed d || z the seed expands to
    decapsulation_key_t   the group's private key: the X25519 scalar, or the
                          P-256/P-384 scalar as a big-endian integer
    ciphertext            ct_PQ || ct_T
    shared_secret         the 32-byte shared secret

scripts/check-spec-drift.py (.github/workflows/spec-drift.yml) re-runs this and
fails if the vendored copy differs from its output.
"""
import json
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import spec_pins  # noqa: E402

# Upstream source of truth: the draft's repository, at the git tag of the pinned
# revision (the draft name plus revision, as test/spec_pins.txt records it).
REPO = "cfrg/draft-irtf-cfrg-concrete-hybrid-kems"  # GitHub owner/name
TAG = spec_pins.tag("draft-irtf-cfrg-concrete-hybrid-kems")
VECTORS_PATH = "test-vectors.json"                  # path within the repo
URL = "https://raw.githubusercontent.com/%s/%s/%s" % (REPO, TAG, VECTORS_PATH)

# The draft's instance keys, in the order they are vendored.
INSTANCES = ("mlkem768_p256", "mlkem768_x25519", "mlkem1024_p384")
FIELDS = ("seed", "randomness", "encapsulation_key", "decapsulation_key",
          "decapsulation_key_pq", "decapsulation_key_t", "ciphertext",
          "shared_secret")


def main():
    with urllib.request.urlopen(URL) as f:      # nosec: pinned, read-only
        data = json.load(f)
    unknown = sorted(set(data) - set(INSTANCES))
    missing = [i for i in INSTANCES if i not in data]
    if unknown or missing:
        sys.exit("instances: unknown %s, missing %s (update INSTANCES and the "
                 "test)" % (unknown, missing))
    lines = [
        "# CFRG concrete hybrid KEM KAT vectors (Appendix B)",
        "# source: %s  %s  %s" % (REPO, TAG, VECTORS_PATH),
        "# regenerate: python3 test/regen_cfrg_kat.py > test/cfrg_kat.txt",
        "# format: <instance> " + " ".join("<%s>" % k for k in FIELDS),
        "#   the key derived from seed has encapsulation_key; encapsulating to",
        "#   it with randomness gives (ciphertext, shared_secret); decapsulating",
        "#   ciphertext gives shared_secret.",
    ]
    for inst in INSTANCES:
        for t in data[inst]:
            missing = [k for k in FIELDS if k not in t]
            if missing:
                sys.exit("%s vector missing fields: %s"
                         % (inst, ", ".join(missing)))
            unknown = sorted(set(t) - set(FIELDS))
            if unknown:
                sys.exit("unvendored fields (add them to FIELDS and the "
                         "test): %s" % ", ".join(unknown))
            lines.append(" ".join([inst] + [t[k] for k in FIELDS]))
    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
