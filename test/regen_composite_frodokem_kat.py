#!/usr/bin/env python3
"""Regenerate test/composite_frodokem_kat.txt from the composite FrodoKEM
reference vectors.

The KAT file is vendored so the tests stay hermetic (no network at test time).
Run this to refresh it after bumping the draft pin (test/spec_pins.txt) and
VECTORS_COMMIT below:

    python3 test/regen_composite_frodokem_kat.py > test/composite_frodokem_kat.txt

Source: the test vectors draft-song-lamps-pq-composite-frodokem cites
([TestVectors]), ligefeiBouncycastle/composite-frodokem-drafts, at a pinned
commit (the draft's own repository has none):
  * vectors/testvectors.json, in the layout of the test-vector appendix of
    draft-ietf-lamps-pq-composite-kem: the global `cacert` and, per test, `ek`,
    `x5c`, `dk`, `dk_pkcs8`, `c` and `k`, plus `dk_pkcs8_v2` (`dk` in a
    version 2 OneAsymmetricKey carrying `ek`); base64 there, hex here.
    composite_kem_kat_test checks every one of them.
  * vectors/combiner-intermediates.txt: the combiner inputs and output of each
    test case. composite_kem_test recomputes each `ss` and checks each `Label`
    against our table.

The vectors' README must name the pinned draft revision, so a pin bump without
new vectors fails here. EVERY field is vendored, as in
regen_composite_kem_kat.py, whose checks this reuses.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import spec_pins  # noqa: E402
from regen_composite_kem_kat import fetch, vector_lines  # noqa: E402

DRAFT = "draft-song-lamps-pq-composite-frodokem"
TAG = spec_pins.tag(DRAFT)
VECTORS_COMMIT = "1eb50e36477e7d01d7344f2b6cb734e2adcb0062"
BASE = ("https://raw.githubusercontent.com/ligefeiBouncycastle/"
        "composite-frodokem-drafts/" + VECTORS_COMMIT + "/vectors/")

# Per-test fields, in the column order composite_kem_kat_test indexes: the
# composite ML-KEM KAT's, then dk_pkcs8_v2, which only these vectors carry.
FIELDS = ("ek", "dk", "dk_pkcs8", "x5c", "c", "k", "dk_pkcs8_v2")

# Combiner inputs and output, in the order composite_kem_test indexes ("pqSS"
# is the column composite ML-KEM calls "mlkemSS"), with the field names of
# combiner-intermediates.txt.
COMBINER = (("pqSS", "frodo_ss"), ("tradSS", "trad_ss"),
            ("tradCT", "trad_ct"), ("tradPK", "trad_pk"),
            ("Label", "Label"), ("ss", "ss"))

# testvectors.json tcId -> the algorithm name this provider registers
# (composite_kem_prov.h, prototype tier): the hand-maintained join, so a
# renamed tcId fails loudly.
NAMES = {
    "id-FrodoKEM976-SHAKE-RSA3072-SHA3-256": "frodo976shake_rsa3072",
    "id-FrodoKEM976-SHAKE-X25519-SHA3-256": "frodo976shake_x25519",
    "id-FrodoKEM1344-SHAKE-RSA4096-SHA3-256": "frodo1344shake_rsa4096",
    "id-FrodoKEM1344-SHAKE-X448-SHA3-256": "frodo1344shake_x448",
    "id-FrodoKEM976-AES-RSA3072-SHA3-256": "frodo976aes_rsa3072",
    "id-FrodoKEM976-AES-X25519-SHA3-256": "frodo976aes_x25519",
    "id-FrodoKEM1344-AES-RSA4096-SHA3-256": "frodo1344aes_rsa4096",
    "id-FrodoKEM1344-AES-X448-SHA3-256": "frodo1344aes_x448",
}


def combiner_lines(text):
    """One "combiner" line per "# <tcId> (...)" section. A field is a
    "<name> (...)" line followed by indented hex lines; other lines (the
    input length, prose) end it."""
    lines, sect, key = [], None, None

    def close():
        if sect is None:
            return
        tcid, fields = sect
        absent = {f for _, f in COMBINER} - set(fields)
        if absent:
            sys.exit("%s: combiner fields missing: %s"
                     % (tcid, ", ".join(sorted(absent))))
        name = NAMES.get(tcid)
        if name is None:
            sys.exit("combiner example for unknown tcId %s" % tcid)
        lines.append(" ".join(["combiner", name]
                              + [fields[f] for _, f in COMBINER]))

    for line in text.splitlines():
        h = re.match(r"# (id-\S+) ", line)
        f = re.match(r"(frodo_ss|trad_ss|trad_ct|trad_pk|Label|ss)\b", line)
        if h is not None:
            close()
            sect, key = (h.group(1), {}), None
        elif sect is not None and f is not None:
            key = f.group(1)
            if key in sect[1]:
                sys.exit("%s: field '%s' given twice" % (sect[0], key))
            sect[1][key] = ""
        elif (key is not None and line.startswith("  ")
              and re.fullmatch(r"[0-9a-f]+", line.strip())):
            sect[1][key] += line.strip()
        else:
            key = None
    close()
    if sorted(l.split()[1] for l in lines) != sorted(NAMES.values()):
        sys.exit("combiner examples do not cover exactly the eight tests")
    return lines


def main():
    rev = TAG.rsplit("-", 1)[1]
    if ("These vectors are for the -%s drafts" % rev) not in fetch(BASE + "README.md"):
        sys.exit("vectors at %s are not for %s" % (VECTORS_COMMIT, TAG))
    body = vector_lines(json.loads(fetch(BASE + "testvectors.json")),
                        names=NAMES, not_ours=set(), fields=FIELDS)
    body += combiner_lines(fetch(BASE + "combiner-intermediates.txt"))
    head = [
        "# Composite FrodoKEM KAT vectors for " + DRAFT,
        "# draft: %s" % TAG,
        "# source: ligefeiBouncycastle/composite-frodokem-drafts %s"
        " vectors/testvectors.json and vectors/combiner-intermediates.txt"
        % VECTORS_COMMIT,
        "# regenerate: python3 test/regen_composite_frodokem_kat.py"
        " > test/composite_frodokem_kat.txt",
        "#! columns: " + " ".join(("name",) + FIELDS),
        "#! combiner: " + " ".join(["name"] + [c for c, _ in COMBINER]),
    ]
    sys.stdout.write("\n".join(head + body) + "\n")


if __name__ == "__main__":
    main()
