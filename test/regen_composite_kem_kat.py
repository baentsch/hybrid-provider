#!/usr/bin/env python3
"""Regenerate test/composite_kem_kat.txt from the draft's own reference vectors.

The KAT file is vendored so the tests stay hermetic (no network at test time),
but it must not silently go stale: run this to refresh it from the pinned draft
revision (test/spec_pins.txt), after bumping the pin.

    python3 test/regen_composite_kem_kat.py [draft-tag] > test/composite_kem_kat.txt

Another revision may be passed as the first argument (the draft name and
revision, as the git tag reads) to try a newer draft before bumping the pin;
it defaults to the pinned one. The chosen tag is
recorded in the output as a "# draft:" header so the KAT consumers can report
the provenance rather than hard-coding it.

Sources, both at the tag (lamps-wg/draft-composite-kem):
  * src/testvectors.json (Appendix "Test Vectors"): the global `cacert` and, per
    test, `ek`, `x5c`, `dk`, `dk_pkcs8`, `c` and `k`; base64 there, hex here.
    composite_kem_kat_test checks every one of them.
  * the worked combiner examples (Appendix "Combiner Function Examples"): the
    src/kemCombiner_*.md files the draft text includes, and only those (the
    directory also holds stale examples no revision includes any more).
    composite_kem_test recomputes each `ss` and checks each `Label` against our
    table.

EVERY field is vendored, so none can silently go unchecked: an unknown field,
an unknown test id or an unknown combiner input stops the script. The two plain
ML-KEM vectors are the default provider's algorithms, not ours, and are the one
deliberate exclusion (NOT_OURS).
"""
import base64
import json
import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import spec_pins  # noqa: E402

DEFAULT_TAG = spec_pins.tag("draft-ietf-lamps-pq-composite-kem")
TAG = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_TAG
BASE = "https://raw.githubusercontent.com/lamps-wg/draft-composite-kem/" + TAG
DRAFT = BASE + "/draft-ietf-lamps-pq-composite-kem.md"
VECTORS = BASE + "/src/testvectors.json"

# Per-test fields, in the column order composite_kem_kat_test indexes. The list
# is explicit, not derived from the JSON: each field needs a test. main() refuses
# a source field not listed here and a listed field the source lacks; the
# emitted "#! columns:" header is checked by the test against its own layout.
FIELDS = ("ek", "dk", "dk_pkcs8", "x5c", "c", "k")
TOP_LEVEL = ("cacert", "tests")

# Combiner example inputs and output, in the column order composite_kem_test
# indexes ("#! combiner:" header). "Combined KDF Input" is checked here, equal
# to the concatenation of the inputs, and not vendored: the test recomputes it.
COMBINER = ("mlkemSS", "tradSS", "tradCT", "tradPK", "Label", "ss")
COMBINED = "Combined KDF Input"

# testvectors.json tcId -> the algorithm name this provider registers.
# The left side (the draft's tcId) comes from testvectors.json; the right side is
# THIS provider's own registered algorithm name, which the JSON cannot know — so
# this map is the hand-maintained join between the draft's identifiers and our
# registration table (composite_kem_prov.h). Kept explicit so a draft renaming a
# tcId fails loudly rather than silently dropping a row.
# Full standardized matrix (12 combos, OIDs .55 .. .66).
NAMES = {
    "id-MLKEM768-RSA2048-SHA3-256": "mlkem768_rsa2048",
    "id-MLKEM768-RSA3072-SHA3-256": "mlkem768_rsa3072",
    "id-MLKEM768-RSA4096-SHA3-256": "mlkem768_rsa4096",
    "id-MLKEM768-X25519-SHA3-256": "mlkem768_x25519",
    "id-MLKEM768-ECDH-P256-SHA3-256": "mlkem768_p256",
    "id-MLKEM768-ECDH-P384-SHA3-256": "mlkem768_p384",
    "id-MLKEM768-ECDH-brainpoolP256r1-SHA3-256": "mlkem768_bp256",
    "id-MLKEM1024-RSA3072-SHA3-256": "mlkem1024_rsa3072",
    "id-MLKEM1024-ECDH-P384-SHA3-256": "mlkem1024_p384",
    "id-MLKEM1024-ECDH-brainpoolP384r1-SHA3-256": "mlkem1024_bp384",
    "id-MLKEM1024-X448-SHA3-256": "mlkem1024_x448",
    "id-MLKEM1024-ECDH-P521-SHA3-256": "mlkem1024_p521",
}
# Plain ML-KEM vectors ("for debugging", says the draft): not composite, not ours.
NOT_OURS = {"id-alg-ml-kem-768", "id-alg-ml-kem-1024"}


def fetch(url):
    with urllib.request.urlopen(url) as f:      # nosec: pinned, read-only
        return f.read().decode()


def hexof(b64):
    return base64.b64decode(b64).hex()


def vector_lines(data, names=NAMES, not_ours=NOT_OURS, fields=FIELDS):
    """The cacert line and one line per test of a testvectors.json in the
    layout of the draft's test-vector appendix; also used, with its own names
    and fields, by regen_composite_frodokem_kat.py."""
    unknown = set(data) - set(TOP_LEVEL)
    if unknown:
        sys.exit("unvendored top-level fields: %s" % ", ".join(sorted(unknown)))
    lines = ["cacert %s" % hexof(data["cacert"])]
    seen = set()
    for t in data["tests"]:
        if t["tcId"] in not_ours:
            continue
        name = names.get(t["tcId"])
        if name is None:
            sys.exit("unknown tcId (add it to NAMES or NOT_OURS): %s" % t["tcId"])
        unknown = set(t) - set(fields) - {"tcId"}
        if unknown:
            sys.exit("%s: unvendored fields: %s"
                     % (t["tcId"], ", ".join(sorted(unknown))))
        absent = set(fields) - set(t)
        if absent:
            sys.exit("%s: fields missing from the source: %s"
                     % (t["tcId"], ", ".join(sorted(absent))))
        lines.append(" ".join([name] + [hexof(t[k]) for k in fields]))
        seen.add(t["tcId"])
    missing = set(names) - seen
    if missing:
        sys.exit("missing tcIds in source: %s" % ", ".join(sorted(missing)))
    return lines


def parse_combiner(text, src):
    """One worked example: {field: hex}, plus the tcId from its title line.

    Layout: an "Example of <tcId> Combiner function output." title, '#'
    comment lines, and "<field>: <hex>" entries whose hex may continue on the
    following lines; a blank line or a non-hex line ends an entry.
    """
    m = re.match(r"Example of (\S+) Combiner function output\.", text)
    if m is None:
        sys.exit("%s: no 'Example of <tcId>' title" % src)
    fields, key = {}, None
    for line in text.splitlines()[1:]:
        s = line.strip()
        f = re.match(r"([A-Za-z][A-Za-z ]*):\s*([0-9a-f]*)$", s)
        if s.startswith("#") or not s:
            key = None
        elif f is not None:
            key = f.group(1)
            if key not in COMBINER and key != COMBINED:
                sys.exit("%s: unknown combiner field '%s'" % (src, key))
            if key in fields:
                sys.exit("%s: field '%s' given twice" % (src, key))
            fields[key] = f.group(2)
        elif key is not None and re.fullmatch(r"[0-9a-f]+", s):
            fields[key] += s
        else:
            key = None      # prose, e.g. the label's "(ascii: ...)" note
    absent = (set(COMBINER) | {COMBINED}) - set(fields)
    if absent:
        sys.exit("%s: fields missing: %s" % (src, ", ".join(sorted(absent))))
    if fields[COMBINED] != "".join(fields[k] for k in COMBINER[:-1]):
        sys.exit("%s: '%s' is not the concatenation of the inputs"
                 % (src, COMBINED))
    return m.group(1), fields


def combiner_lines(draft):
    files = re.findall(r"\{::include \./src/(kemCombiner_[^}]+\.md)\}", draft)
    if not files:
        sys.exit("the draft includes no combiner examples")
    lines = []
    for fn in files:
        tcid, fields = parse_combiner(fetch(BASE + "/src/" + fn), fn)
        name = NAMES.get(tcid)
        if name is None:
            sys.exit("%s: unknown tcId %s" % (fn, tcid))
        lines.append(" ".join(["combiner", name] + [fields[k] for k in COMBINER]))
    return lines


def main():
    body = vector_lines(json.loads(fetch(VECTORS)))
    body += combiner_lines(fetch(DRAFT))
    head = [
        "# Composite ML-KEM KAT vectors from draft-ietf-lamps-pq-composite-kem",
        "# draft: %s" % TAG,
        "# source: lamps-wg/draft-composite-kem %s src/testvectors.json and the"
        " src/kemCombiner_*.md examples the draft includes" % TAG,
        "# regenerate: python3 test/regen_composite_kem_kat.py"
        " > test/composite_kem_kat.txt",
        "# format: cacert <der_hex> | <name> " + " ".join(
            "<%s_hex>" % k for k in FIELDS) + " | combiner <name> " + " ".join(
            "<%s_hex>" % k for k in COMBINER),
        "#! columns: " + " ".join(("name",) + FIELDS),
        "#! combiner: " + " ".join(("name",) + COMBINER),
    ]
    sys.stdout.write("\n".join(head + body) + "\n")


if __name__ == "__main__":
    main()
