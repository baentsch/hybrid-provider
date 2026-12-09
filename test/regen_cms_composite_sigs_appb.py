#!/usr/bin/env python3
"""Regenerate test/cms_composite_sigs_appb.pem from the CMS composite
signatures draft's own example.

The example is vendored so composite_sig_kat_test (K9) stays hermetic, but it must
not silently go stale: run this to refresh it from the pinned draft revision
(test/spec_pins.txt), after bumping the pin.

    python3 test/regen_cms_composite_sigs_appb.py [draft.xml] \\
        > test/cms_composite_sigs_appb.pem

(an optional local copy of the draft's XML source avoids the download).

Source of truth: Appendix B "Examples" of the draft, the one artwork holding a
"-----BEGIN CMS-----" block in its XML source on the IETF archive. The XML is
used rather than the text rendering because the text breaks the block across
pages. K9 takes the signer's algorithm from the SignedData itself and verifies
it under the x5c of that composite in test/composite_sig_kat.txt.

scripts/check-spec-drift.py (.github/workflows/spec-drift.yml) re-runs this and
fails if the vendored copy differs from its output.
"""
import os
import sys
import urllib.request
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import spec_pins  # noqa: E402

TAG = spec_pins.tag("draft-ietf-lamps-cms-composite-sigs")
URL = "https://www.ietf.org/archive/id/%s.xml" % TAG
BEGIN, END = "-----BEGIN CMS-----", "-----END CMS-----"


def example(xml_bytes):
    """The draft's one PEM-armoured CMS example, armour included."""
    blocks = ["".join(e.itertext()).strip()
              for e in ET.fromstring(xml_bytes).iter()
              if e.tag in ("artwork", "sourcecode")
              and BEGIN in "".join(e.itertext())]
    if len(blocks) != 1:
        sys.exit("expected exactly one CMS example in %s, found %d"
                 % (TAG, len(blocks)))
    pem = blocks[0]
    if not (pem.startswith(BEGIN) and pem.endswith(END)):
        sys.exit("%s: the CMS example is not one bare PEM block" % TAG)
    return pem


def main():
    if len(sys.argv) > 1:
        with open(sys.argv[1], "rb") as f:
            pem = example(f.read())
    else:
        with urllib.request.urlopen(URL) as f:  # nosec: pinned, read-only
            pem = example(f.read())
    sys.stdout.write("\n".join([
        "%s, Appendix B: the example SignedData, verbatim" % TAG,
        "from %s" % URL,
        "regenerate: python3 test/regen_cms_composite_sigs_appb.py"
        " > test/cms_composite_sigs_appb.pem",
        "",
        pem,
    ]) + "\n")


if __name__ == "__main__":
    main()
