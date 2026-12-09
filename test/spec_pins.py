#!/usr/bin/env python3
"""The pinned draft revisions of test/spec_pins.txt, for the regen scripts
and scripts/check-spec-drift.py. The file is the single record; this module
only parses it.

    import spec_pins
    spec_pins.tag("draft-connolly-cfrg-xwing-kem")  # its "<name>-<rev>"
"""
import os
import re

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "spec_pins.txt")

# <draft name> <two-digit revision> [rfcNNNN]
_LINE = re.compile(r"(draft-[a-z0-9]+(?:-[a-z0-9]+)*)"
                   r"\s+([0-9]{2})(?:\s+(rfc[0-9]+))?")


class Pin:
    def __init__(self, name, rev, rfc):
        self.name, self.rev, self.rfc = name, rev, rfc

    @property
    def tag(self):
        return "%s-%s" % (self.name, self.rev)


def load(path=PATH):
    """{draft name: Pin}, in file order. Raises ValueError on a malformed or
    repeated line."""
    pins = {}
    with open(path) as f:
        for n, line in enumerate(f, 1):
            s = line.split("#", 1)[0].strip()
            if not s:
                continue
            m = _LINE.fullmatch(s)
            if m is None:
                raise ValueError("%s:%d: not '<draft> <rev> [rfcNNNN]': %s"
                                 % (path, n, s))
            if m.group(1) in pins:
                raise ValueError("%s:%d: %s pinned twice" % (path, n, m.group(1)))
            pins[m.group(1)] = Pin(*m.groups())
    return pins


def tag(name):
    """The pinned "<name>-<rev>" of one draft; ValueError if not pinned."""
    pin = load().get(name)
    if pin is None:
        raise ValueError("%s is not pinned in %s" % (name, PATH))
    return pin.tag
