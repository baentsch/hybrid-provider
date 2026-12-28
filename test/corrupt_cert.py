#!/usr/bin/env python3
#
# Copyright 2026 hybrid-provider contributors
# SPDX-License-Identifier: Apache-2.0
#
"""Damage a certificate's signature, for tests that must see it refused.

    corrupt_cert.py <certificate.pem> <corrupted.pem>
"""

import ssl
import sys


def corrupt_signature(der):
    """The DER certificate *der* with the last bit of its signature flipped.

    The signature is the last field of a certificate (RFC 5280, sec. 4.1), so
    the last byte belongs to it. Everything else, the public key included, is
    unchanged, and the certificate can still be parsed.
    """
    return der[:-1] + bytes([der[-1] ^ 1])


def corrupt_pem_file(source, target):
    """Write the certificate in PEM file *source* to *target*, corrupted."""
    with open(source) as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    with open(target, 'w') as f:
        f.write(ssl.DER_cert_to_PEM_cert(corrupt_signature(der)))


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    corrupt_pem_file(sys.argv[1], sys.argv[2])
