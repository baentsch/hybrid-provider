# Copyright 2026 hybrid-provider contributors
# SPDX-License-Identifier: Apache-2.0
#
# pqc_corpus_common.py -- pure helpers shared by the unified corpus interop tool
# (test/pqc_corpus_interop.py) and scripts/check-pqc-certs-drift.sh.  Imported,
# not executed.  Uses OPENSSL_BIN (default: openssl) only through its callers.
#
# The tool itself is capability-driven and uses no OID arc: it walks the whole
# IETF-Hackathon/pqc-certificates corpus and asks, per artifact, "can anything
# loaded handle this?".  The one arc that survives here is the LAMPS composite
# arc -- not to filter the corpus, but because it is *our* scope: the drift
# script single-sources it (OID-table diff) and the tool treats it as must-pass
# so a brand-new composite OID the corpus ships is surfaced even before we serve
# it.

"""Pure helpers for the PQC corpus interop tool + drift script."""

import filecmp
import glob
import os
import re
import subprocess

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# The LAMPS composite OID arc (sigs .37..54, KEMs .55..66) -- this provider's
# scope.  scripts/check-pqc-certs-drift.sh imports this as the single source for
# its OID-table diff; the tool treats artifacts on it as must-pass (see module
# docstring).  NOT used to decide which corpus artifacts to read.
# This provider: its OpenSSL provider and module name (CMakeLists.txt,
# OUTPUT_NAME), and its project name: subject names of generated artifacts and
# its providers/<name>/ folder in the corpus, which names the compatMatrices
# consumer (<producer>_<consumer>.csv; the corpus readme, "Folder structure").
OUR_PROVIDER = 'hybrid'
OUR_PROJECT = 'hybrid-provider'

ARC = r'1\.3\.6\.1\.5\.5\.7\.6\.[0-9]+'

# The prototype OIDs the corpus's docs/oid_mapping.md lists for composite
# FrodoKEM (draft-song-lamps-pq-composite-frodokem-02, prototype tier of
# COMPOSITE_KEM_LIST; its FrodoKEM half needs oqsprovider loaded).
FRODO_ARC = r'1\.3\.6\.1\.4\.1\.22554\.5\.12\.[0-9]+'

# Every arc whose OIDs this provider emits for the corpus: what `generate`
# writes and the drift check diffs against oid_mapping.md. A POSIX ERE group, so
# grep -E and awk can use it as well as Python.
OUR_ARCS = '(' + ARC + '|' + FRODO_ARC + ')'

# Size of the standardized LAMPS composite arc: 18 signature OIDs (.37..54) and
# 12 KEM OIDs (.55..66).  These are the denominators of the "distinct composite
# OIDs verified: N/M" coverage lines, so they must be a fixed, named figure.
# They are deliberately NOT derived at run time: not from our provider's live
# algorithm list (whose count is what we want to *check*, not trust) nor from the
# corpus (which ships a varying subset per peer) -- the point is to compare
# against the standard's own fixed matrix size.  They change only when
# draft-ietf-lamps-pq-composite-sigs / -composite-kem add combos; the weekly
# drift check surfaces exactly that (a composite OID in the corpus beyond the
# arc, i.e. COMPOSITE_*_LIST wants a revisit).
N_COMPOSITE_SIG_OIDS = 18
N_COMPOSITE_KEM_OIDS = 12

RAW_BASE = ('https://raw.githubusercontent.com/'
            'IETF-Hackathon/pqc-certificates/master/providers')

# Corpus artifact naming -- fixed by the pqc-certificates layout, not by us, so
# every peer names files id-<combo>-<OID><suffix>.  Single-sourced here (used by
# privs() below and by the tool) rather than scattered as string literals.
SUF_TA = '_ta.der'               # self-signed trust-anchor cert (DER)
SUF_PRIV = '_priv.der'           # PKCS#8 private key (DER)
SUF_SS = '_ss.bin'               # KEM reference shared secret (raw bytes)
SUF_CT = '_ciphertext.bin'       # KEM ciphertext (raw bytes)
SUF_EE = '_ee.der'               # end-entity cert (our generate direction)
PLAINTEXT_FILE = 'expected_plaintext.txt'   # per-peer CMS reference plaintext

# CMS KEMRI blobs are named <base>_kemri_<variant>.der.  The corpus ships three
# recipient variants: plain HKDF-SHA256 (id-alg-hkdf-with-sha256, the RFC 9629 /
# LAMPS default), authenticated-KEM (_kemri_auth) and user-keying-material
# (_kemri_ukm).  We READ all of them -- OpenSSL + the composite key decrypt each
# with a plain `cms -decrypt` (verified against bc / composite-crypto), so there
# is no reason to skip any -- and GENERATE the four the corpus readme lists for
# a recipient (CMS v3: _kemri_<kdf>, _kemri_ukm, _kemri_auth and
# _kemri_auth_<kdf>), each with the HKDF-SHA256 default.
KEMRI_KDF = 'id-alg-hkdf-with-sha256'
SUF_KEMRI = f'_kemri_{KEMRI_KDF}.der'
SUF_KEMRI_UKM = '_kemri_ukm.der'
SUF_KEMRI_AUTH = '_kemri_auth.der'
SUF_KEMRI_AUTH_KDF = f'_kemri_auth_{KEMRI_KDF}.der'
KEMRI_GLOB = '*_kemri_*.der'            # every recipient variant we read

# ---------------------------------------------------------------------------
# OID helpers
# ---------------------------------------------------------------------------

_ASN1_OBJECT_RE = re.compile(
    r'^\s*(\d+):d=\d+\s+hl=\s*(\d+)\s+l=\s*(\d+)\s+prim:\s+OBJECT')

# One OID token = a dotted run of >=4 arcs.  An artifact filename carrying two
# (catalyst_<a>_with_<b>, chameleon_...) is a dual-algorithm artifact, not the
# single algorithm a capability check probes.
_OID_TOKEN = re.compile(r'[0-9]+(?:\.[0-9]+){3,}')


def decode_oid_bytes(data):
    """Decode a DER OID value (content bytes, no tag/len) to dotted form.

    Pure-Python X.690 8.19 decoder: needed because ``openssl asn1parse`` prints
    an OID *by name* when libcrypto knows one (3.5+ names ML-DSA-44 etc.), so a
    textual grep misses those OIDs.  Decoding each OBJECT from its own bytes is
    independent of any name table.
    """
    if not data:
        return ''
    first = data[0]
    a = 0 if first < 40 else 1 if first < 80 else 2
    arcs = [a, first - 40 * a]
    val = 0
    for b in data[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
    return '.'.join(str(x) for x in arcs)


def _objects(path, openssl_bin):
    """Yield (offset, hl, length) for every OBJECT asn1parse finds in a DER file.

    Null cnf: no providers, so asn1parse is a pure structural walk.
    """
    try:
        out = subprocess.run(
            [openssl_bin, 'asn1parse', '-inform', 'DER', '-in', path],
            capture_output=True, text=True,
            env={**os.environ, 'OPENSSL_CONF': os.devnull}).stdout
        with open(path, 'rb') as f:
            data = f.read()
    except (OSError, subprocess.SubprocessError):
        return
    for line in out.splitlines():
        m = _ASN1_OBJECT_RE.match(line)
        if m:
            off, hl, length = int(m.group(1)), int(m.group(2)), int(m.group(3))
            yield decode_oid_bytes(data[off + hl:off + hl + length])


def embedded_oids(path, arc=ARC, openssl_bin='openssl'):
    """Sorted, unique OIDs of family *arc* a DER file embeds (byte-decoded)."""
    arc_re = re.compile(arc + r'$')
    return sorted({o for o in _objects(path, openssl_bin) if arc_re.fullmatch(o)})


def oid_check(path, expected_oid, arc=ARC, openssl_bin='openssl'):
    """Check that *path* embeds exactly the single family OID *expected_oid*.

    Returns ``None`` if coherent, or an error-message string if not.  Applied
    only to must-pass (composite / ours) artifacts: a mislabeled artifact we are
    supposed to read is drift worth a FAIL; for algorithms we only qualify, the
    label is the peer's business.
    """
    emb = embedded_oids(path, arc, openssl_bin)
    if emb == [expected_oid]:
        return None
    base = os.path.basename(path)
    if not emb:
        return (f'{base}: no OID of the family inside (unparseable DER?), '
                f'expected its filename OID {expected_oid}')
    return (f'{base} embeds [{" ".join(emb)}] instead of its filename '
            f'OID {expected_oid}')


def _der_children(data, start, end):
    """(tag, value_start, value_end) of each DER TLV in data[start:end].

    Raises ValueError on a malformed encoding (indefinite or overlong length,
    or a value past *end*).
    """
    out = []
    i = start
    while i < end:
        if i + 2 > end:
            raise ValueError('truncated TLV')
        tag, ln = data[i], data[i + 1]
        i += 2
        if ln & 0x80:
            n = ln & 0x7f
            if n == 0 or n > 4 or i + n > end:
                raise ValueError('bad length')
            ln = int.from_bytes(data[i:i + n], 'big')
            i += n
        if i + ln > end:
            raise ValueError('value past end')
        out.append((tag, i, i + ln))
        i += ln
    return out


# DER contents of the two key-identifier extension OIDs (RFC 5280, sec. 4.2.1).
_OID_SKI = bytes.fromhex('551d0e')      # 2.5.29.14 subjectKeyIdentifier
_OID_AKI = bytes.fromhex('551d23')      # 2.5.29.35 authorityKeyIdentifier


def _bit_string(der, tlv):
    """The octets of a BIT STRING without unused bits."""
    tag, start, end = tlv
    if tag != 0x03 or end <= start or der[start] != 0:
        raise ValueError('not an octet-aligned BIT STRING')
    return der[start + 1:end]


def _cert_tbs(der):
    """(tbsCertificate, signature) TLVs of a Certificate and the TLVs of the
    TBSCertificate fields after the version (RFC 5280, sec. 4.1)."""
    (_, cs, ce), = _der_children(der, 0, len(der))
    tbs, _alg, sig = _der_children(der, cs, ce)
    fields = _der_children(der, tbs[1], tbs[2])
    if fields and fields[0][0] == 0xa0:              # [0] version
        fields = fields[1:]
    return (cs, tbs[2]), sig, fields


def cert_public_key_bits(der):
    """The subjectPublicKey bytes of an X.509 certificate (DER), or None.

    A pure structural walk (Certificate -> tbsCertificate -> SPKI -> BIT
    STRING, unused-bits octet dropped): no key is decoded, so it works for keys
    that no loaded provider would accept.
    """
    try:
        _tbs, _sig, fields = _cert_tbs(der)
        _, ss, se = fields[5]                        # subjectPublicKeyInfo
        _alg, bits = _der_children(der, ss, se)
        return _bit_string(der, bits)
    except (ValueError, IndexError):
        return None


def cert_issuance(der):
    """What links an X.509 certificate (DER) to its issuer, or None if it is
    malformed: a dict of `tbs` and `signature` (bytes), `issuer` and `subject`
    (DER Names), `ski` and `aki` (key identifiers, None if absent)."""
    try:
        (ts, te), sig, fields = _cert_tbs(der)
        out = {'tbs': der[ts:te], 'signature': _bit_string(der, sig),
               'issuer': der[fields[2][1]:fields[2][2]],
               'subject': der[fields[4][1]:fields[4][2]],
               'ski': None, 'aki': None}
        for _, xs, xe in (f for f in fields[6:] if f[0] == 0xa3):  # [3] extensions
            (_, ls, le), = _der_children(der, xs, xe)
            for _, es, ee in _der_children(der, ls, le):
                ext = _der_children(der, es, ee)
                oid, (_, vs, ve) = der[ext[0][1]:ext[0][2]], ext[-1]
                if oid == _OID_SKI:
                    (_, ks, ke), = _der_children(der, vs, ve)
                    out['ski'] = der[ks:ke]
                elif oid == _OID_AKI:
                    (_, ks, ke), = _der_children(der, vs, ve)
                    out['aki'] = next((der[a:b] for tag, a, b in
                                       _der_children(der, ks, ke)
                                       if tag == 0x80), None)  # [0] keyIdentifier
        return out
    except (ValueError, IndexError):
        return None


def file_oid(path):
    """The single OID in an artifact's filename, or '' if not exactly one.

    Arc-free: the corpus names every artifact for its algorithm OID, so the
    filename is the reliable key.  Dual-OID names are skipped (see _OID_TOKEN).
    """
    toks = _OID_TOKEN.findall(os.path.basename(path))
    return toks[0] if len(toks) == 1 else ''


def privs(base):
    """Every private key shipped for an artifact base, one path per entry.

    ``<base>_priv.der`` plus the per-form variants (``_seed_priv.der``,
    ``_expandedkey_priv.der``, ``_both_priv.der`` for ML-DSA / ML-KEM).
    """
    out = [p for p in [base + SUF_PRIV] if os.path.isfile(p)]
    out += sorted(f for f in glob.glob(base + '_*' + SUF_PRIV)
                  if os.path.isfile(f))
    return out


def report_oid(family, peer, oid):
    """Append a ``<family> <peer> <oid>`` line to ``$PQC_OID_REPORT``, if set."""
    path = os.environ.get('PQC_OID_REPORT', '')
    if path:
        with open(path, 'a') as f:
            f.write(f'{family} {peer} {oid}\n')


def files_equal(a, b):
    """True if files *a* and *b* have byte-identical contents."""
    try:
        return filecmp.cmp(a, b, shallow=False)
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Platform helpers
# ---------------------------------------------------------------------------

def soext():
    """Return the shared-library extension for the current platform."""
    uname = os.uname().sysname if hasattr(os, 'uname') else 'Linux'
    if uname == 'Darwin':
        return os.environ.get('SOEXT', 'dylib')
    if uname.startswith(('MINGW', 'MSYS', 'CYGWIN')):
        return os.environ.get('SOEXT', 'dll')
    return os.environ.get('SOEXT', 'so')
