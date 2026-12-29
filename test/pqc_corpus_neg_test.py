#!/usr/bin/env python3
#
# Copyright 2026 hybrid-provider contributors
# SPDX-License-Identifier: Apache-2.0
#
"""Test of pqc_corpus_interop.py, offline: a trust anchor whose own signature is
bad must not count as verified, and result rows follow the corpus's key forms.

    pqc_corpus_neg_test.py --openssl <ossl> --libpath <libdir> --module-dir <build>

The options are those of the corpus tool: see `pqc_corpus_interop.py --help` and
docs/pqc-corpus-interop.md. `openssl verify` checks a trust anchor's own
signature only with -check_ss_sig, so both places that verify one are run on a
good and on a corrupted certificate:
  N1  probe_sig, which reads the peers' trust anchors
  N2  _gen_ta, which self-checks the trust anchors we generate
  N3  _key_forms, which writes the compatMatrices rows: a composite key has no
      seed / expandedkey / both form, so a private key shipped under such a name
      is checked but gets no row
  N4  _kem_cert, when only the issuer name or only the key identifier of a
      certificate matches its trust anchor: Y if that anchor signed it, else no
      row
  N5  _gen_ta and _gen_ee: a generated certificate names its trust anchor by key
      identifier, and a trust anchor without a key identifier issues nothing
"""

import contextlib
import csv
import io
import os
import re
import ssl
import sys

from corrupt_cert import corrupt_pem_file, corrupt_signature
from pqc_corpus_common import (ARC, SUF_EE, SUF_PRIV, SUF_TA, cert_issuance,
                               embedded_oids)
from pqc_corpus_interop import GEN_TA_EXT, Corpus

# Any composite signature would do: the checks do not depend on the algorithm.
ALG = 'mldsa44_ed25519'
SUBJECT = f'/CN={ALG} negative test'
ZIP_TAG = 'certs_r5'        # names the result folder only


class CorruptingCorpus(Corpus):
    """Corpus whose `openssl req -x509` output has a bad signature."""

    def oss_ok(self, *args):
        ok = super().oss_ok(*args)
        if ok and args[0] == 'req':
            pem = args[args.index('-out') + 1]
            corrupt_pem_file(pem, pem)
        return ok


def check(corpus, cond, what):
    (corpus.ok if cond else corpus.no)(what)


def probe(corpus, name, der, key):
    """probe_sig on trust anchor `der`, shipped with its private key."""
    base = os.path.join(corpus.workdir, name)
    with open(base + SUF_TA, 'wb') as f:
        f.write(der)
    if not corpus.oss_ok('pkey', '-in', key, '-outform', 'DER',
                         '-out', base + SUF_PRIV):
        sys.exit(f'cannot write the private key of {name}')
    served, _why, rows = corpus.probe_sig(base + SUF_TA)
    return served, dict(rows)


def key_form_rows(corpus, oid, name, forms, der, key):
    """Run the tool on an artifact made of trust anchor *der* and private key
    *key*, the key stored once per filename infix in *forms*. Return the result
    rows the tool writes, as {type: result}, and how many FAILs it reports: some
    are expected if *key* does not belong to *der*."""
    base = os.path.join(corpus.workdir, name)
    with open(base + SUF_TA, 'wb') as f:
        f.write(der)
    for form in forms:
        if not corpus.oss_ok('pkey', '-in', key, '-outform', 'DER',
                             '-out', base + form + SUF_PRIV):
            sys.exit(f'cannot write the private key of {name}')
    served, _why, rows = corpus.probe_sig(base + SUF_TA)
    corpus._zip_sha256[(name, ZIP_TAG)] = '0' * 64
    failed = corpus.fail_count
    with contextlib.redirect_stdout(io.StringIO()):     # expected FAIL lines
        corpus._key_forms(name, 'sig', ZIP_TAG, oid, served, rows)
    failed, corpus.fail_count = corpus.fail_count - failed, failed
    path = os.path.join(corpus.compat_dir, f'artifacts_{ZIP_TAG}',
                        f'{name}_{corpus.csv_consumer}.csv')
    with open(path, newline='') as f:
        return {r['type']: r['test_result'] for r in csv.DictReader(f)}, failed


def check_key_forms(corpus, der, key):
    """N3: which private-key files get result rows. *der* is a trust anchor with
    a composite key, *key* its private key. Only the plain _priv.der gets rows. A
    key under a _seed, _expandedkey or _both name gets none, but is still checked:
    a key that does not belong to *der* must FAIL there too."""
    spki = os.path.join(corpus.workdir, 'n3-spki.der')
    other = os.path.join(corpus.workdir, 'n3-other.key')
    if not (corpus.oss_ok('pkey', '-in', key, '-pubout', '-outform', 'DER',
                          '-out', spki)
            and corpus.oss_ok('genpkey', '-algorithm', ALG, '-out', other)):
        sys.exit('N3: cannot prepare its keys')
    oid = next(iter(embedded_oids(spki, ARC, corpus.openssl_bin)))
    corpus.ours = {oid}
    corpus.compat_dir = os.path.join(corpus.workdir, 'n3-compat')
    choice = [f'_{f}' for f in corpus.CHOICE_FORMS]
    plain = {'cert': 'Y', 'priv': 'Y', 'consistent': 'Y'}
    rows, failed = key_form_rows(corpus, oid, 'n3-plain', [''], der, key)
    check(corpus, rows == plain and not failed,
          f'N3 control: _priv.der gets its rows {rows}')
    rows, failed = key_form_rows(corpus, oid, 'n3-all', [''] + choice, der, key)
    check(corpus, rows == plain and not failed,
          f'N3: the other key forms add no row {rows}')
    rows, failed = key_form_rows(corpus, oid, 'n3-choice', choice, der, key)
    check(corpus, rows == {'cert': 'Y'} and not failed,
          f'N3: without a _priv.der only the certificate gets a row {rows}')
    rows, failed = key_form_rows(corpus, oid, 'n3-wrong', choice, der, other)
    check(corpus, rows == {'cert': 'Y'} and failed == len(choice) + 1,
          f'N3: wrong keys under those names still FAIL ({failed})')


def check_issuer_match(corpus, key):
    """N4: the verdict on an end-entity certificate, depending on what links it to
    the trust anchor shipped with it: issuer name, key identifier, both or
    neither. *key* signs them all and is the trust anchor's key."""
    work = corpus.workdir
    pub, alias = os.path.join(work, 'n4.pub'), os.path.join(work, 'n4-alias.pem')
    anchor = os.path.join(work, 'n4-anchor.pem')
    # The alias has the anchor's key, so its key identifier, under another name.
    if not (corpus.oss_ok('pkey', '-in', key, '-pubout', '-out', pub)
            and all(corpus.oss_ok('req', '-x509', '-key', key, '-subj', subj,
                                  *GEN_TA_EXT, '-out', out)
                    for subj, out in ((SUBJECT, anchor), ('/CN=N4 alias', alias)))):
        sys.exit('N4: cannot prepare its issuers')
    with open(anchor) as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    right = 'authorityKeyIdentifier=keyid'
    wrong = '2.5.29.35=DER:30:06:80:04:00:01:02:03'
    for name, issuer, aki, corrupted, want, what in (
            ('both', anchor, right, False, True, 'control: name and key identifier match'),
            ('name', anchor, wrong, False, True, 'only the issuer name matches'),
            ('keyid', alias, right, False, True, 'only the key identifier matches'),
            ('none', alias, wrong, False, None, 'neither matches: no row'),
            ('bad', anchor, right, True, False, 'both match, bad signature: N'),
            ('badname', anchor, wrong, True, None,
             'only the name matches, signature not by that anchor: no row')):
        d = os.path.join(work, 'n4-' + name)
        os.makedirs(d)
        ext, pem = os.path.join(d, 'ext.cnf'), os.path.join(d, 'ee.pem')
        with open(ext, 'w') as f:
            f.write(aki + '\n')
        if not corpus.oss_ok('x509', '-new', '-force_pubkey', pub, '-subj',
                             '/CN=N4 end entity', '-CA', issuer, '-CAkey', key,
                             '-extfile', ext, '-out', pem):
            sys.exit(f'N4: cannot issue {name}')
        with open(pem) as f:
            ee = ssl.PEM_cert_to_DER_cert(f.read())
        if corrupted:
            ee = corrupt_signature(ee)
        for suffix, data in ((SUF_TA, der), (SUF_EE, ee)):
            with open(os.path.join(d, 'n4' + suffix), 'wb') as f:
                f.write(data)
        got, _pub = corpus._kem_cert(os.path.join(d, 'n4' + SUF_EE))
        check(corpus, got is want, f'N4 {what} ({got})')


def check_key_ids(corpus, ta):
    """N5: generated certificates are linked by key identifier. *ta* = (key file,
    certificate file) is a trust anchor from _gen_ta."""
    pub = os.path.join(corpus.workdir, 'n5.pub')
    bare = os.path.join(corpus.workdir, 'n5-bare.pem')
    no_ski = [re.sub('^(subjectKeyIdentifier)=.*', r'\1=none', x) for x in GEN_TA_EXT]
    if not (corpus.oss_ok('pkey', '-in', ta[0], '-pubout', '-out', pub)
            and corpus.oss_ok('req', '-x509', '-key', ta[0], '-subj', SUBJECT,
                              *no_ski, '-out', bare)):
        sys.exit('N5: cannot prepare its files')

    def issuance(path):
        with open(path) as f:
            return cert_issuance(ssl.PEM_cert_to_DER_cert(f.read()))

    ski = issuance(ta[1])['ski']
    check(corpus, ski, 'N5: a generated trust anchor has a key identifier')
    ee = corpus._gen_ee(os.path.join(corpus.workdir, 'n5'), ALG, pub, ta)
    check(corpus, ee and ski and issuance(ee)['aki'] == ski,
          'N5: a generated end-entity certificate names that key identifier')
    check(corpus, issuance(bare)['ski'] is None
          and not corpus._gen_ee(os.path.join(corpus.workdir, 'n5-bare'), ALG,
                                 pub, (ta[0], bare)),
          'N5: a trust anchor without a key identifier issues nothing')


def main():
    corpus = Corpus()
    corpus.parse_args(sys.argv[1:])
    corpus.setup()
    try:
        ta = corpus._gen_ta('good', ALG, SUBJECT)
        check(corpus, ta is not None, 'N2 control: a good trust anchor is '
                                      'generated and verified')
        if ta is not None:
            key, pem = ta
            with open(pem) as f:
                der = ssl.PEM_cert_to_DER_cert(f.read())
            served, rows = probe(corpus, 'control', der, key)
            check(corpus, served and rows and all(rows.values()),
                  'N1 control: the good trust anchor verifies, all rows Y')
            served, rows = probe(corpus, 'corrupted', corrupt_signature(der), key)
            check(corpus, not served and rows.pop('cert') is False,
                  'N1: a trust anchor with a bad signature is not verified')
            # Only the signature is bad: the rejection is not a parse failure.
            check(corpus, rows and all(rows.values()),
                  'N1: its key rows are still Y')

            check_key_forms(corpus, der, key)
            check_issuer_match(corpus, key)
            check_key_ids(corpus, ta)

            corpus.__class__ = CorruptingCorpus
            check(corpus, corpus._gen_ta('bad', ALG, SUBJECT, key) is None,
                  'N2: a generated trust anchor with a bad signature is refused')
        print(f'passed: {corpus.pass_count}   failed: {corpus.fail_count}')
        return 0 if corpus.fail_count == 0 else 1
    finally:
        corpus.cleanup()


if __name__ == '__main__':
    sys.exit(main())
