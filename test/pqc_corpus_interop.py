#!/usr/bin/env python3
# Copyright 2026 hybrid-provider contributors
# SPDX-License-Identifier: Apache-2.0
#
# pqc_corpus_interop.py -- one capability-driven interop tool for the IETF
# Hackathon PQC certificate corpus (github.com/IETF-Hackathon/pqc-certificates),
# the multi-vendor X.509/CMS interop set.  Replaces the three per-family scripts
# (sig certs / composite-KEM decaps / composite-KEM CMS) with a single walk.
#
# Instead of filtering the corpus to a hand-curated OID arc, it walks EVERY
# artifact of EVERY peer and asks one question per artifact: "can anything
# currently loaded handle this?".  The answer partitions each algorithm OID:
#
#   ours        the hybrid provider serves this OID (discovered at runtime by
#               enumerating its algs + reading the OID its own keys embed).
#               A corpus artifact for an OID we serve that we CANNOT
#               verify/decapsulate/decrypt is a real FAIL (regression / drift).
#               The LAMPS composite arc is must-pass too, so a brand-new
#               composite OID the corpus ships is surfaced before we serve it
#               (--strict; the drift script relies on this).
#   qualified   not ours, but a loaded component provider (default / oqs / ...)
#               handles it -> interop with that component confirmed.  Loading
#               oqsprovider thus qualifies its plain-PQ algs against the corpus
#               for free -- no arc to curate.
#   peer non-conformance (NONCONF)
#               an artifact we must read but cannot, because it breaks a spec
#               rule we enforce -- detected here from the artifact's own bytes
#               (explain_peer), and printed with that rule.  Not a FAIL: we do
#               not relax a MUST to read it.  A must-read artifact the tool
#               cannot explain stays a FAIL, so every peer failure is explained.
#   failed outside our OIDs (N)
#               not ours, but a loaded provider implements the algorithm (it
#               decodes a key of the artifact under the artifact's own OID) and
#               the check failed.  Untriaged: the tool assigns no fault -- the
#               peer's artifact or that provider may be wrong.  Informational,
#               never gating; known causes: docs/pqc-corpus-interop.md.
#   not-served  none of the providers WE loaded can complete the operation.  The
#               artifact is of course valid -- the peer that produced it ran some
#               provider we have not loaded (or one that assigns the algorithm a
#               different OID, e.g. a research-KEM OID oqsprovider cannot
#               (de)serialize); so this is informational, not a fault -- load that
#               provider and the OID becomes "qualified".  (The corpus ships ~30
#               families; e.g. McEliece when no such provider is loaded.)
#
# Modes:
#   verify    (default) read every peer's artifacts and classify (above).
#   generate  write THIS provider's composite artifacts (sig + KEM + CMS) in the
#             corpus r5/cms layout and self-verify -- the submission set, and the
#             source of "our OIDs" for scripts/check-pqc-certs-drift.sh.
#   all       verify, then generate.
#   peers     check the curated peer lists against the corpus: FAIL for each
#             producer (--producers) that ships our OIDs in an artifact kind
#             whose list leaves it out, unless PEERS_EXCLUDED names it.
#
# Providers to load are chosen with --providers (default "default hybrid").  CMS
# KEMRI artifacts need OpenSSL 3.6.0+; on older OpenSSL that artifact type is
# skipped (sig + KEM still run).  Opt-in harness: needs network + the external
# corpus; not wired into ctest.

import argparse
import glob
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

# The sibling helper module is found by prepending this file's directory to
# sys.path first, so the import deliberately follows a statement; "noqa: E402"
# silences flake8's "module import not at top of file" for exactly that reason.
sys.path.insert(0, os.path.dirname(__file__))
from pqc_corpus_common import (  # noqa: E402  (import must follow sys.path setup)
    ARC, KEMRI_GLOB, KEMRI_KDF, N_COMPOSITE_KEM_OIDS, N_COMPOSITE_SIG_OIDS,
    OUR_ARCS, OUR_PROJECT, OUR_PROVIDER, PLAINTEXT_FILE, RAW_BASE, SUF_CT,
    SUF_EE, SUF_KEMRI, SUF_KEMRI_AUTH, SUF_KEMRI_AUTH_KDF, SUF_KEMRI_UKM,
    SUF_PRIV, SUF_SS, SUF_TA, _objects, cert_issuance, cert_public_key_bits,
    embedded_oids, file_oid, files_equal, oid_check, privs, report_oid, soext)

# Peers that publish each artifact kind.  Classification is arc-free/capability-
# driven, but *which peers* ship a given kind is curated: it mirrors the corpus
# (not every peer ships KEM vectors or well-formed CMS KEMRI), and it keeps a
# third party's mislabeled blob in a kind it does not really publish from
# reddening our gate.  --peers (or $PEERS) overrides all three at once.
SIG_PEERS = ('bc carl-redhound cht composite-crypto composite-sigs-ref-impl '
             'crypto4a cryptonext entrust entrust-pkihub leancrypto '
             'openssl-composite-preliminary-impl qubip-aurora safelogic '
             'sanctum-secops-llc seventhsense.ai')
KEM_PEERS = ('composite-kem-ref-impl bc cht composite-crypto crypto4a '
             'cryptonext entrust composite-frodokem-ref-impl')
CMS_PEERS = 'composite-crypto bc composite-frodokem-ref-impl cryptonext'
# Producers that ship our OIDs in a kind but stay off its list on purpose:
# (kind, producer) -> why.  The `peers` mode flags any other such producer, so
# the lists above cannot fall behind the corpus unnoticed.
PEERS_EXCLUDED = {
    ('cms', 'carl-redhound'): 'its KEMRI blobs for one OID embed another OID',
}

# Our generated CMS EnvelopedData payload.
PLAINTEXT = os.environ.get('PLAINTEXT', 'Hello, World!')

# x509_vfy.h: the certificate's signature does not verify under its issuer.
X509_V_ERR_CERT_SIGNATURE_FAILURE = 7
# x509_vfy.h: no trust anchor matches the issuer the certificate names.
X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY = 20

# What generate writes: the corpus readme's "Zip Format (R5)" and "CMS --
# artifacts_cms_v3.zip" layouts, one directory and one zip each.
GEN_CERTS = 'artifacts_certs_r5'
GEN_CMS = 'artifacts_cms_v3'
# Key identifiers link a certificate to its issuer: a CA certificate must have one
# (RFC 5280, sec. 4.2.1.2). keyid:always fails, not omits, if the issuer has none.
GEN_TA_EXT = ('-addext', 'basicConstraints=critical,CA:TRUE',
              '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
              '-addext', 'subjectKeyIdentifier=hash')
GEN_EE_EXT = ('basicConstraints=critical,CA:FALSE\n'
              'keyUsage=critical,keyEncipherment\n'
              'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n')
# A KEM's end-entity certificate is issued by one of our own composite
# signature trust anchors (the ones _gen_sig writes), so every artifact in the
# zip is a composition this provider performs. The readme's rule for plain
# ML-KEM, "the ML-DSA TA of the equivalent security level", picks its ML-DSA
# level by the PQ parameter set's NIST category: ML-KEM-768 / FrodoKEM-976 are
# category 3 (ML-DSA-65), ML-KEM-1024 / FrodoKEM-1344 category 5 (ML-DSA-87).
GEN_KEM_TA = {'768': 'mldsa65_ecdsa_p256', '976': 'mldsa65_ecdsa_p256',
              '1024': 'mldsa87_ecdsa_p384', '1344': 'mldsa87_ecdsa_p384'}
GEN_CMS_TA = 'ML-DSA-44'          # the CMS v3 ta.der ("We're using ML-DSA-44")
# The CMS v3 recipient messages, each HKDF-SHA256 + AES-256 key wrap; content
# AES-256-CBC, or AES-256-GCM in AuthEnvelopedData (readme: "Use aes-<size>-gcm
# ... in the <oid>_kemri_auth.der artifact. Use aes-<size>-cbc for all others").
_KDF = ('-recip_kdf', KEMRI_KDF, '-aes256-wrap')
GEN_KEMRI = {
    SUF_KEMRI: ('-aes-256-cbc',) + _KDF,
    SUF_KEMRI_UKM: ('-aes-256-cbc',) + _KDF
                   + ('-recip_ukm', '00112233445566778899aabbccddeeff'),
    SUF_KEMRI_AUTH: ('-aes-256-gcm',) + _KDF,
    SUF_KEMRI_AUTH_KDF: ('-aes-256-gcm',) + _KDF,
}

# compatMatrices headers, per docs/compat_matrix_instructions.md in the corpus:
# R5 certs carry a type column, CMS v3 does not; both end in zip_sha256, the
# SHA-256 of the producer's zip that was verified (results count only while it
# matches the producer's current zip; the corpus CI rejects files without it).
COMPAT_HEADER = {'certs': 'key_algorithm_oid,type,test_result,zip_sha256',
                 'cms': 'key_algorithm_oid,test_result,zip_sha256'}

_ARC_RE = re.compile(ARC + r'$')
_OUR_ARCS_RE = re.compile(OUR_ARCS + r'$')


class Corpus:
    """State + helpers for the unified corpus interop tool."""

    def __init__(self):
        self.openssl_bin = 'openssl'
        self.openssl_libpath = ''
        self.module_dir = ''
        self.peers = ''             # '' = per-kind lists; non-empty overrides
        self.producers = ''         # peers mode: every corpus producer
        self.round = 'r5'           # certs zip round
        self.cms_ver = 'v3'         # cms zip version
        self.providers = f'default {OUR_PROVIDER}'
        self.propq = ''
        self.provider_params = []   # "name:key=value"
        self.csv_path = ''
        self.compat_dir = ''
        self.csv_consumer = OUR_PROJECT
        self.outdir = ''
        self.outname = 'pqc-corpus-artifacts'
        self.keep = False
        self.workdir_opt = ''
        self.verbose = False
        self.strict = False
        self.mode = 'verify'
        self.soext = soext()

        self.workdir = ''
        self.cnf = ''
        self.ver = (0, 0)           # openssl (major, minor)
        self.ours = set()           # OIDs the hybrid provider serves
        self.pass_count = 0
        self.fail_count = 0
        self.skip_count = 0
        self.nonconf_count = 0
        self.outside_count = 0
        self._use_color = False
        # Aggregated per-OID state for the coverage report / CSV:
        #   oid -> {'fam','ship':set(peers),'served':set(peers),'wrong':bool,
        #           'nonconf':set(peers)}
        self._oidstat = {}
        self._fetch_cache = {}
        self._zip_sha256 = {}       # (peer, zip_tag) -> SHA-256 of its zip
        self._compat_files = {}     # csv path -> set of rows already written
        self._component_cache = None  # lazily-built oid -> [component names]
        self._our_key = {}          # oid -> a key file the hybrid provider made
        self._our_parts = {}        # oid -> [(label, bytes)] of its public key
        self._anchors_pem = {}      # dir -> PEM bundle of its trust anchors
        self._sig_tas = {}          # generate: alg -> (key, PEM) of its TA

    # ---- CLI ---------------------------------------------------------------

    def parse_args(self, argv=None):
        repo = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
        p = argparse.ArgumentParser(
            description='Capability-driven pqc-certificates corpus interop.',
            formatter_class=argparse.RawDescriptionHelpFormatter)
        p.add_argument('--openssl', default=os.environ.get('OPENSSL_BIN', 'openssl'))
        p.add_argument('--libpath', default=os.environ.get('OPENSSL_LIBPATH', ''))
        p.add_argument('--module-dir',
                       default=os.environ.get('MODULE_DIR',
                                              os.path.join(repo, 'build')))
        p.add_argument('--peers', default=os.environ.get('PEERS', ''),
                       help='override the per-kind peer lists (space-separated)')
        p.add_argument('--producers', default=os.environ.get('PQC_PRODUCERS', ''),
                       help='peers mode: every producer in the corpus '
                            '(space-separated providers/<name> directories)')
        p.add_argument('--round', default=os.environ.get('ROUND', 'r5'),
                       help='certs artifact round (default: %(default)s)')
        p.add_argument('--cms-version', default=os.environ.get('VER', 'v3'),
                       help='cms artifact version (default: %(default)s)')
        p.add_argument('--providers',
                       default=os.environ.get('PQC_PROVIDERS',
                                              f'default {OUR_PROVIDER}'),
                       help='providers to load: "name" or "name=/path/module" '
                            'each (default: %(default)s)')
        p.add_argument('--propquery', dest='propq',
                       default=os.environ.get('PQC_PROPQ', ''),
                       help='default property query, e.g. "?provider=oqsprovider"')
        p.add_argument('--component-providers', dest='comp_provs',
                       default=os.environ.get('PQC_COMPONENT_PROVIDERS', ''),
                       help='providers the hybrid provider loads into its own '
                            'component context only, e.g. "default '
                            'oqsprovider" (composite FrodoKEM\'s PQ half): the '
                            'application never sees them, so only hybrid can '
                            'serve what it is tested on')
        p.add_argument('--provider-param', action='append', default=[],
                       metavar='NAME:KEY=VAL',
                       help='extra provider config param (repeatable), e.g. '
                            'oqsprovider:Groups=... ')
        p.add_argument('--csv', dest='csv_path', default=os.environ.get('PQC_CSV', ''),
                       help='write the per-OID coverage table to this CSV path')
        p.add_argument('--compat-csv', dest='compat_dir',
                       default=os.environ.get('PQC_COMPAT_CSV', ''),
                       help="also write the corpus's compatMatrices submission "
                            'CSVs (<peer>_<consumer>.csv) under this dir')
        p.add_argument('--csv-consumer', dest='csv_consumer',
                       default=os.environ.get('PQC_CSV_CONSUMER')
                       or OUR_PROJECT,
                       help='consumer name in the compatMatrices file names; '
                            'must match our providers/<name>/ folder in the '
                            f'corpus (default: {OUR_PROJECT})')
        p.add_argument('--outdir', default='',
                       help='generate output dir (default: <module-dir>/%s)'
                            % self.outname)
        p.add_argument('-v', '--verbose', action='store_true',
                       help='log every artifact of every peer as it is probed '
                            '(the per-artifact trail behind the summary)')
        p.add_argument('--keep', action='store_true', help='keep the temp work dir')
        p.add_argument('--workdir', default=os.environ.get('WORKDIR', ''),
                       help='scratch dir to use instead of a fresh temp dir '
                            '(created if absent, and never auto-removed); the '
                            'default is mkdtemp under $TMPDIR')
        p.add_argument('--strict', action='store_true',
                       default=os.environ.get('STRICT', '0') == '1',
                       help='unreachable peer, or an OID we serve / a composite '
                            'OID we cannot read, is FAIL not SKIP')
        p.add_argument('mode', nargs='?', default='verify',
                       choices=['verify', 'generate', 'all', 'peers'])
        a = p.parse_args(argv)
        self.openssl_bin = a.openssl
        self.openssl_libpath = a.libpath
        self.module_dir = a.module_dir
        self.peers = a.peers
        self.producers = a.producers
        if a.mode == 'peers' and not a.producers.split():
            sys.exit('peers mode needs --producers (or $PQC_PRODUCERS)')
        self.round = a.round
        self.cms_ver = a.cms_version
        self.providers = a.providers
        self.propq = a.propq
        self.provider_params = a.provider_param
        self.comp_provs = a.comp_provs
        if a.comp_provs:
            self.provider_params.append(
                f'{OUR_PROVIDER}:component-providers=' + a.comp_provs)
        self.csv_path = a.csv_path
        self.compat_dir = a.compat_dir
        self.csv_consumer = a.csv_consumer
        if self.compat_dir and not self.csv_consumer:
            sys.exit('--csv-consumer must not be empty: it names the '
                     'compatMatrices files')
        self.outdir = a.outdir
        self.keep = a.keep
        self.workdir_opt = a.workdir
        self.verbose = a.verbose
        self.strict = a.strict
        self.mode = a.mode

    # ---- providers ---------------------------------------------------------

    def has_provider(self, name):
        return any(e.split('=', 1)[0] == name for e in self.providers.split())

    def _write_cnf(self, hybrid_path):
        """Generate the provider cnf from --providers / --propquery / params.

        Safe with `x509 -new` on OpenSSL 4.0.4+/4.1.0+: per openssl-x509(1)
        (-extfile) and openssl/openssl#33083, omitting -extfile/-extensions
        reads `extensions` from the unnamed (default) section of OPENSSL_CONF
        and adds nothing when absent (pre-#33083 4.0.x treated that section
        as the extension list — the folklore #174 was about).
        """
        names = [e.split('=', 1)[0] for e in self.providers.split()]
        lines = ['openssl_conf = c', '[c]', 'providers = p']
        if self.propq:
            lines.append('alg_section = a')
        lines.append('[p]')
        lines += [f'{n} = s_{n}' for n in names]
        # Per-provider sections (module path + activate + any extra params).
        extra = {}
        for pp in self.provider_params:          # "name:key=value"
            name, kv = pp.split(':', 1)
            extra.setdefault(name, []).append(kv.replace('=', ' = ', 1))
        for e in self.providers.split():
            name = e.split('=', 1)[0]
            mod = e.split('=', 1)[1] if '=' in e else ''
            if name == OUR_PROVIDER and not mod:
                mod = hybrid_path
            lines.append(f'[s_{name}]')
            if mod:
                lines.append(f'module = {mod}')
            lines.append('activate = 1')
            lines += extra.get(name, [])
        if self.propq:
            lines += ['[a]', f'default_properties = {self.propq}']
        with open(self.cnf, 'w') as f:
            f.write('\n'.join(lines) + '\n')

    # ---- setup -------------------------------------------------------------

    def setup(self):
        if os.path.isdir(self.module_dir):
            self.module_dir = os.path.realpath(self.module_dir)
        if not self.outdir:
            self.outdir = os.path.join(self.module_dir, self.outname)
        if self.openssl_libpath:
            ld = os.environ.get('LD_LIBRARY_PATH', '')
            os.environ['LD_LIBRARY_PATH'] = ':'.join(
                [self.openssl_libpath] + ([ld] if ld else []))
        os.environ['OPENSSL_MODULES'] = self.module_dir
        self._use_color = sys.stdout.isatty()
        self.ver = self._openssl_version_tuple()

        hybrid_path = os.path.join(self.module_dir,
                                   f'{OUR_PROVIDER}.{self.soext}')
        if self.has_provider(OUR_PROVIDER) and not os.path.isfile(hybrid_path):
            sys.exit(f'{OUR_PROVIDER}.{self.soext} not found in '
                     f'{self.module_dir} '
                     f'-- build the provider first')

        if self.workdir_opt:
            self.workdir = os.path.abspath(self.workdir_opt)
            os.makedirs(self.workdir, exist_ok=True)
            self.keep = True            # never auto-remove a user-named dir
        else:
            self.workdir = tempfile.mkdtemp()   # honours $TMPDIR
        self.cnf = os.path.join(self.workdir, 'providers.cnf')
        self._write_cnf(hybrid_path)

        # Guard: OpenSSL silently drops a cnf provider that fails to load.
        listed = self.oss('list', '-providers', check=False, capture=True).stdout or ''
        active = {ln.strip() for ln in listed.splitlines()
                  if ln.startswith('  ') and not ln.startswith('   ')}
        for e in self.providers.split():
            name = e.split('=', 1)[0]
            if name not in active:
                sys.exit(f"ERROR: provider '{name}' did not activate under "
                         f"{self.openssl_bin} ({self._openssl_version()}). "
                         f"Wrong module path, ABI/libcrypto mismatch, or a "
                         f"missing component dependency.")

    def _compat_row(self, peer, fam, zip_tag, oid, typ, ok):
        """Append one corpus compatMatrices row (deduped), creating the file.

        <compat-dir>/artifacts_<zip_tag>/<peer>_<consumer>.csv; certs carry a
        type column (cert/priv/seed/expandedkey/both/consistent), cms does not.
        Every row ends in the SHA-256 of the peer zip the result came from.
        """
        f = os.path.join(self.compat_dir, f'artifacts_{zip_tag}',
                         f'{peer}_{self.csv_consumer}.csv')
        yn = 'Y' if ok else 'N'
        sha = self._zip_sha256[(peer, zip_tag)]
        kind = 'cms' if fam == 'cms' else 'certs'
        row = (f'{oid},{yn},{sha}' if kind == 'cms'
               else f'{oid},{typ},{yn},{sha}')
        seen = self._compat_files.get(f)
        if seen is None:
            os.makedirs(os.path.dirname(f), exist_ok=True)
            with open(f, 'w') as fh:
                fh.write(COMPAT_HEADER[kind] + '\n')
            seen = self._compat_files[f] = set()
        if row not in seen:
            seen.add(row)
            with open(f, 'a') as fh:
                fh.write(row + '\n')

    def cms_enabled(self):
        """CMS KEMRI needs OpenSSL 3.6.0+ (KEMRI landed in 3.6, PR 27681)."""
        return self.ver >= (3, 6)

    def cleanup(self):
        if not self.keep and self.workdir and os.path.isdir(self.workdir):
            shutil.rmtree(self.workdir, ignore_errors=True)

    # ---- output ------------------------------------------------------------

    def _c(self, code, text):
        return f'\033[{code}m{text}\033[0m' if self._use_color else text

    def ok(self, msg):
        print(f'  {self._c(32, "PASS")}  {msg}'); self.pass_count += 1

    def no(self, msg):
        print(f'  {self._c(31, "FAIL")}  {msg}'); self.fail_count += 1

    def note(self, msg):
        print(f'  {self._c(33, "SKIP")}  {msg}'); self.skip_count += 1

    def nonconf(self, msg):
        print(f'  {self._c(35, "NONCONF")}  {msg}'); self.nonconf_count += 1

    def outside(self, msg):
        print(f'  {self._c(33, "N")}  {msg}'); self.outside_count += 1

    def miss(self, msg):
        self.no(msg) if self.strict else self.note(msg)

    def hdr(self, msg):
        print(); print(f'== {msg} ==')

    # ---- subprocess --------------------------------------------------------

    def oss(self, *args, check=True, capture=False):
        env = {**os.environ, 'OPENSSL_CONF': self.cnf}
        kw = dict(env=env)
        if capture:
            kw['capture_output'] = True; kw['text'] = True
        else:
            kw['stdout'] = subprocess.DEVNULL; kw['stderr'] = subprocess.DEVNULL
        if check:
            kw['check'] = True
        try:
            return subprocess.run([self.openssl_bin] + list(args), **kw)
        except (subprocess.CalledProcessError, OSError):
            if check:
                raise
            return subprocess.CompletedProcess(args, 1, stdout='', stderr='')

    def oss_ok(self, *args):
        try:
            self.oss(*args, check=True); return True
        except (subprocess.CalledProcessError, OSError):
            return False

    def oss_output(self, *args):
        r = self.oss(*args, check=False, capture=True)
        return r.stdout if r.returncode == 0 else ''

    def _openssl_version(self):
        try:
            return subprocess.run([self.openssl_bin, 'version'],
                                  capture_output=True, text=True).stdout.strip()
        except OSError:
            return 'unknown'

    def _openssl_version_tuple(self):
        m = re.match(r'OpenSSL (\d+)\.(\d+)\.', self._openssl_version())
        return (int(m.group(1)), int(m.group(2))) if m else (0, 0)

    # ---- peer fetch --------------------------------------------------------

    def fetch_peer(self, peer, zip_prefix, tag):
        """Download + unzip a peer's artifact zip (cached per peer/prefix/tag).

        Returns the unpacked dir, or None if the zip is absent/unreachable.  sig
        and kem share the one 'certs' zip, so the cache fetches it once.  The
        zip's SHA-256 is kept for the compatMatrices rows (zip_sha256).
        """
        key = (peer, zip_prefix, tag)
        if key in self._fetch_cache:
            return self._fetch_cache[key]
        zf = os.path.join(self.workdir, f'{peer}-{zip_prefix}.zip')
        d = os.path.join(self.workdir, peer, zip_prefix)
        url = f'{RAW_BASE}/{peer}/artifacts_{zip_prefix}_{tag}.zip'
        result = None
        try:
            r = subprocess.run(['curl', '-fsSL', url, '-o', zf],
                               capture_output=True, timeout=60)
            if r.returncode == 0 and os.path.isfile(zf) \
                    and os.path.getsize(zf) > 0:
                os.makedirs(d, exist_ok=True)
                subprocess.run(['unzip', '-qo', zf, '-d', d], capture_output=True)
                with open(zf, 'rb') as fh:
                    self._zip_sha256[(peer, f'{zip_prefix}_{tag}')] = \
                        hashlib.sha256(fh.read()).hexdigest()
                result = d
        except (OSError, subprocess.TimeoutExpired):
            result = None
        self._fetch_cache[key] = result
        return result

    # ---- runtime "ours" discovery -----------------------------------------

    def _list_algs(self, flag, provider):
        """Usable `genpkey -algorithm` names a provider lists for *flag*.

        Handles both the plain form (``name @ provider``) and the brace-alias
        form the default provider uses (``{ oid, id-foo, FOO, FOO2 } @ provider``),
        picking a readable alias (not the bare OID) for each.
        """
        names = []
        for ln in self.oss_output('list', flag).splitlines():
            if '@' not in ln:
                continue
            spec, _, prov = ln.rpartition('@')
            if prov.strip() != provider:
                continue
            spec = spec.strip()
            if spec.startswith('{'):
                toks = [t.strip() for t in spec.strip('{} ').split(',') if t.strip()]
                cand = [t for t in toks if not re.fullmatch(r'[0-9.]+', t)]
                name = next((t for t in cand if not t.startswith('id-')),
                            (cand or toks or [''])[0])
            else:
                name = spec.split()[0] if spec.split() else ''
            if name:
                names.append(name)
        return names

    def _oids_served_by(self, name):
        """OIDs a loaded provider serves, read from the keys it generates.

        For each of its signature + KEM algorithms, generate a key and read the
        OID its SPKI embeds -- the same OID the corpus names artifacts by.  This
        is provider-name based (not a property query), so it is robust across
        providers (a mandatory `provider=` query does not reliably select some
        third-party decoders).
        """
        oids = set()
        for flag in ('-signature-algorithms', '-kem-algorithms'):
            for alg in self._list_algs(flag, name):
                key = os.path.join(self.workdir, f'map-{name}-{alg}.key')
                pub = key + '.pub'
                if not self.oss_ok('genpkey', '-algorithm', alg, '-out', key):
                    continue
                if not self.oss_ok('pkey', '-in', key, '-pubout',
                                   '-outform', 'DER', '-out', pub):
                    continue
                oid = next(_objects(pub, self.openssl_bin), '')
                if oid:
                    oids.add(oid)
                    if name == OUR_PROVIDER:
                        self._our_key.setdefault(oid, key)
        return oids

    def discover_ours(self):
        """OIDs the hybrid provider serves (the must-pass set)."""
        if self.has_provider(OUR_PROVIDER):
            self.ours = self._oids_served_by(OUR_PROVIDER)

    def must_pass(self, oid):
        """Artifacts we are obliged to read: anything we serve, plus (in strict
        mode) the whole composite arc, so a new composite OID the corpus ships
        FAILs the read even before COMPOSITE_*_LIST catches up."""
        return oid in self.ours or (self.strict and bool(_ARC_RE.fullmatch(oid)))

    # ---- per-artifact probes ----------------------------------------------
    # Each returns (served, detail, rows).  "served" is the primary verdict: the
    # operation completed to the right answer (not merely that a key parsed) --
    # it drives ours/qualified/not-served.  rows is the per-key-form detail, a
    # list of (type, ok): ok True/False, or None when a shipped key form does not
    # load (a SKIP -- peers also ship encodings the spec does not define).  It
    # feeds the compatMatrices CSV and the key-form checks (see _walk_kind).

    # Private-key forms by filename (corpus convention). The CHOICE forms belong
    # to plain ML-DSA / ML-KEM alone (RFC 9881, RFC 9935; the corpus lists their
    # OIDs in docs/choice_oids.txt); every other key is the plain _priv.der.
    PLAIN_FORM = 'priv'
    CHOICE_FORMS = ('seed', 'expandedkey', 'both')

    @classmethod
    def _key_form(cls, priv):
        """Name a private-key form from its filename."""
        b = os.path.basename(priv)
        return next((f for f in cls.CHOICE_FORMS
                     if b.endswith(f'_{f}{SUF_PRIV}')), cls.PLAIN_FORM)

    def _sign_check(self, priv, pub_pem):
        """Sign a fixed message with PRIV (DER) and verify it under PUB_PEM.

        A key form can derive the right public key yet carry a broken expanded
        secret, so this is the corpus's own per-form test (issue #169).
        """
        msg = os.path.join(self.workdir, 'sign-check.msg')
        sig = os.path.join(self.workdir, 'sign-check.sig')
        if not os.path.isfile(msg):
            with open(msg, 'w') as f:
                f.write('pqc-certificates key-form sign check\n')
        return (self.oss_ok('pkeyutl', '-sign', '-inkey', priv, '-keyform',
                            'DER', '-rawin', '-in', msg, '-out', sig)
                and self.oss_ok('pkeyutl', '-verify', '-pubin', '-inkey',
                                pub_pem, '-rawin', '-in', msg, '-sigfile', sig))

    def _implemented(self, fam, art, oid):
        """Does a loaded provider implement the artifact's own algorithm?

        True when it decodes a key of the artifact (the trust anchor's public
        key; a KEM/CMS private key form) and, re-encoding it, writes *oid*: a
        key decoded as some other algorithm (e.g. a pre-hash signature OID on a
        pure-key SPKI) does not count. Separates "implemented here but failed"
        from "not served" for OIDs that are not ours.
        """
        spki = os.path.join(self.workdir, 'impl-spki.der')
        if fam == 'sig':
            pub = os.path.join(self.workdir, 'impl-pub.pem')
            srcs = [('x509', '-inform', 'DER', '-in', art, '-noout', '-pubkey',
                     '-out', pub)]
            conv = [('pkey', '-pubin', '-in', pub, '-outform', 'DER', '-out', spki)]
        else:
            base = art.split('_kemri_', 1)[0] if fam == 'cms' else art[:-len(SUF_SS)]
            srcs = [()] * len(privs(base))
            conv = [('pkey', '-in', f, '-inform', 'DER', '-pubout', '-outform',
                     'DER', '-out', spki) for f in privs(base)]
        return any((not src or self.oss_ok(*src)) and self.oss_ok(*cmd)
                   and embedded_oids(spki, re.escape(oid), self.openssl_bin)
                   for src, cmd in zip(srcs, conv))

    def probe_sig(self, ta):
        pem = ta + '.pem'
        if not self.oss_ok('x509', '-inform', 'DER', '-in', ta, '-out', pem):
            pem = ta
        # -check_ss_sig: by default OpenSSL trusts an anchor without checking
        # its own signature (openssl-verification-options(1)).
        served = self.oss_ok('verify', '-no_check_time', '-check_ss_sig',
                             '-CAfile', pem, pem)
        rows = [('cert', served)]
        # Key forms: each shipped private key must load, yield the trust anchor's
        # public key ("consistent") and sign a message that verifies under it --
        # exercising the PKCS#8 decoder + signer the cert verify never touches.
        pub = self.oss_output('x509', '-in', pem, '-noout', '-pubkey')
        pub_pem = os.path.join(self.workdir, 'ta-pub.pem')
        with open(pub_pem, 'w') as f:
            f.write(pub)
        consistent = None
        for priv in privs(ta[:-len(SUF_TA)]):
            form = self._key_form(priv)
            if not self.oss_ok('pkey', '-in', priv, '-inform', 'DER', '-noout'):
                rows.append((form, None))
                continue
            kpub = self.oss_output('pkey', '-in', priv, '-inform', 'DER', '-pubout')
            pub_ok = bool(kpub) and kpub == pub
            consistent = pub_ok if consistent is None else (consistent and pub_ok)
            rows.append((form, self._sign_check(priv, pub_pem)))
        if consistent is not None:
            rows.append(('consistent', consistent))
        return served, ('' if served else 'not verified'), rows

    def _anchors(self, d):
        """A PEM file with every trust anchor (*_ta.der) shipped in dir *d*, or
        '' if it ships none. Cached per dir (the corpus readme asks for a flat
        folder per zip)."""
        if d not in self._anchors_pem:
            pems = ''.join(self.oss_output('x509', '-inform', 'DER', '-in', ta)
                           for ta in sorted(glob.glob(os.path.join(d, '*' + SUF_TA))))
            bundle = ''
            if pems:
                bundle = os.path.join(self.workdir,
                                      'anchors-%d.pem' % len(self._anchors_pem))
                with open(bundle, 'w') as f:
                    f.write(pems)
            self._anchors_pem[d] = bundle
        return self._anchors_pem[d]

    def _kem_cert(self, ee):
        """(verdict, public key PEM) of a KEM end-entity certificate for the
        corpus compat-matrix `cert` row, defined by the signature alone ("had a
        valid signature, by the associated ML-DSA TA"), from a plain `openssl
        verify` under the trust anchors shipped beside it, or, if that finds no
        issuer, from _signed_by_anchor:
          True   it verifies (path validation includes that signature);
          False  OpenSSL reports the signature itself bad (error
                 X509_V_ERR_CERT_SIGNATURE_FAILURE);
          None   no row: no anchors shipped, the key does not decode (path
                 validation decodes every key on the path), or any other error,
                 e.g. no shipped anchor issued the certificate -- which says
                 nothing about its signature."""
        pem = ee + '.pem'
        if not self.oss_ok('x509', '-inform', 'DER', '-in', ee, '-out', pem):
            return False, ''
        pub = self.oss_output('x509', '-in', pem, '-noout', '-pubkey')
        anchors = self._anchors(os.path.dirname(ee))
        if not anchors or not pub:
            return None, pub
        r = self.oss('verify', '-no_check_time', '-CAfile', anchors, pem,
                     check=False, capture=True)
        if r.returncode == 0:
            return True, pub
        m = re.search(r'^error (\d+) at ', r.stdout + r.stderr, re.M)
        err = int(m.group(1)) if m else None
        if err == X509_V_ERR_CERT_SIGNATURE_FAILURE:
            return False, pub
        if err != X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
            return None, pub
        anchor, link = self._signed_by_anchor(ee)
        if anchor and self.verbose:
            print(f'    .. {os.path.basename(ee)}: path validation finds no '
                  f'issuer; its signature verifies under '
                  f'{os.path.basename(anchor)}, matched by {link} only')
        return (True if anchor else None), pub

    def _signed_by_anchor(self, ee):
        """(anchor, what links them) of the shipped trust anchor whose key
        verifies certificate *ee*, or (None, '').

        Path validation wants both the issuer name and the authority key
        identifier to match; some peers get one of them wrong. An anchor that
        matches either is tried here on the signature alone. No match never
        means a bad signature: the anchor that issued *ee* may be missing.
        """
        with open(ee, 'rb') as f:
            cert = cert_issuance(f.read())
        if cert is None:
            return None, ''
        tbs, sig, pub = (os.path.join(self.workdir, 'issued-' + n)
                         for n in ('tbs', 'sig', 'pub.pem'))
        for path, data in ((tbs, cert['tbs']), (sig, cert['signature'])):
            with open(path, 'wb') as f:
                f.write(data)
        for ta in sorted(glob.glob(os.path.join(os.path.dirname(ee), '*' + SUF_TA))):
            with open(ta, 'rb') as f:
                anchor = cert_issuance(f.read())
            if anchor is None:
                continue
            if anchor['subject'] == cert['issuer']:
                link = 'issuer name'
            elif cert['aki'] is not None and anchor['ski'] == cert['aki']:
                link = 'key identifier'
            else:
                continue
            if (self.oss_ok('x509', '-inform', 'DER', '-in', ta, '-noout',
                            '-pubkey', '-out', pub)
                    and self.oss_ok('pkeyutl', '-verify', '-pubin', '-inkey', pub,
                                    '-rawin', '-in', tbs, '-sigfile', sig)):
                return ta, link
        return None, ''

    def probe_kem(self, ss):
        base = ss[:-len(SUF_SS)]
        ct = base + SUF_CT
        forms = privs(base)
        if not forms or not os.path.isfile(ct):
            return False, f'missing {SUF_PRIV} / {SUF_CT}', []
        served = False
        rows = []
        cert_pub = ''
        if os.path.isfile(base + SUF_EE):
            cert_ok, cert_pub = self._kem_cert(base + SUF_EE)
            rows.append(('cert', cert_ok))
        # "consistent" (corpus compat-matrix instructions): every private key
        # form yields the same public key, which is also the certificate's.
        # Not applicable to one form without a certificate.
        pubs = [cert_pub] if cert_pub else []
        for priv in forms:
            form = self._key_form(priv)
            if not self.oss_ok('pkey', '-in', priv, '-inform', 'DER', '-noout'):
                rows.append((form, None))
                continue
            out = os.path.join(self.workdir, os.path.basename(priv) + '.out')
            ok = (self.oss_ok('pkeyutl', '-decap', '-inkey', priv, '-keyform',
                              'DER', '-in', ct, '-secret', out)
                  and files_equal(out, ss))
            rows.append((form, ok))
            pubs.append(self.oss_output('pkey', '-in', priv, '-inform', 'DER',
                                        '-pubout'))
            served = served or ok
        if len(pubs) > 1:
            rows.append(('consistent', all(p and p == pubs[0] for p in pubs)))
        return served, ('' if served else 'no key form decapsulated'), rows

    def probe_cms(self, blob, expected):
        base = blob.split('_kemri_', 1)[0]   # strip any recipient variant suffix
        forms = privs(base)
        if not forms or not expected:
            return False, f'missing {SUF_PRIV} / {PLAINTEXT_FILE}', []
        served = False
        rows = []
        for priv in forms:
            form = self._key_form(priv)
            if not self.oss_ok('pkey', '-in', priv, '-inform', 'DER', '-noout'):
                rows.append((form, None))
                continue
            out = os.path.join(self.workdir, os.path.basename(priv) + '.pt')
            ok = (self.oss_ok('cms', '-decrypt', '-inform', 'DER', '-in', blob,
                             '-inkey', priv, '-keyform', 'DER', '-out', out)
                  and files_equal(out, expected))
            rows.append((form, ok))
            served = served or ok
        return served, ('' if served else 'no key form decrypted'), rows

    # ---- peer non-conformance ----------------------------------------------
    # A must-read artifact we cannot read is a FAIL unless explain_peer finds,
    # in the artifact's own bytes, a spec rule it breaks that we enforce.  The
    # layout comes from a key of the same OID that OUR provider generated (its
    # text encoder lists the components), so no component size or curve is
    # hard-coded here.

    _HEX_LINE = re.compile(r'\s+(?:[0-9a-f]{2}:)*[0-9a-f]{2}:?')
    _KEY_MATERIAL = ' key material:'

    def _our_public_parts(self, oid):
        """[(label, bytes)] of the public components of our key for *oid*."""
        if oid not in self._our_parts:
            parts = []
            key = self._our_key.get(oid)
            text = (self.oss_output('pkey', '-in', key, '-noout', '-text_pub')
                    if key else '')
            for ln in text.splitlines():
                if ln.endswith(self._KEY_MATERIAL):
                    parts.append((ln[:-len(self._KEY_MATERIAL)], bytearray()))
                elif parts and self._HEX_LINE.fullmatch(ln):
                    parts[-1][1].extend(bytes.fromhex(
                        ln.replace(':', '').strip()))
            self._our_parts[oid] = [(lbl, bytes(b)) for lbl, b in parts]
        return self._our_parts[oid]

    def _ec_point_form(self, oid, pk):
        """Why composite public key *pk* is not an uncompressed EC point, or ''.

        Both composite specs (RFC 10073 and draft-ietf-lamps-pq-composite-kem,
        sec. 4, Serialization) require the EC component as an uncompressed
        point; our provider refuses any other form.
        """
        parts = self._our_public_parts(oid)
        if len(parts) != 2:
            return ''
        (_, pq), (label, trad) = parts
        # An EC component: its label names a curve openssl knows, and our point
        # is uncompressed (0x04 || X || Y).
        if (len(trad) % 2 != 1 or trad[0] != 0x04
                or not self.oss_ok('ecparam', '-name', label, '-noout')):
            return ''
        coord = (len(trad) - 1) // 2
        forms = {0x02: ('compressed', 1 + coord),
                 0x03: ('compressed', 1 + coord),
                 0x06: ('hybrid-form', 1 + 2 * coord),
                 0x07: ('hybrid-form', 1 + 2 * coord)}
        theirs = pk[len(pq):]
        if not theirs or theirs[0] not in forms:
            return ''
        form, size = forms[theirs[0]]
        if len(theirs) != size:
            return ''
        return (f'{label} public key is a {form} point (leading byte '
                f'0x{theirs[0]:02x}); the composite spec, sec. 4, requires '
                f'uncompressed (0x04)')

    def explain_peer(self, fam, art):
        """The spec rule a must-read artifact breaks, or '' if none is found."""
        if fam != 'sig':
            return ''      # no detector yet: an unread KEM / CMS artifact FAILs
        try:
            with open(art, 'rb') as f:
                pk = cert_public_key_bits(f.read())
        except OSError:
            return ''
        return self._ec_point_form(file_oid(art), pk) if pk else ''

    # ---- verify ------------------------------------------------------------

    def _classify(self, fam, peer, oid, src, served, detail, why='',
                  implemented=True):
        """Record one probed artifact and emit its FAIL / NONCONF line.

        *why* is explain_peer's finding for an unread must-read artifact.
        """
        report_oid(fam, peer, oid)
        st = self._oidstat.setdefault(
            oid, {'fam': fam, 'ship': set(), 'served': set(), 'wrong': False,
                  'nonconf': set(), 'outside': set()})
        st['ship'].add(peer)
        base = os.path.basename(src)
        if served:
            st['served'].add(peer)
            return
        # Not served.  Must-pass -> FAIL unless the peer's artifact breaks a
        # spec rule (NONCONF); otherwise it is simply not-served.
        if self.must_pass(oid) and why:
            st['nonconf'].add(peer)
            self.nonconf(f'{peer}: {oid} ({base}) peer non-conformance: {why}')
        elif self.must_pass(oid):
            st['wrong'] = True
            self.no(f'{peer}: {oid} ({base}) {detail} '
                    f'[served by hybrid: must read]')
        elif implemented:
            # Not ours, but a loaded provider implements the algorithm and the
            # check failed.  No fault assigned (the artifact or that provider):
            # informational, never gating, but never hidden among "not served".
            st['outside'].add(peer)
            self.outside(f'{peer}: {oid} ({base}) {detail} [implemented by a '
                         f'loaded provider; outside our OIDs, untriaged]')

    def _walk_kind(self, peer, d, fam, zip_tag, pattern, probe, expected=None):
        """Probe every artifact of one kind under a peer dir.  Returns counts."""
        n = ours = qual = unserved = outside = 0
        for art in sorted(glob.glob(os.path.join(d, '**', pattern),
                                    recursive=True)):
            oid = file_oid(art)
            if not oid:
                continue
            n += 1
            # Coherence only where we must read it: a mislabeled artifact we are
            # obliged to verify is drift; for ones we only qualify, the label is
            # the peer's business.  The OID lives in a DER file, which differs by
            # kind (the cert / the KEMRI blob / the KEM private key -- never the
            # raw _ss.bin shared secret).
            if self.must_pass(oid) and _OUR_ARCS_RE.fullmatch(oid):
                why = next((w for w in
                            (oid_check(cf, oid, OUR_ARCS, self.openssl_bin)
                             for cf in self._coherence_files(fam, art)) if w),
                           None)
                if why:
                    self.no(f'{peer}: {why}')
                    report_oid(fam, peer, oid)
                    continue
            served, detail, rows = (probe(art, expected) if expected is not None
                                    else probe(art))
            why = (self.explain_peer(fam, art)
                   if not served and self.must_pass(oid) else '')
            implemented = (served or self.must_pass(oid)
                           or self._implemented(fam, art, oid))
            self._classify(fam, peer, oid, art, served, detail, why, implemented)
            self._key_forms(peer, fam, zip_tag, oid, served, rows, why)
            if served and oid in self.ours:
                ours += 1
                verdict = 'PASS (ours)'
            elif served:
                qual += 1
                comp = self._component_of(oid) if self.verbose else 'component'
                verdict = f'PASS (component: {comp})'
            elif self.must_pass(oid):
                verdict = f'NONCONF ({why})' if why else f'FAIL ({detail})'
            elif implemented:
                outside += 1
                verdict = f'N (implemented here: {detail})'
            else:
                unserved += 1
                verdict = f'skip (not served: {detail})' if detail \
                    else 'skip (not served)'
            if self.verbose:
                print(f'    {peer} [{fam}] {oid} {os.path.basename(art)}'
                      f'  ->  {verdict}')
        return n, ours, qual, unserved, outside

    def _key_forms(self, peer, fam, zip_tag, oid, served, rows, why=''):
        """Apply per-key-form results: compatMatrices CSV + FAIL/SKIP policy.

        A loadable key form that fails its check (wrong public key, failed
        signature, wrong secret/plaintext) is a FAIL for an artifact we must read.
        A form that does not load, or a failure on an artifact we only qualify, is
        informational -- the component's business -- printed only with -v and not
        counted as a SKIP (those count real environment gaps, not per-form detail).
        So is a failure on an artifact explained as peer non-conformance (*why*):
        the key forms are checked against that same non-conforming public key.

        compatMatrices rows are written only for the OIDs this provider serves:
        each row is the result of a composition it performs. A plain algorithm
        a component provider serves directly is that provider's result, not
        ours. Within that, no row means the check did not apply, N that it ran
        and failed.

        Private keys shipped as _seed, _expandedkey or _both are checked, but get
        no row: only plain ML-DSA and ML-KEM have these forms, our algorithms do
        not, and the corpus counts no such results for them. "consistent" (the
        private key belongs to the certificate) gets a row only if a plain
        _priv.der was checked. None of this applies to CMS, whose rows are about
        a message, not a key file.
        """
        no_row = set()
        if fam != 'cms':
            no_row.update(self.CHOICE_FORMS)
            if not any(t == self.PLAIN_FORM and ok is not None for t, ok in rows):
                no_row.add('consistent')
        left_out = [t for t, ok in rows if t in no_row and ok is not None]
        if self.verbose and oid in self.ours and left_out:
            print(f'    .. {peer}: {oid} checked, but no result row: '
                  f'{", ".join(left_out)} (this algorithm has no such key form)')
        for typ, ok in rows:
            if (self.compat_dir and ok is not None and oid in self.ours
                    and typ not in no_row):
                self._compat_row(peer, fam, zip_tag, oid, typ, ok)
            # A cert row is the primary check (handled by _classify) except for
            # a KEM, whose primary is decapsulation.
            if (typ == 'cert' and fam != 'kem') or ok:
                continue
            label = {'consistent': f'{peer}: {oid} key forms inconsistent with '
                                   f'the certificate',
                     'cert': f'{peer}: {oid} KEM certificate under the shipped '
                             f'trust anchors'}.get(typ, f'{peer}: {oid} key form {typ}')
            if ok is None:
                if self.verbose:
                    print(f'    .. {label}: ' + (
                        'no row (no anchors shipped, its key not loadable, or '
                        'not verified for a reason other than its signature, '
                        'e.g. no shipped anchor issued it)'
                        if typ == 'cert' else 'not loadable'))
            elif typ == 'cert':
                # Informational: the signature is the issuer's algorithm (a
                # component's). Our code's part, decoding the certificate's
                # key, is under "consistent".
                if self.verbose:
                    print(f'    .. {label}: signature does not verify')
            elif self.must_pass(oid) and why:
                if self.verbose:
                    print(f'    .. {label} failed: follows from the peer '
                          f'non-conformance above')
            elif self.must_pass(oid):
                self.no(label + ' failed its check')
            elif self.verbose:
                print(f'    .. {label} not handled by a component')

    # Artifact kinds: name, zip prefix, tag source, glob, probe, default peers,
    # minimum OpenSSL.  sig + kem share the 'certs' zip; cms is its own.
    def _kinds(self):
        return (
            ('sig', 'certs', self.round, '*' + SUF_TA,
             self.probe_sig, SIG_PEERS, (0, 0)),
            ('kem', 'certs', self.round, '*' + SUF_SS,
             self.probe_kem, KEM_PEERS, (0, 0)),
            ('cms', 'cms', self.cms_ver, KEMRI_GLOB,
             self.probe_cms, CMS_PEERS, (3, 6)),
        )

    def verify(self):
        self.hdr('Read/verify: pqc-certificates corpus by capability (no arcs)')
        print(f'  corpus: certs {self.round}, cms {self.cms_ver}   '
              f'openssl: {self._openssl_version()}')
        print(f'  providers: {self.providers}'
              + (f'   propquery: {self.propq}' if self.propq else '')
              + (f'   inside hybrid only: {self.comp_provs}'
                 if self.comp_provs else ''))
        print(f'  hybrid serves {len(self.ours)} OIDs (discovered at runtime)')

        for name, prefix, tag, pattern, probe, defpeers, minver in self._kinds():
            if self.ver < minver:
                self.note(f'{name}: skipped (needs OpenSSL '
                          f'{minver[0]}.{minver[1]}.0+, have '
                          f'{self.ver[0]}.{self.ver[1]})')
                continue
            peers = self.peers.split() if self.peers else defpeers.split()
            for peer in peers:
                d = self.fetch_peer(peer, prefix, tag)
                if d is None:
                    self.miss(f'{peer} [{name}]: no artifacts_{prefix}_{tag}.zip '
                              f'(unreachable / absent)')
                    continue
                expected = None
                if name == 'cms':
                    expected = self._cms_expected(d)
                    if not expected:
                        self.miss(f'{peer} [cms]: no {PLAINTEXT_FILE} '
                                  f'(cannot assert content)')
                        continue
                n, o, q, u, x = self._walk_kind(peer, d, name, f'{prefix}_{tag}',
                                                pattern, probe, expected)
                if n == 0:
                    self.miss(f'{peer} [{name}]: ships no {name} artifacts '
                              f'in {prefix}_{tag}')
                else:
                    self.ok(f'{peer} [{name}]: {o} PASS(ours), '
                            f'{q} PASS(component), {x} N(outside our OIDs), '
                            f'{u} not-served (of {n})')

        self._coverage()

    def check_peer_lists(self):
        """FAIL each producer that ships our OIDs in a kind its list omits.

        Reads every --producers zip of each kind (by file name only: the corpus
        names each artifact for its OID) and compares with the curated list;
        PEERS_EXCLUDED entries are printed with their reason instead.
        """
        self.hdr('Peer lists vs the corpus producers')
        for name, prefix, tag, pattern, _probe, defpeers, _minver in self._kinds():
            listed = set(defpeers.split())
            for peer in self.producers.split():
                if peer in listed or peer == OUR_PROJECT:
                    continue
                d = self.fetch_peer(peer, prefix, tag)
                if d is None:
                    continue            # ships no zip of this kind
                ours = {o for o in (file_oid(a) for a in glob.glob(
                            os.path.join(d, '**', pattern), recursive=True))
                        if _OUR_ARCS_RE.fullmatch(o)}
                if not ours:
                    continue
                why = PEERS_EXCLUDED.get((name, peer))
                if why:
                    print(f'  excluded  {name} {peer}: {why}')
                else:
                    self.no(f'{name} {peer}: ships {len(ours)} of our OIDs in '
                            f'{prefix}_{tag} but is not in the {name} peer list')
        for (name, peer), why in sorted(PEERS_EXCLUDED.items()):
            if peer not in self.producers.split():
                self.no(f'{name} {peer}: excluded ({why}) but no longer in the '
                        f'corpus; drop it from PEERS_EXCLUDED')

    @staticmethod
    def _coherence_files(fam, art):
        """The DER file(s) that must embed the artifact's filename OID."""
        if fam == 'kem':                       # _ss.bin itself carries no OID
            return privs(art[:-len(SUF_SS)])
        return [art]                           # sig cert / cms KEMRI blob

    def _component_names(self):
        """Loaded provider names other than hybrid (the qualification candidates)."""
        return [e.split('=', 1)[0] for e in self.providers.split()
                if e.split('=', 1)[0] != OUR_PROVIDER]

    def _component_of(self, oid):
        """Name the loaded component provider(s) that serve a qualified OID.

        Looked up in an OID->provider map built (once, lazily) by asking each
        non-hybrid provider which OIDs its own keys carry -- see _oids_served_by.
        'component' if none maps it (e.g. an OID whose alg the provider lists but
        cannot keygen).  Only called in --verbose, so the map cost is opt-in.
        """
        if self._component_cache is None:
            self._component_cache = {}
            for name in self._component_names():
                for o in self._oids_served_by(name):
                    self._component_cache.setdefault(o, []).append(name)
        return ','.join(self._component_cache.get(oid, [])) or 'component'

    @staticmethod
    def _cms_expected(d):
        f = glob.glob(os.path.join(d, '**', PLAINTEXT_FILE),
                      recursive=True)
        return f[0] if f else ''

    def _coverage(self):
        """Global per-OID partition + composite coverage lines + optional CSV."""
        comp_sig = comp_kem = 0
        n_ours = n_qual = n_unserved = n_outside = 0
        rows = []
        for oid in sorted(self._oidstat):
            st = self._oidstat[oid]
            is_ours = oid in self.ours
            served = bool(st['served'])
            if served and is_ours:
                status = 'ours'; n_ours += 1
                if _ARC_RE.fullmatch(oid):
                    if st['fam'] == 'sig':
                        comp_sig += 1
                    else:
                        comp_kem += 1
            elif served:
                status = 'qualified'; n_qual += 1
            elif self.must_pass(oid) and st['nonconf'] and not st['wrong']:
                status = 'peer-nonconformant'
            elif self.must_pass(oid):
                status = 'FAIL'
            elif st['outside']:
                status = 'failed-untriaged'; n_outside += 1
            else:
                status = 'not-served'; n_unserved += 1
            rows.append((st['fam'], oid, is_ours, len(st['ship']),
                         len(st['served']), status))

        print()
        print(f'  Coverage over {len(self._oidstat)} distinct corpus OIDs:')
        print(f'    served by hybrid (ours):       {n_ours}')
        print(f'    served by a component only:    {n_qual}')
        print(f'    implemented here, failed:      {n_outside}')
        print(f'    not served by anything loaded: {n_unserved}')
        print(f'  distinct composite OIDs verified: '
              f'sig {comp_sig}/{N_COMPOSITE_SIG_OIDS}, '
              f'kem {comp_kem}/{N_COMPOSITE_KEM_OIDS}')
        if self.csv_path:
            with open(self.csv_path, 'w') as f:
                f.write('family,oid,is_ours,peers_shipping,peers_served,status\n')
                for fam, oid, io, ns, nv, status in rows:
                    f.write(f'{fam},{oid},{int(io)},{ns},{nv},{status}\n')
            print(f'  wrote per-OID CSV: {self.csv_path}')
        if self._compat_files:
            print(f'  wrote {len(self._compat_files)} compatMatrices CSV(s) '
                  f'(consumer={self.csv_consumer}) under {self.compat_dir}')

    # ---- generate ----------------------------------------------------------

    def can_generate(self):
        if self.has_provider(OUR_PROVIDER):
            return True
        self.note(f'generate writes {OUR_PROJECT} composite artifacts: '
                  f'needs {OUR_PROVIDER} in --providers')
        return False

    def _hybrid_algs(self, flag):
        return self._list_algs(flag, OUR_PROVIDER)

    def generate(self):
        if not self.can_generate():
            return
        self.hdr(f'Generate: {OUR_PROJECT} composite artifacts + self-verify')
        certs = os.path.join(self.outdir, GEN_CERTS)
        cms = os.path.join(self.outdir, GEN_CMS)
        for d in (certs, cms):
            shutil.rmtree(d, ignore_errors=True)
        os.makedirs(certs)
        self._gen_sig(certs)
        self._gen_kem(certs)
        self._gen_zip(certs, '')
        if self.cms_enabled():
            os.makedirs(cms)
            self._gen_cms(cms)
            self._gen_zip(cms, GEN_CMS)
        else:
            self.note('cms generate skipped: needs OpenSSL 3.6.0+')

    def _oid_of(self, der):
        for o in _objects(der, self.openssl_bin):
            if _OUR_ARCS_RE.fullmatch(o):
                return o
        return ''

    def _gen_zip(self, d, prefix):
        """Zip directory d as d + '.zip', its entries under prefix/."""
        with zipfile.ZipFile(d + '.zip', 'w', zipfile.ZIP_DEFLATED) as z:
            for f in sorted(os.listdir(d)):
                z.write(os.path.join(d, f), os.path.join(prefix, f))

    def _gen_ta(self, name, alg, subj, key=None):
        """A self-signed `alg` trust anchor in the work dir: (key, PEM cert),
        self-verified, or None. Signed by `key`, or by a fresh key."""
        pem = os.path.join(self.workdir, f'{name}.pem')
        if key is None:
            key = os.path.join(self.workdir, f'{name}.key')
            if not self.oss_ok('genpkey', '-algorithm', alg, '-out', key):
                return None
        if (self.oss_ok('req', '-x509', '-key', key, '-subj', subj,
                        '-days', '3650', *GEN_TA_EXT, '-out', pem)
                and self.oss_ok('verify', '-no_check_time', '-check_ss_sig',
                                '-CAfile', pem, pem)):
            return key, pem
        return None

    def _gen_ee(self, base, alg, pub, ta):
        """base + SUF_EE: an end-entity certificate for the public key in file
        pub, issued by trust anchor ta = (key, PEM) and path-validated. Its PEM
        copy in the work dir, or '' on failure."""
        ext = os.path.join(self.workdir, 'ee.ext')
        with open(ext, 'w') as f:
            f.write(GEN_EE_EXT)
        pem = os.path.join(self.workdir, f'{alg}.ee.pem')
        ok = (self.oss_ok('x509', '-new', '-force_pubkey', pub, '-CA', ta[1],
                          '-CAkey', ta[0],
                          '-subj', f'/CN={OUR_PROJECT} {alg}',
                          '-days', '3650', '-extfile', ext,
                          '-outform', 'DER', '-out', base + SUF_EE)
              and self.oss_ok('x509', '-inform', 'DER', '-in', base + SUF_EE,
                              '-out', pem)
              and self.oss_ok('verify', '-no_check_time', '-CAfile', ta[1],
                              pem))
        return pem if ok else ''

    def _gen_keypair(self, alg, tag):
        """A fresh `alg` key: (private key file, DER SPKI file, OID on our
        arcs), or None when the key is not one of our composites."""
        key = os.path.join(self.workdir, f'{alg}.{tag}.key')
        pub = os.path.join(self.workdir, f'{alg}.{tag}.pub')
        if not (self.oss_ok('genpkey', '-algorithm', alg, '-out', key)
                and self.oss_ok('pkey', '-in', key, '-pubout', '-outform',
                                'DER', '-out', pub)):
            return None
        oid = self._oid_of(pub)
        return (key, pub, oid) if oid else None

    def _gen_sig(self, d):
        n = p = 0
        for alg in self._hybrid_algs('-signature-algorithms'):
            kp = self._gen_keypair(alg, 'sig')
            if kp is None:
                continue
            key, _, oid = kp
            n += 1
            base = os.path.join(d, f'id-{alg}-{oid}')
            ta = self._gen_ta(f'{alg}.ta', alg, f'/CN={OUR_PROJECT} {alg}',
                              key)
            if (ta is not None
                    and self.oss_ok('x509', '-in', ta[1], '-outform', 'DER',
                                    '-out', base + SUF_TA)
                    and self.oss_ok('pkey', '-in', ta[0], '-outform', 'DER',
                                    '-out', base + SUF_PRIV)):
                p += 1
                self._sig_tas[alg] = ta
            else:
                self.no(f'{alg} ({oid}) generated trust anchor')
        self._gen_report('signature', n, p)

    def _kem_anchor(self, alg):
        """Our composite signature trust anchor that issues `alg`'s KEM
        certificate (GEN_KEM_TA), as (key, PEM); None if there is none."""
        m = re.match(r'(?:mlkem|e?frodo)(\d+)', alg)
        issuer = GEN_KEM_TA.get(m.group(1)) if m else None
        if issuer is None:
            self.no(f'{alg}: no issuing trust anchor for its PQ parameter set '
                    f'(add it to GEN_KEM_TA)')
            return None
        ta = self._sig_tas.get(issuer)
        if ta is None:
            self.no(f'{alg}: its issuing trust anchor {issuer} was not '
                    f'generated')
        return ta

    def _gen_kem(self, d):
        n = p = 0
        for alg in self._hybrid_algs('-kem-algorithms'):
            kp = self._gen_keypair(alg, 'kem')
            if kp is None:
                continue
            key, pub, oid = kp
            n += 1
            base = os.path.join(d, f'id-{alg}-{oid}')
            ta = self._kem_anchor(alg)
            chk = os.path.join(self.workdir, f'{alg}.chk')
            if (ta is not None
                    and self.oss_ok('pkey', '-in', key, '-outform', 'DER',
                                    '-out', base + SUF_PRIV)
                    and self._gen_ee(base, alg, pub, ta)
                    and self.oss_ok('pkeyutl', '-encap', '-inkey', pub,
                                    '-pubin', '-keyform', 'DER',
                                    '-out', base + SUF_CT,
                                    '-secret', base + SUF_SS)
                    and self.oss_ok('pkeyutl', '-decap', '-inkey',
                                    base + SUF_PRIV, '-keyform', 'DER',
                                    '-in', base + SUF_CT, '-secret', chk)
                    and files_equal(chk, base + SUF_SS)):
                p += 1
            else:
                self.no(f'{alg} ({oid}) KEM certificate, or self-decapsulation '
                        f'of the generated ciphertext')
        self._gen_report('composite-KEM', n, p)

    def _gen_cms(self, d):
        ta = self._gen_ta('cms-ta', GEN_CMS_TA, f'/CN={OUR_PROJECT} '
                          f'{GEN_CMS_TA} CMS TA')
        if ta is None or not self.oss_ok('x509', '-in', ta[1], '-outform',
                                         'DER', '-out',
                                         os.path.join(d, 'ta.der')):
            # Fail hard: a silent note+return made 0/0 CMS look clean when
            # --providers had no source for the trust anchor (PR #227 review).
            self.no(f'cms generate: cannot create the {GEN_CMS_TA} trust '
                    f'anchor')
            return
        pt = os.path.join(d, PLAINTEXT_FILE)
        with open(pt, 'w') as f:
            f.write(PLAINTEXT)
        n = p = 0
        for alg in self._hybrid_algs('-kem-algorithms'):
            kp = self._gen_keypair(alg, 'cms')
            if kp is None:
                continue
            key, pub, oid = kp
            n += 1
            base = os.path.join(d, f'id-{alg}-{oid}')
            ok = self.oss_ok('pkey', '-in', key, '-outform', 'DER',
                             '-out', base + SUF_PRIV)
            ee = self._gen_ee(base, alg, pub, ta) if ok else ''
            ok = bool(ee)
            for suf, opts in GEN_KEMRI.items():
                if not ok:
                    break
                # -recip_kdf / -recip_ukm apply to the -recip before them
                ok = self.oss_ok('cms', '-encrypt', '-binary', '-in', pt,
                                 '-recip', ee, *opts, '-outform', 'DER',
                                 '-out', base + suf)
                r = self.oss('cms', '-decrypt', '-inform', 'DER',
                             '-in', base + suf, '-inkey', base + SUF_PRIV,
                             '-keyform', 'DER', check=False, capture=True)
                ok = ok and r.returncode == 0 and r.stdout == PLAINTEXT
            if ok:
                p += 1
            else:
                self.no(f'{alg} ({oid}) EE certificate, or an EnvelopedData '
                        f'variant that does not self-decrypt')
        self._gen_report('composite-KEM CMS', n, p)

    def _gen_report(self, noun, n, p):
        if n == 0:
            self.note(f'no {noun} algorithms available '
                      f'(needs OpenSSL 3.5+ + composite build)')
        else:
            self.ok(f'generated + self-verified {p}/{n} {noun} artifacts '
                    f'-> {self.outdir}')

    # ---- main --------------------------------------------------------------

    def run(self, argv=None):
        self.parse_args(argv)
        self.setup()
        try:
            if self.mode in ('verify', 'all'):
                self.discover_ours()
                self.verify()
            if self.mode in ('generate', 'all'):
                self.generate()
            if self.mode == 'peers':
                self.check_peer_lists()
            self.hdr(f'Summary ({self.mode})')
            print(f'  passed: {self.pass_count}   failed: {self.fail_count}'
                  f'   skipped: {self.skip_count}'
                  f'   peer non-conformance: {self.nonconf_count}'
                  f'   failed outside our OIDs: {self.outside_count}')
            sys.exit(0 if self.fail_count == 0 else 1)
        finally:
            self.cleanup()


if __name__ == '__main__':
    Corpus().run()
