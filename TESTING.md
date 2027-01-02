# Testing and benchmarking

The test suite, the cross-provider interop matrix, the CLI harness and the
benchmark. Build the provider first as described in the
[README](README.md#build), then run everything from the `build` directory.

All currently supported algorithms and their per-test coverage (which tests run,
pass or skip each algorithm, and why) are documented in
[test/TESTING.md](test/TESTING.md). What has to be re-run or re-checked for
each release is listed in [docs/release-checklist.md](docs/release-checklist.md);
[#301](https://github.com/baentsch/hybrid-provider/issues/301) is the completed
list for 0.1.0.

## Test

```sh
cd build
LD_LIBRARY_PATH=/path/to/openssl/lib OPENSSL_MODULES=. ./hybrid_test
LD_LIBRARY_PATH=/path/to/openssl/lib OPENSSL_MODULES=. ./hybrid_tls_test
```

(Both run under `ctest` as well; `ctest` runs the whole suite.)

A test whose prerequisites are all missing (an OpenSSL below its floor, no
provider serving its components) exits `HYBRID_TEST_SKIP` (defined in
[test/prov_util.h](test/prov_util.h)); `ctest` lists it under "did not run"
as *Skipped*, never as passed. A test that skipped some rows and passed others
passes and counts the skips in its `Results:` line; one that exercised nothing
and skipped nothing fails. See CONTRIBUTING.md
["Skips and notes in tests"](CONTRIBUTING.md#skips-and-notes-in-tests).

`hybrid_test` verifies:

- **KEM self-consistency** — generate, encapsulate, decapsulate within the
  hybrid provider
- **KEM cross-provider interop** — encapsulate/decapsulate across hybrid and
  default providers (both directions)
- **Key round-trip** — export/import public keys, verify byte-for-byte match
- **Signature self-consistency** — keygen, sign, verify within the hybrid
  provider
- **Signature wrong-message rejection** — verify fails on tampered messages
- **Cross-provider ML-KEM composition** — when
  [oqsprovider](https://github.com/open-quantum-safe/oqs-provider) is on the
  module path, the suite additionally composes each hybrid's ML-KEM component
  from it (via the `?provider=oqsprovider` component query) and verifies both
  self-consistency and interop with the default provider's native MLX hybrid,
  proving the oqsprovider-sourced ML-KEM is wire-compatible.
- **Cross-provider ML-DSA composition** — likewise, the ML-DSA component of each
  hybrid signature is composed from
  [oqsprovider](https://github.com/open-quantum-safe/oqs-provider) (when present)
  and verified for sign/verify round-trip. The default provider has no hybrid
  signatures, so there is no native counterpart to interop against — these are
  self-consistency checks.
  [oqsprovider](https://github.com/open-quantum-safe/oqs-provider) keeps its
  standalone ML-DSA enabled on OpenSSL 3.5+ (unlike its ML-KEM, which it disables
  there), so the oqs ML-DSA composition runs on 3.5.

`hybrid_test` checks a fixed interop set — the four MLX hybrid KEMs mandated as
the default-provider interop baseline (`X25519MLKEM768`, `SecP256r1MLKEM768`,
`MLKEM1024X448`, `SecP384r1MLKEM1024`; see "Testing Requirements" in `CLAUDE.md`)
plus a hybrid-signature sampler spanning each ML-DSA level and classical family
(`p256_mldsa44`, `rsa3072_mldsa44`, `p384_mldsa65`, `p521_mldsa87`). It is the
focused cross-provider set, not the whole inventory; the in-provider round-trip
(keygen + encaps/decaps with shared-secret match, and sign/verify) is exercised
across the **entire** inventory — every `HYBRID_KEM_LIST`/`HYBRID_SIG_LIST` row
(and the composite families) — by `hybrid_leakcheck_test` (below), which asserts
functional correctness, not just leak-freedom, as it drives each path.

Each cross-provider block is skipped (not failed) when
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) is not on the
module path, so the suite passes with the default provider alone and gains the
oqsprovider composition checks when it is present. To enable those, symlink
`oqsprovider.so` into the module directory (see `test/setup_oqs_interop.sh`).

Beyond `hybrid_test`, `ctest` runs the rest of the suite: signature certificates
over TLS 1.3 (`hybrid_cert_tls_test`), config-driven component selection
(`hybrid_config_test`), cnf-declared experimental hybrid KEMs
(`hybrid_define_kem_test`; `hybrid_define_first_use_test`, against stub providers,
for finding their component sizes on first use and for components that have a
declared name), private component contexts for Frodo/BIKE/HQC
(`hybrid_compctx_test`), SPKI/PKCS8 and raw-param round-trips
(`hybrid_encode_test`, `hybrid_param_test` — which also asserts that keygen,
encapsulate and sign draw randomness from the provider's own library-context
DRBG, by installing a deterministic test RAND in a private libctx), CMS
SignedData (`hybrid_cms_test`),
operation misuse negatives — missing key material, short buffers, malformed
signatures/ciphertexts — over every family (`hybrid_op_neg_test`), the dispatch
entry points no round-trip reaches — key/ctx dup, param introspection,
set_params guards (`hybrid_dispatch_test`), every registered dispatch function
called directly with hostile arguments — NULL pointers, NULL buffers with a
length, uninitialized or wrong-operation contexts, empty and public-only keys,
mistyped and oversized params (`hybrid_entry_guard_test`), malformed/oversize decoder input and
mismatched classical components (`hybrid_decode_neg_test`), allocation-failure injection — each provider
allocation failed in turn must fail closed and leak-free
(`hybrid_alloc_fail_test`, ctest label `slow`: run in CI's coverage and weekly legs, skip locally
with `ctest -LE slow`; `HYBRID_ALLOC_FAIL_EXHAUSTIVE=1` fails every occurrence
instead of a per-call-site sample),
component keys of other sizes than the tables, and no component provider that
imports a seed (`hybrid_component_check_test`, against a stub provider built into
the test, so it needs no oqsprovider),
TLS code-point parity (`hybrid_capability_test`), provider coexistence
(`hybrid_coexist_test`), cede-to-default withdrawal of the default provider's
hybrids (`hybrid_cede_test`), cede-to-providers withdrawal of what other named
providers serve (`hybrid_cede_providers_test`), robustness under adverse load and query/init
ordering (`hybrid_adverse_test` — merely activating the provider must not break
`SSL_CTX_new`; init tolerates being loaded before the default provider, being
activated twice, and a pre-registered colliding OID; the first fetch after load
resolves so the provider is never cached-disabled; retained algorithms never
overlap the default by name/OID/code point and ceding withdraws only what the
default actually serves; foreign key I/O is not shadowed; and repeated load
failure returns rather than hanging), concurrency / `fork()` / teardown stress
(`hybrid_threads_test`, below), the full cross-version matrix vs
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider)
(`hybrid_matrix_test`), hybrid digest-sign under a caller digest crossed with
oqsprovider, one-shot, streamed and through CMS SignedData
(`hybrid_oqs_digest_test`), the coverage
guard asserting every hybrid
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) advertises is
also served here (`hybrid_coverage_test`), the X-Wing KAT interop check that
decapsulates the `draft-connolly-cfrg-xwing-kem` reference ciphertexts and
matches the draft's shared secret (`xwing_kat_test`, vectors vendored in
`test/xwing_kat.txt`; each vector's 32-byte `sk` imports as the `seed`
parameter and must derive `pk` and decapsulate `ct` to `ss`, each vector's
`eseed` encapsulates to its exact `ct` and `ss`, and the expanded key must never
cross the API; a copied key keeps its seed (SKIP on 3.5.x, whose ML-KEM cannot
copy a key pair); it also decodes and re-encodes the draft's X.509 example keys,
`test/xwing_x509.pem`, byte for byte; 3.5+, SKIP below), the CFRG framework
check that tests every seeded row, X-Wing and the two experimental ML-KEM-1024
instances, against a reference written from `draft-irtf-cfrg-hybrid-kems`
(`hybrid_cfrg_test`: key from seed, derandomized encapsulation with the row's
label, decapsulation, suffix-free labels; 3.5+, SKIP below), the three instances
of `draft-irtf-cfrg-concrete-hybrid-kems` against the draft's vectors
(`cfrg_kat_test`; 3.5+, SKIP below), extraction of each component as a key of its
own, with the same bytes as inside the hybrid (`hybrid_extract_test`), the
`pkey -text` output of every key type (`hybrid_text_test`), the `HYBRID_LOG`
output for dropped groups and per operation (`hybrid_log_test`), the drop-in replacement test
over a
PQ-only [oqsprovider](https://github.com/open-quantum-safe/oqs-provider)
(`hybrid_replace_test`, below), and — with `-DHYBRID_COMPOSITE` — the composite
combiner, provider and RFC 10073 KAT tests (`composite_sig_test`,
`composite_sig_evp_test`, `composite_sig_kat_test`), the composite KEM combiner
and KAT tests (`composite_kem_test`; `composite_kem_kat_test`, run on the
composite ML-KEM and the composite FrodoKEM vectors), composite CMS `SignedData`
(`composite_sig_cms_test`, below) and the check of README.md's algorithm counts
against the tables (`hybrid_count_test`). Each self-skips cleanly when its
prerequisites are absent. The fuzz harnesses are described in
[docs/FUZZING.md](docs/FUZZING.md).

### Cross-provider methodology (`hybrid_methodology_test`)

Most of the suite pins `provider=hybrid` on every fetch. Two things a provider
that composes components from *whichever* provider supplies them must also
support are checked here (work-items item 15):

- **Pinned *and* unpinned resolution.** Each functional round-trip runs twice —
  once with the property query pinned to `provider=hybrid`, once with **no**
  property query — and both must pass, proving the provider's algorithms resolve
  through OpenSSL's normal implementation store, not only when explicitly pinned.
  Hybrid signatures are used, since the default provider ships no hybrid
  signatures and an unpinned fetch therefore resolves unambiguously here.
- **Config parameters without a `.cnf`.** The provider's configuration keys are
  set programmatically through `OSSL_PROVIDER_load_ex()`'s parameter array rather
  than a config-file section: the test loads with `cede-to-default=no` and
  confirms the provider then serves an MLX KEM it withdraws by default — the
  parameter was read and applied at init with no config file involved.

It draws all components from the default provider, so it needs no oqsprovider.

### Concurrency, fork and teardown (`hybrid_threads_test`)

Stresses the provider's shared/cached state (issue #43): the per-instance
cede-to-default runtime tables, the per-key size cache, and the provider
load/unload path. Four legs — many threads running keygen/encaps/decaps and
sign/verify with their own keys on one shared libctx; many threads operating on
the **same** key object (racing the first-use per-key size-cache fill); many
threads loading the provider into their own libctx, operating, and unloading; and
a `fork()`-then-operate leg. It uses `X25519MLKEM768` + `p256_mldsa44`, both
resolvable from the default provider on OpenSSL ≥ 3.5, so it needs no
oqsprovider. `hybrid_define_first_use_test` adds the one thing the provider
computes late and shares, the component sizes of a `define-kem` declaration:
threads released together must find them once and all get complete keys. Run both
under sanitizers:

```sh
# ThreadSanitizer (data races). setarch -R (wired into ctest) disables ASLR.
cmake -S . -B build-tsan -DOPENSSL_ROOT_DIR=/path/to/openssl -DHYBRID_TSAN=ON
cmake --build build-tsan --target hybrid-provider hybrid_threads_test hybrid_define_first_use_test
( cd build-tsan && ctest -R 'hybrid_threads_test|hybrid_define_first_use_test' --output-on-failure )

# It also runs in the full ASan/UBSan/LSan suite (-DHYBRID_SANITIZE=ON).
```

### Leak detection

In a `-DHYBRID_SANITIZE=ON` build, CMake gives every test `LSAN_OPTIONS` pointing
at `test/lsan.supp`, so a plain `ctest` reports leaks exactly as CI does. That
file suppresses only the un-instrumented PQ dependencies' one-time init state
(`liboqs`, `oqsprovider`). It has no `leak:libcrypto` rule: all provider heap
goes through `OPENSSL_malloc`, so such a rule would mask a leak in the
provider's own code too.

This needs every test to be **unload-clean**. `OSSL_LIB_CTX_free` does not drop
the reference `OSSL_PROVIDER_load` returned, so a provider still held that way is
torn down only at `OPENSSL_cleanup`, after LeakSanitizer's check, and all it holds
is reported as leaked. Tests therefore load through `hybrid_test_load()` and free
each libctx with `hybrid_test_libctx_free()` (`test/prov_util.h`), which unloads
that libctx's providers first. Unloading a provider also unmaps its module, so in a
sanitizer build `test/lsan_pin_components.c` keeps every role provider's module
mapped: state a component provider keeps for its module's lifetime stays
reachable instead of being reported.

`hybrid_leakcheck_test` is the systematic guard. It exercises **and frees**
every provider allocation path (keygen/free, raw import/export, `match`,
sign/verify, encaps/decaps, encode/decode) across the whole inventory (hybrid +
composite, each algorithm self-skipping when inoperable). A leak newly
introduced in any of those paths fails it, and fails any other test that reaches
the same path.

### Drop-in replacement over a PQ-only oqsprovider (`hybrid_replace_test`)

This ascertains that hybrid-provider can **fully replace**
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider)'s hybrids while
composing over it for the PQ primitives. It sets `OQS_CEDE_HYBRIDS` before
loading providers, so
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) withdraws every
hybrid KEM/signature (keeping the standalone PQ + classical components), then
asserts the version contract per running OpenSSL:

- **hybrid KEMs** — OpenSSL **3.0+** (always exercised),
- **hybrid signatures** — OpenSSL **3.2+** (skipped below),
- **composite signatures** — standardized (ML-DSA) tier OpenSSL **3.5+** (the
  draft mandates a *seed* private key, which needs the 3.5 seed API); experimental
  (Falcon/MAYO/CROSS/UOV/SNOVA/MQOM3) tier **3.2+** (raw private key, no seed API),
- **composite KEMs** — standardized (ML-KEM) tier OpenSSL **3.5+** (seed private
  key); experimental (FrodoKEM/BIKE/HQC) and prototype (composite FrodoKEM) tiers
  **3.2+** (raw private key, no seed API). Below 3.5 the standardized ML-KEM
  combos self-deactivate and only the other composite KEMs are served; the composite rows in `hybrid_test`
  (iterated under `-DHYBRID_COMPOSITE`) self-skip the rows it cannot serve on a
  given version.

The provider's encodable KEMs are also exercised as CMS `EnvelopedData` KEMRI
recipients (RFC 9629, `hybrid_cms_kem_test`): per composite combo, an in-process
encrypt → DER → decrypt round-trip plus a wrong-key negative, with the recipient
cert issued under a default-provider Ed25519 signer (a KEM key cannot self-sign).
No provider change is needed — OpenSSL's CMS layer auto-selects the KEM recipient
by probing `EVP_PKEY_encapsulate_init`. That auto-selection shipped with KEMRI in
OpenSSL **3.6.0** (3.5's CMS defaults a KEM key to key transport), so the whole
suite self-skips below 3.6 via a runtime capability probe rather than a version
check. KEMRI is **KEM-generic**, not composite- or ML-KEM-specific: any KEM with an
X.509 SPKI encoding can be a CMS recipient — plain native ML-KEM is the simplest
case (and is what the capability probe uses). The test therefore runs **both**
composite tiers to prove the path is primitive-generic: the standardized ML-KEM
combos (OIDs `.55..66`, PQ from the default provider on 3.5+) **and** the
experimental Frodo/BIKE/HQC combos (private OID arc, PQ from oqsprovider — loaded
optionally, so they self-skip when it is absent), exercising the same SPKI + KEMRI
path over non-ML-KEM PQ. Our MLX/X-Wing/SM2 TLS-group hybrids are excluded only
because they have no standalone X.509 key encoding (a serialization limit, not a
KEM one).

The composite **signature** family gets the `SignedData` counterpart in
`composite_sig_cms_test` (issue #109, the sibling of `hybrid_cms_test` for the
concat family and of the KEMRI test above): per composite combo — both the
standardized ML-DSA tier and the experimental tier — a self-signed cert →
`SignedData` sign → verify round-trip plus a tampered-content negative, in **both**
SignerInfo modes (signed attributes and `-noattr`), from OpenSSL 3.5. No digest is
passed: CMS takes the key's mandatory digest, the composite's prehash, and the test
checks it is the RFC 10082 §3.4 Table 1 digest, that the
`messageDigest` attribute is the prehash of the content, that a `-noattr`
signature verifies over the raw content outside CMS (`-noattr` signs by external
prehash), and that a signer naming another digest is refused. A peer's SignerInfo
that names the other digest but is otherwise valid is rejected on verification
(RFC 10082 §5); an ordinary ECDSA co-signer puts that digest into the
SignedData's `digestAlgorithms`, and the same construction with the prehash must
verify. The draft's Appendix B example is
verified in `composite_sig_kat_test` (K9). The direct streaming message-signature
round-trip stays as coverage of that API. Signing binds to the composite key
(`provider=hybrid` at keygen), so a co-loaded oqsprovider cannot shadow it.

Cross-implementation interop for the composite KEM lives in **opt-in harnesses**
— not wired into `ctest`, because each needs resources `ctest` cannot assume (a
peer binary, network access, an external corpus, and — for the CMS harnesses —
OpenSSL **3.6.0+**). Each self-skips cleanly (exit 0) when its prerequisites are
absent, and FAILs only on a real mismatch:

- **`test/pqc_kem_cms_interop.sh`** — **both-way** CMS KEMRI interop against
  [kemri_toy](https://github.com/carl-wallace/kemri_toy) (an independent
  RustCrypto RFC 9629 tool), fully local. It drives the **full standardized matrix
  that the provider serves** (discovered at run time — no frozen combo list that
  could go stale as kemri_toy evolves), handing kemri_toy our cert/key so it needs
  no `--kem` name: per combo kemri_toy encrypts → we decrypt, and we encrypt →
  kemri_toy decrypts. kemri_toy implements composite-kem **-12** and we
  `draft-ietf-lamps-pq-composite-kem-24`, so it classifies honestly:
  `OK` (both agree), `SKEW` (differ yet our output is re-checked self-valid,
  so a real regression still fails), `SKIP` (kemri_toy
  errors on the combo — `*` if its `--help` advertises the combo yet it still
  errored, so the discrepancy stays visible). Representative run: 7 OK, 1 SKEW
  (`.56`), 4 SKIP (`.61`/`.64` absent; `.58`/`.65` advertised-but-errored), 0 FAIL.
- **`test/pqc_corpus_interop.py`** — one **capability-driven** read of the IETF
  Hackathon pqc-certificates corpus covering all three overlaps in a single walk:
  composite-signature trust-anchor certs (`sig`, `verify`), raw composite-KEM
  decaps vectors (`kem`, `_ciphertext.bin` + `_ss.bin`, 3.5+), and composite-KEM
  CMS **`cms_v3`** KEMRI `EnvelopedData` (`cms`, 3.6+). Rather than filter the
  corpus to a curated OID arc, it asks per artifact *can anything loaded handle
  this?* and partitions each OID into **ours** (hybrid serves it → must
  verify/decaps/decrypt, else FAIL — the composite arc is must-pass even before
  `COMPOSITE_*_LIST` grows), **qualified** (a loaded component handles it — so
  loading e.g. `oqsprovider` qualifies its plain-PQ algs against the corpus for
  free), **peer non-conformance** (a must-read artifact that breaks a spec rule
  we enforce, found in its own bytes and named; it does not fail the run, while
  an unexplained unread must-read artifact stays a FAIL), or **not-served**
  (nothing loaded can — informational). "Served" means
  the operation completed to the right answer, not that the key merely parsed, so
  an unsupported-but-parseable algorithm is correctly not a false FAIL.
  Representative run, 0 failures: `sig` **18/18** OIDs from 12 draft-19 providers,
  `kem` **12/12** from six impls, `cms` **12/12** from two draft-18 impls; plain
  ML-DSA/ML-KEM/SLH-DSA come out *qualified* (default provider). `--providers`
  chooses what to load, `--csv` writes the per-OID table, `--strict` makes an
  unreachable peer or an unreadable composite OID a FAIL; a `generate` mode emits
  our own `sig`/`kem`/`cms` artifacts (+ self-verify) for a
  `providers/hybrid-provider/` submission. See
  [docs/pqc-corpus-interop.md](docs/pqc-corpus-interop.md).

`test/pqc_corpus_neg_test.py` (ctest `pqc_corpus_neg_test`, 3.5+, needs Python 3)
checks that tool offline: a trust anchor whose signature was corrupted must be
refused, both when read from a peer and when we generate it, and a key shipped
in a form its algorithm does not have gets no result row. A KEM certificate whose
trust anchor matches only by name or only by key identifier must count as
verified exactly when that anchor signed it. The certificates we generate must be
linked to their issuer by key identifier.

`test/pqc_corpus_interop.py` also runs weekly in
`.github/workflows/pqc-certs-interop.yml`, via `scripts/check-pqc-certs-drift.sh`.
That script drives its `generate` (for the composite OIDs our encoder emits) and
`--strict verify`, diffs those OIDs against the corpus's canonical
`docs/oid_mapping.md`, and flags a newer artifact round. Under `--strict` an
unreachable peer, or a composite OID we cannot read, is a FAIL; a must-pass
artifact whose embedded OID is not the one its filename names
(`test/pqc_corpus_common.py`) also FAILs instead of being counted under the wrong
OID. The report ends with two informational parts: the peer non-conformance
lines, and a per-peer coverage table (which of our OIDs each peer ships). On drift the job opens a `pqc-certs-drift` tracking issue.
Run it locally with the same `OPENSSL_BIN` / `OPENSSL_LIBPATH` / `MODULE_DIR` the
tool takes; it exits 0 in sync, 1 on drift, and 2 on a tooling error.

X-Wing has its own cross-implementation harness, against BoringSSL.
`test/xwing_peer.c` puts one X-Wing implementation behind a raw-bytes command
line (`pk`, `encap`, `decap`, in hex). It is built twice: as `xwing_peer` on this
provider (CMake target), and against BoringSSL as `xwing_peer_boringssl`
(`test/setup_boringssl_interop.sh`, which builds BoringSSL from source into
`.interop/`). The two can't share a process because BoringSSL and OpenSSL
define the same symbols. `test/xwing_interop.sh <peer> [rounds]` crosses them,
on fresh random keys each round:

- one seed gives the same public key;
- one public key and `eseed` give the same ciphertext and secret
  (`EncapsulateDerand`);
- each side's encapsulation decapsulates to the same secret on the other side.

Then once:

- an encapsulation key failing the FIPS 203 §7.2 check must be refused by both;
- a low-order X25519 point in `ct_X` or `pk_X` may be refused or not
  ([xwing-kem#28](https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem/issues/28)).
  If the two sides behave differently, that's reported as a NOTE; if both
  return secrets that differ, that's a FAIL.

It exits 0 on a pass, 1 on an interop failure, 2 on a setup error and 77 when
our side serves no X-Wing (OpenSSL below 3.5). It runs weekly in
`.github/workflows/xwing-interop.yml`, which files an `xwing-interop` tracking
issue on failure. Run it locally:

```sh
./test/setup_boringssl_interop.sh
./test/xwing_interop.sh build/xwing_peer_boringssl
```

### Components from a PKCS#11 token (`hybrid_pkcs11_test`)

`hybrid_pkcs11_test` takes the components from PKCS#11 tokens through OpenSSL's
pkcs11-provider (USAGE.md,
[Components from a PKCS#11 token](USAGE.md#components-from-a-pkcs11-token)).
ctest runs it once per configured token (`hybrid_pkcs11_test_<kind>`):

| Token | Its cryptography | What it shows |
|---|---|---|
| `kryoptic`: Kryoptic | OpenSSL, its only backend (linked dynamically, as here, or statically, or as its FIPS provider): the same build the default provider uses | the PKCS#11 path works |
| `softokn`: NSS softokn | NSS's own: freebl, with libcrux for ML-KEM and ML-DSA; no OpenSSL, wolfCrypt or liboqs | the same, and its cross checks against the default provider compare two independent implementations |

Each run makes a fresh token in a temporary directory and sets its user PIN
through the module's own PKCS#11 interface (`C_InitToken` with an SO PIN on
Kryoptic, the empty SO PIN of a new NSS database on softokn, then `C_InitPIN`),
with random PINs that live only in the token directory and are never printed.
Then it runs every row of every family (hybrid KEMs and signatures, and the
composite KEMs and signatures when built with `HYBRID_COMPOSITE`; two or three
components) under four slot setups. A setup says which provider serves each
kind of component, and each slot of a row (`alg1-propquery`,
`alg2-propquery`, `alg3-propquery`) follows the kind of its component:

| Setup | Classical | Standardized PQ | Experimental PQ | What runs |
|---|---|---|---|---|
| token | token | token | experimental-PQ provider | keygen and operations, cross vs default, TLS, private-key export refused |
| mixed | token | default | experimental-PQ provider | the same |
| mixed, swapped | default | token | experimental-PQ provider | the same |
| control | default | default | experimental-PQ provider | only the limits (private-key export, encapsulation to the key pair), which must work there |

The providers come from the role lists: classical, standardized PQ and
experimental PQ. ctest sets the first two to the token provider; each must
name exactly one provider, or the test fails. Each
experimental-PQ component comes from the first provider of the third list that
offers it, so every provider added to that list serves what it has. Today the
list is oqsprovider, made PQ-only with `OQS_CEDE_HYBRIDS=1`: it serves the
components no token has (FrodoKEM, BIKE, HQC, Falcon, MAYO, ...). A
component's kind is probed: classical by the frozen list in `avail_util.h`,
standardized PQ if the default provider serves it (ML-KEM, ML-DSA, SLH-DSA),
experimental otherwise. A row with no component on the token in a setup (an
ML-DSA + SLH-DSA signature under "mixed", say) runs only under control.

A row whose PQ components are all experimental puts only its classical
components on the token, and rows without experimental components mostly run
the same ones there already. So under a setup with the token such a row runs
only if it puts a classical component (with its curve or modulus) on the token
that no other row of its family has run there, or if no row of its family has
yet run with its experimental-PQ provider. The first row of each family from
each experimental-PQ provider therefore still runs, and rows mixing token and
experimental components (`HQCKEM192MLKEM768X25519`, `mldsa65_falcon1024`)
always run. Every row still runs under control. The test prints how many rows
each setup leaves to control for either reason. For each row:

- **Operations:** a KEM keygen, encapsulation to a public-only copy and
  decapsulation; a signature keygen, sign, and verify with the key and with a
  public-only copy (in the token provider a public-key object).
  `HYBRID_LOG=ops` must name each slot's provider for every component.
- **Both components bound:** a round trip also passes when one component is
  ignored, so each component is changed on its own. For a KEM row, each
  component's part of the ciphertext (split as the size tables say) is
  replaced by that part of a second encapsulation, and decapsulation must fail
  or give another secret. A spliced part is valid by itself, an EC point
  included. Where the combiner also hashes part of the ciphertext (X-Wing, the
  CFRG frameworks, composite ML-KEM), a spliced part changes the secret through
  the hash as well, so there the splice shows that the part is used, not that
  its component's secret is; the KATs pin those combiners. For a signature
  row, the public-only copy must refuse the signature over a changed message
  and with one byte changed in either component signature: the first byte of
  the first (past a hybrid's length prefix) and the last byte.
- **Platform twin** (signature rows): the same slots with every token
  component taken from the default provider instead. The twin verifies the
  token's signature, and a public-only copy of the twin's key verifies the
  twin's signature on the token. That crosses each token component with
  OpenSSL's own ML-DSA, ECDSA, EdDSA or RSA, both ways, which is an
  independent check on softokn.
- **Cross vs default:** where the default provider serves the same hybrid (the
  CLAUDE.md baseline), it encapsulates to our key and we decapsulate, then the
  reverse. The shared secrets match byte for byte, and each side's public key
  imports into the other and exports unchanged.
- **TLS:** where the default provider serves the group under the same name, a
  TLS 1.3 handshake against a default-only server (`tls_util.h`).
- **Private-key export:** with a component in the token provider, the hybrid
  private key exports neither as raw parameters nor as a PKCS#8 file, while
  the public key does. This is pkcs11-provider's behaviour for every token: it
  creates private keys sensitive (`CKA_SENSITIVE`) and its key export never
  hands out a private key. Under the control slots both exports work, which
  shows the refusal comes from the token provider.
- **Encapsulation to the key pair** (KEM rows): encapsulating to the hybrid key
  pair itself, not to a public-only copy, fails when a key-exchange component
  (X25519, X448, ECDH) or a composite's RSA-OAEP half is in the token provider,
  and works otherwise: with only ML-KEM on the token, and under the control
  slots. pkcs11-provider takes only a public-key object as the peer of a key
  exchange, and encrypts with the key object it is given, for a key pair the
  private one.

After the rows, with every key and context freed, the test opens the token
through its PKCS#11 module as the user and requires private-key objects on it
(`CKA_TOKEN`): a generated component key is a token object and stays there.
pkcs11-provider generates asymmetric keys that way and has no session-only
option for them, so every key generated through the token, a TLS key share
included, is left on it (some 200 after one run).

A row skips only when a slot's provider lacks a capability it needs:

- one of its components: the key type is missing, or the token cannot
  generate the component. pkcs11-provider's key types are a fixed list and a
  PKCS#11 key type covers several curves, so each token-side component is
  probed by generating a key. A component that does not generate skips only if
  it is one of the token's listed gaps (its entry in the test's token table:
  brainpool on both tokens, X448 and Ed448 on softokn); any other generation
  failure fails the row, and so does a listed gap that generates. A listed gap
  no row probes during the run fails the test, so the list holds nothing
  stale;
- the twin-to-token direction of the platform twin, when the token does not
  verify with a public key imported from elsewhere: each token component is
  then probed with a platform-made key and signature, and the direction skips
  only for a listed `imported:` gap (Ed25519 on softokn); a probe that verifies
  a listed gap, or fails an unlisted component, fails the row;
- for a seed-keyed row (X-Wing and the CFRG framework rows): this provider
  holds the seed and imports the component keys it expands from it, so the
  token-side provider must build a usable key from an imported private value.
  pkcs11-provider does not: an X25519 or EC private key imports only with its
  public key, and an ML-KEM one only as the expanded private key
  (`OSSL_PKEY_PARAM_PRIV_KEY`, with `OSSL_PKEY_PARAM_ML_KEM_SEED` read only
  beside it), while this provider hands an ML-KEM component over as its seed
  (`seed_expand` in `hybrid_keymgmt.c`). So these rows skip in the token slots
  and run in the control slots. A provider
  that can take such keys runs them in full; their private key is then the
  seed, which this provider holds and exports like any other.

The test is off by default. `test/setup_pkcs11_interop.sh` builds, from the
pins in `test/pkcs11_pins.env`:

- pkcs11-provider (meson) and Kryoptic (cargo, `--features pqc`) against
  `OPENSSL_PREFIX`; it checks that both resolve libcrypto from that prefix.
  Kryoptic has no `Cargo.lock` upstream, so its crate versions resolve at
  build time;
- NSS with NSPR from the Mozilla release tarball, checked against its
  SHA-256, with NSS's `build.sh` (gyp + ninja); it checks that softokn
  resolves every NSS library from its own directory (RUNPATH) and links no
  libcrypto, so a system NSS is never used.

It links `pkcs11.so` into the build directory and prints the CMake options
(`HYBRID_TEST_PKCS11_TOKENS`, a list of `<kind>=<module>`). oqsprovider comes
from `test/setup_oqs_interop.sh` (the pins in `test/oqs_pins.env`), which
links `oqsprovider.so` there too. Once enabled, a test fails if it cannot load
its token module, the token provider or oqsprovider, or if a slot setup with a
component on the token passes no check. It needs OpenSSL 3.5 or
later, because Kryoptic's ML-KEM / ML-DSA call OpenSSL's native ones. Run it
locally:

```sh
OPENSSL_PREFIX=/path/to/openssl ./test/setup_pkcs11_interop.sh   # prints the options
OPENSSL_PREFIX=/path/to/openssl ./test/setup_oqs_interop.sh
cmake -S . -B build -DOPENSSL_ROOT_DIR=/path/to/openssl \
      $(cat .interop/pkcs11/cmake-options)
cmake --build build --target hybrid-provider hybrid_pkcs11_test
ctest --test-dir build -R hybrid_pkcs11_test_ -V
```

It runs weekly and on dispatch in `.github/workflows/pkcs11-interop.yml`, which
caches OpenSSL, the PKCS#11 stack, liboqs and oqs-provider and files a
`pkcs11-interop` tracking issue on failure. It is not a push/PR job.

All composite tests run only when built with the composite family
(`-DHYBRID_COMPOSITE`).

The Frodo/BIKE/HQC hybrids make the "PQ from
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider)" claim concrete
(their PQ base exists nowhere else). `OQS_CEDE_HYBRIDS` is oqsprovider's own
switch. In CI (`.github/workflows/ci.yml`) the weekly job runs this across
OpenSSL 3.0 / 3.2 / latest / master (against liboqs/oqs-provider `main`), and the
fast push/PR job also exercises it on 3.4 + latest — so the contract is proven
per regime. The test **fails** when
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) is absent, and
when it is present but not honoring the lever (patch missing or drifted), so the
weekly drift watcher goes red.

`hybrid_coverage_test` guards against drift at *test* time (against a built
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider)); a lightweight
companion, `scripts/check-oqs-hybrid-drift.sh`, does the same as a buildless
source diff against any
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) ref. A scheduled
workflow (`.github/workflows/oqs-hybrid-drift.yml`) runs it weekly against
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) `main` and opens
a tracking issue if upstream adds a hybrid this provider does not yet serve.

The spec revisions the tree cites and the reference vectors it vendors are held
to `test/spec_pins.txt`, the one record of the pinned draft revisions, by
`scripts/check-spec-drift.py` (`.github/workflows/spec-drift.yml`). Every push
and PR checks that each `<draft>-<rev>` citation in a tracked file is at its pin
(`pins`, offline), and that every data file under `test/` either declares
itself vendored with a `regenerate:` line naming its regeneration script or is
listed as ours in the script's `NOT_VENDORED` (`inventory`, offline), so a copy
added by hand fails. A push or PR touching the pins, a `test/regen_*.py` or a
vendored file also checks that each vendored file equals its regeneration
script's output at the pin (`vendored`). The weekly run adds `upstream`: the
IETF datatracker lists no newer revision of a pinned draft and no RFC, and no
newer upstream commit changes the vectors of a source pinned to a commit (the
composite FrodoKEM vectors: they can change while the draft revision stays). On drift
it opens a `spec-drift` tracking issue. Run all four locally with
`python3 scripts/check-spec-drift.py`; it exits 0 in sync, 1 on drift, and 2
on a tooling error.

Every link in the repository is checked weekly by `scripts/check-links.py`
(`.github/workflows/link-check.yml`): the outward URLs in all tracked files,
comments and scripts included, and the links between our own files, with their
`#` anchors. YouTube videos are looked up through oEmbed, because the page of
a missing video still loads. A stale link opens a `stale-links` tracking
issue, which follows the current list and closes once no link is stale. A
server error or timeout counts only if a second try, 15 minutes later in the
weekly run, fails too. A site that refuses automated requests is listed as
unverified, not stale, and every skipped URL is listed with its reason. Run it
locally with `python3 scripts/check-links.py [file ...]`; it exits 0 with no
stale link, 1 with stale links, and 2 on a tooling error.

`hybrid_tls_test` verifies **TLS 1.3 handshake interop**: an in-process
handshake between two `OSSL_LIB_CTX`s connected by memory BIOs, with one peer
sourcing the hybrid MLX group from the hybrid provider (via `?provider=hybrid`)
and the other from the default provider. For each of the three groups with a
standardized TLS codepoint (`X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`), in both directions, it asserts the handshake completes,
the negotiated group matches, and both peers derive identical exported keying
material — proving wire compatibility end to end (12/12). `MLKEM1024X448`
(`0x11EF`) is handshaken against the default provider from OpenSSL 4.2, which
added the group; before 4.2 the default provider serves it only as
`X448MLKEM1024`, a KEM without a group, which `hybrid_test` crosses.

To exercise the same interop through the `openssl` command line — and to select
component providers by **configuration alone** (no code), via the hybrid
provider's `alg1-propquery` / `alg2-propquery` config keys — see the
[CLI harness](#cli-harness-testhybrid_scenariossh) below and
[Selecting component providers](USAGE.md#selecting-component-providers-alg1-propquery--alg2-propquery--)
in the usage guide.

### CLI harness (`test/hybrid_scenarios.sh`)

A configurable shell harness drives the same TLS interop through the `openssl`
command-line tool, with provider selection via flags or a config file:

```sh
test/hybrid_scenarios.sh all                       # info + TLS handshakes
test/hybrid_scenarios.sh --hybrid-provider hybrid tls
test/hybrid_scenarios.sh --extra-provider oqsprovider --pq-provider oqsprovider info
test/hybrid_scenarios.sh --use-config tls          # drive via generated openssl.cnf
test/hybrid_scenarios.sh config > my.cnf           # emit the openssl.cnf
test/hybrid_scenarios.sh --config settings.conf all
```

It selects the **hybrid** provider (`hybrid` vs `default`) per peer and runs
`s_server`/`s_client` handshakes for each group, both directions plus
hybrid↔hybrid. `--pq-provider`/`--classic-provider` (property names) and
`--extra-provider` (module name) configure component sourcing for the
`info`/`config` views. Run `test/hybrid_scenarios.sh --help` for all options.

Independent per-component provider selection is available via the
provider's **config keys** `alg1-propquery` / `alg2-propquery` (see
[Selecting component providers](USAGE.md#selecting-component-providers-alg1-propquery--alg2-propquery--))
— including on the TLS path, where a single CLI `-propquery` cannot express it.
Signature key files serialize as SPKI/PKCS#8 (always built), and hybrid-KEM key
files when `HYBRID_KEM_ENCODERS=ON` for the few KEMs with an assigned OID; those
round-trips are covered by `hybrid_encode_test` / `hybrid_kem_encode_test`. Only
the MLX KEM groups (which have no key-file encoders anywhere) stay non-reproducible
as CLI key files.

KEM key-file encoders are off by default in both providers, so they are tested
in a build of their own. The tests with parts that need them carry the ctest
label `kem-encoders`. The default build runs them with those parts skipped,
saying so. A second build, with `-DHYBRID_KEM_ENCODERS=ON` and beside an
oqsprovider built with KEM encoders (`OQS_KEM_ENCODERS=ON
./test/setup_oqs_interop.sh`, which builds into its own directory), runs
`ctest -L kem-encoders`. There a missing encoder in either provider is a FAIL.
CI runs both builds.

**Decoder provider selection changed in OpenSSL 3.5.** When the hybrid provider
and [oqsprovider](https://github.com/open-quantum-safe/oqs-provider) are co-loaded
and both register the same KEM keytype name + OID (the standardized MLX and
`mlkem512` rows below 3.5, before those cede to the default provider), the
`provider=` query on `OSSL_DECODER_CTX_new_for_pkey()` is only honoured from
OpenSSL **3.5**. On **3.4** it is ignored entirely — even a bogus `provider=` is a
no-op — so a decoded key is owned by whichever provider the decoder chain reaches
first (observed: SPKI → oqsprovider, PKCS#8 → hybrid), regardless of the requested
property. `hybrid_kem_encode_test` therefore pins each encapsulate/decapsulate to
the decoded key's **actual** owning provider (`EVP_PKEY_get0_provider()`), not the
property it asked the decoder for; otherwise the KEM fetch crosses providers and
`evp_kem_init` fails with "operation not supported for this keytype" on 3.4. The
round-trip still proves the serialized key is consumable and that its shared
secret matches the original. In real drop-in deployments the ambiguity does not
arise, because ceding leaves only one provider serving a given name.

The hybrid provider's settings exist only in an `openssl.cnf` (see
[Configuration](USAGE.md#configuration) in the usage guide), so the CLI harness
always drives the hybrid side via `OPENSSL_CONF` and passes no `-provider` flags
for it.


## Interop tests need oqsprovider

The tests take the providers they compose with or interoperate against from
three role lists (issue #221; `test/prov_util.h`), each a space-separated list of
provider names with a CMake cache default, overridable per run by the
environment variable of the same name:

| Role | Variable | Default | Used as |
|---|---|---|---|
| experimental peers | `HYBRID_TEST_EXP_PEERS` | `oqsprovider` | research PQ components; same-name interop peer |
| standardized PQ | `HYBRID_TEST_STD_PQ_PEERS` | `default` | ML-KEM / ML-DSA / SLH-DSA components; interop peer for the standardized hybrids |
| classical | `HYBRID_TEST_CLASSIC_PROVIDERS` | `default` | EC, X25519/X448, RSA, Ed25519/Ed448 components |

Every test context still loads `default` as the platform base (digests,
certificate signing, DRBG); a role provider is preferred over it by name. For
example, below 3.5 `HYBRID_TEST_STD_PQ_PEERS=oqsprovider` crosses the MLX groups
against oqsprovider.

A test whose purpose is
interop with the experimental peers **fails** if one cannot load, because a run that cannot
reach its peer has tested nothing: `hybrid_matrix_test`, `hybrid_oqs_test`,
`hybrid_encode_test`, `hybrid_kem_encode_test`, `hybrid_coverage_test`,
`hybrid_capability_test`, `hybrid_compctx_test`, `hybrid_coexist_test`,
`hybrid_oqs_digest_test`, `hybrid_tls_test`, `hybrid_cert_tls_test`
(`hybrid_test_roles_require(ctx, HYBRID_TEST_EXP, …)` in `test/prov_util.h`;
every role helper there takes a mask of `HYBRID_TEST_STD` / `_EXP` / `_TRAD`). `hybrid_replace_test` and
the `tls-compctx` and `sig-interop` scenarios are specifically about
oqsprovider and require it by name. Within them, a row a peer doesn't offer is
skipped for that peer (its algorithm set varies by version and build); a row it
offers must work, since a failing keygen or operation there is a FAIL
(`hybrid_test_offers`). Tests that only need the peers as component sources load
them best-effort (`hybrid_test_roles_load(ctx, HYBRID_TEST_ALL)`) and self-skip rows whose components
are absent.
Every CI job that runs them builds oqsprovider as a required step. Locally,
`test/setup_oqs_interop.sh` builds it and links it into the build directory.

Tests that only use oqsprovider as an optional source of PQ components (e.g.
`hybrid_cms_test`, `hybrid_sizes_test`) still skip the rows that need it.

## Test results record (CI)

This is not code coverage (line and branch coverage is the separate, post-merge
`Code coverage` job, gcov + gcovr). Passing is not enough: a test can keep passing while it quietly stops
exercising rows, e.g. because a peer no longer loads or a new path skips.
Each `OpenSSL … (release)` CI job therefore keeps a record of what every test
did. It uploads ctest's `Testing/Temporary/LastTest.log` (every test's full
output, written on every run) and `coverage.json`, the per-test counts that
[`scripts/coverage_summary.py`](scripts/coverage_summary.py) reads from each
test's summary line (`Results: P/T passed, F failed, S skipped` and the few
other formats it lists). Off `main`, the job compares its counts with the
`main` record of the same job at the commit the tested tree branched from
(on a pull-request run, `main`'s tip; a docs-only commit has no record, so its
nearest ancestor's is used). A branch behind `main` is therefore not blamed for
what `main` gained since. A test that is gone, passes fewer checks
or skips more fails the run, and the step summary lists every change. An
intended drop is allowed, on push and pull-request runs alike, with
`[coverage-drop-ok]` in the head commit message
or the PR label `coverage-drop-ok`. Locally:

```sh
python3 scripts/coverage_summary.py summarize build/Testing/Temporary/LastTest.log -o new.json
python3 scripts/coverage_summary.py compare old.json new.json
```

A new test should end with a `Results:` line so its counts are tracked; one
without a recognised summary is tracked by its ctest status alone.

## Code coverage

Line, function and branch coverage of the provider sources (the top-level `*.c`;
tests are not counted) uses gcov instrumentation and a
[gcovr](https://gcovr.com) report:

```sh
pip install gcovr            # or: apt install gcovr
cmake -S . -B build-cov -DOPENSSL_ROOT_DIR=/path/to/openssl -DHYBRID_COVERAGE=ON
cmake --build build-cov
ctest --test-dir build-cov -LE bench      # any subset; counters accumulate
cmake --build build-cov --target coverage # summary on stdout
#   -> build-cov/coverage/index.html  (per-file, per-line drill-down)
#   -> build-cov/coverage.xml         (Cobertura, for CI/IDE tooling)
cmake --build build-cov --target coverage-reset  # zero counters for a fresh run
```

A fresh build dir has no oqsprovider. Link it in first with
`BUILD_DIR=build-cov ./test/setup_oqs_interop.sh` (or symlink an existing
`oqsprovider.so` into it). Without it, the oqsprovider interop tests fail (see
[Interop tests need oqsprovider](#interop-tests-need-oqsprovider)), and the
tests that only use it as an optional PQ source skip rows, which understates
coverage by several points.

The CLI scenario tests count too: the module links libgcov statically, so the
uninstrumented `openssl` binary records coverage when it loads it. Counters are
updated atomically (`-fprofile-update=atomic`) because the concurrency tests hit
the same code from several threads. `HYBRID_COVERAGE` needs `-O0`, so it cannot
be combined with `HYBRID_SANITIZE`, `HYBRID_TSAN` or `HYBRID_HARDEN`. For a clang
build, point gcovr at the matching tool with
`-DHYBRID_GCOV_EXECUTABLE="llvm-cov gcov"`.

CI's `coverage` leg runs this post-merge and on `workflow_dispatch`. It writes
the summary to the job summary and uploads the HTML report as the
`coverage-report` artifact. The leg only reports and enforces no threshold.
Post-merge runs also upload `coverage.xml` to
[Coveralls](https://coveralls.io/github/baentsch/hybrid-provider) for the trend
and badge. That upload never fails the job.

## Benchmark

`hybrid_bench` times `X25519MLKEM768` (keygen, encapsulate, decapsulate) across
three configurations, skipping any the running OpenSSL/provider mix can't
satisfy:

1. **default provider** — OpenSSL's native MLX hybrid (needs 3.5+)
2. **hybrid provider** — both components (X25519 + ML-KEM) from the default
   provider (needs 3.5+)
3. **hybrid provider** — X25519 from the default provider, ML-KEM from
   [oqsprovider](https://github.com/open-quantum-safe/oqs-provider) (needs
   OpenSSL 3.4.x + oqsprovider)

It additionally times a representative slice of the wider inventory — ML-KEM,
FrodoKEM and HQC hybrid KEMs, and ML-DSA, Falcon, MAYO and SNOVA hybrid
signatures — with the PQ component sourced from the default provider and, when
present, [oqsprovider](https://github.com/open-quantum-safe/oqs-provider). The
classical half always comes from the default provider, so paired rows isolate the
PQ implementation.

```sh
cd build
LD_LIBRARY_PATH=/path/to/openssl/lib OPENSSL_MODULES=. ./hybrid_bench [iterations]
```

The optional `iterations` argument sets the number of operations to time
(default 1000). Set `BENCH_DEBUG=1` to print errors for skipped configurations.
The benchmark loads
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) from the module
search path if present, so symlink its `.so` into the module directory to enable
configuration 3 and the oqsprovider PQ rows.

### Why the configurations span two OpenSSL versions

[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) intentionally
disables its standalone ML-KEM when the default provider already ships it
(OpenSSL 3.5+), so configuration 3 must run against an OpenSSL **3.4.x** build
(where the default provider has no ML-KEM and
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) supplies it).
Configurations 1 and 2 conversely require the native MLX hybrid and ML-KEM that
only exist in 3.5+. The benchmark is therefore run once per OpenSSL version and
the results combined.
([oqsprovider](https://github.com/open-quantum-safe/oqs-provider) keeps its
standalone *ML-DSA* enabled on 3.5+, unlike ML-KEM, so the default-vs-oqs
signature comparison runs in a single 3.5+ process.)

Comparing configurations 1 and 2 isolates the composition cost: the hybrid
provider's EVP-based composition tracks OpenSSL's built-in MLX hybrid closely —
the time is spent in the underlying primitives, and the glue is small (see the
guard below). The remaining configurations compare component implementations (e.g.
default-provider vs
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider) ML-KEM/ML-DSA)
in the same process. Run `hybrid_bench` in your own environment for numbers.

**Machine-checked composition-overhead guard.** After the informational report,
`hybrid_bench` runs the **same sum-of-components guard** as the composite benches
(shared code in `test/bench_util.c`): a hybrid IS its two constituent components
plus a small combiner glue, so the guard asserts each hybrid's steady-state ops
stay within **1.4×** the *sum of its components* measured standalone, exiting
non-zero (gating the `hybrid_bench` ctest) on breach. It iterates the provider's
**own** `hybrid_{kem,sig}_table`, so the peer fetches each component by the exact
name the provider composes with — same implementation by construction. That single
property removes everything the old native-peer model needed: no native peer, no
`FAIR`/`UNFAIR` matching, and **no version-gating** — because the peer literally
is the two components, any per-component cost (including oqsprovider's `no_cache`
tax) cancels in the ratio on every OpenSSL version.

Measured this way the glue is small: **~1.0× for signatures** and **up to ~1.2×
for the fastest KEMs** (the SHA3-256 combiner pass / provider dispatch on a
~0.07 ms base), and a hybrid is at **parity with oqsprovider's own hybrid** for the
same algorithm. Three things keep the tight bound sound:

- **Keygen is excluded** — randomised (rejection sampling, fresh entropy), a
  heavy-tailed variable whose ratio measures keygen's variance, not glue.
- **Minimum per-op latency, no harness churn** — the reported per-op figure is the
  *minimum* over a budgeted run (noise only adds time, so the ratio stays stable; a
  batch/chunk mean was tried and flaked the fast standardized-composite signatures
  to 1.3–1.65× on ≥3.5). The output buffer and size query are set up once and reused
  and the clock is read once per op, so per-op `malloc`/`free` and timer calls are
  not charged to the crypto (they dominated the fast primitives at the short ctest
  budget). What is deliberately **not** hoisted is the per-op EVP context creation +
  operation `_init` — a composed op re-inits its two components on every call
  (re-paying oqsprovider's per-op `no_cache` fetch on ≥3.5, and a composite's
  combiner setup), so the standalone components re-init per op too and that cost
  cancels in the ratio; hoisting it made fast oqsprovider KEMs read 2–7×.
- **The composed op is measured with its provider's property query** (as real
  callers / libssl do). Signing a provider-native key with a *NULL* propq instead
  forces a per-op cross-provider resolution that can dwarf the crypto for fast
  primitives — an early version of this guard did that and mis-measured fast-UOV
  and RSA hybrids by up to ~18×; with the explicit propq every hybrid, RSA
  included, sits at ~1.0×.

Set `BENCH_COMPONENTS=1` to make the guard print each component's own standalone
encaps/decaps before the summed row, so a near-free addend is visible as such — on
a 3-component HQC row, for instance, it shows ML-KEM at ~0.02 ms next to HQC's
~5.8 ms, explaining why the composed time is indistinguishable from the HQC-only
and 2-component rows (the dominant primitive's run-to-run jitter exceeds the whole
ML-KEM contribution). It is a diagnostic for reading the `vs sum` ratios, not a
gate; off by default.

Validated ~1.0–1.2× across the full provider table on the OpenSSL versions CI
covers (a pre-3.5 release, a current &ge;3.5 release, and `master`). Under a
**sanitizer** (ASan/TSan) the assertion is **skipped** — the
instrumentation's large, uneven slowdown inflates the ratios and would flake the
guard — while the informational report still runs. The guard runs with
cede-to-default off so it measures the hybrid provider's own MLX implementation.

### Composite signature benchmark

`composite_sig_bench` (built only with `-DHYBRID_COMPOSITE`) reports, for **every**
composite signature — the standardized ML-DSA combos *and* the experimental
OQS-family combos — the three quantities that matter for a PKI deployment:

- **cert size** — DER length of a self-signed X.509 certificate
- **cert-gen** — keypair-generation time and `X509_sign` time (reported
  separately, in ms)
- **cert-verify** — `X509_verify` time (ms)

Rows are grouped by NIST security level (L1/L3/L5) so the standardized ML-DSA
composites sit side-by-side with the experimental OQS-family composites at the
same level. A few single-algorithm reference rows (pure ML-DSA / Ed25519 from
the default provider) are included so the composite "tax" is readable. The experimental
rows need [oqsprovider](https://github.com/open-quantum-safe/oqs-provider) on
the module search path; combos whose components are unavailable are skipped, not
failed.

```sh
cd build
LD_LIBRARY_PATH=/path/to/openssl/lib OPENSSL_MODULES=. ./composite_sig_bench [budget_ms]
```

The optional `budget_ms` argument is the per-operation wall-clock budget: each
measurement loops until that budget (or an iteration cap) is reached, so slow
keygens (UOV/MQOM/CROSS) don't dominate while fast verifies still get enough
samples. It defaults to 1000; `ctest` runs it with a short budget as a smoke
test, so pass a larger value (e.g. `./composite_sig_bench 2000`) for stable numbers.

**Machine-checked composition-overhead guard.** After the report, the bench
asserts (and exits non-zero on breach, gating the `composite_sig_bench` ctest)
that each composite's **sign/verify** stays within **1.4×** the *sum of its two
standalone components* — the shared sum-of-components model used by all three
benches (`test/bench_util.c`; the hybrid family uses the identical guard). A
composite signature is one PQ signature plus one classical signature over the same
message, and because the peer literally *is* the two components, any per-component
cost (including oqsprovider's `no_cache` tax) cancels; what remains is the
combiner's own glue, observed at ~1.0× (composite signatures sit right at parity).
Keygen is excluded (randomised, heavy-tailed); timings reuse their buffers and take
the per-op minimum so scheduler spikes don't flake the ratio of two small numbers;
and the assertion is skipped under a sanitizer (timing is unreliable there). See the
`hybrid_bench` section above for the shared timing model.

An illustrative results snapshot and the deployment recommendations that follow
from it are in [composite-sig-bench-results.md](docs/composite-sig-bench-results.md)
(numbers are hardware-specific — regenerate for your own environment).

### Composite KEM benchmark

`composite_kem_bench` is the KEM analogue: for **every** composite ML-KEM — the
standardized combos *and* the experimental FrodoKEM/BIKE/HQC combos — plus a few
pure-ML-KEM reference rows, it reports

- **keygen / encaps / decaps** time (ms),
- **pk** (SubjectPublicKeyInfo DER length), **ct** (composite ciphertext length)
  and **sk** (PKCS8 private-key DER length) in bytes.

Same grouping (by NIST level), budget argument and skip-on-unavailable behaviour
as `composite_sig_bench`; the experimental rows need
[oqsprovider](https://github.com/open-quantum-safe/oqs-provider).

```sh
cd build
LD_LIBRARY_PATH=/path/to/openssl/lib OPENSSL_MODULES=. ./composite_kem_bench [budget_ms]
```

It carries the same **sum-of-components guard** as `composite_sig_bench`: after the
report it asserts each composite's **encaps/decaps** within **1.4×** the sum of its
ML-KEM component and its classical KEM (DHKEM = ephemeral keygen + derive, or
RSA-OAEP), gating the `composite_kem_bench` ctest. The component contexts are set
up per-op (as the combiner does internally), so oqsprovider's per-op `no_cache` tax
cancels symmetrically rather than inflating fast Frodo/BIKE rows. Observed
~1.0×, rising to ~1.2× only for the fastest combo (`mlkem768_p256`), where the
combiner's SHA3-256 KDF is a fixed cost on a ~0.07 ms base.

An illustrative snapshot and per-axis analysis are in
[composite-kem-bench-results.md](docs/composite-kem-bench-results.md).

### Cross-provider interop + performance matrix

`provider_matrix` (CMake target `provider_matrix`) is a manual tool — not a
ctest — that loads the default provider alongside every sibling provider found
on the module path (wolfProvider `libwolfprov.so`, mldsa-native-provider
`mldsanative.so`, oqsprovider) plus the hybrid provider, then:

1. proves cross-provider interop — ML-DSA sign×verify and ML-KEM encaps/decaps
   across every provider pair, and hybrid-KEM wire compatibility (the hybrid
   provider's composed key vs the native MLX groups, both directions, via
   public-key export/import);
2. tabulates performance — the "naked" ML-DSA/ML-KEM primitives of each provider
   side by side, then the hybrid/composite figures with the PQ component sourced
   from each provider in turn (classical half pinned to default via
   `alg1-propquery`).

It needs the sibling modules symlinked onto `OPENSSL_MODULES` (an absolute path,
since the generated cnf's `module=` is relative to it). Run with a per-op budget
in ms:

```sh
LD_LIBRARY_PATH=/path/to/openssl/lib64 OPENSSL_MODULES=$PWD ./provider_matrix 300
```

Build and run instructions for the external providers, and a captured result
set, are in [provider-interop-results.md](docs/provider-interop-results.md).

### `openssl speed` per provider setup (`test/hybrid_speed.py`)

`test/hybrid_speed.py` (Python 3, standard library only) is a manual tool, not
a ctest. It runs stock
`openssl speed` for hybrid KEMs and signatures under several provider setups, and
each result line says which providers ran it. The benches above measure with
this project's own code. This one uses OpenSSL's own tool, so anyone can
reproduce the numbers. It also compares against other providers' own hybrids,
and pins each component to a provider. The
[curl-nginx demo](integrations/curl-nginx-3alg/USAGE.md#measuring-speed)'s perf
image ships it as `speed`.

```sh
test/hybrid_speed.py X25519MLKEM768 p384_mlkem768 -s default -s oqsprovider -s hybrid
test/hybrid_speed.py -c p256_mldsa44 -s hybrid     # also each component alone
test/hybrid_speed.py -h                             # every option
```

It takes the names `hybrid_scenarios.sh` uses: `OPENSSL_BIN` and
`OPENSSL_LIBPATH` (default: this checkout's `.local`), and `MODULE_DIR` (default
`build/`). `MODULE_DIR` holds `hybrid.so` and every other provider a setup names,
for example a symlinked `oqsprovider.so`. `COMPONENT_PROVIDERS` sets the hybrid
setups' private component context, as in `hybrid_scenarios.sh`.

| setup (`-s`) | config | the hybrid comes from |
|--------------|--------|-----------------------|
| `default`, `oqsprovider`, … | the default provider plus that one | that provider (mandatory `-propquery provider=…`) |
| `hybrid` | the default provider plus hybrid-provider | hybrid-provider |
| `hybrid:C1,C2[,C3]` | as `hybrid`, with `alg<i>-propquery = provider=Ci` (`*`: no pin) | hybrid-provider, component *i* from *Ci* |
| `@NAME` | `NAME.cnf` from `SPEED_CNF_DIR`, as is | whichever provider that config's fetch picks |

Without `-s`, every module in `MODULE_DIR` that offers at least one of the
algorithms is a setup. A pinned provider goes into hybrid-provider's private
component context, next to `default` for the slots left unpinned. The `hybrid`
setups turn `cede-to-default` off, so that hybrid-provider also serves the
default provider's own hybrids (`X25519MLKEM768`, …) and the two can be
compared.

How it attributes each result: before measuring, a short run with
`HYBRID_LOG=ops` (`openssl speed -testmode`) records which provider served each
component. A `hybrid:` setup whose components did not come from the pinned
providers is a FAIL. The measurement itself runs without the log. `n/a`, with
the reason, means one of these:
- the setup does not offer the name;
- a pinned provider lacks the component, or does not generate its key;
- the signature takes an input other than the fixed 32 bytes `openssl speed`
  signs (the composites take a 64-byte SHA-512 prehash).

A setup `openssl speed` refuses is a FAIL. Before it looks at the names asked
for, it collects every KEM and signature the config loads into fixed-size
tables (`MAX_KEM_NUM` in `apps/speed.c`, 111 KEMs; `MAX_SIG_NUM`, 111 or 256
signatures depending on the release) and stops with "Too many KEMs registered"
when they overflow, so the setup measures nothing. oqsprovider plus
hybrid-provider in one context offer more than 111 KEMs. Same-named
implementations of the setup's provider and another count twice; with
`-propquery provider=hybrid`, hybrid-provider (composites on) fills 88 of the
KEM slots and 77 of the signature slots (3.5.6).

pkcs11-provider is refused, both as a setup and inside an `@NAME` config:
`openssl speed` generates keys in a loop, and pkcs11-provider keeps every
generated key pair on the token.

`-c` adds, under each line hybrid-provider ran, each component timed alone from
the provider that served it, in µs per operation, next to the hybrid's own time
and their sum (local, `-t 1`, OpenSSL 3.5.6):

```
p384_mlkem768                               keygen/s          encaps/s          decaps/s
  hybrid                                 1339 (1.00)        707 (1.00)       1397 (1.00)
                                    ran as: hybrid-provider: EC:P-384@default MLKEM768@default
    microseconds per op                 746.8            1414.4             715.8
      EC:P-384@default                  681.2            1358.7             683.1       DHKEM ECP-384, incl. its KDF
      MLKEM768@default                   30.2              16.9              26.5
      sum of the components             711.4            1375.6             709.6
```

- **Post-quantum parts:** `openssl speed`'s KEM or signature timing, pinned with
  `-propquery` to the provider the log names.
- **X25519, X448 and the P-curves of a KEM:** `openssl speed`'s DHKEM of that
  curve, pinned the same way. Encapsulation is a key generation plus a derive,
  decapsulation a derive, each with DHKEM's small KDF on top. The hybrid itself
  uses the plain key exchange, but `openssl speed`'s timing of that (`ecdh*`)
  reports only the derive, not the key generation, and takes no `-propquery`;
  DHKEM is the one timing with all three operations. Its KDF adds about 2 µs
  (X25519: DHKEM decaps 29.4 µs, derive alone 27.0 µs; local, 3.5.6).
- **ECDSA, EdDSA and RSA sign/verify, and the derive of a curve without a DHKEM
  from that provider:** `openssl speed`'s own timing of them. It takes no
  `-propquery`, so it runs under a config whose `default_properties` require
  the provider (`default_properties = provider=wolfprov`), and every fetch it
  makes comes from that provider or fails. A curve without a DHKEM is the
  brainpool curves, or every curve of a provider that offers them as key
  exchange only, as wolfProvider does. Only the derive (decapsulation) is
  timed then.
- **`-`:** a part `openssl speed` cannot time (for example, a classical key
  generation without a DHKEM); that column then has no sum.
- **Lines another provider ran** have no components to time: that is the
  provider's own implementation.

`openssl speed` measures CPU user time in one process. Compare numbers from one
run on one machine.

For profiling and debugging, `--print-cmd` prints each timed `openssl speed`
command with the config and library path it runs under (and keeps the work
directory with those configs), to run by hand under `gdb` or `valgrind`.
`--wrap CMD` runs each timed command under `CMD`, `{run}` naming algorithm,
config and run, so that a tool writes one file per run:
`--wrap 'perf record -o {run}.perf'`, `--wrap 'strace -f -c -o {run}.strace'`.
`CMD` runs in one new directory per invocation (`--wrap-dir DIR`, default
`hybrid_speed-wrap-DATE-TIME`), which also gets each wrapped run's full output
as `{run}.out`, for tools that only print (`--wrap 'perf stat'`); the end of
the run says how many files it holds. Each `openssl` run gets `OPENSSL_CONF`
and `LD_LIBRARY_PATH` on its own command line (`env VAR=… openssl …`), so `CMD`
runs without them and a tool linked against another libcrypto does not load
the setup's providers; the rest of the environment (`OQS_CEDE_HYBRIDS`,
`HYBRID_CEDE_TO_DEFAULT`, …) passes through unchanged. The probe runs are not
wrapped, and wrapped rates are not comparable with unwrapped ones. The demo's
perf image has `perf`, `gdb` and `strace` for this
([Profiling](integrations/curl-nginx-3alg/USAGE.md#profiling)).

## Environment variables

Knobs read by the test and benchmark binaries (not by the provider itself — its
runtime variables `HYBRID_CEDE_TO_DEFAULT` and `HYBRID_LOG` are in
[USAGE.md](USAGE.md#environment-variables)):

| Variable | Read by | Effect |
|---|---|---|
| `BENCH_DEBUG` | all three benches | Print the OpenSSL error stack for configurations that are skipped (component/algorithm unavailable), to tell a genuine failure from an expected skip. |
| `BENCH_COMPONENTS` | the composition-overhead guard | Print each component's standalone encaps/decaps before the summed row, so a near-free addend (e.g. ML-KEM next to HQC) is visible as such. See [Benchmark](#benchmark). |
| `HYBRID_BENCH_GUARD_ONLY` | all three benches | Skip the informational Part 1 report (which re-runs the whole inventory, incl. slow keygen loops) and run only the asserted composition-overhead guard. Set automatically by the ctest registrations so the CI wall-clock reflects just the regression check; unset for a full manual report. |
| `HYBRID_TEST_EXP_PEERS` | interop and component-source tests | Experimental PQ peer providers (see the provider roles above), e.g. `oqsprovider libwolfprov`. Default `oqsprovider`. |
| `HYBRID_TEST_STD_PQ_PEERS` | interop and component-source tests | Standardized-PQ providers, e.g. `default libwolfprov`. Default `default`. |
| `HYBRID_TEST_CLASSIC_PROVIDERS` | composite and component-source tests | Classical-component providers (replaces the former `COMPOSITE_TRAD_PROPQ`), e.g. `default fips`. Default `default`. |
| `HYBRID_TEST_PKCS11_PROVIDER` | `hybrid_pkcs11_test` | Provider name of pkcs11-provider. Default: the CMake cache variable of the same name (`pkcs11`). |
| `HYBRID_TEST_PKCS11_TOKEN` | `hybrid_pkcs11_test` | The token kind (`kryoptic`, `softokn`): its setup in the test. ctest sets it per token from `HYBRID_TEST_PKCS11_TOKENS`. |
| `HYBRID_TEST_PKCS11_TOKEN_MODULE` | `hybrid_pkcs11_test` | The token's PKCS#11 module. ctest sets it per token from `HYBRID_TEST_PKCS11_TOKENS`, which `test/setup_pkcs11_interop.sh` prints. |
| `HYBRID_TEST_DEFER` | table-driven tests, `hybrid_scenarios.sh` | Rows to skip, as tokens a row name contains (ignoring case), e.g. `faest sqisign`; each prints `SKIP (deferred to the slow legs ...)`. Unset by default. The CI push legs set it to keep inside their time budget; the other legs run every row. |
| `OQS_CEDE_HYBRIDS` | `hybrid_replace_test` | oqsprovider's own lever (set by the test before loading it) to withdraw its hybrids so the hybrid provider serves them over oqsprovider's PQ primitives. See [Drop-in replacement over a PQ-only oqsprovider](#drop-in-replacement-over-a-pq-only-oqsprovider-hybrid_replace_test). |

`OPENSSL_MODULES` / `LD_LIBRARY_PATH` are the standard OpenSSL module-search-path
and loader variables (not specific to this project), used throughout the run
commands above to locate `hybrid.so`, `oqsprovider.so` and the OpenSSL libraries.
