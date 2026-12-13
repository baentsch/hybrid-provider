# Test inventory, redundancy review, and per-algorithm coverage

This file inventories every test in `test/`, records a redundancy review, and
tabulates how many tests each of the provider's 146 algorithms is actually
exercised by. The root [TESTING.md](../TESTING.md) remains the how-to-run guide;
this file is the *what-covers-what* map.

> **Note on the path:** the request asked for `tests/TESTING.md`; this project's
> test directory is `test/` (singular), so the file lives at `test/TESTING.md`.

## How the counts were produced

- Build: `build-exp-kemenc` — OpenSSL **4.2.0-dev**, `-DHYBRID_COMPOSITE=ON`,
  `-DHYBRID_KEM_ENCODERS=ON`, with `oqsprovider.so` (GitHub main) on the module
  path. This is the **maximal-coverage** configuration: native ML-KEM/ML-DSA
  from the default provider (3.5+), the composite tiers, the KEM key-file
  encoders, and the oqsprovider-sourced research families are all live, so the
  fewest rows self-skip. Counts on 3.0–3.4 or without oqsprovider are strictly
  lower (more skips).
- Command: `ctest -V` (full suite, 40 tests, all passed).
- The per-algorithm counts below predate #41 `hybrid_op_neg_test`, #42
  `hybrid_dispatch_test` and #43 `hybrid_alloc_fail_test`. All three iterate
  every row of every family table, so each algorithm whose components are
  available gains three runs on top of its listed count.
- Attribution: each algorithm's public name was matched as a whole token in the
  per-test verbose output and classified **run** (appears on at least one
  non-SKIP line) vs **skipped** (appears only on SKIP lines). Nine tests report
  aggregate results instead of per-algorithm lines; their coverage was attributed
  from the summary line + source (see the table footnote).

## Redundancy review

**Verdict: no test is removable; all 40 survive.** The suite is deliberately
layered and the overlaps are complementary, not duplicative:

- **Different oracle.** `hybrid_test` crosses KEMs against the *default*
  provider's built-in MLX groups; `hybrid_oqs_test`/`hybrid_matrix_test` cross
  against *oqsprovider*; the two peers implement disjoint name sets.
- **Different layer.** `composite_sig_test`/`composite_kem_test` drive the
  combiners (`composite_sig.c` / `composite_kem.c`) directly as unit tests;
  `composite_sig_evp_test` drives the same algorithms through EVP by name at the
  provider boundary.
- **Different transport.** `hybrid_cert_tls_test` runs signature certs over an
  in-process TLS handshake; `hybrid_scenarios_sig_certs` runs the same families
  through the `openssl` CLI in separate processes.
- **Different surface.** `hybrid_param_test` (raw `OSSL_PARAM`),
  `hybrid_encode_test` (SPKI/PKCS8 DER), `hybrid_text_test` (`-text`),
  `hybrid_extract_test` (component split), and `hybrid_decode_neg_test`
  (malformed input) each hit a distinct serialization/decode path;
  `hybrid_op_neg_test` (operation misuse) and `hybrid_dispatch_test` (dup /
  ctx-dup / introspection / set_params entry points) reach provider entry points
  that no round-trip calls; `hybrid_alloc_fail_test` reaches the allocation-
  failure unwinds of the paths the round-trips take.
- **KAT vs self-consistency.** `*_kat_test` / `xwing_kat_test` pin behaviour to
  external draft vectors; the interop/round-trip tests only prove internal
  consistency.

**Closest real overlap (flagged, retained):** `hybrid_matrix_test` (#21) is a
table-complete superset of `hybrid_oqs_test` (#5) for KEM interop. #5 is kept
because it is the named **M3 acceptance** test and specifically exercises the
TLS-share `ENCODED_PUBLIC_KEY` exchange path for the OQS-legacy ML-KEM hybrids;
#21 is positioned as the full-matrix drift guard. Both are small and fast.

## Test purposes (two lines each)

### In-process functional (`ctest` #1–#30, #37–#39, #41–#47)

#### 1. hybrid_interop_test

(`hybrid_test.c`) — Baseline KEM interop vs the default provider's built-in MLX groups, plus KEM/sig self-consistency, key round-trip and negative paths; under composite it also drives the composite ML-KEMs.
#### 2. hybrid_tls_test

— In-process TLS 1.3 handshakes, table-driven over every hybrid KEM row with a TLS group on every OpenSSL version: advertised iff operable, hybrid↔hybrid, hybrid↔every peer that advertises the same group (the standardized-PQ providers and experimental peers, `HYBRID_TEST_STD_PQ_PEERS` / `HYBRID_TEST_EXP_PEERS`, defaults `default` / `oqsprovider`; chosen from each peer's own TLS-GROUP capability, both directions), and a corrupted key_share failing cleanly. Fails if a configured peer cannot load.
#### 3. hybrid_config_test

— cnf/propquery-driven component selection, table-driven over every hybrid KEM, hybrid signature and composite row, every component slot (`alg1`..`alg4-propquery`) and every provider the test knows (the platform and every role provider): with a slot pinned to a provider that lacks its component, that row's keygen, key import (public key and key pair, generated unpinned; an imported key must export the same parameters) and TLS group/sigalg advertising must fail; pinned to a provider that has it, they must not. The limit in USAGE.md "Limits" (RSA public keys below 3.5, detected by probing the decoders) is reported as a NOTE. A row is skipped only for a probe-detected reason (not served here, or no loaded provider offers a version-dependent component); any other row must keygen unpinned. Also component-provider load failures. The output starts with the libcrypto and provider versions; `HYBRID_TEST_VERBOSE=1` prints every check (row, pin, component, expected, result), not only mismatches.
#### 4. hybrid_methodology_test

— Unpinned (store) property-query resolution and programmatic config via `OSSL_PROVIDER_load_ex()` with no `.cnf` (3.5+).
#### 5. hybrid_oqs_test

— M3 acceptance: cross-encap/decap of the OQS-legacy ML-KEM hybrids vs every peer in `HYBRID_TEST_EXP_PEERS` that serves them (default `oqsprovider`) via `ENCODED_PUBLIC_KEY`, both directions; fails if a configured peer cannot load.
#### 6. hybrid_replace_test

— Drop-in proof: with oqsprovider in PQ-only mode (`OQS_CEDE_HYBRIDS`), hybrid must serve every hybrid; fails if oqs present but not ceding.
#### 7. hybrid_compctx_test

— Private component context so Frodo/BIKE/HQC bases come from hybrid's own libctx (no app group collision) and work over TLS. The bases come from the experimental peers (`HYBRID_TEST_EXP_PEERS`, default `oqsprovider`); each group a peer also advertises is handshaken against it, both directions. When no peer advertises any of our groups (PQ-only peers, e.g. `OQS_CEDE_HYBRIDS`), the groups come from hybrid's own advertisement and are handshaken hybrid↔hybrid. Fails if a configured peer cannot load or no group is derived.
#### 8. hybrid_encode_test

— SPKI/PKCS8 key-encoder interop: hybrid-written DER decoded and verified by oqsprovider and vice versa (signature families).
#### 9. hybrid_extract_test

— Component extraction/recompose: pull each public+private component out of a hybrid/composite key, assert its inner encoding == the standalone component. Self-skips a row only when a *standalone* component genuinely cannot be serialized — the research KEMs (Frodo/BIKE/HQC) and `curveSM2`, whose encoder is registered but **has no assigned X.509 OID**, so `i2d_PUBKEY`/`EVP_PKEY2PKCS8` errors (not a missing encoder, not an `OQS_KEM_ENCODERS` build gap — the flag is on here; upstream OID gap). An otherwise-serializable component that fails to extract is a hard FAIL, never a skip.
#### 10. hybrid_capability_test

— TLS-GROUP/TLS-SIGALG code-point parity: our code points vs the live advertisement of the platform and every standardized-PQ and experimental peer (drift guard). A code point we assign ourselves (no peer advertises the name) must be free: no peer may advertise it under another name, so a peer's new assignment in the shared private-use range fails here rather than in a handshake.
#### 11. hybrid_log_test

— `hybrid_log()` diagnostics: `HYBRID_LOG=1` reports the drop of an inoperable hybrid (a Frodo group in a default-only ctx); silent when unset. `ops` lines name each component's provider. The value is read when the provider loads into a library context, so a later change has no effect. The `log` config key does the same from a cnf, and `HYBRID_LOG`, when set, overrides it.
#### 12. hybrid_cert_tls_test

— End-to-end hybrid/composite signature X.509 cert over an in-process TLS 1.3 handshake for every row with a SignatureScheme code point; also handshaked in both directions against every external peer in `HYBRID_TEST_EXP_PEERS` (default `oqsprovider`) that advertises the same sigalg at the same code point (the peer parses the cert in its own context), and the cert signature is tampered in each half and must be rejected. Per-algorithm self-skip when components are absent; fails if a configured peer cannot load.
#### 13. hybrid_kem_encode_test

— KEM key-file SPKI+PKCS8 round-trip vs oqsprovider (`HYBRID_KEM_ENCODERS`); under composite also self-round-trips composite KEM files.
#### 14. hybrid_coexist_test

— Fetch-only coexistence over the whole hybrid inventory (M8 drop-in contract); proves hybrid↔default/peer coexistence without a PQ base. Every name a peer registers must resolve to it under `provider=<peer>`; with PQ-only peers (none registers any of our names) the peer side is skipped, saying so.
#### 15. hybrid_param_test

— Raw `EVP_PKEY` `OSSL_PARAM` export/import round-trip and gettable-param parity across the full tables (distinct from the DER encoders). Every KEM key pair round-trips. For a KEM with a component whose private key imports as an integer (#162; read from the component's own import types: EC, curveSM2), that component's private-key slot is the big-endian integer (it imports standalone with the public key's slot and passes the pairwise check), a key pair whose public key for that component belongs to another key is refused, and the private key alone imports where every component derives its public key from its private key (probed: OpenSSL's EC from 4.0, the research KEMs never) and is refused where one does not.
#### 16. hybrid_text_test

— `pkey -text` coverage: every key type prints a named, two-component, non-truncated text form (hybrid + composite families).
#### 17. hybrid_decode_neg_test

— Decoder robustness: multi-object PEM (target not first), malformed/truncated/garbage SPKI, and per-OID crafted SPKI/PKCS#8 (every family) must fail cleanly; oversize input and foreign OIDs are refused; a genuine key with its DER classical component swapped for the wrong curve/RSA size is refused; a composite key whose EC component point is compressed or in hybrid form is refused by the SPKI decoder and by raw import (ASan).
#### 18. hybrid_cms_test

— CMS SignedData with hybrid signatures (signed-attr and `-noattr`); `OQS_CEDE_HYBRIDS` so our names aren't shadowed; per-alg self-skip. Also runs before 3.5, where CMS names its digest and streams digest-sign; a row is skipped there only when no loaded provider registers a SHA-512 signature OID for it, which that CMS needs.
#### 19. hybrid_threads_test

— Concurrency/fork/teardown stress (X25519MLKEM768 + p256_mldsa44): shared-key threads, concurrent load/unload, fork-then-operate.
#### 20. hybrid_sizes_test

— Component-size constant-table verifier: re-derives the compile-time per-component sizes from live keygens and fails on drift (85 hybrids).
#### 21. hybrid_matrix_test

— Full-matrix cross-version interop vs oqsprovider driven by the master tables, so EVERY hybrid KEM+SIG is crossed; nothing silently omitted.
#### 22. hybrid_coverage_test

— Coverage guard (inverse of #21): every hybrid an experimental peer advertises, and every MLX hybrid a standardized-PQ peer advertises, must appear in our tables; catches whole families omitted.
#### 23. xwing_kat_test

— X-Wing KAT interop: decapsulate the draft's reference ciphertexts under its decap keys; on 3.5+ also re-derives keys from seeds.
#### 24. composite_sig_test

— Composite combiner self-consistency, driving `composite_sig.c` directly (unit level, below the provider): sign/verify, tamper, a context string bound against near misses (case, truncated, extended, one byte changed, one byte, empty, none), over-long refused, and the draft's two worked M' samples.
#### 25. composite_sig_evp_test

— Provider-level composite signatures through EVP by name (`provider=hybrid`): keygen/sign/verify per combo.
#### 26. composite_sig_cms_test

— Composite signatures as CMS SignedData (signed attrs + `-noattr`) per combo with the CMS draft's §3.4 Table 1 digest: `digestAlgorithm` and `messageDigest` checked, a `-noattr` signature verified over the raw content outside CMS, a signer naming another digest refused, a peer's otherwise valid SignerInfo naming another digest rejected on verification (RFC 10082 §5); plus the direct message-signature API round-trip.
#### 27. composite_sig_kat_test

— RFC 10073 KAT interop for composite signatures (cross-impl vs the RFC's Appendix E test vectors), covering every vector field: `s`, `sWithContext` under the RFC's `ctx` (and that ctx is bound), `sk` import, a fresh signature by `sk`, `sk_pkcs8` decode, the self-signed `x5c`, external prehashing over `PH(m)` (K8), and the CMS draft's Appendix B SignedData under the `mldsa65_ecdsa_p256` `x5c` (K9); 3.5+ only.
#### 28. composite_kem_test

— Composite KEM combiner self-consistency + every worked combiner example of the composite ML-KEM draft (X25519, P-256, P-384; the `combiner` rows of `composite_kem_kat.txt`) and the combiner inputs of every composite FrodoKEM vector (`composite_frodokem_kat.txt`), driving `composite_kem.c` directly over EVP-generated components. Covers **all three** tiers — standardized ML-KEM from the default provider (3.5+), experimental Frodo/BIKE/HQC and prototype composite FrodoKEM from oqsprovider (best-effort loaded; combos self-skip only if their PQ provider is absent). RSA-OAEP combos: a traditional ciphertext decrypting to a 31- or 33-byte shared secret is refused.
#### 29. composite_kem_kat_test

— Composite ML-KEM KAT interop against every field of the draft's reference vectors (revision in the vector file's `# draft:` header): raw `ek`/`dk` and `dk_pkcs8` keys, decapsulation of the reference ciphertexts to the reference secret, fresh encapsulation to `ek` and to `x5c`, and each `x5c` under the vectors' `cacert`; 3.5+ only.
#### 30. hybrid_cms_kem_test

— Composite KEM as CMS EnvelopedData KEMRI recipient (RFC 9629): encrypt→DER→decrypt + wrong-key negative per combo, all tiers; 3.5+.
#### 37. hybrid_cede_test

— cede-to-default lever, table-driven over the whole inventory: resolves with ceding off, and only when default doesn't serve it with ceding on.
#### 38. hybrid_adverse_test

— Provider robustness under adverse load/coexistence/init ordering (issue #47): activation must not break `SSL_CTX_new`; a TIMEOUT fails hangs. Phase J: with only the null provider in OpenSSL's global libctx, every hybrid signature whose components the default provider ships signs and verifies in the test's own libctx, so the provider fetches nothing in the global one (3.5+; skipped below, where the default provider ships no PQ signature).
#### 39. hybrid_leakcheck_test

— Leak-check with teeth: exercise+free every allocation path across all 146 algorithms, unload-clean before LSan (no broad libcrypto catch-all).
#### 41. hybrid_op_neg_test

— Operation misuse across every family: missing key material at init, short output buffers, malformed signatures and ciphertexts must fail cleanly (never the real secret). Signature context strings must be bound (a signature verifies only under its own context string) or refused, never ignored, whichever way they are delivered: init param, set after init, a copied context, or the streaming message-signature API. Caller digests: for every digest the library provides, a hybrid's digest-sign init takes each one with a NID and a fixed output length (at init or as the ctx-param) and refuses the rest (XOFs, digests without a NID); under the shortest and the longest it signs H(m), verifying under that digest only; its raw path refuses one; a composite accepts only its own prehash.
#### 42. hybrid_dispatch_test

— Entry points no round-trip reaches: key dup, ctx dup (incl. mid-stream), param introspection, set_params guards. A hybrid's dup must match exactly the worst of its components' own dups (probed from the same provider), so a component-provider limit is asserted precisely; composite keys must always copy faithfully.
#### 43. hybrid_alloc_fail_test

— Allocation-failure injection: each provider-site allocation (keygen, operation round-trip, key file, provider load) is failed in turn; the run must fail closed (no corrupted signature verifies, no signature verifies under another context string, no wrong secret) with no provider block leaked. Signature rows that bind context strings also sign under one through a copied operation context.
#### 44. hybrid_oqs_digest_test

— Hybrid digest-sign under a caller digest vs each peer in `HYBRID_TEST_EXP_PEERS` (default `oqsprovider`), each provider in its own library context. For every hybrid the peer serves, both directions, under the shortest and the longest digest the library provides that a hybrid takes and CMS can name (picked at run time; any such digest feeds the same code, so only its length can matter): one-shot and streamed (update/final, as CMS before 3.5 signs) digest-sign crosses under the same digest; a CMS SignedData (signed attributes, detached content, self-signed signer certificate) made by either provider verifies with the other and fails over different content, with the hybrid side's keys pinned to this provider; no digest crosses. Fails if the peer registers hybrid signatures of ours but none crossed, or none crossed through CMS (per peer); a peer that registers none (PQ-only) is skipped, saying so. Fails if a configured peer cannot load.
#### 45. hybrid_cfrg_test

— CFRG hybrid KEM framework instances (the seeded rows of `hybrid_kem_cfrg[]` whose group takes raw keys: X-Wing, `mlkem1024_x25519_cfrgxwing`, `mlkem1024_x448_cfrgxwing`; the P-256/P-384 instances have the concrete draft's vectors, #46) against a reference written from `draft-irtf-cfrg-hybrid-kems-12` over standalone components from the role providers (the first standardized-PQ and classical providers that offer them): the key generated from a seed has the encapsulation key of `expandDecapsKeyG`, a derandomized encapsulation gives `ct_PQ || ct_T` and the C2PRI combiner's secret under the row's label, and decapsulation recovers it; the instances' labels, with the registered ones, are suffix-free and ours carry the `hybrid-provider/` prefix. X-Wing's vectors (#23) tie the reference to the specification. 3.5+, SKIP below. Added to the per-algorithm counts below for its three rows by hand, from its own output.
#### 46. cfrg_kat_test

— The three instances of `draft-irtf-cfrg-concrete-hybrid-kems` (MLKEM768-P256, MLKEM768-X25519 = X-Wing, MLKEM1024-P384) against its Appendix B vectors (`test/cfrg_kat.txt`, from `test/regen_cfrg_kat.py`), 10 per instance: the key from the seed has the vector's encapsulation key and reports the seed; the seed expands to the vector's PQ seed and group scalar (a reference in the test, group order from OpenSSL's `EC_GROUP`); encapsulation with the vector's randomness gives its ciphertext and shared secret; decapsulation recovers it. Then RandomScalar's rejection sampling through the ephemeral seed: a zero or order-valued first candidate is skipped (P-256), and no valid candidate is refused (P-256, P-384). 3.5+, SKIP below. Added to the per-algorithm counts below by hand.
#### 47. composite_frodokem_kat_test

— `composite_kem_kat_test` (#29) over the composite FrodoKEM vectors of `draft-song-lamps-pq-composite-frodokem-02` (`test/composite_frodokem_kat.txt`, from `test/regen_composite_frodokem_kat.py`): the same checks, plus `dk_pkcs8_v2` (a version 2 OneAsymmetricKey carrying `ek`) decoding to `dk`'s key. FrodoKEM comes from oqsprovider, required (fails closed without it); the vectors' CA is ML-DSA-65, so 3.5+. `composite_frodokem_kat_failclosed_test` checks that failure: the same run with `HYBRID_TEST_EXP_PEERS` naming no loadable provider must FAIL with "experimental-PQ role providers unavailable"; a skip fails it.

### Benchmarks (guard-only smoke under `ctest`)

"Smoke" here means *few iterations + guard-only*, not a reduced algorithm set.
Under `ctest` these run with a tiny budget (`hybrid_bench 10`, `composite_*_bench
100`ms/op) and `HYBRID_BENCH_GUARD_ONLY=1`, which suppresses the informational
per-combo report and keeps only the composition-overhead guard (min-latency of
the composed op vs the sum of its components, asserted within a ceiling). The
guard covers every combo it can decompose into a *native component baseline*;
rows with no such baseline are skipped — the RSA-wrapped composite KEMs
(`mlkem*_rsa*`, keygen/latency variance) and the provider-private PQ/PQ hybrid
sigs (`mldsa65_falcon1024`, `mldsa44_mayo1`, `mldsa65_p256`, no native-peer sum).
The full per-combo report (every algorithm) prints when run with a larger budget,
e.g. `hybrid_bench 1000` / `composite_sig_bench 2000`. Correctness for every
combo is covered elsewhere (#1/#21 hybrids, #24–#30 composite).

All three carry the ctest label **`bench`** and are `RUN_SERIAL` (their
min-latency guard skews under concurrent load). They are therefore kept off the
fast PR gate — the regular and sanitize CI legs run `ctest -LE bench` (functional
only) — and run as a group, `ctest -L bench`, in a dedicated **post-merge** CI job
where a composition-overhead regression surfaces as a red build tied to the merge
commit. Locally: `ctest -L bench` runs just these three; `ctest -LE bench` runs
the functional suite without them (the fast inner loop). See design.md
"Continuous integration tiers" (the *bench* leg) for the rationale.

#### 31. composite_sig_bench

— Composite cert size + cert-gen/verify benchmark; under ctest a guard-only smoke asserting composition overhead stays within ceiling.
#### 32. composite_kem_bench

— Composite KEM keygen/encaps/decaps timing + pk/ct/sk sizes; guard-only smoke under ctest (RUN_SERIAL), guard excludes the 4 RSA combos.
#### 40. hybrid_bench

— Hybrid vs native (default/oqs) benchmark; under ctest a guard-only smoke asserting the composition min-latency ratio stays within ceiling.

### Build-count guard

#### 33. hybrid_count_test

— Guards the README "Algorithms served:", "Usable in TLS:" and "Below OpenSSL 3.5:" lines: recomputes the counts from the source-of-truth tables and asserts the numbers match.

### Separate-process CLI harnesses (`test/hybrid_scenarios.sh`)

#### 34. hybrid_scenarios_tls_compctx

— CLI (`s_server`/`s_client`) TLS interop for Frodo/BIKE/HQC hybrids via the private component context, the bases sourced from the experimental peers (`HYBRID_TEST_EXP_PEERS`, else the build default): vs each peer that serves the group, both directions; hybrid↔hybrid where none does (PQ-only peers). Fails if a peer module is missing.
#### 35. hybrid_scenarios_sig_certs

— CLI end-to-end for hybrid + composite sigs: `genpkey` → self-signed cert → verify → `x509 -text` → CMS sign/verify.
#### 36. hybrid_scenarios_sig_interop

— Cross-provider private-key-file interop for hybrid signatures: hybrid-written key read back by oqs and vice versa (composite excluded).

### Not wired into `ctest` (manual tools / fixtures)

- **provider_matrix** (`provider_matrix.c`) — Cross-provider interop + performance
  matrix vs wolfProvider/mldsa-native-provider/OpenSSL-master; needs sibling modules symlinked.
- **hybrid_decode_fuzz** (`-DHYBRID_FUZZ`) — libFuzzer / corpus-replay harness for the
  untrusted SPKI/PKCS8 decode surface under ASan; writes its own seeds (`-gen`, an
  SPKI and a PKCS#8 file per algorithm). Without libFuzzer it becomes two ctests:
  the seed run, and `hybrid_decode_fuzz_corpus` (replay of the committed malformed
  inputs); `hybrid_decode_fuzz_seed` is the seed writer next to a libFuzzer build.
- **hybrid_op_fuzz** (`-DHYBRID_FUZZ`) — libFuzzer harness for signature verify,
  decapsulate, raw key import and `set_params(ENCODED_PUBLIC_KEY)`, every family;
  writes its own seeds (`-gen`, one valid operation per algorithm). Becomes a ctest
  (the seed run) without libFuzzer; `hybrid_op_fuzz_seed` is that shape next to a
  libFuzzer build. `fuzz_driver.h` is the shared standalone driver.
- **probe_oqs_hybrid.c** — Small helper that probes which hybrids a given oqsprovider serves.
- **pqc_*_interop.sh** (4 scripts) + **setup_oqs_interop.sh** / **setup_liboqs.sh** — External-corpus / oqs
  build-and-link harnesses used by CI and by hand, not registered as ctests.
- **KAT fixtures + regen scripts** — `*_kat*.txt`, `xwing_*.pem`, `cms_composite_sigs_appb.pem`,
  `regen_*.py`, `spec_pins.{txt,py}` (vectors, their regenerators, and the pinned draft
  revisions they fetch); `bench_util.{c,h}` (shared bench helpers).

## Per-algorithm coverage

`#tests run` = ctest tests that exercised the algorithm on a non-SKIP path;
`#tests skipped` = tests that iterated it but skipped. Totals reflect the
maximal-coverage build above. Each cell lists the contributing test ids (linked
to their descriptions above).

**Skip-reason legend** — why a given test-id appears in a *skipped* cell (every
skip in the tables below is one of these, all structural, none a failure):

| id | test | a skip here means |
|--:|---|---|
| [5](#5-hybrid_oqs_test)  | hybrid_oqs_test       | oqsprovider doesn't serve this name here — it covers only the OQS-legacy ML-KEM hybrids, so X-Wing-style / HQC-KEM-draft / `exphyb` rows self-skip. |
| [8](#8-hybrid_encode_test) | hybrid_encode_test  | no cross-provider peer owns the identifier — the provider-private PQ/PQ sigs have no oqsprovider counterpart to round-trip SPKI against. |
| [9](#9-hybrid_extract_test) | hybrid_extract_test | the standalone component has **no assigned X.509 OID**, so its SPKI/PKCS8 encode errors (research KEMs Frodo/BIKE/HQC; `curveSM2`). Encoder is registered and `OQS_KEM_ENCODERS` is on — it is an upstream OID gap, not a build gap. |
| [21](#21-hybrid_matrix_test) | hybrid_matrix_test | no second provider implements the name to cross against (X-Wing / experimental KEM rows; provider-private PQ/PQ sigs). |
| [35](#35-hybrid_scenarios_sig_certs) | hybrid_scenarios_sig_certs | the experimental composite sigs' PQ base is unavailable to the CLI provider config on this leg (`keygen unavailable`). |

Three whole-inventory tests are attributed to every algorithm they cover from
their aggregate summary lines rather than per-name output:
`hybrid_coexist_test` (#14), `hybrid_sizes_test` (#20) and `hybrid_cede_test`
(#37) over the 86 hybrids; `hybrid_leakcheck_test` (#39) over all 146. Single-
target summary tests are likewise attributed: `hybrid_config_test` (#3) and
`hybrid_threads_test` (#19) → X25519MLKEM768; #19 → p256_mldsa44;
`hybrid_log_test` (#11) → p256_frodo640aes. `hybrid_adverse_test` (#38) names
an algorithm only when it fails, and `hybrid_count_test` (#33) touches no
specific inventory algorithm; both are omitted.

### Hybrid KEMs (56)

| Algorithm | #tests run (ids) | #tests skipped (ids) | total |
|---|---|---|--:|
| `X25519MLKEM768` | 16 ([1](#1-hybrid_interop_test), [2](#2-hybrid_tls_test), [3](#3-hybrid_config_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [19](#19-hybrid_threads_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 16 |
| `MLKEM1024X448` | 14 ([1](#1-hybrid_interop_test), [2](#2-hybrid_tls_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 14 |
| `SecP256r1MLKEM768` | 14 ([1](#1-hybrid_interop_test), [2](#2-hybrid_tls_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 14 |
| `SecP384r1MLKEM1024` | 15 ([1](#1-hybrid_interop_test), [2](#2-hybrid_tls_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [13](#13-hybrid_kem_encode_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 15 |
| `curveSM2MLKEM768` | 13 ([1](#1-hybrid_interop_test), [2](#2-hybrid_tls_test), [6](#6-hybrid_replace_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `x25519_mlkem512` | 15 ([2](#2-hybrid_tls_test), [5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [13](#13-hybrid_kem_encode_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 15 |
| `SecP256r1MLKEM512` | 15 ([2](#2-hybrid_tls_test), [5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [13](#13-hybrid_kem_encode_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 15 |
| `bp256_mlkem512` | 14 ([2](#2-hybrid_tls_test), [5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 14 |
| `p384_mlkem768` | 14 ([2](#2-hybrid_tls_test), [5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 14 |
| `x448_mlkem768` | 14 ([2](#2-hybrid_tls_test), [5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 14 |
| `bp384_mlkem768` | 14 ([2](#2-hybrid_tls_test), [5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 14 |
| `p521_mlkem1024` | 14 ([2](#2-hybrid_tls_test), [5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 14 |
| `bp512_mlkem1024` | 14 ([2](#2-hybrid_tls_test), [5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 14 |
| `p256_frodo640aes` | 15 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [11](#11-hybrid_log_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [34](#34-hybrid_scenarios_tls_compctx), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 16 |
| `x25519_frodo640aes` | 14 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [34](#34-hybrid_scenarios_tls_compctx), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 15 |
| `p256_frodo640shake` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `x25519_frodo640shake` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p384_frodo976aes` | 14 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [34](#34-hybrid_scenarios_tls_compctx), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 15 |
| `x448_frodo976aes` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p384_frodo976shake` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `x448_frodo976shake` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p521_frodo1344aes` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p521_frodo1344shake` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p256_efrodo640aes` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `x25519_efrodo640aes` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p256_efrodo640shake` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `x25519_efrodo640shake` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p384_efrodo976aes` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `x448_efrodo976aes` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p384_efrodo976shake` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `x448_efrodo976shake` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p521_efrodo1344aes` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p521_efrodo1344shake` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p256_bikel1` | 12 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 13 |
| `x25519_bikel1` | 12 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 13 |
| `p384_bikel3` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `x448_bikel3` | 14 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [34](#34-hybrid_scenarios_tls_compctx), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 15 |
| `p521_bikel5` | 14 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [34](#34-hybrid_scenarios_tls_compctx), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 15 |
| `p256_hqc1` | 14 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [34](#34-hybrid_scenarios_tls_compctx), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 15 |
| `x25519_hqc1` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p384_hqc3` | 14 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [34](#34-hybrid_scenarios_tls_compctx), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 15 |
| `x448_hqc3` | 13 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 14 |
| `p521_hqc5` | 14 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [7](#7-hybrid_compctx_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [34](#34-hybrid_scenarios_tls_compctx), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 1 ([9](#9-hybrid_extract_test)) | 15 |
| `X-Wing` | 11 ([9](#9-hybrid_extract_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [23](#23-xwing_kat_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench), [45](#45-hybrid_cfrg_test), [46](#46-cfrg_kat_test)) | 1 ([21](#21-hybrid_matrix_test)) | 12 |
| `mlkem1024_x25519_cfrgxwing` | 9 ([9](#9-hybrid_extract_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench), [45](#45-hybrid_cfrg_test)) | 1 ([21](#21-hybrid_matrix_test)) | 10 |
| `mlkem1024_x448_cfrgxwing` | 9 ([9](#9-hybrid_extract_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench), [45](#45-hybrid_cfrg_test)) | 1 ([21](#21-hybrid_matrix_test)) | 10 |
| `MLKEM768-P256` | 9 ([9](#9-hybrid_extract_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench), [46](#46-cfrg_kat_test)) | 1 ([21](#21-hybrid_matrix_test)) | 10 |
| `MLKEM1024-P384` | 9 ([9](#9-hybrid_extract_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench), [46](#46-cfrg_kat_test)) | 1 ([21](#21-hybrid_matrix_test)) | 10 |
| `hqc3_mlkem768_expxwing` | 7 ([14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 2 ([9](#9-hybrid_extract_test), [21](#21-hybrid_matrix_test)) | 9 |
| `exphyb_p256_frodo640aes` | 10 ([6](#6-hybrid_replace_test), [13](#13-hybrid_kem_encode_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [30](#30-hybrid_cms_kem_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 3 ([5](#5-hybrid_oqs_test), [9](#9-hybrid_extract_test), [21](#21-hybrid_matrix_test)) | 13 |
| `HQCKEM192X25519` | 10 ([2](#2-hybrid_tls_test), [6](#6-hybrid_replace_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 3 ([5](#5-hybrid_oqs_test), [9](#9-hybrid_extract_test), [21](#21-hybrid_matrix_test)) | 13 |
| `HQCKEM256X448` | 10 ([2](#2-hybrid_tls_test), [6](#6-hybrid_replace_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 3 ([5](#5-hybrid_oqs_test), [9](#9-hybrid_extract_test), [21](#21-hybrid_matrix_test)) | 13 |
| `HQCKEM192MLKEM768` | 10 ([2](#2-hybrid_tls_test), [6](#6-hybrid_replace_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 3 ([5](#5-hybrid_oqs_test), [9](#9-hybrid_extract_test), [21](#21-hybrid_matrix_test)) | 13 |
| `HQCKEM256MLKEM1024` | 10 ([2](#2-hybrid_tls_test), [6](#6-hybrid_replace_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 3 ([5](#5-hybrid_oqs_test), [9](#9-hybrid_extract_test), [21](#21-hybrid_matrix_test)) | 13 |
| `HQCKEM192MLKEM768X25519` | 10 ([2](#2-hybrid_tls_test), [6](#6-hybrid_replace_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 3 ([5](#5-hybrid_oqs_test), [9](#9-hybrid_extract_test), [21](#21-hybrid_matrix_test)) | 13 |
| `HQCKEM256MLKEM1024X448` | 10 ([2](#2-hybrid_tls_test), [6](#6-hybrid_replace_test), [10](#10-hybrid_capability_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [20](#20-hybrid_sizes_test), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 3 ([5](#5-hybrid_oqs_test), [9](#9-hybrid_extract_test), [21](#21-hybrid_matrix_test)) | 13 |

### Hybrid signatures (30)

| Algorithm | #tests run (ids) | #tests skipped (ids) | total |
|---|---|---|--:|
| `p256_mldsa44` | 21 ([1](#1-hybrid_interop_test), [4](#4-hybrid_methodology_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [19](#19-hybrid_threads_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 21 |
| `rsa3072_mldsa44` | 19 ([1](#1-hybrid_interop_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p384_mldsa65` | 20 ([1](#1-hybrid_interop_test), [4](#4-hybrid_methodology_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 20 |
| `p521_mldsa87` | 19 ([1](#1-hybrid_interop_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p256_falcon512` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `rsa3072_falcon512` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p521_falcon1024` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p256_falconpadded512` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `rsa3072_falconpadded512` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p521_falconpadded1024` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p256_mayo1` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p256_mayo2` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p384_mayo3` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p521_mayo5` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p256_OV_Is_pkc` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p256_OV_Ip_pkc` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p256_OV_Is_pkc_skc` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p256_OV_Ip_pkc_skc` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p256_snova2454` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p256_snova2454esk` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p256_snova37172` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p384_snova2455` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p521_snova2965` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p256_mqom2cat1gf16fastr5` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p384_mqom2cat3gf16fastr5` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `p521_mqom2cat5gf16fastr5` | 19 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [8](#8-hybrid_encode_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [21](#21-hybrid_matrix_test), [22](#22-hybrid_coverage_test), [35](#35-hybrid_scenarios_sig_certs), [36](#36-hybrid_scenarios_sig_interop), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 0 | 19 |
| `mldsa65_falcon1024` | 14 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [35](#35-hybrid_scenarios_sig_certs), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test)) | 2 ([8](#8-hybrid_encode_test), [21](#21-hybrid_matrix_test)) | 16 |
| `mldsa44_mayo1` | 14 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [35](#35-hybrid_scenarios_sig_certs), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test)) | 2 ([8](#8-hybrid_encode_test), [21](#21-hybrid_matrix_test)) | 16 |
| `falcon512_mayo1` | 15 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [35](#35-hybrid_scenarios_sig_certs), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test), [40](#40-hybrid_bench)) | 2 ([8](#8-hybrid_encode_test), [21](#21-hybrid_matrix_test)) | 17 |
| `mldsa65_p256` | 14 ([5](#5-hybrid_oqs_test), [6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [10](#10-hybrid_capability_test), [12](#12-hybrid_cert_tls_test), [14](#14-hybrid_coexist_test), [15](#15-hybrid_param_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [18](#18-hybrid_cms_test), [20](#20-hybrid_sizes_test), [35](#35-hybrid_scenarios_sig_certs), [37](#37-hybrid_cede_test), [39](#39-hybrid_leakcheck_test)) | 2 ([8](#8-hybrid_encode_test), [21](#21-hybrid_matrix_test)) | 16 |

### Composite signatures (31)

| Algorithm | #tests run (ids) | #tests skipped (ids) | total |
|---|---|---|--:|
| `mldsa44_rsa2048_pss` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `mldsa44_rsa2048_pkcs15` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `mldsa44_ed25519` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `mldsa44_ecdsa_p256` | 12 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [12](#12-hybrid_cert_tls_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 12 |
| `mldsa65_rsa3072_pss` | 12 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [12](#12-hybrid_cert_tls_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 12 |
| `mldsa65_rsa3072_pkcs15` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `mldsa65_rsa4096_pss` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `mldsa65_rsa4096_pkcs15` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `mldsa65_ecdsa_p256` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `mldsa65_ecdsa_p384` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `mldsa65_ecdsa_bp256` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `mldsa65_ed25519` | 12 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [12](#12-hybrid_cert_tls_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 12 |
| `mldsa87_ecdsa_p384` | 12 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [12](#12-hybrid_cert_tls_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 12 |
| `mldsa87_ecdsa_bp384` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `mldsa87_ed448` | 12 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [12](#12-hybrid_cert_tls_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 12 |
| `mldsa87_rsa3072_pss` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `mldsa87_rsa4096_pss` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `mldsa87_ecdsa_p521` | 11 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [27](#27-composite_sig_kat_test), [31](#31-composite_sig_bench), [35](#35-hybrid_scenarios_sig_certs), [39](#39-hybrid_leakcheck_test)) | 0 | 11 |
| `exp_falconpadded512_ecdsa_p256` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |
| `exp_falconpadded1024_ecdsa_p521` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |
| `exp_mayo2_ecdsa_p256` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |
| `exp_mayo3_ecdsa_p384` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |
| `exp_mayo5_ecdsa_p521` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |
| `exp_cross128bal_ecdsa_p256` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |
| `exp_ovIspkc_ecdsa_p256` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |
| `exp_snova2454_ecdsa_p256` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |
| `exp_snova2455_ecdsa_p384` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |
| `exp_snova2965_ecdsa_p521` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |
| `exp_mqom2cat1_ecdsa_p256` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |
| `exp_mqom2cat3_ecdsa_p384` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |
| `exp_mqom2cat5_ecdsa_p521` | 9 ([6](#6-hybrid_replace_test), [9](#9-hybrid_extract_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [24](#24-composite_sig_test), [25](#25-composite_sig_evp_test), [26](#26-composite_sig_cms_test), [31](#31-composite_sig_bench), [39](#39-hybrid_leakcheck_test)) | 1 ([35](#35-hybrid_scenarios_sig_certs)) | 10 |

### Composite KEMs (29)

| Algorithm | #tests run (ids) | #tests skipped (ids) | total |
|---|---|---|--:|
| `mlkem768_rsa2048` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [29](#29-composite_kem_kat_test), [30](#30-hybrid_cms_kem_test), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `mlkem768_rsa3072` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [29](#29-composite_kem_kat_test), [30](#30-hybrid_cms_kem_test), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `mlkem768_rsa4096` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [29](#29-composite_kem_kat_test), [30](#30-hybrid_cms_kem_test), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `mlkem768_x25519` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [29](#29-composite_kem_kat_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 8 |
| `mlkem768_p256` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [29](#29-composite_kem_kat_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 8 |
| `mlkem768_p384` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [29](#29-composite_kem_kat_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 8 |
| `mlkem768_bp256` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [29](#29-composite_kem_kat_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 8 |
| `mlkem1024_rsa3072` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [29](#29-composite_kem_kat_test), [30](#30-hybrid_cms_kem_test), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `mlkem1024_p384` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [29](#29-composite_kem_kat_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 8 |
| `mlkem1024_bp384` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [29](#29-composite_kem_kat_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 8 |
| `mlkem1024_x448` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [29](#29-composite_kem_kat_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 8 |
| `mlkem1024_p521` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [29](#29-composite_kem_kat_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 8 |
| `exp_frodo640aes_p256` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `exp_frodo976aes_p384` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `exp_frodo1344aes_p521` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `exp_bikel1_p256` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `exp_bikel3_p384` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `exp_bikel5_p521` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `exp_hqc1_p256` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `exp_hqc3_p384` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `exp_hqc5_p521` | 7 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test)) | 0 | 7 |
| `frodo976shake_rsa3072` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [39](#39-hybrid_leakcheck_test), [47](#47-composite_frodokem_kat_test)) | 0 | 8 |
| `frodo976shake_x25519` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test), [47](#47-composite_frodokem_kat_test)) | 0 | 8 |
| `frodo1344shake_rsa4096` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [39](#39-hybrid_leakcheck_test), [47](#47-composite_frodokem_kat_test)) | 0 | 8 |
| `frodo1344shake_x448` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test), [47](#47-composite_frodokem_kat_test)) | 0 | 8 |
| `frodo976aes_rsa3072` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [39](#39-hybrid_leakcheck_test), [47](#47-composite_frodokem_kat_test)) | 0 | 8 |
| `frodo976aes_x25519` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test), [47](#47-composite_frodokem_kat_test)) | 0 | 8 |
| `frodo1344aes_rsa4096` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [17](#17-hybrid_decode_neg_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [39](#39-hybrid_leakcheck_test), [47](#47-composite_frodokem_kat_test)) | 0 | 8 |
| `frodo1344aes_x448` | 8 ([1](#1-hybrid_interop_test), [13](#13-hybrid_kem_encode_test), [16](#16-hybrid_text_test), [28](#28-composite_kem_test), [30](#30-hybrid_cms_kem_test), [32](#32-composite_kem_bench), [39](#39-hybrid_leakcheck_test), [47](#47-composite_frodokem_kat_test)) | 0 | 8 |
