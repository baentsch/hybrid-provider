# Fuzzing the hybrid provider

The decode path — turning attacker-supplied DER into a key — is the highest-value
fuzz target in this provider. Any application that imports an untrusted public
key or PKCS#8 private key (PKI enrollment, key upload, CMS key import, a CLI run
over an untrusted file) reaches `hybrid_decode()` (SubjectPublicKeyInfo) and
`hybrid_decode_p8()` (PKCS#8 `PrivateKeyInfo`) in `hybrid_decoder.c`, and the
component sub-key loading they drive. This is a classic memory-safety surface:
a length or size taken from attacker-controlled DER, or a serialization call
that writes into a fixed-size key buffer, must be bounded *before* the write —
not checked afterwards.

The harness is `test/hybrid_decode_fuzz.c`. It loads the `default` and `hybrid`
providers, then hands raw bytes to `OSSL_DECODER` as DER with no keytype or
structure constraint, so every registered decoder — including both hybrid
decoders — is offered the input. It is always built with AddressSanitizer, and
so is the provider module it loads (an OOB access inside uninstrumented provider
code would otherwise go unreported).

In a libFuzzer build the provider module also gets coverage instrumentation
(`-fsanitize=fuzzer-no-link`). libFuzzer is guided by coverage it can see:
without it, it sees only the harness's own few dozen branches, keeps almost
none of the corpus, and does not steer into provider code. Both harnesses load
the providers in `LLVMFuzzerInitialize`, before fuzzing starts, so the session's
first lines show it: `Loaded 2 modules` (harness and provider), with thousands
of counters.

With clang 15 on a Linux 6.8 kernel, the ASan runtime crashes at random during
process start (no output, exit 139; about one run in four). With address
randomization off
(`setarch "$(uname -m)" -R`) it does not. This is the ASan runtime's problem
with high mmap randomization, not the provider's.

OpenSSL itself is not instrumented, so an out-of-bounds access inside libcrypto
(a component's own parsing) is reported only if it crashes. The harnesses find
bugs in our code: the splits, length checks and copies around those calls.

## Build

Enable with `-DHYBRID_FUZZ=ON`. The shape depends on the compiler:

- **clang** (has `-fsanitize=fuzzer`) → a coverage-guided libFuzzer binary.
- **gcc** (no libFuzzer) → standalone runners, wired into `ctest`: on every
  `ctest` run under ASAN, each harness writes its seeds (`-gen`, which runs
  every one of them), and the committed malformed decoder inputs are replayed
  (`hybrid_decode_fuzz_corpus`).

```sh
mkdir build && cd build
CC=clang cmake .. -DOPENSSL_ROOT_DIR=/path/to/openssl-3.5+ -DHYBRID_FUZZ=ON
make hybrid-provider hybrid_decode_fuzz hybrid_decode_fuzz_seed \
     hybrid_op_fuzz hybrid_op_fuzz_seed
```

OpenSSL 3.5+ lets the PQ components come from the default provider, so no
oqsprovider is needed; on 3.0–3.4 also load oqsprovider (the harness loads it if
present). `OPENSSL_MODULES` must point at the directory holding `hybrid.so`.

## Run

Coverage-guided (clang build), seeded with generated and committed inputs:

```sh
export OPENSSL_MODULES=$PWD
mkdir corpus-decode && cp ../test/corpus/decode/* corpus-decode/
./hybrid_decode_fuzz_seed -gen corpus-decode
./hybrid_decode_fuzz -max_len=65536 corpus-decode
```

Standalone (gcc build) — replay a corpus or individual files once each; a
non-zero exit / ASAN abort is the failure signal:

```sh
export OPENSSL_MODULES=$PWD
./hybrid_decode_fuzz ../test/corpus/decode        # or: ctest -R hybrid_decode_fuzz
```

Both harnesses turn off cede-to-default themselves (`HYBRID_CEDE_TO_DEFAULT=0`
unless already set), so every hybrid algorithm stays served.

## Seed corpus

The valid seeds are generated, not committed: `hybrid_decode_fuzz -gen <dir>`
(`hybrid_decode_fuzz_seed` next to a libFuzzer build) writes an SPKI and a
PKCS#8 file for every algorithm with an OID that is available, each checked to
decode back to the same key. Files over the harness's 64 KiB input cap, and key
types without encoders (hybrid KEMs unless `-DHYBRID_KEM_ENCODERS=ON`), are
skipped. `test/corpus/decode/` holds only malformed/truncated inputs.

## Operation harness

`test/hybrid_op_fuzz.c` covers what an application takes from a peer once a key
is loaded, plus raw key import, for every family (hybrid and composite
signatures and KEMs):

| Target | Input | Reaches |
|---|---|---|
| `verify` | public key + signature over a fixed message | the hybrid UINT32 length-prefix split and the composite fixed-PQ-length split, then each component's verify |
| `decaps` | private key + ciphertext | the hybrid and composite ciphertext splits, each component's decapsulation, the composite combiner |
| `import_pub`, `import_prv` | raw key | keymgmt `import` (`EVP_PKEY_fromdata`, `PUB_KEY` / `PRIV_KEY`) |
| `encpub` | encoded public key | keymgmt `set_params(ENCODED_PUBLIC_KEY)` on an empty key, the path a TLS key share takes (hybrid keymgmt only) |

Input layout, integers big-endian: byte 0 picks the target, bytes 1–2 the
algorithm (an index into the provider's tables, so it is stable), and the rest is
the payload. `verify` and `decaps` payloads are a UINT32 key length, the raw key,
then the signature or ciphertext. Because every input carries its own key, an
input means the same in every process: a crash file reproduces anywhere.

The seeds are **generated, not committed**: they embed keys whose sizes follow
the component providers' releases. `hybrid_op_fuzz -gen <dir>` (standalone build;
`hybrid_op_fuzz_seed -gen <dir>` next to a libFuzzer build) writes one seed per
target for every algorithm available, after checking that each runs as a
successful operation (a signature verifies, a decapsulation recovers the
encapsulated secret). In a gcc build the ctest `hybrid_op_fuzz` is that run.
Hybrid keys with an EC or RSA component have no raw private-key export, so they
get no `decaps` / `import_prv` seed; the split code they share is reached
through the other algorithms.

```sh
export OPENSSL_MODULES=$PWD
./hybrid_op_fuzz_seed -gen corpus-op                     # seeds
./hybrid_op_fuzz -max_len=131072 corpus-op               # coverage-guided
./hybrid_op_fuzz path/to/crash-XXXX                      # reproduce
```

The harness turns off cede-to-default itself (`HYBRID_CEDE_TO_DEFAULT=0` unless
already set), so the algorithm index always names an algorithm we serve.

## CI

The weekly exhaustive job (`.github/workflows/ci.yml`, `schedule` tier — never
blocks a PR) runs a **bounded, coverage-guided** libFuzzer session on this
harness: it builds with `CC=clang -DHYBRID_FUZZ=ON` against the latest ≥3.5
OpenSSL (PQ from the default provider, no oqsprovider), then fuzzes for 30 minutes
(the `fuzz_seconds` `workflow_dispatch` input overrides this for a deeper manual
run), seeded with the generated seeds (and, for decode, `test/corpus/decode`).
The corpus is persisted across runs via
`actions/cache` so coverage accumulates week over week; any crash fails the job,
uploads the crashing input as the `fuzz-crashes` artifact, and opens (or bumps) a
`fuzz`-labelled tracking issue in this repo — so a weekly failure is actionable
rather than left unseen in the Actions history (the same convention as the
`OQS hybrid drift` and `Deprecation tripwire` workflows). The job is a matrix
with one entry per harness (`decode`, `op`), run in parallel, each with its own
persisted corpus, crash artifact (`fuzz-crashes-<harness>`) and tracking issue.
No push/PR leg builds with `-DHYBRID_FUZZ=ON`, so the standalone ctest shape
above runs only in local gcc builds that enable it.

## OSS-Fuzz

The libFuzzer entry points (`LLVMFuzzerTestOneInput`) are OSS-Fuzz-ready: a
project `build.sh` need only compile `test/hybrid_decode_fuzz.c` and
`test/hybrid_op_fuzz.c` with `-DHYBRID_FUZZ_LIBFUZZER` and `$LIB_FUZZING_ENGINE`,
link the provider, and ship the output of each harness's `-gen` (plus
`test/corpus/decode` for decode) as the seed corpora.
