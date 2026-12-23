# Review guide

What a pull request review, human or AI, looks for here. The rules come from
[CLAUDE.md](CLAUDE.md) and [CONTRIBUTING.md](CONTRIBUTING.md), which remain the
reference; the short form an automated review quotes is
[CLAUDE.md "Review rules"](CLAUDE.md#review-rules).

## Focus

- **EVP-only.** Cryptographic operations go through the public EVP API. No
  internal OpenSSL headers, no reaching into libcrypto internals.
- **Untrusted input.** Every wire length is bounds-checked before a
  DER/SPKI/PKCS#8 blob is split or copied from. Every dispatch function checks
  its own pointer arguments and state (`HYBRID_ARG` / `HYBRID_BUF` /
  `HYBRID_INITED`).
- **Secrets.** Private-key and shared-secret buffers are wiped on *every* exit
  path, error paths included (`OPENSSL_cleanse` / `OPENSSL_clear_free` /
  `OPENSSL_secure_clear_free`). Checks on secret bytes run in constant time
  (`CRYPTO_memcmp` or a full-length loop), never `memcmp`.
- **Diagnostics.** `ERR_raise*` strings and logs carry algorithm names and
  public lengths only, never key or secret bytes.
- **Skips and notes in tests.** A test skips only when a probe finds a
  prerequisite missing. The output names the reason, a one-line comment names
  the probe, the summary counts the skip, and the PR description justifies it.
  A failing step is a failure, never a skip or a note. The one configured
  exception is a row deferred through `HYBRID_TEST_DEFER`.
- **Tests match the change.** Changed behaviour comes with a test that covers
  it, failure paths included.
- **Docs match the change.** The algorithm tables, the README inventory and
  design.md agree with the code.

## Left to CI

Don't repeat what CI already checks:

- compiler warnings (`-DHYBRID_WERROR=ON`) and the hardened build
- memory errors, leaks and data races that the sanitizer legs find
- copy-paste (`scripts/check-duplication.py`)
- the pinned revision in full draft citations (`test/spec_pins.txt`)
- component sizes, README algorithm counts and TLS code-point ranges
  (`hybrid_sizes_test`, `hybrid_count_test`, `hybrid_capability_test`)
