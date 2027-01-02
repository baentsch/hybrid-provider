# Changes

Release notes, newest release first. The top entry is the version in
development: a PR that changes something users notice adds it there, and the
release completes and dates the entry
([docs/release-checklist.md](docs/release-checklist.md), *Release metadata*).
The version is set once, in [CMakeLists.txt](CMakeLists.txt), with the suffix
`-dev` between releases. The provider reports it as `OSSL_PROV_PARAM_VERSION`,
as shown by `openssl list -providers -verbose`.

An entry lists what changed since the previous release, and the known gaps no
other document states. What the provider contains and requires is in
[README.md](README.md), conformance per specification in
[STANDARDS.md](STANDARDS.md) §2.

## 0.2.0 (in development)

- New TLS group `SecP384r1MLKEM768` (`0x11F0`, draft-stein-tls-secp384r1-mlkem768).
  It is the same KEM as `p384_mlkem768`, which stays available under
  oqsprovider's private code point.
- Fixed: hybrid KEMs with an EC half accepted a raw public key, such as a TLS
  key share, or a ciphertext whose EC point started with `0x06` or `0x07` instead
  of `0x04` (uncompressed). They now refuse it: RFC 10024 (TLS 1.3) and the CFRG
  hybrid KEMs allow only the uncompressed form, and the CFRG ones derived a
  different secret from such a ciphertext.
- The default build is now optimised (`CMAKE_BUILD_TYPE=Release`), which makes
  the module about a third smaller. Use `-DCMAKE_BUILD_TYPE=Debug` for debugging.
- The module is about 100 KB smaller: TLS capabilities are built when asked for.
- Config can declare an experimental hybrid KEM with `define-kem` (see
  [USAGE.md](USAGE.md#declaring-an-experimental-hybrid-kem-define-kem)). The
  name is operation-only: EVP fetch, keygen, encapsulate, and decapsulate; no
  OID, TLS code point, or key files. `combiner` must be `concat`. Optional
  `algN-group` sets an EC group. A wrong declaration is dropped and the
  provider still loads; `HYBRID_LOG=caps` says why. The component sizes are
  found when the first key is made or imported.

## 0.1.0 (2027-01-01)

First release. [README.md](README.md) describes what it contains and requires,
[STANDARDS.md](STANDARDS.md) what has been tested against which specification.

Private-use and prototype identifiers (OIDs, TLS code points) can change in a
later release. Keys and certificates that use them may then stop working.

### Known gaps

- A hybrid signature accepts any fixed-length digest the caller names, weak ones
  such as MD5 and SHA-1 included, and is then only as collision-resistant as that
  digest ([USAGE.md](USAGE.md), *Digests*).
- `component-providers` takes at most 8 providers. Further names are ignored
  without an error.
- Some malformed private keys are refused without an error that says what is wrong.
