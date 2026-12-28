# Changes

Release notes, newest release first. Each entry is written as part of its
release ([docs/release-checklist.md](docs/release-checklist.md), *Release
metadata*). The version is set once, by `project()` in
[CMakeLists.txt](CMakeLists.txt). The provider reports it as
`OSSL_PROV_PARAM_VERSION`, as shown by `openssl list -providers -verbose`.

An entry links to the documents that hold the facts and does not copy them:
the algorithm inventory is in [README.md](README.md), conformance per
specification in [STANDARDS.md](STANDARDS.md) §2, key formats in
[KEYS.md](KEYS.md).

## 0.1.0 (unreleased)

First release.

### Contents

<!-- What the release serves, one line per family, each linking to its
     README.md table and its STANDARDS.md section. -->

### Requirements

<!-- The OpenSSL floors per family, as README.md states them and the weekly
     matrix confirms (checklist: "Platform and robustness"). -->

Which oqsprovider and liboqs to use with it:
[Component provider versions](README.md#component-provider-versions).

### Known gaps

<!-- Every checklist item that could not be ticked, with its reason, and every
     *Not yet tested* item of a STANDARDS.md §2 *Conformance evidence* block,
     linked rather than restated. -->

### Provisional identifiers

<!-- The private-use TLS code points and private OID arcs this release uses,
     and that they give way to assigned values (checklist: "Provisional
     identifiers"). -->
