# Changes

Release notes, newest release first. Each entry is written as part of its
release ([docs/release-checklist.md](docs/release-checklist.md), *Release
metadata*). The version is set once, by `project()` in
[CMakeLists.txt](CMakeLists.txt). The provider reports it as
`OSSL_PROV_PARAM_VERSION`, as shown by `openssl list -providers -verbose`.

An entry lists what changed since the previous release, and the known gaps no
other document states. What the provider contains and requires is in
[README.md](README.md), conformance per specification in
[STANDARDS.md](STANDARDS.md) §2.

## 0.1.0 (2027-01-01)

First release. [README.md](README.md) describes what it contains and requires,
[STANDARDS.md](STANDARDS.md) what has been tested against which specification.

Private-use and prototype identifiers (OIDs, TLS code points) can change in a
later release. Keys and certificates that use them may then stop working.
