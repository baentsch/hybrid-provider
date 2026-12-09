# Security Policy

## Status

This provider is an **experimental, AI-generated project** and is **not intended
for production use**, and must not be relied upon to protect sensitive data.

What has been done:

- Every change is reviewed by a human maintainer before merging (see
  ["AI contributions"](CONTRIBUTING.md#ai-contributions)).
- An internal security review (November 2026); its hardening items are tracked,
  and closed, in [#178](https://github.com/baentsch/hybrid-provider/issues/178).
- CI runs the test suite under ASan/UBSan/LSan and TSan on every merge to
  `main`, and fuzzes the key decoders weekly ([docs/FUZZING.md](docs/FUZZING.md));
  the suite includes misuse and allocation-failure tests for every provider
  entry point.

What has not: an **independent audit**. Until there is one, the status above
stands.

Each release gets an AI-assisted security review of every change since the
previous release, with the findings checked by a maintainer. It covers
untrusted input (key files, wire data, parameters) and misuse of the provider's
entry points. Its findings are fixed before the release or listed under the
release's *Known gaps* in [CHANGES.md](CHANGES.md).

Accordingly, the project makes **no security guarantees**, operates **no
coordinated-disclosure or embargo process**, and does not request or assign CVEs.

## Reporting a problem

Reports of security-relevant defects are nonetheless welcome — they serve the
project's experimentation and interoperability goals.

- Please open an issue at
  <https://github.com/baentsch/hybrid-provider/issues> describing the problem
  and, where possible, how to reproduce it.
- Because there is no embargo process, do **not** expect confidential handling:
  treat anything you report as public.
- There is no guaranteed response time or fix commitment; triage is best-effort
  by the maintainer(s).

## Scope

This repository implements hybrid and composite constructions on top of
OpenSSL's public EVP API, delegating the underlying cryptographic primitives to
whichever OpenSSL provider supplies them — this is provider-agnostic by design
and any provider may be used (for example the OpenSSL default provider or
oqsprovider). Issues in those upstream components should be reported to the
respective projects rather than here.
