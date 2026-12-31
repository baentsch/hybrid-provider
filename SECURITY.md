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

When a fix for a security-relevant defect is published, the project notifies
known redistributions of this project (see [GOVERNANCE.md](GOVERNANCE.md)).

## Scope

This repository implements hybrid and composite constructions on top of
OpenSSL's public EVP API, delegating the underlying cryptographic primitives to
whichever OpenSSL provider supplies them — this is provider-agnostic by design
and any provider may be used (for example the OpenSSL default provider or
oqsprovider). Issues in those upstream components should be reported to the
respective projects rather than here.

## Verifying a release

The maintainer signs the git tag of each release with an SSH key used only for
that. To check a tag in a clone of this repository (git 2.34 and OpenSSH 8.2 or
later):

```sh
echo 'hybrid-provider ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIYEbOahw/0dBpRpKULlZWHLgEL4yxampTXNaueAP2L' > allowed_signers
git -c gpg.ssh.allowedSignersFile=allowed_signers verify-tag v0.1.0
```

A valid tag gives `Good "git" signature for hybrid-provider`. If the output says
`No principal matched`, another key signed it: do not trust the tag. A valid
signature shows that the release is the maintainer's; it says nothing about how
secure the code is. GitHub lists the same key at
<https://api.github.com/users/baentsch/ssh_signing_keys>.
