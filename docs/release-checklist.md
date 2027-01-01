# Release checklist

Everything that has to be repeated or re-validated for each release. Copy the
list into the release's tracking issue and tick each item there. An item that
cannot be ticked blocks the release, or gets its reason in the tracking issue.
If users of the release can run into it, it is also a known gap: listed under
*Known gaps* in the release notes ([CHANGES.md](../CHANGES.md)), unless another
document already states it.

Rule for contributors: a PR that adds something to repeat per release (a new
drift job, a new external interop peer, a new vendored vector file, a new
provisional code point) adds the matching item here in the same PR. When an
automated check replaces a manual step, the item here points to the check.

## A. Before the first release

These hold the first release and do not repeat afterwards.

- [x] Every open item of #183 is closed: X-Wing key format and `eseed`
      vectors, the unused composite ML-KEM vector fields, the validation
      requirements tested through our hybrids, and recorded revision pins with
      drift checks. #183 closed on 2026-12-09.
- [x] File and function names are orthogonal across the families, so a name
      says which family it belongs to: the composite signature family is
      `composite_sig_*` / `COMPOSITE_SIG_*` (files, functions, types, tests)
      beside the KEM family's `composite_kem_*` / `COMPOSITE_KEM_*`. Renamed
      before the first release, while no downstream code depended on the names.
- [x] IETF Hackathon corpus, *we read them*: every artifact of the corpus's
      producers for an algorithm we serve is read, or its failure is explained by
      the spec rule it breaks or the wrong OID it carries
      ([pqc-corpus-interop.md](pqc-corpus-interop.md)). Checked on 2026-12-30 at
      `0d76fc8` against corpus `ac57d88`. *They read us*, the confirmation by the
      other producers, is still open: it needs our submission, which follows the
      tag (section B, *Interoperability*).

## B. Every release

The boxes in this section stay empty here: they are ticked in the release's
tracking issue.

### Scheduled jobs and their issues

The scheduled jobs open an issue when they fail and close it once green again.
Before a release, all of them must be green on the release commit, with no open
issue left untriaged.

- [ ] Dispatch the CI workflow on the release commit
      (`gh workflow run ci.yml --ref <commit>`). This runs the weekly matrix
      (every OpenSSL leg against liboqs main and oqsprovider main) and the fuzz
      job. All legs pass. The latest-OpenSSL ASan/UBSan/LSan and
      ThreadSanitizer jobs run only on pushes to main, not in this dispatch:
      check them in the release commit's push run.
- [ ] No open issue with any of these labels, or each one is triaged as
      upstream churn that does not affect the release:
      `gh issue list --state open --label <label>` for `weekly-ci`, `fuzz`,
      `deprecation`, `oqs-hybrid-drift`, `spec-drift`, `pqc-certs-drift`,
      `xwing-interop`, `pkcs11-interop`, `stale-links`.
- [ ] Dispatch the drift and interop workflows and confirm they pass:
      `oqs-hybrid-drift.yml`, `spec-drift.yml`, `pqc-certs-interop.yml`,
      `xwing-interop.yml`, `pkcs11-interop.yml`, `deprecation-tripwire.yml`,
      `link-check.yml`.
- [ ] Open each link the `link-check.yml` run's log lists as `unverified` in a
      browser: those sites refuse automated requests, so only a person can tell
      whether the link still works.
- [ ] After tagging: the tag's `demo-images.yml` run passed and published
      `ghcr.io/baentsch/hybrid-provider:<version>` (amd64 and arm64).

### Open issues

The items above cover only the scheduled jobs' labels. Every other open issue
is reviewed at code freeze, early enough to fix what has to be fixed.

- [ ] An AI-assisted report goes through every open issue
      (`gh issue list --state open --limit 1000`) and recommends for each one
      either *resolve before release* or *can stay open*, with a one-line
      reason based on the issue itself. Resolve it first if leaving it open
      would ship a defect in a served algorithm (wrong result, security or
      interop failure), a documented claim that is not true, or a provisional
      identifier that clashes with a released one. It can stay open if it is a
      feature or future work, if it waits for an upstream release, or if it is
      a gap the documentation states. The report goes into the release's
      tracking issue, and a maintainer decides on each recommendation.
- [ ] Each issue kept open that users of the release can run into is listed,
      with its number, under *Known gaps* in [CHANGES.md](../CHANGES.md),
      unless another document already states it.
      Before tagging, issues opened since the report are reviewed the same way.

### Security review ([SECURITY.md](../SECURITY.md))

- [ ] AI-assisted security review of `git diff <previous release tag>..<release
      commit>` (first release: everything since the November 2026 review,
      #178), covering untrusted input and entry-point misuse. A maintainer
      checks each finding; each is fixed, or recorded under *Known gaps* in
      [CHANGES.md](../CHANGES.md).

### Standards conformance ([STANDARDS.md](../STANDARDS.md))

- [ ] Every pin in `test/spec_pins.txt` is the latest revision, or its pin is
      deliberate and the reason is stated in STANDARDS.md §2. A draft published
      as an RFC is cited and tested as the RFC. `spec-drift.yml` (dispatched
      above) checks the datatracker for each pin and passes.
- [ ] Each §2 *Conformance evidence* block matches what the tests do, and no
      claim in README.md, STANDARDS.md or the release notes goes beyond what the
      block lists as tested.
- [ ] Each vendored vector file is identical to its regeneration script's output
      at the pinned revision. `spec-drift.yml` checks every file that declares
      itself with a `regenerate:` line; its `inventory` check fails on any other
      data file under `test/` not listed as ours, and on a `test/regen_*.py`
      no file names (locally:
      `python3 scripts/check-spec-drift.py inventory vendored`).
- [ ] Provisional identifiers: the private-use TLS code points (composite
      signatures, the HQC hybrid groups) and the private OID arc of the
      experimental composite tiers. If IANA or the draft has since assigned
      real values, switch to them before the release. `hybrid_capability_test`
      passes against the default provider and oqsprovider.

### Interoperability

- [ ] Default provider (CLAUDE.md baseline): `hybrid_test` and
      `hybrid_tls_test` pass on the latest OpenSSL release, so every hybrid KEM
      the default provider serves interoperates with ours in both directions,
      byte for byte.
- [ ] oqsprovider: interop passes at the CI pin (`OQSPROV_REF` in
      `test/oqs_pins.env`), at oqsprovider's latest release and at its
      main branch (`hybrid_matrix_test`, weekly tier). If the pin has fallen
      behind the latest release, bump it in this release cycle.
- [ ] IETF Hackathon corpus at the newest artifact round, 0 FAIL, on an
      OpenSSL with CMS KEMRI (3.6+):

      ```sh
      python3 test/pqc_corpus_interop.py --openssl <ossl> --libpath <libdir> \
          --module-dir <build> --component-providers "default oqsprovider" \
          --strict all
      ```

      with `oqsprovider.so` in `<build>` (composite FrodoKEM's PQ half, loaded
      inside the hybrid provider only).

      Full peer conformance cannot be achieved before a release, but every peer
      failure has to be explained. Each NONCONF line names the spec rule the
      peer's artifact breaks: check it still holds, and that it is listed under
      *Peer non-conformance* in [pqc-corpus-interop.md](pqc-corpus-interop.md),
      with any new one added there. A FAIL is unexplained and blocks.
- [ ] Rehearse the corpus submission locally: other implementations read our
      `generate` output (the corpus CI's checkers that implement our
      algorithms), and the corpus's own file checks pass on it. Every failure is
      explained, as above. Every STANDARDS.md §2 *Conformance evidence* block for
      a submitted algorithm lists nothing as *not yet tested*.
- [ ] After tagging: if there is no submission yet, or our `generate` output
      has changed since the last one, submit artifacts generated from the release
      commit to
      [IETF-Hackathon/pqc-certificates](https://github.com/IETF-Hackathon/pqc-certificates),
      whose CI and other producers then check them. It does not hold the release,
      as it depends on others. The submission is a maintainer action. Then update
      the statements in STANDARDS.md and
      [pqc-corpus-interop.md](pqc-corpus-interop.md) on what has been submitted.
- [ ] Composite ML-KEM CMS (KEMRI) both ways against kemri_toy:
      `test/pqc_kem_cms_interop.sh`, with no FAIL.
- [ ] Third-party component providers: rerun `provider_matrix` and update
      [provider-interop-results.md](provider-interop-results.md).
- [ ] CLI path: `test/hybrid_scenarios.sh` passes against the release build.
- [ ] Downstream demo: `integrations/curl-nginx-3alg` builds and completes its
      handshake (see its README.md).

### Platform and robustness

- [ ] The OpenSSL floors stated in CLAUDE.md and README.md still match the
      weekly matrix legs that pass.
- [ ] Cede-to-default: on the latest OpenSSL release, `hybrid_cede_test`
      passes, and any algorithm the default provider newly serves is withdrawn
      by default.
- [ ] ASan/UBSan/LSan, TSan and the pre-3.5 sanitizer leg pass. Code coverage
      has not dropped since the last release.
- [ ] The composition-overhead benchmark guard passes (`ctest -L bench`).

### Release metadata

- [ ] Set the release version in `CMakeLists.txt`, its one source: the number
      in `project()`, and an empty `HYBRID_PROV_VERSION_SUFFIX`. The provider
      reports it as `OSSL_PROV_PARAM_VERSION`, and `hybrid_dispatch_test` (D3)
      checks that it does.
- [ ] [CHANGES.md](../CHANGES.md) has the release's entry, with its date: what
      changed since the previous release, first of all what breaks existing use
      (algorithms removed, identifiers, key formats or defaults changed), and
      the known gaps no other document states. It does not repeat README.md or
      STANDARDS.md.
- [ ] README.md's *Algorithms served* line matches the tables
      (`hybrid_count_test`).
- [ ] CLAUDE.md's project structure lists every test file, and TESTING.md
      describes every test.
- [ ] SECURITY.md's *Status* section and the README banner still describe the
      project's status correctly.
- [ ] The release tag `v<version>` is signed (`git tag -s`) and, before it is
      pushed, passes the check in SECURITY.md, *Verifying a release*. The version
      in that section's command is this release's.
- [ ] After tagging: a PR opens the next version: its number in `project()`,
      the suffix `-dev`, and a new top entry in CHANGES.md.
