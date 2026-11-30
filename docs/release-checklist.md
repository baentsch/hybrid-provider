# Release checklist

Everything that has to be repeated or re-validated for each release. Copy the
list into the release's tracking issue and tick each item there. An item that
cannot be ticked blocks the release, or is recorded in the release notes as a
known gap, with a reason.

Rule for contributors: a PR that adds something to repeat per release (a new
drift job, a new external interop peer, a new vendored vector file, a new
provisional code point) adds the matching item here in the same PR. When an
automated check replaces a manual step, the item here points to the check.

## A. Before the first release

These hold the first release and do not repeat afterwards.

- [ ] Every open item of #183 is closed: X-Wing key format and `eseed`
      vectors, the unused composite ML-KEM vector fields, the validation
      requirements tested through our hybrids, and recorded revision pins with
      drift checks.
- [ ] File and function names are orthogonal across the families, so a name
      says which family it belongs to. Today the composite signature family
      goes unqualified while the KEM family is qualified: `composite_prov.h`,
      `composite_keymgmt.c` and `composite_key_load_pub` stand beside
      `composite_kem_prov.h`, `composite_kem_keymgmt.c` and
      `composite_kem_key_load_pub`. Rename to one scheme (e.g.
      `composite_sig_*`) in a single change before the first release, while no
      downstream code depends on the names.
- [ ] IETF Hackathon corpus, both directions. *We read them* is in place
      ([pqc-corpus-interop.md](pqc-corpus-interop.md)). *They read us* is not
      yet: our `generate` artifacts have to be submitted to
      [IETF-Hackathon/pqc-certificates](https://github.com/IETF-Hackathon/pqc-certificates)
      and the corpus CI has to verify them against every other implementation
      there. Every failure on either side must be explained: full conformance
      of every peer cannot be achieved before a release, so a peer failure
      does not block it if we can name the spec rule the peer breaks (a
      NONCONF in our tool, or the corresponding report on their side). An
      unexplained failure blocks. Submit last: only once every other
      item here is done and our own tests show compliance, that is, every
      STANDARDS.md §2 *Conformance evidence* block for a submitted algorithm
      lists nothing as *not yet tested*. The submission is a maintainer
      action.

## B. Every release

### Scheduled jobs and their issues

The scheduled jobs open an issue when they fail and close it once green again.
Before a release, all of them must be green on the release commit, with no open
issue left untriaged.

- [ ] Dispatch the CI workflow on the release commit
      (`gh workflow run ci.yml --ref <commit>`). This runs the weekly matrix
      (every OpenSSL leg against liboqs main and oqsprovider main) and the fuzz
      job. All legs pass.
- [ ] No open issue with any of these labels, or each one is triaged as
      upstream churn that does not affect the release:
      `gh issue list --state open --label <label>` for `weekly-ci`, `fuzz`,
      `deprecation`, `oqs-hybrid-drift`, `xwing-kat-drift`, `pqc-certs-drift`.
- [ ] Dispatch the drift workflows and confirm they pass:
      `oqs-hybrid-drift.yml`, `xwing-kat-drift.yml`, `pqc-certs-interop.yml`,
      `deprecation-tripwire.yml`.

### Standards conformance ([STANDARDS.md](../STANDARDS.md))

- [ ] Every cited spec revision in STANDARDS.md §2 is the latest one, or its pin
      is deliberate and the reason is stated there. Check each draft on the IETF
      datatracker.
- [ ] Each §2 *Conformance evidence* block matches what the tests do, and no
      claim in README.md, STANDARDS.md or the release notes goes beyond what the
      block lists as tested.
- [ ] Each vendored vector file is identical to its regeneration script's output
      at the pinned revision. Only `xwing_kat.txt` is checked automatically
      (`xwing-kat-drift.yml`). The others need a manual diff:

      ```sh
      python3 test/regen_composite_kat.py     | diff - test/composite_kat.txt
      python3 test/regen_composite_kem_kat.py | diff - test/composite_kem_kat.txt
      OPENSSL_BIN=<3.5+ openssl> python3 test/regen_xwing_kat_keys.py \
          | diff - test/xwing_kat_keys.txt
      ```

      `test/cms_composite_sigs_appb.pem` (the CMS composite signatures draft's
      Appendix B) has no regeneration script: compare it by hand with the
      pinned draft.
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
      `.github/workflows/ci.yml`), at oqsprovider's latest release and at its
      main branch (`hybrid_matrix_test`, weekly tier). If the pin has fallen
      behind the latest release, bump it in this release cycle.
- [ ] IETF Hackathon corpus at the newest artifact round, 0 FAIL, on an
      OpenSSL with CMS KEMRI (3.6+):

      ```sh
      python3 test/pqc_corpus_interop.py --openssl <ossl> --libpath <libdir> \
          --module-dir <build> --strict all
      ```

      Full peer conformance cannot be achieved before a release, but every peer
      failure has to be explained. Each NONCONF line names the spec rule the
      peer's artifact breaks: check it still holds, and that it is listed under
      *Peer non-conformance* in [pqc-corpus-interop.md](pqc-corpus-interop.md),
      with any new one added there. A FAIL is unexplained and blocks.
      If our `generate` output differs from what was last submitted, submit it
      again.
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

- [ ] Bump the version that `OSSL_PROV_PARAM_VERSION` reports
      (`hybrid_get_params` in `hybrid_prov.c`).
- [ ] README.md's *Algorithms served* line matches the tables
      (`hybrid_count_test`).
- [ ] CLAUDE.md's project structure lists every test file, and TESTING.md
      describes every test.
- [ ] SECURITY.md's *Status* section and the README banner still describe the
      project's status correctly.
