# Governance

## Principles

The project follows these principles:

- **Openness.** It operates in the open, accepts contributions from anyone, and
  produces open-source software (Apache-2.0).
- **Respect.** It fosters respectful interaction between all participants
  ([Code of Conduct](CODE_OF_CONDUCT.md)).
- **Scientific integrity.** It follows cryptographic research and standards, and
  favours long-term research goals over short-term commercial interests.
- **Best effort.** It is a research and experimentation project. It makes no
  promises it cannot keep, and nothing in it is meant for production use (see
  [SECURITY.md](SECURITY.md)).

The project's **scope** is part of these principles:

- **Composition, not primitives.** The project combines algorithms served by
  other OpenSSL providers. It does not implement cryptographic primitives.
- **Provider-agnostic, public API only.** Components may come from any provider.
  The project uses only OpenSSL's public EVP API and treats every component
  provider alike, whoever maintains it; it is tied to none of them. Its one
  fixed reference is OpenSSL itself, the platform it builds on.
- **No duplication.** By default it gives way to any implementation OpenSSL
  already serves.
- **Human accountability.** AI-assisted work is welcome and disclosed; a human
  committer or maintainer reviews and is accountable for every change
  ([CONTRIBUTING.md](CONTRIBUTING.md)).

## Decision making

Decisions are made in the open, on GitHub, guided by the principles above and by
reasoned, respectful discussion. The project aims for consensus and works by
[lazy consensus](https://community.apache.org/committers/decisionMaking.html):
a proposal that draws no objection within a reasonable time is accepted.

When consensus cannot be reached, committers and maintainers, including the lead
maintainer, decide by simple majority; the lead maintainer breaks ties. This also
applies to appointing or removing committers and maintainers.

The **lead maintainer** may veto any decision. A veto is final, and its reasons
are recorded in the issue or pull request concerned, together with any
objections.

Committers and maintainers disclose any affiliation or interest that bears on a
decision they take part in, in the issue or pull request concerned.

## Roles

### Users

Anyone using the project's software. Users abide by the [license](LICENSE.md)
and are encouraged to report issues and take part.

### Contributors

Anyone who contributes code, documentation, tests, reviews or discussion.
Contributions are accepted on their merits, from anyone, under the
[contribution guidelines](CONTRIBUTING.md).

### Committers

Contributors with write access. They review and merge pull requests, help with
releases and security fixes, and take part in setting technical direction and
priorities.

Any contributor may be proposed, or propose themselves, in a public issue after
**sustained contribution**: typically several substantial merged pull requests
and helpful reviews over about three months. Contributors aiming for this role
are encouraged to ask early what would help them get there.

### Maintainers

Committers who share responsibility for the project as a whole: releases,
security response ([SECURITY.md](SECURITY.md)), role assignments and proposals
to change this document. Any committer with a sustained record in that role may
be proposed in the same way.

### Lead maintainer

The maintainer who is finally accountable for the project's direction,
principles and scope, and who holds the veto described under
[Decision making](#decision-making).

### Appointment and removal

Committers and maintainers are appointed as follows:

1. **Proposal.** A public issue names the candidate and the role and points to
   their contributions. If someone else makes the proposal, the candidate
   confirms there that they accept.
2. **Decision.** All current committers and maintainers take part, as described
   under [Decision making](#decision-making). While there is only a lead
   maintainer, they decide alone. Candidates do not take part in the decision
   about themselves, and several candidates are decided on one by one.
3. **Appointment.** The lead maintainer or another maintainer records the outcome
   in the issue, adds the new role holder to the list below by pull request, and
   grants the access the role needs.

Removal for reasons other than inactivity follows the same steps, except that no
consent is needed; the person concerned is heard but does not take part in the
decision. Access is withdrawn when a role ends. The lead maintainer role passes
on only as described under [Continuity](#continuity).

### Current role holders

Lead maintainer: @baentsch. There are no other maintainers or committers yet:
**both roles are open**, and anyone interested in the evolution of hybrid
algorithms is cordially invited to grow into them. A first issue, question or
pull request is a good way to start; [CONTRIBUTING.md](CONTRIBUTING.md#getting-started)
lists where to find suitable tasks.

Committers and maintainers who are inactive for six months return to contributor
status and may be reappointed at any time. For the lead maintainer,
[Continuity](#continuity) applies instead.

## Redistributions

Redistributions of the project (packaged copies, copies inside other projects)
are welcome under the license. To keep a single, interoperable implementation,
they are asked to work
[**upstream first**](https://docs.fedoraproject.org/en-US/project/upstream-first/):
fixes and features are contributed upstream before or alongside any local copy,
and redistributions track tagged upstream releases. They are also asked not to
change algorithm names, TLS code points or OIDs.

When the project publishes a security fix, it notifies known redistributions
(see [SECURITY.md](SECURITY.md)). To be notified, open an issue that names the
redistribution and a contact; like any issue, it is public.

Maintainers of an established redistribution are welcome to become committers
under the same terms as any contributor.

## Continuity

The lead maintainer may name a successor in this document. The successor takes
over if the lead maintainer steps down, or has been inactive for **six months**
without announcing an absence and has not responded within **four weeks** to a
public issue addressed to them. Currently, no successor is named.

If no successor is named, the maintainers choose one from among themselves. If
there are no other maintainers either, anyone may continue the work as a fork
under the same license. A fork uses its own name and does not present itself as
this project.

## Changes to this document and to the project's home

A change to this document is announced in a public issue, with at least two weeks
for discussion; changes to the principles or the scope require at least four
weeks. It is then decided as described under [Decision making](#decision-making).
Objections raised in the discussion are recorded with the change.

A change of the project's home, for example a move to a foundation, is announced
and discussed in the same way as a change to the principles, and needs the lead
maintainer's agreement.

## Credits

This document is based in part on the
[governance document of oqs-provider](https://github.com/open-quantum-safe/oqs-provider/blob/main/GOVERNANCE.md).
