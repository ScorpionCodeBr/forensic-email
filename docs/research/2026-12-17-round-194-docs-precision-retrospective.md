# Round 194 — 2026-12-17: documentation precision pass (retrospective)

**Retrospective record.** This log was not written when the
work was done. It was written on 2026-12-17, after the fact,
from the commit named below and the files that commit changed,
because an external audit found the research log stopping at
round 193 while the repository had moved to v1.2.0. Rounds
194-197 close that gap in commit order; the numbering is
assigned now, in sequence, and no claim is made that anyone
called this work "round 194" at the time. Measurements are
the ones the commit message carries, quoted as its claims;
none was rerun for this record, and none is invented here.

Source: commit `07f68ddec5b362163d3d4cbec9bc29e7b397bf72`,
"Docs precision pass (2026-12-17): key possession, not
authorship; a window, not an instant; a receipt attestation,
not observed delivery", directly after round 193
(`ad57f97`, 333 tests). Eighteen documents changed, no code:
both READMEs, both explainers, both whitepapers, both
hash-time binding files, both legacy-mail files, both
manifestos, architecture, implementation, legal, threat
model, contributing, and the proof-of-concept README.

## What the commit did

An adversarial reading of every top-level document against
the project's own precision rule, with the Portuguese brought
back into substance parity. The strong claims were kept
strong — a server alone, without the keys, can neither forge
a verifying signature nor insert one into a past anchor, and
a changed covered byte fails — and the ones that did not hold
were corrected where they stood.

Corrected, as the commit lists them: "provably authentic";
forgery as mathematically infeasible (without the key, under
stated assumptions; a shared, leaked or stolen key signs
identically); immutable time (append-only in practice,
reorganizations and rewrite cost real); proving the real date
and time, and `S > A` as clean falsity (the basic form only
fails to contradict an old date, and a low miner stamp can
false-reject an honest claim); exclusive control as fact (a
deployment premise the verifier cannot observe); receipts as
delivered at this time, fact of delivery, proof of
communication or a different party (a key holder's
attestation, a claimed time a claim, silence a gap and not a
confession); one byte anywhere (covered fields only;
attachment names and types then unbound); "trustless" for
OpenTimestamps and for CronoHash; reveals nothing; a
self-contained bundle (trust roots must be the verifier's);
any-anchor verification; denial refuted; graceful
degradation; a chain of custody that verifies itself; a
public anchor as a qualified timestamp; conclusive
authorship, delivery and time; an unsigned pending
attestation as a submission receipt; DKIM as necessary;
novelty of the combination; independent adversarial review;
stale test counts replaced by 333, verified at `ad57f97`; a
missing heading, a test command that did not run the suite,
and section references that pointed nowhere.

Portuguese gaps closed in the same commit: the
attachment-metadata and no-signing-button limits in the
README, a whitepaper sentence still claiming a specific
person signed at a specific moment and it was delivered, SPV
inclusion and the `1 <= gap` bound in hash-time binding, the
legacy references section, and the current-status limits in
both explainers.

## What it deliberately did not do

The status of attachment binding, a signing command and
opt-in OpenTimestamps anchoring was left as it stood that
day — those are rounds 195 and 196 — and `docs/research/`
was left as the historical record it is. That last choice is
why old logs still carry the counts and claims of their
dates; it is not a reason for the top-level documents to.

No test count changed: 333 test functions in the tree before
and after, counted again for this record. The commit carries
no measurement beyond that, and this record adds none.

## Open after it

Attachment names and types unbound in FE3; no command a
person could sign a real `.eml` with; no public-chain anchor
client; no live section-8 anchor; no adoption, no
independent review of the code, no real-world mail diversity.

## Sources

- Commit `07f68dd` and its full message; round 193 log, this
  directory.
