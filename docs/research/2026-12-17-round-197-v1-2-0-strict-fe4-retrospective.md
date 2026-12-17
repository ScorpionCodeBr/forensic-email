# Round 197 — 2026-12-17: v1.2.0 strict FE4 verification (retrospective)

**Retrospective record.** Written on 2026-12-17, after the
fact, from the commit named below and the files it created,
for the reason stated in the round 194 record. The numbering
is assigned now. Test counts, the user run and the read-only
re-check of the test leaf are the commit's claims, quoted as
recorded; nothing was submitted, fetched or rerun to write
this record beyond counting test functions in the tree.

Source: commit `1c9382041455734ff5eb939fc599fe9cb9546524`,
"v1.2.0 strict FE4 verification", after round 196. New files:
`proof-of-concept/signed_bundle_verifier.py` and its test
file; the production verifier gained the entry point, and
status was updated across the documents.

## The gap it closed

v1.1.0 could sign a real `.eml` in FE4 and keep an
OpenTimestamps receipt beside it, and the production verifier
could check headers, proof of work, the difficulty schedule
and a checkpoint — but only for the FE3 section-8 issuance
bundle, so a Bitcoin attestation in the sidecar stayed
present but unchecked forever, and the strict path still
exhibited attachment names it did not bind.

## What the commit did

`production_verifier.py verify-signed`, in a module beside
the production verifier rather than inside it, because the
command imports that verifier's strict JSON parser and an
import cycle or a copied bundle loader would be two strict
readers waiting to drift. Integration, not new cryptography:
the command's own strict loaders, and the demo's header-chain,
proof-of-work and difficulty-schedule checks over the whole
checkpoint span.

FE4 end to end — digest recomputed from the message
presented, signature, the unsigned summary recomputed, a
pinned public key enforced when supplied — and FE4 only,
because verifying FE3 under a strict verdict is the downgrade
a presenter wants, the same bytes renamed `invoice.pdf.exe`;
a bundle relabeled either way fails on the digest tags, and
FE3 command-line bundles still verify exactly as before in
the signing command, limits said there. The sidecar is
refused unless it is this bundle's, the commitment
`SHA-256(digest || signature)` recomputed and the proof bytes
replayed offline, so another leaf's receipt, an edited label,
a broken proof and pending sold as anchored in every editable
field gain nothing.

Headers are the verifier's own SPV file, with checkpoint and
chain pinned out of band, all or none, never fetched and
never the presenter's. Coverage is explicit: the checkpoint
span consecutive, ten blocks before the attestation, six
confirmations past it, a difficulty period's first block for
any boundary inside, updating by appending newer headers.
Outside that coverage an attestation is present but unchecked,
in those words; inside it, a commitment that is not that
block's Merkle root is false evidence and rejects even beside
an honest calendar; and the verifier's own headers failing
linkage, work, schedule or the checkpoint are a configuration
error, no verdict.

No verdict crosses the line: checked means the
signature-bound leaf was committed in that block, the height
hard and any time reading carrying block-stamp slop, one-sided
with no freshness commitment and therefore not the section-8
window, never an instant, pending a promise, possession
never identity, nothing about sending, delivery or the From
header, proved and not-proved lists in every verdict, and a
flag requiring a checked anchor for a verifier who came for
the time bound.

v1.2.0 in `VERSION` and in the command, kept equal by test;
minor, because FE3 hashes and bundles, FE4 digests, the bundle
and sidecar formats and the section-8 path were unchanged and
nothing already signed changed meaning; the canonicalization
and demo modules byte-identical. 386/386 tests in the commit
message (7 new: mined regtest-format headers and mocked
calendars, renamed and re-typed attachments, the downgrade
both ways, false, uncovered, shallow and boundary
attestations, trust roots all-or-none, exit codes; nothing
submitted live), 386 test functions in the tree, and a
clean-copy user run that signed a realistic multipart message
with an accented attachment, verified it strictly, and failed
the same message renamed.

## Limits, as the commit states them

FE4 was still not inside the section-8 issuance bundle, whose
two-sided window still carried FE3 and had never been anchored
live — the combination an external audit then named, and not
something this record should backdate into v1.2.0. No adoption,
no independent review, no real-world mail diversity, a command
line in English, and the live calendar Bitcoin branch still
not observed: the 2026-12-17 test leaf was re-checked
read-only later that day and answered 404, still pending. The
commit records a scheduled read-only check to write down the
real continuation when the batch is mined, never to invent
one; this record does not assert that check's outcome.

The next record in this directory should be round 198, the
external-audit correction itself, written when it lands and
not retrospectively.

## Sources

- Commit `1c93820` and its full message;
  `proof-of-concept/signed_bundle_verifier.py` as created there.
