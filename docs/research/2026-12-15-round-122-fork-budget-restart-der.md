# Research Round 122 — 2026-12-15 — Fork Budget Restart (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 121 read the remaining count forks
past the budget by abstraction, but the other non-conditional
fork sites still claimed nothing there, round 121's stated
honest limit.

## The non-conditional fork sites read by restart past the budget

Three fork sites claimed nothing once earlier undecided forks
spent the six-bit budget: OP_IFDUP on an element of undecided
truthiness (round 89 — a canonical unknown result, unknown
bytes or a digest, a bounded element that can be zero, an
affine form that can be zero), OP_SIZE of an affine or bounded
element (rounds 97/105), and an OP_PICK / OP_ROLL index fork
(round 112 — a canonical, bounded, affine or unknown-bytes
index). Six budget spenders — conditional tests of a canonical
unknown result the false case survives either way — left no
budget for any of them, and the reading claimed nothing,
although each site either fails there or leaves a top element
a restart can keep, exactly as rounds 119–121's consumer
abstraction does.

Where such a fork passes the remaining budget, it is now read
by that restart instead. OP_IFDUP either underflows on the
materialized element — the failure the reading claims either
way — or leaves that element on top, duplicated or not: a
canonical unknown result, unknown bytes, a digest or a bounded
element as itself, an affine form widened to its bounded
value bounds, its correlation with the forgotten base lost.
OP_SIZE either underflows the same way or pushes a
non-negative size, kept as a bounded element. OP_PICK /
OP_ROLL either fails on an illegal index — the failure the
reading claims either way — or leaves the picked or rolled
element, kept as unknown bytes at this widening. In each case
the simulated main stack restarts from that top over the
unknown base, the simulated elements below it forgotten into
that base, and an alt affine form widens to the bounded
element a non-negative base leaves (no guaranteed shrink, so
the widening is the one-sided bound the form already had).
Where a fork fits the remaining budget it still runs, keeping
its narrower reading.

Reproduced this round against the round-121 code, with honest
Merkle branches at pinned mainnet height 900,030: all 12
rejecting forms in the new test (OP_IFDUP on a canonical,
digest, affine and bounded element; OP_SIZE of an affine and
a bounded element; OP_PICK and OP_ROLL under a canonical
index; OP_PICK under a bounded, unknown-bytes and affine
index; OP_ROLL under an unknown-bytes index — each after six
budget spenders, its result dropped and the saved false
result then verified) verified as included before the fix and
now reject on both anchor paths where BIP 66 is enforced
(pinned mainnet from 363,725, pinned Signet at every height),
and `embed_anchor` refuses to construct them. The alt-stack
widening and the saved budget are pinned directly on the
simulation: a depth element (base + 1) saved to the alt stack
before an OP_IFDUP past the budget is at least 1 in the
surviving reading, so numeric equality against 0 fails either
way while equality against 1 stays undecided and the false
case survives it; and each restart claims with no fork budget
at all. One older boundary form (round 114's seventh OP_IFDUP
fork verifying a zero after it) is updated to the surviving
variant, a known true verified after it.

The new test's boundaries check the reading does not
overclaim: a fork-budget restart the false case survives (its
result and the saved result both dropped), an undecided
conditional past the budget, a strict-DER second slot, a
necessarily unexecuted branch, and the pre-activation and
unpinned forms still verify.

## What changed

- `_false_result_fails`: the three non-conditional fork sites
  past the budget — OP_IFDUP, OP_SIZE of an affine or bounded
  element, and an OP_PICK / OP_ROLL index fork — are read by
  the rounds 119–121 restart (top element kept as above,
  simulated stack below forgotten into the unknown base, alt
  affine forms widened at no guaranteed shrink) instead of
  claiming nothing; the alt widening is now one helper shared
  with the consumer abstraction. Both anchor paths inherit it
  (scriptSig, and the nested P2WSH witnessScript through
  round 72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-122 passage;
  proof-of-concept README test count (225 → 226).
- Tests 225 → **226/226**, demo clean.

## Honest limits

The restart widens: the simulated stack below the kept top is
forgotten, an affine OP_IFDUP element loses its correlation
with the base, and a picked or rolled element is unknown
bytes even where the index could only name a known element,
so claims read off any of them stay sound but can miss
failures a narrower reading would catch; it runs only where
the fork would not fit, so that loss is confined to readings
that previously claimed nothing. An undecided conditional
past the budget still claims nothing — neither branch can be
followed for the other, and a branch that touches the alt
stack or fails only if taken has no restart that preserves
the saved false result soundly. The era gate is unchanged, so
unpinned and pre-activation forms stay placeholders. None of
this touches the legacy answer: mail issued outside the
protocol still carries nothing in its artifacts showing the
operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–121).
- This repo's own verifier (round 121) — reproduced against
  it directly (the 12 forms above verified as included
  before the fix).
