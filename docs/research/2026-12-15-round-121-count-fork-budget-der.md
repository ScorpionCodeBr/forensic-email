# Research Round 121 — 2026-12-15 — Count Fork Budget (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 120 read an unknown key count whose
two forks together passed the budget, but a signature count under
a known large key count still spent its fork bits, and a canonical
count with no budget left claimed nothing, round 120's stated
honest limit.

## The remaining count forks exhausted the budget on their own

A signature count below the simulated stack (materialized by
round 119 under a known key count), or simulated as unknown
bytes, a bounded element or an affine form, under a known key
count of 20 forks over its 21 legal values at five budget bits
(round 111). Two earlier undecided forks — conditional tests of
a canonical unknown result the false case survives either way —
leave four bits, and the reading claimed nothing, although
rounds 119–120's abstraction reads the same consumer without
forking. A canonical count (round 91) with the budget already
spent by six such forks claimed nothing the same way.

Where a count fork passes the remaining budget, the consumer is
now read by that abstraction instead. It either fails there — an
illegal count, an underflow, a refused slot, a false VERIFY
result — the failure the reading claims either way, or it pops
at least the smallest legal count's layout (keys + 3 for a
canonical key count, keys + signatures + 3 at the smallest legal
signature count) and leaves a canonical unknown result in the
plain form or nothing in the VERIFY form, followed on assumed
passing. So the simulated main stack restarts from that result
over the shrunk unknown base, the simulated elements it may or
may not have popped forgotten into that base, and an affine form
on the alt stack widens to the bounded element the at-least
shrink leaves, exactly as in rounds 119–120 (the three sites now
share one abstraction helper). Where a fork fits the remaining
budget it still runs, keeping its narrower reading.

Reproduced this round against the round-120 code, with honest
Merkle branches at pinned mainnet height 900,030 and concrete
consumer layouts below the form so concrete execution survives
each suffix: all 8 rejecting forms in the new test (signature
count below under 20 keys in the plain and VERIFY forms and with
its result verified, after two budget spenders; unknown-bytes,
bounded and affine signature counts under 20 keys; a canonical
signature count in the plain and VERIFY forms, after six budget
spenders) verified as included before the fix and now reject on
both anchor paths where BIP 66 is enforced (pinned mainnet from
363,725, pinned Signet at every height), and `embed_anchor`
refuses to construct them. The alt-stack widening and the saved
budget are pinned directly on the simulation: a depth element
(base + 1) saved to the alt stack before a
signature-count-below consumer under 20 keys is at least 23 in
the surviving reading (the consumer popped at least 22 elements
of the base), so numeric equality against 22 fails either way
while equality against 23 stays undecided and the false case
survives it; and the abstraction claims with no fork budget at
all, for the signature-count fork and the canonical fork alike.
One older direct pin (round 119's signature count below at four
budget bits claiming nothing) is updated to the surviving
reading.

The new test's boundaries check the reading does not overclaim:
a count-fork-budget consumer the false case survives (its result
and the saved result both dropped), a strict-DER second slot, a
necessarily unexecuted branch, the pre-activation form and the
unpinned form still verify.

## What changed

- `_false_result_fails`: a count fork that passes the remaining
  budget — the round-111 options fork (a signature count under a
  known large key count after earlier forks, or a key count the
  round-120 pre-check did not abstract) and the round-91
  canonical fork with no budget left — is read by rounds
  119–120's abstraction (restart over the shrunk base, alt
  affine forms widened by the at-least shrink the smallest legal
  count leaves) instead of claiming nothing; the three
  abstraction sites share one helper. Both anchor paths inherit
  it (scriptSig, and the nested P2WSH witnessScript through
  round 72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-121 passage;
  proof-of-concept README test count (224 → 225).
- Tests 224 → **225/225**, demo clean.

## Honest limits

The abstraction widens, as in rounds 119–120: the consumer's
result is canonical unknown even where zero signatures would
make it known true, simulated elements below the layout are
forgotten, and an alt affine form loses its correlation with
the base, so claims read off any of them stay sound but can
miss failures a narrower reading would catch; it runs only
where the fork would not fit, so that loss is confined to
readings that previously claimed nothing. Other fork sites
still claim nothing past the budget — an undecided conditional,
OP_IFDUP, OP_SIZE of an affine or bounded element, and an
OP_PICK / OP_ROLL index fork — because no consumer abstraction
reads them. The era gate is unchanged, so unpinned and
pre-activation forms stay placeholders. None of this touches
the legacy answer: mail issued outside the protocol still
carries nothing in its artifacts showing the operator did not
fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–120).
- This repo's own verifier (round 120) — reproduced against
  it directly (the 8 forms above verified as included
  before the fix).
