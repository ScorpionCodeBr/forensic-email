# Research Round 120 — 2026-12-15 — Unknown Key Count (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 119 read a multisig count below the
simulated stack, but a key count simulated as unknown bytes with
its layout below still forked both counts and could exhaust the
fork budget at large key counts, its stated honest limit.

## The simulated unknown key count exhausted the budget

A key count on the simulated stack as unknown bytes (brought up
from below by `OP_SWAP`), as a bounded element (`OP_1ADD` on an
element below, leaving the script-number range), or as an affine
form (`OP_DEPTH` minus a constant), with the rest of its layout
below the simulation, forked over its 21 legal values at five
budget bits (round 111) and then forked the signature count its
layout located at up to five bits more. Past the six-bit budget
the reading claimed nothing, although round 119's abstraction
reads the same consumer without forking either count.

Where the two forks together would pass the budget, the consumer
is now read that way instead. It either fails there — an illegal
count, an underflow, a refused slot, a false VERIFY result — the
failure the reading claims either way, or it pops its keys +
signatures + 3 elements and leaves a canonical unknown result in
the plain form (the known true at zero signatures is one
canonical value) or nothing in the VERIFY form, followed on
assumed passing. So the simulated main stack restarts from that
result over the shrunk unknown base, the simulated elements it
may or may not have popped forgotten into that base — a widening,
never a narrowing, since later consumers materialize unknown
bytes there. An affine form on the alt stack names the old base,
shrunk by at least what the smallest legal key count leaves
(keys + 3 popped, less the simulated elements among them), so it
widens to the bounded element that shrink leaves, losing its
correlation with a later `OP_DEPTH` but no value it can hold.

Where the forks fit the budget they still run, keeping their
narrower reading — a small bounded key count still forks and can
claim through a known slot the abstraction would forget — and
where every layout fails at the signature count the fork still
claims that failure itself instead of abstracting past it.

Reproduced this round against the round-119 code, with honest
Merkle branches at pinned mainnet height 900,030 and a concrete
0-of-1 consumer layout below the form so concrete execution
survives each suffix: all 8 rejecting forms in the new test
(unknown-bytes key count in the plain and VERIFY forms, its
result verified, two such consumers in a row; bounded key count
in the plain and VERIFY forms; affine key count; unknown count
over a simulated key slot) verified as included before the fix
and now reject on both anchor paths where BIP 66 is enforced
(pinned mainnet from 363,725, pinned Signet at every height),
and `embed_anchor` refuses to construct them. The alt-stack
widening and the saved budget are pinned directly on the
simulation: a depth element (base + 1) saved to the alt stack
before an unknown-key-count consumer is at least 4 in the
surviving reading (the `OP_SWAP` materialized two elements of
the base and the consumer popped at least one more), so numeric
equality against 3 fails either way while equality against 4
stays undecided and the false case survives it; and the
abstraction claims with no fork budget at all.

The new test's boundaries check the reading does not overclaim:
an unknown-key-count consumer the false case survives (its
result and the saved result both dropped), a strict-DER second
slot, a necessarily unexecuted branch, the pre-activation form
and the unpinned form still verify.

## What changed

- `_false_result_fails`: a key count simulated as unknown bytes,
  a bounded element or an affine form whose key-count and
  signature-count forks together would pass the fork budget is
  read by round 119's abstraction (restart over the shrunk base,
  alt affine forms widened by the at-least shrink) instead of
  exhausting the budget and claiming nothing. Both anchor paths
  inherit it (scriptSig, and the nested P2WSH witnessScript
  through round 72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-120 passage;
  proof-of-concept README test count (223 → 224).
- Tests 223 → **224/224**, demo clean.

## Honest limits

The abstraction widens, as in round 119: the consumer's result
is canonical unknown even where zero signatures would make it
known true, simulated elements below the count are forgotten,
and an alt affine form loses its correlation with the base, so
claims read off any of them stay sound but can miss failures a
narrower reading would catch; it runs only where the forks
would not fit, so that loss is confined to readings that
previously claimed nothing. A canonical key count still forks,
and a signature count below a known large key count still
spends its fork bits. The era gate is unchanged, so unpinned
and pre-activation forms stay placeholders. None of this touches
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
  rounds 74–119).
- This repo's own verifier (round 119) — reproduced against
  it directly (the 8 forms above verified as included
  before the fix).
