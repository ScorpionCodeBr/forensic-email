# Research Round 119 — 2026-12-15 — Multisig Count Below the Stack (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 118 read a consumer reaching below
the simulated stack, but a multisig count itself below the
simulated stack stayed unread, its stated honest limit.

## The count below was unread

Two layouts claimed nothing. A signature count below the
simulated stack, under a known key count pushed after the form
(the result saved to the alt stack, dropped from the main stack,
then `OP_1 OP_CHECKMULTISIG` over a layout whose signature count
lay below), and a key count below it (the simulated main stack
empty at the consumer, the whole layout below the form).

The signature count is located exactly by the known key count,
so it materializes like round 118's slots and forks over its
legal values (0..keys) as round 111 already forks a simulated
unknown count — five budget bits at 20 keys, inside the budget.
The key count cannot fork the same way: forking it over 0..20
and then the signature count its layout locates is 231 layouts,
past the fork budget. But it does not need to fork. The consumer
either fails there — underflow, an illegal count, a refused
slot, a false VERIFY result — the failure the reading claims
either way, or it pops its 3..43 elements (dummy, signatures,
both counts, keys) from below the simulation and leaves a
canonical unknown result in the plain form (the known true at
zero signatures is one canonical value) or nothing in the VERIFY
form, followed on assumed passing like the other placeholder
verifiers. So the simulated main stack restarts from that result
over the shrunk unknown base, and a later `OP_DEPTH` names the
new base exactly as it would have named the old one. An affine
depth form on the alt stack names the old base, shrunk by the at
least three elements a surviving consumer popped, so it widens
to the bounded element that shrink leaves (one side open),
losing its correlation with a later `OP_DEPTH` but no value it
can hold. The true case is left dead, as round 83's claim never
needed it.

Reproduced this round against the round-118 code, with honest
Merkle branches at pinned mainnet height 900,030 and a concrete
consumer layout below the form so concrete execution survives
each suffix: all 8 rejecting forms in the new test (key count
below in the plain and VERIFY forms, its result verified, two
such consumers in a row; signature count below at 0, 1 and 2
keys, and in the VERIFY form) verified as included before the
fix and now reject on both anchor paths where BIP 66 is enforced
(pinned mainnet from 363,725, pinned Signet at every height),
and `embed_anchor` refuses to construct them. The alt-stack
widening is pinned directly on the simulation: a depth element
(base + 1) saved to the alt stack before a key-count-below
consumer is at least 4 in the surviving reading, so numeric
equality against 3 fails either way while equality against 4
stays undecided and the false case survives it; a signature
count below a key count of 20 claims at the full budget and
nothing at four bits. One older boundary form (round 118's
count-below consumer) now uses the surviving variant (its result
and the saved result both dropped).

The new test's boundaries check the reading does not overclaim:
a count-below consumer the false case survives (key count and
signature count alike), a strict-DER second slot, a necessarily
unexecuted branch, the pre-activation form and the unpinned
form still verify.

## What changed

- `_false_result_fails`: a key count below the simulated stack
  (simulated main stack empty at the consumer) restarts the
  simulated main stack from the consumer's canonical unknown
  result (or nothing, VERIFY form) over the shrunk base, alt
  affine forms widened to bounded elements; a signature count
  below a known key count materializes so the round-111 fork
  reads it. Both anchor paths inherit it (scriptSig, and the
  nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-119 passage;
  proof-of-concept README test count (222 → 223).
- Tests 222 → **223/223**, demo clean.

## Honest limits

The abstraction widens: the consumer's result is canonical
unknown even where zero signatures would make it known true,
and an alt affine form loses its correlation with the base, so
claims read off either stay sound but can miss failures a
narrower reading would catch. A key count simulated as unknown
bytes with its layout below still forks both counts and can
exhaust the budget at large key counts. The era gate is
unchanged, so unpinned and pre-activation forms stay
placeholders. None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–118).
- This repo's own verifier (round 118) — reproduced against
  it directly (the 8 forms above verified as included
  before the fix).
