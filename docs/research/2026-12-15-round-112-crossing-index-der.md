# Research Round 112 — 2026-12-15 — Crossing-Index Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. An `OP_PICK` / `OP_ROLL` index crossing the
legal values has been the named honest limit since rounds
83/98/110, restated in round 111.

## An index survives only naming an element there is

The consumer simulation read an index exactly (known bytes) and
failed it when it was necessarily negative or past the stack limit
(rounds 83/98/107/110) — but a bounded, affine, canonical-unknown
or unknown-bytes index claimed nothing, because it can reach below
the simulated stack into elements the reading does not know. Yet
the opcode itself decides the range: a negative index, an encoding
past four bytes, or an index past the elements there are fails
execution at the opcode itself, and at most 998 elements can lie
below the index under the 1,000-element combined stack limit. So
the surviving readings are enumerable exactly as round 111's
counts were: every value landing in the simulated stack, plus one
representative reading landing below it, where the element picked
or rolled up is unknown bytes. The simulation now forks the false
case over those readings, under the round-88 fork budget charged
in bits; only the false case forks, and an index unread only in
the true case (or a known index reaching below only there) leaves
the true case dead instead of blocking a failing false case.

One correction the below reading forces: an `OP_ROLL` landing
below moves one element out of the unknown base below the
simulated stack, so the base the simulation names drops by one.
Affine depth forms already on either stack encode the old base,
so the fork rewrites each against the smaller base (its offset
grows by the coefficient's magnitude, either sign) — otherwise a
later `OP_DEPTH` comparison against such a form would be read one
off. An `OP_PICK` below copies, leaving the base as it was.

Reproduced this round against the round-111 code, with honest
Merkle branches at pinned mainnet height 900,030: all 9 rejecting
forms in the new test (bounded crossing pick and roll, a bounded
0..1 pick that cannot reach below, canonical-unknown pick and
roll, `-base` and `base-1` affine picks, an unknown-bytes index
left by `OP_IFDUP` of the depth base, and the bounded crossing
index under a second unknown conditional) verified as included
before the fix and now reject on both anchor paths where BIP 66
is enforced (pinned mainnet from 363,725, pinned Signet at every
height), and `embed_anchor` refuses to construct them. Three
older boundary forms (rounds 103/105/106: a crossing index rolled
and dropped before `OP_VERIFY` on the false result) now reject
for the same reason — the below reading rolls an unknown element
up, drops it, and leaves the false result for the verifier — so
their boundaries moved to the surviving variant, rolled and
dropped before a known true.

The new test's boundaries check the reading itself, not just its
presence: the round-111 boundary (a crossing roll whose zero
reading drops the result and verifies what lay below), a pick the
false case survives, the crossing index dropped, a wide index
under an unknown conditional whose readings exhaust the fork
budget, a strict-DER second slot, a necessarily unexecuted
branch, the pre-activation form and the unpinned form still
verify.

## What changed

- `_index_options` enumerates the surviving readings of an unread
  index element; the stack-move simulation forks the false case
  over them (values in the simulated stack, plus the below
  reading with unknown bytes), budget charged in bits, affine
  forms rewritten against the smaller base on a below roll. Both
  anchor paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses to
  construct it. Three older boundary forms updated to the
  surviving variant.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-112 passage;
  proof-of-concept README test count (215 → 216).
- Tests 215 → **216/216**, demo clean.

## Honest limits

A multisig count with no legal value at all (an affine form
stepping over 0..20, e.g. `32*base-1` as a key count) still claims
nothing: `_count_options` returns an empty list and the consumer
fork treats it as no fork rather than as failure at the consumer.
A wide index whose readings exhaust the fork budget likewise
claims nothing, and the era gate is unchanged, so unpinned and
pre-activation forms stay placeholders. None of this touches the
legacy answer: mail issued outside the protocol still carries
nothing in its artifacts showing the operator did not fabricate
it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–111).
- The index and stack limits already modelled in this repo's
  verifier: indexes read as script numbers of at most four
  bytes, a negative or past-the-stack index failing execution,
  and the 1,000-element combined stack limit (rounds 83/92/110).
- This repo's own verifier (round 111) — reproduced against
  it directly (the 9 forms above verified as included
  before the fix).
