# Research Round 111 — 2026-12-15 — Crossing-Count Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. A multisig count crossing the legal values
has been the named honest limit since rounds 86/93, restated in
round 110.

## A count survives only at a legal value

The consumer simulation read a count exactly (known bytes), forked
it when it was a canonical unknown result (round 91), and failed
it when its bounds lay wholly outside the legal values (rounds
93/107/110) — but a bounded, affine or unknown-bytes count whose
range crosses the legal values claimed nothing. Yet the consumer
itself decides the range: `OP_CHECKMULTISIG` /
`OP_CHECKMULTISIGVERIFY` survive only at 0..20 keys and
0..keys signatures, and a count encoding past four bytes fails
the script-number read at the same opcode. Every other value is
the failure the reading claims either way, so the surviving
values are enumerable: the bounds intersected with the legal
range for a bounded element, the legal values some non-negative
base names for an affine form, every legal value for unknown
bytes. The simulation now forks over them, resolving the key
count first and then the signature count the resolved layout
locates, under the round-88 fork budget charged in bits — a
21-value key count spends five of the six.

Only the false case forks. Round 83 established that the claim is
the false case's necessary failure and never needed the true
case to succeed, but the forks still multiplied both cases'
assignments; a 21-value count under the standard unknown
conditional (two undecided cases, two bits) plus five bits
busted the budget and claimed nothing. So the count fork leaves
the true case dead in each fork, a consumer unread only in the
true case no longer blocks a failing false case, and the
round-88 conditional fork likewise forks only the false case —
one bit — which is what leaves budget for the wide count under
it. Reproduced this round against the round-110 code, with
honest Merkle branches at pinned mainnet height 900,030: all 11
rejecting forms in the new test verified as included before the
fix and now reject on both anchor paths where BIP 66 is enforced
(pinned mainnet from 363,725, pinned Signet at every height),
and `embed_anchor` refuses to construct them.

The new test's boundaries check the reading itself, not just its
presence: the crossing count dropped, a consumer result the
false case survives in a branch, a stack too short for the
larger legal counts (their operands would reach below the
simulated stack into elements this reading does not know), an
index whose bounds cross the legal values, a strict-DER second
slot, a necessarily unexecuted branch, the pre-activation form
and the unpinned form still verify.

## What changed

- `_count_options` enumerates the legal values an unread count
  element can hold; the multisig consumer forks the false case
  over them (key count, then signature count), budget charged in
  bits. The round-88 conditional fork and a true-case-only
  unread consumer now leave the true case dead instead of
  multiplying or blocking. Both anchor paths inherit it
  (scriptSig, and the nested P2WSH witnessScript through round
  72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-111 passage;
  proof-of-concept README test count (214 → 215).
- Tests 214 → **215/215**, demo clean.

## Honest limits

An `OP_PICK` / `OP_ROLL` index whose bounds cross the legal
values stays unread, because a large index can reach below the
simulated stack into unknown elements rather than failing; a
count fork whose larger legal layouts reach below the simulated
stack likewise claims nothing, and two wide counts in one
consumer exhaust the fork budget. The era gate is unchanged, so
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
  rounds 74–110).
- The count limits already modelled in this repo's verifier:
  at most 20 keys, signatures at most the key count, counts read
  as script numbers of at most four bytes (rounds 86/93).
- This repo's own verifier (round 110) — reproduced against
  it directly (the 11 forms above verified as included
  before the fix).
