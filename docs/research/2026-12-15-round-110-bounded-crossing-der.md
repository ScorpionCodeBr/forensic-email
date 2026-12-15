# Research Round 110 — 2026-12-15 — Bounded-Crossing Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Arithmetic crossing zero on an OP_ABS
sentinel has been the named honest limit since round 106.

## A sentinel is only a value between two bounds

Rounds 105–107 left four sentinels — the OP_ABS result known
non-zero or possibly zero, and its negation — and every
consumer already read them through their bounds: at least 1
or 0, at most −1 or 0, the other side open. Arithmetic that
crossed zero (`OP_1SUB` of the possibly-zero form, a sum below
its lower bound, a difference against another sentinel or a
canonical result, `OP_1ADD` of the negated form) claimed
nothing, although nothing about the crossing breaks the
reading: the result is still a value between two exact
bounds. So the four sentinels become one bounded element
carrying `(lo, hi)`, either side possibly open. Shifting,
negating and `OP_ABS` move, flip or fold the bounds; adding
or subtracting a constant, a canonical result, an affine
depth form or another bounded element adds or subtracts the
bounds (treating a bounded element and an affine form as
independent only widens the range, never narrows it);
`OP_MIN` / `OP_MAX` keep the operand the bounds decide or
leave the bounded minimum/maximum of the bounds. The
encoding is still at most five bytes in a surviving
execution — each numeric operand ran at four bytes or fewer,
or the script failed at that opcode, the failure the reading
claims either way — so a bounded element is still neither
key form and never strict DER, known non-zero exactly when
the bounds exclude zero. A bound past what a surviving
execution can hold only means the execution already failed
at a building opcode, so claims read off the bounds stay
sound either way.

Every consumer follows: comparisons and boolean forms off
the bounds (with open bounds on both sides no longer read
as a known value), `OP_WITHIN` carrying both bounds of its
bounded variable, bytewise equality known false where the
value ranges are disjoint (against another bounded element,
a canonical result, an affine form or a short constant),
a multisig count or `OP_PICK` / `OP_ROLL` index whose bounds
lie wholly outside the legal values failing outright, and
the signature/key slots as before. Reproduced this round
against the round-109 code, with honest Merkle branches at
pinned mainnet height 900,030: all 24 rejecting forms in the
new test verified as included before the fix and now reject
on both anchor paths where BIP 66 is enforced (pinned
mainnet from 363,725, pinned Signet at every height), and
`embed_anchor` refuses to construct them.

The new test's boundaries check the reading itself, not just
its presence: the crossing result dropped or survived in a
branch, a count and an index whose bounds cross the legal
values, equality and a comparison the bounds do not decide
left unverified, a strict-DER second slot, a necessarily
unexecuted branch, the pre-activation form and the unpinned
form still verify. Five older boundary forms (rounds 103,
105, 106, 107, 108) that verified only because crossing
arithmetic was unread now reject; each was updated to the
dropped crossing result, which is the boundary that remains.

## What changed

- The four sentinel singletons become `_Bounded(lo, hi)`;
  unary and binary consumers, `OP_WITHIN`, equality,
  counts and indexes read the bounds. Both anchor paths
  inherit it (scriptSig, and the nested P2WSH witnessScript
  through round 72), and `embed_anchor` refuses to
  construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-110 passage;
  proof-of-concept README test count (213 → 214).
- Tests 213 → **214/214**, demo clean.

## Honest limits

A multisig consumer whose count is unknown bytes, and an
affine or bounded count or index whose range crosses the
legal values, stay unread for encoding; the era gate is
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
  rounds 74–109).
- The sentinel bounds of rounds 105–108, as already modelled
  in this repo's verifier.
- This repo's own verifier (round 109) — reproduced against
  it directly (the 24 forms above verified as included
  before the fix).
