# Research Round 108 — 2026-12-14 — Sentinel OP_WITHIN Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 105–107 named `OP_WITHIN` on an
`OP_ABS` sentinel (or its mirror) among their honest limits.

## A sentinel in OP_WITHIN is a one-sided variable

`OP_WITHIN` was the last consumer that claimed nothing when a
sentinel stood among its operands, although everything the
reading needs was already modelled: a sentinel is a variable on
one side of zero — at least 1 or 0 for the positive form, at
most −1 or 0 for the mirror — independent of the unknown base
behind any affine depth operand and of any other sentinel.
Each operand is therefore a linear form over the base and one
variable per sentinel operand, and `min <= x < max`, or its
negation, is possible exactly when those inequalities, the
sentinel bounds and the affine forms admit integers.
Eliminating each sentinel variable (its coefficients are −1, 0
or 1, so combining the constraints on either side of it is
exact over the integers) leaves bounds on the base, read as
round 96 read them. A sentinel encoding past four bytes fails
at `OP_WITHIN` itself — the failure the reading claims either
way — and a duplicated sentinel read as two variables only
widens the outcomes, never narrows them, so a known-true or
known-false reading stays sound.

That covers a sentinel in any operand position: as `x` against
constants (known false where the bound excludes the interval,
canonical unknown where it does not decide), as `max` or `min`
(rotated there; 0 in [0, nz) is known true, 0 in [nz, 2) known
false), two sentinels (0 in [neg_nz, nz) is known true), a
duplicated sentinel as `x` and `max`, and a sentinel alongside
a canonical unknown result or affine depth forms as `x` or
`max`. So a plain form whose later slot carries a non-DER
signature, followed by such a consumer that necessarily fails
the false case (round 83: the true case need not succeed),
rejects where BIP 66 is enforced. As in rounds 92–107, the gap
was only observable where exact stack tracking is lost, so the
reproducing forms put the consumer inside a conditional
testing a canonical unknown result, whose other branch returns
(round 88's fork), where the false-result simulation is the
only reading. Reproduced this round against the round-107
code, with honest Merkle branches at pinned mainnet height
900,030: all 12 rejecting forms in the new test verified as
included before the fix and now reject on both anchor paths
where BIP 66 is enforced (pinned mainnet from 363,725, pinned
Signet at every height), and `embed_anchor` refuses to
construct them.

Three older boundary forms (rounds 105–107) used `OP_WITHIN`
on a sentinel as their verified example and were updated to
arithmetic crossing zero before `OP_WITHIN`, which stays
unread. The new test's own boundaries check the outcome
reading itself, not just its presence: a known-true, a
known-false and an undecided `OP_WITHIN` each followed by a
branch the false case survives still verify, as do a
strict-DER second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form.

## What changed

- `_false_result_fails` reads `OP_WITHIN` with a sentinel in
  any operand position: each operand becomes a linear form
  over the base and one variable per sentinel operand, the
  sentinel's one-sided bound is collected, sentinel variables
  are eliminated exactly, and the remaining bounds on the base
  decide which outcomes are possible. Both anchor paths
  inherit it (scriptSig, and the nested P2WSH witnessScript
  through round 72), and `embed_anchor` refuses to construct
  it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-108 passage;
  proof-of-concept README test count (211 → 212).
- Tests 211 → **212/212**, demo clean.

## Honest limits

Arithmetic crossing zero in either direction, a multisig
consumer whose count is unknown bytes, an affine count or
index whose range crosses the legal values, and a conditional
closing one opened before the form stay unread for encoding;
the era gate is unchanged, so unpinned and pre-activation
forms stay placeholders. None of this touches the legacy
answer: mail issued outside the protocol still carries nothing
in its artifacts showing the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–107).
- The sentinel readings of rounds 105–107, the affine
  `OP_WITHIN` reading of round 96, the four-byte script-number
  limit of round 83, and the fork budget of round 88, as
  already modelled in this repo's verifier.
- This repo's own verifier (round 107) — reproduced against it
  directly (the 12 forms above verified as included before the
  fix).
