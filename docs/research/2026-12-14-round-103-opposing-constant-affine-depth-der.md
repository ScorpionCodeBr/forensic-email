# Research Round 103 — 2026-12-14 — Opposing-Constant Affine Depth Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 102 read every coefficient and offset,
but only while the constant's sign matched the coefficient's, and
named a constant opposing the coefficient — a depth element minus
more than its offset, a shift crossing zero — as still unread,
because the representation carried the offset's sign with the
coefficient's.

## The opposing constant is the same form at a negative offset

The offset is now signed along the coefficient's direction:
`("depth", -3)` is the base minus 3, `("negdepth", -3)` is 3
minus the base. Nothing else about the form changes. Every
consumer that read the value through the affine form
(comparisons between two forms, `OP_WITHIN`, bytewise equality,
arithmetic keeping or cancelling the coefficient, the `OP_SIZE`
fork over exact encoding sizes) or through a one-sided bound
(a positive form is at least its offset, a negated form at most
the negated offset — comparisons against a constant, `OP_MIN` /
`OP_MAX` against a constant, a necessarily over-limit or
negative multisig count) reads the signed offset unchanged,
because those bounds are exactly what the signed offset states.

What had keyed on the offset's sign alone is truthiness.
`OP_VERIFY`, a conditional test, `OP_IFDUP`, `OP_NOT`,
`OP_0NOTEQUAL`, `OP_BOOLAND` / `OP_BOOLOR` and non-emptiness in
a signature slot are now known exactly when the form never hits
zero over a non-negative base — coefficient × base + constant
hits zero only where the constant is a multiple of the
coefficient naming a non-negative base. So 32·base−1 is known
non-zero (and its negation, and the shift that crosses zero to
reach it), while base−1, zero at base 1, stays undecided and
forks or claims nothing exactly as offset 0 did. `OP_MIN` /
`OP_MAX` against a canonical unknown result likewise claim
nothing at a negative offset, where the form can pass 1 or go
negative for a small base. Only `OP_ABS` of a sign-crossing form
stays unread: its result is neither the form nor its negation.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false
case (round 83: the true case need not succeed), rejects where
BIP 66 is enforced — reached, the encoding check refuses the
slot; unreached, the false result meets a consumer that
necessarily fails. As in rounds 92–102, the gap was only
observable where exact stack tracking is lost, so the
reproducing forms put the consumer inside a conditional testing
a canonical unknown result, whose other branch returns (round
88's fork), where the false-result simulation is the only
reading. Reproduced this round against the round-102 code, with
honest Merkle branches at pinned mainnet height 900,030: the
32·base−1 form and the base−1 comparison verified as included.
All 19 rejecting forms in the new test — verifying, negating,
shifting across zero, truthiness consumers, arithmetic keeping
and cancelling, a comparison, a minimum, `OP_WITHIN`, equality,
sizing, hashing, conditionally testing, `OP_IFDUP`, signature
and key slots, and the form as a `OP_CHECKSIG` signature — now
reject on both anchor paths where BIP 66 is enforced (pinned
mainnet from 363,725, pinned Signet at every height), and
`embed_anchor` refuses to construct them.

Boundaries kept deliberate. A form that can be zero verified
(base−1), `OP_ABS` of a sign-crossing form, a minimum the base
decides, the form as a multisig count or `OP_PICK` index whose
range crosses the legal values, arithmetic against a canonical
unknown result, a strict-DER second slot, a necessarily
unexecuted branch, the pre-activation form and the unpinned form
still verify.

## What changed

- The affine offset is signed: `_false_result_fails` builds
  opposing-constant forms by arithmetic and by shifts crossing
  zero, and reads them through every consumer built in rounds
  92–102, with truthiness decided by the new
  `_affine_never_zero`. Both anchor paths inherit it (scriptSig,
  and the nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-103 passage;
  proof-of-concept README passage and test count (206 → 207).
- Tests 206 → **207/207**, demo clean.

## Honest limits

`OP_ABS` of a sign-crossing form, a multisig consumer whose
count is unknown bytes, an affine count or index whose range
crosses the legal values, the exact length of an affine form's
digest, and a conditional closing one opened before the form
stay unread for encoding; the era gate is unchanged, so unpinned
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
  rounds 74–102).
- The depth-element reading of round 82, the encoding bound of
  round 92, the `OP_SIZE` fork of round 97, the fork budget of
  round 88 and the affine readings of rounds 100–102 as already
  modelled in this repo's verifier.
- This repo's own verifier (round 102) — reproduced against it
  directly (the 32·base−1 and base−1 forms above verified as
  included before the fix).
