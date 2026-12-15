# Research Round 106 — 2026-12-14 — OP_ABS Sign-Preserving Arithmetic Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 105 named `OP_1SUB`, `OP_NEGATE`,
`OP_ADD` / `OP_SUB`, `OP_WITHIN`, a count and an index on an
`OP_ABS` sentinel among its honest limits.

## Arithmetic that cannot cross below zero is the same sentinel

A round-105 sentinel is non-negative, encodes in at most five
bytes, and is known non-zero exactly when its lower bound is 1
rather than 0. Arithmetic whose result provably stays
non-negative therefore lands in the same family: each operand
ran at four bytes or fewer (a wider operand fails at the
arithmetic opcode itself, the failure the reading claims either
way), so the result still encodes in at most five bytes —
neither key form, never strict DER — and it is known non-zero
exactly when its lower bound is positive. That covers:

- `OP_1SUB` of the known-non-zero sentinel: at least 0, zero
  possible, so the possibly-zero sentinel.
- A sum with another sentinel (non-zero if either is), with a
  canonical unknown result (0 or 1; non-zero exactly when the
  sentinel is), or with a constant not below the sentinel's
  negated lower bound (`|base-1| + 1` and `|32*base-1| - 1`
  are known non-zero / possibly zero by that bound).
- A difference subtracting a canonical result from the
  known-non-zero sentinel (possibly zero), or a constant at
  or below the lower bound.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false
case (round 83: the true case need not succeed), rejects where
BIP 66 is enforced. As in rounds 92–105, the gap was only
observable where exact stack tracking is lost, so the
reproducing forms put the consumer inside a conditional
testing a canonical unknown result, whose other branch returns
(round 88's fork), where the false-result simulation is the
only reading. Reproduced this round against the round-105
code, with honest Merkle branches at pinned mainnet height
900,030: all 14 rejecting forms in the new test — `OP_1SUB`,
sums and differences against constants, a duplicated sentinel
and a canonical result, and the arithmetic result in a
signature slot — verified as included before the fix and now
reject on both anchor paths where BIP 66 is enforced (pinned
mainnet from 363,725, pinned Signet at every height), and
`embed_anchor` refuses to construct them.

Two older boundary forms used the now-read arithmetic as their
verified example and were updated: round 103's `OP_ABS` of the
never-zero form then `OP_1SUB` became the possibly-zero form
then `OP_1SUB`, and round 105's `OP_1SUB` / `OP_1 OP_ADD`
boundaries became the possibly-zero `OP_1SUB` and a difference
crossing below zero.

Boundaries kept deliberate. Arithmetic that can cross below
zero (`OP_1SUB` of the possibly-zero form, a sum below the
lower bound, a difference past it, against another sentinel,
or a canonical result subtracted from the possibly-zero
form), `OP_NEGATE`, `OP_WITHIN`, a count and an index stay
unread; a strict-DER second slot, a necessarily unexecuted
branch, the pre-activation form and the unpinned form still
verify.

## What changed

- `_false_result_fails` reads sign-preserving arithmetic on an
  `OP_ABS` sentinel back into a sentinel: the unary `OP_1SUB`
  case and the `OP_ADD` / `OP_SUB` cases in the binary
  consumer. Both anchor paths inherit it (scriptSig, and the
  nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-106 passage;
  proof-of-concept README test count (209 → 210).
- Tests 209 → **210/210**, demo clean.

## Honest limits

Arithmetic crossing below zero, `OP_NEGATE` and `OP_WITHIN` on
an `OP_ABS` result, a multisig consumer whose count is
unknown bytes, an affine count or index whose range crosses
the legal values, and a conditional closing one opened before
the form stay unread for encoding; the era gate is unchanged,
so unpinned and pre-activation forms stay placeholders. None
of this touches the legacy answer: mail issued outside the
protocol still carries nothing in its artifacts showing the
operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–105).
- The `OP_ABS` sentinel readings of round 105, the affine-form
  readings of rounds 92–103, the four-byte script-number limit
  and oversized-operand readings of round 83, and the fork
  budget of round 88, as already modelled in this repo's
  verifier.
- This repo's own verifier (round 105) — reproduced against it
  directly (the 14 forms above verified as included before
  the fix).
