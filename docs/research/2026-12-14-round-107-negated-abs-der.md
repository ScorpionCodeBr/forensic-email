# Research Round 107 — 2026-12-14 — OP_NEGATE Mirror Sentinel Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 105–106 named `OP_NEGATE` on an
`OP_ABS` sentinel among their honest limits.

## The negated sentinel is the mirror sentinel

`OP_NEGATE` of a round-105 sentinel is exact where it matters,
with the sign flipped: the operand ran only at four bytes or
fewer (a wider operand fails at `OP_NEGATE` itself, the failure
the reading claims either way), so the result is a non-positive
script number encoding in at most five bytes — neither key form,
never strict DER — at most −1 when the sentinel was known
non-zero, at most 0 when it could be zero. Two mirror sentinels
carry that, and every consumer reads them by the same properties
the positive sentinel already had:

- Truthiness, conditional and `OP_IFDUP`, `OP_NOT` /
  `OP_0NOTEQUAL`, `OP_SIZE` forking over 0..5 or 1..5, equality
  against a longer constant, a hash sizing by its own opcode,
  and a signature slot (empty checks false, non-empty non-DER is
  refused by the encoding check).
- The sign-preserving shifts: `OP_1SUB` of a mirror is known
  non-zero, `OP_1ADD` of the known-non-zero mirror is the
  possibly-zero mirror, and `OP_ABS` / a second `OP_NEGATE`
  return the positive sentinel.
- Comparisons and boolean forms off the bounds (at most −1 or
  0, unbounded below), and `OP_MIN` / `OP_MAX` mirrored: against
  a constant the sign decides, against a canonical result the
  mirror is the minimum and the canonical result the maximum,
  and two same-sign sentinels keep the deciding side's
  known-non-zero reading (a minimum of negated forms is known
  non-zero if either is, a maximum only if both are).
- Sign-preserving arithmetic in both directions: a sum of two
  negated forms, a constant not past the bound, a difference
  subtracting a canonical result or such a constant from a
  negated form, a positive form minus a negated one (and the
  converse), and a canonical result or a constant minus a
  negated form.
- Where the sign alone decides: a known-non-zero mirror as a
  multisig count (key count or signature count) or as an
  `OP_PICK` / `OP_ROLL` index is necessarily negative and fails
  execution outright.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false
case (round 83: the true case need not succeed), rejects where
BIP 66 is enforced. As in rounds 92–106, the gap was only
observable where exact stack tracking is lost, so the
reproducing forms put the consumer inside a conditional
testing a canonical unknown result, whose other branch returns
(round 88's fork), where the false-result simulation is the
only reading. Reproduced this round against the round-106
code, with honest Merkle branches at pinned mainnet height
900,030: all 31 rejecting forms in the new test verified as
included before the fix and now reject on both anchor paths
where BIP 66 is enforced (pinned mainnet from 363,725, pinned
Signet at every height), and `embed_anchor` refuses to
construct them.

Two older boundary forms used `OP_NEGATE` of the known-non-zero
sentinel as their verified example and were updated to
`OP_1ADD` of the negated possibly-zero form, which crosses
back above zero and stays unread.

Boundaries kept deliberate. Arithmetic crossing back above
zero (`OP_1ADD` of the possibly-zero mirror, a positive plus a
negated sum, a negated form minus itself, a canonical result
added to the possibly-zero mirror), `OP_WITHIN`, and a
possibly-zero mirror as a count or an index stay unread; a
strict-DER second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form still verify.

## What changed

- `_false_result_fails` reads `OP_NEGATE` of an `OP_ABS`
  sentinel as a mirror sentinel (`_NEG_NONZERO` /
  `_NEG_MAYBE_ZERO`, with `_sentinel_element` /
  `_sentinel_nonzero` helpers): the unary shifts and flips, the
  binary consumer (bounds, truthiness, `OP_MIN` / `OP_MAX`,
  sign-preserving `OP_ADD` / `OP_SUB` in both directions),
  equality, `OP_SIZE`, conditional / `OP_IFDUP`, the signature
  check and multisig consumers, and the necessarily-negative
  count / index failures. Both anchor paths inherit it
  (scriptSig, and the nested P2WSH witnessScript through round
  72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-107 passage;
  proof-of-concept README test count (210 → 211).
- Tests 210 → **211/211**, demo clean.

## Honest limits

Arithmetic crossing zero in either direction, `OP_WITHIN` on a
sentinel, a multisig consumer whose count is unknown bytes, an
affine count or index whose range crosses the legal values,
and a conditional closing one opened before the form stay
unread for encoding; the era gate is unchanged, so unpinned
and pre-activation forms stay placeholders. None of this
touches the legacy answer: mail issued outside the protocol
still carries nothing in its artifacts showing the operator
did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–106).
- The `OP_ABS` sentinel readings of rounds 105–106, the
  affine-form readings of rounds 92–103, the four-byte
  script-number limit and oversized-operand readings of round
  83, and the fork budget of round 88, as already modelled in
  this repo's verifier.
- This repo's own verifier (round 106) — reproduced against it
  directly (the 31 forms above verified as included before the
  fix).
