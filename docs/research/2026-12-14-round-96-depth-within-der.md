# Research Round 96 — 2026-12-14 — Depth-Element OP_WITHIN Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 95 read a binary numeric consumer of a
depth element and named `OP_WITHIN` over one as still unread. This
round reads it exactly; forms whose operands the simulation does
not know stay unread.

## OP_WITHIN over a depth element is affine in the shared base

A depth element is `("depth", offset)`: its value is the unknown
base below the simulated stack plus the offset at the push
(round 82), the base is never negative, and every depth element
shares the same base. So each `OP_WITHIN` operand is affine in
that base — a depth element is base + offset, a constant is
constant, and a canonical unknown result is 0 or 1, read over
both (round 87). `min <= x < max`, and its negation, are then
decidable exactly: each is a set of bounds on the base, possible
exactly when those bounds admit a non-negative integer. The
result is known where no base satisfies one side, and canonical
unknown where some base satisfies each.

That decides forms the offset alone does not, because depth
bounds are correlated through the shared base:

- A depth at offset 1 is never in `[0, 1)` and always in
  `[0, offset 3)`.
- `x` at offset 1 is never in `[offset 2, offset 3)` — the
  minimum is one more than `x` whatever the base — and a
  constant or canonical unknown `x` (0 or 1) is below a depth
  minimum at offset 2.
- A canonical unknown maximum (0 or 1) never exceeds a depth
  at offset 1.
- An oversized known operand (past the 4-byte script-number
  limit) fails its case whatever the other operands are; the
  round-80 reading returned unread on the depth operand before
  reaching that check.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false
case (round 83: the true case need not succeed), rejects where
BIP 66 is enforced — reached, the encoding check refuses the
slot; unreached, the false result meets a consumer that
necessarily fails. As in rounds 92–95, the gap was only
observable where exact stack tracking is lost, so the
reproducing forms put the consumer inside a conditional testing
a canonical unknown result, whose other branch returns
(round 88's fork), where the false-result simulation is the
only reading. Reproduced this round against the round-95 code,
with honest Merkle branches at pinned mainnet height 900,030:
depth in `[0, 1)`, correlated depth bounds, depth in
`[0, depth)`, canonical maximum, canonical and constant `x`
under depth bounds, and the oversized operand — all verified
as included. They now reject on both anchor paths where BIP 66
is enforced (pinned mainnet from 363,725, pinned Signet at
every height), and `embed_anchor` refuses to construct them.

Boundaries kept deliberate. A `OP_WITHIN` some base satisfies
and another does not (a depth at offset 1 in `[0, 2)`, exactly
when the base is 0), an operand of unknown bytes, a strict-DER
second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form still verify.

## What changed

- `_false_result_fails` reads `OP_WITHIN` with a depth element
  among its operands (affine bounds on the shared unknown
  base, canonical operands read over 0 and 1, oversized known
  operand failing its case). Both anchor paths inherit it
  (scriptSig, and the nested P2WSH witnessScript through
  round 72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-96 passage;
  proof-of-concept README passage and test count (199 → 200).
- Tests 199 → **200/200**, demo clean.

## Honest limits

A multisig consumer whose count is unknown bytes, a depth count
whose offset leaves a legal value for some base, hash and size
consumers of a depth element, `OP_NEGATE` of one, and a
conditional closing one opened before the form stay unread for
encoding; the era gate is unchanged, so unpinned and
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
  rounds 74–95).
- The depth-element reading of round 82, the canonical unknown
  result of round 85, and the `OP_WITHIN` reading of rounds
  80/87 as already modelled in this repo's verifier.
- This repo's own verifier (round 95) — reproduced against it
  directly (the forms above verified as included before the
  fix).
