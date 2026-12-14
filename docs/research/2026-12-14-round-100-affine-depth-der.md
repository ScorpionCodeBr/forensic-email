# Research Round 100 — 2026-12-14 — Affine Depth Coefficient Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 99 read twice the base and named a
coefficient of ±3 or more as still unread. This round reads every
coefficient the two-byte encoding admits, instead of extending the
reading one coefficient per round.

## The cap is set by the encoding, not by the arithmetic

A depth element is `("depth", offset)`: its value is the unknown
base below the simulated stack plus the offset (round 82), negated
in round 98 and doubled in round 99. Repeated `OP_ADD` / `OP_SUB`
of such forms is affine in the same shared base at any
coefficient, so the only question is where the reading must stop.
Rounds 92 and 97 rely on the form's script-number encoding being
at most two bytes whatever the unknown base: as a key it is
neither the 33- nor the 65-byte form, as a signature it is empty
or non-empty non-DER, and `OP_SIZE` forks over sizes 0, 1 or 2 by
offset alone. The base is bounded by the 1,000-element combined
stack limit and the offset is capped at 1,000, so a coefficient of
magnitude 31 reaches at most 31 · 1,000 + 1,000 = 32,000, inside
the two-byte script-number range (32,767); a coefficient of 32
could pass it, and its encoding could be three bytes. The cap is
therefore 31, stated once as `_MAX_AFFINE_COEFFICIENT`, and forms
are `("depth<k>", offset)` / `("negdepth<k>", offset)` for
2 ≤ k ≤ 31, read through one `_affine_form` helper returning
(coefficient, constant) where rounds 98–99 each carried their own
four-entry table.

Every consumer then reads the general form by the arithmetic
already built:

- **Unary.** `OP_NEGATE` flips the sign and `OP_ABS` takes the
  positive form, both preserving the coefficient; `OP_1ADD` /
  `OP_1SUB` shift the offset toward or away from zero only while
  it stays an affine form at offset 0..1000; `OP_NOT` /
  `OP_0NOTEQUAL` are known at offset ≥ 1 and canonical unknown at
  offset 0.
- **Comparisons, equality and `OP_WITHIN`.** A comparison between
  two affine operands is decided by the difference's range over a
  non-negative base, and against a constant or canonical unknown
  result by sign bounds (a positive form is bounded below by its
  offset, a negated one above by the negated offset). Bytewise
  equality is one equation in the base at any coefficient
  difference. `OP_WITHIN` constraint feasibility already handled
  any coefficient.
- **Arithmetic.** `OP_ADD` / `OP_SUB` keep the form whose
  coefficient survives at magnitude 1..31 and offset 0..1000, and
  cancel to a known constant where the coefficients cancel.
  `OP_BOOLAND` / `OP_BOOLOR` follow truthiness; `OP_MIN` /
  `OP_MAX` keep the operand one side always bounds.
- **Hash, size, slots.** At magnitude ≤ 31 the encoding is still
  at most two bytes, so a hash opcode leaves unknown bytes, the
  `OP_SIZE` forks by offset are unchanged (0, 1 or 2 at offset 0
  as the base decides — at coefficient 31 a base of 1 already
  encodes in one byte and a base of 5 in two — 1 or 2 at offset
  1..127, known 2 at offset ≥ 128), and a signature or key slot
  reads as in round 92.
- **Counts and indexes.** A negated affine form at offset ≥ 1 is
  a necessarily negative multisig count (key or signature) or
  `OP_PICK` / `OP_ROLL` index, and a positive form whose offset
  alone passes the limit is over it whatever the base; either
  fails execution outright.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false case
(round 83: the true case need not succeed), rejects where BIP 66
is enforced — reached, the encoding check refuses the slot;
unreached, the false result meets a consumer that necessarily
fails. As in rounds 92–99, the gap was only observable where exact
stack tracking is lost, so the reproducing forms put the consumer
inside a conditional testing a canonical unknown result, whose
other branch returns (round 88's fork), where the false-result
simulation is the only reading. Reproduced this round against the
round-99 code, with honest Merkle branches at pinned mainnet
height 900,030: the coefficient-3 forms of either sign and a
coefficient-31 form (doubling to 16, then 16 + (16 − depth))
verified as included. All 47 rejecting forms in the new test —
building coefficient 3 and 31 either sign and verifying,
shifting, negating, absoluting, comparing, equating, bounding,
hashing, sizing, counting with, indexing with, and slotting
them — now reject on both anchor paths where BIP 66 is enforced
(pinned mainnet from 363,725, pinned Signet at every height), and
`embed_anchor` refuses to construct them. The round-95/98/99
boundary forms that relied on coefficient 3 being unread now
reject and were updated to their coefficient-32 variants.

Boundaries kept deliberate. A coefficient of magnitude 32 or more
(doubling five times), an affine form at offset 0 verified,
counted or decremented (zero or of its sign, as the base
decides), arithmetic against a canonical unknown result, a
digest of an affine form as a signature (it may be strict DER
and may verify), a minimum the base decides, an equality some
base satisfies, a strict-DER second slot, a necessarily
unexecuted branch, the pre-activation form and the unpinned form
still verify.

## What changed

- `_false_result_fails` reads affine depth forms at any
  coefficient of magnitude up to 31 (`_MAX_AFFINE_COEFFICIENT`,
  `_affine_form`, `_affine_kind`): `OP_ADD` / `OP_SUB` results
  surviving at that magnitude, and every consumer (unary, binary,
  bytewise equality, `OP_WITHIN`, hash, `OP_SIZE`, conditional
  and `OP_IFDUP` truthiness, `OP_PICK` / `OP_ROLL` index,
  signature/key slots, multisig counts). Both anchor paths
  inherit it (scriptSig, and the nested P2WSH witnessScript
  through round 72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-100 passage;
  proof-of-concept README passage and test count (203 → 204).
- Tests 203 → **204/204**, demo clean.

## Honest limits

A coefficient of magnitude 32 or more (its encoding can pass two
bytes, so the slot and size readings would need a three-byte
fork), a multisig consumer whose count is unknown bytes, an
affine count at offset 0, the exact length of an affine form's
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
  rounds 74–99).
- The depth-element reading of round 82, the two-byte encoding
  bound of round 92, the affine `OP_WITHIN` reading of round
  96, the fork budget of round 88, the negated form of round 98
  and the doubled form of round 99 as already modelled in this
  repo's verifier.
- This repo's own verifier (round 99) — reproduced against it
  directly (the coefficient-3 and coefficient-31 forms above
  verified as included before the fix).
