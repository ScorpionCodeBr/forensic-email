# Research Round 98 — 2026-12-14 — Negated Depth Element Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 97 read the hash and `OP_SIZE`
consumers of a depth element and named `OP_NEGATE` of one as
still unread. This round reads the negation and every consumer
of the negated form.

## A negated depth element is affine in the same unknown base

A depth element is `("depth", offset)`: its value is the unknown
base below the simulated stack plus the offset (round 82).
`OP_NEGATE` of one is now `("negdepth", offset)`: the negated
base minus the offset. Every operand in the consumer simulation
is then affine in the shared base — coefficient +1 for a depth
element, −1 for a negated one, 0 for a constant — so the
readings rounds 92–97 built for a depth element generalize by
sign:

- **Unary.** `OP_NEGATE` flips the form and back; `OP_1ADD` /
  `OP_1SUB` shift a negated element's offset down / up
  (`OP_1ADD` only at offset ≥ 1, where the result stays a
  negated form; `OP_1SUB` only while the offset stays ≤ 1000,
  keeping the two-byte encoding round 92 relies on); `OP_ABS`
  of one is the depth form; `OP_NOT` / `OP_0NOTEQUAL` are known
  at offset ≥ 1 (necessarily negative) and canonical unknown at
  offset 0.
- **Comparisons and `OP_WITHIN`.** A comparison between two
  affine operands is decided by the difference's range over a
  non-negative base (coefficient −2, 0 or 2), and against a
  constant or canonical unknown result by bounds (a negated
  element is bounded above by the negated offset);
  `OP_WITHIN` operands carry coefficient −1, and its constraint
  feasibility now handles any coefficient. Bytewise equality
  between a depth element and a negated one holds only at
  offset 0 with an empty base.
- **Arithmetic.** `OP_ADD` / `OP_SUB` keep the form whose
  coefficient survives at offset 0..1000, and cancel to a known
  constant where the coefficients cancel: a depth element plus
  a negated one is the known offset difference, a negated
  element minus a negated one likewise, and a constant minus a
  depth element — unread since round 95 — is a negated form.
  `OP_BOOLAND` / `OP_BOOLOR` follow the same truthiness;
  `OP_MIN` / `OP_MAX` keep the operand the sign decides (a
  negated element is never past a depth element, a canonical
  unknown result, or a constant at or above the negated
  offset).
- **Hash, size, slots.** The magnitude is the depth element's,
  so the encoding is at most two bytes: a hash opcode leaves
  unknown bytes, `OP_SIZE` forks over the same sizes, and a
  signature or key slot reads as in round 92 (empty only at
  offset 0 with an empty base, otherwise non-empty non-DER;
  never a key form).
- **Counts and indexes.** A negated element at offset ≥ 1 is a
  necessarily negative multisig count (key or signature) or
  `OP_PICK` / `OP_ROLL` index, either failing execution
  whatever the base — where round 93 read only counts past the
  legal range from above.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false
case (round 83: the true case need not succeed), rejects where
BIP 66 is enforced — reached, the encoding check refuses the
slot; unreached, the false result meets a consumer that
necessarily fails. As in rounds 92–97, the gap was only
observable where exact stack tracking is lost, so the
reproducing forms put the consumer inside a conditional testing
a canonical unknown result, whose other branch returns
(round 88's fork), where the false-result simulation is the
only reading. Reproduced this round against the round-97 code,
with honest Merkle branches at pinned mainnet height 900,030:
verifying, negating, absoluting, shifting, comparing, bounding,
hashing, sizing, counting with, indexing with, and slotting a
negated element, a constant minus a depth element, and the
base-cancelling sums — all verified as included. They now
reject on both anchor paths where BIP 66 is enforced (pinned
mainnet from 363,725, pinned Signet at every height), and
`embed_anchor` refuses to construct them. The round-94/95/97
boundary forms that relied on the negation being unread now
reject and were updated to their offset-0 variants.

Boundaries kept deliberate. A negated element at offset 0
verified, counted, indexed or incremented (zero or negative, as
the base decides), adding two depth elements or two negated
ones (twice the base, either sign), arithmetic against a
canonical unknown result, a digest of a negated element as a
signature (it may be strict DER and may verify), a strict-DER
second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form still verify.

## What changed

- `_false_result_fails` reads `OP_NEGATE` of a depth element as
  `("negdepth", offset)` and every consumer of the negated form
  (unary, binary, `OP_WITHIN`, hash, `OP_SIZE`, conditional and
  `OP_IFDUP` truthiness, `OP_PICK` / `OP_ROLL` index,
  signature/key slots, multisig counts). Both anchor paths
  inherit it (scriptSig, and the nested P2WSH witnessScript
  through round 72), and `embed_anchor` refuses to construct
  it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-98 passage;
  proof-of-concept README passage and test count (201 → 202).
- Tests 201 → **202/202**, demo clean.

## Honest limits

A multisig consumer whose count is unknown bytes, a depth or
negated count at offset 0, the exact length of a depth
element's digest, adding two of the same kind, and a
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
  rounds 74–97).
- The depth-element reading of round 82, the two-byte encoding
  bound of round 92, the affine `OP_WITHIN` reading of round
  96, and the fork budget of round 88 as already modelled in
  this repo's verifier.
- This repo's own verifier (round 97) — reproduced against it
  directly (the forms above verified as included before the
  fix).
