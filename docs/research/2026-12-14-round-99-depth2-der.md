# Research Round 99 — 2026-12-14 — Doubled Depth Element Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 98 read the negated depth element and
named adding two of the same kind — twice the base, either sign —
as still unread. This round reads the doubled form and every
consumer of it.

## Twice the base is affine in the same unknown base

A depth element is `("depth", offset)`: its value is the unknown
base below the simulated stack plus the offset (round 82), and a
negated one is `("negdepth", offset)` (round 98). Adding two
depth elements, or subtracting a negated one from a depth
element, is now `("depth2", offset)`: twice the base plus the
offset. The negated sum is `("negdepth2", offset)`. Every operand
in the consumer simulation is then affine in the shared base with
coefficient −2, −1, 0, +1 or +2, so the readings rounds 92–98
built generalize by coefficient:

- **Unary.** `OP_NEGATE` flips the doubled form and back;
  `OP_1ADD` / `OP_1SUB` shift its offset toward or away from zero
  only while the result stays a doubled form at offset 0..1000;
  `OP_ABS` of a negated doubled form is the positive doubled
  form; `OP_NOT` / `OP_0NOTEQUAL` are known at offset ≥ 1 and
  canonical unknown at offset 0.
- **Comparisons, equality and `OP_WITHIN`.** A comparison between
  two affine operands is decided by the difference's range over a
  non-negative base (coefficient −4..4), and against a constant or
  canonical unknown result by bounds (a doubled form is bounded
  below by its offset, a negated doubled form above by the
  negated offset). Bytewise equality is one equation in the base:
  a doubled form equals a single one only at the one base the
  offsets name, if that base is a non-negative integer — equal
  for some base and unequal for another is unknown, equal for
  every base or for none is known. `OP_WITHIN` operands carry
  coefficient ±2, and its constraint feasibility already handles
  any coefficient.
- **Arithmetic.** `OP_ADD` / `OP_SUB` keep the form whose
  coefficient survives at offset 0..1000 — ±2 a doubled form, ±1
  a single form — and cancel to a known constant where the
  coefficients cancel: a doubled form minus a doubled form is the
  known offset difference. `OP_BOOLAND` / `OP_BOOLOR` follow the
  same truthiness; `OP_MIN` / `OP_MAX` keep the operand one side
  always bounds (one affine form is always at or below the other
  exactly when the difference's coefficient and constant do not
  pull in opposite directions over a non-negative base), and
  claim nothing where each is below the other for some base.
- **Hash, size, slots.** Twice a base of at most 1,000 (the
  combined stack limit, round 92), plus an offset of at most
  1,000, still encodes in at most two bytes: a hash opcode leaves
  unknown bytes, `OP_SIZE` forks over the same sizes (0, 1 or 2
  at offset 0 as the base decides, 1 or 2 at offset 1..127,
  known 2 at offset ≥ 128), and a signature or key slot reads as
  in round 92 (empty only at offset 0 with an empty base,
  otherwise non-empty non-DER; never a key form).
- **Counts and indexes.** A negated doubled form at offset ≥ 1 is
  a necessarily negative multisig count (key or signature) or
  `OP_PICK` / `OP_ROLL` index, and a doubled form whose offset
  alone passes the limit — a key count at offset ≥ 21, a
  signature count at an offset past the known key count — is over
  it whatever the base; either fails execution outright.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false case
(round 83: the true case need not succeed), rejects where BIP 66
is enforced — reached, the encoding check refuses the slot;
unreached, the false result meets a consumer that necessarily
fails. As in rounds 92–98, the gap was only observable where exact
stack tracking is lost, so the reproducing forms put the consumer
inside a conditional testing a canonical unknown result, whose
other branch returns (round 88's fork), where the false-result
simulation is the only reading. Reproduced this round against the
round-98 code, with honest Merkle branches at pinned mainnet
height 900,030: all 45 rejecting forms — building a doubled form
either sign and verifying, shifting, negating, absoluting,
comparing, equating, bounding, hashing, sizing, counting with,
indexing with, and slotting it — verified as included. They now
reject on both anchor paths where BIP 66 is enforced (pinned
mainnet from 363,725, pinned Signet at every height), and
`embed_anchor` refuses to construct them. The round-95/98
boundary forms that relied on twice the base being unread now
reject and were updated to their coefficient-3 variants.

Boundaries kept deliberate. A doubled form at offset 0 verified,
counted or decremented (zero or of its sign, as the base
decides), a coefficient of ±3 or more (a doubled form plus a
single one of the same sign), arithmetic against a canonical
unknown result, a digest of a doubled form as a signature (it may
be strict DER and may verify), a minimum the base decides, an
equality some base satisfies, a strict-DER second slot, a
necessarily unexecuted branch, the pre-activation form and the
unpinned form still verify.

## What changed

- `_false_result_fails` reads `OP_ADD` / `OP_SUB` results with a
  surviving coefficient of ±2 as `("depth2", offset)` /
  `("negdepth2", offset)` and every consumer of the doubled form
  (unary, binary, bytewise equality, `OP_WITHIN`, hash,
  `OP_SIZE`, conditional and `OP_IFDUP` truthiness, `OP_PICK` /
  `OP_ROLL` index, signature/key slots, multisig counts). Both
  anchor paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses to
  construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-99 passage;
  proof-of-concept README passage and test count (202 → 203).
- Tests 202 → **203/203**, demo clean.

## Honest limits

A coefficient of ±3 or more, a multisig consumer whose count is
unknown bytes, a depth, negated or doubled count at offset 0, the
exact length of a depth element's digest, and a conditional
closing one opened before the form stay unread for encoding; the
era gate is unchanged, so unpinned and pre-activation forms stay
placeholders. None of this touches the legacy answer: mail issued
outside the protocol still carries nothing in its artifacts
showing the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–98).
- The depth-element reading of round 82, the two-byte encoding
  bound of round 92, the affine `OP_WITHIN` reading of round
  96, the fork budget of round 88, and the negated form of
  round 98 as already modelled in this repo's verifier.
- This repo's own verifier (round 98) — reproduced against it
  directly (the 45 forms above verified as included before the
  fix).
