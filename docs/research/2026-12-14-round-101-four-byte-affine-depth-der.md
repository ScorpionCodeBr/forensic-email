# Research Round 101 — 2026-12-14 — Four-Byte Affine Depth Coefficient Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 100 read every coefficient the
two-byte encoding admits (magnitude up to 31) and named a
coefficient of magnitude 32 or more as still unread, because its
encoding could pass two bytes. This round reads every coefficient
the four-byte script-number limit admits instead of extending the
reading one encoding width per round.

## The cap is set by the numeric limit, not by two bytes

Round 100's cap rested on the encoding being at most two bytes,
but no consumer needs two bytes specifically. What each consumer
needs is a bound:

- **Numeric consumers** (unary shifts, comparisons, `OP_ADD` /
  `OP_SUB`, `OP_MIN` / `OP_MAX`, `OP_WITHIN`, counts, indexes)
  impose the four-byte script-number limit on their operands; an
  operand guaranteed within four bytes always runs, and the
  affine arithmetic itself is coefficient-agnostic.
- **Signature and key slots** need the encoding to be neither a
  33- nor a 65-byte key and never strict DER; at most four bytes
  is both (a strict-DER signature element is at least nine bytes
  with its sighash byte).
- **`OP_SIZE`** needs the set of encoding sizes the form can
  have; that set is exact for any coefficient (below).
- **Hash, conditional and `OP_IFDUP` truthiness, bytewise
  equality** need no encoding bound at all beyond the form's
  value.

The base below the simulated stack is bounded by the
1,000-element combined stack limit and the offset is capped at
1,000, so a coefficient of magnitude 2,147,482 reaches at most
2,147,482 · 1,000 + 1,000 = 2,147,483,000, inside the four-byte
script-number range (2,147,483,647); one more could pass it.
`_MAX_AFFINE_COEFFICIENT` is therefore 2,147,482, and every
consumer built in rounds 92–100 reads the general form unchanged.

The one reading that was offset-only is `OP_SIZE`: rounds 97/100
forked over sizes read off the offset (0, 1 or 2 at offset 0;
1 or 2 at offset 1..127; known 2 at offset ≥ 128), exact only
within two bytes. The fork now ranges over the exact sizes
`coefficient · base ± offset` encodes in over a base of 0..1,000,
by magnitude (0 only at value 0, then 1, 2, 3 or 4 bytes past
127, 32,767 and 8,388,607). A large coefficient steps over the
small sizes: a coefficient of 64 at offset 1 sizes 1, 2 or 3 as
the base decides, and a coefficient of 65,536 at offset 1 sizes
1, 3 or 4 — never 2, which the step jumps over, so
`OP_SIZE OP_2 OP_EQUALVERIFY` on it necessarily fails, a claim a
widened fork over every size up to the maximum could not make.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false case
(round 83: the true case need not succeed), rejects where BIP 66
is enforced — reached, the encoding check refuses the slot;
unreached, the false result meets a consumer that necessarily
fails. As in rounds 92–100, the gap was only observable where
exact stack tracking is lost, so the reproducing forms put the
consumer inside a conditional testing a canonical unknown
result, whose other branch returns (round 88's fork), where the
false-result simulation is the only reading. Reproduced this
round against the round-100 code, with honest Merkle branches at
pinned mainnet height 900,030: the coefficient-32 forms of either
sign (round 100's still-verify boundary) verified as included.
All 14 rejecting forms in the new test — building coefficient
32, 64, 65,536 and 2,097,152 (doubling with the offset held at 1)
either sign and verifying, arithmetic keeping and cancelling
the coefficient, comparing, sizing by the exact fork, hashing,
counting with, and slotting them — now reject on both anchor
paths where BIP 66 is enforced (pinned mainnet from 363,725,
pinned Signet at every height), and `embed_anchor` refuses to
construct them. The earlier rounds' boundary forms that relied
on coefficient 32 being unread now reject and were updated to
their past-the-cap variants (doubling 22 times, offset held
at 1).

Boundaries kept deliberate. A coefficient past the cap (doubling
22 times: its encoding could pass four bytes at a large base, so
a numeric consumer could fail on length rather than value, and
at a still larger coefficient the encoding could reach a key or
DER length), an affine form at offset 0 verified (zero or of its
sign, as the base decides), a size some base makes 2, a
strict-DER second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form still verify.

## What changed

- `_MAX_AFFINE_COEFFICIENT` 31 → 2,147,482 (the four-byte
  script-number bound), so `_false_result_fails` reads affine
  depth forms at any coefficient within it through every
  consumer built in rounds 92–100; the `OP_SIZE` fork ranges
  over the exact encoding sizes for the coefficient and offset
  over a base of 0..1,000. Both anchor paths inherit it
  (scriptSig, and the nested P2WSH witnessScript through round
  72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-101 passage;
  proof-of-concept README passage and test count (204 → 205).
- Tests 204 → **205/205**, demo clean.

## Honest limits

A coefficient past the four-byte cap (its encoding can pass four
bytes, so the slot and size readings would need the possible
lengths read against the DER and key lengths, and a numeric
consumer could fail on operand length), a multisig consumer
whose count is unknown bytes, an affine count at offset 0, the
exact length of an affine form's digest, and a conditional
closing one opened before the form stay unread for encoding;
the era gate is unchanged, so unpinned and pre-activation forms
stay placeholders. None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–100).
- The depth-element reading of round 82, the encoding bound of
  round 92, the `OP_SIZE` fork of round 97, the fork budget of
  round 88 and the affine reading of round 100 as already
  modelled in this repo's verifier.
- This repo's own verifier (round 100) — reproduced against it
  directly (the coefficient-32 forms above verified as included
  before the fix).
