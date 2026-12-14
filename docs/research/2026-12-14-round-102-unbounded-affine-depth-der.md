# Research Round 102 — 2026-12-14 — Unbounded Affine Depth Coefficient and Offset Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 101 read every coefficient the
four-byte script-number limit admits for every base (magnitude up
to 2,147,482, offset up to 1,000) and named a coefficient past
that cap as still unread, because its encoding could pass four
bytes. This round drops the cap, and the offset cap with it.

## No consumer needs the encoding bounded for every base

Round 101's cap rested on the encoding staying within four bytes
whatever the unknown base, but that is stronger than any consumer
needs. An affine form is built only by numeric opcodes
(`OP_ADD` / `OP_SUB`, the unary shifts, `OP_NEGATE`, `OP_ABS`,
`OP_MIN` / `OP_MAX`) starting from an `OP_DEPTH` element, and a
numeric opcode runs only on operands of at most four bytes,
leaving a result of at most five. So in any execution that
survives to a consumer, the form's encoding is at most five
bytes: neither a 33- nor a 65-byte key, never strict DER (at
least nine bytes with its sighash byte), and a hash of it always
runs. Where a base would make a building or consuming numeric
operand pass four bytes, execution has already failed at that
opcode — which is exactly the failure the false-result reading
claims, so following the form abstractly past that opcode and
claiming a later necessary failure is sound either way.

What remains is read off the form itself, at any coefficient and
offset: its value (comparisons, `OP_WITHIN`, bytewise equality,
arithmetic keeping or cancelling the coefficient), its
truthiness (known non-zero at offset ≥ 1, the base's decision at
offset 0), its count or index sign and bound, and its exact
encoding sizes. `OP_SIZE`'s fork therefore sizes past four bytes
too, by magnitude over a base of 0..1,000; a size past five
belongs only to a base whose building opcode already failed, so
forking over it can only widen the assignments read. A
coefficient of 2²² at offset 1 sizes 1, 3, 4 or 5 — never 2,
which the step jumps over — and an offset of 1,001 at
coefficient 1 sizes exactly 2.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false case
(round 83: the true case need not succeed), rejects where BIP 66
is enforced — reached, the encoding check refuses the slot;
unreached, the false result meets a consumer that necessarily
fails. As in rounds 92–101, the gap was only observable where
exact stack tracking is lost, so the reproducing forms put the
consumer inside a conditional testing a canonical unknown
result, whose other branch returns (round 88's fork), where the
false-result simulation is the only reading. Reproduced this
round against the round-101 code, with honest Merkle branches at
pinned mainnet height 900,030: the coefficient-2²² forms of
either sign (round 101's still-verify boundary) and the
offset-1,001 form verified as included. All 23 rejecting forms
in the new test — verifying, negating, shifting past the old
offset cap, arithmetic keeping and cancelling, comparing,
sizing by the exact fork, hashing, counting with, slotting and
conditionally testing them — now reject on both anchor paths
where BIP 66 is enforced (pinned mainnet from 363,725, pinned
Signet at every height), and `embed_anchor` refuses to construct
them. The earlier rounds' boundary forms that relied on the cap
now reject and were updated to their constant-opposing-the-
coefficient variants.

Boundaries kept deliberate. A result whose constant's sign
opposes its coefficient (a depth element minus more than its
offset, a shift crossing zero — the representation carries the
offset's sign with the coefficient's), arithmetic against a
canonical unknown result, a digest of an affine form as a
signature (which may be strict DER and may verify), a minimum
the base decides, a size some base makes, an affine form at
offset 0 verified, a strict-DER second slot, a necessarily
unexecuted branch, the pre-activation form and the unpinned form
still verify.

## What changed

- The coefficient cap (`_MAX_AFFINE_COEFFICIENT`) and the 1,000
  offset cap are gone: `_false_result_fails` reads affine depth
  forms at any coefficient and offset through every consumer
  built in rounds 92–101, and the `OP_SIZE` fork sizes by exact
  magnitude past four bytes. Both anchor paths inherit it
  (scriptSig, and the nested P2WSH witnessScript through round
  72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-102 passage;
  proof-of-concept README passage and test count (205 → 206).
- Tests 205 → **206/206**, demo clean.

## Honest limits

A constant opposing the coefficient's sign, a multisig consumer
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
  rounds 74–101).
- The depth-element reading of round 82, the encoding bound of
  round 92, the `OP_SIZE` fork of round 97, the fork budget of
  round 88 and the affine readings of rounds 100–101 as already
  modelled in this repo's verifier.
- This repo's own verifier (round 101) — reproduced against it
  directly (the coefficient-2²² and offset-1,001 forms above
  verified as included before the fix).
