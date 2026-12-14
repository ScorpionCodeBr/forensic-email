# Research Round 85 — 2026-12-14 — Chained CHECKSIG Canonical-Result Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 84 left a chained check reading a
previous check's canonical result as its signature unread. This
round follows it.

## The placeholder had a shape

Round 84 simulated a signature-checking consumer of the plain
`OP_CHECKMULTISIG` result, leaving an unknown placeholder where
a check on pushed constants could pass or fail. But that
outcome is not unknown bytes: `OP_CHECKSIG` (and `OP_EQUAL`)
leave a canonical boolean, `b"\x01"` or `b""`. A chained check
reading that result is therefore decidable exactly as the bare
multisig result was in round 84:

- **As a signature** (`<sig> <key> OP_CHECKSIG <key>
  OP_CHECKSIGVERIFY`, likewise `OP_CHECKSIG OP_VERIFY`): the
  `b"\x01"` case is a non-empty non-DER signature the BIP 66
  encoding check refuses where enforced; the `b""` case is the
  empty signature, which checks false. Either way the chained
  verify fails, so the either-way argument claims the plain
  form's later non-DER slot.
- **As a public key** (`<sig> <key> OP_CHECKSIG <sig> OP_SWAP
  OP_CHECKSIG OP_VERIFY`): neither canonical form is a key that
  can verify, so the chained check is a known false.
- **Duplicated as both** (`OP_DUP OP_CHECKSIGVERIFY`) and an
  **`OP_EQUAL` result over an unknown outcome** read the same
  way, because that result is canonical too.

Reproduced this round against the round-84 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot followed by each consumer above
all verified as included.

Boundaries kept deliberate. A digest of the canonical result
read as a signature is unknown bytes again and still verifies;
the chained check discarded before a consumer succeeding on
the false result (`OP_NOT OP_VERIFY`), a conditional or unary
opcode on the canonical result, a strict-DER second slot, a
necessarily unexecuted branch, the pre-activation form and the
unpinned form still verify.

## What changed

- `_false_result_fails` distinguishes an unknown canonical
  result (`_CANONICAL_UNKNOWN`, left by an undecidable
  `OP_CHECKSIG` or `OP_EQUAL`) from the `None` placeholder of
  unknown bytes (a digest). Every placeholder guard treats
  both as unknown; only the signature-checking consumer reads
  the canonical shape, as a known false in either operand
  position. Both anchor paths inherit it (scriptSig, and the
  nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-85 passage;
  proof-of-concept README passage and test count.
- Tests 188 → **189/189**, demo clean.

## Honest limits

The plain form's later slots under a multisig or timelock
consumer, a conditional closing one opened before the form,
numeric or conditional readings of a canonical unknown result,
and any multisig whose counts are unknown stay unread for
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
  rounds 74–84).
- Bitcoin Wiki, Script: OP_CHECKSIG pushes true or false;
  OP_EQUAL pushes 1 if the inputs are exactly equal, 0
  otherwise (Bitcoin Wiki, consulted 2026-12-14, via round 84).
- This repo's own verifier (round 84) — reproduced against it
  directly (the forms above verified as included before the
  fix).
