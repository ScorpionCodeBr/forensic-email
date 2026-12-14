# Research Round 84 — 2026-12-14 — CHECKMULTISIG CHECKSIG-Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 83 left the plain
`OP_CHECKMULTISIG` form's later slots unread under a
signature-checking or timelock consumer. This round follows the
signature-checking one.

## The result as a signature, a key, or a bystander

The consumer simulation (`_false_result_fails`) stopped at
`OP_CHECKSIG` / `OP_CHECKSIGVERIFY`. But every operand such a
consumer can read here is simulated, so its outcome is decidable
or safely placeholdered:

- **Result as signature** (`<key> OP_CHECKSIG OP_VERIFY`,
  `<key> OP_CHECKSIGVERIFY`): the true result `b"\x01"` is a
  known non-empty non-DER signature, which the BIP 66 encoding
  check refuses where enforced; the false result `b""` is the
  empty signature, which checks false (rounds 58–61) — so the
  following verify fails in the false case, and the either-way
  argument claims the later non-DER slot.
- **Result as public key** (`<sig> OP_SWAP OP_CHECKSIG
  OP_VERIFY`): neither canonical result is a key that can
  verify, so the check is a known false in both cases.
- **Check on pushed constants above the result** (`<sig> <key>
  OP_CHECKSIG OP_DROP OP_VERIFY`, `<sig> <key>
  OP_CHECKSIGVERIFY OP_VERIFY`): the outcome is a known false
  (empty or impossible signature, malformed key) or an unknown
  placeholder. A verifying opcode on a placeholder
  (`OP_VERIFY`, `OP_EQUALVERIFY`, `OP_NUMEQUALVERIFY`,
  `OP_CHECKSIGVERIFY` itself) may fail or may pass; either way
  a later opcode that necessarily fails the false case claims,
  because the false case fails at the placeholder verifier or
  at the later opcode. The simulation therefore follows a
  placeholder verifier assumed passing, and a placeholder's
  digest is a placeholder, so hashing and discarding a check
  result reads the same way.

Reproduced this round against the round-83 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot followed by each consumer above
all verified as included.

Boundaries kept deliberate. A conditional or unary opcode on
the unknown check result, a depth element as either CHECKSIG
operand (its bytes depend on the unknown base), a consumer
succeeding on the false result (`OP_CHECKSIG OP_DROP OP_NOT
OP_VERIFY`, the result as signature under `OP_NOT OP_VERIFY`),
a strict-DER second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form still verify.

## What changed

- `_false_result_fails` simulates `OP_CHECKSIG` /
  `OP_CHECKSIGVERIFY` on simulated operands: a known non-empty
  non-DER signature fails the executing case (the encoding
  reading this claim feeds, so it binds exactly where BIP 66
  is enforced); a check that cannot pass from its bytes
  leaves `b""` (or fails its VERIFY form); any other check
  leaves an unknown placeholder (`None`). Placeholder guards
  in the conditional, unary, binary, `OP_WITHIN`, hash and
  stack-move readings: a placeholder verifier is followed
  assumed passing, equality against a placeholder is a
  placeholder, a placeholder's digest is a placeholder, and
  readings that need its bytes claim nothing. Both anchor
  paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses
  to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-84 passage;
  proof-of-concept README passage and test count.
- Tests 187 → **188/188**, demo clean.

## Honest limits

The plain form's later slots under a multisig or timelock
consumer, a conditional closing one opened before the form,
a chained check reading a previous check's canonical result
as its signature, and any multisig whose counts are unknown
stay unread for encoding; the era gate is unchanged, so
unpinned and pre-activation forms stay placeholders. None of
this touches the legacy answer: mail issued outside the
protocol still carries nothing in its artifacts showing the
operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately, while a valid-DER signature failing
  verification can stop execution and skip further signatures
  (bitcoin.org/bip/66, consulted 2026-12-14, via rounds
  74–83).
- Bitcoin Wiki, Script: OP_CHECKSIGVERIFY is OP_CHECKSIG
  followed by OP_VERIFY; OP_VERIFY marks the transaction
  invalid if the top stack value is not true and removes it
  (Bitcoin Wiki, consulted 2026-12-14, via round 83).
- This repo's own verifier (round 83) — reproduced against it
  directly (the forms above verified as included before the
  fix).
