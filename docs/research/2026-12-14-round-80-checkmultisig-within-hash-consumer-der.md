# Research Round 80 — 2026-12-14 — CHECKMULTISIG + OP_WITHIN / Hash Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 75–79 simulated a plain
`OP_CHECKMULTISIG` consumer on a known stack seeded with the
canonical result and left `OP_WITHIN` and hash consumers open.
This round closes both.

## The last exact consumers of a known element

The plain form's result is canonical (`b"\x01"` / `b""`), so every
consumer whose operands are all in the simulated stack is
decidable exactly. Two families remained:

- `OP_WITHIN` pops `x min max` and pushes 1 iff `min <= x < max`.
  All three operands are simulated, so `OP_1 OP_2 OP_WITHIN
  OP_VERIFY` (the result as x in [1, 2)), its data-push spelling
  `<01> <02> OP_WITHIN OP_VERIFY`, and `OP_0 OP_0 OP_ROT
  OP_WITHIN OP_VERIFY` (the result as the exclusive upper bound,
  0 in [0, result)) succeed only in the true case. An operand
  past the 4-byte script-number limit claims nothing here — it
  fails in both cases, a different reading.
- The hash opcodes replace the top element with its digest, and
  the digest of a known element is known: `OP_SHA256
  <sha256(b"\x01")> OP_EQUALVERIFY` succeeds only in the true
  case, and likewise `OP_RIPEMD160`, `OP_SHA1`, `OP_HASH160` and
  `OP_HASH256`, chained hashes (`OP_SHA256 OP_SHA256 ...`), and
  `OP_EQUAL OP_VERIFY` spellings. A verifying opcode on a digest
  that succeeds in both cases (`OP_DUP OP_SHA256 OP_SIZE <32>
  OP_NUMEQUALVERIFY OP_DROP`) is popped and the simulation
  continues to the `OP_VERIFY` on the result.

For a known non-empty non-DER signature in a later slot, both
branches fail where BIP 66 is enforced (round 65's gate: pinned
mainnet from 363,725, pinned Signet at every height): reached,
the encoding check refuses it; never reached, an earlier
signature failed to match, the result is false, and the consumer
refuses it.

Reproduced this round against the round-79 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot followed by each consumer above
all verified as included.

Boundaries kept deliberate. Consumers succeeding on both
canonical results (`OP_0 OP_2 OP_WITHIN OP_VERIFY`), only on the
false result (`OP_1NEGATE OP_1 OP_WITHIN OP_VERIFY`; a hash
compared against the false result's digest), or on neither
(`OP_2 OP_3 OP_WITHIN OP_VERIFY`; a hash compared against a
third digest), and a hash consumer discarding the digest, still
verify. `OP_DEPTH` (the depth below is unknown), conditional
consumers, and a bare result left as a witnessScript's final
single-TRUE element stay open.

## What changed

- `_result_verified_true(script, pos)` now also simulates
  `OP_WITHIN` (three simulated operands, 4-byte script-number
  limit) and the five hash opcodes (digest of the simulated top
  element via the existing `_hash_opcode_digest`, 520-byte
  element limit). `_known_stack_step` then strict-DER-checks
  every required signature slot where `dersig_enforced`, exactly
  as rounds 74–79 do. Both anchor paths inherit it (scriptSig,
  and the nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-80 passage;
  proof-of-concept README passage and test count.
- Tests 183 → **184/184**, demo clean.

## Honest limits

The plain form's later slots under a conditional or `OP_DEPTH`
consumer, and any multisig whose counts are unknown, stay
unread for encoding; the era gate is unchanged, so unpinned and
pre-activation forms stay placeholders. None of this touches the
legacy answer: mail issued outside the protocol still carries
nothing in its artifacts showing the operator did not fabricate
it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately, while a valid-DER signature failing
  verification can stop execution and skip further signatures
  (bitcoin.org/bip/66, consulted 2026-12-14, via rounds 74–79).
- Bitcoin Wiki, Script: OP_WITHIN takes `x min max` and returns
  1 if x is within the range (left-inclusive); OP_SHA256 hashes
  the input, OP_HASH160 is RIPEMD-160(SHA-256(x)), OP_HASH256 is
  SHA-256(SHA-256(x)); opcodes taking integers require operands
  of at most 4 bytes (Bitcoin Wiki, consulted 2026-12-14).
- This repo's own verifier (round 79) — reproduced against it
  directly (the forms above verified as included before the
  fix).
