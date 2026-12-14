# Research Round 79 — 2026-12-14 — CHECKMULTISIG + Stack-Move Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 75–78 simulated a plain
`OP_CHECKMULTISIG` consumer as a single top element and left
stack moves open. This round closes the stack-move consumer.

## A known stack seeded with the result

The plain form's result is canonical (`b"\x01"` / `b""`), so the
two cases generalise from one top element to a small known stack
(and alt stack) seeded with the result alone. Every stack move
that touches only simulated elements then simulates exactly, and
the consumer succeeds at its `OP_VERIFY`,
`OP_NUMEQUALVERIFY` or `OP_EQUALVERIFY` only in the true case:

- `OP_DUP OP_VERIFY`, `OP_DUP OP_DROP OP_VERIFY`,
  `OP_DUP OP_SWAP OP_VERIFY`, `OP_DUP OP_NIP OP_VERIFY`,
  `OP_DUP OP_OVER OP_VERIFY`, `OP_DUP OP_2DUP OP_VERIFY`,
  `OP_DUP OP_TUCK OP_VERIFY`;
- `OP_IFDUP OP_VERIFY` — the false result is not duplicated, so
  the `OP_VERIFY` pops it and fails;
- `OP_TOALTSTACK OP_FROMALTSTACK OP_VERIFY`;
- `OP_0 OP_PICK OP_VERIFY` and `OP_0 OP_ROLL OP_VERIFY` — the
  index names the result itself;
- `OP_SIZE OP_VERIFY` and `OP_SIZE OP_1 OP_NUMEQUALVERIFY` —
  the size is 1 in the true case, 0 in the false case;
- a verifying opcode that succeeds in both cases is popped and
  the simulation continues past it, so `OP_1 OP_VERIFY
  OP_VERIFY` and `OP_DUP OP_1 OP_BOOLOR OP_VERIFY OP_VERIFY`
  require truth at the second `OP_VERIFY`.

For a known non-empty non-DER signature in a later slot, both
branches fail where BIP 66 is enforced (round 65's gate: pinned
mainnet from 363,725, pinned Signet at every height): reached,
the encoding check refuses it; never reached, an earlier
signature failed to match, the result is false, and the consumer
refuses it.

Reproduced this round against the round-78 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot followed by each consumer above
all verified as included.

Boundaries kept deliberate. A move, consumer or
`OP_FROMALTSTACK` reaching below the simulated stack into
elements this reading does not know claims nothing: `OP_SWAP` or
`OP_2DUP` on the bare result (pinned with a known element below
the form, which the simulation still does not read),
`OP_DROP` discarding the result and verifying what lay below,
`OP_IFDUP OP_DROP OP_VERIFY`. Consumers that also succeed on
the false result (`OP_IFDUP OP_DROP OP_1 OP_VERIFY`,
`OP_TOALTSTACK OP_1 OP_VERIFY OP_FROMALTSTACK OP_DROP`) and
consumers that succeed only on the false result
(`OP_DUP OP_NOT OP_VERIFY`) still verify. `OP_DEPTH` (the depth
below is unknown), conditional consumers, hash consumers,
`OP_WITHIN` consumers, and a bare result left as a
witnessScript's final single-TRUE element stay open.

## What changed

- `_result_verified_true(script, pos)` now simulates a known
  main stack and alt stack per canonical case, seeded with the
  result alone: pushes, unary/binary numeric and equality
  consumers (rounds 75–78, subsumed), and the stack moves
  `OP_2DROP` / `OP_2DUP` / `OP_3DUP` / `OP_2OVER` / `OP_2ROT` /
  `OP_2SWAP` / `OP_IFDUP` / `OP_DROP` / `OP_DUP` / `OP_NIP` /
  `OP_OVER` / `OP_PICK` / `OP_ROLL` / `OP_ROT` / `OP_SWAP` /
  `OP_TUCK` / `OP_SIZE` / `OP_TOALTSTACK` / `OP_FROMALTSTACK`,
  each only while every element it touches is simulated.
  `_known_stack_step` then strict-DER-checks every required
  signature slot where `dersig_enforced`, exactly as rounds
  74–78 do. Both anchor paths inherit it (scriptSig, and the
  nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-79 passage;
  proof-of-concept README passage and test count.
- Tests 182 → **183/183**, demo clean.

## Honest limits

The plain form's later slots under any other consumer, and any
multisig whose counts are unknown, stay unread for encoding;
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
  immediately, while a valid-DER signature failing
  verification can stop execution and skip further signatures
  (bitcoin.org/bip/66, consulted 2026-12-14, via rounds 74–78).
- This repo's own verifier (round 78) — reproduced against it
  directly (the forms above verified as included before the
  fix).
