# Research Round 78 — 2026-12-14 — CHECKMULTISIG + Data-Push Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 77 simulated a plain
`OP_CHECKMULTISIG` consumer only against a pushed small constant
(`OP_0`, `OP_1NEGATE`, `OP_1`..`OP_16`) and left a data push open.
This round closes the data-pushed constant.

## The pushed bytes are the constant

A direct push (0x01..0x4B) or `OP_PUSHDATA1/2/4` after the plain
form pushes known bytes, so the adjacent consumer is decidable
exactly as in round 77: simulate it on both canonical results
(`b"\x01"` / `b""`) and read whether it succeeds at its closing
`OP_VERIFY`, `OP_NUMEQUALVERIFY` or `OP_EQUALVERIFY` only in the
true case:

- `<01> OP_NUMEQUALVERIFY`, `<01> OP_EQUALVERIFY`,
  `<01> OP_BOOLAND OP_VERIFY`, and the PUSHDATA1/2/4 spellings of
  the same push;
- a non-minimal encoding of 1, `<0100> OP_NUMEQUALVERIFY` — the
  numeric reading requires truth, while `<0100> OP_EQUALVERIFY`
  matches neither canonical result bytewise and claims nothing;
- a negative zero, `<80> OP_NUMNOTEQUAL OP_VERIFY` — numerically
  0, so it requires truth, while bytewise it is distinct from
  both canonical results under `OP_EQUALVERIFY`;
- mixed forms, e.g. `OP_NEGATE <-1> OP_NUMEQUALVERIFY` and
  `<01> OP_GREATERTHANOREQUAL OP_VERIFY`.

For a known non-empty non-DER signature in a later slot, both
branches fail where BIP 66 is enforced (round 65's gate: pinned
mainnet from 363,725, pinned Signet at every height): reached,
the encoding check refuses it; never reached, an earlier
signature failed to match, the result is false, and the consumer
refuses it.

Reproduced this round against the round-77 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot followed by each consumer above
all verified as included.

Boundaries kept deliberate. A numeric consumer whose pushed
constant (or running value) passes the 4-byte script-number
limit claims nothing here — that operand fails execution in both
cases, a different reading (already refused elsewhere in the
verifier as a known over-long operand, not as strict DER). A
truncated push claims nothing. Consumers that also succeed on
the false result (`<00> OP_NUMEQUAL OP_VERIFY` inverts it,
`<01> OP_BOOLOR OP_VERIFY` is always true) and consumers that
fail on both (`<0100> OP_EQUALVERIFY`, `<80> OP_EQUALVERIFY`,
result `> 2`, `<00> OP_BOOLAND OP_VERIFY`) still verify: an
always-failing consumer is a different reading and is not
claimed here. Stack moves and conditional consumers, and a bare
result left as a witnessScript's final single-TRUE element,
stay open.

## What changed

- `_result_verified_true(script, pos)` now also parses a
  data-pushed constant (direct push, `OP_PUSHDATA1/2/4`) as the
  consumer's operand, with the 4-byte script-number guard on
  numeric consumers and on the running value. `_known_stack_step`
  then strict-DER-checks every required signature slot where
  `dersig_enforced`, exactly as rounds 74-77 do. Both anchor
  paths inherit it (scriptSig, and the nested P2WSH
  witnessScript through round 72), and `embed_anchor` refuses to
  construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-78 passage (test
  count there corrected 180 → 182); proof-of-concept README
  passage and test count.
- Tests 181 → **182/182**, demo clean.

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
  (bitcoin.org/bip/66, consulted 2026-12-14, via rounds 74-77).
- This repo's own verifier (round 77) — reproduced against it
  directly (the forms above verified as included before the
  fix).
