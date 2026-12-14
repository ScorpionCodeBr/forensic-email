# Research Round 77 — 2026-12-14 — CHECKMULTISIG + Constant Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 75-76 closed plain
`OP_CHECKMULTISIG` followed by `OP_VERIFY` and by a
truth-preserving unary run before `OP_VERIFY`. This round closes
the adjacent binary consumer against a pushed constant.

## The constant consumer is decidable exactly

The plain form's result is canonical — `b"\x01"` or `b""` — so
any adjacent consumer built only from unary numeric opcodes and
binary numeric / equality opcodes against a pushed small
constant (`OP_0`, `OP_1NEGATE`, `OP_1`..`OP_16`) can be
simulated exactly on both canonical results. If it succeeds at
its closing `OP_VERIFY`, `OP_NUMEQUALVERIFY` or
`OP_EQUALVERIFY` only in the true case, it requires the result
true just as round 75's immediate `OP_VERIFY` does:

- `OP_1 OP_BOOLAND OP_VERIFY`, `OP_0 OP_BOOLOR OP_VERIFY`,
  `OP_1 OP_NUMEQUAL OP_VERIFY`, `OP_0 OP_NUMNOTEQUAL OP_VERIFY`;
- the verify forms `OP_1 OP_NUMEQUALVERIFY` and
  `OP_1 OP_EQUALVERIFY` (byte equality against the canonical
  true result), which need no closing `OP_VERIFY` at all;
- mixed forms the truthiness-only reading could not decide,
  e.g. `OP_NOT OP_0 OP_NUMEQUAL OP_VERIFY`,
  `OP_NEGATE OP_1NEGATE OP_NUMEQUALVERIFY`, and
  `OP_1ADD OP_1SUB OP_VERIFY` (round 76 kept each of
  `OP_1ADD` / `OP_1SUB` alone open because each turns a false
  result truthy; composed, they are the identity and require
  truth again).

For a known non-empty non-DER signature in a later slot, both
branches fail where BIP 66 is enforced (round 65's gate: pinned
mainnet from 363,725, pinned Signet at every height): reached,
the encoding check refuses it; never reached, an earlier
signature failed to match, the result is false, and the
consumer refuses it.

Reproduced this round against the round-76 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot followed by each consumer above
all verified as included.

Boundaries kept deliberate. Consumers that also succeed on the
false result still verify — `OP_0 OP_NUMEQUAL OP_VERIFY` inverts
it, `OP_1 OP_BOOLOR OP_VERIFY` is always true, `OP_0 OP_EQUAL
OP_VERIFY` matches the false result's bytes. A consumer that
fails on both results (`OP_0 OP_BOOLAND OP_VERIFY`) also still
verifies: an always-failing consumer is a different reading
(the whole script necessarily fails) and is not claimed here.
Data pushes, stack moves and conditional consumers, and a bare
result left as a witnessScript's final single-TRUE element,
stay open: this reading tracks only the adjacent arithmetic /
equality consumer, decidable from the following bytes alone,
rather than guessing at data flow. A simulated value past the
4-byte script-number limit claims nothing.

## What changed

- `_result_verified_true(script, pos)` now simulates the
  adjacent consumer exactly on both canonical results
  (`b"\x01"` / `b""`): unary numeric opcodes, binary numeric
  and equality opcodes against a pushed small constant, ending
  in `OP_VERIFY`, `OP_NUMEQUALVERIFY` or `OP_EQUALVERIFY`. It
  reports true only when the consumer succeeds in the true
  case and fails in the false case, subsuming rounds 75-76.
  `_known_stack_step` then strict-DER-checks every required
  signature slot where `dersig_enforced`, exactly as rounds
  74-76 do. Both anchor paths inherit it (scriptSig, and the
  nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-77 passage;
  proof-of-concept README passage and test count.
- Tests 180 → **181/181**, demo clean.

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
  (bitcoin.org/bip/66, consulted 2026-12-14, via rounds 74-76).
- This repo's own verifier (round 76) — reproduced against it
  directly (the forms above verified as included before the
  fix).
