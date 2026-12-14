# Research Round 87 — 2026-12-14 — Canonical-Unknown Numeric Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 86 left numeric and conditional
readings of a canonical unknown result unread. This round
closes the numeric half.

## 0 or 1 is decidable

Round 85 kept a signature check's unknown outcome as a
canonical unknown result — `b"\x01"` or `b""`, value 1 or 0 —
but the consumer simulation still read it as an unknown-bytes
placeholder outside signature/key slots. Numerically it is
decidable over that pair:

- **Comparisons that cannot pass**: `OP_2 OP_NUMEQUALVERIFY`
  and `OP_2 OP_EQUALVERIFY` on a canonical unknown fail either
  way (against any known bytes other than `b""` / `b"\x01"`,
  equality is a known false, so `OP_EQUAL` leaves `b""` too).
- **Known results**: `OP_0 OP_BOOLAND OP_VERIFY` leaves a
  known false, `OP_1 OP_BOOLOR` a known true, `OP_WITHIN`
  over [2, 3) a known false and over [0, 2) a known true.
  In general a binary numeric consumer is read over the
  operand value sets (canonical unknown = {0, 1}, a known
  operand a singleton): a singleton result is known, {0, 1}
  is canonical unknown again (`OP_1 OP_MIN`, `OP_0 OP_ADD`),
  and a set leaving {0, 1} stays unread.
- **Canonical again**: `OP_NOT`, `OP_0NOTEQUAL`, `OP_ABS` and
  `OP_SIZE` of a canonical unknown are canonical unknown
  (the size is 0 or 1, pushed as `b""` or `b"\x01"`), so a
  following `OP_2 OP_NUMEQUALVERIFY` still fails either way.

Reproduced this round against the round-86 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot, the result moved to the alt
stack, a canonical unknown result from a check on constants,
and each consumer above all verified as included.

Boundaries kept deliberate. A comparison the canonical result
may pass (`OP_1` / `OP_0 OP_NUMEQUALVERIFY`), a result set
leaving {0, 1} (`OP_1ADD`, `OP_1 OP_ADD`, `OP_NEGATE`), a
digest of the canonical result (unknown bytes again), a
conditional testing it, a strict-DER second slot, a
necessarily unexecuted branch, the pre-activation form and
the unpinned form still verify.

## What changed

- `_false_result_fails` reads canonical unknown operands by
  value set in equality, binary numeric and `OP_WITHIN`
  consumers, keeps `OP_ABS` / `OP_NOT` / `OP_0NOTEQUAL` /
  `OP_SIZE` of one canonical unknown, and claims exactly
  when the false case necessarily fails. Both anchor paths
  inherit it (scriptSig, and the nested P2WSH witnessScript
  through round 72), and `embed_anchor` refuses to construct
  it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-87 passage;
  proof-of-concept README passage and test count.
- Tests 190 → **191/191**, demo clean.

## Honest limits

A conditional testing a canonical unknown result, a multisig
consumer whose counts are unknown or canonical-unknown, a
depth element in a signature or key slot, a timelock
consumer, and a conditional closing one opened before the
form stay unread for encoding; the era gate is unchanged, so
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
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–86).
- Bitcoin Wiki, Script: OP_CHECKSIG pushes true or false;
  numeric opcodes read script numbers, OP_SIZE pushes the
  element length (Bitcoin Wiki, consulted 2026-12-14, via
  rounds 56–86).
- This repo's own verifier (round 86) — reproduced against it
  directly (the forms above verified as included before the
  fix).
