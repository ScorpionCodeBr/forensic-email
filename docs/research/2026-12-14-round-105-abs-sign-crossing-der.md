# Research Round 105 — 2026-12-14 — OP_ABS Sign-Crossing Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 103 named `OP_ABS` of a sign-crossing
affine form among its honest limits: the absolute value folds at
zero, so the result is not affine and every consumer of it claimed
nothing.

## The fold is exact where it matters

`|32*base-1|` and `|base-1|` are not affine, but what survives the
opcode is exact. The operand ran only at four bytes or fewer — a
base that would pass four bytes fails at `OP_ABS` itself, which is
the failure the reading claims either way — so the result is a
non-negative script number encoding in at most five bytes: neither
key form, never strict DER. And it is zero exactly where the form
was, so it is known non-zero exactly when the form never hits zero
over a non-negative base (`32*base-1` never does, `base-1` does at
base 1). Two sentinel elements carry that — known non-zero, or
possibly zero — and the false-result simulation reads them through
every consumer:

- Truthiness, a conditional test and `OP_IFDUP` follow the
  sentinel; `OP_NOT` / `OP_0NOTEQUAL` are known exactly for the
  known-non-zero form; `OP_1ADD` of either is known non-zero and a
  second `OP_ABS` is the element itself.
- Comparisons and boolean forms read off the exact bounds (at
  least 1 known-non-zero, at least 0 possibly-zero, unbounded
  above); `OP_MIN` / `OP_MAX` keep the operand the bounds decide,
  a sentinel of the same kind, or — against a constant — what the
  constant's sign decides: a minimum at or below zero is the
  constant itself, a maximum at or below zero is the sentinel
  itself, and past a positive constant either form is known
  non-zero, except a minimum of a possibly-zero sentinel, which
  can still be zero.
- `OP_SIZE` forks over the exact sizes, 1..5 known-non-zero and
  0..5 possibly-zero; equality against a longer constant (or a
  digest) is a known false; a hash of one sizes by its own opcode.
- As a signature it is empty (checks false) or non-empty non-DER
  (refused by the encoding check), so a check on one is a known
  false either way and a multisig slot holding one cannot match;
  as a public key it is neither key form and can never verify.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false case
(round 83: the true case need not succeed), rejects where BIP 66 is
enforced. As in rounds 92–104, the gap was only observable where
exact stack tracking is lost, so the reproducing forms put the
consumer inside a conditional testing a canonical unknown result,
whose other branch returns (round 88's fork), where the
false-result simulation is the only reading. Reproduced this round
against the round-104 code, with honest Merkle branches at pinned
mainnet height 900,030: all 20 rejecting forms in the new test —
truthiness and signature slots, bounds and boolean consumers,
`OP_MIN` / `OP_MAX`, `OP_SIZE`, equality against a longer
constant, a hash, a conditional and `OP_IFDUP` — verified as
included before the fix and now reject on both anchor paths where
BIP 66 is enforced (pinned mainnet from 363,725, pinned Signet at
every height), and `embed_anchor` refuses to construct them.

One older boundary form used `OP_ABS` of a sign-crossing form
verified as its example and now rejects, so it was updated: round
103's `OP_ABS` then verify became `OP_ABS` then `OP_1SUB`, still
unread.

Boundaries kept deliberate. `OP_1SUB`, `OP_NEGATE`, `OP_ADD` /
`OP_SUB`, `OP_WITHIN`, a multisig count or an `OP_PICK` index on
one stay unread; `OP_MAX` against zero keeps the possible zero and
`OP_MIN` against a negative constant is the constant itself; a
strict-DER second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form still verify.

## What changed

- The `OP_ABS` result carries its sentinel: `_false_result_fails`
  builds it at the sign-crossing `OP_ABS` and reads it through the
  unary, binary, equality, size, conditional, hash, check and
  multisig consumers. Both anchor paths inherit it (scriptSig, and
  the nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-105 passage;
  proof-of-concept README test count (208 → 209).
- Tests 208 → **209/209**, demo clean.

## Honest limits

`OP_1SUB` / `OP_NEGATE` / arithmetic / `OP_WITHIN` on an `OP_ABS`
result, a multisig consumer whose count is unknown bytes, an
affine count or index whose range crosses the legal values, and a
conditional closing one opened before the form stay unread for
encoding; the era gate is unchanged, so unpinned and
pre-activation forms stay placeholders. None of this touches the
legacy answer: mail issued outside the protocol still carries
nothing in its artifacts showing the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–104).
- The affine-form readings of rounds 92–103, the four-byte
  script-number limit and oversized-operand readings of round 83,
  the digest-length reading of round 104 and the fork budget of
  round 88, as already modelled in this repo's verifier.
- This repo's own verifier (round 104) — reproduced against it
  directly (the 20 forms above verified as included before the
  fix).
