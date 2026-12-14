# Research Round 94 — 2026-12-14 — Depth-Element Unary Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Rounds 92–93 read a depth element in a
signature/key slot and as a multisig count; a unary numeric
consumer of one still claimed nothing. This round reads it where
the offset alone decides; forms that could leave a negative
value stay unread.

## A depth element's unary readings are exact

A depth element is `("depth", offset)`: its value is the unknown
base below the simulated stack plus the offset at the push
(round 82), and the base is never negative. That decides every
unary numeric consumer except the ones that can go negative:

- `OP_1ADD` / `OP_1SUB` shift the offset by one — `OP_1SUB` only
  at offset ≥ 1, where the result is still a depth form (at
  offset 0 it could be −1, which this reading does not follow),
  and `OP_1ADD` only while the offset stays ≤ 1000, so the value
  stays within the two-byte script-number encoding round 92's
  slot reading relies on.
- `OP_ABS` is the element itself: the value is never negative.
- `OP_NOT` / `OP_0NOTEQUAL` are known at offset ≥ 1 (necessarily
  positive: `b""` / `b"\x01"`) and canonical unknown at offset 0,
  where the base decides zero or positive — exactly the
  canonical unknown result's two readings (round 85).
- `OP_NEGATE` stays unread: it leaves a negative value this
  simulation does not follow.

So a plain form whose later slot carries a non-DER signature,
followed by such a consumer that necessarily fails the false
case (round 83: the true case need not succeed), rejects where
BIP 66 is enforced — reached, the encoding check refuses the
slot; unreached, the false result meets a consumer that
necessarily fails. Twenty `OP_1ADD`s on a depth at offset 1, for
example, put it past the 20-key limit as a multisig key count
(round 93), and `OP_NOT` on one at offset 1 is a known false
under `OP_VERIFY`.

As in rounds 92–93, the gap was only observable where exact
stack tracking is lost, so the reproducing forms put the
consumer inside a conditional testing a canonical unknown
result, whose other branch returns (round 88's fork), where the
false-result simulation is the only reading. Reproduced this
round against the round-93 code, with honest Merkle branches at
pinned mainnet height 900,030: `OP_NOT` / `OP_0NOTEQUAL` /
`OP_ABS` consumers of a depth at offset 1, twenty increments
into a multisig key count, `OP_1SUB` into an undecided
conditional returning in both branches, `OP_NOT` of a depth at
offset 0 before a known-false verifier, the slot-3-of-3 and
necessarily-executed-branch variants — all verified as
included. They now reject on both anchor paths where BIP 66 is
enforced (pinned mainnet from 363,725, pinned Signet at every
height), and `embed_anchor` refuses to construct them.

Boundaries kept deliberate. `OP_NEGATE` of a depth element,
`OP_1SUB` of one at offset 0, nineteen increments leaving a key
count at offset 20 (a legal value remains for some base), a
strict-DER second slot, a necessarily unexecuted branch, the
pre-activation form and the unpinned form still verify.

## What changed

- `_false_result_fails` reads a unary numeric consumer of a
  depth element (`OP_1ADD` / `OP_1SUB` offset shifts, `OP_ABS`
  identity, `OP_NOT` / `OP_0NOTEQUAL` known or canonical
  unknown). Both anchor paths inherit it (scriptSig, and the
  nested P2WSH witnessScript through round 72), and
  `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-94 passage;
  proof-of-concept README passage and test count (197 → 198).
- Tests 197 → **198/198**, demo clean.

## Honest limits

A multisig consumer whose count is unknown bytes, a depth count
whose offset leaves a legal value for some base, a binary
numeric consumer of a depth element, and a conditional closing
one opened before the form stay unread for encoding; the era
gate is unchanged, so unpinned and pre-activation forms stay
placeholders. None of this touches the legacy answer: mail
issued outside the protocol still carries nothing in its
artifacts showing the operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–93).
- The depth-element reading of round 82, the canonical unknown
  result of round 85, and the 20-key multisig limit as already
  modelled in this repo's verifier (rounds 56–93).
- This repo's own verifier (round 93) — reproduced against it
  directly (the forms above verified as included before the
  fix).
