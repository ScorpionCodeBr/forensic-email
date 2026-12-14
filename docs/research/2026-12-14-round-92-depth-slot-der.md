# Research Round 92 — 2026-12-14 — Depth-Element Slot Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 91's honest limits left a depth
element in a signature or key slot unread. This round closes
that; a depth element as a multisig count stays unread.

## A depth element is at most two bytes, whatever the base

The consumer simulation (`_false_result_fails`) stopped at a
second `OP_CHECKSIG` / `OP_CHECKMULTISIG` (or their VERIFY
forms) reading a depth element — `("depth", offset)`, the
unknown base below the simulated stack plus the offset at the
push (round 82) — as its signature or its key, on the ground
that its bytes depend on the unknown base. They do, but only
within a bound: the combined main-and-alt stack limit is 1,000
elements, checked after every opcode, so the value an
`OP_DEPTH` pushes is at most 1,000 and its script-number
encoding is at most two bytes for every base. That decides
both slots exactly as the canonical unknown result (round 85)
is decided:

- As a key, a depth element is neither the 33-byte nor the
  65-byte form, so it can never verify (rounds 58–60): a
  `OP_CHECKSIG` on one leaves a known false, and in a
  multisig key slot it is not a possibly-matching key.
- As a signature, it is empty (offset 0 with an empty base,
  which checks false / cannot match) or a non-empty element
  shorter than any strict-DER signature, which the BIP 66
  encoding check refuses where verification is applied; at
  offset ≥ 1 it is known non-empty, so a first multisig slot
  or a `OP_CHECKSIG` on one fails the case outright.

The gap was only observable where exact stack tracking is
lost — outside such a branch the exact tracker already knows
the depth value and rejects the consumer directly — so the
reproducing forms put the consumer inside a conditional
testing a canonical unknown result, whose other branch
returns (round 88's fork), where the false-result simulation
is the only reading. Reproduced this round against the
round-91 code, with honest Merkle branches at pinned mainnet
height 900,030: 2-of-2 plain forms with a padded-r last slot
and each consumer above — depth element as a CHECKSIG
signature or key (plain and VERIFY, offset 0 included), as a
multisig key (only key, one of two under two signatures, one
of two under one), and as a multisig signature (first slot,
second slot, VERIFY form, offset 0) — all verified as
included. They now reject on both anchor paths where BIP 66
is enforced (pinned mainnet from 363,725, pinned Signet at
every height), and `embed_anchor` refuses to construct them.

Boundaries kept deliberate. A depth element as a multisig
count (its value is the unknown base plus the offset, not
0-or-1), a digest of a depth element in a slot (unknown
bytes again — a 32-byte digest could in principle be
DER-shaped), a consumer the false case may survive (result
and consumer result dropped before a known true is verified,
one verifier where two are needed), a strict-DER second
slot, a necessarily unexecuted branch, the pre-activation
form and the unpinned form still verify.

## What changed

- `_false_result_fails` reads a depth element as a CHECKSIG
  signature or key and in a multisig signature or key slot,
  with the offset-≥-1 known-non-empty distinction for the
  encoding-check failure. Both anchor paths inherit it
  (scriptSig, and the nested P2WSH witnessScript through
  round 72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-92 passage;
  proof-of-concept README passage and test count (the count
  there was stale at 193, now 196).
- Tests 195 → **196/196**, demo clean.

## Honest limits

A multisig consumer whose count is unknown bytes or a depth
element, and a conditional closing one opened before the
form, stay unread for encoding; the era gate is unchanged,
so unpinned and pre-activation forms stay placeholders. None
of this touches the legacy answer: mail issued outside the
protocol still carries nothing in its artifacts showing the
operator did not fabricate it.

## Sources

- BIP 66 (Strict DER signatures), Specification: every
  signature passed to OP_CHECKSIG, OP_CHECKSIGVERIFY,
  OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY to which ECDSA
  verification is applied must be strict DER; a signature
  failing the encoding check fails the entire script
  immediately (bitcoin.org/bip/66, consulted 2026-12-14, via
  rounds 74–91).
- The 1,000-element combined stack limit and the
  script-number encoding of OP_DEPTH, as already modelled
  in this repo's verifier (rounds 49, 82).
- This repo's own verifier (round 91) — reproduced against
  it directly (the forms above verified as included before
  the fix).
