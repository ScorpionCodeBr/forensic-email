# Research Round 93 — 2026-12-14 — Depth-Element Count Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 92's honest limits left a depth
element as a multisig count unread. This round reads it where
the offset alone decides; a count whose offset leaves a legal
value for some base stays unread.

## The offset alone can put a depth count past the legal range

A depth element is `("depth", offset)`: its value is the unknown
base below the simulated stack plus the offset at the push
(round 82). The base is a stack depth, so it is never negative —
the value is at least the offset, whatever the base. That lower
bound decides a multisig count in two cases:

- As the key count at offset ≥ 21, the value necessarily exceeds
  the 20-key limit, and `OP_CHECKMULTISIG` /
  `OP_CHECKMULTISIGVERIFY` fails execution outright.
- As the signature count at an offset past the known key count,
  the value necessarily exceeds the key count, and execution
  fails the same way.

Either way the consumer fails in the false case (round 83: the
true case need not succeed), so a plain form whose later slot
carries a non-DER signature rejects where BIP 66 is enforced —
reached, the encoding check refuses the slot; unreached, the
false result meets a consumer that necessarily fails.

As in round 92, the gap was only observable where exact stack
tracking is lost, so the reproducing forms put the consumer
inside a conditional testing a canonical unknown result, whose
other branch returns (round 88's fork), where the false-result
simulation is the only reading. Reproduced this round against
the round-92 code, with honest Merkle branches at pinned
mainnet height 900,030: a depth key count at offset 21 (plain
and VERIFY), a depth signature count at offset 2 under one key
and offset 3 under two keys (plain and VERIFY), the slot-3-of-3
and necessarily-executed-branch variants — all verified as
included. They now reject on both anchor paths where BIP 66 is
enforced (pinned mainnet from 363,725, pinned Signet at every
height), and `embed_anchor` refuses to construct them.

Boundaries kept deliberate. A depth key count at offset 20 and
a depth signature count at an offset equal to the key count (a
legal value remains for some base), a depth count at a small
offset, a count of unknown bytes, a strict-DER second slot, a
necessarily unexecuted branch, the pre-activation form and the
unpinned form still verify.

## What changed

- `_false_result_fails` reads a depth element as a multisig key
  count (offset > 20 fails) or signature count (offset past the
  known key count fails). Both anchor paths inherit it
  (scriptSig, and the nested P2WSH witnessScript through
  round 72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-93 passage;
  proof-of-concept README passage and test count (196 → 197).
- Tests 196 → **197/197**, demo clean.

## Honest limits

A multisig consumer whose count is unknown bytes, a depth count
whose offset leaves a legal value for some base, and a
conditional closing one opened before the form stay unread for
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
  rounds 74–92).
- The 20-key multisig limit and the signature-count range
  (0..keys), as already modelled in this repo's verifier
  (`_MAX_MULTISIG_KEYS`, rounds 56–92), and the depth-element
  reading of round 82.
- This repo's own verifier (round 92) — reproduced against it
  directly (the forms above verified as included before the
  fix).
