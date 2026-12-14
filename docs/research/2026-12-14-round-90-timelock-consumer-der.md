# Research Round 90 — 2026-12-14 — Timelock-Consumer Strict DER (BIP 66)

**Scope note:** PLANO GARGALOS focus — §8 of the CronoHash spec in
the proof-of-concept. Round 89's honest limits left a timelock
consumer unread. This round closes it.

## A peek either fails or changes nothing

The consumer simulation (`_false_result_fails`) stopped at an
`OP_CHECKLOCKTIMEVERIFY` / `OP_CHECKSEQUENCEVERIFY` after the
plain `OP_CHECKMULTISIG` form. But both opcodes only peek at the
top element: enforced (BIP 65 / BIP 112) each either fails the
script outright — empty stack, a negative or oversized argument,
the comparison against the transaction's locktime, sequence or
version — or leaves the stack exactly as it was; unenforced each
is a NOP (NOP2 / NOP3) that also leaves it. So the simulation
follows the passing case with the stack untouched, and a later
opcode that necessarily fails the false case claims either way:
the false case fails at the peek or at that opcode, whatever the
peeked argument is and whatever the transaction fields are.

That covers `OP_CHECKLOCKTIMEVERIFY OP_VERIFY` and
`OP_CHECKSEQUENCEVERIFY OP_VERIFY` on the result, repeated peeks,
a known negative argument peeked and dropped before `OP_VERIFY`
(enforced, the peek fails; unenforced, the drop exposes the
false result), a canonical unknown result peeked and verified
before the false result, and a depth element at offset 0 peeked
and dropped before a known false is verified.

Reproduced this round against the round-89 code, with honest
Merkle branches at pinned mainnet height 900,030: 2-of-2 plain
forms with a padded-r last slot and each consumer above all
verified as included.

Boundaries kept deliberate. A peek the false case may survive
(the result dropped after it, then a known true verified; the
peek alone at the end), a strict-DER second slot, a necessarily
unexecuted branch, the pre-activation form and the unpinned form
still verify.

## What changed

- `_false_result_fails` follows `OP_CHECKLOCKTIMEVERIFY` /
  `OP_CHECKSEQUENCEVERIFY` as a peek that either fails the case
  or leaves both simulated stacks untouched. Both anchor paths
  inherit it (scriptSig, and the nested P2WSH witnessScript
  through round 72), and `embed_anchor` refuses to construct it.
- Spec: HASH_TIME_BINDING.md / .pt-BR.md round-90 passage;
  proof-of-concept README passage and test count.
- Tests 193 → **194/194**, demo clean.

## Honest limits

A multisig consumer whose counts are unknown or
canonical-unknown, a depth element in a signature or key slot,
and a conditional closing one opened before the form stay
unread for encoding; the era gate is unchanged, so unpinned and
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
  rounds 74–89).
- BIP 65 (OP_CHECKLOCKTIMEVERIFY) and BIP 112
  (OP_CHECKSEQUENCEVERIFY): each peeks at the top stack element
  without popping it and fails the script when its comparison
  is not satisfied; before activation each is a NOP
  (bitcoin.org/bip/65, bitcoin.org/bip/112, consulted
  2026-12-14, via rounds 63–64).
- This repo's own verifier (round 89) — reproduced against it
  directly (the forms above verified as included before the
  fix).
